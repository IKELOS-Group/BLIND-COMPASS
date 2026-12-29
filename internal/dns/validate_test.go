package dnsserver

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"blind-compass/internal/dns/cache"
	"blind-compass/internal/dns/dnssec"
	"blind-compass/internal/dns/dnssec/dnssectest"
	"blind-compass/internal/model"
)

const (
	routeA = "resolver-a"
	routeB = "resolver-b"
)

type upstreamCall struct {
	route, name string
	qtype       uint16
	do, cd      bool
}

// routed is a two-route upstream over a signed test tree. The first route
// answers ordinary lookups; the second is its disjoint alternative.
type routed struct {
	tree *dnssectest.Tree

	mu       sync.Mutex
	calls    []upstreamCall
	reported []string
	single   bool // there is no disjoint route
	tamper   map[string]func(*dns.Msg) (*dns.Msg, error)
}

func (u *routed) set(route string, tamper func(*dns.Msg) (*dns.Msg, error)) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.tamper[route] = tamper
}

func (u *routed) answer(route string, q *dns.Msg) (*dns.Msg, error) {
	u.mu.Lock()
	opt := q.IsEdns0()
	u.calls = append(u.calls, upstreamCall{route, q.Question[0].Name, q.Question[0].Qtype, opt != nil && opt.Do(), q.CheckingDisabled})
	tamper := u.tamper[route]
	u.mu.Unlock()
	handler := u.tree.Handler(func(_ string, q *dns.Msg) *dns.Msg {
		m := new(dns.Msg).SetReply(q)
		m.AuthenticatedData = true
		if q.Question[0].Qtype == dns.TypeA {
			m.Answer = []dns.RR{address(q.Question[0].Name, 300)}
		}
		return m
	})
	m := handler("udp", q)
	if tamper != nil {
		return tamper(m)
	}
	return m, nil
}

func (u *routed) Resolve(_ context.Context, q *dns.Msg) (*dns.Msg, model.RouteInfo, error) {
	m, err := u.answer(routeA, q)
	return m, model.RouteInfo{Resolver: routeA}, err
}
func (u *routed) ResolveOn(_ context.Context, q *dns.Msg, via model.RouteInfo) (*dns.Msg, error) {
	return u.answer(via.Resolver, q)
}
func (u *routed) ResolveExcluding(_ context.Context, q *dns.Msg, avoid model.RouteInfo) (*dns.Msg, model.RouteInfo, error) {
	if u.single || avoid.Resolver != routeA {
		return nil, model.RouteInfo{}, model.ErrNoDisjointRoute
	}
	m, err := u.answer(routeB, q)
	return m, model.RouteInfo{Resolver: routeB}, err
}
func (u *routed) ReportValidationFailure(bad model.RouteInfo) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.reported = append(u.reported, bad.Resolver)
}
func (u *routed) Status() model.UpstreamStatus      { return model.UpstreamStatus{} }
func (u *routed) Rebenchmark(context.Context) error { return nil }

func (u *routed) seen() []upstreamCall {
	u.mu.Lock()
	defer u.mu.Unlock()
	return slices.Clone(u.calls)
}

func forge(m *dns.Msg) (*dns.Msg, error) {
	if m.Question[0].Qtype != dns.TypeA {
		return m, nil
	}
	a := address(m.Question[0].Name, 300)
	a.A = []byte{203, 0, 113, 66}
	m.Rcode, m.Answer, m.Ns = dns.RcodeSuccess, []dns.RR{a}, nil
	return m, nil
}

func down(*dns.Msg) (*dns.Msg, error) { return nil, errors.New("upstream down") }

// noChain lets answers through but fails the fetches needed to check them.
func noChain(m *dns.Msg) (*dns.Msg, error) {
	if t := m.Question[0].Qtype; t == dns.TypeDS || t == dns.TypeDNSKEY {
		return nil, errors.New("fetch failed")
	}
	return m, nil
}

type fixture struct {
	*Pipeline
	up    *routed
	cache *cache.Cache
}

func newFixture(t *testing.T, cfg model.CacheConfig, nta ...string) *fixture {
	t.Helper()
	tree := dnssectest.New()
	tree.Add("www.signed. 1 IN A 192.0.2.10", "long.signed. 300 IN A 192.0.2.11",
		"new.signed. 300 IN A 192.0.2.12", "www.example.signed. 300 IN A 192.0.2.13")
	anchor, err := model.ParseTrustAnchor(tree.Anchor())
	if err != nil {
		t.Fatal(err)
	}
	up := &routed{tree: tree, tamper: map[string]func(*dns.Msg) (*dns.Msg, error){}}
	c := cache.New(cfg, nil)
	t.Cleanup(c.Close)
	return &fixture{NewPipeline(Components{
		Classifier: view(model.ViewConfig{Name: "lan"}), Upstream: up, Cache: c,
		Validator: dnssec.New(dnssec.Options{TrustAnchors: []*dns.DS{anchor}, NegativeTrustAnchors: nta}),
	}), up, c}
}

type flags struct{ ad, do, cd bool }

func (f *fixture) ask(t *testing.T, name string, qtype uint16, fl flags) (*dns.Msg, model.QueryEvent) {
	t.Helper()
	req := request(name)
	req.Msg.Question[0].Qtype = qtype
	req.Msg.AuthenticatedData, req.Msg.CheckingDisabled = fl.ad, fl.cd
	req.Msg.SetEdns0(1232, fl.do)
	return f.Handle(t.Context(), req)
}

func types(m *dns.Msg) string {
	var s []string
	for _, rr := range append(slices.Clone(m.Answer), m.Ns...) {
		s = append(s, dns.TypeToString[rr.Header().Rrtype])
	}
	return strings.Join(s, " ")
}

func addresses(m *dns.Msg) string {
	var s []string
	for _, rr := range m.Answer {
		if a, ok := rr.(*dns.A); ok {
			s = append(s, a.A.String())
		}
	}
	return strings.Join(s, " ")
}

func TestSecureAnswerIsMarkedOnlyForClientsThatAsk(t *testing.T) {
	f := newFixture(t, model.CacheConfig{})
	for _, c := range []struct {
		flags
		ad    bool
		types string
	}{
		{flags{}, false, "A"},
		{flags{ad: true}, true, "A"},
		{flags{do: true}, true, "A RRSIG"},
		{flags{}, false, "A"},
	} {
		out, event := f.ask(t, "long.signed.", dns.TypeA, c.flags)
		if out.Rcode != dns.RcodeSuccess || out.AuthenticatedData != c.ad || types(out) != c.types ||
			event.Verdict != model.VerdictSecure || event.AD != c.ad {
			t.Errorf("%+v: AD=%v %q verdict %q", c.flags, out.AuthenticatedData, types(out), event.Verdict)
		}
	}
	answers := 0
	for _, call := range f.up.seen() {
		if call.qtype == dns.TypeA {
			answers++
			if !call.do || !call.cd {
				t.Errorf("upstream flags: %+v", call)
			}
		}
	}
	if answers != 1 {
		t.Errorf("%d upstream lookups for clients with and without DO", answers)
	}
}

func TestDenialRecordsFollowDO(t *testing.T) {
	f := newFixture(t, model.CacheConfig{})
	plain, _ := f.ask(t, "absent.signed.", dns.TypeA, flags{ad: true})
	full, _ := f.ask(t, "absent.signed.", dns.TypeA, flags{do: true})
	if plain.Rcode != dns.RcodeNameError || !plain.AuthenticatedData || types(plain) != "SOA" {
		t.Errorf("without DO: %v", plain)
	}
	if !strings.Contains(types(full), "NSEC") || !strings.Contains(types(full), "RRSIG") {
		t.Errorf("with DO: %v", full)
	}
	// A type asked for by name is not stripped.
	sig, _ := f.ask(t, "long.signed.", dns.TypeNSEC, flags{})
	if types(sig) != "NSEC" {
		t.Errorf("NSEC query: %v", sig)
	}
}

func TestInsecureAnswerClearsAD(t *testing.T) {
	f := newFixture(t, model.CacheConfig{})
	out, event := f.ask(t, "unsigned.example.", dns.TypeA, flags{ad: true, do: true})
	if addresses(out) != "192.0.2.1" || out.AuthenticatedData || event.Verdict != model.VerdictInsecure {
		t.Fatalf("%v verdict %q", out, event.Verdict)
	}
}

func TestCheckingDisabledSkipsValidation(t *testing.T) {
	f := newFixture(t, model.CacheConfig{})
	f.up.set(routeA, forge)
	for _, do := range []bool{false, true} {
		out, event := f.ask(t, "long.signed.", dns.TypeA, flags{ad: true, cd: true, do: do})
		if addresses(out) != "203.0.113.66" || out.AuthenticatedData || event.Verdict != "" {
			t.Fatalf("%v verdict %q", out, event.Verdict)
		}
	}
	for _, call := range f.up.seen() {
		if !call.cd || call.qtype != dns.TypeA {
			t.Errorf("upstream call: %+v", call)
		}
	}
	// The unchecked entry is not served to a client that wants checking.
	f.up.set(routeA, nil)
	if out, _ := f.ask(t, "long.signed.", dns.TypeA, flags{}); addresses(out) != "192.0.2.11" {
		t.Fatalf("validated lookup: %v", out)
	}
}

func TestSpecialQueries(t *testing.T) {
	f := newFixture(t, model.CacheConfig{})
	if out, _ := f.ask(t, "long.signed.", dns.TypeNXNAME, flags{}); out.Rcode != dns.RcodeFormatError {
		t.Errorf("NXNAME: %v", out)
	}
	for _, name := range []string{"com.", "test.", "local."} {
		if out, _ := f.ask(t, name, dns.TypeA, flags{}); out.Rcode != dns.RcodeNameError {
			t.Errorf("%s A: %v", name, out)
		}
	}
	if out, _ := f.ask(t, "local.", dns.TypeDS, flags{}); out.Rcode != dns.RcodeNameError {
		t.Errorf("local. DS: %v", out)
	}
	if n := len(f.up.seen()); n != 0 {
		t.Fatalf("%d local questions went upstream: %+v", n, f.up.seen())
	}
	for _, qtype := range []uint16{dns.TypeDS, dns.TypeDNSKEY, dns.TypeNS, dns.TypeSOA} {
		if out, event := f.ask(t, "signed.", qtype, flags{do: true}); out.Rcode != dns.RcodeSuccess ||
			event.Source != model.SourceUpstream || event.Verdict != model.VerdictSecure {
			t.Errorf("signed. %s: %v %+v", dns.TypeToString[qtype], out, event)
		}
	}
	if out, event := f.ask(t, "com.", dns.TypeDS, flags{do: true}); out.Rcode != dns.RcodeSuccess || event.Source != model.SourceUpstream {
		t.Errorf("com. DS: %v %+v", out, event)
	}
}

func TestBogusAnswerIsRetriedOnADisjointRoute(t *testing.T) {
	f := newFixture(t, model.CacheConfig{})
	f.up.set(routeA, forge)
	out, event := f.ask(t, "long.signed.", dns.TypeA, flags{ad: true})
	if addresses(out) != "192.0.2.11" || !out.AuthenticatedData || event.Route.Resolver != routeB {
		t.Fatalf("%v via %+v", out, event.Route)
	}
	if !slices.Equal(f.up.reported, []string{routeA}) {
		t.Fatalf("reported %v", f.up.reported)
	}
	// Each answer is checked with fetches on the route it came from.
	for _, call := range f.up.seen() {
		if !call.cd {
			t.Errorf("CD clear upstream: %+v", call)
		}
	}
}

func TestBogusOnEveryRouteFails(t *testing.T) {
	for name, single := range map[string]bool{"both routes": false, "no disjoint route": true} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, model.CacheConfig{})
			f.up.single = single
			f.up.set(routeA, forge)
			f.up.set(routeB, forge)
			out, event := f.ask(t, "long.signed.", dns.TypeA, flags{ad: true})
			codes := model.EDECodes(out)
			if out.Rcode != dns.RcodeServerFailure || len(out.Answer) != 0 || out.AuthenticatedData ||
				len(codes) != 1 || codes[0] != dns.ExtendedErrorCodeRRSIGsMissing ||
				event.Verdict != model.VerdictBogus || !strings.HasPrefix(event.Error, "DNSSEC validation failed") {
				t.Fatalf("%v codes %v event %+v", out, codes, event)
			}
			if len(f.up.reported) != 0 {
				t.Fatalf("reported %v although no route did better", f.up.reported)
			}
			// The failure is remembered.
			before := len(f.up.seen())
			again, event := f.ask(t, "long.signed.", dns.TypeA, flags{})
			if again.Rcode != dns.RcodeServerFailure || len(f.up.seen()) != before ||
				model.EDECodes(again)[0] != codes[0] || event.Verdict != model.VerdictBogus {
				t.Fatalf("cached failure: %v %+v", again, event)
			}
		})
	}
}

func TestStaleDataNeverReplacesABogusAnswer(t *testing.T) {
	for name, optimistic := range map[string]bool{"on failure": false, "optimistic refresh": true} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, model.CacheConfig{DisableOptimistic: !optimistic})
			if out, _ := f.ask(t, "www.signed.", dns.TypeA, flags{}); addresses(out) != "192.0.2.10" {
				t.Fatal(out)
			}
			time.Sleep(1100 * time.Millisecond)
			f.up.set(routeA, forge)
			f.up.set(routeB, forge)
			out, event := f.ask(t, "www.signed.", dns.TypeA, flags{ad: true})
			if optimistic {
				// Served while the refresh runs, then replaced by its verdict.
				if event.Source != model.SourceStale || out.AuthenticatedData {
					t.Fatalf("%v %+v", out, event)
				}
				for deadline := time.Now().Add(5 * time.Second); out.Rcode != dns.RcodeServerFailure; time.Sleep(20 * time.Millisecond) {
					if time.Now().After(deadline) {
						t.Fatal("the bogus refresh left the stale entry in place")
					}
					out, _ = f.ask(t, "www.signed.", dns.TypeA, flags{})
				}
			}
			if out.Rcode != dns.RcodeServerFailure || addresses(out) != "" {
				t.Fatal(out)
			}
		})
	}
}

func TestTransientFailureStillServesStale(t *testing.T) {
	for name, fault := range map[string]func(*dns.Msg) (*dns.Msg, error){"upstream down": down, "chain unavailable": noChain} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, model.CacheConfig{DisableOptimistic: true})
			f.ask(t, "www.signed.", dns.TypeA, flags{})
			time.Sleep(1100 * time.Millisecond)
			f.up.set(routeA, fault)
			f.up.set(routeB, fault)
			if name == "chain unavailable" {
				// Forget the keys, so that they have to be fetched again.
				c := *f.components.Load()
				anchor, _ := model.ParseTrustAnchor(f.up.tree.Anchor())
				c.Validator = dnssec.New(dnssec.Options{TrustAnchors: []*dns.DS{anchor}})
				f.SetComponents(c)
			}
			out, event := f.ask(t, "www.signed.", dns.TypeA, flags{ad: true})
			if addresses(out) != "192.0.2.10" || event.Source != model.SourceStale || out.AuthenticatedData {
				t.Fatalf("%v %+v", out, event)
			}
			if len(f.up.reported) != 0 {
				t.Fatalf("reported %v for a failed fetch", f.up.reported)
			}
		})
	}
	// Without anything cached the failure is a network error.
	f := newFixture(t, model.CacheConfig{})
	f.up.set(routeA, noChain)
	f.up.set(routeB, noChain)
	out, event := f.ask(t, "long.signed.", dns.TypeA, flags{})
	if codes := model.EDECodes(out); out.Rcode != dns.RcodeServerFailure || codes[0] != dns.ExtendedErrorCodeNetworkError ||
		event.Verdict != model.VerdictBogus {
		t.Fatalf("%v %v %+v", out, codes, event)
	}
}

func TestStaleEndsWithTheSignatures(t *testing.T) {
	f := newFixture(t, model.CacheConfig{DisableOptimistic: true})
	f.up.tree.Lifetime = 3 * time.Second
	if out, _ := f.ask(t, "www.signed.", dns.TypeA, flags{}); addresses(out) != "192.0.2.10" {
		t.Fatal(out)
	}
	time.Sleep(3100 * time.Millisecond)
	f.up.set(routeA, down)
	out, event := f.ask(t, "www.signed.", dns.TypeA, flags{})
	if out.Rcode != dns.RcodeServerFailure || event.Source != model.SourceFailed {
		t.Fatalf("served past signature expiry: %v %+v", out, event)
	}
}

func TestNegativeTrustAnchor(t *testing.T) {
	f := newFixture(t, model.CacheConfig{}, "signed")
	f.up.set(routeA, forge)
	out, event := f.ask(t, "long.signed.", dns.TypeA, flags{ad: true})
	if addresses(out) != "203.0.113.66" || out.AuthenticatedData || event.Verdict != model.VerdictInsecure {
		t.Fatalf("%v %+v", out, event)
	}
}

func TestWithoutValidatorUsesUpstreamAnswer(t *testing.T) {
	f := newFixture(t, model.CacheConfig{})
	c := *f.components.Load()
	c.Validator = nil
	f.SetComponents(c)
	f.up.set(routeA, forge)
	out, event := f.ask(t, "long.signed.", dns.TypeA, flags{ad: true})
	if addresses(out) != "203.0.113.66" || !out.AuthenticatedData || event.Verdict != "" {
		t.Fatalf("%v %+v", out, event)
	}
	if calls := f.up.seen(); len(calls) != 1 || calls[0].do {
		t.Fatalf("%+v", calls)
	}
	// A top-level DS goes to the resolver whether or not we validate.
	if _, event := f.ask(t, "com.", dns.TypeDS, flags{}); event.Source != model.SourceUpstream {
		t.Fatal(event)
	}
}

func TestSelfTestLookupIsJudgedHere(t *testing.T) {
	f := newFixture(t, model.CacheConfig{})
	f.up.set(routeA, forge)
	f.up.set(routeB, forge)
	req := request("long.signed.")
	req.BypassCache = true
	out, event := f.Handle(t.Context(), req)
	if out.Rcode != dns.RcodeServerFailure || event.Verdict != model.VerdictBogus || event.Route == nil || out.CheckingDisabled {
		t.Fatalf("%v %+v", out, event)
	}
	for _, call := range f.up.seen() {
		if !call.cd {
			t.Errorf("the resolver was left to check: %+v", call)
		}
	}
}

func TestLookupCost(t *testing.T) {
	f := newFixture(t, model.CacheConfig{})
	// Hold every chain fetch until all have been issued: a sequential walk
	// would never get past the first.
	var mu sync.Mutex
	waiting, release := 0, make(chan struct{})
	f.up.set(routeA, func(m *dns.Msg) (*dns.Msg, error) {
		if m.Question[0].Qtype == dns.TypeA {
			return m, nil
		}
		mu.Lock()
		if waiting++; waiting == 3 {
			close(release)
		}
		mu.Unlock()
		select {
		case <-release:
			return m, nil
		case <-time.After(3 * time.Second):
			return nil, errors.New("fetches were not concurrent")
		}
	})
	if out, event := f.ask(t, "long.signed.", dns.TypeA, flags{}); event.Verdict != model.VerdictSecure {
		t.Fatal(out, event.Error)
	}
	// The answer, then root DNSKEY and the DS and DNSKEY sets of signed.
	calls := f.up.seen()
	if len(calls) != 4 {
		t.Fatalf("cold lookup: %+v", calls)
	}
	for _, call := range calls {
		if call.route != routeA {
			t.Errorf("fetch left the answering route: %+v", call)
		}
	}
	f.cache.Flush()
	before := len(calls)
	f.ask(t, "long.signed.", dns.TypeA, flags{})
	if n := len(f.up.seen()) - before; n != 1 {
		t.Errorf("lookup with cached keys: %d upstream queries", n)
	}
	before = len(f.up.seen())
	f.ask(t, "long.signed.", dns.TypeA, flags{})
	if n := len(f.up.seen()) - before; n != 0 {
		t.Errorf("cached lookup: %d upstream queries", n)
	}
}

// Validation adds one round trip to a cold lookup and none to a warm one.
func TestLookupLatency(t *testing.T) {
	const delay = 100 * time.Millisecond
	f := newFixture(t, model.CacheConfig{})
	f.up.set(routeA, func(m *dns.Msg) (*dns.Msg, error) {
		time.Sleep(delay)
		return m, nil
	})
	timed := func(name string) time.Duration {
		began := time.Now()
		if _, event := f.ask(t, name, dns.TypeA, flags{}); event.Verdict != model.VerdictSecure {
			t.Fatal(event.Error)
		}
		return time.Since(began)
	}
	cold := timed("www.example.signed.")
	newName := timed("new.signed.")
	f.cache.Flush()
	warm := timed("www.example.signed.")
	cached := timed("www.example.signed.")
	t.Logf("%v per upstream exchange: cold %v, warm keys %v (a new name %v), cached answer %v", delay, cold, warm, newName, cached)
	if cold < 2*delay || cold >= 3*delay || warm >= 2*delay || newName >= 2*delay || cached >= delay {
		t.Errorf("cold %v, warm %v, new name %v, cached %v", cold, warm, newName, cached)
	}
}
