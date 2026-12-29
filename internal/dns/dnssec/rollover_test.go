package dnssec

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// unknownTag alters the address in m and claims a key nobody has signed it.
func unknownTag(m *dns.Msg) {
	for _, r := range m.Answer {
		switch r := r.(type) {
		case *dns.A:
			r.A = []byte{203, 0, 113, 99}
		case *dns.RRSIG:
			r.KeyTag++
		}
	}
}

// denyKeys is a fetch that answers DNSKEY queries with rcode.
func denyKeys(srv *server, rcode int) FetchFunc {
	return func(ctx context.Context, name string, qtype uint16) (*dns.Msg, error) {
		m, err := srv.fetch(ctx, name, qtype)
		if qtype == dns.TypeDNSKEY {
			m.Rcode, m.Answer, m.Ns = rcode, nil, nil
		}
		return m, err
	}
}

type rolloverFixture struct {
	tr  *testTree
	v   *Validator
	now time.Time
}

// warmRollover returns a validator holding the chain down to zone.test.
func warmRollover(t *testing.T) *rolloverFixture {
	t.Helper()
	f := &rolloverFixture{tr: newTree(t, treeConfig{}), now: testNow}
	o := f.tr.options()
	o.Now = func() time.Time { return f.now }
	f.v = New(o)
	f.honest(t, "www.zone.test.", f.tr.server().fetch)
	return f
}

func (f *rolloverFixture) honest(t *testing.T, name string, fetch FetchFunc) {
	t.Helper()
	m := f.tr.query(name, dns.TypeA)
	if got := f.v.Validate(t.Context(), m.Question[0], m, fetch); got.Status != Secure {
		t.Fatalf("%s: %v %s", name, got.Status, got.Reason)
	}
}

func (f *rolloverFixture) forged(ctx context.Context, fetch FetchFunc) Result {
	m := f.tr.query("www.zone.test.", dns.TypeA)
	unknownTag(m)
	return f.v.Validate(ctx, m.Question[0], m, fetch)
}

func keyMissing(t *testing.T, got Result) {
	t.Helper()
	if got.Status != Bogus || got.Transient || got.EDE != dns.ExtendedErrorCodeDNSKEYMissing {
		t.Errorf("%v transient=%v ede=%d %s", got.Status, got.Transient, got.EDE, got.Reason)
	}
}

func TestFailedKeyRefetchKeepsKeysAndVerdict(t *testing.T) {
	for name, fault := range map[string]func(*testing.T, *server) FetchFunc{
		"REFUSED":  func(_ *testing.T, s *server) FetchFunc { return denyKeys(s, dns.RcodeRefused) },
		"SERVFAIL": func(_ *testing.T, s *server) FetchFunc { return denyKeys(s, dns.RcodeServerFailure) },
		"empty":    func(_ *testing.T, s *server) FetchFunc { return denyKeys(s, dns.RcodeSuccess) },
		"no reply": func(_ *testing.T, s *server) FetchFunc {
			return func(context.Context, string, uint16) (*dns.Msg, error) { return nil, errors.New("down") }
		},
		"keys that do not match the DS": func(t *testing.T, s *server) FetchFunc {
			other := newTree(t, treeConfig{}).server()
			return other.fetch
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := warmRollover(t)
			keyMissing(t, f.forged(t.Context(), fault(t, f.tr.server())))
			srv := f.tr.server()
			f.honest(t, "www.zone.test.", srv.fetch)
			if srv.callsTo("zone.test. DNSKEY") != 0 {
				t.Errorf("the cached keys were evicted: %v", srv.calls)
			}
		})
	}
}

// The signer claimed is the root: its prewarmed keys must stay.
func TestForgedRootSignerCannotEvictRootKeys(t *testing.T) {
	f := warmRollover(t)
	m := f.tr.query("www.zone.test.", dns.TypeA)
	unknownTag(m)
	m.Answer[1].(*dns.RRSIG).SignerName = "."
	got := f.v.Validate(t.Context(), m.Question[0], m, denyKeys(f.tr.server(), dns.RcodeRefused))
	if got.Status != Bogus || got.Transient {
		t.Errorf("%v transient=%v %s", got.Status, got.Transient, got.Reason)
	}
	if f.v.cache.get(cacheKey{".", dns.TypeDNSKEY}, f.now) == nil {
		t.Error("root keys evicted")
	}
}

func TestKeyRefetchHasAFloorPerSource(t *testing.T) {
	f := warmRollover(t)
	srv := f.tr.server()
	hostile := denyKeys(srv, dns.RcodeRefused)
	ask := func(source string, want int) {
		t.Helper()
		keyMissing(t, f.forged(WithSource(t.Context(), source), hostile))
		if n := srv.callsTo("zone.test. DNSKEY"); n != want {
			t.Errorf("%s at %v: %d DNSKEY fetches, want %d", source, f.now.Sub(testNow), n, want)
		}
	}
	ask("a", 1)
	ask("a", 1)
	f.now = f.now.Add(minRefetchInterval - time.Second)
	ask("a", 1)
	// Another route is not held back by this one.
	ask("b", 2)
	f.now = f.now.Add(2 * time.Second)
	ask("a", 3)
}

// Each RRset naming an unknown key must not cost a fetch of its own.
func TestOneKeyRefetchPerValidation(t *testing.T) {
	f := warmRollover(t)
	srv := f.tr.server()
	m := f.tr.query("nx.zone.test.", dns.TypeA)
	sigs := 0
	for _, r := range m.Ns {
		if sig, ok := r.(*dns.RRSIG); ok && sig.TypeCovered == dns.TypeNSEC {
			sig.KeyTag++
			sigs++
		}
	}
	if sigs < 2 {
		t.Fatalf("%d NSEC signatures", sigs)
	}
	got := f.v.Validate(t.Context(), m.Question[0], m, denyKeys(srv, dns.RcodeRefused))
	keyMissing(t, got)
	if n := srv.callsTo("zone.test. DNSKEY"); n != 1 {
		t.Errorf("%d DNSKEY fetches", n)
	}
}

// A validation that read the old keys, then is held back because another one
// has just fetched the new ones, uses those.
func TestHeldBackRefetchUsesTheCurrentKeys(t *testing.T) {
	f := warmRollover(t)
	z := f.tr.zones["zone.test."]
	srv := f.tr.server()
	s := f.v.newSession(t.Context(), srv.fetch)
	defer s.cancel()
	old, fail := s.walk("zone.test.")
	if fail != nil || !old.cached {
		t.Fatal(old, fail)
	}
	// The zone adds a ZSK under an unchanged DS.
	zsk, priv := newKey(t, "zone.test.", dns.ECDSAP256SHA256)
	publishKey(f.tr, []dns.RR{z.key, zsk}, dsOf(z.key, dns.SHA256))
	set := []dns.RR{rr(t, "www.zone.test. 300 IN A 192.0.2.1")}
	m := new(dns.Msg).SetQuestion("www.zone.test.", dns.TypeA)
	m.Response = true
	m.Answer = append(set, signWith(t, z, zsk, priv, set))
	if got := f.v.Validate(t.Context(), m.Question[0], m, srv.fetch); got.Status != Secure {
		t.Fatalf("rollover: %v %s", got.Status, got.Reason)
	}
	if _, fail := s.verifyIn(group(m.Answer)[0], old); fail != nil {
		t.Errorf("held back: %s", fail.reason)
	}
	if n := srv.callsTo("zone.test. DNSKEY"); n != 1 {
		t.Errorf("%d DNSKEY fetches", n)
	}
}

// Unsigned-looking doubt must not hide a signature that failed: here the DS
// walk to the name fails after the signer's keys rejected the data.
func TestFailedWalkDoesNotHideAFailedSignature(t *testing.T) {
	f := warmRollover(t)
	srv := f.tr.server()
	refused := func(ctx context.Context, name string, qtype uint16) (*dns.Msg, error) {
		m, err := srv.fetch(ctx, name, qtype)
		m.Rcode, m.Answer, m.Ns = dns.RcodeRefused, nil, nil
		return m, err
	}
	keyMissing(t, f.forged(t.Context(), refused))
}

// An RRset that cannot be checked, listed first, must not hide a forged one.
func TestUnfetchableSetDoesNotHideAFailedOne(t *testing.T) {
	f := warmRollover(t)
	m := f.tr.query("cross.zone.test.", dns.TypeA)
	var cname, rest []dns.RR
	for _, r := range m.Answer {
		if r.Header().Name == "cross.zone.test." {
			if sig, ok := r.(*dns.RRSIG); ok {
				corrupt(sig)
			}
			cname = append(cname, r)
		} else {
			rest = append(rest, r)
		}
	}
	m.Answer = append(rest, cname...)
	got := f.v.Validate(t.Context(), m.Question[0], m, denyKeys(f.tr.server(), dns.RcodeRefused))
	if got.Status != Bogus || got.Transient || got.EDE != dns.ExtendedErrorCodeDNSBogus {
		t.Errorf("%v transient=%v ede=%d %s", got.Status, got.Transient, got.EDE, got.Reason)
	}
}

// Filling the table of refetch times must not let a route refetch early.
func TestRefetchTimesSurviveAFullTable(t *testing.T) {
	var r refetches
	now := testNow
	key := func(i int) flightKey {
		return flightKey{"route", cacheKey{fmt.Sprintf("z%d.test.", i), dns.TypeDNSKEY}}
	}
	const limit = 4
	for i := range limit {
		r.done(key(i), now.Add(time.Duration(i)*time.Second), limit)
	}
	at := now.Add(limit * time.Second)
	r.done(key(limit), at, limit)
	if r.recent(key(0), at) {
		t.Error("the oldest entry was kept in a full table")
	}
	for i := 1; i <= limit; i++ {
		if !r.recent(key(i), at) {
			t.Errorf("entry %d was forgotten before its interval passed", i)
		}
	}
}
