package upstream

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	dnsserver "blind-compass/internal/dns"
	"blind-compass/internal/dns/dnssec"
	"blind-compass/internal/dns/dnssec/dnssectest"
	"blind-compass/internal/model"
	"blind-compass/internal/upstream/upstreamtest"
)

// backupFixture is a fast family of two operators, whose routes share operators
// with each other, and one slow route with operators of its own.
type backupFixture struct {
	cfg               model.UpstreamConfig
	famRelays         []mockRelay
	famRes            []mockResolver
	farRelay          mockRelay
	farRes            mockResolver
	primaryQ, backupQ atomic.Int64 // lookups of test names, by resolver class
}

const (
	fixtureMaxRTT    = 100
	fixtureBackupRTT = 800
	farDelay         = 150 * time.Millisecond // each of the slow route's two hops
)

func newBackupFixture(t *testing.T, answers upstreamtest.Handler) *backupFixture {
	t.Helper()
	if answers == nil {
		answers = upstreamtest.StaticHandler
	}
	f := &backupFixture{}
	count := func(n *atomic.Int64, h upstreamtest.Handler) upstreamtest.Handler {
		return func(network string, q *dns.Msg) *dns.Msg {
			if strings.HasSuffix(q.Question[0].Name, ".lookup.") {
				n.Add(1)
			}
			return h(network, q)
		}
	}
	for _, op := range []string{"fam-a", "fam-b"} {
		f.famRelays = append(f.famRelays, startRelay(t, op))
		f.famRes = append(f.famRes, startResolver(t, op, 2, count(&f.primaryQ, answers)))
	}
	f.farRelay = startRelay(t, "far-relay")
	f.farRelay.SetFaults(upstreamtest.Faults{Delay: farDelay})
	f.farRes = startResolver(t, "far-res", 2, count(&f.backupQ, answers))
	f.farRes.SetFaults(upstreamtest.Faults{Delay: farDelay})

	f.cfg = config(append(slices.Clone(f.famRelays), f.farRelay), append(slices.Clone(f.famRes), f.farRes))
	f.cfg.MaxRTTMillis, f.cfg.BackupMaxRTTMillis = fixtureMaxRTT, fixtureBackupRTT
	f.cfg.RetryAfter = model.Duration(300 * time.Millisecond)
	return f
}

// famDown makes both family resolvers drop every query, or answer again.
func (f *backupFixture) famDown(down bool) {
	for _, r := range f.famRes {
		var faults upstreamtest.Faults
		if down {
			faults.DropEvery = 1
		}
		r.SetFaults(faults)
	}
}

type answerCounter struct {
	mu sync.Mutex
	n  map[string]int
}

func (c *answerCounter) add(reason string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.n == nil {
		c.n = map[string]int{}
	}
	c.n[reason]++
}

func (c *answerCounter) get(reason string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.n[reason]
}

func (f *backupFixture) start(t *testing.T, o Options) (*Engine, *loopDialer) {
	t.Helper()
	d := newDialer("t1", "mullvad")
	e := newEngine(t, d, o, f.cfg)
	verify(t, e, d)
	eventually(t, "the pool to settle", func() bool { return len(backupRoutes(e)) == 1 && len(primaryRoutes(e)) == 2 })
	return e, d
}

func backupRoutes(e *Engine) []model.RouteStatus {
	return slices.DeleteFunc(routesIn(e, routeActive), func(r model.RouteStatus) bool { return !r.Backup })
}

func primaryRoutes(e *Engine) []model.RouteStatus {
	return slices.DeleteFunc(routesIn(e, routeActive), func(r model.RouteStatus) bool { return r.Backup })
}

func isFar(r model.RouteInfo) bool {
	return r.RelayOperator == "far-relay" && r.ResolverOperator == "far-res"
}

func TestBackupRouteCarriesNoNormalTraffic(t *testing.T) {
	f := newBackupFixture(t, nil)
	var answers answerCounter
	e, d := f.start(t, Options{OnBackupAnswer: answers.add})

	if b := backupRoutes(e); !isFar(b[0].RouteInfo) {
		t.Fatalf("backup = %+v", b)
	}
	status := e.Status()
	if len(status.Stranded) != 0 || !status.BackupDisjoint[d.info.ID] {
		t.Fatalf("status = %+v", status)
	}
	before := f.backupQ.Load()
	for i := range 200 {
		if _, via := resolve(t, e, query(fmt.Sprintf("n%d.lookup", i), dns.TypeA)); isFar(via) {
			t.Fatalf("lookup %d left over the backup: %+v", i, via)
		}
	}
	if got := f.backupQ.Load() - before; got != 0 || f.primaryQ.Load() < 200 {
		t.Fatalf("%d lookups on the backup resolver, %d on the primaries", got, f.primaryQ.Load())
	}
	if answers.get(backupRetry)+answers.get(backupLastResort) != 0 {
		t.Fatalf("counted %v", answers.n)
	}

	// A retry that avoids a family route has only the backup to go to.
	_, via := resolve(t, e, query("first.lookup", dns.TypeA))
	_, retry, err := e.ResolveExcluding(t.Context(), query("retry.lookup", dns.TypeA), via)
	if err != nil || !isFar(retry) {
		t.Fatalf("retry = %+v, %v", retry, err)
	}
	if answers.get(backupRetry) != 1 {
		t.Fatalf("counted %v", answers.n)
	}
}

func TestBackupRouteAnswersWhenEveryPrimaryFails(t *testing.T) {
	f := newBackupFixture(t, nil)
	var answers answerCounter
	var reported atomic.Int64
	e, d := f.start(t, Options{OnBackupAnswer: answers.add, OnTunnelFailure: func(string) { reported.Add(1) },
		MaintainInterval: 20 * time.Millisecond, QuarantineFor: 200 * time.Millisecond})

	f.famDown(true)
	// Before and after the primaries are quarantined.
	for i := range 6 {
		ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
		_, via, err := e.Resolve(ctx, query(fmt.Sprintf("down%d.lookup", i), dns.TypeA))
		cancel()
		if err != nil || via.ResolverOperator != "far-res" {
			t.Fatalf("lookup %d: %+v, %v", i, via, err)
		}
	}
	if answers.get(backupLastResort) != 6 {
		t.Fatalf("counted %v", answers.n)
	}
	eventually(t, "the primaries to leave the pool", func() bool { return len(primaryRoutes(e)) == 0 })
	if report, ok := e.Status().Stranded[d.info.ID]; !ok || !report.BackupOnly || report.Fault != model.FaultInsufficientDisjointRoutes {
		t.Fatalf("a tunnel with no primary must say it serves from a backup: %+v", e.Status())
	}
	eventually(t, "the tunnel to be reported for rotation", func() bool { return reported.Load() == 1 })
	// An unrelated change of configuration does not take the backup away.
	c := f.cfg
	c.ExcludeOperators = []string{"nobody"}
	if err := e.Configure(c); err != nil {
		t.Fatal(err)
	}
	// Prewarming never uses it; the daemon's own lookups do, as a client's would.
	if _, _, err := e.Resolve(model.WithPrimaryRoutes(t.Context()), query("warm.lookup", dns.TypeA)); !errors.Is(err, model.ErrNoRoute) {
		t.Fatalf("prewarming over a backup: %v", err)
	}
	self := dnsserver.SelfResolver{Upstream: e, Validator: func() *dnssec.Validator { return nil }}
	if _, via, err := self.Resolve(t.Context(), query("own.lookup", dns.TypeA)); err != nil || via.ResolverOperator != "far-res" {
		t.Fatalf("own lookup as a last resort: %+v, %v", via, err)
	}

	// A replacement exit with no primary either is stranded like any other: it
	// does not serve, and is not reported, so nothing rotates it in a circle.
	other := newDialer("t2", "mullvad")
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	_ = e.VerifyTunnel(ctx, other) // as the pool does, with a deadline
	if r, _ := e.RouteReport("t2"); r.Fault == "" || r.BackupOnly {
		t.Fatalf("replacement report = %+v", r)
	}
	time.Sleep(200 * time.Millisecond) // several maintenance rounds
	if n := reported.Load(); n != 1 {
		t.Fatalf("%d failure reports, want one an episode", n)
	}
	e.ForgetTunnel("t2")
	if _, via := resolve(t, e, query("still.lookup", dns.TypeA)); via.ResolverOperator != "far-res" {
		t.Fatalf("via %+v", via)
	}

	f.famDown(false)
	if n := reported.Load(); n != 1 {
		t.Fatalf("%d failure reports", n)
	}
	eventually(t, "the primaries to return", func() bool { return len(e.Status().Stranded) == 0 })
	for i := range 20 {
		if _, via := resolve(t, e, query(fmt.Sprintf("up%d.lookup", i), dns.TypeA)); isFar(via) {
			t.Fatalf("still on the backup: %+v", via)
		}
	}
}

func TestBogusPrimaryIsRetriedOnTheBackup(t *testing.T) {
	tree := dnssectest.New()
	tree.Add("www.signed. 300 IN A 192.0.2.10", "other.signed. 300 IN A 192.0.2.11")
	anchor, err := model.ParseTrustAnchor(tree.Anchor())
	if err != nil {
		t.Fatal(err)
	}
	signed := tree.Handler(upstreamtest.StaticHandler)
	var forgeBackup atomic.Bool
	forge := func(h upstreamtest.Handler, when func() bool) upstreamtest.Handler {
		return func(network string, q *dns.Msg) *dns.Msg {
			m := h(network, q)
			if strings.HasSuffix(q.Question[0].Name, ".signed.") && q.Question[0].Qtype == dns.TypeA && when() && len(m.Answer) > 0 {
				m.Answer[0].(*dns.A).A = net.IPv4(203, 0, 113, 66)
			}
			return m
		}
	}
	// Both family resolvers lie; the far one is honest until told otherwise.
	rel := []mockRelay{startRelay(t, "fam-a"), startRelay(t, "fam-b"), startRelay(t, "far-relay")}
	rel[2].SetFaults(upstreamtest.Faults{Delay: farDelay})
	always := func() bool { return true }
	res := []mockResolver{
		startResolver(t, "fam-a", 2, forge(signed, always)),
		startResolver(t, "fam-b", 2, forge(signed, always)),
		startResolver(t, "far-res", 2, forge(signed, forgeBackup.Load)),
	}
	res[2].SetFaults(upstreamtest.Faults{Delay: farDelay})
	c := config(rel, res)
	c.MaxRTTMillis, c.BackupMaxRTTMillis = fixtureMaxRTT, fixtureBackupRTT

	var answers answerCounter
	d := newDialer("t1", "mullvad")
	e := newEngine(t, d, Options{OnBackupAnswer: answers.add, MaintainInterval: time.Hour}, c)
	verify(t, e, d)
	eventually(t, "the pool to settle", func() bool { return idle(e) && len(backupRoutes(e)) == 1 })

	ask := func(name string) (*dns.Msg, model.QueryEvent) {
		p := dnsserver.NewPipeline(dnsserver.Components{
			Classifier: oneView{}, Upstream: e,
			Validator: dnssec.New(dnssec.Options{TrustAnchors: []*dns.DS{anchor}}),
		})
		msg := new(dns.Msg).SetQuestion(name, dns.TypeA)
		msg.AuthenticatedData = true
		msg.SetEdns0(1232, false)
		out, event := p.Handle(t.Context(), model.QueryRequest{Msg: msg, Listener: "lan-dns", Transport: "udp"})
		return out, event
	}

	out, event := ask("www.signed.")
	if event.Verdict != model.VerdictSecure || !out.AuthenticatedData || len(out.Answer) != 1 ||
		out.Answer[0].(*dns.A).A.String() != "192.0.2.10" || event.Route == nil || !isFar(*event.Route) {
		t.Fatalf("%v %+v", out, event)
	}
	e.mu.Lock()
	lies := len(e.lies["relay-fam-a|res-fam-b"]) + len(e.lies["relay-fam-b|res-fam-a"])
	e.mu.Unlock()
	if lies != 1 || answers.get(backupRetry) != 1 {
		t.Fatalf("%d reports against primaries, counted %v", lies, answers.n)
	}

	// The daemon's own lookups are retried and report the liar the same way.
	validator := dnssec.New(dnssec.Options{TrustAnchors: []*dns.DS{anchor}})
	self := dnsserver.SelfResolver{Upstream: e, Validator: func() *dnssec.Validator { return validator }}
	lied := func() int {
		e.mu.Lock()
		defer e.mu.Unlock()
		return len(e.lies["relay-fam-a|res-fam-b"]) + len(e.lies["relay-fam-b|res-fam-a"])
	}
	own := new(dns.Msg).SetQuestion("www.signed.", dns.TypeA)
	msg, via, err := self.Resolve(t.Context(), own)
	if err != nil || len(msg.Answer) != 1 || msg.Answer[0].(*dns.A).A.String() != "192.0.2.10" || !isFar(via) || lied() != 2 {
		t.Fatalf("own lookup: %v via %+v, %v, %d reports", msg, via, err, lied())
	}

	forgeBackup.Store(true)
	out, event = ask("other.signed.")
	if out.Rcode != dns.RcodeServerFailure || event.Verdict != model.VerdictBogus ||
		!slices.Contains(model.EDECodes(out), dns.ExtendedErrorCodeDNSBogus) {
		t.Fatalf("both forged: %v %+v", out, event)
	}
}

func TestBackupRouteChangesClassOnReprobe(t *testing.T) {
	f := newBackupFixture(t, nil)
	e, d := f.start(t, Options{MaintainInterval: time.Hour})
	rebenchmark := func() {
		t.Helper()
		if err := e.Rebenchmark(t.Context()); err != nil {
			t.Fatal(err)
		}
		eventually(t, "the fill to end", func() bool { return idle(e) })
	}

	// Within the limit again, the slow route is a primary.
	f.farRelay.SetFaults(upstreamtest.Faults{})
	f.farRes.SetFaults(upstreamtest.Faults{})
	rebenchmark()
	if p, b := primaryRoutes(e), backupRoutes(e); len(b) != 0 || !slices.ContainsFunc(p, func(r model.RouteStatus) bool { return isFar(r.RouteInfo) }) {
		t.Fatalf("primaries %+v, backups %+v", p, b)
	}
	// Slowed past it, a backup rather than quarantined.
	f.farRelay.SetFaults(upstreamtest.Faults{Delay: farDelay})
	f.farRes.SetFaults(upstreamtest.Faults{Delay: farDelay})
	rebenchmark()
	if b := backupRoutes(e); len(b) != 1 || !isFar(b[0].RouteInfo) {
		t.Fatalf("backups %+v, quarantined %v", b, reasons(e))
	}

	// With every primary slow the tunnel stops serving and says it is latency.
	for _, r := range f.famRes {
		r.SetFaults(upstreamtest.Faults{Delay: 2 * farDelay})
	}
	rebenchmark()
	if p := primaryRoutes(e); len(p) != 0 {
		t.Fatalf("primaries %+v", p)
	}
	report := e.Status().Stranded[d.info.ID]
	if report.Fault != model.FaultInsufficientDisjointRoutes || report.Admitted != 0 || report.TooSlow == 0 || report.BestMillis <= report.LimitMillis {
		t.Fatalf("report = %+v", report)
	}
	if _, _, err := e.Resolve(t.Context(), query("slow.lookup", dns.TypeA)); !errors.Is(err, model.ErrNoRoute) {
		t.Fatalf("served without a primary: %v", err)
	}

	// A higher limit makes them primaries without another probe.
	c := f.cfg
	c.MaxRTTMillis = fixtureBackupRTT
	if err := e.Configure(c); err != nil {
		t.Fatal(err)
	}
	if b := backupRoutes(e); len(b) != 0 {
		t.Fatalf("backups after raising the limit: %+v", b)
	}
}

func TestBackupRouteIsQuarantinedAndProbedLikeAnyOther(t *testing.T) {
	f := newBackupFixture(t, nil)
	e, d := f.start(t, Options{MaintainInterval: 10 * time.Millisecond, BackupProbeInterval: 50 * time.Millisecond})

	// A backup that dies without traffic is found by its own probes.
	f.farRes.SetFaults(upstreamtest.Faults{DropEvery: 1})
	eventually(t, "the dead backup to be quarantined", func() bool {
		return len(backupRoutes(e)) == 0 && strings.Contains(reasons(e), "loss")
	})
	eventually(t, "the tunnel to stop serving", func() bool { return len(e.Status().Stranded) == 1 })

	f.farRes.SetFaults(upstreamtest.Faults{Delay: farDelay})
	e.mu.Lock()
	clear(e.tunnels[d.info.ID].bad)
	e.mu.Unlock()
	eventually(t, "a new backup", func() bool { return len(backupRoutes(e)) == 1 && len(e.Status().Stranded) == 0 })

	b := backupRoutes(e)[0].RouteInfo
	for range maxLies {
		e.ReportValidationFailure(b)
	}
	if len(backupRoutes(e)) != 0 || !strings.Contains(reasons(e), bogusQuarantineReason) {
		t.Fatalf("backups %+v, quarantined %q", backupRoutes(e), reasons(e))
	}
	// It was the only other way, so the tunnel no longer serves.
	via := primaryRoutes(e)[0].RouteInfo
	if _, _, err := e.ResolveExcluding(t.Context(), query("b.lookup", dns.TypeA), via); !errors.Is(err, model.ErrNoDisjointRoute) {
		t.Fatalf("retried on a quarantined backup: %v", err)
	}
}

// An ODoH backup cannot be used until two exits have fetched its target's key.
// Until then the tunnel does not serve, and says why.
func TestODoHOnlyBackupWaitsForKeyTrust(t *testing.T) {
	w := newODoHWorldServing(t, func(network string, q *dns.Msg) *dns.Msg {
		time.Sleep(200 * time.Millisecond)
		return upstreamtest.StaticHandler(network, q)
	}, nil)
	// One DNSCrypt route, and the ODoH route as the only other operators.
	c := w.cfg
	c.Relays, c.Resolvers = c.Relays[:2], c.Resolvers[:2]
	c.MaxRTTMillis, c.BackupMaxRTTMillis = 150, 2000

	o := Options{RootCAs: w.ca.Pool(),
		ODoHConfigs: func(context.Context, string) ([]byte, error) { return w.target.Configs(), nil }}
	advance := odohTestClock(&o)
	first, second := odohExitDialer("first", 51), odohExitDialer("second", 52)
	e := newEngine(t, first, o, c)

	verify(t, e, first)
	eventually(t, "the fill to end", func() bool { return idle(e) })
	report, _ := e.RouteReport("first")
	if report.Fault != model.FaultInsufficientDisjointRoutes || report.Admitted != 1 {
		t.Fatalf("report = %+v", report)
	}
	if s := odohStatus(e, "first"); !strings.Contains(s, "waiting:") {
		t.Fatalf("key status = %q", s)
	}
	if _, _, err := e.Resolve(t.Context(), query("early.test", dns.TypeA)); !errors.Is(err, model.ErrNoRoute) {
		t.Fatalf("served without a route to retry on: %v", err)
	}

	advance(2 * time.Minute)
	verify(t, e, second)
	eventually(t, "the ODoH backup", func() bool {
		return slices.ContainsFunc(backupRoutes(e), func(r model.RouteStatus) bool { return r.TunnelID == "second" && r.Protocol == protoODoH })
	})
	if _, ok := e.Status().Stranded["second"]; ok {
		t.Fatalf("status = %+v", e.Status().Stranded)
	}
}

// With validation off a resolver's SERVFAIL or refusal is still asked about
// elsewhere, and a backup still stands in for silent primaries. The same holds
// for the daemon's own lookups, hop names included.
func TestBackupRouteWithValidationOff(t *testing.T) {
	var rcode atomic.Int64
	broken := func(n string, q *dns.Msg) *dns.Msg {
		r := upstreamtest.StaticHandler(n, q)
		if strings.HasSuffix(q.Question[0].Name, ".lookup.") && rcode.Load() != 0 {
			r.Rcode, r.Answer = int(rcode.Load()), nil
		}
		return r
	}
	f := newBackupFixture(t, nil)
	// Only the family's resolvers break; the far one stays well.
	for i, op := range []string{"fam-a", "fam-b"} {
		f.famRes[i] = startResolver(t, op, 2, broken)
		f.cfg.Resolvers[i] = f.famRes[i].hop
	}
	var answers answerCounter
	e, d := f.start(t, Options{OnBackupAnswer: answers.add, MaintainInterval: time.Hour})

	p := dnsserver.NewPipeline(dnsserver.Components{Classifier: oneView{}, Upstream: e})
	self := dnsserver.SelfResolver{Upstream: e, Validator: func() *dnssec.Validator { return nil }}
	check := func(name string) {
		t.Helper()
		out, event := p.Handle(t.Context(), model.QueryRequest{Msg: query(name, dns.TypeA), Listener: "lan-dns", Transport: "udp"})
		if out.Rcode != dns.RcodeSuccess || len(out.Answer) != 1 || event.Route == nil || !isFar(*event.Route) {
			t.Fatalf("client: %v %+v", out, event)
		}
		msg, via, err := self.Resolve(t.Context(), query("own-"+name, dns.TypeA))
		if err != nil || msg.Rcode != dns.RcodeSuccess || !isFar(via) {
			t.Fatalf("own lookup: %v via %+v, %v", msg, via, err)
		}
	}
	for _, code := range []int{dns.RcodeServerFailure, dns.RcodeRefused} {
		rcode.Store(int64(code))
		check(dns.RcodeToString[code] + ".lookup")
	}
	if answers.get(backupRetry) != 4 {
		t.Fatalf("counted %v", answers.n)
	}

	e.mu.Lock()
	tun := e.tunnels[d.info.ID]
	e.mu.Unlock()
	rcode.Store(dns.RcodeServerFailure)
	if addrs, err := e.lookup(t.Context(), tun, d, "hop.lookup"); err != nil || len(addrs) == 0 {
		t.Fatalf("hop name retried on the backup: %v, %v", addrs, err)
	}

	rcode.Store(0)
	f.famDown(true)
	check("dead.lookup")
	if answers.get(backupLastResort) != 2 {
		t.Fatalf("counted %v", answers.n)
	}
}

// A primary that answers within retry_after is never doubled onto a backup.
func TestSlowPrimaryWithinRetryAfterAsksNoBackup(t *testing.T) {
	f := newBackupFixture(t, nil)
	f.cfg.RetryAfter = model.Duration(1200 * time.Millisecond)
	e, _ := f.start(t, Options{MaintainInterval: time.Hour})
	for _, r := range f.famRes {
		r.SetFaults(upstreamtest.Faults{Delay: 500 * time.Millisecond})
	}
	before := f.backupQ.Load()
	for i := range 3 {
		if _, via := resolve(t, e, query(fmt.Sprintf("slow%d.lookup", i), dns.TypeA)); isFar(via) {
			t.Fatalf("via %+v", via)
		}
	}
	if n := f.backupQ.Load() - before; n != 0 {
		t.Fatalf("%d queries on the backup", n)
	}
}

// With default settings, a lookup whose primaries have gone silent is answered
// by a backup after two hedge steps of retry_after. After a few of those,
// lookups go to the backup at once, and each primary leaves on its own failures.
func TestSilentPrimariesAnswerTimes(t *testing.T) {
	c, resolvers := productionTopology(t)
	d := newDialer("t1", "mullvad")
	var reported atomic.Int64
	e := newEngine(t, d, Options{MaintainInterval: time.Hour, AdmitTimeout: 5 * time.Second,
		OnTunnelFailure: func(string) { reported.Add(1) }}, c)
	verify(t, e, d)
	// A loaded host may class fewer than a full pool as primaries.
	eventually(t, "the pool to settle", func() bool { return len(primaryRoutes(e)) >= 2 && len(backupRoutes(e)) > 0 && idle(e) })
	var fastest, slowest float64
	for _, r := range backupRoutes(e) {
		if fastest == 0 || r.RTTMillis < fastest {
			fastest = r.RTTMillis
		}
		slowest = max(slowest, r.RTTMillis)
	}
	for _, op := range []string{"dnscry.pt", "cryptostorm"} {
		resolvers[op].SetFaults(upstreamtest.Faults{DropEvery: 1})
	}

	ask := func(name string) time.Duration {
		t.Helper()
		began := time.Now()
		_, via := resolve(t, e, query(name, dns.TypeA))
		took := time.Since(began)
		if topologyFamily(via.ResolverOperator) {
			t.Fatalf("answered by a silent resolver: %+v", via)
		}
		return took
	}
	var worst time.Duration
	for i := range maxConsecutiveFailures {
		worst = max(worst, ask(fmt.Sprintf("silent%d.test", i)))
	}
	known := ask("known.test")
	t.Logf("backup round trips %.0f-%.0f ms; worst lookup while unknown %v, once dead %v",
		fastest, slowest, worst.Round(time.Millisecond), known.Round(time.Millisecond))
	// Two steps of 1.2 s and the backup's round trip, with room for a busy host.
	if limit := 3400*time.Millisecond + time.Duration(fastest)*time.Millisecond; worst > limit {
		t.Errorf("worst %v, want under %v", worst, limit)
	}
	if known > 1500*time.Millisecond {
		t.Errorf("still waiting for dead primaries: %v", known)
	}
	for i := 0; len(primaryRoutes(e)) > 0 && i < 40; i++ {
		if took := ask(fmt.Sprintf("after%d.test", i)); took > 1500*time.Millisecond {
			t.Errorf("waited for dead primaries again: %v", took)
		}
		time.Sleep(200 * time.Millisecond)
	}
	if n := len(primaryRoutes(e)); n != 0 {
		t.Errorf("%d primaries left", n)
	}
	eventually(t, "the report", func() bool { return reported.Load() == 1 })
}

// A tunnel reported while its backup answered is reported once more if that
// goes too, since it then has nothing to answer with.
func TestBackupOnlyTunnelThatLosesItsBackupIsReportedAgain(t *testing.T) {
	f := newBackupFixture(t, nil)
	var reported atomic.Int64
	e, _ := f.start(t, Options{OnTunnelFailure: func(string) { reported.Add(1) },
		MaintainInterval: 20 * time.Millisecond, BackupProbeInterval: 50 * time.Millisecond})
	f.famDown(true)
	for i := range maxConsecutiveFailures {
		resolve(t, e, query(fmt.Sprintf("down%d.lookup", i), dns.TypeA))
	}
	eventually(t, "the first report", func() bool { return reported.Load() == 1 })
	f.farRes.SetFaults(upstreamtest.Faults{DropEvery: 1})
	eventually(t, "the second report", func() bool { return reported.Load() == 2 })
}
