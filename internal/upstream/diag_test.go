package upstream

import (
	"errors"
	"math"
	"slices"
	"testing"
	"time"

	"github.com/miekg/dns"

	"blind-compass/internal/model"
	"blind-compass/internal/upstream/upstreamtest"
)

func TestRouteLatencyBudget(t *testing.T) {
	for _, tc := range []struct{ max, backup, wantMax, wantBackup int }{
		{0, 0, 90, 600}, {75, 0, 75, 600}, {120, 300, 120, 300}, {90, 90, 90, 90},
		{900, 0, 900, 900}, // a limit stored above the default still loads
	} {
		set, err := parseSettings(model.UpstreamConfig{MaxRTTMillis: tc.max, BackupMaxRTTMillis: tc.backup})
		if err != nil {
			t.Fatal(err)
		}
		primary := time.Duration(tc.wantMax) * time.Millisecond
		limit := time.Duration(tc.wantBackup) * time.Millisecond
		if set.isBackup(&route{rtt: primary}) || !set.isBackup(&route{rtt: primary + time.Microsecond}) {
			t.Errorf("max %d ms: want an inclusive primary limit %s", tc.max, primary)
		}
		if !set.qualifies(&route{rtt: limit, dnssec: true}) || set.qualifies(&route{rtt: limit + time.Microsecond, dnssec: true}) {
			t.Errorf("backup %d ms: want an inclusive limit %s", tc.backup, limit)
		}
	}
	if _, err := parseSettings(model.UpstreamConfig{MaxRTTMillis: 100, BackupMaxRTTMillis: 99}); err == nil {
		t.Error("accepted a backup limit below the latency limit")
	}
}

func TestSlowRouteEvent(t *testing.T) {
	var event model.Event
	tun := &tunnel{info: model.TunnelInfo{ID: "test"}, bad: map[string]quarantine{}, relayRTT: map[string]time.Duration{}}
	e := &Engine{opts: Options{Event: func(v model.Event) { event = v }}, tunnels: map[string]*tunnel{"test": tun}}
	e.set.maxRTT, e.set.backupRTT = 90*time.Millisecond, 90*time.Millisecond
	r := &route{relay: &server{name: "relay"}, resolver: &server{name: "resolver"}, rtt: 152*time.Millisecond + 500*time.Microsecond, dnssec: true}
	e.verdictLocked(tun, r, nil, true)
	if event.Code != "slow" || event.Subject != "relay → resolver" || event.Message != "relay → resolver took 153 ms (median), over the 90 ms limit." {
		t.Fatalf("missing measured route latency: %+v", event)
	}
	r.dnssec = false
	e.verdictLocked(tun, r, nil, true)
	if report := e.reportRoutesLocked(tun); report.BestMillis != 0 || report.NoDNSSEC != 1 || report.TooSlow != 0 {
		t.Fatalf("a higher latency limit would not fix a DNSSEC failure: %+v", report)
	}
}

func TestRouteReport(t *testing.T) {
	for _, tc := range []struct {
		name    string
		faults  upstreamtest.Faults
		exclude []string
		want    model.RouteReport
	}{
		{"slow", upstreamtest.Faults{Delay: 120 * time.Millisecond}, nil, model.RouteReport{Eligible: 1, Tested: 1, TooSlow: 1}},
		{"lossy", upstreamtest.Faults{DropEvery: 4}, nil, model.RouteReport{Eligible: 1, Tested: 1, Lossy: 1}},
		{"none eligible", upstreamtest.Faults{}, []string{"beta"}, model.RouteReport{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			relay, res := startRelay(t, "alpha"), startResolver(t, "beta", 2, nil)
			res.SetFaults(tc.faults)
			c := config([]mockRelay{relay}, []mockResolver{res})
			c.MaxRTTMillis, c.RetryAfter, c.ExcludeOperators = 80, model.Duration(350*time.Millisecond), tc.exclude
			c.BackupMaxRTTMillis = 80
			d := newDialer("t1", "mullvad")
			e := newEngine(t, d, Options{}, c)
			if _, ok := e.RouteReport("t1"); ok {
				t.Fatal("reported on an unseen tunnel")
			}
			if err := e.VerifyTunnel(t.Context(), d); !errors.Is(err, model.ErrNoRoute) {
				t.Fatalf("verification error = %v", err)
			}
			got, ok := e.RouteReport("t1")
			if (tc.want.TooSlow > 0) != (got.BestMillis > 0) || got.TooSlow != 0 && got.BestMillis <= got.LimitMillis {
				t.Fatalf("unexpected measured median: %+v", got)
			}
			got.BestMillis, tc.want.LimitMillis = 0, 80
			tc.want.Fault = model.FaultInsufficientDisjointRoutes
			if !ok || got != tc.want {
				t.Fatalf("report = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestRouteHistorySurvivesQuarantineAndReprobe(t *testing.T) {
	relay, res := startRelay(t, "alpha"), startResolver(t, "beta", 2, nil)
	d := newDialer("t1", "mullvad")
	c := pairedFixture(config([]mockRelay{relay}, []mockResolver{res}))
	// Every pairing is kept, so the quarantined one is certain to be tried again.
	c.PoolSize = 4
	e := newEngine(t, d, Options{}, c)
	verify(t, e, d)
	eventually(t, "a full pool", func() bool { return idle(e) && len(liveRoutes(e, "t1")) == 4 })

	q := query("history.example", dns.TypeA)
	_, used := resolve(t, e, q)
	e.mu.Lock()
	tun := e.tunnels["t1"]
	var old *route
	for _, r := range tun.routes {
		if r.relayName() == used.Relay && r.resolver.name == used.Resolver {
			old = r
			break
		}
	}
	e.mu.Unlock()
	if old == nil {
		t.Fatal("could not find the route carrying the lookup")
	}
	for range maxConsecutiveFailures {
		e.record(tun, old, 0, errors.New("failed lookup"))
	}
	if got := routesIn(e, routeQuarantined); len(got) != 1 {
		t.Fatalf("quarantined routes = %+v", got)
	}
	if err := e.Rebenchmark(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := liveRoutes(e, "t1"); len(got) != 4 || slices.Contains(got, old) {
		t.Fatal("route was not re-admitted with a new instance")
	}
	if err := e.Rebenchmark(t.Context()); err != nil {
		t.Fatal(err)
	}
	var replacement *route
	for _, r := range liveRoutes(e, "t1") {
		if r.key() == old.key() {
			replacement = r
		}
	}
	if replacement == nil {
		t.Fatal("missing refreshed route")
	}
	e.record(tun, replacement, time.Millisecond, nil)
	got := e.RouteHistory()
	if len(got) != 1 {
		t.Fatalf("history = %+v", got)
	}
	var queries, failures int
	for _, p := range got[0].Points {
		queries, failures = queries+p.Queries, failures+p.Failures
	}
	if queries != 5 || failures != 3 {
		t.Fatalf("history did not survive: %+v", got)
	}
	e.mu.Lock()
	for _, h := range tun.history {
		if p := h.points(time.Now().Add(model.RouteHistoryWindow)); len(p) != 0 {
			t.Errorf("expired points = %+v", p)
		}
	}
	e.mu.Unlock()
	e.ForgetTunnel("t1")
	if len(e.RouteHistory()) != 0 {
		t.Fatal("forgotten tunnel retained its history")
	}
}

func TestTraceReportsBothHedgedAttempts(t *testing.T) {
	relayA, relayB := startRelay(t, "alpha"), startRelay(t, "gamma")
	resA, resB := startResolver(t, "beta", 2, nil), startResolver(t, "delta", 2, nil)
	d := newDialer("t1", "mullvad")
	c := config([]mockRelay{relayA, relayB}, []mockResolver{resA, resB})
	c.PoolSize, c.RetryAfter = 2, model.Duration(100*time.Millisecond)
	e := newEngine(t, d, Options{}, c)
	verify(t, e, d)
	resA.SetFaults(upstreamtest.Faults{DropEvery: 1})
	e.mu.Lock()
	for _, r := range e.tunnels["t1"].routes {
		if r.resolver.name == resA.hop.Name {
			r.ewma = 0
		} else {
			r.ewma = time.Hour
		}
	}
	e.mu.Unlock()

	// The balancer occasionally explores the fast route first.
	for range 16 {
		got, err := e.Trace(t.Context(), query("trace.example", dns.TypeA))
		if err != nil || got.Error != "" || len(got.Attempts) == 0 || len(got.Answer) != 1 {
			t.Fatalf("trace = %+v, %v", got, err)
		}
		if len(got.Attempts) == 1 {
			continue
		}
		first, second := got.Attempts[0], got.Attempts[1]
		if first.Route.Resolver != resA.hop.Name || first.Millis <= 0 || first.Error == "" || first.Won ||
			second.Route.Resolver != resB.hop.Name || second.Error != "" || !second.Won || got.TotalMillis < second.Millis+100 {
			t.Fatalf("attempts = %+v", got.Attempts)
		}
		if len(got.Hops) != 2 || got.Hops[0].Kind != "relay" || got.Hops[1].Kind != "resolver" ||
			!got.Hops[0].Estimated || !got.Hops[1].Estimated ||
			math.Abs(got.Hops[0].Millis+got.Hops[1].Millis-second.Millis) > 1e-9 {
			t.Fatalf("winning hops = %+v, total = %f", got.Hops, got.TotalMillis)
		}
		return
	}
	t.Fatal("no trace exercised the slow first route")
}

func TestTraceUnavailableEgressIsAResult(t *testing.T) {
	e := newEngine(t, nil, Options{}, model.UpstreamConfig{})
	got, err := e.Trace(t.Context(), query("trace.example", dns.TypeA))
	if err != nil || got.Error != model.ErrNoEgress.Error() || len(got.Attempts) != 0 || len(got.Hops) != 0 {
		t.Fatalf("failed trace = %+v, %v", got, err)
	}
}

func TestStatusExplainsTunnelWithoutRoutes(t *testing.T) {
	relay, res := startRelay(t, "alpha"), startResolver(t, "beta", 2, nil)
	c := pairedFixture(config([]mockRelay{relay}, []mockResolver{res}))
	d := newDialer("t1", "mullvad")
	e := newEngine(t, d, Options{}, c)
	if err := e.VerifyTunnel(t.Context(), d); err != nil {
		t.Fatal(err)
	}
	if s := e.Status().Stranded; len(s) != 0 {
		t.Fatalf("usable tunnel reported as stranded: %+v", s)
	}
	c.ExcludeOperators = []string{"beta", "beta-backup"}
	if err := e.Configure(c); err != nil {
		t.Fatal(err)
	}
	if r, ok := e.Status().Stranded["t1"]; !ok || r.Eligible != 0 || r.Admitted != 0 {
		t.Fatalf("stranded report = %+v, %v", r, ok)
	}
}

func TestFastestPairIgnoresWhatAHigherLimitWouldNotAdmit(t *testing.T) {
	unsigned := func(n string, q *dns.Msg) *dns.Msg {
		r := upstreamtest.StaticHandler(n, q)
		r.AuthenticatedData = false
		return r
	}
	relay, res := startRelay(t, "alpha"), startResolver(t, "beta", 2, unsigned)
	c := config([]mockRelay{relay}, []mockResolver{res})
	c.RequireDNSSEC = true
	d := newDialer("t1", "mullvad")
	e := newEngine(t, d, Options{}, c)
	if err := e.VerifyTunnel(t.Context(), d); !errors.Is(err, model.ErrNoRoute) {
		t.Fatalf("verification error = %v", err)
	}
	if r, _ := e.RouteReport("t1"); r.NoDNSSEC != 1 || r.BestMillis != 0 {
		t.Fatalf("report = %+v", r)
	}
}
