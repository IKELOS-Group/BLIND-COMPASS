package upstream

import (
	"context"
	"errors"
	"maps"
	"testing"
	"time"

	"github.com/miekg/dns"

	"blind-compass/internal/model"
	"blind-compass/internal/upstream/upstreamtest"
)

func twoByTwo(t *testing.T) (*Engine, []mockRelay, []mockResolver) {
	t.Helper()
	relays := []mockRelay{startRelay(t, "alpha"), startRelay(t, "gamma")}
	resolvers := []mockResolver{startResolver(t, "beta", 2, nil), startResolver(t, "delta", 2, nil)}
	c := config(relays, resolvers)
	c.PoolSize = 4
	c.RetryAfter = model.Duration(300 * time.Millisecond)
	d := newDialer("t1", "mullvad")
	e := newEngine(t, d, Options{}, c)
	verify(t, e, d)
	eventually(t, "a full pool", func() bool { return len(routesIn(e, routeActive)) == 4 })
	return e, relays, resolvers
}

func TestResolveOnStaysOnTheRoute(t *testing.T) {
	e, relays, _ := twoByTwo(t)
	for range 8 {
		_, via := resolve(t, e, query("a.test", dns.TypeA))
		before := [2]uint64{routeQueries(e, "relay-alpha"), routeQueries(e, "relay-gamma")}
		if _, err := e.ResolveOn(t.Context(), query("b.test", dns.TypeA), via); err != nil {
			t.Fatal(err)
		}
		other := 0
		if via.Relay == "relay-alpha" {
			other = 1
		}
		if after := [2]uint64{routeQueries(e, "relay-alpha"), routeQueries(e, "relay-gamma")}; after[other] != before[other] {
			t.Fatalf("a fetch left the answering relay %s", via.Relay)
		}
	}
	_, via := resolve(t, e, query("a.test", dns.TypeA))
	gone := via
	gone.TunnelID = "t2"
	if _, err := e.ResolveOn(t.Context(), query("b.test", dns.TypeA), gone); !errors.Is(err, model.ErrNoRoute) {
		t.Fatalf("unknown tunnel: %v", err)
	}
	for _, r := range relays {
		r.SetFaults(upstreamtest.Faults{DropEvery: 1})
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	if _, err := e.ResolveOn(ctx, query("b.test", dns.TypeA), via); !errors.Is(err, model.ErrNoRoute) {
		t.Fatalf("dead route: %v", err)
	}
}

func routeQueries(e *Engine, relay string) (n uint64) {
	for _, r := range e.Status().Routes {
		if r.Relay == relay {
			n += r.Queries
		}
	}
	return n
}

func TestResolveExcluding(t *testing.T) {
	e, _, _ := twoByTwo(t)
	for range 16 {
		_, via := resolve(t, e, query("a.test", dns.TypeA))
		_, other, err := e.ResolveExcluding(t.Context(), query("a.test", dns.TypeA), via)
		if err != nil {
			t.Fatal(err)
		}
		if other.RelayOperator == via.RelayOperator || other.ResolverOperator == via.ResolverOperator {
			t.Fatalf("%+v is not disjoint from %+v", other, via)
		}
	}

	// With nothing that shares no operator with the avoided route, say so.
	_, _, err := e.ResolveExcluding(t.Context(), query("a.test", dns.TypeA),
		model.RouteInfo{RelayOperator: "alpha", ResolverOperator: "gamma"})
	if !errors.Is(err, model.ErrNoDisjointRoute) || !errors.Is(err, model.ErrNoRoute) {
		t.Fatalf("err = %v", err)
	}
}

func TestReportedRouteIsQuarantinedOnTheThirdReport(t *testing.T) {
	e, _, _ := twoByTwo(t)
	_, via := resolve(t, e, query("a.test", dns.TypeA))
	failures := func() (n uint64) {
		for _, r := range routesIn(e, routeActive) {
			if r.Relay == via.Relay && r.Resolver == via.Resolver {
				n = r.Failures
			}
		}
		return n
	}
	for i := range uint64(2) {
		e.ReportValidationFailure(via)
		if got := failures(); got != i+1 || len(routesIn(e, routeQuarantined)) != 0 {
			t.Fatalf("after report %d: failures %d, quarantined %v", i+1, got, reasons(e))
		}
	}
	// Reports older than the window no longer count.
	e.mu.Lock()
	for _, at := range e.lies {
		at[0] = at[0].Add(-lieWindow)
	}
	e.mu.Unlock()
	e.ReportValidationFailure(via)
	if len(routesIn(e, routeQuarantined)) != 0 {
		t.Fatal("an expired report was counted")
	}
	e.ReportValidationFailure(via)
	bad := routesIn(e, routeQuarantined)
	if len(bad) != 1 || bad[0].Relay != via.Relay || bad[0].Resolver != via.Resolver {
		t.Fatalf("quarantined = %+v", bad)
	}
	if _, err := e.ResolveOn(t.Context(), query("a.test", dns.TypeA), via); !errors.Is(err, model.ErrNoRoute) {
		t.Fatalf("a quarantined route was used: %v", err)
	}
}

func TestFailureRepliesDoNotImproveRouteHealth(t *testing.T) {
	handler := func(network string, q *dns.Msg) *dns.Msg {
		switch q.Question[0].Name {
		case "lame.test.":
			return new(dns.Msg).SetRcode(q, dns.RcodeServerFailure)
		case "shut.test.":
			return new(dns.Msg).SetRcode(q, dns.RcodeRefused)
		}
		return upstreamtest.StaticHandler(network, q)
	}
	d := newDialer("t1", "mullvad")
	e := newEngine(t, d, Options{}, pairedFixture(config([]mockRelay{startRelay(t, "alpha")}, []mockResolver{startResolver(t, "beta", 2, handler)})))
	verify(t, e, d)
	health := func() map[string][3]float64 {
		out := map[string][3]float64{}
		for _, r := range routesIn(e, routeActive) {
			out[r.Relay+"|"+r.Resolver] = [3]float64{float64(r.Queries), float64(r.Failures), r.EWMAMillis}
		}
		return out
	}
	eventually(t, "the fill to finish", func() bool { return idle(e) })
	_, via := resolve(t, e, query("a.test", dns.TypeA))
	before := health()
	for _, name := range []string{"lame.test", "shut.test"} {
		resolve(t, e, query(name, dns.TypeA))
		if _, err := e.ResolveOn(t.Context(), query(name, dns.TypeA), via); err != nil {
			t.Fatal(err)
		}
	}
	if after := health(); !maps.Equal(after, before) {
		t.Fatalf("before %+v, after %+v", before, after)
	}
}

func TestDisjointMeansNoSharedOperatorInAnyRole(t *testing.T) {
	mk := func(relay, resolver string) *route {
		r := &route{resolver: &server{name: "res-" + resolver, operator: resolver}}
		if relay != "" {
			r.relay = &server{name: "relay-" + relay, operator: relay}
		}
		return r
	}
	for _, tc := range []struct {
		relay, resolver string
		want            bool
	}{
		{"gamma", "delta", true}, {"", "delta", false},
		{"alpha", "delta", false}, {"gamma", "beta", false},
		// The roles swapped: the same operators still see the query.
		{"beta", "delta", false}, {"gamma", "alpha", false}, {"", "alpha", false},
	} {
		r := mk(tc.relay, tc.resolver)
		if got := operatorDisjoint(mk("alpha", "beta"), r); got != tc.want {
			t.Errorf("%q/%q against alpha/beta: %v", tc.relay, tc.resolver, got)
		}
		if got := hasDisjointPair([]*route{mk("alpha", "beta"), r}); got != tc.want {
			t.Errorf("pair with %q/%q: %v", tc.relay, tc.resolver, got)
		}
	}
}

func TestResolveOnPinsTheTunnelAndLeavesNothingRunning(t *testing.T) {
	relays := []mockRelay{startRelay(t, "alpha")}
	d := newDialer("t1", "mullvad")
	e := newEngine(t, d, Options{MaintainInterval: time.Hour}, pairedFixture(config(relays, []mockResolver{startResolver(t, "beta", 2, nil)})))
	verify(t, e, d)
	_, via := resolve(t, e, query("a.test", dns.TypeA))
	// Verification returns at the first disjoint pair, with admission still
	// probing. Every dial from here on has to be the fetch's own.
	eventually(t, "admission to finish", func() bool { return idle(e) && d.dialling.Load() == 0 })

	d.hang.Store(true)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() {
		_, err := e.ResolveOn(ctx, query("b.test", dns.TypeA), via)
		done <- err
	}()
	eventually(t, "a dial", func() bool { return d.dialling.Load() > 0 })
	if d.pinned.Load() != 1 {
		t.Errorf("%d leases held during the fetch", d.pinned.Load())
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if d.pinned.Load() != 0 || d.dialling.Load() != 0 {
		t.Fatalf("after return: %d leases, %d dials", d.pinned.Load(), d.dialling.Load())
	}

	// Close waits for a fetch still under way.
	go func() {
		_, err := e.ResolveOn(context.Background(), query("c.test", dns.TypeA), via)
		done <- err
	}()
	eventually(t, "a dial", func() bool { return d.dialling.Load() > 0 })
	e.Close()
	if d.pinned.Load() != 0 || d.dialling.Load() != 0 {
		t.Fatalf("after Close: %d leases, %d dials", d.pinned.Load(), d.dialling.Load())
	}
	<-done
	if n := d.unpinned.Load(); n != 0 {
		t.Fatalf("%d times a fetch was dialling without the lease", n)
	}
}
