package upstream

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"blind-compass/internal/model"
	"blind-compass/internal/upstream/upstreamtest"
)

func TestServingRequiresDisjointRoutes(t *testing.T) {
	for _, tc := range []struct {
		name                       string
		twoHop, one, shared, serve bool
	}{
		{name: "one route", one: true},
		{name: "shared resolver", shared: true},
		{name: "disjoint pair", serve: true},
		{name: "2-hop with one resolver", twoHop: true, one: true},
		{name: "2-hop with a shared operator", twoHop: true, shared: true},
		{name: "2-hop with distinct resolvers", twoHop: true, serve: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var lookups atomic.Int64
			handler := func(n string, q *dns.Msg) *dns.Msg {
				if q.Question[0].Name == "route-minimum.test." {
					lookups.Add(1)
				}
				return upstreamtest.StaticHandler(n, q)
			}
			res := []mockResolver{startResolver(t, "res-a", 2, handler)}
			if !tc.one && (!tc.shared || tc.twoHop) {
				res = append(res, startResolver(t, "res-b", 2, handler))
			}
			var relays []mockRelay
			if !tc.twoHop {
				relays = append(relays, startRelay(t, "relay-a"))
				if !tc.one {
					relays = append(relays, startRelay(t, "relay-b"))
				}
			}
			c := config(relays, res)
			c.PoolSize = 2
			if tc.twoHop {
				c.Hops = model.TwoHop
				if tc.shared {
					c.Resolvers[1].Operator = c.Resolvers[0].Operator
				}
			}
			var degraded atomic.Bool
			d := newDialer("t1", "mullvad")
			e := newEngine(t, d, Options{Event: func(event model.Event) {
				if event.Code == string(model.FaultInsufficientDisjointRoutes) {
					degraded.Store(true)
				}
			}}, c)
			verify(t, e, d)
			eventually(t, "candidate fill", func() bool { return idle(e) })

			status := e.Status()
			if tc.serve {
				if len(status.Stranded) != 0 {
					t.Fatalf("a usable pair was marked stranded: %+v", status.Stranded)
				}
				resolve(t, e, query("route-minimum.test", dns.TypeA))
				if lookups.Load() == 0 {
					t.Fatal("did not serve through the pair")
				}
				return
			}
			report, ok := status.Stranded[d.info.ID]
			want := 2
			if tc.one {
				want = 1
			}
			if !ok || report.Admitted != want || report.Fault != model.FaultInsufficientDisjointRoutes || !degraded.Load() {
				t.Fatalf("degraded status = %+v, event = %v", status, degraded.Load())
			}
			if _, _, err := e.Resolve(t.Context(), query("route-minimum.test", dns.TypeA)); !errors.Is(err, model.ErrNoRoute) || lookups.Load() != 0 {
				t.Fatalf("below minimum: err=%v, forwarded queries=%d", err, lookups.Load())
			}
		})
	}
}

func TestRouteMinimumRefillsAfterQuarantine(t *testing.T) {
	a, b := startRelay(t, "relay-a"), startRelay(t, "relay-b")
	x, y := startResolver(t, "res-a", 2, nil), startResolver(t, "res-b", 2, nil)
	c := config([]mockRelay{a, b}, []mockResolver{x, y})
	c.PoolSize = 2
	c.RetryAfter = model.Duration(50 * time.Millisecond)
	d := newDialer("t1", "mullvad")
	e := newEngine(t, d, Options{MaintainInterval: 10 * time.Millisecond, QuarantineFor: 100 * time.Millisecond}, c)
	verify(t, e, d)
	resolve(t, e, query("before-drop.test", dns.TypeA))

	y.SetFaults(upstreamtest.Faults{DropEvery: 1})
	e.mu.Lock()
	tun := e.tunnels[d.info.ID]
	var bad *route
	for _, r := range tun.routes {
		if r.resolver.name == y.hop.Name {
			bad = r
		}
	}
	e.mu.Unlock()
	if bad == nil {
		t.Fatal("missing backup route")
	}
	for range maxConsecutiveFailures {
		e.record(tun, bad, 0, errors.New("lost"))
	}
	if _, _, err := e.Resolve(t.Context(), query("below-minimum.test", dns.TypeA)); !errors.Is(err, model.ErrNoRoute) {
		t.Fatalf("after losing one route: %v", err)
	}
	if report := e.Status().Stranded[d.info.ID]; report.Admitted != 1 || report.Fault != model.FaultInsufficientDisjointRoutes {
		t.Fatalf("after losing one route: %+v", report)
	}

	y.SetFaults(upstreamtest.Faults{})
	eventually(t, "refill restores the pair", func() bool {
		_, stranded := e.Status().Stranded[d.info.ID]
		return !stranded
	})
	resolve(t, e, query("after-refill.test", dns.TypeA))
}

func TestFullPoolRefillsForDisjointPair(t *testing.T) {
	a, b := startRelay(t, "relay-a"), startRelay(t, "relay-b")
	x, y := startResolver(t, "res-a", 2, nil), startResolver(t, "res-b", 2, nil)
	y.SetFaults(upstreamtest.Faults{DropEvery: 1})
	c := config([]mockRelay{a, b}, []mockResolver{x, y})
	c.PoolSize = 2
	c.RetryAfter = model.Duration(50 * time.Millisecond)
	c.MaxRTTMillis = 150
	d := newDialer("t1", "mullvad")
	e := newEngine(t, d, Options{MaintainInterval: 10 * time.Millisecond, QuarantineFor: 100 * time.Millisecond}, c)
	verify(t, e, d)
	if report := e.Status().Stranded[d.info.ID]; report.Admitted != 2 {
		t.Fatalf("expected a full pool with only one resolver operator, got %+v", report)
	}
	y.SetFaults(upstreamtest.Faults{})
	eventually(t, "disjoint replacement in the full pool", func() bool {
		_, stranded := e.Status().Stranded[d.info.ID]
		return !stranded
	})
	resolve(t, e, query("full-pool.test", dns.TypeA))
}

// fixtureScatter presents the first tunnel by default, including when it is
// degraded, so the test exercises the engine's selector rather than its order.
type fixtureScatter struct {
	fakeEgress
	second *loopDialer
}

func (f fixtureScatter) AcquireWhere(_ context.Context, allow func(model.TunnelInfo) bool) (model.EgressLease, error) {
	for _, d := range []*loopDialer{f.d, f.second} {
		if allow(d.Info()) {
			return d, nil
		}
	}
	return nil, model.ErrNoRoute
}

func TestScatterSkipsTunnelBelowRouteMinimum(t *testing.T) {
	rel := []mockRelay{startRelay(t, "relay-a"), startRelay(t, "relay-b")}
	res := []mockResolver{startResolver(t, "res-a", 2, nil), startResolver(t, "res-b", 2, nil)}
	c := config(rel, res)
	c.PoolSize = 2
	a, b := newDialer("t1", c.Resolvers[0].Operator), newDialer("t2", "mullvad")
	// Sharing an operator with one resolver leaves the first tunnel only the
	// other, so it has no disjoint pair.
	e := newEngine(t, a, Options{}, c)
	verify(t, e, a)
	verify(t, e, b)
	e.SetEgress(fixtureScatter{fakeEgress{a}, b})
	if _, ri := resolve(t, e, query("scatter.test", dns.TypeA)); ri.TunnelID != b.info.ID {
		t.Fatalf("selected the degraded tunnel: %+v", ri)
	}
}
