package upstream

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"blind-compass/internal/model"
)

func TestDisjointRetryMovesToAnotherTunnelWhenItsOwnHasNoRoute(t *testing.T) {
	rel := []mockRelay{startRelay(t, "relay-a"), startRelay(t, "relay-b")}
	res := []mockResolver{startResolver(t, "res-a", 2, nil), startResolver(t, "res-b", 2, nil)}
	c := config(rel, res)
	c.PoolSize = 4
	a, b := newDialer("t1", "mullvad"), newDialer("t2", "mullvad")
	e := newEngine(t, a, Options{MaintainInterval: time.Hour}, c)
	verify(t, e, a)
	verify(t, e, b)
	eventually(t, "both pools to fill", func() bool { return idle(e) })
	e.SetEgress(fixtureScatter{fakeEgress{a}, b})

	// The avoided route shares an operator with each route left on t1.
	avoid := model.RouteInfo{TunnelID: a.info.ID, RelayOperator: "relay-a", ResolverOperator: "res-b"}
	overlaps := func(r *route) bool {
		relay, resolver := r.operators()
		return !operatorsDisjoint(relay, resolver, avoid.RelayOperator, avoid.ResolverOperator)
	}
	_, via, err := e.ResolveExcluding(t.Context(), query("same.test", 1), avoid)
	if err != nil || via.TunnelID != a.info.ID {
		t.Fatalf("with a disjoint route at home: %+v, %v", via, err)
	}

	trim := func(id string) {
		e.mu.Lock()
		defer e.mu.Unlock()
		tun := e.tunnels[id]
		tun.routes = slices.DeleteFunc(tun.routes, func(r *route) bool { return !overlaps(r) })
		if !hasDisjointPair(tun.routes) {
			t.Fatalf("%s no longer serves: %d routes", id, len(tun.routes))
		}
	}
	trim(a.info.ID)
	_, via, err = e.ResolveExcluding(t.Context(), query("away.test", 1), avoid)
	if err != nil || via.TunnelID != b.info.ID || via.RelayOperator != "relay-b" || via.ResolverOperator != "res-a" {
		t.Fatalf("retry = %+v, %v", via, err)
	}

	trim(b.info.ID)
	if _, via, err = e.ResolveExcluding(t.Context(), query("none.test", 1), avoid); !errors.Is(err, model.ErrNoDisjointRoute) {
		t.Fatalf("with no disjoint route anywhere: %+v, %v", via, err)
	}
}

type orderedScatter struct {
	fakeEgress
	list []*loopDialer
}

func (s orderedScatter) AcquireWhere(_ context.Context, allow func(model.TunnelInfo) bool) (model.EgressLease, error) {
	for _, d := range s.list {
		if allow == nil || allow(d.Info()) {
			return d, nil
		}
	}
	return nil, model.ErrNoRoute
}

func TestDisjointRetryCoversVPNOperatorAndScatterTunnelChoice(t *testing.T) {
	relA := startRelay(t, "op-a")
	relC := startRelay(t, "op-c")
	relF := startRelay(t, "op-f")
	relMullvad := startRelay(t, "mullvad")
	resB := startResolver(t, "op-b", 2, nil)
	resD := startResolver(t, "op-d", 2, nil)
	resE := startResolver(t, "op-e", 2, nil)
	resMullvad := startResolver(t, "mullvad", 2, nil)

	c := config([]mockRelay{relA, relC, relF, relMullvad}, []mockResolver{resB, resD, resE, resMullvad})
	c.PoolSize = 16

	d1 := newDialer("wg-1", "mullvad")
	d2 := newDialer("wg-2", "proton")
	e := newEngine(t, d1, Options{MaintainInterval: time.Hour}, c)
	verify(t, e, d1)
	verify(t, e, d2)
	eventually(t, "both pools to fill", func() bool { return idle(e) })
	// Prefer wg-2 first in AcquireWhere to expose tunnel-choice defects.
	e.SetEgress(orderedScatter{fakeEgress{d1}, []*loopDialer{d2, d1}})

	findRoute := func(id, relayOp, resOp string) *route {
		t.Helper()
		e.mu.Lock()
		defer e.mu.Unlock()
		for _, r := range e.tunnels[id].routes {
			rel, res := r.operators()
			if rel == relayOp && res == resOp {
				return r
			}
		}
		t.Fatalf("missing route %s->%s on %s", relayOp, resOp, id)
		return nil
	}

	r1AB := findRoute("wg-1", "op-a", "op-b")
	r1CD := findRoute("wg-1", "op-c", "op-d")
	r1AE := findRoute("wg-1", "op-a", "op-e")
	r1FB := findRoute("wg-1", "op-f", "op-b")

	r2CM := findRoute("wg-2", "op-c", "mullvad")
	r2AM := findRoute("wg-2", "op-a", "mullvad")
	r2FB := findRoute("wg-2", "op-f", "op-b")
	r2CD := findRoute("wg-2", "op-c", "op-d")
	r2EF := findRoute("wg-2", "op-f", "op-e")
	r2MC := findRoute("wg-2", "mullvad", "op-d")

	setRoutes := func(t1Routes, t2Routes []*route) {
		e.mu.Lock()
		e.tunnels["wg-1"].routes = t1Routes
		e.tunnels["wg-2"].routes = t2Routes
		e.mu.Unlock()
	}

	avoid1 := model.RouteInfo{
		TunnelID: "wg-1", VPNOperator: "mullvad",
		Relay: relA.hop.Name, RelayOperator: "op-a",
		Resolver: resB.hop.Name, ResolverOperator: "op-b",
	}

	t.Run("3A_retry_rejects_first_vpn_operator_as_resolver", func(t *testing.T) {
		// wg-1 has no disjoint route from avoid1; wg-2 has only op-c->mullvad and op-f->op-b.
		// Neither route on wg-2 is 3-role disjoint from avoid1 (mullvad is avoid1's VPN operator).
		setRoutes([]*route{r1AE, r1FB}, []*route{r2CM, r2FB})
		if _, via, err := e.ResolveExcluding(t.Context(), query("vpn-res.test", 1), avoid1); !errors.Is(err, model.ErrNoDisjointRoute) {
			t.Fatalf("picked route overlapping first VPN operator: via=%+v err=%v", via, err)
		}
	})

	t.Run("3A_retry_rejects_first_vpn_operator_as_relay", func(t *testing.T) {
		// wg-2 has mullvad->op-d (relay is avoid1's VPN operator) and op-f->op-b.
		setRoutes([]*route{r1AE, r1FB}, []*route{r2MC, r2FB})
		if _, via, err := e.ResolveExcluding(t.Context(), query("vpn-rel.test", 1), avoid1); !errors.Is(err, model.ErrNoDisjointRoute) {
			t.Fatalf("picked route with first VPN operator as relay: via=%+v err=%v", via, err)
		}
	})

	t.Run("3A_retry_rejects_tunnel_whose_vpn_operator_was_first_relay_or_resolver", func(t *testing.T) {
		// First route on wg-2 (VPN proton) used relay "mullvad" -> op-b.
		// wg-1 has VPN "mullvad", so wg-1 must not be chosen even though its relay/resolver are op-c->op-d.
		avoidFromProtonRelay := model.RouteInfo{
			TunnelID: "wg-2", VPNOperator: "proton",
			Relay: relMullvad.hop.Name, RelayOperator: "mullvad",
			Resolver: resB.hop.Name, ResolverOperator: "op-b",
		}
		setRoutes([]*route{r1AB, r1CD}, []*route{r2AM, r2FB})
		if _, via, err := e.ResolveExcluding(t.Context(), query("rev-vpn-rel.test", 1), avoidFromProtonRelay); !errors.Is(err, model.ErrNoDisjointRoute) {
			t.Fatalf("picked tunnel whose VPN operator was first relay: via=%+v err=%v", via, err)
		}
		// Same when "mullvad" was the first route's resolver.
		avoidFromProtonRes := model.RouteInfo{
			TunnelID: "wg-2", VPNOperator: "proton",
			Relay: relA.hop.Name, RelayOperator: "op-a",
			Resolver: resMullvad.hop.Name, ResolverOperator: "mullvad",
		}
		setRoutes([]*route{r1AB, r1CD}, []*route{r2AM, r2MC})
		if _, via, err := e.ResolveExcluding(t.Context(), query("rev-vpn-res.test", 1), avoidFromProtonRes); !errors.Is(err, model.ErrNoDisjointRoute) {
			t.Fatalf("picked tunnel whose VPN operator was first resolver: via=%+v err=%v", via, err)
		}
	})

	t.Run("3A_prefers_different_vpn_operator_when_qualifying", func(t *testing.T) {
		// Both wg-1 (mullvad) and wg-2 (proton) have qualifying disjoint route op-c->op-d.
		// Retry should prefer wg-2 (different VPN operator) over staying on wg-1.
		setRoutes([]*route{r1AB, r1CD}, []*route{r2CD, r2EF})
		_, via, err := e.ResolveExcluding(t.Context(), query("diff-vpn.test", 1), avoid1)
		if err != nil || via.TunnelID != "wg-2" || via.VPNOperator != "proton" {
			t.Fatalf("expected retry on different VPN operator wg-2, got via=%+v err=%v", via, err)
		}
	})

	t.Run("3A_falls_back_to_same_tunnel_when_other_tunnel_only_overlaps_vpn", func(t *testing.T) {
		// wg-1 (mullvad) has op-c->op-d; wg-2 (proton) has only op-c->mullvad and op-f->op-b.
		// Retry must reject wg-2 and succeed on wg-1 (op-c->op-d).
		setRoutes([]*route{r1AB, r1CD}, []*route{r2CM, r2FB})
		_, via, err := e.ResolveExcluding(t.Context(), query("fallback-same.test", 1), avoid1)
		if err != nil || via.TunnelID != "wg-1" || via.RelayOperator != "op-c" || via.ResolverOperator != "op-d" {
			t.Fatalf("expected fallback to wg-1 op-c->op-d, got via=%+v err=%v", via, err)
		}
	})

	t.Run("3A_same_tunnel_allowed_when_only_tunnel_alive", func(t *testing.T) {
		e.SetEgress(fakeEgress{d1})
		t.Cleanup(func() { e.SetEgress(orderedScatter{fakeEgress{d1}, []*loopDialer{d2, d1}}) })
		setRoutes([]*route{r1AB, r1CD}, []*route{r2CD, r2EF})
		_, via, err := e.ResolveExcluding(t.Context(), query("single-tun.test", 1), avoid1)
		if err != nil || via.TunnelID != "wg-1" || via.RelayOperator != "op-c" || via.ResolverOperator != "op-d" {
			t.Fatalf("expected same-tunnel retry op-c->op-d, got via=%+v err=%v", via, err)
		}
	})

	t.Run("3B_scatter_skips_tunnel_with_only_overlapping_routes", func(t *testing.T) {
		// Original review Scenario 3B: wg-1 has op-c->op-d; wg-2 has {op-a->mullvad, op-f->op-b}.
		setRoutes([]*route{r1AB, r1CD}, []*route{r2AM, r2FB})
		_, via, err := e.ResolveExcluding(t.Context(), query("3b.test", 1), avoid1)
		if err != nil || via.TunnelID != "wg-1" || via.RelayOperator != "op-c" || via.ResolverOperator != "op-d" {
			t.Fatalf("expected wg-1 op-c->op-d, got via=%+v err=%v", via, err)
		}
	})
}

func TestDisjointRetryTwoHopCoversVPNOperator(t *testing.T) {
	resB := startResolver(t, "op-b", 2, nil)
	resD := startResolver(t, "op-d", 2, nil)
	resMullvad := startResolver(t, "mullvad", 2, nil)

	c := config(nil, []mockResolver{resB, resD, resMullvad})
	c.Hops = model.TwoHop
	c.PoolSize = 4

	d1 := newDialer("wg-1", "mullvad")
	d2 := newDialer("wg-2", "proton")
	e := newEngine(t, d1, Options{MaintainInterval: time.Hour}, c)
	verify(t, e, d1)
	verify(t, e, d2)
	eventually(t, "both 2-hop pools to fill", func() bool { return idle(e) })
	e.SetEgress(orderedScatter{fakeEgress{d1}, []*loopDialer{d2, d1}})

	e.mu.Lock()
	// Keep only op-b and mullvad on wg-2: neither is 3-role disjoint from avoid (VPN mullvad, resolver op-b).
	e.tunnels["wg-2"].routes = slices.DeleteFunc(e.tunnels["wg-2"].routes, func(r *route) bool {
		return r.resolver.operator == "op-d"
	})
	e.mu.Unlock()

	avoid := model.RouteInfo{TunnelID: "wg-1", VPNOperator: "mullvad", Resolver: resB.hop.Name, ResolverOperator: "op-b"}
	_, via, err := e.ResolveExcluding(t.Context(), query("2hop.test", 1), avoid)
	if err != nil || via.TunnelID != "wg-1" || via.ResolverOperator != "op-d" {
		t.Fatalf("expected fallback to wg-1 op-d, got via=%+v err=%v", via, err)
	}
}
