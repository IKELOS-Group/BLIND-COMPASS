package upstream

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"blind-compass/internal/model"
	"blind-compass/internal/upstream/upstreamtest"
)

// fillTestTunnel exercises refill on an established tunnel independently of
// whether a new tunnel would be eligible for installation.
func fillTestTunnel(t *testing.T, e *Engine, d *loopDialer) *tunnel {
	t.Helper()
	e.mu.Lock()
	tun := e.tunnelLocked(d)
	e.mu.Unlock()
	e.fill(t.Context(), tun)
	return tun
}

func TestStrandedRefillSkipsExcludedRelay(t *testing.T) {
	a, b, excluded := startRelay(t, "a"), startRelay(t, "b"), startRelay(t, "excluded")
	x, y := startResolver(t, "x", 2, nil), startResolver(t, "y", 2, nil)
	d := newDialer("test", "vpn")
	c := config([]mockRelay{a, b, excluded}, []mockResolver{x})
	c.PoolSize, c.ExcludeOperators = 2, []string{"excluded"}
	e := newEngine(t, d, Options{MaintainInterval: time.Hour}, c)
	tun := fillTestTunnel(t, e, d)
	if report := e.Status().Stranded[d.info.ID]; report.Admitted != 2 {
		t.Fatalf("expected two admitted routes with a shared resolver: %+v", report)
	}
	c.Resolvers = append(c.Resolvers, y.hop)
	if err := e.Configure(c); err != nil {
		t.Fatal(err)
	}
	eventually(t, "initial refill", func() bool { return idle(e) })
	for range 2 {
		e.fill(t.Context(), tun)
	}
	if report, stranded := e.Status().Stranded[d.info.ID]; stranded {
		t.Fatalf("excluded relay blocked three refills: %+v", report)
	}
	if excluded.UDP.Load() != 0 || excluded.TCP.Load() != 0 {
		t.Fatal("probed the excluded relay")
	}
	resolve(t, e, query("refilled.test", 1))
}

func TestStrandedSamplerPrefersDisjointPartner(t *testing.T) {
	resolver := &server{name: "existing", operator: "resolver-a", stamp: Stamp{Proto: StampDNSCrypt, Addr: "127.0.0.1:1"}}
	alias := &server{name: "alias", operator: resolver.operator, stamp: resolver.stamp}
	independent := &server{name: "independent", operator: "resolver-b", stamp: resolver.stamp}
	a := &server{name: "a", operator: "relay-a", stamp: Stamp{Proto: StampDNSCryptRelay, Addr: "127.1.0.1:2"}}
	b := &server{name: "b", operator: "relay-b", stamp: a.stamp}
	tun := &tunnel{info: newDialer("test", "vpn").Info(), routes: []*route{{relay: a, resolver: resolver}}}
	set := settings{policy: policy{threeHop: true, lookupASN: upstreamtest.FixtureASN}}
	s := sampler{relays: []*server{a, b}, resolvers: []*server{alias, independent}, tried: map[string]bool{}}
	batch := s.batch(tun, set, tun.routes, 1, false)
	if len(batch) != 1 || !operatorDisjoint(tun.routes[0], batch[0]) {
		t.Fatalf("first choice did not complement the admitted route: %+v", batch)
	}
}

func TestStrandedRefillReplacesFullODoHAllocation(t *testing.T) {
	w := newODoHWorld(t)
	c := w.cfg
	c.PoolSize, c.ODoHShare = 2, new(50)
	c.Relays, c.Resolvers = c.Relays[:2:2], c.Resolvers[:2:2]
	c.Relays[1].Operator = c.Relays[0].Operator
	d := newDialer("test", "vpn")
	o := Options{RootCAs: w.ca.Pool(), MaintainInterval: time.Hour, ODoHConfigs: func(context.Context, string) ([]byte, error) { return w.target.Configs(), nil }}
	e := newTrustedEngine(t, d, o, c)
	tun := fillTestTunnel(t, e, d)
	if report := e.Status().Stranded[d.info.ID]; report.Admitted != 2 || countODoH(liveRoutes(e, d.info.ID)) != 1 {
		t.Fatalf("expected a stranded pool with one route per protocol: %+v", report)
	}
	backup := upstreamtest.AlternateOperator(c.Relays[1])
	c.Relays = append(c.Relays, backup)
	if err := e.Configure(c); err != nil {
		t.Fatal(err)
	}
	eventually(t, "initial refill", func() bool { return idle(e) })
	for range 2 {
		e.fill(t.Context(), tun)
	}
	if report, stranded := e.Status().Stranded[d.info.ID]; stranded {
		t.Fatalf("full ODoH quota blocked three refills: %+v", report)
	}
	routes := liveRoutes(e, d.info.ID)
	if len(routes) != 2 || countODoH(routes) != 1 || !hasDisjointPair(routes) {
		t.Fatalf("replacement did not retain the pool size, protocol allocation and disjoint pair: %v", routes)
	}
}

func TestHealthyRefillKeepsPoolSizeAndODoHShare(t *testing.T) {
	w := newODoHWorld(t)
	c := w.cfg
	c.PoolSize, c.ODoHShare = 4, new(50)
	c.Relays, c.Resolvers = c.Relays[:2:2], c.Resolvers[:2:2]
	d := newDialer("test", "vpn")
	e := newTrustedEngine(t, d, Options{RootCAs: w.ca.Pool(), MaintainInterval: time.Hour, ODoHConfigs: func(context.Context, string) ([]byte, error) { return w.target.Configs(), nil }}, c)
	fillTestTunnel(t, e, d)
	if routes := liveRoutes(e, d.info.ID); len(routes) != 2 || !hasDisjointPair(routes) {
		t.Fatalf("expected an already serving undersized pool: %v", routes)
	}
	c.Relays = append(c.Relays, upstreamtest.AlternateOperator(c.Relays[1]))
	c.Resolvers = append(c.Resolvers, upstreamtest.AlternateOperator(c.Resolvers[0]))
	if err := e.Configure(c); err != nil {
		t.Fatal(err)
	}
	eventually(t, "healthy refill", func() bool { return idle(e) })
	if routes := liveRoutes(e, d.info.ID); len(routes) != 4 || countODoH(routes) != 2 || !hasDisjointPair(routes) {
		t.Fatalf("refill did not retain readiness, pool size and ODoH share: %v", routes)
	}
}

func TestHealthyStartupDoesNotWarnBeforeSecondRoute(t *testing.T) {
	a, b := startRelay(t, "a"), startRelay(t, "b")
	x, y := startResolver(t, "x", 2, nil), startResolver(t, "y", 2, nil)
	c := config([]mockRelay{a, b}, []mockResolver{x, y})
	c.PoolSize = 2
	var warnings atomic.Int32
	d := newDialer("test", "vpn")
	e := newEngine(t, d, Options{Event: func(v model.Event) {
		if v.Code == string(model.FaultInsufficientDisjointRoutes) {
			warnings.Add(1)
		}
	}}, c)
	verify(t, e, d)
	eventually(t, "healthy admission run", func() bool { return idle(e) })
	if len(e.Status().Stranded) != 0 || warnings.Load() != 0 {
		t.Fatalf("healthy startup emitted %d degradation warnings", warnings.Load())
	}
}
