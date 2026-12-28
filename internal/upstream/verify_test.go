package upstream

import (
	"context"
	"testing"
	"time"

	"blind-compass/internal/upstream/upstreamtest"
)

// stuck answers certificate requests but not queries for a long time.
func stuck(t *testing.T, operator string) mockResolver {
	r := startResolver(t, operator, 2, nil)
	r.SetFaults(upstreamtest.Faults{Delay: time.Minute})
	return r
}

func TestVerifyReturnsOnDisjointPairAndKeepsFilling(t *testing.T) {
	relays := []mockRelay{startRelay(t, "alpha"), startRelay(t, "gamma")}
	resolvers := []mockResolver{startResolver(t, "beta", 2, nil), startResolver(t, "delta", 2, nil), stuck(t, "eps")}
	c := config(relays, resolvers)
	c.MaxRTTMillis = 5000 // a stuck probe lasts 10 s
	d := newDialer("t1", "mullvad")
	e := newEngine(t, d, Options{}, c)
	began := time.Now()
	verify(t, e, d)
	if took := time.Since(began); took > 5*time.Second {
		t.Fatalf("waited %v for a stuck candidate", took)
	}
	e.mu.Lock()
	tun := e.tunnels["t1"]
	ok, filling := hasDisjointPair(tun.routes), tun.filling
	e.mu.Unlock()
	if !ok || !filling {
		t.Fatalf("disjoint %v, still filling %v", ok, filling)
	}
	e.ForgetTunnel("t1")
	eventually(t, "the fill to stop", func() bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		return !tun.filling
	})
}

func TestVerifyDeadlineWithOneRoute(t *testing.T) {
	relay := startRelay(t, "alpha")
	resolvers := []mockResolver{startResolver(t, "beta", 2, nil), stuck(t, "eps")}
	c := config([]mockRelay{relay}, resolvers)
	c.MaxRTTMillis = 5000
	d := newDialer("t1", "mullvad")
	e := newEngine(t, d, Options{}, c)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := e.VerifyTunnel(ctx, d); err != nil {
		t.Fatal(err)
	}
	if ctx.Err() == nil {
		t.Fatal("one route is not enough to return early")
	}
	if n := len(routesIn(e, routeActive)); n != 1 {
		t.Fatalf("%d routes", n)
	}
}
