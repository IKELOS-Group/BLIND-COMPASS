package upstream

import (
	"context"
	"errors"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"blind-compass/internal/model"
	"blind-compass/internal/upstream/upstreamtest"
)

func TestRelayCloseDoesNotHoldEngineMutex(t *testing.T) {
	d := newDialer("exit", "vpn")
	e := newEngine(t, d, Options{}, model.UpstreamConfig{})
	e.mu.Lock()
	tun := e.tunnelLocked(d)
	hop := httpsHop{host: "relay.test", port: 443, addrs: []netip.Addr{fixtureODoHRelay}}
	client := e.relayClientLocked(tun, d, "relay", hop)
	e.mu.Unlock()

	// A slow dial holds the client's lock even after cancellation.
	client.mu.Lock()
	defer client.mu.Unlock()
	go e.ForgetTunnel(d.info.ID)
	select {
	case <-client.ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("forgetting the tunnel did not cancel the client")
	}
	status := make(chan struct{})
	go func() {
		e.Status()
		close(status)
	}()
	select {
	case <-status:
	case <-time.After(500 * time.Millisecond):
		t.Fatal("relay shutdown blocked an engine status call")
	}
}

func TestExpiredODoHRouteDoesNotBlockRefill(t *testing.T) {
	w := newODoHWorld(t)
	w.cfg.PoolSize = 2
	d := newDialer("exit", "vpn")
	var warned atomic.Bool
	o := Options{RootCAs: w.ca.Pool(), Event: func(ev model.Event) {
		if ev.Code == string(model.FaultInsufficientDisjointRoutes) {
			warned.Store(true)
		}
	}, ODoHConfigs: func(context.Context, string) ([]byte, error) { return w.target.Configs(), nil }}
	advance := odohTestClock(&o)
	o.MaintainInterval = time.Hour
	e := newTrustedEngine(t, d, o, w.cfg)
	verify(t, e, d)
	eventually(t, "full mixed pool", func() bool { return activeODoH(e, d.info.ID) && idle(e) })
	tun, _, _ := odohRoute(e, d.info.ID)

	e.mu.Lock()
	advance(odohMaxAge)
	for _, k := range e.keys {
		k.cooldownUntil = o.ODoHNow().Add(time.Hour)
	}
	e.noteRouteMinimumLocked(tun)
	e.startFillLocked(tun)
	started, event := tun.filling, warned.Load()
	e.mu.Unlock()
	if !started || !event {
		t.Fatalf("expired route counted toward the minimum: refill started = %t, event = %t", started, event)
	}
	eventually(t, "DNSCrypt pair replaces the expired route", func() bool {
		return idle(e) && len(e.Status().Stranded) == 0
	})
}

func TestStrandedTunnelReportsFailureOncePerEpisode(t *testing.T) {
	a, b := startRelay(t, "relay-a"), startRelay(t, "relay-b")
	x, y := startResolver(t, "res-a", 2, nil), startResolver(t, "res-b", 2, nil)
	c := config([]mockRelay{a, b}, []mockResolver{x, y})
	c.PoolSize = 2
	c.MaxRTTMillis, c.RetryAfter = 500, model.Duration(50*time.Millisecond)
	d := newDialer("exit", "vpn")
	failures := make(chan string, 8)
	e := newEngine(t, d, Options{MaintainInterval: time.Hour, OnTunnelFailure: func(id string) {
		failures <- id
	}}, c)
	verify(t, e, d)
	eventually(t, "initial fill complete", func() bool { return idle(e) })
	if report, ok := e.RouteReport(d.info.ID); !ok || report.Fault != "" {
		t.Fatalf("tunnel not serving before outage: %+v", report)
	}

	for range 2 {
		e.mu.Lock()
		tun := e.tunnels[d.info.ID]
		var lost *route
		for _, r := range tun.routes {
			if r.resolver.name == y.hop.Name {
				lost = r
			}
		}
		e.mu.Unlock()
		if lost == nil {
			t.Fatalf("missing independent backup: status=%+v", e.Status())
		}
		// No other route to this resolver can stand in either.
		y.SetFaults(upstreamtest.Faults{DropEvery: 1})
		for range maxConsecutiveFailures {
			e.record(tun, lost, 0, errors.New("lost"))
		}
		select {
		case id := <-failures:
			if id != d.info.ID {
				t.Fatalf("reported tunnel %q", id)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("stranded tunnel did not report failure after refill")
		}
		e.mu.Lock()
		e.startFillLocked(tun)
		e.mu.Unlock()
		eventually(t, "another stranded fill finishes", func() bool { return idle(e) })
		select {
		case id := <-failures:
			t.Fatalf("reported the same stranded episode twice: %s", id)
		default:
		}
		y.SetFaults(upstreamtest.Faults{})
		e.mu.Lock()
		clear(tun.bad)
		e.startFillLocked(tun)
		e.mu.Unlock()
		eventually(t, "disjoint backup restored", func() bool {
			return idle(e) && len(e.Status().Stranded) == 0
		})
	}
}

func TestFullPoolSkipsODoHCandidateTrimmingWouldEvict(t *testing.T) {
	d := newDialer("exit", "vpn")
	set := settings{poolSize: 2, protocols: []string{protoDNSCrypt, protoODoH}, odohShare: 50,
		policy: policy{threeHop: true, lookupASN: upstreamtest.FixtureASN}}
	r1 := &server{name: "relay-a", operator: "relay-a", stamp: Stamp{Proto: StampDNSCryptRelay, Addr: "127.1.0.1:2"}}
	r2 := &server{name: "relay-b", operator: "relay-b", stamp: r1.stamp}
	s1 := &server{name: "resolver-a", operator: "resolver-a", stamp: Stamp{Proto: StampDNSCrypt, Addr: "127.0.0.1:1"}}
	s2 := &server{name: "resolver-b", operator: "resolver-b", stamp: s1.stamp}
	odohRelay := &server{name: "odoh-relay", operator: r1.operator, stamp: Stamp{Proto: StampODoHRelay, Host: "relay.test"}}
	odohTarget := &server{name: "odoh-target", operator: s2.operator, stamp: Stamp{Proto: StampODoHTarget, Host: "target.test"}}
	tun := &tunnel{info: d.info, routes: []*route{{relay: r1, resolver: s1}, {relay: r2, resolver: s2}}}
	sample := func() []*route {
		s := sampler{relays: []*server{odohRelay}, resolvers: []*server{odohTarget}, tried: map[string]bool{}}
		return s.batch(tun, set, tun.routes, 1, false)
	}
	if got := sample(); len(got) != 0 {
		t.Fatal("sampler probed a candidate that could not replace either serving route")
	}
	odohRelay.operator = "independent"
	if got := sample(); len(got) != 1 {
		t.Fatal("sampler skipped an ODoH candidate that could be kept")
	}
	odohRelay.operator = r1.operator
	set.poolSize = 3
	tun.routes = append(tun.routes, &route{relay: r1, resolver: s2})
	if got := sample(); len(got) != 1 {
		t.Fatal("sampler skipped an ODoH candidate that could replace a spare route")
	}
}
