package upstream

import (
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"blind-compass/internal/model"
)

func TestBogusQuarantineIsEngineWideAndSurvivesRotationAndReload(t *testing.T) {
	relA := startRelay(t, "op-a")
	relC := startRelay(t, "op-c")
	relF := startRelay(t, "op-f")
	resB := startResolver(t, "op-b", 2, nil)
	resD := startResolver(t, "op-d", 2, nil)

	c := config([]mockRelay{relA, relC, relF}, []mockResolver{resB, resD})
	c.PoolSize = 6

	d1 := newDialer("wg-1", "mullvad")
	d2 := newDialer("wg-2", "proton")
	var bogusEvents atomic.Int32
	var bogusMsg atomic.Value
	e := newEngine(t, d1, Options{
		MaintainInterval: 20 * time.Millisecond,
		QuarantineFor:    time.Hour,
		Event: func(ev model.Event) {
			if ev.Kind == "route" && ev.Code == string(rejectedBogus) {
				bogusEvents.Add(1)
				bogusMsg.Store(ev.Message)
			}
		},
	}, c)
	verify(t, e, d1)
	verify(t, e, d2)
	eventually(t, "both tunnels fill", func() bool { return idle(e) })

	bad := model.RouteInfo{
		TunnelID: "wg-1", VPNOperator: "mullvad",
		Relay: relF.hop.Name, RelayOperator: "op-f",
		Resolver: resB.hop.Name, ResolverOperator: "op-b",
	}
	badKey := bad.Relay + "|" + bad.Resolver
	hasActive := func(id string) bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		tun := e.tunnels[id]
		return tun != nil && slices.ContainsFunc(tun.routes, func(r *route) bool { return r.key() == badKey })
	}
	hasQuarantinedStatus := func(id string) bool {
		for _, r := range e.Status().Routes {
			if r.TunnelID == id && r.State == routeQuarantined && r.Relay == bad.Relay && r.Resolver == bad.Resolver &&
				r.Reason == bogusQuarantineReason {
				return true
			}
		}
		return false
	}
	hasBogusCode := func(id string) bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		tun := e.tunnels[id]
		if tun == nil {
			return false
		}
		q, ok := tun.bad[badKey]
		return ok && q.reason == rejectedBogus
	}
	if !hasActive("wg-1") || !hasActive("wg-2") {
		t.Fatalf("expected %s active on both wg-1 and wg-2", badKey)
	}

	// Strike 1 on wg-1, strike 2 on wg-2, strike 3 on wg-1: strike counter is engine-wide.
	e.ReportValidationFailure(bad)
	badOn2 := bad
	badOn2.TunnelID, badOn2.VPNOperator = "wg-2", "proton"
	e.ReportValidationFailure(badOn2)
	if !hasActive("wg-1") || !hasActive("wg-2") {
		t.Fatal("route quarantined before third strike")
	}
	e.ReportValidationFailure(bad)

	if hasActive("wg-1") {
		t.Fatalf("%s still active on wg-1 after 3 strikes", badKey)
	}
	if hasActive("wg-2") {
		t.Fatalf("%s still active on sibling scatter tunnel wg-2 after 3 strikes", badKey)
	}
	if !hasQuarantinedStatus("wg-1") || !hasQuarantinedStatus("wg-2") || !hasBogusCode("wg-1") || !hasBogusCode("wg-2") {
		t.Fatalf("expected %s shown as quarantined (bogus_data) on both wg-1 and wg-2; routes=%+v", badKey, e.Status().Routes)
	}
	if bogusEvents.Load() == 0 {
		t.Fatal("expected bogus_data route event")
	}
	if msg, _ := bogusMsg.Load().(string); msg != bad.Relay+" → "+bad.Resolver+" was quarantined after returning data that failed DNSSEC validation." {
		t.Fatalf("unexpected bogus_data event message: %q", msg)
	}

	// Fresh tunnel after rotation must not re-admit the quarantined pair, and must show it quarantined.
	d3 := newDialer("wg-3", "mullvad")
	verify(t, e, d3)
	eventually(t, "wg-3 fill finishes", func() bool { return idle(e) })
	if hasActive("wg-3") {
		t.Fatalf("fresh rotated tunnel wg-3 re-admitted quarantined pair %s", badKey)
	}
	if !hasQuarantinedStatus("wg-3") || !hasBogusCode("wg-3") {
		t.Fatalf("wg-3 status missing quarantined %s; routes=%+v", badKey, e.Status().Routes)
	}

	// An in-flight probe finishing while bogus quarantine is active must be refused by verdictLocked.
	e.mu.Lock()
	relSrv, resSrv, ok := e.findPairLocked(bad.Relay, bad.Resolver)
	if !ok {
		e.mu.Unlock()
		t.Fatal("missing server pair")
	}
	probed := &route{relay: relSrv, resolver: resSrv, dnssec: true, rtt: time.Millisecond}
	e.verdictLocked(e.tunnels["wg-3"], probed, nil, true)
	e.mu.Unlock()
	if hasActive("wg-3") || !hasBogusCode("wg-3") {
		t.Fatalf("verdictLocked admitted or overwrote bogus-quarantined pair %s", badKey)
	}

	// Rebenchmark must not clear an active bogus quarantine.
	if err := e.Rebenchmark(t.Context()); err != nil {
		t.Fatal(err)
	}
	if hasActive("wg-1") || hasActive("wg-2") || hasActive("wg-3") {
		t.Fatalf("Rebenchmark cleared bogus quarantine for %s", badKey)
	}

	// Upstream config reload keeps the bogus quarantine until expiry.
	c2 := c
	c2.MaxRTTMillis = 900
	if err := e.Configure(c2); err != nil {
		t.Fatal(err)
	}
	eventually(t, "fill after Configure finishes", func() bool { return idle(e) })
	if hasActive("wg-1") || hasActive("wg-2") || hasActive("wg-3") {
		t.Fatalf("upstream config reload cleared bogus quarantine for %s", badKey)
	}
	if !hasQuarantinedStatus("wg-3") || !hasBogusCode("wg-3") {
		t.Fatalf("wg-3 lost quarantined status for %s after Configure", badKey)
	}

	// eligibleRoutesLocked refuses a globally quarantined pair even if still in t.routes.
	e.mu.Lock()
	t3 := e.tunnels["wg-3"]
	t3.routes = append(t3.routes, probed)
	stillEligible := slices.Contains(e.eligibleRoutesLocked(t3, t3.info), probed)
	t3.routes = slices.DeleteFunc(t3.routes, func(r *route) bool { return r == probed })
	e.mu.Unlock()
	if stillEligible {
		t.Fatalf("eligibleRoutesLocked included bogus-quarantined pair %s", badKey)
	}

	// Once QuarantineFor elapses, the pair can be re-admitted again.
	e.mu.Lock()
	bq := e.bogus[badKey]
	bq.until = time.Now().Add(-time.Millisecond)
	e.bogus[badKey] = bq
	e.mu.Unlock()
	eventually(t, "quarantine expires and wg-3 re-admits pair", func() bool {
		return hasActive("wg-3")
	})
}

func TestBogusQuarantineThirdStrikeAfterTunnelForgottenStillQuarantinesSibling(t *testing.T) {
	relA := startRelay(t, "op-a")
	relC := startRelay(t, "op-c")
	relF := startRelay(t, "op-f")
	resB := startResolver(t, "op-b", 2, nil)
	resD := startResolver(t, "op-d", 2, nil)

	c := config([]mockRelay{relA, relC, relF}, []mockResolver{resB, resD})
	c.PoolSize = 6
	d1 := newDialer("wg-1", "mullvad")
	d2 := newDialer("wg-2", "proton")
	e := newEngine(t, d1, Options{MaintainInterval: time.Hour, QuarantineFor: time.Hour}, c)
	verify(t, e, d1)
	verify(t, e, d2)
	eventually(t, "both tunnels fill", func() bool { return idle(e) })

	bad := model.RouteInfo{TunnelID: "wg-1", Relay: relF.hop.Name, Resolver: resB.hop.Name}
	badKey := bad.Relay + "|" + bad.Resolver
	e.ReportValidationFailure(bad)
	e.ReportValidationFailure(bad)
	// wg-1 rotates away before the third report arrives.
	e.ForgetTunnel("wg-1")
	e.ReportValidationFailure(bad)

	e.mu.Lock()
	onT2 := slices.ContainsFunc(e.tunnels["wg-2"].routes, func(r *route) bool { return r.key() == badKey })
	q, hasBad := e.tunnels["wg-2"].bad[badKey]
	e.mu.Unlock()
	if onT2 || !hasBad || q.reason != rejectedBogus {
		t.Fatalf("expected %s dropped and marked bogus_data on wg-2: onT2=%v hasBad=%v q=%+v", badKey, onT2, hasBad, q)
	}
}

func TestBogusQuarantineBelowMinimumDoesNotLoopRotations(t *testing.T) {
	relA, relB := startRelay(t, "op-a"), startRelay(t, "op-b")
	resA, resB := startResolver(t, "res-a", 2, nil), startResolver(t, "res-b", 2, nil)
	c := config([]mockRelay{relA, relB}, []mockResolver{resA, resB})
	c.PoolSize = 2

	d1 := newDialer("wg-1", "mullvad")
	failures := make(chan string, 16)
	e := newEngine(t, d1, Options{
		MaintainInterval: 25 * time.Millisecond,
		QuarantineFor:    time.Hour,
		OnTunnelFailure:  func(id string) { failures <- id },
	}, c)
	verify(t, e, d1)
	eventually(t, "wg-1 fills", func() bool { return idle(e) })

	// Only 2 routes exist with distinct operators. Quarantine the route using res-b on wg-1;
	// wait: only res-a and res-b exist, so pick whichever active route uses res-b.
	e.mu.Lock()
	var target *route
	for _, r := range e.tunnels["wg-1"].routes {
		if r.resolver.name == resB.hop.Name {
			target = r
			break
		}
	}
	e.mu.Unlock()
	if target == nil {
		t.Fatal("missing route using res-b")
	}
	bad := target.info(d1.info)
	// Also quarantine the other relay->res-b pair so no disjoint pair remains anywhere.
	otherRelay := relA.hop.Name
	if otherRelay == bad.Relay {
		otherRelay = relB.hop.Name
	}
	bad2 := model.RouteInfo{TunnelID: "wg-1", Relay: otherRelay, Resolver: resB.hop.Name}
	for range maxLies {
		e.ReportValidationFailure(bad)
		e.ReportValidationFailure(bad2)
	}

	// wg-1 was serving and is now stranded: it reports failure once.
	select {
	case id := <-failures:
		if id != "wg-1" {
			t.Fatalf("unexpected failed tunnel %q", id)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("stranded wg-1 did not report failure")
	}
	e.ForgetTunnel("wg-1")

	// Rotate to wg-2: it can only admit routes using res-a (no disjoint pair).
	// It must stay up as stranded (not serving) and must NOT trigger OnTunnelFailure.
	d2 := newDialer("wg-2", "mullvad")
	e.SetEgress(fakeEgress{d2})
	verify(t, e, d2)
	eventually(t, "wg-2 fill finishes", func() bool { return idle(e) })

	if _, _, err := e.Resolve(t.Context(), query("stranded.test", dns.TypeA)); !errors.Is(err, model.ErrNoRoute) {
		t.Fatalf("expected ErrNoRoute on stranded wg-2, got %v", err)
	}
	report, ok := e.RouteReport("wg-2")
	if !ok || report.Fault != model.FaultInsufficientDisjointRoutes || report.Failed < 2 {
		t.Fatalf("unexpected RouteReport on wg-2: ok=%v report=%+v", ok, report)
	}

	// Let several MaintainInterval ticks pass; wg-2 must not report tunnel failure (no rotation loop).
	select {
	case id := <-failures:
		t.Fatalf("rotation loop: stranded replacement tunnel %q reported failure", id)
	case <-time.After(150 * time.Millisecond):
	}
}

// A route already chosen for a lookup when it is caught lying sends nothing.
func TestBogusQuarantineStopsARouteAlreadyChosen(t *testing.T) {
	relay, res := startRelay(t, "alpha"), startResolver(t, "beta", 2, nil)
	d := newDialer("t1", "mullvad")
	e := newEngine(t, d, Options{QuarantineFor: time.Hour}, pairedFixture(config([]mockRelay{relay}, []mockResolver{res})))
	verify(t, e, d)
	eventually(t, "idle", func() bool { return idle(e) })
	e.mu.Lock()
	tun := e.tunnels["t1"]
	r, set := tun.routes[0], e.set
	info := r.info(tun.info)
	e.mu.Unlock()
	if _, err := e.send(t.Context(), tun, set, d, r, query("a.test", dns.TypeA)); err != nil {
		t.Fatal(err)
	}
	for range maxLies {
		e.ReportValidationFailure(info)
	}
	if _, err := e.send(t.Context(), tun, set, d, r, query("a.test", dns.TypeA)); err == nil {
		t.Fatal("a quarantined route still sent a query")
	}
}
