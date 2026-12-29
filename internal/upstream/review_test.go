package upstream

import (
	"context"
	"errors"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"blind-compass/internal/model"
	"blind-compass/internal/upstream/upstreamtest"
)

func liveRoutes(e *Engine, id string) []*route {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.Clone(e.tunnels[id].routes)
}

// Filtering the candidates must not write into the configured slices.
func TestRepeatedRebuildsKeepExclusiveStamps(t *testing.T) {
	e, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	hop := func(name, stamp string) model.HopStamp {
		return model.HopStamp{Name: name, Operator: name, Stamp: stamp}
	}
	c := model.UpstreamConfig{
		Exclusive: true,
		Protocols: []string{"dnscrypt"},
		Resolvers: []model.HopStamp{
			hop("target", upstreamtest.ODoHTargetStamp("target.test", "/q")),
			hop("res", upstreamtest.DNSCryptStamp("127.0.0.1:1", make([]byte, 32), "2.dnscrypt-cert.res.test")),
		},
		Relays: []model.HopStamp{
			hop("orelay", upstreamtest.ODoHRelayStamp("", "relay.test", "/p")),
			hop("relay", upstreamtest.RelayStamp("127.0.0.1:2")),
		},
	}
	if err := e.Configure(c); err != nil {
		t.Fatal(err)
	}
	rebuild := func() {
		e.mu.Lock()
		defer e.mu.Unlock() // a panic here must not wedge Close
		e.rebuildLocked()
	}
	for range 3 {
		rebuild()
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(e.resolvers) != 1 || e.resolvers[0].name != "res" || len(e.relays) != 1 || e.relays[0].name != "relay" {
		t.Fatalf("candidates %v %v", e.resolvers, e.relays)
	}
}

func TestCallerMayReuseConfig(t *testing.T) {
	e, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	c := model.UpstreamConfig{Protocols: []string{"dnscrypt"}}
	if err := e.Configure(c); err != nil {
		t.Fatal(err)
	}
	c.Protocols[0] = "odoh"
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.set.protocols[0] != "dnscrypt" {
		t.Fatal("engine settings share the caller's slice")
	}
}

// fullPool admits four routes over two relays and two resolvers.
func fullPool(t *testing.T, o Options) (*Engine, *loopDialer, model.UpstreamConfig) {
	t.Helper()
	c := config([]mockRelay{startRelay(t, "alpha"), startRelay(t, "gamma")},
		[]mockResolver{startResolver(t, "beta", 2, nil), startResolver(t, "delta", 2, nil)})
	c.PoolSize = 4
	d := newDialer("t1", "mullvad")
	e := newEngine(t, d, o, c)
	verify(t, e, d)
	eventually(t, "a full pool", func() bool { return len(liveRoutes(e, "t1")) == 4 && idle(e) })
	return e, d, c
}

func TestLookupWhileRecording(t *testing.T) {
	e, d, _ := fullPool(t, Options{})
	routes := liveRoutes(e, "t1")
	e.mu.Lock()
	tun := e.tunnels["t1"]
	e.mu.Unlock()
	ctx, cancel := context.WithCancel(t.Context())
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ctx.Err() == nil; i++ {
			e.record(tun, routes[i%len(routes)], time.Millisecond, nil)
		}
	}()
	for i := range 50 {
		if _, err := e.lookup(t.Context(), tun, d, "h"+string(rune('a'+i%26))+string(rune('a'+i/26))+".test"); err != nil {
			t.Error(err)
		}
	}
	cancel()
	wg.Wait()
}

func TestConfigureEnforcesNewLimits(t *testing.T) {
	// spoil marks two routes as failing a limit that is about to be set.
	spoil := func(e *Engine, mark func(*route)) (bad, good []*route) {
		routes := liveRoutes(e, "t1")
		e.mu.Lock()
		defer e.mu.Unlock()
		for i, r := range routes {
			if i < 2 {
				mark(r)
				bad = append(bad, r)
			} else {
				good = append(good, r)
			}
		}
		return bad, good
	}
	check := func(t *testing.T, e *Engine, bad, good []*route) {
		t.Helper()
		now := liveRoutes(e, "t1")
		for _, r := range bad {
			if slices.Contains(now, r) {
				t.Errorf("%s no longer qualifies but is live", r.key())
			}
		}
		for _, r := range good {
			if !slices.Contains(now, r) {
				t.Errorf("%s still qualifies but was dropped", r.key())
			}
		}
		eventually(t, "a refill", func() bool { return len(liveRoutes(e, "t1")) == 4 })
	}
	t.Run("max_rtt_ms", func(t *testing.T) {
		e, _, c := fullPool(t, Options{})
		bad, good := spoil(e, func(r *route) { r.rtt = 700 * time.Millisecond })
		c.MaxRTTMillis = 500
		if err := e.Configure(c); err != nil {
			t.Fatal(err)
		}
		check(t, e, bad, good)
	})
	t.Run("dnssec", func(t *testing.T) {
		e, _, c := fullPool(t, Options{})
		bad, good := spoil(e, func(r *route) { r.dnssec = false })
		if err := e.Configure(c); err != nil {
			t.Fatal(err)
		}
		check(t, e, bad, good)
	})
	t.Run("require_distinct_jurisdictions", func(t *testing.T) {
		e, d, c := fullPool(t, Options{})
		// Relays are US, resolvers CH: move everything to one country.
		for i := range c.Relays {
			c.Relays[i].Jurisdiction = "SE"
			c.Resolvers[i].Jurisdiction = "SE"
		}
		c.RequireDistinctJurisdictions = true
		if err := e.Configure(c); err != nil {
			t.Fatal(err)
		}
		if n := len(liveRoutes(e, d.info.ID)); n != 0 {
			t.Fatalf("%d single-jurisdiction routes live", n)
		}
	})
	t.Run("pool_size", func(t *testing.T) {
		e, _, c := fullPool(t, Options{})
		routes := liveRoutes(e, "t1")
		partner := slices.IndexFunc(routes, func(r *route) bool { return operatorDisjoint(routes[0], r) })
		if partner < 0 {
			t.Fatal("missing disjoint fixture route")
		}
		routes[1], routes[partner] = routes[partner], routes[1]
		e.mu.Lock()
		for i, r := range routes {
			r.ewma = time.Duration(i+1) * time.Millisecond
		}
		e.mu.Unlock()
		c.PoolSize = 2
		if err := e.Configure(c); err != nil {
			t.Fatal(err)
		}
		if got := liveRoutes(e, "t1"); !slices.Equal(got, routes[:2]) {
			t.Fatalf("kept %d routes, want the two fastest", len(got))
		}
	})
	// A probe that started under the old limits must not slip a route in.
	t.Run("probe in flight", func(t *testing.T) {
		e, _, c := fullPool(t, Options{})
		old := liveRoutes(e, "t1")[0]
		c.MaxRTTMillis, c.RequireDNSSEC = 500, true
		if err := e.Configure(c); err != nil {
			t.Fatal(err)
		}
		eventually(t, "idle", func() bool { return idle(e) })
		e.mu.Lock()
		defer e.mu.Unlock()
		tun := e.tunnels["t1"]
		tun.routes = nil
		for _, late := range []*route{
			{relay: old.relay, resolver: old.resolver, rtt: 700 * time.Millisecond, dnssec: true},
			{relay: old.relay, resolver: old.resolver, rtt: time.Millisecond},
		} {
			late.relay, late.resolver = e.relays[0], e.resolvers[0]
			e.verdictLocked(tun, late, nil, true)
		}
		if len(tun.routes) != 0 {
			t.Fatal("admitted a route over the current limits")
		}
	})
}

// A certificate near its end must not be fetched again for every query.
func TestExpiringCertificateNotRefetchedPerQuery(t *testing.T) {
	relay, res := startRelay(t, "alpha"), startResolver(t, "beta", 2, nil)
	res.SetCert(upstreamtest.CertOptions{Serial: 1, NotBefore: time.Now().Add(-23 * time.Hour), NotAfter: time.Now().Add(30 * time.Minute)})
	d := newDialer("t1", "mullvad")
	e := newEngine(t, d, Options{}, pairedFixture(config([]mockRelay{relay}, []mockResolver{res})))
	verify(t, e, d)
	before := res.Certs.Load()
	for range 5 {
		resolve(t, e, query("a.test", 1))
	}
	if n := res.Certs.Load() - before; n > 1 {
		t.Fatalf("%d certificate fetches for 5 queries", n)
	}
}

// A tunnel that outlives every usable ODoH key must not keep dead routes.
func TestExpiredODoHKeyRoutesAreDropped(t *testing.T) {
	w := newODoHWorld(t)
	d := newDialer("t1", "mullvad")
	configs := func(context.Context, string) ([]byte, error) { return w.target.Configs(), nil }
	e := newTrustedEngine(t, d, Options{ODoHConfigs: configs, RootCAs: w.ca.Pool(), MaintainInterval: 20 * time.Millisecond}, w.cfg)
	verify(t, e, d)
	eventually(t, "an ODoH route", func() bool { return activeODoH(e, "t1") && idle(e) })
	e.mu.Lock()
	for authority, k := range e.keys {
		k.trusted[0].fetched = time.Now().Add(-25 * time.Hour)
		e.tunnels["t1"].keyTried[authority] = keyAttempt{at: time.Now()}
	}
	e.mu.Unlock()
	eventually(t, "the dead route to go", func() bool { return !activeODoH(e, "t1") })
}

// A list refresh that moves a relay must refill without waiting for a query or
// the maintenance tick.
func TestRefreshRefillsReplacedRoutes(t *testing.T) {
	before, after := startRelay(t, "alpha"), startRelay(t, "alpha")
	res := startResolver(t, "beta", 2, nil)
	d := newDialer("t1", "mullvad")
	e := newEngine(t, d, Options{ListBaseURL: "http://127.0.0.1:0/"}, model.UpstreamConfig{})
	list := func(name, stamp string) {
		st, err := ParseStamp(stamp)
		if err != nil {
			t.Fatal(err)
		}
		e.lists[name] = signedList{entries: map[string][]Stamp{"x": {st}}}
		// A moved port keeps the relay's identity.
		if _, ok := e.pinned[name]; !ok || e.pinned[name].entries["x"] == nil {
			e.pinned[name] = e.lists[name]
		}
	}
	e.mu.Lock()
	e.curated = curated{
		Resolvers: []curatedEntry{{Name: "x", Protocol: "dnscrypt", Operator: "beta"}},
		Relays:    []curatedEntry{{Name: "x", Protocol: "dnscrypt", Operator: "alpha"}},
	}
	e.pinned = map[string]signedList{}
	list(listResolvers, res.hop.Stamp)
	list(listRelays, before.hop.Stamp)
	e.rebuildLocked()
	e.set.maxRTT = time.Second
	e.mu.Unlock()
	verify(t, e, d)
	eventually(t, "idle", func() bool { return idle(e) })

	e.mu.Lock()
	list(listRelays, after.hop.Stamp)
	e.mu.Unlock()
	// The download itself fails; the rebuild applies the lists held.
	offline := &http.Client{Transport: &http.Transport{
		DialContext: func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("offline") },
	}}
	if err := e.RefreshLists(t.Context(), offline); err == nil || !strings.Contains(err.Error(), "offline") {
		t.Fatalf("refresh did not get as far as downloading: %v", err)
	}
	eventually(t, "a route through the new relay", func() bool {
		r := liveRoutes(e, "t1")
		return len(r) == 1 && r[0].relay.stamp.Addr == after.addr
	})
}

func TestTrimMixedPoolKeepsDNSCrypt(t *testing.T) {
	e, _, c := fullPool(t, Options{})
	c.PoolSize = 2
	if err := e.Configure(c); err != nil {
		t.Fatal(err)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.set.protocols = []string{protoDNSCrypt, protoODoH}
	plain := &route{resolver: &server{operator: "plain", stamp: Stamp{Proto: StampDNSCrypt}}, ewma: time.Second}
	odoh := &route{resolver: &server{operator: "odoh", stamp: Stamp{Proto: StampODoHTarget}}, ewma: time.Millisecond}
	other := &route{resolver: &server{operator: "other", stamp: Stamp{Proto: StampODoHTarget}}, ewma: time.Second}
	tun := &tunnel{routes: []*route{odoh, plain, other}}
	e.trimLocked(tun)
	if !slices.Equal(tun.routes, []*route{odoh, plain}) {
		t.Errorf("kept %v, want the fastest ODoH route and one DNSCrypt route", tun.routes)
	}
}
