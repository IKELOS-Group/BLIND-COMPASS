package upstream

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"blind-compass/internal/model"
	"blind-compass/internal/upstream/upstreamtest"
)

// startHTTPS serves h with a certificate for host and returns its address.
func startHTTPS(t *testing.T, ca *upstreamtest.CA, host string, h http.Handler) string {
	t.Helper()
	cfg, err := ca.ServerConfig(host)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h, TLSConfig: cfg, ErrorLog: log.New(io.Discard, "", 0)}
	done := make(chan struct{})
	go func() {
		defer close(done)
		srv.ServeTLS(l, "", "")
	}()
	t.Cleanup(func() { srv.Close(); <-done })
	return l.Addr().String()
}

// odohWorld is one DNSCrypt pair plus an ODoH relay and target.
type odohWorld struct {
	ca         *upstreamtest.CA
	target     *upstreamtest.ODoHTarget
	targetAddr string
	relay      *upstreamtest.ODoHRelay
	cfg        model.UpstreamConfig
}

func newODoHWorld(t *testing.T) odohWorld {
	ca, err := upstreamtest.NewCA()
	if err != nil {
		t.Fatal(err)
	}
	target, err := upstreamtest.NewODoHTarget(nil)
	if err != nil {
		t.Fatal(err)
	}
	targetAddr := startHTTPS(t, ca, "target.test", target)
	relayClient := &http.Client{Transport: &http.Transport{
		DisableKeepAlives: true,
		TLSClientConfig:   &tls.Config{RootCAs: ca.Pool(), ServerName: "target.test"},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, targetAddr)
		},
	}}
	relay := &upstreamtest.ODoHRelay{Client: relayClient}
	relayAddr := startHTTPS(t, ca, "relay.test", relay)
	_, relayPort, _ := net.SplitHostPort(relayAddr)
	_, targetPort, _ := net.SplitHostPort(targetAddr)

	// relay.test exists only in the mock DNSCrypt resolver.
	res := startResolver(t, "beta", 2, func(n string, q *dns.Msg) *dns.Msg {
		r := upstreamtest.StaticHandler(n, q)
		if n := q.Question[0].Name; n == "relay.test." || n == "target.test." {
			r.Answer[0].(*dns.A).A = net.IPv4(127, 0, 0, 1)
		}
		return r
	})
	dcRelay := startRelay(t, "alpha")
	c := config([]mockRelay{dcRelay}, []mockResolver{res})
	c.Protocols = []string{"dnscrypt", "odoh"}
	c.Relays = append(c.Relays, model.HopStamp{Name: "odoh-relay", Operator: "gamma",
		Stamp: upstreamtest.ODoHRelayStamp("", "relay.test:"+relayPort, "/proxy")})
	c.Resolvers = append(c.Resolvers, model.HopStamp{Name: "odoh-target", Operator: "delta",
		Stamp: upstreamtest.ODoHTargetStamp("target.test:"+targetPort, "/dns-query")})
	return odohWorld{ca, target, targetAddr, relay, c}
}

func activeODoH(e *Engine, tunnelID string) bool {
	return slices.ContainsFunc(routesIn(e, routeActive), func(r model.RouteStatus) bool {
		return r.TunnelID == tunnelID && r.Protocol == protoODoH
	})
}

func odohRoute(e *Engine, tunnelID string) (*tunnel, *route, settings) {
	e.mu.Lock()
	defer e.mu.Unlock()
	t := e.tunnels[tunnelID]
	for _, r := range t.routes {
		if r.resolver.protocol() == protoODoH {
			return t, r, e.set
		}
	}
	return t, nil, e.set
}

func odohStatus(e *Engine, tunnelID string) string {
	var s []string
	for _, r := range routesIn(e, routeQuarantined) {
		if r.TunnelID == tunnelID && r.Protocol == protoODoH {
			s = append(s, r.Reason)
		}
	}
	return strings.Join(s, "; ")
}

// idle reports whether no background fill is running.
func idle(e *Engine) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, t := range e.tunnels {
		if t.filling {
			return false
		}
	}
	return true
}

func TestODoHKeyNeverUsedOnFetchingTunnel(t *testing.T) {
	w := newODoHWorld(t)
	a, b := newDialer("a", "mullvad"), newDialer("b", "mullvad")
	e := newEngine(t, a, Options{RootCAs: w.ca.Pool()}, w.cfg)
	verify(t, e, a)
	eventually(t, "the fetch", func() bool { return w.target.Fetches.Load() == 1 && idle(e) })
	if activeODoH(e, "a") {
		t.Fatal("ODoH route on the tunnel that fetched the key")
	}
	if s := odohStatus(e, "a"); !strings.Contains(s, "next rotation") {
		t.Fatalf("status %q", s)
	}
	if w.relay.Queries.Load() != 0 {
		t.Fatal("queried with the tunnel's own key")
	}

	// Scatter: a second tunnel uses a's key at once, fetches its own, and that
	// one serves a.
	verify(t, e, b)
	eventually(t, "ODoH on both", func() bool { return activeODoH(e, "a") && activeODoH(e, "b") })
	if w.target.Fetches.Load() != 2 {
		t.Fatalf("%d fetches", w.target.Fetches.Load())
	}
	host := func() string { _, r, _ := odohRoute(e, "a"); return r.resolver.stamp.Host }()
	e.mu.Lock()
	for _, k := range e.keys[host] {
		for _, id := range []string{"a", "b"} {
			if got := e.usableKeyLocked(host, id); got == nil || (got == k.config && k.fetchedBy == id) {
				t.Errorf("tunnel %s was given its own key", id)
			}
		}
	}
	// Send time: with only a's own key left, its admitted route must not send.
	e.keys[host] = slices.DeleteFunc(e.keys[host], func(k *odohKey) bool { return k.fetchedBy != "a" })
	e.mu.Unlock()
	tun, r, set := odohRoute(e, "a")
	out, err := prepare(query("oblivious.test", dns.TypeA))
	if err != nil {
		t.Fatal(err)
	}
	before := w.relay.Queries.Load()
	if _, err := e.send(t.Context(), tun, set, a, r, out); !errors.Is(err, errNoODoHKey) || w.relay.Queries.Load() != before {
		t.Fatalf("err = %v", err)
	}
}

func TestODoHAfterRotationAndOn401(t *testing.T) {
	w := newODoHWorld(t)
	a, b := newDialer("a", "mullvad"), newDialer("b", "mullvad")
	e := newEngine(t, a, Options{RootCAs: w.ca.Pool()}, w.cfg)
	verify(t, e, a)
	eventually(t, "the fetch", func() bool { return w.target.Fetches.Load() == 1 && idle(e) })
	e.ForgetTunnel("a")
	verify(t, e, b) // rotation: the cache outlives the tunnel
	eventually(t, "ODoH after rotation", func() bool { return activeODoH(e, "b") && idle(e) })

	if err := w.target.Rotate(); err != nil {
		t.Fatal(err)
	}
	tun, r, set := odohRoute(e, "b")
	out, err := prepare(query("oblivious.test", dns.TypeA))
	if err != nil {
		t.Fatal(err)
	}
	fetches := w.target.Fetches.Load()
	var status httpStatus
	if _, err := e.send(t.Context(), tun, set, b, r, out); !errors.As(err, &status) || status != http.StatusUnauthorized {
		t.Fatalf("err = %v", err)
	}
	eventually(t, "the refetch", func() bool { return w.target.Fetches.Load() == fetches+1 && idle(e) })
	if activeODoH(e, "b") {
		t.Fatal("b uses the key it just refetched, or the rejected one")
	}
	if s := odohStatus(e, "b"); !strings.Contains(s, "next rotation") {
		t.Fatalf("status %q", s)
	}
	c := newDialer("c", "mullvad")
	verify(t, e, c)
	eventually(t, "the new key on another tunnel", func() bool { return activeODoH(e, "c") })
}

func TestODoHKeyRefresh(t *testing.T) {
	e, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	tun := func(id string) *tunnel {
		return &tunnel{info: model.TunnelInfo{ID: id}, keyTried: map[string]keyAttempt{}}
	}
	key := func() *odohConfig { return &odohConfig{} }
	v1, v2 := key(), key()
	e.mu.Lock()
	defer e.mu.Unlock()
	e.storeKeyLocked("h", "a", v1)
	if !e.shouldFetchLocked(tun("b"), "h") || e.shouldFetchLocked(tun("a"), "h") {
		t.Fatal("a second tunnel, and only it, should fetch")
	}
	e.keys["h"][0].fetched = time.Now().Add(-13 * time.Hour)
	if !e.shouldFetchLocked(tun("x"), "h") {
		t.Fatal("no refresh after 12 hours")
	}
	// The refresh on x is not used on x; x keeps the previous key.
	e.storeKeyLocked("h", "x", v2)
	if e.usableKeyLocked("h", "x") != v1 || e.usableKeyLocked("h", "a") != v2 {
		t.Fatal("wrong key after refresh")
	}
	e.keys["h"][1].fetched = time.Now().Add(-25 * time.Hour)
	if e.usableKeyLocked("h", "x") != nil {
		t.Fatal("expired key used")
	}
}

func TestODoH(t *testing.T) {
	w := newODoHWorld(t)
	ca, target, targetAddr, relay, c := w.ca, w.target, w.targetAddr, w.relay, w.cfg
	configs := func(context.Context, string) ([]byte, error) { return target.Configs(), nil }
	untouched := func(t *testing.T, d *loopDialer) {
		t.Helper()
		for _, a := range d.dialled() {
			if a == targetAddr {
				t.Fatal("client connected to the ODoH target")
			}
		}
	}

	t.Run("admitted and used", func(t *testing.T) {
		d := newDialer("t1", "mullvad")
		e := newEngine(t, d, Options{ODoHConfigs: configs, RootCAs: ca.Pool()}, c)
		verify(t, e, d)
		eventually(t, "an ODoH route", func() bool { return activeODoH(e, "t1") })
		tun, odoh, set := odohRoute(e, "t1")
		out, err := prepare(query("oblivious.test", dns.TypeA))
		if err != nil {
			t.Fatal(err)
		}
		r, err := e.send(t.Context(), tun, set, d, odoh, out)
		if err != nil || len(r.Answer) != 1 {
			t.Fatal(r, err)
		}
		if relay.Queries.Load() < 9 || target.Queries.Load() < 9 {
			t.Fatal("queries did not go through the relay")
		}
		untouched(t, d)

	})

	t.Run("untrusted certificate", func(t *testing.T) {
		other, err := upstreamtest.NewCA()
		if err != nil {
			t.Fatal(err)
		}
		d := newDialer("t1", "mullvad")
		e := newEngine(t, d, Options{ODoHConfigs: configs, RootCAs: other.Pool()}, c)
		verify(t, e, d)
		eventually(t, "the fill", func() bool { return idle(e) })
		if activeODoH(e, "t1") {
			t.Fatal("admitted over unverified TLS")
		}
		if !strings.Contains(reasons(e), "certificate") {
			t.Fatal(reasons(e))
		}
	})

	t.Run("opt-in", func(t *testing.T) {
		off := c
		off.Protocols = nil
		d := newDialer("t1", "mullvad")
		e := newEngine(t, d, Options{RootCAs: ca.Pool()}, off)
		verify(t, e, d)
		eventually(t, "the fill", func() bool { return idle(e) })
		if got := routesIn(e, routeActive); len(got) != 1 || got[0].Protocol != protoDNSCrypt || odohStatus(e, "t1") != "" {
			t.Fatalf("%+v %q", got, odohStatus(e, "t1"))
		}
		untouched(t, d)
	})

	t.Run("needs DNSCrypt routes", func(t *testing.T) {
		only := c
		only.Protocols = []string{"odoh"}
		d := newDialer("t1", "mullvad")
		e := newEngine(t, d, Options{ODoHConfigs: configs, RootCAs: ca.Pool()}, only)
		if err := e.VerifyTunnel(t.Context(), d); !errors.Is(err, model.ErrNoRoute) {
			t.Fatalf("err = %v", err)
		}
		if len(d.dialled()) != 0 {
			t.Fatal(d.dialled())
		}
		builtin := newEngine(t, d, Options{RootCAs: ca.Pool()}, only)
		_ = builtin.VerifyTunnel(t.Context(), d)
		if s := odohStatus(builtin, "t1"); !strings.Contains(s, `needs "dnscrypt"`) {
			t.Fatalf("status %q", s)
		}
	})
}

func TestTwoHop(t *testing.T) {
	ca, err := upstreamtest.NewCA()
	if err != nil {
		t.Fatal(err)
	}
	doh := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		buf, err := io.ReadAll(req.Body)
		q := new(dns.Msg)
		if err != nil || q.Unpack(buf) != nil || len(buf)%128 != 0 {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		b, _ := upstreamtest.StaticHandler("https", q).Pack()
		w.Header().Set("Content-Type", dohContentType)
		w.Write(b)
	})
	dohAddr := startHTTPS(t, ca, "doh.test", doh)
	res := startResolver(t, "beta", 2, nil)
	for proto, hop := range map[string]model.HopStamp{
		"dnscrypt": res.hop,
		"doh":      {Name: "doh", Operator: "delta", Stamp: upstreamtest.DoHStamp(dohAddr, "doh.test", "/dns-query")},
	} {
		t.Run(proto, func(t *testing.T) {
			c := config(nil, nil)
			c.Hops, c.Protocols = model.TwoHop, []string{proto}
			c.Resolvers = []model.HopStamp{hop}
			d := newDialer("t1", "mullvad")
			e := newEngine(t, d, Options{RootCAs: ca.Pool()}, c)
			verify(t, e, d)
			_, ri := resolve(t, e, query("a.test", dns.TypeA))
			if ri.Relay != "" || ri.Protocol != proto {
				t.Fatalf("%+v", ri)
			}
		})
	}
}
