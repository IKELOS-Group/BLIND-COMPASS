package upstream

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"blind-compass/internal/model"
	"blind-compass/internal/upstream/upstreamtest"
)

// startHTTPS serves h with a certificate for host and returns its address.
func startHTTPS(t *testing.T, ca *upstreamtest.CA, host string, h http.Handler, setup ...func(*http.Server)) string {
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
	for _, f := range setup {
		f(srv)
	}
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

func newODoHWorld(t *testing.T, rewrite ...func(*dns.Msg)) odohWorld {
	t.Helper()
	return newODoHWorldWithRelay(t, nil, rewrite...)
}

func newODoHWorldWithRelay(t *testing.T, configureRelay func(*http.Server), rewrite ...func(*dns.Msg)) odohWorld {
	t.Helper()
	return newODoHWorldServing(t, nil, configureRelay, rewrite...)
}

// newODoHWorldServing also chooses what the ODoH target answers.
func newODoHWorldServing(t *testing.T, answers upstreamtest.Handler, configureRelay func(*http.Server), rewrite ...func(*dns.Msg)) odohWorld {
	t.Helper()
	ca, err := upstreamtest.NewCA()
	if err != nil {
		t.Fatal(err)
	}
	target, err := upstreamtest.NewODoHTarget(answers)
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
	relayAddr := startHTTPS(t, ca, "relay.test", relay, func(s *http.Server) {
		if configureRelay != nil {
			configureRelay(s)
		}
	})
	_, relayPort, _ := net.SplitHostPort(relayAddr)
	_, targetPort, _ := net.SplitHostPort(targetAddr)

	// relay.test exists only in the mock DNSCrypt resolver.
	res := startResolver(t, "beta", 2, func(n string, q *dns.Msg) *dns.Msg {
		r := upstreamtest.StaticHandler(n, q)
		if q.Question[0].Qtype == dns.TypeA {
			switch q.Question[0].Name {
			case "relay.test.":
				r.Answer[0].(*dns.A).A = fixtureODoHRelay.AsSlice()
			case "target.test.":
				r.Answer[0].(*dns.A).A = fixtureODoHTarget.AsSlice()
			}
		}
		for _, f := range rewrite {
			f(r)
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
	c.Relays = append(c.Relays, upstreamtest.AlternateOperator(dcRelay.hop))
	c.Resolvers = append(c.Resolvers, upstreamtest.AlternateOperator(res.hop))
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

func TestODoHKeyUsedOnBothConfirmingExits(t *testing.T) {
	w := newODoHWorld(t)
	a, b := odohExitDialer("a", 1), odohExitDialer("b", 2)
	o := Options{RootCAs: w.ca.Pool()}
	advance := odohTestClock(&o)
	e := newEngine(t, a, o, w.cfg)
	verify(t, e, a)
	eventually(t, "first fetch", func() bool { return w.target.Fetches.Load() == 1 && idle(e) })
	verify(t, e, b)
	eventually(t, "second tunnel's DNSCrypt fill", func() bool { return idle(e) })
	if w.target.Fetches.Load() != 1 || activeODoH(e, "a") || activeODoH(e, "b") || w.relay.Queries.Load() != 0 {
		t.Fatal("used or confirmed the key before its scheduled time")
	}
	advance(2 * time.Minute)
	eventually(t, "both exits can use the confirmed key", func() bool {
		return w.target.Fetches.Load() == 2 && activeODoH(e, "a") && activeODoH(e, "b")
	})
	for _, d := range []*loopDialer{a, b} {
		tun, r, set := odohRoute(e, d.info.ID)
		if _, err := e.send(t.Context(), tun, set, d, r, query("agreed.test", dns.TypeA)); err != nil {
			t.Fatalf("exit %s could not send on the confirmed key: %v", d.info.Name, err)
		}
	}
}

func TestODoHAfterRotationAndOn401(t *testing.T) {
	w := newODoHWorld(t)
	a, b, c := odohExitDialer("a", 1), odohExitDialer("b", 2), odohExitDialer("c", 3)
	o := Options{RootCAs: w.ca.Pool()}
	advance := odohTestClock(&o)
	e := newEngine(t, a, o, w.cfg)
	verify(t, e, a)
	eventually(t, "the first fetch", func() bool { return w.target.Fetches.Load() == 1 && idle(e) })
	e.ForgetTunnel("a")
	verify(t, e, b)
	advance(2 * time.Minute)
	eventually(t, "ODoH after distinct exit confirms", func() bool { return activeODoH(e, "b") && idle(e) })

	if err := w.target.Rotate(); err != nil {
		t.Fatal(err)
	}
	tun, r, set := odohRoute(e, "b")
	var status httpStatus
	if _, err := e.send(t.Context(), tun, set, b, r, query("rotated.test", dns.TypeA)); !errors.As(err, &status) || status != http.StatusUnauthorized {
		t.Fatalf("err = %v", err)
	}
	if !activeODoH(e, "b") {
		t.Fatal("a relay's 401 revoked the key before the target could confirm a change")
	}
	advance(time.Minute)
	eventually(t, "independent fetch confirms rotation", func() bool { return w.target.Fetches.Load() == 3 && idle(e) })
	if activeODoH(e, "b") {
		t.Fatal("the old key survived independent confirmation of rotation")
	}
	verify(t, e, c)
	eventually(t, "the third tunnel's DNSCrypt fill", func() bool { return idle(e) })
	if activeODoH(e, "b") || activeODoH(e, "c") || w.target.Fetches.Load() != 3 {
		t.Fatal("the replacement was confirmed before its scheduled fetch")
	}
	advance(2 * time.Minute)
	eventually(t, "the replacement has two agreeing exits", func() bool {
		return w.target.Fetches.Load() == 4 && activeODoH(e, "b") && activeODoH(e, "c")
	})
}

func TestODoHKeyRefresh(t *testing.T) {
	o := Options{}
	advance := odohTestClock(&o)
	e := newEngine(t, nil, o, model.UpstreamConfig{})
	a, b := odohExitDialer("a", 1), odohExitDialer("b", 2)
	v1 := &odohConfig{}
	e.mu.Lock()
	defer e.mu.Unlock()
	k := &odohTrust{}
	e.keys[odohAuthority("h")] = k
	first := o.ODoHNow()
	k.trusted = [2]odohVote{{exitIdentity(a.info), v1, first}, {exitIdentity(b.info), v1, first.Add(2 * time.Minute)}}
	advance(odohRefreshAfter - time.Second)
	if e.shouldFetchLocked(&tunnel{info: a.info}, "h") {
		t.Fatal("key refresh started too early")
	}
	advance(time.Second)
	if !e.shouldFetchLocked(&tunnel{info: a.info}, "h") || e.usableKeyLocked("h", a.info) != v1 {
		t.Fatal("expected to refresh a still usable key")
	}
	e.observeKeyLocked(k, odohVote{exitIdentity(a.info), v1, o.ODoHNow()})
	if e.shouldFetchLocked(&tunnel{info: b.info}, "h") || e.usableKeyLocked("h", b.info) != v1 {
		t.Fatal("refresh should wait for jitter while the confirmed key stays usable")
	}
	advance(odohMaxAge - odohRefreshAfter)
	if e.usableKeyLocked("h", b.info) != nil {
		t.Fatal("key outlived its oldest confirming fetch")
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
		e := newTrustedEngine(t, d, Options{ODoHConfigs: configs, RootCAs: ca.Pool()}, c)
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
		e := newTrustedEngine(t, d, Options{ODoHConfigs: configs, RootCAs: other.Pool()}, c)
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
		if got := routesIn(e, routeActive); len(got) < 2 || slices.ContainsFunc(got, func(r model.RouteStatus) bool { return r.Protocol != protoDNSCrypt }) || odohStatus(e, "t1") != "" {
			t.Fatalf("%+v %q", got, odohStatus(e, "t1"))
		}
		untouched(t, d)
	})

	t.Run("needs DNSCrypt routes", func(t *testing.T) {
		only := c
		only.Protocols = []string{"odoh"}
		d := newDialer("t1", "mullvad")
		e := newTrustedEngine(t, d, Options{ODoHConfigs: configs, RootCAs: ca.Pool()}, only)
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
			c.Resolvers = []model.HopStamp{hop, upstreamtest.AlternateOperator(hop)}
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

func TestODoHNetworkAdmission(t *testing.T) {
	extra := netip.MustParseAddr("2001:db8::2")
	for _, tc := range []struct {
		name, literal string
		extraAddress  bool
		noTarget      bool
	}{
		{name: "resolved relay", literal: "target"},
		{name: "resolved target", literal: "relay"},
		{name: "second target address", literal: "relay", extraAddress: true},
		{name: "unresolved target", literal: "relay", noTarget: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newODoHWorld(t, func(resp *dns.Msg) {
				q := resp.Question[0]
				if q.Name == "target.test." {
					if tc.noTarget {
						resp.Answer = nil
					}
					if tc.extraAddress && q.Qtype == dns.TypeAAAA {
						resp.Answer = []dns.RR{&dns.AAAA{
							Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 300},
							AAAA: extra.AsSlice(),
						}}
					}
				}
			})
			if tc.literal == "target" {
				w.cfg.Resolvers[1].Stamp = upstreamtest.ODoHTargetStamp(w.targetAddr, "/dns-query")
			} else {
				stamp, err := ParseStamp(w.cfg.Relays[1].Stamp)
				if err != nil {
					t.Fatal(err)
				}
				_, port := hostPort(stamp.Host)
				w.cfg.Relays[1].Stamp = upstreamtest.ODoHRelayStamp(
					netip.AddrPortFrom(fixtureODoHRelay, port).String(), stamp.Host, stamp.Path)
			}
			d := newDialer("t1", "mullvad")
			e := newTrustedEngine(t, d, Options{
				ODoHConfigs: func(context.Context, string) ([]byte, error) { return w.target.Configs(), nil },
				RootCAs:     w.ca.Pool(),
				LookupASN: func(addr netip.Addr) (uint32, bool) {
					if addr == extra {
						return upstreamtest.FixtureASN(fixtureODoHRelay)
					}
					if !tc.extraAddress && addr == fixtureODoHRelay {
						if tc.literal == "target" {
							return upstreamtest.FixtureASN(fixtureResolver)
						}
						return upstreamtest.FixtureASN(fixtureODoHTarget)
					}
					return upstreamtest.FixtureASN(addr)
				},
			}, w.cfg)
			verify(t, e, d)
			want, code := "relay and resolver share a network", rejectedNetworkOverlap
			if tc.noTarget {
				want, code = "network of the resolver is unknown", rejectedNetworkUnknown
			}
			eventually(t, want, func() bool { return strings.Contains(odohStatus(e, "t1"), want) })
			e.mu.Lock()
			rejected := e.tunnels["t1"].bad["odoh-relay|odoh-target"].reason
			e.mu.Unlock()
			if rejected != code || activeODoH(e, "t1") || w.relay.Queries.Load() != 0 {
				t.Fatalf("rejection %q, active %v, relay queries %d", rejected, activeODoH(e, "t1"), w.relay.Queries.Load())
			}
		})
	}
}
