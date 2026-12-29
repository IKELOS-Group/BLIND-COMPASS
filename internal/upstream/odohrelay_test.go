package upstream

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"blind-compass/internal/model"
	"blind-compass/internal/upstream/upstreamtest"
)

func TestHTTPSRejectsTLS12(t *testing.T) {
	tls12 := func(s *http.Server) {
		s.TLSConfig.MinVersion, s.TLSConfig.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
	}
	t.Run("relay admission", func(t *testing.T) {
		w := newODoHWorldWithRelay(t, tls12)
		d := newDialer("vpn", "mullvad")
		e := newTrustedEngine(t, d, Options{RootCAs: w.ca.Pool(), ODoHConfigs: func(context.Context, string) ([]byte, error) {
			return w.target.Configs(), nil
		}}, w.cfg)
		verify(t, e, d)
		eventually(t, "TLS 1.2 relay refusal", func() bool { return strings.Contains(reasons(e), "protocol version") })
		if activeODoH(e, "vpn") || w.relay.Queries.Load() != 0 {
			t.Fatal("used a TLS 1.2 relay")
		}
	})
	t.Run("one-off target fetch and DoH", func(t *testing.T) {
		ca, err := upstreamtest.NewCA()
		if err != nil {
			t.Fatal(err)
		}
		addr := startHTTPS(t, ca, "https.test", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			t.Error("sent HTTP over TLS 1.2")
		}), tls12)
		e := newEngine(t, nil, Options{RootCAs: ca.Pool()}, model.UpstreamConfig{})
		d := newDialer("vpn", "mullvad")
		_, port := hostPort(addr)
		// Use the named fixture's literal address for DoH and IP authority
		// for the key fetch. Both must fail TLS negotiation before HTTP.
		h, err := e.hop(t.Context(), nil, d, Stamp{Host: "https.test", Addr: addr, Path: "/dns-query"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := exchangeDoH(t.Context(), d, ca.Pool(), h, query("a.test", dns.TypeA)); err == nil || !strings.Contains(err.Error(), "protocol version") {
			t.Fatalf("DoH error = %v", err)
		}
		if _, err := e.fetchKey(t.Context(), nil, d, &server{operator: "target", stamp: Stamp{Host: fmt.Sprintf("127.0.0.1:%d", port)}}); err == nil || !strings.Contains(err.Error(), "protocol version") {
			t.Fatalf("key fetch error = %v", err)
		}
	})
}

func TestODoHRelayConnectionLifecycle(t *testing.T) {
	opened, closed := make(chan net.Conn, 16), make(chan net.Conn, 16)
	started, finished := make(chan struct{}, 1), make(chan struct{}, 1)
	var block atomic.Bool
	w := newODoHWorldWithRelay(t, func(s *http.Server) {
		s.ConnState = func(c net.Conn, state http.ConnState) {
			switch state {
			case http.StateNew:
				opened <- c
			case http.StateClosed:
				closed <- c
			}
		}
		next := s.Handler
		s.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.ProtoMajor != 2 || r.Header.Get("User-Agent") != "" {
				t.Errorf("relay received %s with User-Agent %q", r.Proto, r.Header.Get("User-Agent"))
			}
			if block.Swap(false) {
				started <- struct{}{}
				<-r.Context().Done()
				finished <- struct{}{}
				return
			}
			next.ServeHTTP(w, r)
		})
	})
	a, b := newDialer("vpn-a", "mullvad"), newDialer("vpn-b", "mullvad")
	e := newTrustedEngine(t, a, Options{RootCAs: w.ca.Pool(), ODoHConfigs: func(context.Context, string) ([]byte, error) {
		return w.target.Configs(), nil
	}}, w.cfg)
	waitConn := func(ch <-chan net.Conn) net.Conn {
		t.Helper()
		select {
		case c := <-ch:
			return c
		case <-time.After(3 * time.Second):
			t.Fatal("expected a relay connection state change")
			return nil
		}
	}
	verify(t, e, a)
	eventually(t, "first ODoH route", func() bool { return activeODoH(e, a.info.ID) && idle(e) })
	tun, r, set := odohRoute(e, a.info.ID)
	first := waitConn(opened)
	if got := w.relay.Queries.Load(); got != burstSize {
		t.Fatalf("relay saw %d requests during the %d-query probe", got, burstSize)
	}
	for range 2 {
		if _, err := e.send(t.Context(), tun, set, a, r, query("pooled.test", dns.TypeA)); err != nil {
			t.Fatal(err)
		}
	}
	if len(opened) != 0 || w.relay.Queries.Load() != burstSize+2 {
		t.Fatal("probe and queries did not share one relay connection")
	}
	verify(t, e, b)
	eventually(t, "second ODoH route", func() bool { return activeODoH(e, b.info.ID) && idle(e) })
	second := waitConn(opened)
	if first == second || len(opened) != 0 {
		t.Fatal("relay connections were not scoped to individual tunnels")
	}

	block.Store(true)
	result := make(chan error, 1)
	go func() {
		_, err := e.send(t.Context(), tun, set, a, r, query("blocked.test", dns.TypeA))
		result <- err
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("relay request did not start")
	}
	e.ForgetTunnel(a.info.ID)
	if got := waitConn(closed); got != first {
		t.Fatal("forgetting the first tunnel closed the wrong connection")
	}
	select {
	case err := <-result:
		if err == nil {
			t.Fatal("request survived tunnel closure")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("request goroutine outlived the tunnel")
	}
	select {
	case <-finished:
	case <-time.After(3 * time.Second):
		t.Fatal("relay handler was not canceled")
	}

	w.cfg.ODoHShare = new(0)
	if err := e.Configure(w.cfg); err != nil {
		t.Fatal(err)
	}
	if activeODoH(e, b.info.ID) || waitConn(closed) != second {
		t.Fatal("removing the last route did not close its connection")
	}
	w.cfg.ODoHShare = nil
	if err := e.Configure(w.cfg); err != nil {
		t.Fatal(err)
	}
	eventually(t, "ODoH route after re-enabling", func() bool { return activeODoH(e, b.info.ID) && idle(e) })
	third := waitConn(opened)
	if err := e.Close(); err != nil {
		t.Fatal(err)
	}
	if waitConn(closed) != third {
		t.Fatal("the relay connection survived engine shutdown")
	}
}

func TestODoHRelayRetriesLostConnection(t *testing.T) {
	type connKey struct{}
	var accepts, attempts, drop atomic.Int64
	var resumed atomic.Bool
	w := newODoHWorldWithRelay(t, func(s *http.Server) {
		s.ConnState = func(c net.Conn, state http.ConnState) {
			if state == http.StateNew {
				accepts.Add(1)
			}
		}
		s.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, connKey{}, c)
		}
		next := s.Handler
		s.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts.Add(1)
			if remaining := drop.Load(); remaining > 0 && drop.CompareAndSwap(remaining, remaining-1) {
				_, _ = io.Copy(io.Discard, r.Body)
				_ = r.Context().Value(connKey{}).(net.Conn).Close()
				return
			}
			if r.TLS.DidResume {
				resumed.Store(true)
			}
			next.ServeHTTP(w, r)
		})
	})
	d := newDialer("vpn", "mullvad")
	e := newTrustedEngine(t, d, Options{RootCAs: w.ca.Pool(), ODoHConfigs: func(context.Context, string) ([]byte, error) {
		return w.target.Configs(), nil
	}}, w.cfg)
	verify(t, e, d)
	eventually(t, "ODoH route", func() bool { return activeODoH(e, d.info.ID) && idle(e) })
	tun, r, set := odohRoute(e, d.info.ID)

	for _, losses := range []int64{1, 2} {
		drop.Store(losses)
		before := attempts.Load()
		beforeAccepts := accepts.Load()
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		_, err := e.send(ctx, tun, set, d, r, query("retry.test", dns.TypeA))
		cancel()
		if (err != nil) != (losses == 2) || attempts.Load()-before != 2 || accepts.Load()-beforeAccepts != 1 {
			t.Fatalf("losses %d: attempts %d, new connections %d, err %v", losses, attempts.Load()-before, accepts.Load()-beforeAccepts, err)
		}
	}
	if !resumed.Load() {
		t.Fatal("the replacement relay connection did not resume TLS")
	}
}

func TestODoHDecryptionFailureRefetchAndRetry(t *testing.T) {
	w := newODoHWorld(t)
	a, b := odohExitDialer("vpn-a", 1), odohExitDialer("vpn-b", 2)
	o := Options{RootCAs: w.ca.Pool()}
	advance := odohTestClock(&o)
	e := newEngine(t, b, o, w.cfg)
	verify(t, e, a)
	eventually(t, "key fetch on a", func() bool { return w.target.Fetches.Load() == 1 && idle(e) })
	e.ForgetTunnel(a.info.ID)
	verify(t, e, b)
	advance(2 * time.Minute)
	eventually(t, "ODoH after rotation", func() bool { return activeODoH(e, b.info.ID) && idle(e) })
	e.mu.Lock()
	for _, r := range e.tunnels[b.info.ID].routes {
		r.ewma = time.Second
		if isODoH(r) {
			r.ewma = time.Nanosecond
		}
	}
	e.mu.Unlock()
	_, odoh, _ := odohRoute(e, b.info.ID)
	before := w.target.Fetches.Load()
	w.target.CorruptNext.Store(true)
	// Exploration may occasionally try DNSCrypt first despite the scores.
	for range 16 {
		_, route := resolve(t, e, query("corrupt.test", dns.TypeA))
		if !w.target.CorruptNext.Load() {
			if route.Protocol != protoDNSCrypt {
				t.Fatalf("corrupt response was not retried over DNSCrypt: %+v", route)
			}
			break
		}
	}
	if w.target.CorruptNext.Load() {
		t.Fatal("no ODoH query tested the corrupt response")
	}
	advance(time.Minute)
	eventually(t, "key refetch", func() bool { return w.target.Fetches.Load() == before+1 && idle(e) })
	e.mu.Lock()
	failures := odoh.failures
	e.mu.Unlock()
	if !activeODoH(e, b.info.ID) || failures != 1 {
		t.Fatalf("direct fetch confirmed the original key; route failures = %d", failures)
	}
}

func TestDirectTunnelUsesOnlyDNSCrypt(t *testing.T) {
	w := newODoHWorld(t)
	direct, vpn, other := newDialer("direct", "direct"), odohExitDialer("vpn", 1), odohExitDialer("other", 2)
	direct.info.Direct = true
	o := Options{RootCAs: w.ca.Pool()}
	advance := odohTestClock(&o)
	e := newEngine(t, direct, o, w.cfg)
	verify(t, e, direct)
	eventually(t, "direct fill", func() bool { return idle(e) })
	if w.target.Fetches.Load() != 0 || activeODoH(e, direct.info.ID) {
		t.Fatal("direct tunnel fetched a target key or admitted ODoH")
	}
	verify(t, e, vpn)
	eventually(t, "VPN key fetch", func() bool { return w.target.Fetches.Load() == 1 && idle(e) })
	verify(t, e, other)
	advance(2 * time.Minute)
	eventually(t, "VPN exits confirm the key", func() bool { return activeODoH(e, vpn.info.ID) && idle(e) })
	before := w.relay.Queries.Load()
	e.mu.Lock()
	tun := e.tunnels[direct.info.ID]
	stale := &route{relay: e.relays[1], resolver: e.resolvers[1]}
	set := e.set
	directKey := e.usableKeyLocked(stale.resolver.stamp.Host, direct.info)
	tun.routes = append(tun.routes, stale)
	e.mu.Unlock()
	if !isODoH(stale) || directKey != nil {
		t.Fatal("expected a stale ODoH route with no usable key on direct egress")
	}
	if _, err := e.send(t.Context(), tun, set, direct, stale, query("direct.test", dns.TypeA)); !errors.Is(err, errDirectODoH) {
		t.Fatalf("direct ODoH send = %v", err)
	}
	if activeODoH(e, direct.info.ID) {
		t.Fatal("direct send did not evict the stale route")
	}

	e.mu.Lock()
	tun.routes = append(tun.routes, stale)
	e.mu.Unlock()
	eventually(t, "maintenance evicts direct ODoH routes", func() bool { return !activeODoH(e, direct.info.ID) })
	_, info := resolve(t, e, query("direct.test", dns.TypeA))
	if info.Protocol != protoDNSCrypt || w.relay.Queries.Load() != before || w.target.Fetches.Load() != 2 ||
		odohStatus(e, direct.info.ID) != "" {
		t.Fatalf("direct fallback = %+v, relay queries = %d, key fetches = %d",
			info, w.relay.Queries.Load(), w.target.Fetches.Load())
	}
}

func TestODoHProbeExcludesTLSHandshake(t *testing.T) {
	const handshakeDelay = 600 * time.Millisecond
	w := newODoHWorldWithRelay(t, func(s *http.Server) {
		s.TLSConfig.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			timer := time.NewTimer(handshakeDelay)
			defer timer.Stop()
			select {
			case <-timer.C:
				return nil, nil
			case <-hello.Context().Done():
				return nil, hello.Context().Err()
			}
		}
	})
	w.cfg.MaxRTTMillis = 500
	d := newDialer("vpn", "mullvad")
	e := newTrustedEngine(t, d, Options{RootCAs: w.ca.Pool(), ODoHConfigs: func(context.Context, string) ([]byte, error) {
		return w.target.Configs(), nil
	}}, w.cfg)
	verify(t, e, d)
	eventually(t, "route admitted below the handshake delay", func() bool {
		return activeODoH(e, d.info.ID) && idle(e)
	})
}

func TestODoHHTTPFailuresKeepKey(t *testing.T) {
	var failure atomic.Int64
	w := newODoHWorldWithRelay(t, func(s *http.Server) {
		next := s.Handler
		s.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch failure.Load() {
			case 1:
				http.Error(w, "try again", http.StatusBadGateway)
			case 2:
				w.Write([]byte("unexpected content type"))
			case 3:
				w.Header().Set("Content-Type", odohContentType)
				w.Write([]byte("invalid ODoH framing"))
			default:
				next.ServeHTTP(w, r)
			}
		})
	})
	var fetches atomic.Int64
	d := newDialer("vpn", "mullvad")
	e := newTrustedEngine(t, d, Options{RootCAs: w.ca.Pool(), ODoHConfigs: func(context.Context, string) ([]byte, error) {
		fetches.Add(1)
		return w.target.Configs(), nil
	}}, w.cfg)
	verify(t, e, d)
	eventually(t, "ODoH route", func() bool { return activeODoH(e, d.info.ID) && idle(e) })
	tun, r, set := odohRoute(e, d.info.ID)
	for _, bad := range []int64{1, 2, 3} {
		failure.Store(bad)
		if _, err := e.send(t.Context(), tun, set, d, r, query("failure.test", dns.TypeA)); err == nil || isODoHKeyFailure(err) {
			t.Fatalf("failure %d: %v", bad, err)
		}
	}
	if fetches.Load() != 1 || !activeODoH(e, d.info.ID) || !idle(e) {
		t.Fatal("an HTTP response failure invalidated the key")
	}
}

func TestODoHPoolShare(t *testing.T) {
	for _, tc := range []struct {
		name     string
		share    int
		want     int
		noConfig bool
	}{
		{name: "off", share: 0, want: 0},
		{name: "half", share: 50, want: 3},
		{name: "full keeps a DNSCrypt slot", share: 100, want: 5},
		{name: "unused slots go back to DNSCrypt", share: 50, want: 0, noConfig: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newODoHWorld(t)
			w.cfg.PoolSize = 6
			w.cfg.ODoHShare = new(tc.share)
			plain, oblivious := w.cfg.Resolvers[0], w.cfg.Resolvers[1]
			for i := 1; i < 6; i++ {
				plain.Name = fmt.Sprintf("dnscrypt-%d", i)
				oblivious.Name = fmt.Sprintf("odoh-%d", i)
				w.cfg.Resolvers = append(w.cfg.Resolvers, plain, oblivious)
			}
			d := newDialer("vpn", "mullvad")
			var fetches atomic.Int64
			makeEngine := newTrustedEngine
			if tc.noConfig || tc.share == 0 {
				makeEngine = newEngine
			}
			e := makeEngine(t, d, Options{RootCAs: w.ca.Pool(), ODoHConfigs: func(context.Context, string) ([]byte, error) {
				fetches.Add(1)
				if tc.noConfig {
					return nil, errors.New("no key available")
				}
				return w.target.Configs(), nil
			}}, w.cfg)
			verify(t, e, d)
			eventually(t, "full pool", func() bool { return len(liveRoutes(e, d.info.ID)) == w.cfg.PoolSize && idle(e) })
			if got := countODoH(liveRoutes(e, d.info.ID)); got != tc.want {
				t.Fatalf("admitted %d ODoH routes, want %d", got, tc.want)
			}
			if tc.share == 0 && fetches.Load() != 0 {
				t.Fatal("fetched a key with ODoH disabled")
			}
		})
	}
}
