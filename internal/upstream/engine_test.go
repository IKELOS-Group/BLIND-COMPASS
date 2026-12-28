package upstream

import (
	"context"
	"errors"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"blind-compass/internal/model"
	"blind-compass/internal/upstream/upstreamtest"
)

func TestDNSCryptThroughRelay(t *testing.T) {
	for name, es := range map[string]uint16{"xsalsa20": 1, "xchacha20": 2, "xwing": 3} {
		t.Run(name, func(t *testing.T) {
			relay, res := startRelay(t, "alpha"), startResolver(t, "beta", es, nil)
			d := newDialer("t1", "mullvad")
			e := newEngine(t, d, Options{}, config([]mockRelay{relay}, []mockResolver{res}))
			verify(t, e, d)

			q := query("Example.COM", dns.TypeA)
			r, ri := resolve(t, e, q)
			if r.Id != q.Id || r.Question[0].Name != "Example.COM." || len(r.Answer) != 1 || r.IsEdns0() != nil {
				t.Fatalf("bad response: %v", r)
			}
			if ri.Relay != "relay-alpha" || ri.Resolver != "res-beta" || ri.Protocol != "dnscrypt" || ri.VPNOperator != "mullvad" {
				t.Fatalf("route %+v", ri)
			}
			for _, a := range d.dialled() {
				if a != relay.addr {
					t.Fatalf("dialled %s, which skips the relay %s", a, relay.addr)
				}
			}
			if got := routesIn(e, routeActive); len(got) != 1 || !got[0].DNSSEC || got[0].Queries != 1 {
				t.Fatalf("status %+v", got)
			}
		})
	}
}

func TestTruncationRetriesOverTCPThroughRelay(t *testing.T) {
	big := func(n string, q *dns.Msg) *dns.Msg {
		r := upstreamtest.StaticHandler(n, q)
		if q.Question[0].Qtype == dns.TypeTXT {
			for range 12 {
				r.Answer = append(r.Answer, &dns.TXT{
					Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
					Txt: []string{strings.Repeat("x", 200)},
				})
			}
		}
		return r
	}
	for name, es := range map[string]uint16{"xchacha20": 2, "xwing": 3} {
		t.Run(name, func(t *testing.T) {
			relay, res := startRelay(t, "alpha"), startResolver(t, "beta", es, big)
			d := newDialer("t1", "mullvad")
			e := newEngine(t, d, Options{}, config([]mockRelay{relay}, []mockResolver{res}))
			verify(t, e, d)
			r, _ := resolve(t, e, query("big.test", dns.TypeTXT))
			if len(r.Answer) != 12 || r.Truncated {
				t.Fatalf("answers %d truncated %v", len(r.Answer), r.Truncated)
			}
			if relay.TCP.Load() == 0 || res.TCP.Load() == 0 {
				t.Fatal("no TCP retry through the relay")
			}
			for _, a := range d.dialled() {
				if a != relay.addr {
					t.Fatalf("dialled %s directly", a)
				}
			}
		})
	}
}

func TestClientDataIsStripped(t *testing.T) {
	var seen atomic.Pointer[dns.Msg]
	res := startResolver(t, "beta", 2, func(n string, q *dns.Msg) *dns.Msg {
		if strings.EqualFold(q.Question[0].Name, "private.test.") {
			seen.Store(q.Copy())
		}
		return upstreamtest.StaticHandler(n, q)
	})
	relay := startRelay(t, "alpha")
	d := newDialer("t1", "mullvad")
	e := newEngine(t, d, Options{}, config([]mockRelay{relay}, []mockResolver{res}))
	verify(t, e, d)

	q := query("private.test", dns.TypeA)
	q.SetEdns0(4096, true)
	q.IsEdns0().Option = []dns.EDNS0{
		&dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: []byte{10, 1, 2, 0}},
		&dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: "0123456789abcdef"},
		&dns.EDNS0_NSID{Code: dns.EDNS0NSID},
	}
	q.Extra = append(q.Extra, &dns.TXT{Hdr: dns.RR_Header{Name: "client.", Rrtype: dns.TypeTXT, Class: dns.ClassINET}, Txt: []string{"host"}})
	r, _ := resolve(t, e, q)

	got := seen.Load()
	if got == nil {
		t.Fatal("resolver saw nothing")
	}
	if o := got.IsEdns0(); o == nil || len(o.Option) != 0 || !o.Do() || len(got.Extra) != 1 {
		t.Fatalf("leaked extras: %v", got)
	}
	if o := r.IsEdns0(); o == nil || !o.Do() || r.Id != q.Id {
		t.Fatalf("client view not restored: %v", r)
	}
	if len(q.IsEdns0().Option) != 3 {
		t.Fatal("caller's query was modified")
	}
}

func TestAdmissionRejects(t *testing.T) {
	cases := []struct {
		name   string
		want   string
		setup  func(mockRelay, mockResolver, *model.UpstreamConfig)
		unsign bool
	}{
		{name: "loss", want: "loss", setup: func(_ mockRelay, r mockResolver, c *model.UpstreamConfig) {
			r.SetFaults(upstreamtest.Faults{DropEvery: 4})
			c.RetryAfter = model.Duration(200 * time.Millisecond)
			c.MaxRTTMillis = 90
		}},
		{name: "rtt", want: "rtt", setup: func(_ mockRelay, r mockResolver, c *model.UpstreamConfig) {
			r.SetFaults(upstreamtest.Faults{Delay: 150 * time.Millisecond})
			c.MaxRTTMillis = 100
		}},
		{name: "tampered response", want: "loss", setup: func(_ mockRelay, r mockResolver, _ *model.UpstreamConfig) {
			r.SetFaults(upstreamtest.Faults{Mangle: func(b []byte) []byte { b[len(b)-1] ^= 1; return b }})
		}},
		{name: "wrong magic", want: "loss", setup: func(_ mockRelay, r mockResolver, _ *model.UpstreamConfig) {
			r.SetFaults(upstreamtest.Faults{Mangle: func(b []byte) []byte { b[0] ^= 1; return b }})
		}},
		{name: "wrong nonce", want: "loss", setup: func(_ mockRelay, r mockResolver, _ *model.UpstreamConfig) {
			r.SetFaults(upstreamtest.Faults{Mangle: func(b []byte) []byte { b[8] ^= 1; return b }})
		}},
		{name: "cert signature", want: "certificate", setup: func(_ mockRelay, r mockResolver, _ *model.UpstreamConfig) {
			r.SetCert(upstreamtest.CertOptions{Serial: 1, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), Tamper: true})
		}},
		{name: "cert expired", want: "certificate", setup: func(_ mockRelay, r mockResolver, _ *model.UpstreamConfig) {
			r.SetCert(upstreamtest.CertOptions{Serial: 1, NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: time.Now().Add(-time.Hour)})
		}},
		{name: "dnssec", want: "dnssec", unsign: true, setup: func(_ mockRelay, _ mockResolver, c *model.UpstreamConfig) {
			c.RequireDNSSEC = true
		}},
		{name: "servfail", want: "loss", setup: nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			handler := upstreamtest.StaticHandler
			if tc.unsign || tc.setup == nil {
				handler = func(n string, q *dns.Msg) *dns.Msg {
					r := upstreamtest.StaticHandler(n, q)
					r.AuthenticatedData = false
					if tc.setup == nil {
						r.Rcode, r.Answer = dns.RcodeServerFailure, nil
					}
					return r
				}
			}
			relay, res := startRelay(t, "alpha"), startResolver(t, "beta", 2, handler)
			c := config([]mockRelay{relay}, []mockResolver{res})
			if tc.setup != nil {
				tc.setup(relay, res, &c)
			}
			d := newDialer("t1", "mullvad")
			e := newEngine(t, d, Options{}, c)
			err := e.VerifyTunnel(t.Context(), d)
			if !errors.Is(err, model.ErrNoRoute) {
				t.Fatalf("err = %v", err)
			}
			if !strings.HasPrefix(reasons(e), tc.want) || len(routesIn(e, routeActive)) != 0 {
				t.Fatalf("reasons %q", reasons(e))
			}
			if _, _, err := e.Resolve(t.Context(), query("a.test", dns.TypeA)); !errors.Is(err, model.ErrNoRoute) {
				t.Fatalf("resolve err = %v", err)
			}
		})
	}
}

func TestSerialRollbackRejected(t *testing.T) {
	relay, res := startRelay(t, "alpha"), startResolver(t, "beta", 2, nil)
	cert := upstreamtest.CertOptions{Serial: 5, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	res.SetCert(cert)
	d := newDialer("t1", "mullvad")
	e := newEngine(t, d, Options{}, config([]mockRelay{relay}, []mockResolver{res}))
	verify(t, e, d)
	cert.Serial = 4
	res.SetCert(cert)
	if err := e.Rebenchmark(t.Context()); !errors.Is(err, model.ErrNoRoute) {
		t.Fatalf("err = %v", err)
	}
	if !strings.Contains(reasons(e), "serial") {
		t.Fatalf("reasons %q", reasons(e))
	}
}

func TestCertificateRefreshedBeforeExpiry(t *testing.T) {
	relay, res := startRelay(t, "alpha"), startResolver(t, "beta", 2, nil)
	d := newDialer("t1", "mullvad")
	e := newEngine(t, d, Options{}, config([]mockRelay{relay}, []mockResolver{res}))
	verify(t, e, d)
	e.mu.Lock()
	r := e.tunnels["t1"].routes[0]
	e.mu.Unlock()
	before := res.Certs.Load()
	r.certMu.Lock()
	r.refreshAt = time.Now()
	r.certMu.Unlock()
	resolve(t, e, query("a.test", dns.TypeA))
	if res.Certs.Load() != before+1 {
		t.Fatalf("certificate fetches %d, want %d", res.Certs.Load(), before+1)
	}
}

func TestRetryUsesDisjointOperators(t *testing.T) {
	relays := []mockRelay{startRelay(t, "alpha"), startRelay(t, "gamma")}
	resolvers := []mockResolver{startResolver(t, "beta", 2, nil), startResolver(t, "delta", 2, nil)}
	c := config(relays, resolvers)
	c.PoolSize = 4
	c.RetryAfter = model.Duration(300 * time.Millisecond)
	d := newDialer("t1", "mullvad")
	e := newEngine(t, d, Options{}, c)
	verify(t, e, d)
	eventually(t, "a full pool", func() bool { return len(routesIn(e, routeActive)) == 4 })
	// Keep the pool from refilling with the dead relay while we measure.
	relays[0].SetFaults(upstreamtest.Faults{DropEvery: 1})
	for range 16 {
		_, ri := resolve(t, e, query("a.test", dns.TypeA))
		if ri.Relay != "relay-gamma" {
			t.Fatalf("answered through the dead relay: %+v", ri)
		}
	}
	mk := func(relay, res string) *route {
		return &route{relay: &server{name: relay, operator: relay}, resolver: &server{name: res, operator: res}}
	}
	first := mk("a", "b")
	routes := []*route{first, mk("a", "d"), mk("c", "b"), mk("c", "d")}
	for range 50 {
		if got := backup(routes, first); got != routes[3] {
			t.Fatalf("backup %s is not operator-disjoint", got.key())
		}
	}
}

// A route whose admission burst was slow must get the chance to prove itself.
func TestBadFirstMeasurementIsNotPermanent(t *testing.T) {
	e := &Engine{}
	a, b := &route{ewma: 80 * time.Millisecond}, &route{ewma: 190 * time.Millisecond}
	tun := &tunnel{routes: []*route{a, b}}
	for range 2000 {
		r := pick(tun.routes)
		d := 80 * time.Millisecond
		if r == b {
			d = 6 * time.Millisecond
		}
		e.record(tun, r, d, nil)
	}
	if b.queries < 1000 || a.queries == 0 {
		t.Errorf("fast route got %d queries, slow route %d", b.queries, a.queries)
	}
}

func TestPowerOfTwoPrefersFaster(t *testing.T) {
	fast, slow := &route{ewma: time.Millisecond}, &route{ewma: time.Second}
	lossy := &route{ewma: time.Millisecond, loss: 20}
	for range 100 {
		if p2([]*route{slow, fast}) != fast || p2([]*route{lossy, fast}) != fast {
			t.Fatal("picked the worse of two")
		}
	}
}

func TestDeadTunnelIsReported(t *testing.T) {
	relay, res := startRelay(t, "alpha"), startResolver(t, "beta", 2, nil)
	c := config([]mockRelay{relay}, []mockResolver{res})
	c.RetryAfter = model.Duration(100 * time.Millisecond)
	c.MaxRTTMillis = 80
	var failed atomic.Int64
	d := newDialer("t1", "mullvad")
	e := newEngine(t, d, Options{OnTunnelFailure: func(id string) {
		if id == "t1" {
			failed.Add(1)
		}
	}}, c)
	verify(t, e, d)
	relay.SetFaults(upstreamtest.Faults{DropEvery: 1})
	for range 8 {
		if _, _, err := e.Resolve(t.Context(), query("a.test", dns.TypeA)); !errors.Is(err, model.ErrNoRoute) {
			t.Fatalf("err = %v", err)
		}
	}
	if failed.Load() != 1 {
		t.Fatalf("reported %d times", failed.Load())
	}
	if len(routesIn(e, routeActive)) != 0 {
		t.Fatal("failing route still active")
	}
}

func TestServfailIsAnAnswer(t *testing.T) {
	res := startResolver(t, "beta", 2, func(n string, q *dns.Msg) *dns.Msg {
		r := upstreamtest.StaticHandler(n, q)
		if q.Question[0].Name == "broken.test." {
			r.Rcode, r.Answer = dns.RcodeServerFailure, nil
		}
		return r
	})
	relay := startRelay(t, "alpha")
	d := newDialer("t1", "mullvad")
	e := newEngine(t, d, Options{}, config([]mockRelay{relay}, []mockResolver{res}))
	verify(t, e, d)
	before := res.UDP.Load()
	r, _ := resolve(t, e, query("broken.test", dns.TypeA))
	if r.Rcode != dns.RcodeServerFailure || res.UDP.Load() != before+1 {
		t.Fatalf("rcode %d, sent %d", r.Rcode, res.UDP.Load()-before)
	}
}

func TestPolicyOnLiveEngine(t *testing.T) {
	relay, res := startRelay(t, "alpha"), startResolver(t, "beta", 2, nil)
	d := newDialer("t1", "mullvad")
	c := config([]mockRelay{relay}, []mockResolver{res})
	e := newEngine(t, d, Options{}, c)
	verify(t, e, d)

	// The rule is applied again at send time, against the leased tunnel.
	collude := newDialer("t1", "Beta")
	e.SetEgress(fakeEgress{collude})
	if _, _, err := e.Resolve(t.Context(), query("a.test", dns.TypeA)); !errors.Is(err, model.ErrNoRoute) {
		t.Fatalf("err = %v", err)
	}
	if len(collude.dialled()) != 0 {
		t.Fatal("sent despite operator collision")
	}

	e.SetEgress(fakeEgress{d})
	c.ExcludeOperators = []string{"ALPHA"}
	if err := e.Configure(c); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.Resolve(t.Context(), query("a.test", dns.TypeA)); !errors.Is(err, model.ErrNoRoute) {
		t.Fatalf("excluded operator still used: %v", err)
	}
	e.SetEgress(fakeEgress{})
	if _, _, err := e.Resolve(t.Context(), query("a.test", dns.TypeA)); !errors.Is(err, model.ErrNoEgress) {
		t.Fatalf("err = %v", err)
	}
}

func TestColludingPairNeverContacted(t *testing.T) {
	relay, res := startRelay(t, "dnscry.pt"), startResolver(t, "dnscry.pt", 2, nil)
	d := newDialer("t1", "mullvad")
	e := newEngine(t, d, Options{}, config([]mockRelay{relay}, []mockResolver{res}))
	if err := e.VerifyTunnel(t.Context(), d); !errors.Is(err, model.ErrNoRoute) {
		t.Fatalf("err = %v", err)
	}
	if len(d.dialled()) != 0 {
		t.Fatalf("dialled %v", d.dialled())
	}
}

func TestForgetAndRebenchmark(t *testing.T) {
	relay, res := startRelay(t, "alpha"), startResolver(t, "beta", 2, nil)
	d := newDialer("t1", "mullvad")
	e := newEngine(t, d, Options{}, config([]mockRelay{relay}, []mockResolver{res}))
	verify(t, e, d)
	if err := e.Rebenchmark(t.Context()); err != nil {
		t.Fatal(err)
	}
	e.ForgetTunnel("t1")
	if len(e.Status().Routes) != 0 {
		t.Fatal("state kept")
	}
	if _, _, err := e.Resolve(t.Context(), query("a.test", dns.TypeA)); !errors.Is(err, model.ErrNoRoute) {
		t.Fatalf("err = %v", err)
	}
}

func TestQuarantinedPairIsRetried(t *testing.T) {
	relay, res := startRelay(t, "alpha"), startResolver(t, "beta", 2, nil)
	res.SetFaults(upstreamtest.Faults{DropEvery: 1})
	c := config([]mockRelay{relay}, []mockResolver{res})
	c.RetryAfter = model.Duration(100 * time.Millisecond)
	c.MaxRTTMillis = 80
	d := newDialer("t1", "mullvad")
	e := newEngine(t, d, Options{QuarantineFor: time.Millisecond, MaintainInterval: 20 * time.Millisecond}, c)
	if err := e.VerifyTunnel(t.Context(), d); err == nil {
		t.Fatal("admitted a dead resolver")
	}
	res.SetFaults(upstreamtest.Faults{})
	eventually(t, "re-admission", func() bool { return len(routesIn(e, routeActive)) == 1 })
}

func TestConcurrentUseLeavesNothingBehind(t *testing.T) {
	before := runtime.NumGoroutine()
	t.Run("load", func(t *testing.T) {
		relays := []mockRelay{startRelay(t, "alpha"), startRelay(t, "gamma")}
		resolvers := []mockResolver{startResolver(t, "beta", 2, nil), startResolver(t, "delta", 3, nil)}
		c := config(relays, resolvers)
		c.MaxRTTMillis = 2000
		d := newDialer("t1", "mullvad")
		e := newEngine(t, d, Options{}, c)
		verify(t, e, d)
		var wg sync.WaitGroup
		for range 40 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, _, err := e.Resolve(context.Background(), query("load.test", dns.TypeA)); err != nil {
					t.Error(err)
				}
				e.Status()
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := e.Configure(c); err != nil {
				t.Error(err)
			}
		}()
		wg.Wait()

		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()
		for _, r := range resolvers {
			r.SetFaults(upstreamtest.Faults{DropEvery: 1})
		}
		if _, _, err := e.Resolve(ctx, query("cancel.test", dns.TypeA)); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("err = %v", err)
		}
		if got := routesIn(e, routeActive); slices.ContainsFunc(got, func(r model.RouteStatus) bool { return r.Failures != 0 }) {
			t.Error("caller cancellation counted against a route")
		}
	})
	eventually(t, "goroutines to stop", func() bool { return runtime.NumGoroutine() <= before })
}
