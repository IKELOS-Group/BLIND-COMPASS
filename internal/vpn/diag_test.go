package vpn

import (
	"context"
	"errors"
	"net"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"

	"blind-compass/internal/model"
	"blind-compass/internal/vpn/vpntest"
)

type diagVerifier struct {
	verify func(context.Context, model.TunnelDialer) error
	report func(string) (model.RouteReport, bool)
	forget func(string)
}

func (v diagVerifier) VerifyTunnel(ctx context.Context, d model.TunnelDialer) error {
	if v.verify != nil {
		return v.verify(ctx, d)
	}
	return nil
}

func (v diagVerifier) RouteReport(id string) (model.RouteReport, bool) {
	if v.report != nil {
		return v.report(id)
	}
	return model.RouteReport{}, false
}

func (v diagVerifier) ForgetTunnel(id string) {
	if v.forget != nil {
		v.forget(id)
	}
}

type testBind struct {
	conn.Bind
	open func() error
}

func (b testBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	if err := b.open(); err != nil {
		return nil, 0, err
	}
	return b.Bind.Open(port)
}

func receive[T any](t *testing.T, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for result")
		var zero T
		return zero
	}
}

func assertTestError(t *testing.T, p *Pool, name string, want error) {
	t.Helper()
	if _, err := p.TestServer(t.Context(), name); !errors.Is(err, want) {
		t.Fatalf("test %s: got %v, want %v", name, err, want)
	}
}

func TestDiagnosticConnectionFaults(t *testing.T) {
	peer := vpntest.NewPeer(t)
	const secret = "secret embedded in an underlying error"
	for _, tt := range []struct {
		name   string
		code   model.FaultCode
		report *model.RouteReport
	}{
		{name: "open key", code: model.FaultKey},
		{name: "decode key", code: model.FaultKey},
		{name: "device rejects profile", code: model.FaultConfig},
		{name: "handshake timeout", code: model.FaultNoReply},
		{name: "missing report", code: model.FaultNoRoutes},
		{name: "unknown exit ASN", code: model.FaultVPNNetworkUnknown, report: &model.RouteReport{Fault: model.FaultVPNNetworkUnknown}},
		{name: "overlapping exit network", code: model.FaultVPNNetworkOverlap, report: &model.RouteReport{Fault: model.FaultVPNNetworkOverlap}},
		{name: "no eligible pairs", code: model.FaultFewOperators, report: &model.RouteReport{}},
		{name: "exactly half slow", code: model.FaultSlowRoutes, report: &model.RouteReport{Eligible: 6, Tested: 4, Admitted: 2, TooSlow: 1, Lossy: 1, BestMillis: 11, LimitMillis: 10}},
		{name: "mostly other rejections", code: model.FaultNoRoutes, report: &model.RouteReport{Eligible: 8, Tested: 3, TooSlow: 1, NoDNSSEC: 2}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var seen, reported, forgotten string
			events := make(chan model.Event, 1)
			v := diagVerifier{
				verify: func(_ context.Context, d model.TunnelDialer) error {
					seen = d.Info().ID
					return errors.New(secret)
				},
				report: func(id string) (model.RouteReport, bool) {
					reported = id
					if tt.report == nil {
						return model.RouteReport{}, false
					}
					return *tt.report, true
				},
				forget: func(id string) {
					if seen != "" && reported != id {
						t.Error("forgot verifier state before reading the route report")
					}
					forgotten = id
				},
			}
			c := peer.Profile("peer")
			p := newPool(t, v, func(o *Options) {
				o.Event = func(e model.Event) { events <- e }
				switch tt.name {
				case "open key":
					c.PrivateKey = model.Secret(secret)
				case "decode key":
					c.PrivateKey = vpntest.Seal([]byte(secret), model.AADWireGuardPrivateKey)
				case "device rejects profile":
					o.Bind = func() conn.Bind {
						return testBind{Bind: vpntest.NewBind(), open: func() error { return errors.New(secret) }}
					}
				case "handshake timeout":
					peer.Stop()
					t.Cleanup(peer.Start)
					o.HandshakeTimeout = 50 * time.Millisecond
				}
			})
			if err := p.Configure(cfg(c)); err != nil {
				t.Fatal(err)
			}
			result, err := p.TestServer(t.Context(), c.Name)
			if err != nil || result.OK || result.Fault == nil || result.Fault.Code != tt.code {
				t.Fatalf("test result: %+v, %v", result, err)
			}
			if seen != "" && (forgotten != seen || result.HandshakeMillis <= 0) {
				t.Fatalf("verified tunnel cleanup or timing: forgot %q, want %q, result %+v", forgotten, seen, result)
			}
			for _, r := range []*model.RouteReport{result.Routes, result.Fault.Routes} {
				if (r == nil) != (tt.report == nil) || r != nil && *r != *tt.report {
					t.Fatalf("route report: %+v, want %+v", r, tt.report)
				}
			}
			s := p.Servers()[0]
			if s.State != model.ServerFailed || s.TunnelID != "" || s.Fault == nil || s.Fault.Count != 1 || s.Fault.At.IsZero() {
				t.Fatalf("failed server: %+v", s)
			}
			e := receive(t, events)
			if e.Kind != "server" || e.Code != "test_failed" || e.Subject != c.Name ||
				strings.Contains(result.Fault.Detail, secret) || strings.Contains(e.Message, secret) {
				t.Fatalf("failure detail %q, event %+v", result.Fault.Detail, e)
			}
		})
	}
}

func TestFaultStreakAndRetry(t *testing.T) {
	profile := vpntest.NewPeer(t).Profile("peer")
	var reject atomic.Bool
	reject.Store(true)
	p := newPool(t, diagVerifier{verify: func(context.Context, model.TunnelDialer) error {
		if reject.Load() {
			return model.ErrNoRoute
		}
		return nil
	}}, func(o *Options) {
		o.RetryMin, o.RetryMax = time.Hour, time.Hour
	})
	c := cfg(profile)
	if err := p.Configure(c); err != nil {
		t.Fatal(err)
	}
	failure := func(wantCount int) {
		t.Helper()
		r, err := p.TestServer(t.Context(), profile.Name)
		if err != nil || r.Fault == nil || r.Fault.Count != wantCount {
			t.Fatalf("want failure %d, got %+v, %v", wantCount, r, err)
		}
	}
	failure(1)
	failure(2)
	reject.Store(false)
	if r, err := p.TestServer(t.Context(), profile.Name); err != nil || !r.OK || p.Servers()[0].Fault != nil {
		t.Fatalf("success clearing streak: %+v, %v", r, err)
	}
	reject.Store(true)
	failure(1)
	start(t, p, c) // Configure clears the previous streak.
	eventually(t, "failed attempt with a retry scheduled", func() bool {
		s := p.Status()
		return !s.RetryAt.IsZero() && slices.ContainsFunc(s.Tunnels, func(t model.TunnelStatus) bool {
			return t.State == model.TunnelFailed && t.Fault != nil && t.Fault.Code == model.FaultNoRoutes &&
				t.Fault.Count == 1 && t.LastError != ""
		})
	})
}

type serverTestResult struct {
	result model.ServerTest
	err    error
}

func runServerTest(ctx context.Context, p *Pool, name string) <-chan serverTestResult {
	result := make(chan serverTestResult, 1)
	go func() {
		r, err := p.TestServer(ctx, name)
		result <- serverTestResult{r, err}
	}()
	return result
}

func checkAcquires(t *testing.T, p *Pool, liveID string) {
	t.Helper()
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			for range 20 {
				l, err := p.Acquire(t.Context())
				if l != nil {
					id := l.Info().ID
					l.Release()
					if err != nil || id != liveID {
						t.Errorf("Acquire returned tunnel %s, %v, want %q", id, err, liveID)
					}
				} else if liveID != "" || !errors.Is(err, model.ErrNoEgress) {
					t.Errorf("Acquire returned %v, live ID %q", err, liveID)
				}
			}
		})
	}
	wg.Wait()
}

func TestServerTestIsolatedDuringFailover(t *testing.T) {
	a := vpntest.NewPeer(t).Profile("a")
	b := vpntest.NewPeer(t).Profile("b")
	c := vpntest.NewPeer(t).Profile("c")
	alias := b
	alias.Name = "b-alias"
	alias.Endpoint = "[::ffff:" + strings.Replace(b.Endpoint, ":", "]:", 1)
	testingB, verifyingC := make(chan string, 1), make(chan string, 1)
	reportGate, failoverGate := make(chan struct{}), make(chan struct{})
	allowReport, allowFailover := sync.OnceFunc(func() { close(reportGate) }), sync.OnceFunc(func() { close(failoverGate) })
	var bID atomic.Value
	events := make(chan model.Event, 10)
	v := diagVerifier{
		verify: func(ctx context.Context, d model.TunnelDialer) error {
			info := d.Info()
			switch info.Name {
			case b.Name:
				if !bID.CompareAndSwap("", info.ID) {
					t.Error("the pool built a second tunnel to the test endpoint")
					return model.ErrNoRoute
				}
			case alias.Name:
				t.Error("the pool built to an alias of the test endpoint")
				return model.ErrNoRoute
			case c.Name:
				verifyingC <- info.ID
				select {
				case <-failoverGate:
				case <-ctx.Done():
					return ctx.Err()
				}
			}
			return nil
		},
		report: func(id string) (model.RouteReport, bool) {
			if bID.Load() == id {
				testingB <- id
				<-reportGate
			}
			return model.RouteReport{Eligible: 1, Tested: 1, Admitted: 1}, true
		},
	}
	bID.Store("")
	var p *Pool
	p = newPool(t, v, func(o *Options) {
		o.Event = func(e model.Event) {
			p.Servers() // A callback can read pool state.
			events <- e
		}
	})
	t.Cleanup(allowReport)
	t.Cleanup(allowFailover)
	start(t, p, cfg(a))
	original := acquireAfterStart(t, p)
	defer original.Release()
	first := receive(t, events)
	if first.Kind != "tunnel" || first.Code != "active" || first.Subject != a.Name || first.Message != "Connected to a." {
		t.Fatalf("initial event: %+v", first)
	}
	if err := p.Configure(cfg(a, b, alias, c)); err != nil {
		t.Fatal(err)
	}
	assertTestError(t, p, "unknown", model.ErrUnknownServer)
	assertTestError(t, p, a.Name, model.ErrServerInUse)

	done := runServerTest(t.Context(), p, b.Name)
	id := receive(t, testingB) // VerifyTunnel succeeded and the test tunnel is still open.
	assertTestError(t, p, c.Name, model.ErrBusy)
	if s := p.Servers()[1]; s.Name != b.Name || s.State != model.ServerTesting || s.TunnelID != id {
		t.Fatalf("testing server: %+v", s)
	}
	checkAcquires(t, p, original.Info().ID)
	p.ReportFailure(original.Info().ID)
	failed := p.Servers()[0]
	if failed.State != model.ServerFailed || failed.Fault == nil || failed.Fault.Code != model.FaultRoutesLost || failed.TunnelID != original.Info().ID {
		t.Fatalf("reported failed server: %+v", failed)
	}
	if e := receive(t, events); e.Kind != "tunnel" || e.Code != string(model.FaultRoutesLost) || e.Subject != a.Name {
		t.Fatalf("failure event: %+v", e)
	}
	nextID := receive(t, verifyingC)
	checkAcquires(t, p, "")
	allowFailover()
	if live := waitActive(t, p, 1)[0]; live.ID != nextID || live.Name != c.Name {
		t.Fatalf("replacement: %+v", live)
	}
	if e := receive(t, events); e.Code != "active" || e.Subject != c.Name {
		t.Fatalf("failover event: %+v", e)
	}
	checkAcquires(t, p, nextID)
	select {
	case premature := <-done:
		t.Fatalf("test finished before failover: %+v", premature)
	default:
	}
	allowReport()
	if r := receive(t, done); r.err != nil || !r.result.OK || r.result.Routes == nil || r.result.Routes.Admitted != 1 {
		t.Fatalf("test result after failover: %+v", r)
	}
	if e := receive(t, events); e.Kind != "server" || e.Code != "test_ok" || e.Subject != b.Name {
		t.Fatalf("test event: %+v", e)
	}
}

func acquireAfterStart(t *testing.T, p *Pool) model.EgressLease {
	t.Helper()
	waitActive(t, p, 1)
	return acquire(t, p)
}

func TestPoolWaitsForEndpointUnderTest(t *testing.T) {
	profile := vpntest.NewPeer(t).Profile("peer")
	var binds atomic.Int32
	verifying := make(chan struct{}, 1)
	resume := make(chan struct{})
	allow := sync.OnceFunc(func() { close(resume) })
	v := diagVerifier{verify: func(ctx context.Context, _ model.TunnelDialer) error {
		if binds.Load() == 1 {
			verifying <- struct{}{}
			select {
			case <-resume:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return nil
	}}
	p := newPool(t, v, func(o *Options) {
		o.Bind = func() conn.Bind {
			binds.Add(1)
			return vpntest.NewBind()
		}
	})
	t.Cleanup(allow)
	if err := p.Configure(cfg(profile)); err != nil {
		t.Fatal(err)
	}
	done := runServerTest(t.Context(), p, profile.Name)
	receive(t, verifying)
	if p.step() || binds.Load() != 1 {
		t.Fatal("pool attempted a build to the endpoint under test")
	}
	p.mu.Lock()
	_, ok, busy := p.pickLocked(nil, nil)
	p.mu.Unlock()
	if ok || !busy {
		t.Fatalf("endpoint under test: picked %t, busy %t", ok, busy)
	}
	if err := p.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	checkAcquires(t, p, "")
	allow()
	if r := receive(t, done); r.err != nil || !r.result.OK {
		t.Fatalf("temporary tunnel: %+v", r)
	}
	waitActive(t, p, 1)
	if binds.Load() != 2 {
		t.Fatalf("want one test and one pool build, got %d", binds.Load())
	}
}

func TestServerStatesDuringRotation(t *testing.T) {
	a := vpntest.NewPeer(t).Profile("a")
	b := vpntest.NewPeer(t).Profile("b")
	opening, verifying := make(chan struct{}, 1), make(chan string, 1)
	openGate, verifyGate := make(chan struct{}), make(chan struct{})
	allowOpen := sync.OnceFunc(func() { close(openGate) })
	allowVerify := sync.OnceFunc(func() { close(verifyGate) })
	var binds atomic.Int32
	events := make(chan model.Event, 4)
	p := newPool(t, diagVerifier{verify: func(ctx context.Context, d model.TunnelDialer) error {
		if d.Info().Name == b.Name {
			verifying <- d.Info().ID
			select {
			case <-verifyGate:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return nil
	}}, func(o *Options) {
		o.Event = func(e model.Event) { events <- e }
		o.Bind = func() conn.Bind {
			bind := vpntest.NewBind()
			if binds.Add(1) != 2 {
				return bind
			}
			return testBind{Bind: bind, open: func() error {
				opening <- struct{}{}
				<-openGate
				return nil
			}}
		}
	})
	t.Cleanup(allowOpen)
	t.Cleanup(allowVerify)
	start(t, p, cfg(a))
	lease := acquireAfterStart(t, p)
	defer lease.Release()
	if err := p.Configure(cfg(a, b)); err != nil {
		t.Fatal(err)
	}
	check := func(wantA, wantB string) {
		t.Helper()
		s := p.Servers()
		if len(s) != 2 || s[0].Name != a.Name || s[1].Name != b.Name || s[0].State != wantA || s[1].State != wantB ||
			s[0].TunnelID != lease.Info().ID || (s[1].TunnelID == "") != (wantB == model.ServerIdle) {
			t.Fatalf("want a=%s, b=%s: %+v", wantA, wantB, s)
		}
	}
	check(model.ServerExit, model.ServerIdle)
	rotated := make(chan error, 1)
	go func() { rotated <- p.RotateNow(t.Context()) }()
	receive(t, opening)
	check(model.ServerExit, model.ServerConnecting)
	assertTestError(t, p, b.Name, model.ErrServerInUse)
	allowOpen()
	id := receive(t, verifying)
	check(model.ServerExit, model.ServerVerifying)
	if p.Servers()[1].TunnelID != id {
		t.Fatal("verifying server is missing its tunnel ID")
	}
	allowVerify()
	if err := receive(t, rotated); err != nil {
		t.Fatal(err)
	}
	check(model.ServerDraining, model.ServerExit)
	assertTestError(t, p, a.Name, model.ErrServerInUse)
	if err := p.Configure(cfg(b)); err != nil {
		t.Fatal(err)
	}
	if s := p.Servers(); len(s) != 1 || s[0].Name != b.Name || s[0].State != model.ServerExit {
		t.Fatalf("removed draining server is still present: %+v", s)
	}
	receive(t, events) // initial connection
	if e := receive(t, events); e.Kind != "tunnel" || e.Code != "rotated" || e.Subject != b.Name || e.Message != "Moved from a to b." {
		t.Fatalf("rotation event: %+v", e)
	}
}

func TestServerTestStopsAndCleansUp(t *testing.T) {
	peer := vpntest.NewPeer(t)
	for _, action := range []string{"cancel", "close", "configure"} {
		t.Run(action, func(t *testing.T) {
			profile := peer.Profile("peer")
			type openTunnel struct {
				d model.TunnelDialer
				c net.Conn
			}
			opened := make(chan openTunnel, 1)
			finished := make(chan struct{})
			forgot := make(chan string, 1)
			events := make(chan model.Event, 1)
			p := newPool(t, diagVerifier{
				verify: func(ctx context.Context, d model.TunnelDialer) error {
					defer close(finished)
					c, err := d.DialContext(ctx, "udp", echoAddr.String())
					if err != nil {
						return err
					}
					opened <- openTunnel{d: d, c: c}
					<-ctx.Done()
					return ctx.Err()
				},
				forget: func(id string) { forgot <- id },
			}, func(o *Options) {
				o.VerifyTimeout = time.Minute
				o.Event = func(e model.Event) { events <- e }
			})
			c := cfg(profile)
			if err := p.Configure(c); err != nil {
				t.Fatal(err)
			}
			goroutines, fds := runtime.NumGoroutine(), countFDs()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			done := runServerTest(ctx, p, profile.Name)
			test := receive(t, opened)
			var want error
			switch action {
			case "cancel":
				cancel()
				want = context.Canceled
			case "close":
				closed := make(chan error, 1)
				go func() { closed <- p.Close() }()
				if err := receive(t, closed); err != nil {
					t.Fatal(err)
				}
				select {
				case <-finished:
				default:
					t.Fatal("Close returned while verification was still running")
				}
				want = errPoolClosed
			case "configure":
				if err := p.Configure(c); err != nil {
					t.Fatal(err)
				}
				want = errTestConfigChanged
			}
			if r := receive(t, done); !errors.Is(r.err, want) || r.result.Fault != nil {
				t.Fatalf("stopped test: %+v, want %v", r, want)
			}
			if id := receive(t, forgot); id != test.d.Info().ID {
				t.Fatalf("forgot tunnel %q", id)
			}
			if _, err := test.d.DialContext(t.Context(), "udp", echoAddr.String()); !errors.Is(err, errTunnelClosed) {
				t.Fatalf("test dialer is still usable: %v", err)
			}
			if _, err := test.c.Write([]byte("closed")); err == nil {
				t.Fatal("test connection is still usable")
			}
			if len(p.Status().Tunnels) != 0 || p.Servers()[0].State != model.ServerIdle || p.Servers()[0].Fault != nil || len(events) != 0 {
				t.Fatal("stopped test left diagnostic state")
			}
			eventually(t, "test goroutines and sockets to close", func() bool {
				return runtime.NumGoroutine() <= goroutines && countFDs() <= fds
			})
		})
	}
}

func TestDirectEgressRequiresDisjointRouteReport(t *testing.T) {
	v := diagVerifier{report: func(id string) (model.RouteReport, bool) {
		if id != directID {
			t.Errorf("reported tunnel %q", id)
		}
		return model.RouteReport{Admitted: 1, Fault: model.FaultInsufficientDisjointRoutes}, true
	}}
	p := newPool(t, v, func(o *Options) { o.Startup.AllowDirectEgress = true })
	p.verifyDirect()
	if p.Status().Healthy {
		t.Fatal("direct egress with one route was marked healthy")
	}
	if _, err := p.Acquire(t.Context()); !errors.Is(err, model.ErrNoEgress) {
		t.Fatalf("acquired direct egress without a serving pair: %v", err)
	}
}
