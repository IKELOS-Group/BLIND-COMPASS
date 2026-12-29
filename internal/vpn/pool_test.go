package vpn

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.zx2c4.com/wireguard/conn"

	"blind-compass/internal/model"
	"blind-compass/internal/vpn/vpntest"
)

type verifier struct {
	mu        sync.Mutex
	reject    func(model.TunnelInfo) error
	verified  []model.TunnelInfo
	forgotten []string
	reports   map[string]model.RouteReport
}

func (v *verifier) VerifyTunnel(_ context.Context, d model.TunnelDialer) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.reject != nil {
		if err := v.reject(d.Info()); err != nil {
			return err
		}
	}
	v.verified = append(v.verified, d.Info())
	return nil
}

func (v *verifier) RouteReport(id string) (model.RouteReport, bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	r, ok := v.reports[id]
	return r, ok
}

func (v *verifier) ForgetTunnel(id string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.forgotten = append(v.forgotten, id)
}

func (v *verifier) setReject(f func(model.TunnelInfo) error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.reject = f
}

func (v *verifier) forgot(id string) bool {
	v.mu.Lock()
	defer v.mu.Unlock()
	return slices.Contains(v.forgotten, id)
}

var echoAddr = netip.AddrPortFrom(vpntest.DefaultAddr, 7)

// echoPeer is a WireGuard server echoing TCP and UDP on echoAddr.
func echoPeer(t *testing.T) *vpntest.Peer {
	t.Helper()
	p := vpntest.NewPeer(t)
	l, err := p.Net.ListenTCPAddrPort(echoAddr)
	if err != nil {
		t.Fatal(err)
	}
	u, err := p.Net.ListenUDPAddrPort(echoAddr)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	var conns []net.Conn
	wg.Add(2)
	go func() {
		defer wg.Done()
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	go func() {
		defer wg.Done()
		b := make([]byte, 2048)
		for {
			n, from, err := u.ReadFrom(b)
			if err != nil {
				return
			}
			_, _ = u.WriteTo(b[:n], from)
		}
	}()
	t.Cleanup(func() {
		l.Close()
		u.Close()
		mu.Lock()
		for _, c := range conns {
			c.Close()
		}
		mu.Unlock()
		wg.Wait()
	})
	return p
}

func newPool(t *testing.T, v model.TunnelVerifier, mod func(*Options)) *Pool {
	t.Helper()
	o := Options{
		Vault: vpntest.Vault{}, Verifier: v, Bind: vpntest.NewBind,
		HandshakeTimeout: 2 * time.Second, HealthInterval: 50 * time.Millisecond,
		RetryMin: 20 * time.Millisecond, RetryMax: 200 * time.Millisecond,
	}
	if mod != nil {
		mod(&o)
	}
	p, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

func start(t *testing.T, p *Pool, c model.VPNConfig) {
	t.Helper()
	if err := p.Configure(c); err != nil {
		t.Fatal(err)
	}
	if err := p.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func cfg(profiles ...model.WireGuardProfile) model.VPNConfig {
	return model.VPNConfig{Profiles: profiles}
}

func eventually(t *testing.T, what string, f func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !f() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func active(p *Pool) []model.TunnelStatus {
	var out []model.TunnelStatus
	for _, s := range p.Status().Tunnels {
		if s.State == model.TunnelActive {
			out = append(out, s)
		}
	}
	return out
}

func waitActive(t *testing.T, p *Pool, n int) []model.TunnelStatus {
	t.Helper()
	eventually(t, fmt.Sprintf("%d active tunnels", n), func() bool { return len(active(p)) == n })
	return active(p)
}

func acquire(t *testing.T, p *Pool) model.EgressLease {
	t.Helper()
	l, err := p.Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func roundTrip(c net.Conn) error {
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	msg := []byte("ping over the tunnel")
	if _, err := c.Write(msg); err != nil {
		return err
	}
	b := make([]byte, len(msg))
	if _, err := io.ReadFull(c, b); err != nil {
		return err
	}
	if string(b) != string(msg) {
		return errors.New("bad echo")
	}
	return nil
}

func dialEcho(d model.TunnelDialer, network string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return d.DialContext(ctx, network, echoAddr.String())
}

func mustEcho(t *testing.T, d model.TunnelDialer, network string) net.Conn {
	t.Helper()
	c, err := dialEcho(d, network)
	if err != nil {
		t.Fatal(err)
	}
	if err := roundTrip(c); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestDialAndLiteralAddressesOnly(t *testing.T) {
	peer := echoPeer(t)
	p := newPool(t, &verifier{}, nil)
	if _, err := p.Acquire(context.Background()); !errors.Is(err, model.ErrNoEgress) {
		t.Fatalf("Acquire before start: %v", err)
	}
	start(t, p, cfg(peer.Profile("a")))
	st := waitActive(t, p, 1)[0]
	if st.Operator != "test-a" || st.MTU != 1420 || st.LastHandshake.IsZero() {
		t.Fatalf("status: %+v", st)
	}
	l := acquire(t, p)
	defer l.Release()
	for _, network := range []string{"tcp", "udp", "tcp4", "udp4"} {
		c := mustEcho(t, l, network)
		if _, isPacket := c.(net.PacketConn); isPacket != (network[0] == 'u') {
			t.Errorf("%s: PacketConn = %v", network, isPacket)
		}
		c.Close()
	}
	for _, bad := range [][2]string{
		{"tcp", "example.com:443"}, {"udp", "localhost:53"}, {"tcp", ":53"},
		{"tcp", "10.99.0.1"}, {"tcp6", "10.99.0.1:7"}, {"unix", "10.99.0.1:7"}, {"udp", "10.99.0.1:0"},
	} {
		if c, err := l.DialContext(context.Background(), bad[0], bad[1]); err == nil {
			c.Close()
			t.Errorf("dial %v succeeded", bad)
		}
	}
	if s := p.Status().Tunnels[0]; s.InFlight != 1 || s.RxBytes == 0 || s.TxBytes == 0 {
		t.Errorf("counters: %+v", s)
	}
	l.Release()
	l.Release()
	if _, err := dialEcho(l, "tcp"); err == nil {
		t.Error("released lease still dials")
	}
}

func TestRotationDropsNothing(t *testing.T) {
	v := &verifier{}
	p := newPool(t, v, nil)
	start(t, p, cfg(echoPeer(t).Profile("a"), echoPeer(t).Profile("b"), echoPeer(t).Profile("c")))
	waitActive(t, p, 1)

	stop := make(chan struct{})
	var wg sync.WaitGroup
	var done, failures atomic.Int64
	for i := range 8 {
		network := []string{"tcp", "udp"}[i%2]
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				err := func() error {
					l, err := p.Acquire(context.Background())
					if err != nil {
						return err
					}
					defer l.Release()
					c, err := dialEcho(l, network)
					if err != nil {
						return err
					}
					defer c.Close()
					return roundTrip(c)
				}()
				if err != nil {
					failures.Add(1)
					t.Error(err)
					return
				}
				done.Add(1)
			}
		})
	}
	for range 8 {
		before := active(p)[0]
		n := done.Load()
		if err := p.RotateNow(context.Background()); err != nil {
			t.Error(err)
			break
		}
		after := active(p)[0]
		if after.ID == before.ID || after.Endpoint == before.Endpoint {
			t.Errorf("did not rotate: %s -> %s", before.Endpoint, after.Endpoint)
		}
		eventually(t, "traffic", func() bool { return done.Load() > n+8 || failures.Load() > 0 })
	}
	close(stop)
	wg.Wait()
	if failures.Load() != 0 || p.Status().Rotations != 8 {
		t.Fatalf("failures %d, rotations %d after %d requests", failures.Load(), p.Status().Rotations, done.Load())
	}
}

func TestScheduledRotation(t *testing.T) {
	p := newPool(t, &verifier{}, nil)
	c := cfg(echoPeer(t).Profile("a"), echoPeer(t).Profile("b"))
	c.MinInterval, c.MaxInterval = model.Duration(100*time.Millisecond), model.Duration(150*time.Millisecond)
	start(t, p, c)
	eventually(t, "three rotations", func() bool { return p.Status().Rotations >= 3 })
	if p.Status().NextRotation.IsZero() {
		t.Error("no next rotation reported")
	}
}

func TestDrainGrace(t *testing.T) {
	v := &verifier{}
	p := newPool(t, v, nil)
	c := cfg(echoPeer(t).Profile("a"), echoPeer(t).Profile("b"))
	c.DrainGrace = model.Duration(700 * time.Millisecond)
	start(t, p, c)
	waitActive(t, p, 1)

	held := acquire(t, p)
	defer held.Release()
	long := mustEcho(t, held, "tcp")
	defer long.Close()
	old := held.Info().ID
	if err := p.RotateNow(context.Background()); err != nil {
		t.Fatal(err)
	}
	// The draining tunnel can still be leased by name.
	pinned, err := p.AcquireTunnel(context.Background(), old)
	if err != nil || pinned.Info().ID != old {
		t.Fatal(pinned, err)
	}
	mustEcho(t, pinned, "udp").Close()
	pinned.Release()
	// Both the open conn and new dials work while draining.
	if err := roundTrip(long); err != nil {
		t.Fatal(err)
	}
	mustEcho(t, held, "udp").Close()
	eventually(t, "drain expiry", func() bool { return v.forgot(old) })
	if _, err := p.AcquireTunnel(context.Background(), old); !errors.Is(err, model.ErrNoEgress) {
		t.Error("leased a closed tunnel:", err)
	}
	if _, err := dialEcho(held, "tcp"); !errors.Is(err, errTunnelClosed) {
		t.Errorf("dial after grace: %v", err)
	}
	if err := roundTrip(long); err == nil {
		t.Error("conn survived the drain grace")
	}

	// Releasing the last lease closes without waiting for the grace.
	c.DrainGrace = model.Duration(time.Hour)
	if err := p.Configure(c); err != nil {
		t.Fatal(err)
	}
	l := acquire(t, p)
	id := l.Info().ID
	if err := p.RotateNow(context.Background()); err != nil {
		t.Fatal(err)
	}
	if v.forgot(id) {
		t.Fatal("closed while leased")
	}
	l.Release()
	eventually(t, "close on release", func() bool { return v.forgot(id) })
}

func TestFailedVerificationKeepsActive(t *testing.T) {
	v := &verifier{}
	p := newPool(t, v, nil)
	c := cfg(echoPeer(t).Profile("a"), echoPeer(t).Profile("b"))
	v.setReject(func(i model.TunnelInfo) error {
		if i.Name == "b" {
			return errors.New("no routes")
		}
		return nil
	})
	start(t, p, c)
	before := waitActive(t, p, 1)[0]
	if before.Name != "a" {
		t.Fatalf("active = %s", before.Name)
	}
	if err := p.RotateNow(context.Background()); err == nil {
		t.Fatal("rotation to a rejected tunnel succeeded")
	}
	if now := active(p); len(now) != 1 || now[0].ID != before.ID {
		t.Fatalf("active changed: %+v", now)
	}
	if !slices.ContainsFunc(p.Status().Tunnels, func(s model.TunnelStatus) bool {
		return s.State == model.TunnelFailed && s.LastError != ""
	}) {
		t.Error("failure not reported")
	}
	l := acquire(t, p)
	defer l.Release()
	mustEcho(t, l, "tcp").Close()
}

// A tunnel that still answers from backup routes is rotated out, but stays in
// use until a replacement verifies; one that does not verify is turned away.
func TestBackupOnlyTunnelIsReplacedMakeBeforeBreak(t *testing.T) {
	v := &verifier{}
	p := newPool(t, v, nil)
	var refused atomic.Int64
	v.setReject(func(i model.TunnelInfo) error {
		if i.Name == "b" {
			refused.Add(1)
			return errors.New("no primary route")
		}
		return nil
	})
	start(t, p, cfg(echoPeer(t).Profile("a"), echoPeer(t).Profile("b")))
	before := waitActive(t, p, 1)[0]
	v.mu.Lock()
	v.reports = map[string]model.RouteReport{before.ID: {Fault: model.FaultInsufficientDisjointRoutes, BackupOnly: true}}
	v.mu.Unlock()

	p.ReportFailure(before.ID)
	eventually(t, "replacements to be tried", func() bool { return refused.Load() >= 3 })
	now := active(p)
	if len(now) != 1 || now[0].ID != before.ID || now[0].Fault == nil || now[0].Fault.Code != model.FaultBackupOnly ||
		now[0].Fault.Detail != "serving from backup route only" {
		t.Fatalf("active = %+v", now)
	}
	l := acquire(t, p)
	mustEcho(t, l, "tcp").Close()
	l.Release()

	v.setReject(nil)
	eventually(t, "the replacement", func() bool {
		a := active(p)
		return len(a) == 1 && a[0].ID != before.ID
	})
}

func TestSingleEndpointIsNotRebuilt(t *testing.T) {
	p := newPool(t, &verifier{}, nil)
	start(t, p, cfg(echoPeer(t).Profile("a")))
	id := waitActive(t, p, 1)[0].ID
	if err := p.RotateNow(context.Background()); err == nil {
		t.Fatal("expected an error")
	}
	if active(p)[0].ID != id {
		t.Fatal("tunnel changed")
	}
}

func TestReconfigure(t *testing.T) {
	v := &verifier{}
	a, b := echoPeer(t).Profile("a"), echoPeer(t).Profile("b")
	p := newPool(t, v, nil)
	start(t, p, cfg(a))
	id := waitActive(t, p, 1)[0].ID

	// A changed profile is replaced only once its successor verifies.
	v.setReject(func(model.TunnelInfo) error { return errors.New("not yet") })
	changed := a
	changed.MTU = 1380
	if err := p.Configure(cfg(changed, b)); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond) // several failing attempts
	if now := active(p); len(now) != 1 || now[0].ID != id || !now[0].Replacing {
		t.Fatalf("old tunnel dropped or not marked: %+v", now)
	}
	v.setReject(nil)
	eventually(t, "replacement", func() bool { n := active(p); return len(n) == 1 && n[0].ID != id && !n[0].Replacing })

	// An invalid config changes nothing.
	bad := a
	bad.Endpoint = "vpn.example.com:51820"
	if err := p.Configure(cfg(bad)); err == nil {
		t.Fatal("hostname endpoint accepted")
	}

	// Disabling the active profile stops its use at once.
	cur := active(p)[0].Name
	v.setReject(func(model.TunnelInfo) error { return errors.New("no") })
	x, y := a, b
	if cur == "a" {
		x.Disabled = true
	} else {
		y.Disabled = true
	}
	if err := p.Configure(cfg(x, y)); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Acquire(context.Background()); !errors.Is(err, model.ErrNoEgress) {
		t.Fatalf("disabled profile still served: %v", err)
	}
	v.setReject(nil)
	waitActive(t, p, 1)
	if err := p.Configure(cfg()); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Acquire(context.Background()); !errors.Is(err, model.ErrNoEgress) {
		t.Fatalf("no profiles: %v", err)
	}
}

type mappedBind struct {
	conn.Bind
	endpoints map[string]string
}

func (b mappedBind) ParseEndpoint(endpoint string) (conn.Endpoint, error) {
	return b.Bind.ParseEndpoint(b.endpoints[endpoint])
}

func TestReconfigureMullvadHAMode(t *testing.T) {
	const first, second = "us-dal-wg-001", "us-dal-wg-002"
	a, b := echoPeer(t), echoPeer(t)
	profile := a.Profile(first, b)
	l := &relayList{Locations: map[string]location{"us-dal": {City: "Dallas"}}}
	l.Wireguard.Relays = []relay{
		{Hostname: first, Location: "us-dal", Active: true, IPv4: "198.51.100.1", PublicKey: profile.PublicKey},
		{Hostname: second, Location: "us-dal", Active: true, IPv4: "198.51.100.2", PublicKey: b.PublicKey()},
	}
	checking := make(chan model.TunnelInfo, 1)
	allow := make(chan struct{})
	p := newPool(t, diagVerifier{verify: func(ctx context.Context, d model.TunnelDialer) error {
		if d.Info().Name == second {
			checking <- d.Info()
			select {
			case <-allow:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return nil
	}}, func(o *Options) {
		o.Bind = func() conn.Bind {
			return mappedBind{Bind: vpntest.NewBind(), endpoints: map[string]string{
				"198.51.100.1:51820": a.Endpoint(), "198.51.100.2:51820": b.Endpoint(),
			}}
		}
	})
	p.catalog.list.Store(l)
	c := model.VPNConfig{Mullvad: &model.MullvadConfig{PrivateKey: profile.PrivateKey, Addresses: profile.Addresses}}
	if err := p.ConfigureForHA(c, model.HAPrimary); err != nil {
		t.Fatal(err)
	}
	if err := p.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	old := waitActive(t, p, 1)[0]
	if old.Name != first {
		t.Fatalf("primary active server: %s", old.Name)
	}
	assertTestError(t, p, second, model.ErrUnknownServer)

	if err := p.ConfigureForHA(c, model.HASecondary); err != nil {
		t.Fatal(err)
	}
	newTunnel := receive(t, checking)
	now := active(p)
	if len(now) != 1 || now[0].ID != old.ID || !now[0].Replacing {
		t.Fatalf("old tunnel while replacement verifies: %+v", now)
	}
	assertTestError(t, p, first, model.ErrUnknownServer)
	lease := acquire(t, p)
	mustEcho(t, lease, "tcp").Close()
	lease.Release()
	close(allow)

	eventually(t, "the replacement in the secondary's share", func() bool {
		now := active(p)
		return len(now) == 1 && now[0].ID == newTunnel.ID && !now[0].Replacing
	})
	lease = acquire(t, p)
	defer lease.Release()
	mustEcho(t, lease, "tcp").Close()
}

func TestScatter(t *testing.T) {
	v := &verifier{}
	p := newPool(t, v, nil)
	c := cfg(echoPeer(t).Profile("a"), echoPeer(t).Profile("b"), echoPeer(t).Profile("c"))
	c.Mode = model.EgressScatter
	start(t, p, c)
	tunnels := waitActive(t, p, 2)
	if tunnels[0].Endpoint == tunnels[1].Endpoint {
		t.Fatal("same endpoint twice")
	}
	got := map[string]int{}
	for range 400 {
		l := acquire(t, p)
		got[l.Info().ID]++
		l.Release()
	}
	if len(got) != 2 {
		t.Fatalf("distribution: %v", got)
	}
	for id, n := range got {
		if n < 40 {
			t.Errorf("%s got only %d of 400", id, n)
		}
	}
	selected := tunnels[1].ID
	for range 10 {
		l, err := p.AcquireWhere(t.Context(), func(info model.TunnelInfo) bool { return info.ID == selected })
		if err != nil {
			t.Fatal(err)
		}
		if l.Info().ID != selected {
			t.Fatalf("leased excluded tunnel %s", l.Info().ID)
		}
		l.Release()
	}
	if _, err := p.AcquireWhere(t.Context(), func(model.TunnelInfo) bool { return false }); !errors.Is(err, model.ErrNoRoute) {
		t.Fatalf("no usable tunnel: %v", err)
	}

	if err := p.RotateNow(context.Background()); err != nil {
		t.Fatal(err)
	}
	waitActive(t, p, 2)

	// A reported failure is replaced.
	dead := active(p)[0].ID
	p.ReportFailure(dead)
	eventually(t, "replacement", func() bool {
		n := active(p)
		return len(n) == 2 && n[0].ID != dead && n[1].ID != dead
	})

	c.Mode = model.EgressRotate
	if err := p.Configure(c); err != nil {
		t.Fatal(err)
	}
	waitActive(t, p, 1)
}

func TestWeightedFavoursLowRTT(t *testing.T) {
	near, far := &member{rtt: 10 * time.Millisecond}, &member{rtt: 90 * time.Millisecond}
	n := 0
	for range 2000 {
		if weighted([]*member{near, far}) == near {
			n++
		}
	}
	if n < 1650 || n > 1950 { // expected 1800
		t.Fatalf("near picked %d of 2000", n)
	}
}

func TestDeadPeersFailClosedAndRecover(t *testing.T) {
	v := &verifier{}
	a, b := echoPeer(t), echoPeer(t)
	stalled := make(chan model.Event, 1)
	p := newPool(t, v, func(o *Options) {
		o.StallAfter = 300 * time.Millisecond
		o.HandshakeTimeout = 300 * time.Millisecond
		o.Event = func(e model.Event) {
			if e.Code == string(model.FaultStalled) {
				select {
				case stalled <- e:
				default:
				}
			}
		}
	})
	start(t, p, cfg(a.Profile("a"), b.Profile("b")))
	live := waitActive(t, p, 1)[0]
	a.Stop()
	b.Stop()

	began := time.Now()
	eventually(t, "ErrNoEgress", func() bool {
		l, err := p.Acquire(context.Background())
		if err != nil {
			return errors.Is(err, model.ErrNoEgress)
		}
		defer l.Release()
		if c, err := dialEcho(l, "udp"); err == nil {
			_, _ = c.Write(make([]byte, 200))
			c.Close()
		}
		return false
	})
	if d := time.Since(began); d > 5*time.Second {
		t.Errorf("detection took %v", d)
	}
	if e := receive(t, stalled); e.Kind != "tunnel" || e.Subject != live.Name {
		t.Fatalf("stalled tunnel event: %+v", e)
	}
	if p.Status().Healthy {
		t.Error("healthy with no tunnel")
	}
	a.Start()
	b.Start()
	waitActive(t, p, 1)
	l := acquire(t, p)
	defer l.Release()
	mustEcho(t, l, "tcp").Close()
}

func TestHealthCheck(t *testing.T) {
	now := time.Now()
	fresh := wgStats{handshake: now, rx: 100, tx: 100}
	run := func(next wgStats, after time.Duration) string {
		var h healthState
		h.check(fresh, now, 25*time.Second, 2*time.Second, 15*time.Second, 3*time.Minute)
		h.check(next, now, 25*time.Second, 2*time.Second, 15*time.Second, 3*time.Minute)
		return h.check(next, now.Add(after), 25*time.Second, 2*time.Second, 15*time.Second, 3*time.Minute)
	}
	sent := wgStats{handshake: now, rx: 100, tx: 400}
	if run(sent, 16*time.Second) == "" {
		t.Error("unanswered data not detected")
	}
	if run(sent, 5*time.Second) != "" {
		t.Error("failed too early")
	}
	if r := run(wgStats{handshake: now, rx: 100, tx: 132}, time.Minute); r != "" {
		t.Error("idle keepalive failed: " + r)
	}
	if run(wgStats{handshake: now, rx: 100, tx: 132}, 4*time.Minute) == "" {
		t.Error("stale handshake not detected")
	}
}

func TestDirectEgress(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	// Without the flag there is no direct dialer at all.
	v := &verifier{}
	p := newPool(t, v, nil)
	start(t, p, cfg())
	time.Sleep(100 * time.Millisecond)
	if _, err := p.Acquire(context.Background()); !errors.Is(err, model.ErrNoEgress) {
		t.Fatalf("Acquire: %v", err)
	}
	v.mu.Lock()
	n := len(v.verified)
	v.mu.Unlock()
	if p.direct != nil || p.Status().DirectEgressAllowed || n != 0 {
		t.Fatal("direct egress exists without the flag")
	}

	allow := func(o *Options) { o.Startup.AllowDirectEgress = true }
	rejected := &verifier{reject: func(model.TunnelInfo) error { return errors.New("no") }}
	p = newPool(t, rejected, allow)
	start(t, p, cfg())
	time.Sleep(100 * time.Millisecond)
	if _, err := p.Acquire(context.Background()); !errors.Is(err, model.ErrNoEgress) {
		t.Fatalf("unverified direct egress handed out: %v", err)
	}

	v = &verifier{}
	p = newPool(t, v, allow)
	start(t, p, cfg())
	eventually(t, "direct egress", func() bool { return p.Status().Healthy })
	l := acquire(t, p)
	defer l.Release()
	if i := l.Info(); !i.Direct || i.Operator != "direct" {
		t.Fatalf("info: %+v", i)
	}
	c, err := l.DialContext(context.Background(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
	if _, err := l.DialContext(context.Background(), "tcp", "localhost:1"); err == nil {
		t.Fatal("hostname accepted")
	}

	// A verified tunnel always takes over.
	if err := p.Configure(cfg(echoPeer(t).Profile("a"))); err != nil {
		t.Fatal(err)
	}
	eventually(t, "tunnel", func() bool { n := active(p); return len(n) == 1 && !n[0].Direct })
	l2 := acquire(t, p)
	defer l2.Release()
	if l2.Info().Direct {
		t.Fatal("direct used while a tunnel is up")
	}
}

func TestConcurrentUseAndClose(t *testing.T) {
	p := newPool(t, &verifier{}, nil)
	c := cfg(echoPeer(t).Profile("a"), echoPeer(t).Profile("b"), echoPeer(t).Profile("c"))
	c.Mode = model.EgressScatter
	c.DrainGrace = model.Duration(5 * time.Millisecond)
	start(t, p, c)
	waitActive(t, p, 2)

	ctx, stop := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	for range 6 {
		wg.Go(func() {
			for ctx.Err() == nil {
				l, err := p.Acquire(ctx)
				if err != nil {
					continue
				}
				if conn, err := dialEcho(l, "udp"); err == nil {
					_, _ = conn.Write([]byte("x"))
					conn.Close()
				}
				p.Status()
				l.Release()
			}
		})
	}
	wg.Go(func() {
		for ctx.Err() == nil {
			_ = p.RotateNow(ctx)
		}
	})
	wg.Go(func() {
		for i := 0; ctx.Err() == nil; i++ {
			n := c
			if i%2 == 0 {
				n.Mode = model.EgressRotate
			}
			_ = p.Configure(n)
			time.Sleep(20 * time.Millisecond)
		}
	})
	time.Sleep(500 * time.Millisecond)
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	stop()
	wg.Wait()
	if _, err := p.Acquire(context.Background()); !errors.Is(err, model.ErrNoEgress) {
		t.Fatalf("Acquire after Close: %v", err)
	}
	if n := len(p.Status().Tunnels); n != 0 {
		for _, s := range p.Status().Tunnels {
			if s.State != model.TunnelFailed {
				t.Errorf("tunnel left: %+v", s)
			}
		}
	}
}

func TestCloseLeavesNothing(t *testing.T) {
	a, b := echoPeer(t), echoPeer(t)
	ca, cb := a.Profile("a"), b.Profile("b")
	time.Sleep(50 * time.Millisecond)
	goroutines, fds := runtime.NumGoroutine(), countFDs()

	v := &verifier{}
	p := newPool(t, v, func(o *Options) { o.Startup.AllowDirectEgress = true })
	c := cfg(ca, cb)
	c.Mode = model.EgressScatter
	start(t, p, c)
	waitActive(t, p, 2)
	var conns []net.Conn
	l := acquire(t, p)
	for _, n := range []string{"tcp", "udp"} {
		conns = append(conns, mustEcho(t, l, n))
	}
	blocked := make(chan error, 1)
	go func() {
		_, err := conns[1].Read(make([]byte, 1))
		blocked <- err
	}()
	// Close with a lease held and conns open.
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-blocked:
		if err == nil {
			t.Error("read succeeded after Close")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Close left a read blocked")
	}
	l.Release()
	v.mu.Lock()
	for _, i := range v.verified {
		if !slices.Contains(v.forgotten, i.ID) {
			t.Errorf("%s not forgotten", i.ID)
		}
	}
	v.mu.Unlock()

	deadline := time.Now().Add(10 * time.Second)
	for runtime.NumGoroutine() > goroutines || countFDs() > fds {
		if time.Now().After(deadline) {
			buf := make([]byte, 1<<20)
			t.Fatalf("leak: goroutines %d > %d, fds %d > %d\n%s",
				runtime.NumGoroutine(), goroutines, countFDs(), fds, buf[:runtime.Stack(buf, true)])
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// countFDs is 0 where /proc is unavailable.
func countFDs() int {
	e, _ := os.ReadDir("/proc/self/fd")
	return len(e)
}
