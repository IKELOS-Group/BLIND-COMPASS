package upstream

import (
	"context"
	"errors"
	"net"
	"net/netip"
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

var (
	fixtureVPN        = netip.MustParseAddr("192.0.2.254")
	fixtureDNSRelay   = netip.MustParseAddr("127.1.0.1")
	fixtureODoHRelay  = netip.MustParseAddr("198.51.100.1")
	fixtureODoHTarget = netip.MustParseAddr("203.0.113.1")
	fixtureResolver   = netip.MustParseAddr("127.0.0.1")
)

// loopDialer is the test tunnel: it reaches 127.0.0.1 only and logs every dial.
type loopDialer struct {
	info  model.TunnelInfo
	mu    sync.Mutex
	dials []string

	// pinned counts the leases held by tunnel ID; dialling, the dials under
	// way. With hang set a dial lasts until it is cancelled, and a bit longer,
	// and counts in unpinned if it starts or ends with no lease held.
	pinned, dialling, unpinned atomic.Int32
	hang                       atomic.Bool
}

func newDialer(id, operator string) *loopDialer {
	return &loopDialer{info: model.TunnelInfo{ID: id, Name: id, Operator: operator, Jurisdiction: "SE", MTU: 1420, EndpointAddr: fixtureVPN}}
}

func (d *loopDialer) Info() model.TunnelInfo { return d.info }
func (d *loopDialer) Release()               {}

func (d *loopDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	ap, err := netip.ParseAddrPort(address)
	if err != nil || (!ap.Addr().IsLoopback() && ap.Addr() != fixtureODoHRelay && ap.Addr() != fixtureODoHTarget) {
		return nil, errors.New("test dialer refuses " + address)
	}
	d.mu.Lock()
	d.dials = append(d.dials, address)
	d.mu.Unlock()
	d.dialling.Add(1)
	defer d.dialling.Add(-1)
	if d.hang.Load() {
		check := func() {
			if d.pinned.Load() == 0 {
				d.unpinned.Add(1)
			}
		}
		check()
		defer check()
		<-ctx.Done()
		time.Sleep(50 * time.Millisecond)
		return nil, ctx.Err()
	}
	return (&net.Dialer{}).DialContext(ctx, network, netip.AddrPortFrom(fixtureResolver, ap.Port()).String())
}

func (d *loopDialer) dialled() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	return slices.Clone(d.dials)
}

type fakeEgress struct{ d *loopDialer }

func (f fakeEgress) Acquire(context.Context) (model.EgressLease, error) {
	if f.d == nil {
		return nil, model.ErrNoEgress
	}
	return f.d, nil
}
func (f fakeEgress) AcquireTunnel(_ context.Context, id string) (model.EgressLease, error) {
	if f.d == nil || f.d.info.ID != id {
		return nil, model.ErrNoEgress
	}
	f.d.pinned.Add(1)
	return &pinnedLease{loopDialer: f.d}, nil
}

type pinnedLease struct {
	*loopDialer
	once sync.Once
}

func (l *pinnedLease) Release() { l.once.Do(func() { l.pinned.Add(-1) }) }

func (fakeEgress) Status() model.EgressStatus      { return model.EgressStatus{} }
func (fakeEgress) RotateNow(context.Context) error { return nil }

func listen(t *testing.T) (net.PacketConn, net.Listener, string) {
	t.Helper()
	for range 20 {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		pc, err := net.ListenPacket("udp", l.Addr().String())
		if err != nil {
			l.Close()
			continue
		}
		return pc, l, l.Addr().String()
	}
	t.Fatal("no port free for both udp and tcp")
	return nil, nil, ""
}

type mockResolver struct {
	*upstreamtest.Resolver
	addr string
	hop  model.HopStamp
}

func startResolver(t *testing.T, operator string, es uint16, h upstreamtest.Handler) mockResolver {
	t.Helper()
	r, err := upstreamtest.NewResolver(es, operator+".test", h)
	if err != nil {
		t.Fatal(err)
	}
	pc, l, addr := listen(t)
	r.Serve(pc, l)
	t.Cleanup(r.Close)
	return mockResolver{r, addr, model.HopStamp{Name: "res-" + operator, Operator: operator, Jurisdiction: "CH", Stamp: r.Stamp(addr)}}
}

type mockRelay struct {
	*upstreamtest.Relay
	addr string
	hop  model.HopStamp
}

func startRelay(t *testing.T, operator string) mockRelay {
	t.Helper()
	r := upstreamtest.NewRelay((&net.Dialer{}).DialContext)
	pc, l, addr := listen(t)
	r.Serve(pc, l)
	t.Cleanup(r.Close)
	// Advertise a separate /24. The mock dialer maps this to the loopback listener.
	addr = netip.AddrPortFrom(fixtureDNSRelay, netip.MustParseAddrPort(addr).Port()).String()
	return mockRelay{r, addr, model.HopStamp{Name: "relay-" + operator, Operator: operator, Jurisdiction: "US", Stamp: upstreamtest.RelayStamp(addr)}}
}

func config(relays []mockRelay, resolvers []mockResolver) model.UpstreamConfig {
	c := model.UpstreamConfig{Exclusive: true, MaxRTTMillis: 800, RetryAfter: model.Duration(time.Second), Protocols: []string{"dnscrypt"}}
	for _, r := range relays {
		c.Relays = append(c.Relays, r.hop)
	}
	for _, r := range resolvers {
		c.Resolvers = append(c.Resolvers, r.hop)
	}
	return c
}

// pairedFixture gives tests of a single wire fixture two logical operators.
func pairedFixture(c model.UpstreamConfig) model.UpstreamConfig {
	if len(c.Relays) == 1 {
		c.Relays = append(c.Relays, upstreamtest.AlternateOperator(c.Relays[0]))
	}
	if len(c.Resolvers) == 1 {
		c.Resolvers = append(c.Resolvers, upstreamtest.AlternateOperator(c.Resolvers[0]))
	}
	return c
}

func newEngine(t *testing.T, d *loopDialer, o Options, c model.UpstreamConfig) *Engine {
	t.Helper()
	o.Egress = fakeEgress{d}
	if o.LookupASN == nil {
		o.LookupASN = upstreamtest.FixtureASN
	}
	e, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close() })
	if err := e.Configure(c); err != nil {
		t.Fatal(err)
	}
	return e
}

func verify(t *testing.T, e *Engine, d *loopDialer) {
	t.Helper()
	if err := e.VerifyTunnel(t.Context(), d); err != nil {
		t.Fatal(err)
	}
}

func query(name string, qtype uint16) *dns.Msg {
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(name), qtype)
	return q
}

func resolve(t *testing.T, e *Engine, q *dns.Msg) (*dns.Msg, model.RouteInfo) {
	t.Helper()
	r, ri, err := e.Resolve(t.Context(), q)
	if err != nil {
		t.Fatal(err)
	}
	return r, ri
}

func routesIn(e *Engine, state string) (out []model.RouteStatus) {
	for _, r := range e.Status().Routes {
		if r.State == state {
			out = append(out, r)
		}
	}
	return out
}

func reasons(e *Engine) string {
	var s []string
	for _, r := range routesIn(e, routeQuarantined) {
		s = append(s, r.Reason)
	}
	return strings.Join(s, "; ")
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}
