package upstream

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"blind-compass/internal/model"
	"blind-compass/internal/upstream/upstreamtest"
)

// loopDialer is the test tunnel: it reaches 127.0.0.1 only and logs every dial.
type loopDialer struct {
	info  model.TunnelInfo
	mu    sync.Mutex
	dials []string
}

func newDialer(id, operator string) *loopDialer {
	return &loopDialer{info: model.TunnelInfo{ID: id, Name: id, Operator: operator, Jurisdiction: "SE", MTU: 1420}}
}

func (d *loopDialer) Info() model.TunnelInfo { return d.info }
func (d *loopDialer) Release()               {}

func (d *loopDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	ap, err := netip.ParseAddrPort(address)
	if err != nil || !ap.Addr().IsLoopback() {
		return nil, errors.New("test dialer refuses " + address)
	}
	d.mu.Lock()
	d.dials = append(d.dials, address)
	d.mu.Unlock()
	return (&net.Dialer{}).DialContext(ctx, network, address)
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

func newEngine(t *testing.T, d *loopDialer, o Options, c model.UpstreamConfig) *Engine {
	t.Helper()
	o.Egress = fakeEgress{d}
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
