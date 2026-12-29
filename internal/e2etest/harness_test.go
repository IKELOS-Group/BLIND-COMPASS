package e2etest

import (
	"bytes"
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"blind-compass/internal/app"
	"blind-compass/internal/dns/dnssec/dnssectest"
	"blind-compass/internal/model"
	"blind-compass/internal/store"
	"blind-compass/internal/upstream/upstreamtest"
	"blind-compass/internal/vpn/vpntest"
)

var (
	relayTunnelIP    = netip.MustParseAddr("10.99.0.1")
	resolverTunnelIP = netip.MustParseAddr("203.0.113.2")
)

const (
	relayPort    = 4443
	resolverPort = 4444
)

// peerStack is an in-process WireGuard peer whose virtual netstack hosts both
// a DNSCrypt relay (10.99.0.1:4443) and a DNSCrypt resolver (203.0.113.2:4444),
// with inspecting wrappers that record peer IPs and raw bytes.
type peerStack struct {
	peer     *vpntest.Peer
	relay    *upstreamtest.Relay
	resolver *upstreamtest.Resolver

	relayInspect    *packetInspector
	resolverInspect *packetInspector
	relayDialed     *atomic.Int64
}

func newPeerStack(t *testing.T, handler upstreamtest.Handler) *peerStack {
	handler = testTree.Handler(handler)
	t.Helper()
	peer := vpntest.NewPeer(t, relayTunnelIP, resolverTunnelIP)

	res, err := upstreamtest.NewResolver(2, "test-resolver", handler)
	if err != nil {
		t.Fatalf("new mock resolver: %v", err)
	}
	resUDP, err := peer.Net.ListenUDP(&net.UDPAddr{IP: resolverTunnelIP.AsSlice(), Port: resolverPort})
	if err != nil {
		t.Fatalf("resolver ListenUDP: %v", err)
	}
	resTCP, err := peer.Net.ListenTCP(&net.TCPAddr{IP: resolverTunnelIP.AsSlice(), Port: resolverPort})
	if err != nil {
		t.Fatalf("resolver ListenTCP: %v", err)
	}
	resInsp := newPacketInspector()
	res.Serve(resInsp.wrapPacketConn(resUDP), resInsp.wrapListener(resTCP))

	// Relay dials the resolver inside the peer's netstack, sourcing UDP from relayTunnelIP.
	var relayDialed atomic.Int64
	rel := upstreamtest.NewRelay(func(ctx context.Context, network, address string) (net.Conn, error) {
		relayDialed.Add(1)
		if strings.HasPrefix(network, "udp") {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return nil, err
			}
			return peer.Net.DialUDPAddrPort(netip.AddrPortFrom(relayTunnelIP, 0), ap)
		}
		return peer.Net.DialContext(ctx, network, address)
	})
	relUDP, err := peer.Net.ListenUDP(&net.UDPAddr{IP: relayTunnelIP.AsSlice(), Port: relayPort})
	if err != nil {
		t.Fatalf("relay ListenUDP: %v", err)
	}
	relTCP, err := peer.Net.ListenTCP(&net.TCPAddr{IP: relayTunnelIP.AsSlice(), Port: relayPort})
	if err != nil {
		t.Fatalf("relay ListenTCP: %v", err)
	}
	relInsp := newPacketInspector()
	rel.Serve(relInsp.wrapPacketConn(relUDP), relInsp.wrapListener(relTCP))

	t.Cleanup(func() {
		rel.Close()
		res.Close()
	})

	return &peerStack{
		peer:            peer,
		relay:           rel,
		resolver:        res,
		relayInspect:    relInsp,
		resolverInspect: resInsp,
		relayDialed:     &relayDialed,
	}
}

func (ps *peerStack) relayStamp() model.HopStamp {
	return model.HopStamp{
		Name:         "test-relay",
		Stamp:        upstreamtest.RelayStamp(netip.AddrPortFrom(relayTunnelIP, relayPort).String()),
		Operator:     "relay-op",
		Jurisdiction: "CH",
	}
}

func (ps *peerStack) resolverStamp() model.HopStamp {
	return model.HopStamp{
		Name:         "test-resolver",
		Stamp:        ps.resolver.Stamp(netip.AddrPortFrom(resolverTunnelIP, resolverPort).String()),
		Operator:     "resolver-op",
		Jurisdiction: "IS",
	}
}

// shareResolverKey makes dst share src's exact DNSCrypt resolver stamp and
// keypair so two WireGuard peers can serve the identical configured stamp.
func newSharedPeerStacks(t *testing.T, count int, handler upstreamtest.Handler) ([]*peerStack, model.HopStamp, model.HopStamp) {
	handler = testTree.Handler(handler)
	t.Helper()
	// Create one shared mock resolver keypair per peer by running a single
	// upstreamtest.Resolver served across each peer's netstack? No: each peer
	// has its own Relay + its own Resolver with a distinct stamp OR we can give
	// each peer its own resolver stamp (all admitted) OR attach the same
	// Resolver instance to multiple netstack listeners!
	// Looking at upstreamtest.Resolver.Serve: it appends pc and l to s.closers
	// and serves each independently! That means one Resolver keypair can serve
	// inside BOTH Peer A and Peer B's netstacks while each peer has its OWN
	// independent Relay and inspecting counters!
	sharedRes, err := upstreamtest.NewResolver(2, "shared-resolver", handler)
	if err != nil {
		t.Fatalf("new shared resolver: %v", err)
	}
	t.Cleanup(sharedRes.Close)

	stacks := make([]*peerStack, count)
	for i := range count {
		peer := vpntest.NewPeer(t, relayTunnelIP, resolverTunnelIP)

		resUDP, err := peer.Net.ListenUDP(&net.UDPAddr{IP: resolverTunnelIP.AsSlice(), Port: resolverPort})
		if err != nil {
			t.Fatalf("peer %d resolver ListenUDP: %v", i, err)
		}
		resTCP, err := peer.Net.ListenTCP(&net.TCPAddr{IP: resolverTunnelIP.AsSlice(), Port: resolverPort})
		if err != nil {
			t.Fatalf("peer %d resolver ListenTCP: %v", i, err)
		}
		resInsp := newPacketInspector()
		sharedRes.Serve(resInsp.wrapPacketConn(resUDP), resInsp.wrapListener(resTCP))

		rel := upstreamtest.NewRelay(func(ctx context.Context, network, address string) (net.Conn, error) {
			if strings.HasPrefix(network, "udp") {
				ap, err := netip.ParseAddrPort(address)
				if err != nil {
					return nil, err
				}
				return peer.Net.DialUDPAddrPort(netip.AddrPortFrom(relayTunnelIP, 0), ap)
			}
			return peer.Net.DialContext(ctx, network, address)
		})
		relUDP, err := peer.Net.ListenUDP(&net.UDPAddr{IP: relayTunnelIP.AsSlice(), Port: relayPort})
		if err != nil {
			t.Fatalf("peer %d relay ListenUDP: %v", i, err)
		}
		relTCP, err := peer.Net.ListenTCP(&net.TCPAddr{IP: relayTunnelIP.AsSlice(), Port: relayPort})
		if err != nil {
			t.Fatalf("peer %d relay ListenTCP: %v", i, err)
		}
		relInsp := newPacketInspector()
		rel.Serve(relInsp.wrapPacketConn(relUDP), relInsp.wrapListener(relTCP))
		t.Cleanup(rel.Close)

		stacks[i] = &peerStack{
			peer:            peer,
			relay:           rel,
			resolver:        sharedRes,
			relayInspect:    relInsp,
			resolverInspect: resInsp,
		}
	}
	return stacks, stacks[0].relayStamp(), stacks[0].resolverStamp()
}

// plainProfile returns a vpntest peer's client profile with its private key
// unsealed to plaintext so the real AES-256-GCM vault seals it during Apply.
func plainProfile(t *testing.T, p *vpntest.Peer, name string) (model.WireGuardProfile, string) {
	t.Helper()
	prof := p.Profile(name)
	rawKey, err := (vpntest.Vault{}).Open(prof.PrivateKey, model.AADWireGuardPrivateKey)
	if err != nil {
		t.Fatalf("open vpntest key: %v", err)
	}
	prof.PrivateKey = model.Secret(rawKey)
	return prof, string(rawKey)
}

// testTree is the signed root the mock resolvers serve. Validation stays on in
// the suite: unsigned fixtures are provably insecure below this root.
var testTree = func() *dnssectest.Tree {
	tree := dnssectest.New()
	tree.AddAdmissionRecords()
	for i := range lyingNames {
		tree.Add(signedName(i) + " 300 IN A " + signedAddress)
	}
	return tree
}()

func baseTestConfig() *model.Config {
	cfg := store.DefaultConfig()
	cfg.Listeners = []model.ListenerConfig{
		{Name: "dns", Protocol: model.ProtoDNS, Address: "127.0.0.1:0"},
	}
	cfg.Views = []model.ViewConfig{
		{Name: "local", Listeners: []string{"dns"}, ClientCIDRs: []string{"127.0.0.0/8", "::1/128"}, Action: model.ViewAllow},
	}
	cfg.VPN.MinInterval = model.Duration(10 * time.Minute)
	cfg.VPN.MaxInterval = model.Duration(20 * time.Minute)
	cfg.VPN.DrainGrace = model.Duration(2 * time.Second)
	cfg.Upstream.MaxRTTMillis, cfg.Upstream.BackupMaxRTTMillis = 1000, 1000
	cfg.Upstream.RetryAfter = model.Duration(400 * time.Millisecond)
	cfg.Upstream.Exclusive = true
	return cfg
}

func startTestApp(t *testing.T, cfg *model.Config, customize func(*app.Options)) (*app.App, *bytes.Buffer) {
	t.Helper()
	var tokBuf bytes.Buffer
	opts := app.Options{
		DataDir:                  t.TempDir(),
		ControlAddr:              "127.0.0.1:0",
		Version:                  "e2e-test",
		SetupTokenWriter:         &tokBuf,
		VPNBind:                  vpntest.NewBind,
		VPNHandshakeTimeout:      5 * time.Second,
		VPNVerifyTimeout:         8 * time.Second,
		VPNHealthInterval:        200 * time.Millisecond,
		VPNStallAfter:            600 * time.Millisecond,
		VPNStaleAfter:            30 * time.Second,
		VPNRetryMin:              100 * time.Millisecond,
		VPNRetryMax:              400 * time.Millisecond,
		UpstreamLookupASN:        upstreamtest.FixtureASN,
		UpstreamProbeNames:       []string{"probe.example"},
		UpstreamSignedName:       dnssectest.SignedName,
		UpstreamAdmitTimeout:     6 * time.Second,
		UpstreamMaintainInterval: 200 * time.Millisecond,
		CatalogRefreshInterval:   -1,
		ListsRefreshInterval:     -1,
	}
	if customize != nil {
		customize(&opts)
	}
	a, err := app.New(opts)
	if err != nil {
		t.Fatalf("app.New: %v", err)
	}
	if cfg != nil {
		if cfg.DNSSEC.TrustAnchors == nil {
			cfg.DNSSEC.TrustAnchors = []string{testTree.Anchor()}
		}
		if _, err := a.Store().Apply(context.Background(), cfg, model.ApplyOptions{}); err != nil {
			_ = a.Close()
			t.Fatalf("store.Apply: %v", err)
		}
	}
	if err := a.Start(context.Background()); err != nil {
		_ = a.Close()
		t.Fatalf("app.Start: %v", err)
	}
	t.Cleanup(func() {
		if err := a.Close(); err != nil {
			t.Errorf("app.Close: %v", err)
		}
	})
	return a, &tokBuf
}

func waitUntil(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out after %v waiting for %s", timeout, desc)
}

func dnsQuery(t *testing.T, network, addr, name string, qtype uint16) (*dns.Msg, time.Duration) {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	m.RecursionDesired = true
	m.SetEdns0(1232, false)
	c := &dns.Client{Net: network, Timeout: 4 * time.Second}
	start := time.Now()
	r, _, err := c.Exchange(m, addr)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("%s query %s @ %s failed: %v", network, name, addr, err)
	}
	return r, elapsed
}

// ---- packet/connection inspector for 3-hop verification ----

type packetInspector struct {
	mu      sync.Mutex
	peers   map[string]int
	payload [][]byte
}

func newPacketInspector() *packetInspector {
	return &packetInspector{peers: make(map[string]int)}
}

func (pi *packetInspector) record(remote net.Addr, data []byte) {
	ip := remote.String()
	if ap, err := netip.ParseAddrPort(ip); err == nil {
		ip = ap.Addr().Unmap().String()
	}
	cp := append([]byte(nil), data...)
	pi.mu.Lock()
	pi.peers[ip]++
	pi.payload = append(pi.payload, cp)
	pi.mu.Unlock()
}

func (pi *packetInspector) peerIPs() map[string]int {
	pi.mu.Lock()
	defer pi.mu.Unlock()
	out := make(map[string]int, len(pi.peers))
	for k, v := range pi.peers {
		out[k] = v
	}
	return out
}

func (pi *packetInspector) containsBytes(needle []byte) bool {
	pi.mu.Lock()
	defer pi.mu.Unlock()
	for _, p := range pi.payload {
		if bytes.Contains(p, needle) {
			return true
		}
	}
	return false
}

func (pi *packetInspector) wrapPacketConn(pc net.PacketConn) net.PacketConn {
	return &inspectingPacketConn{PacketConn: pc, insp: pi}
}

func (pi *packetInspector) wrapListener(l net.Listener) net.Listener {
	return &inspectingListener{Listener: l, insp: pi}
}

type inspectingPacketConn struct {
	net.PacketConn
	insp *packetInspector
}

func (c *inspectingPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	n, addr, err := c.PacketConn.ReadFrom(p)
	if err == nil && n > 0 {
		c.insp.record(addr, p[:n])
	}
	return n, addr, err
}

type inspectingListener struct {
	net.Listener
	insp *packetInspector
}

func (l *inspectingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &inspectingConn{Conn: c, insp: l.insp}, nil
}

type inspectingConn struct {
	net.Conn
	insp *packetInspector
}

func (c *inspectingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.insp.record(c.Conn.RemoteAddr(), p[:n])
	}
	return n, err
}

// startHTTPSOnPeer starts an HTTPS server inside a vpntest peer's netstack.
func startHTTPSOnPeer(t *testing.T, peer *vpntest.Peer, ip netip.Addr, port int, tlsCfg *tls.Config, h http.Handler) {
	t.Helper()
	ln, err := peer.Net.ListenTCP(&net.TCPAddr{IP: ip.AsSlice(), Port: port})
	if err != nil {
		t.Fatalf("peer ListenTCP %s:%d: %v", ip, port, err)
	}
	tln := tls.NewListener(ln, tlsCfg)
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		_ = srv.Serve(tln)
	}()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = tln.Close()
	})
}

func extractSetupToken(stderr string) string {
	for line := range strings.Lines(stderr) {
		if _, after, ok := strings.Cut(line, "first-run setup token file (one-time use): "); ok {
			data, _ := os.ReadFile(strings.TrimSpace(after))
			return strings.TrimSpace(string(data))
		}
	}
	return ""
}
