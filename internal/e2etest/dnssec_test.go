package e2etest

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"blind-compass/internal/model"
	"blind-compass/internal/upstream/upstreamtest"
)

const (
	liarPort      = 4445
	signedAddress = "192.0.2.10"
	forgedAddress = "203.0.113.66"
	lyingNames    = 400
)

func signedName(i int) string { return fmt.Sprintf("host%d.signed.", i) }

// A pool with one honest route and one whose resolver lies: no client ever sees
// a forged answer, and the lying route ends up quarantined.
func TestE2E_LyingResolver(t *testing.T) {
	lies := map[string]func(*dns.Msg){
		"strips signatures": func(m *dns.Msg) {
			m.Answer = slices.DeleteFunc(m.Answer, func(rr dns.RR) bool { return rr.Header().Rrtype == dns.TypeRRSIG })
		},
		"forges an address with AD": func(m *dns.Msg) {
			m.AuthenticatedData = true
			m.Answer = []dns.RR{&dns.A{
				Hdr: dns.RR_Header{Name: m.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
				A:   net.ParseIP(forgedAddress),
			}}
		},
		"denies an existing name": func(m *dns.Msg) {
			m.Rcode, m.Answer, m.Ns = dns.RcodeNameError, nil, nil
		},
	}
	for name, lie := range lies {
		t.Run(name, func(t *testing.T) { testLyingResolver(t, lie) })
	}
}

// serveResolver runs a second resolver inside a peer and returns its stamp.
func serveResolver(t *testing.T, ps *peerStack, r *upstreamtest.Resolver, port uint16) string {
	t.Helper()
	address := netip.AddrPortFrom(resolverTunnelIP, port)
	pc, err := ps.peer.Net.ListenUDP(net.UDPAddrFromAddrPort(address))
	if err != nil {
		t.Fatal(err)
	}
	l, err := ps.peer.Net.ListenTCP(net.TCPAddrFromAddrPort(address))
	if err != nil {
		t.Fatal(err)
	}
	r.Serve(pc, l)
	t.Cleanup(r.Close)
	return r.Stamp(address.String())
}

func testLyingResolver(t *testing.T, lie func(*dns.Msg)) {
	var told atomic.Int64
	// The honest resolver is the slower one, so that the liar is preferred
	// until it is caught.
	ps := newPeerStack(t, func(network string, q *dns.Msg) *dns.Msg {
		time.Sleep(20 * time.Millisecond)
		return upstreamtest.StaticHandler(network, q)
	})
	handler := testTree.Handler(upstreamtest.StaticHandler)
	liar, err := upstreamtest.NewResolver(2, "lying-resolver", func(network string, q *dns.Msg) *dns.Msg {
		m := handler(network, q)
		if q.Question[0].Qtype == dns.TypeA && strings.HasPrefix(dns.CanonicalName(q.Question[0].Name), "host") {
			told.Add(1)
			lie(m)
		}
		return m
	})
	if err != nil {
		t.Fatal(err)
	}
	stamp := serveResolver(t, ps, liar, liarPort)

	prof, _ := plainProfile(t, ps.peer, "peer1")
	cfg := baseTestConfig()
	cfg.VPN.Profiles = []model.WireGuardProfile{prof}
	cfg.Upstream.Hops = model.TwoHop
	cfg.Upstream.Resolvers = []model.HopStamp{ps.resolverStamp(), {
		Name: "liar", Operator: "liar-op", Jurisdiction: "SE", Stamp: stamp,
	}, upstreamtest.AlternateOperator(ps.resolverStamp())}
	// A tunnel serves only with two disjoint routes, so a second honest one has
	// to remain once the liar is quarantined.

	a, _ := startTestApp(t, cfg, nil)
	routes := func(state string) (names []string) {
		for _, r := range a.Upstream().Status().Routes {
			if r.State == state {
				names = append(names, r.Resolver)
			}
		}
		return names
	}
	waitUntil(t, 10*time.Second, "all routes admitted", func() bool { return len(routes("active")) == 3 })
	dnsAddr := a.ListenerAddr("dns", "udp").String()

	asked := 0
	ask := func() {
		r, _ := dnsQuery(t, "udp", dnsAddr, signedName(asked), dns.TypeA)
		asked++
		if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 {
			t.Fatalf("query %d: %v", asked, r)
		}
		if got := r.Answer[0].(*dns.A).A.String(); got != signedAddress {
			t.Fatalf("query %d reached the client with %s", asked, got)
		}
	}
	quarantined := func() bool { return slices.Contains(routes("quarantined"), "liar") }
	for !quarantined() && asked < lyingNames-20 {
		ask()
	}
	if !quarantined() || told.Load() < 3 {
		t.Fatalf("after %d queries and %d lies the route is not quarantined", asked, told.Load())
	}
	before := told.Load()
	for range 20 {
		ask()
	}
	if told.Load() != before {
		t.Error("a quarantined route was still asked")
	}
	t.Logf("quarantined after %d lies; %d queries, none forged", before, asked)
	events := a.Events(500)
	if !slices.ContainsFunc(events, func(e model.Event) bool { return e.Kind == "route" && e.Code == "bogus_data" }) {
		t.Errorf("no quarantine event: %+v", events)
	}
	out, err := a.Simulate(context.Background(), model.SimulateRequest{Client: "127.0.0.1", Name: signedName(0), Type: "A"})
	if err != nil || out.Event.Verdict != model.VerdictSecure {
		t.Errorf("simulate: %+v, %v", out.Event, err)
	}
}
