package e2etest

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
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

func TestE2E_SplitHorizonAndImmediateLocalServing(t *testing.T) {
	// No VPN profiles configured: authoritative zones and listeners MUST serve
	// immediately (< 5 ms) even while no tunnel exists.
	cfg := baseTestConfig()
	cfg.Listeners = []model.ListenerConfig{
		{Name: "lan", Protocol: model.ProtoDNS, Address: "127.0.0.1:0"},
		{Name: "tailnet", Protocol: model.ProtoDNS, Address: "127.0.0.1:0"},
	}
	cfg.Views = []model.ViewConfig{
		{Name: "lan", Listeners: []string{"lan"}, ClientCIDRs: []string{"127.0.0.0/8", "10.110.20.0/24"}, Action: model.ViewAllow},
		{Name: "tailnet", Listeners: []string{"tailnet"}, ClientCIDRs: []string{"127.0.0.0/8", "100.64.0.0/10"}, Action: model.ViewAllow},
	}
	cfg.Zones = []model.ZoneConfig{
		{
			Name: "int.example.test",
			Records: []model.RecordConfig{
				{Name: "id", Type: "A", TTL: 300, Value: "10.110.20.20", Views: []string{"lan"}},
				{Name: "id", Type: "A", TTL: 300, Value: "100.118.66.14", Views: []string{"tailnet"}},
			},
		},
		{
			Name:  "lan.example.test",
			Views: []string{"lan"},
			Records: []model.RecordConfig{
				{Name: "dns01", Type: "A", TTL: 300, Value: "10.110.20.10"},
			},
		},
		{
			Name:   "lan.example.test",
			Views:  []string{"tailnet"},
			Policy: model.ZoneNXDomain,
		},
	}

	a, _ := startTestApp(t, cfg, nil)
	lanAddr := a.ListenerAddr("lan", "udp").String()
	tnAddr := a.ListenerAddr("tailnet", "udp").String()

	// LAN view sees 10.110.20.20 and dns01.lan.example.test.
	r, elapsed := dnsQuery(t, "udp", lanAddr, "id.int.example.test", dns.TypeA)
	if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 || !strings.Contains(r.Answer[0].String(), "10.110.20.20") {
		t.Fatalf("LAN id.int.example.test got %v", r)
	}
	if elapsed > 20*time.Millisecond {
		t.Fatalf("local zone took too long: %v", elapsed)
	}
	r, _ = dnsQuery(t, "udp", lanAddr, "dns01.lan.example.test", dns.TypeA)
	if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 || !strings.Contains(r.Answer[0].String(), "10.110.20.10") {
		t.Fatalf("LAN dns01.lan got %v", r)
	}

	// Tailnet view sees 100.118.66.14 and NXDOMAIN for *.lan.example.test.
	r, _ = dnsQuery(t, "udp", tnAddr, "id.int.example.test", dns.TypeA)
	if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 || !strings.Contains(r.Answer[0].String(), "100.118.66.14") {
		t.Fatalf("Tailnet id.int.example.test got %v", r)
	}
	r, _ = dnsQuery(t, "udp", tnAddr, "dns01.lan.example.test", dns.TypeA)
	if r.Rcode != dns.RcodeNameError {
		t.Fatalf("Tailnet dns01.lan expected NXDOMAIN, got %s", dns.RcodeToString[r.Rcode])
	}

	// Also verify CIDR-based view classification via Simulate.
	simLan, err := a.Simulate(context.Background(), model.SimulateRequest{
		Name: "id.int.example.test", Type: "A", Client: "10.110.20.55", Listener: "lan",
	})
	if err != nil || simLan.Event.View != "lan" || len(simLan.Answer) != 1 || !strings.Contains(simLan.Answer[0], "10.110.20.20") {
		t.Fatalf("Simulate LAN failed: %+v err=%v", simLan, err)
	}
	simTN, err := a.Simulate(context.Background(), model.SimulateRequest{
		Name: "id.int.example.test", Type: "A", Client: "100.91.218.31", Listener: "tailnet",
	})
	if err != nil || simTN.Event.View != "tailnet" || len(simTN.Answer) != 1 || !strings.Contains(simTN.Answer[0], "100.118.66.14") {
		t.Fatalf("Simulate Tailnet failed: %+v err=%v", simTN, err)
	}
}

func TestE2E_BlockingAndPause(t *testing.T) {
	ps := newPeerStack(t, upstreamtest.StaticHandler)
	prof, _ := plainProfile(t, ps.peer, "peer1")

	cfg := baseTestConfig()
	cfg.Rules = []model.RuleConfig{
		{Rule: "||doubleclick.net^"},
	}
	cfg.VPN.Profiles = []model.WireGuardProfile{prof}
	cfg.Upstream.Relays = []model.HopStamp{ps.relayStamp(), upstreamtest.AlternateOperator(ps.relayStamp())}
	cfg.Upstream.Resolvers = []model.HopStamp{ps.resolverStamp(), upstreamtest.AlternateOperator(ps.resolverStamp())}

	a, _ := startTestApp(t, cfg, nil)
	waitUntil(t, 8*time.Second, "egress healthy", func() bool { return a.Egress().Status().Healthy })
	dnsAddr := a.ListenerAddr("dns", "udp").String()

	// Blocked -> 0.0.0.0
	r, _ := dnsQuery(t, "udp", dnsAddr, "doubleclick.net", dns.TypeA)
	if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 || !strings.Contains(r.Answer[0].String(), "0.0.0.0") {
		t.Fatalf("expected doubleclick.net blocked to 0.0.0.0, got %v", r)
	}

	// Pause blocking -> resolves upstream (192.0.2.1).
	a.Filter().Pause(model.PauseScope{}, 200*time.Millisecond)
	r, _ = dnsQuery(t, "udp", dnsAddr, "doubleclick.net", dns.TypeA)
	if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 || !strings.Contains(r.Answer[0].String(), "192.0.2.1") {
		t.Fatalf("expected doubleclick.net allowed during pause, got %v", r)
	}

	// After pause expires -> blocked again!
	waitUntil(t, 2*time.Second, "pause to expire and blocking to resume", func() bool {
		r, _ := dnsQuery(t, "udp", dnsAddr, "doubleclick.net", dns.TypeA)
		return r.Rcode == dns.RcodeSuccess && len(r.Answer) == 1 && strings.Contains(r.Answer[0].String(), "0.0.0.0")
	})
}

func TestE2E_ThreeHopTraversalAndCiphertextIsolation(t *testing.T) {
	ps := newPeerStack(t, func(network string, q *dns.Msg) *dns.Msg {
		r := upstreamtest.StaticHandler(network, q)
		if len(r.Answer) != 0 {
			r.Answer[0].(*dns.A).A = net.IPv4(198, 51, 100, 42)
		}
		return r
	})
	prof, _ := plainProfile(t, ps.peer, "peer1")
	clientTunnelIP := strings.TrimSuffix(prof.Addresses[0], "/32")

	cfg := baseTestConfig()
	cfg.VPN.Profiles = []model.WireGuardProfile{prof}
	cfg.Upstream.Relays = []model.HopStamp{ps.relayStamp(), upstreamtest.AlternateOperator(ps.relayStamp())}
	cfg.Upstream.Resolvers = []model.HopStamp{ps.resolverStamp(), upstreamtest.AlternateOperator(ps.resolverStamp())}

	a, _ := startTestApp(t, cfg, nil)
	waitUntil(t, 8*time.Second, "egress healthy", func() bool { return a.Egress().Status().Healthy })
	dnsAddr := a.ListenerAddr("dns", "udp").String()

	beforeRelay := ps.relay.UDP.Load()
	beforeRes := ps.resolver.UDP.Load()

	const marker = "secret-threehop-qname-7731"
	qname := marker + ".example.org"
	r, _ := dnsQuery(t, "udp", dnsAddr, qname, dns.TypeA)
	if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 || !strings.Contains(r.Answer[0].String(), "198.51.100.42") {
		t.Fatalf("3-hop query failed: %v", r)
	}

	// Assert counters increased on BOTH Hop 2 (Relay) and Hop 3 (Resolver).
	if ps.relay.UDP.Load() <= beforeRelay {
		t.Fatalf("relay UDP counter did not increment (%d -> %d)", beforeRelay, ps.relay.UDP.Load())
	}
	if ps.resolver.UDP.Load() <= beforeRes {
		t.Fatalf("resolver UDP counter did not increment (%d -> %d)", beforeRes, ps.resolver.UDP.Load())
	}
	if ps.relay.Rejected.Load() != 0 {
		t.Fatalf("relay rejected %d malformed packets", ps.relay.Rejected.Load())
	}

	// Relay must have seen ONLY the peer's tunnel IP (10.98.x.x), never 127.0.0.1.
	relayPeers := ps.relayInspect.peerIPs()
	if len(relayPeers) != 1 || relayPeers[clientTunnelIP] == 0 {
		t.Fatalf("relay expected to see only client tunnel IP %s, got %v", clientTunnelIP, relayPeers)
	}

	// Resolver must have been reached exclusively via the Relay (never directly
	// from the client's tunnel IP 10.98.x.x or host loopback 127.0.0.1).
	resPeers := ps.resolverInspect.peerIPs()
	if resPeers[clientTunnelIP] != 0 || resPeers["127.0.0.1"] != 0 {
		t.Fatalf("PRIVACY BREACH: resolver saw client/host IP directly: %v", resPeers)
	}
	if resPeers[relayTunnelIP.String()] == 0 || ps.relayDialed.Load() == 0 {
		t.Fatalf("expected resolver traffic from relay IP %s, peers=%v relayDialed=%d",
			relayTunnelIP, resPeers, ps.relayDialed.Load())
	}

	// The queried name MUST NEVER appear in plaintext (ASCII or DNS wire format)
	// in any bytes handled by the Relay.
	if ps.relayInspect.containsBytes([]byte(marker)) {
		t.Fatalf("PRIVACY BREACH: relay observed plaintext qname ASCII %q", marker)
	}
	wireLabel := append([]byte{byte(len(marker))}, []byte(marker)...)
	if ps.relayInspect.containsBytes(wireLabel) {
		t.Fatalf("PRIVACY BREACH: relay observed plaintext qname wire label")
	}

	// Query log must record the 3-hop route metadata.
	recent := a.Queries().Recent(5)
	if len(recent) == 0 || recent[0].Source != model.SourceUpstream || recent[0].Route == nil ||
		strings.TrimSuffix(recent[0].Route.Relay, "-backup") != "test-relay" ||
		strings.TrimSuffix(recent[0].Route.Resolver, "-backup") != "test-resolver" {
		t.Fatalf("unexpected query log entry: %+v", recent)
	}
}

func TestE2E_RotationUnderLoadZeroDrops(t *testing.T) {
	stacks, relStamp, resStamp := newSharedPeerStacks(t, 2, upstreamtest.StaticHandler)
	profA, _ := plainProfile(t, stacks[0].peer, "peer-a")
	profB, _ := plainProfile(t, stacks[1].peer, "peer-b")

	cfg := baseTestConfig()
	cfg.VPN.Mode = model.EgressRotate
	cfg.VPN.Profiles = []model.WireGuardProfile{profA, profB}
	cfg.Upstream.Relays = []model.HopStamp{relStamp, upstreamtest.AlternateOperator(relStamp)}
	cfg.Upstream.Resolvers = []model.HopStamp{resStamp, upstreamtest.AlternateOperator(resStamp)}

	a, _ := startTestApp(t, cfg, nil)
	waitUntil(t, 8*time.Second, "initial tunnel healthy", func() bool { return a.Egress().Status().Healthy })
	dnsAddr := a.ListenerAddr("dns", "udp").String()

	// Continuous uncached query load across 4 concurrent workers during rotation.
	stopLoad := make(chan struct{})
	var (
		wg      sync.WaitGroup
		total   atomic.Int64
		failed  atomic.Int64
		firstEr atomic.Value
	)
	for w := range 4 {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			c := &dns.Client{Net: "udp", Timeout: 4 * time.Second}
			for seq := 0; ; seq++ {
				select {
				case <-stopLoad:
					return
				default:
				}
				m := new(dns.Msg)
				m.SetQuestion(fmt.Sprintf("rot-%d-%d.example.org.", worker, seq), dns.TypeA)
				m.RecursionDesired = true
				m.SetEdns0(1232, false)
				r, _, err := c.Exchange(m, dnsAddr)
				total.Add(1)
				if err != nil || r.Rcode != dns.RcodeSuccess || len(r.Answer) == 0 {
					failed.Add(1)
					firstEr.CompareAndSwap(nil, fmt.Sprintf("err=%v r=%v", err, r))
				}
				time.Sleep(5 * time.Millisecond)
			}
		}(w)
	}

	// Let some queries traverse the first peer, then perform two rotations.
	waitUntil(t, 3*time.Second, "initial load queries", func() bool { return total.Load() >= 10 })
	if err := a.Egress().RotateNow(context.Background()); err != nil {
		close(stopLoad)
		wg.Wait()
		t.Fatalf("first RotateNow failed: %v", err)
	}
	time.Sleep(80 * time.Millisecond)
	if err := a.Egress().RotateNow(context.Background()); err != nil {
		close(stopLoad)
		wg.Wait()
		t.Fatalf("second RotateNow failed: %v", err)
	}
	time.Sleep(50 * time.Millisecond)

	close(stopLoad)
	wg.Wait()

	if failed.Load() != 0 {
		t.Fatalf("expected 0 failed queries during rotation, got %d/%d (first: %v)", failed.Load(), total.Load(), firstEr.Load())
	}
	if a.Egress().Status().Rotations < 2 {
		t.Fatalf("expected >= 2 rotations, got %d", a.Egress().Status().Rotations)
	}
	if stacks[0].relay.UDP.Load() == 0 || stacks[1].relay.UDP.Load() == 0 {
		t.Fatalf("expected both peers to carry traffic during rotation: peer0=%d peer1=%d",
			stacks[0].relay.UDP.Load(), stacks[1].relay.UDP.Load())
	}
}

func TestE2E_ScatterOverBothPeers(t *testing.T) {
	stacks, relStamp, resStamp := newSharedPeerStacks(t, 2, upstreamtest.StaticHandler)
	profA, _ := plainProfile(t, stacks[0].peer, "peer-a")
	profB, _ := plainProfile(t, stacks[1].peer, "peer-b")

	cfg := baseTestConfig()
	cfg.VPN.Mode = model.EgressScatter
	cfg.VPN.ScatterTunnels = 2
	cfg.VPN.Profiles = []model.WireGuardProfile{profA, profB}
	cfg.Upstream.Relays = []model.HopStamp{relStamp, upstreamtest.AlternateOperator(relStamp)}
	cfg.Upstream.Resolvers = []model.HopStamp{resStamp, upstreamtest.AlternateOperator(resStamp)}

	a, _ := startTestApp(t, cfg, nil)
	waitUntil(t, 10*time.Second, "both scatter tunnels active", func() bool {
		active := 0
		for _, tun := range a.Egress().Status().Tunnels {
			if tun.State == model.TunnelActive {
				active++
			}
		}
		return active == 2
	})

	dnsAddr := a.ListenerAddr("dns", "udp").String()
	before0 := stacks[0].relay.UDP.Load()
	before1 := stacks[1].relay.UDP.Load()

	for i := range 40 {
		r, _ := dnsQuery(t, "udp", dnsAddr, fmt.Sprintf("scatter-%d.example.org", i), dns.TypeA)
		if r.Rcode != dns.RcodeSuccess || len(r.Answer) == 0 {
			t.Fatalf("scatter query %d failed: %v", i, r)
		}
	}

	got0 := stacks[0].relay.UDP.Load() - before0
	got1 := stacks[1].relay.UDP.Load() - before1
	if got0 == 0 || got1 == 0 {
		t.Fatalf("expected scatter traffic on BOTH peers, got peer0=%d peer1=%d", got0, got1)
	}
}

func TestE2E_OutageFailClosedStaleCacheZeroLeakAndRecovery(t *testing.T) {
	ps := newPeerStack(t, func(network string, q *dns.Msg) *dns.Msg {
		r := upstreamtest.StaticHandler(network, q)
		if len(r.Answer) != 0 {
			answer := r.Answer[0].(*dns.A)
			answer.Hdr.Ttl = 1
			answer.A = net.IPv4(192, 0, 2, 77)
		}
		return r
	})
	prof, _ := plainProfile(t, ps.peer, "peer1")

	cfg := baseTestConfig()
	cfg.Zones = []model.ZoneConfig{
		{
			Name: "int.example.test",
			Records: []model.RecordConfig{
				{Name: "id", Type: "A", TTL: 300, Value: "10.110.20.20"},
			},
		},
	}
	cfg.Cache.StaleMaxAge = model.Duration(24 * time.Hour)
	cfg.Cache.StaleTTL = 30
	cfg.VPN.Profiles = []model.WireGuardProfile{prof}
	cfg.Upstream.Relays = []model.HopStamp{ps.relayStamp(), upstreamtest.AlternateOperator(ps.relayStamp())}
	cfg.Upstream.Resolvers = []model.HopStamp{ps.resolverStamp(), upstreamtest.AlternateOperator(ps.resolverStamp())}

	a, _ := startTestApp(t, cfg, nil)
	waitUntil(t, 8*time.Second, "egress healthy", func() bool { return a.Egress().Status().Healthy })
	dnsAddr := a.ListenerAddr("dns", "udp").String()

	// Warm the cache with a 1-second TTL entry.
	r, _ := dnsQuery(t, "udp", dnsAddr, "stale-survive.example.org", dns.TypeA)
	if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 || !strings.Contains(r.Answer[0].String(), "192.0.2.77") {
		t.Fatalf("cache warm query failed: %v", r)
	}

	// Wait past the 1s TTL so the entry is stale (served via optimistic stale cache).
	time.Sleep(1100 * time.Millisecond)

	// Kill the peer and drive tunnel failure detection to fail-closed state.
	ps.peer.Stop()
	// Sending uncached queries triggers OnTunnelFailure -> pool.ReportFailure
	// (and health monitor stall detection also trips).
	go func() {
		c := &dns.Client{Net: "udp", Timeout: 1500 * time.Millisecond}
		for i := range 6 {
			if !a.Egress().Status().Healthy {
				return
			}
			m := new(dns.Msg).SetQuestion(fmt.Sprintf("trigger-fail-%d.example.org.", i), dns.TypeA)
			m.RecursionDesired = true
			m.SetEdns0(1232, false)
			_, _, _ = c.Exchange(m, dnsAddr)
		}
	}()
	waitUntil(t, 8*time.Second, "egress unhealthy after peer killed", func() bool {
		return !a.Egress().Status().Healthy
	})

	// 1. Uncached external query -> immediate SERVFAIL.
	r, _ = dnsQuery(t, "udp", dnsAddr, "uncached-outage.example.org", dns.TypeA)
	if r.Rcode != dns.RcodeServerFailure {
		t.Fatalf("expected SERVFAIL for uncached query during outage, got %s", dns.RcodeToString[r.Rcode])
	}

	// 2. Authoritative internal zone -> NOERROR without waiting on upstream/VPN.
	const outageLocalLimit = 50 * time.Millisecond
	r, zoneDur := dnsQuery(t, "udp", dnsAddr, "id.int.example.test", dns.TypeA)
	if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 || !strings.Contains(r.Answer[0].String(), "10.110.20.20") {
		t.Fatalf("zone query failed during outage: %v", r)
	}
	if zoneDur >= outageLocalLimit {
		t.Fatalf("zone query during outage took %v (want < %v)", zoneDur, outageLocalLimit)
	}

	// 3. Stale cache entry -> NOERROR without waiting on upstream/VPN.
	r, staleDur := dnsQuery(t, "udp", dnsAddr, "stale-survive.example.org", dns.TypeA)
	if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 || !strings.Contains(r.Answer[0].String(), "192.0.2.77") {
		t.Fatalf("stale cache query failed during outage: %v", r)
	}
	if !slices.Contains(model.EDECodes(r), dns.ExtendedErrorCodeStaleAnswer) {
		t.Fatalf("stale cache query missing EDE stale-answer code: %v", model.EDECodes(r))
	}
	if staleDur >= outageLocalLimit {
		t.Fatalf("stale cache query during outage took %v (want < %v)", staleDur, outageLocalLimit)
	}

	// 4. Runtime /proc/self/fd + /proc/self/net check: ZERO external sockets!
	assertOnlyLoopbackSockets(t)

	// 5. Recovery when peer returns.
	ps.peer.Start()
	waitUntil(t, 10*time.Second, "egress recovery after peer restart", func() bool {
		return a.Egress().Status().Healthy
	})
	r, _ = dnsQuery(t, "udp", dnsAddr, "recovered-after-outage.example.org", dns.TypeA)
	if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 || !strings.Contains(r.Answer[0].String(), "192.0.2.77") {
		t.Fatalf("query after recovery failed: %v", r)
	}
}

func TestE2E_TruncatedTCPFallbackThroughTunnel(t *testing.T) {
	// Return a large TXT RRset on the target name so the mock DNSCrypt resolver
	// returns TC=1 over UDP (exceeding query length) and the full payload over TCP.
	bigText := strings.Repeat("A", 200)
	ps := newPeerStack(t, func(network string, q *dns.Msg) *dns.Msg {
		r := upstreamtest.StaticHandler(network, q)
		if strings.HasPrefix(q.Question[0].Name, "big-txt.") && q.Question[0].Qtype == dns.TypeTXT {
			for range 8 {
				r.Answer = append(r.Answer, &dns.TXT{
					Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 300},
					Txt: []string{bigText},
				})
			}
		}
		return r
	})
	prof, _ := plainProfile(t, ps.peer, "peer1")

	cfg := baseTestConfig()
	cfg.VPN.Profiles = []model.WireGuardProfile{prof}
	cfg.Upstream.Relays = []model.HopStamp{ps.relayStamp(), upstreamtest.AlternateOperator(ps.relayStamp())}
	cfg.Upstream.Resolvers = []model.HopStamp{ps.resolverStamp(), upstreamtest.AlternateOperator(ps.resolverStamp())}

	a, _ := startTestApp(t, cfg, nil)
	waitUntil(t, 8*time.Second, "egress healthy", func() bool { return a.Egress().Status().Healthy })

	// Query over TCP on the local listener so the large response isn't truncated on the client hop.
	tcpAddr := a.ListenerAddr("dns", "tcp").String()
	beforeRelayTCP := ps.relay.TCP.Load()
	beforeResTCP := ps.resolver.TCP.Load()

	r, _ := dnsQuery(t, "tcp", tcpAddr, "big-txt.example.org", dns.TypeTXT)
	if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 8 {
		t.Fatalf("expected 8 TXT records after TC=1 TCP fallback, got rcode=%s len=%d", dns.RcodeToString[r.Rcode], len(r.Answer))
	}
	if ps.relay.TCP.Load() <= beforeRelayTCP || ps.resolver.TCP.Load() <= beforeResTCP {
		t.Fatalf("expected TCP fallback through tunnel: relayTCP=%d->%d resolverTCP=%d->%d",
			beforeRelayTCP, ps.relay.TCP.Load(), beforeResTCP, ps.resolver.TCP.Load())
	}
}

func TestE2E_ODoHInScatterMode(t *testing.T) {
	ca, err := upstreamtest.NewCA()
	if err != nil {
		t.Fatal(err)
	}
	relayTLS, err := ca.ServerConfig("odoh-relay.test", relayTunnelIP.String())
	if err != nil {
		t.Fatal(err)
	}
	targetTLS, err := ca.ServerConfig("odoh-target.test", resolverTunnelIP.String())
	if err != nil {
		t.Fatal(err)
	}

	// DNSCrypt resolver inside the peers resolves odoh-target.test -> 203.0.113.2
	// so ODoH key fetches happen organically across both scatter tunnels!
	dnsHandler := func(network string, q *dns.Msg) *dns.Msg {
		r := upstreamtest.StaticHandler(network, q)
		if len(r.Answer) != 0 {
			ip := net.IPv4(192, 0, 2, 10)
			switch strings.ToLower(q.Question[0].Name) {
			case "odoh-target.test.":
				ip = resolverTunnelIP.AsSlice()
			case "odoh-relay.test.":
				ip = relayTunnelIP.AsSlice()
			}
			r.Answer[0].(*dns.A).A = ip
		}
		return r
	}

	stacks, dcRelStamp, dcResStamp := newSharedPeerStacks(t, 2, dnsHandler)

	odohTarget, err := upstreamtest.NewODoHTarget(func(network string, q *dns.Msg) *dns.Msg {
		if m := testTree.Answer(q); m != nil {
			return m
		}
		r := upstreamtest.StaticHandler(network, q)
		if len(r.Answer) != 0 {
			r.Answer[0].(*dns.A).A = net.IPv4(203, 0, 113, 99)
		}
		return r
	})
	if err != nil {
		t.Fatal(err)
	}

	odohRelays := make([]*upstreamtest.ODoHRelay, 2)
	for i, ps := range stacks {
		// Give the DNSCrypt relay higher latency than local ODoH so p2 EWMA
		// routing consistently prefers the admitted ODoH routes on both peers
		// while DNSCrypt resolves odoh-target.test for cross-tunnel key fetch.
		ps.relay.SetFaults(upstreamtest.Faults{Delay: 80 * time.Millisecond})
		peer := ps.peer
		startHTTPSOnPeer(t, peer, resolverTunnelIP, 443, targetTLS, odohTarget)
		odohRelays[i] = &upstreamtest.ODoHRelay{
			Client: &http.Client{
				Timeout: 5 * time.Second,
				Transport: &http.Transport{
					TLSClientConfig: &tls.Config{RootCAs: ca.Pool(), ServerName: "odoh-target.test"},
					DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
						return peer.Net.DialContext(ctx, network, resolverTunnelIP.String()+":443")
					},
				},
			},
		}
		startHTTPSOnPeer(t, peer, relayTunnelIP, 443, relayTLS, odohRelays[i])
	}

	profA, _ := plainProfile(t, stacks[0].peer, "peer-a")
	profB, _ := plainProfile(t, stacks[1].peer, "peer-b")
	peerBPort := netip.MustParseAddrPort(profB.Endpoint).Port()
	profB.Endpoint = netip.AddrPortFrom(netip.MustParseAddr("127.1.0.1"), peerBPort).String()

	cfg := baseTestConfig()
	cfg.VPN.Mode = model.EgressScatter
	cfg.VPN.ScatterTunnels = 2
	cfg.VPN.Profiles = []model.WireGuardProfile{profA, profB}
	cfg.Upstream.Protocols = []string{"dnscrypt", "odoh"}
	cfg.Upstream.PoolSize = 4
	cfg.Upstream.Relays = []model.HopStamp{
		dcRelStamp, upstreamtest.AlternateOperator(dcRelStamp),
		{
			Name:         "test-odoh-relay",
			Stamp:        upstreamtest.ODoHRelayStamp(relayTunnelIP.String()+":443", "odoh-relay.test", "/proxy"),
			Operator:     "odoh-relay-op",
			Jurisdiction: "CH",
		},
	}
	cfg.Upstream.Resolvers = []model.HopStamp{
		dcResStamp, upstreamtest.AlternateOperator(dcResStamp),
		{
			Name:         "test-odoh-target",
			Stamp:        upstreamtest.ODoHTargetStamp("odoh-target.test", "/dns-query"),
			Operator:     "odoh-target-op",
			Jurisdiction: "IS",
		},
	}

	epoch := time.Now()
	var elapsed atomic.Int64
	a, _ := startTestApp(t, cfg, func(o *app.Options) {
		o.UpstreamRootCAs = ca.Pool()
		o.VPNBind = vpntest.NewAliasBind
		o.UpstreamODoHNow = func() time.Time { return epoch.Add(time.Duration(elapsed.Load())) }
		o.UpstreamODoHConfirmMin, o.UpstreamODoHConfirmMax = 2*time.Minute, 2*time.Minute
	})

	waitUntil(t, 12*time.Second, "one key fetch and both tunnels available", func() bool {
		if odohTarget.Fetches.Load() != 1 || len(a.Egress().Status().Tunnels) != 2 {
			return false
		}
		for _, r := range a.Upstream().Status().Routes {
			if strings.Contains(r.Reason, "matching fetch") {
				return true
			}
		}
		return false
	})
	for _, r := range a.Upstream().Status().Routes {
		if r.State == "active" && r.Protocol == "odoh" {
			t.Fatal("an unconfirmed ODoH key was admitted")
		}
	}
	elapsed.Store(int64(2 * time.Minute))

	// Both fetching exits may serve after their matching observations.
	waitUntil(t, 12*time.Second, "ODoH routes admitted on both scatter tunnels", func() bool {
		tunnelsWithODoH := map[string]bool{}
		for _, r := range a.Upstream().Status().Routes {
			if r.State == "active" && r.Protocol == "odoh" {
				tunnelsWithODoH[r.TunnelID] = true
			}
		}
		return len(tunnelsWithODoH) == 2 && odohTarget.Fetches.Load() == 2
	})

	dnsAddr := a.ListenerAddr("dns", "udp").String()
	before0 := odohRelays[0].Queries.Load()
	before1 := odohRelays[1].Queries.Load()
	beforeTarget := odohTarget.Queries.Load()

	// Query until ODoH has carried some on both tunnels. On a busy machine its
	// admission burst can measure slower than DNSCrypt, and then it is only
	// preferred once exploration has measured it again.
	deadline := time.Now().Add(time.Minute)
	for i := 0; i < 60 || ((odohRelays[0].Queries.Load() == before0 || odohRelays[1].Queries.Load() == before1) && time.Now().Before(deadline)); i++ {
		r, _ := dnsQuery(t, "udp", dnsAddr, fmt.Sprintf("odoh-scatter-%d.example.org", i), dns.TypeA)
		if r.Rcode != dns.RcodeSuccess || len(r.Answer) == 0 {
			t.Fatalf("odoh scatter query %d failed: %v", i, r)
		}
	}

	got0 := odohRelays[0].Queries.Load() - before0
	got1 := odohRelays[1].Queries.Load() - before1
	gotTarget := odohTarget.Queries.Load() - beforeTarget
	if got0 == 0 || got1 == 0 || gotTarget == 0 {
		t.Fatalf("expected ODoH queries on both scatter peers and target: peer0=%d peer1=%d target=%d", got0, got1, gotTarget)
	}
}

func TestE2E_CtlImportIkelosAndCheck(t *testing.T) {
	binPath := filepath.Join(t.TempDir(), "blind-compassctl")
	build := exec.Command("go", "build", "-o", binPath, "../../cmd/blind-compassctl")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build blind-compassctl: %v\n%s", err, out)
	}

	sitePath := filepath.Join("..", "..", "testdata", "ikelos", "site.yml")

	// 1. import-ikelos --site testdata/ikelos/site.yml --dry-run
	var stdout, stderr bytes.Buffer
	imp := exec.Command(binPath, "import-ikelos", "--site", sitePath, "--dry-run")
	imp.Stdout = &stdout
	imp.Stderr = &stderr
	if err := imp.Run(); err != nil {
		t.Fatalf("import-ikelos --dry-run failed: %v\nstderr:\n%s", err, stderr.String())
	}
	if stderr.Len() == 0 {
		t.Fatalf("expected warnings on stderr for testdata/ikelos/site.yml")
	}
	if strings.Contains(stdout.String(), "warning:") {
		t.Fatalf("warnings leaked to stdout:\n%s", stdout.String())
	}
	if strings.Contains(stdout.String(), "never-copy-this-value") || strings.Contains(stderr.String(), "never-copy-this-value") {
		t.Fatalf("secret leaked into import output")
	}

	// 2. Feed rendered YAML into `blind-compassctl check -`
	var chkOut, chkErr bytes.Buffer
	chk := exec.Command(binPath, "check", "-")
	chk.Stdin = bytes.NewReader(stdout.Bytes())
	chk.Stdout = &chkOut
	chk.Stderr = &chkErr
	if err := chk.Run(); err != nil {
		t.Fatalf("blind-compassctl check rejected imported YAML: %v\nstderr:\n%s\nyaml:\n%s", err, chkErr.String(), stdout.String())
	}

	// 3. `-o FILE` writes with 0600 permissions.
	outFile := filepath.Join(t.TempDir(), "imported.yml")
	impFile := exec.Command(binPath, "import-ikelos", "--site", sitePath, "-o", outFile)
	if out, err := impFile.CombinedOutput(); err != nil {
		t.Fatalf("import-ikelos -o failed: %v\n%s", err, out)
	}
	info, err := os.Stat(outFile)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Fatalf("expected -o file mode 0600, got %04o", info.Mode().Perm())
	}
}

func TestE2E_RESTConfigApplyLive(t *testing.T) {
	cfg := baseTestConfig()
	a, tokBuf := startTestApp(t, cfg, nil)

	setupToken := extractSetupToken(tokBuf.String())
	if setupToken == "" {
		t.Fatalf("could not read setup token from file announced in stderr: %q", tokBuf.String())
	}

	baseURL := "http://" + a.ControlAddr()
	jar, _ := cookiejar.New(nil)
	hc := &http.Client{Timeout: 5 * time.Second, Jar: jar}

	// 1. Complete first-run setup to obtain session cookie + CSRF token.
	setupBody, _ := json.Marshal(map[string]string{
		"token":    setupToken,
		"username": "admin",
		"password": "super-secret-e2e-password",
	})
	resp, err := hc.Post(baseURL+"/api/v1/auth/setup", "application/json", bytes.NewReader(setupBody))
	if err != nil {
		t.Fatal(err)
	}
	var sess struct {
		Authenticated bool   `json:"authenticated"`
		CSRF          string `json:"csrf"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&sess); err != nil {
		resp.Body.Close()
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !sess.Authenticated || sess.CSRF == "" {
		t.Fatalf("setup failed: status=%d sess=%+v", resp.StatusCode, sess)
	}

	// 2. Create an API bearer token.
	tokReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/v1/tokens", strings.NewReader(`{"name":"e2e","scope":"admin"}`))
	tokReq.Header.Set("Content-Type", "application/json")
	tokReq.Header.Set("X-CSRF-Token", sess.CSRF)
	tokResp, err := hc.Do(tokReq)
	if err != nil {
		t.Fatal(err)
	}
	var created struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(tokResp.Body).Decode(&created); err != nil {
		tokResp.Body.Close()
		t.Fatal(err)
	}
	tokResp.Body.Close()
	if tokResp.StatusCode != http.StatusCreated || created.Token == "" {
		t.Fatalf("create token failed: status=%d", tokResp.StatusCode)
	}

	// 3. Apply updated YAML over REST API adding a live authoritative record.
	dnsAddr := a.ListenerAddr("dns", "udp").String()
	updated := cfg.Clone()
	updated.Listeners = []model.ListenerConfig{
		{Name: "dns", Protocol: model.ProtoDNS, Address: dnsAddr},
	}
	updated.Zones = []model.ZoneConfig{
		{
			Name: "live-apply.internal",
			Records: []model.RecordConfig{
				{Name: "api", Type: "A", TTL: 300, Value: "10.55.66.77"},
			},
		},
	}
	yamlBytes, err := store.ExportYAML(updated, store.Redacted)
	if err != nil {
		t.Fatal(err)
	}

	applyReq, _ := http.NewRequest(http.MethodPost, baseURL+"/api/v1/config/apply", bytes.NewReader(yamlBytes))
	applyReq.Header.Set("Content-Type", "application/yaml")
	applyReq.Header.Set("Authorization", "Bearer "+created.Token)
	applyResp, err := hc.Do(applyReq)
	if err != nil {
		t.Fatal(err)
	}
	applyResp.Body.Close()
	if applyResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/v1/config/apply status=%d", applyResp.StatusCode)
	}

	// 4. Live DNS listener must answer the newly applied record without restart!
	waitUntil(t, 3*time.Second, "live-apply.internal record active", func() bool {
		r, _ := dnsQuery(t, "udp", dnsAddr, "api.live-apply.internal", dns.TypeA)
		return r.Rcode == dns.RcodeSuccess && len(r.Answer) == 1 && strings.Contains(r.Answer[0].String(), "10.55.66.77")
	})
}

func TestE2E_DefaultModeZeroDiskQueryLogsAndNoSecretPlaintext(t *testing.T) {
	ps := newPeerStack(t, upstreamtest.StaticHandler)
	prof, rawWGKey := plainProfile(t, ps.peer, "peer1")

	dataDir := t.TempDir()
	cfg := baseTestConfig()
	cfg.Telemetry.PersistQueries = false // default mode
	cfg.DNSSEC.TrustAnchors = []string{testTree.Anchor()}
	cfg.VPN.Profiles = []model.WireGuardProfile{prof}
	cfg.Upstream.Relays = []model.HopStamp{ps.relayStamp(), upstreamtest.AlternateOperator(ps.relayStamp())}
	cfg.Upstream.Resolvers = []model.HopStamp{ps.resolverStamp(), upstreamtest.AlternateOperator(ps.resolverStamp())}

	const uniqueQueryMarker = "never-on-disk-qname-884129"
	a, err := app.New(app.Options{
		DataDir:                dataDir,
		ControlAddr:            "127.0.0.1:0",
		SetupTokenWriter:       &bytes.Buffer{},
		VPNBind:                vpntest.NewBind,
		VPNHandshakeTimeout:    5 * time.Second,
		VPNVerifyTimeout:       8 * time.Second,
		UpstreamLookupASN:      upstreamtest.FixtureASN,
		UpstreamProbeNames:     []string{"probe.example"},
		UpstreamSignedName:     dnssectest.SignedName,
		UpstreamAdmitTimeout:   6 * time.Second,
		CatalogRefreshInterval: -1,
		ListsRefreshInterval:   -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Store().Apply(context.Background(), cfg, model.ApplyOptions{}); err != nil {
		_ = a.Close()
		t.Fatal(err)
	}
	if err := a.Start(context.Background()); err != nil {
		_ = a.Close()
		t.Fatal(err)
	}
	waitUntil(t, 8*time.Second, "egress healthy", func() bool { return a.Egress().Status().Healthy })

	dnsAddr := a.ListenerAddr("dns", "udp").String()
	r, _ := dnsQuery(t, "udp", dnsAddr, uniqueQueryMarker+".example.org", dns.TypeA)
	if r.Rcode != dns.RcodeSuccess {
		t.Fatalf("query failed: %v", r)
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}

	// Scan EVERY file in DataDir:
	// 1. Query name must NEVER appear in ANY file in DataDir.
	// 2. Plaintext WireGuard secret must NEVER appear in ANY file in DataDir (vault.key holds only the master key).
	var filesScanned int
	err = filepath.WalkDir(dataDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() {
			return walkErr
		}
		filesScanned++
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if bytes.Contains(data, []byte(uniqueQueryMarker)) {
			t.Errorf("PRIVACY BREACH: query name %q written to disk file %s", uniqueQueryMarker, path)
		}
		if filepath.Base(path) != "vault.key" && bytes.Contains(data, []byte(rawWGKey)) {
			t.Errorf("SECRET LEAK: plaintext WireGuard key found in %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if filesScanned < 2 {
		t.Fatalf("expected at least vault.key and blind-compass.db in DataDir, scanned %d", filesScanned)
	}
}

func TestE2E_StrandedTunnelCannotReplaceServingExit(t *testing.T) {
	for _, mode := range []model.EgressMode{model.EgressRotate, model.EgressScatter} {
		t.Run(string(mode), func(t *testing.T) {
			stacks, relay, resolver := newSharedPeerStacks(t, 2, upstreamtest.StaticHandler)
			aProfile, _ := plainProfile(t, stacks[0].peer, "serving")
			bProfile, _ := plainProfile(t, stacks[1].peer, "stranded")
			altRelay, altResolver := upstreamtest.AlternateOperator(relay), upstreamtest.AlternateOperator(resolver)
			// Exclude the alternate relay on B only. A still has two disjoint
			// pairs, while every route B can admit shares the one relay.
			altRelay.Operator = bProfile.Operator
			cfg := baseTestConfig()
			cfg.VPN.Mode, cfg.VPN.ScatterTunnels = mode, 2
			cfg.VPN.Profiles = []model.WireGuardProfile{aProfile}
			cfg.Upstream.Relays = []model.HopStamp{relay, altRelay}
			cfg.Upstream.Resolvers = []model.HopStamp{resolver, altResolver}
			cfg.Upstream.PoolSize = 2
			a, _ := startTestApp(t, cfg, nil)
			waitUntil(t, 8*time.Second, "serving exit", func() bool { return a.Egress().Status().Healthy })
			addr := a.ListenerAddr("dns", "udp").String()
			queryWorks := func(name string) {
				t.Helper()
				r, _ := dnsQuery(t, "udp", addr, name, dns.TypeA)
				if r.Rcode != dns.RcodeSuccess || len(r.Answer) == 0 {
					t.Fatalf("serving exit was lost: %v", r)
				}
			}
			queryWorks("before-stranded-exit.example.org.")

			cfg.VPN.Profiles = append(cfg.VPN.Profiles, bProfile)
			applied, err := a.Store().Apply(t.Context(), cfg, model.ApplyOptions{})
			if err != nil {
				t.Fatal(err)
			}
			waitUntil(t, 8*time.Second, "replacement configuration", func() bool {
				return a.Status().ActiveRevision == applied.Revision
			})
			if mode == model.EgressRotate {
				err := a.Egress().RotateNow(t.Context())
				queryWorks("after-rejected-rotation.example.org.")
				if err == nil {
					t.Fatal("rotation accepted an endpoint with only one route")
				}
			} else {
				waitUntil(t, 8*time.Second, "second peer verification outcome", func() bool {
					for _, s := range a.Servers() {
						if s.Name == bProfile.Name && (s.State == model.ServerExit || s.Fault != nil) {
							return true
						}
					}
					return false
				})
			}
			for _, tun := range a.Egress().Status().Tunnels {
				if tun.State == model.TunnelActive && tun.Name == bProfile.Name {
					t.Fatalf("stranded peer became an active %s tunnel", mode)
				}
			}
			queryWorks("after-stranded-exit.example.org.")
		})
	}
}
