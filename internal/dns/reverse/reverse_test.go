package reverse

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	dnsserver "blind-compass/internal/dns"
	"blind-compass/internal/dns/authzone"
	"blind-compass/internal/dns/views"
	"blind-compass/internal/model"
	"blind-compass/internal/telemetry"
	"github.com/miekg/dns"
)

var testClient = netip.MustParseAddr("10.20.30.40")

func mockResolver(t *testing.T, handler dns.HandlerFunc, tcp bool) netip.AddrPort {
	t.Helper()
	var (
		pc   net.PacketConn
		ln   net.Listener
		addr netip.AddrPort
		err  error
	)
	for range 32 {
		pc, err = net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr = netip.MustParseAddrPort(pc.LocalAddr().String())
		if !tcp {
			break
		}
		ln, err = net.Listen("tcp4", addr.String())
		if err == nil {
			break
		}
		_ = pc.Close()
		pc = nil
	}
	if err != nil {
		t.Fatal(err)
	}
	start := func(s *dns.Server) {
		ready := make(chan struct{})
		s.Handler = handler
		s.NotifyStartedFunc = func() { close(ready) }
		go func() {
			if err := s.ActivateAndServe(); err != nil {
				t.Error(err)
			}
		}()
		select {
		case <-ready:
		case <-time.After(time.Second):
			t.Fatal("mock resolver did not start")
		}
		t.Cleanup(func() { _ = s.Shutdown() })
	}
	start(&dns.Server{PacketConn: pc})
	if tcp {
		start(&dns.Server{Listener: ln})
	}
	return addr
}

func ptrReply(q *dns.Msg, target string, ttl uint32) *dns.Msg {
	resp := new(dns.Msg).SetReply(q)
	resp.Answer = []dns.RR{&dns.PTR{
		Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: ttl},
		Ptr: target,
	}}
	return resp
}

func newTestStamper(t *testing.T, zones model.ZoneViewEngine, endpoint netip.AddrPort) (*Stamper, <-chan model.QueryEvent) {
	t.Helper()
	log, err := telemetry.NewQueryLog(model.TelemetryConfig{RingSize: 512})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	s := NewStamper(log)
	if endpoint.IsValid() {
		s.Reconfigure(zones, []model.ReverseResolverConfig{{Address: endpoint.String()}}, nil)
	} else {
		s.Reconfigure(zones, nil, nil)
	}
	ch, unsubscribe := s.Subscribe(512)
	t.Cleanup(unsubscribe)
	t.Cleanup(s.Close)
	return s, ch
}

func record(s *Stamper, id string, addr netip.Addr) {
	s.Record(model.QueryEvent{View: "lan", Client: addr.String(), Name: id})
}

func receive(t *testing.T, ch <-chan model.QueryEvent, id, hostname string) {
	t.Helper()
	select {
	case ev := <-ch:
		if ev.Name != id || ev.ClientName != hostname {
			t.Fatalf("received %s with hostname %q, want %s with hostname %q", ev.Name, ev.ClientName, id, hostname)
		}
	case <-time.After(time.Second):
		t.Fatalf("no recorded event for %s", id)
	}
}

func immediate(t *testing.T, ch <-chan model.QueryEvent, id string) {
	t.Helper()
	select {
	case ev := <-ch:
		if ev.Name != id || ev.ClientName != "" {
			t.Fatalf("received %+v, want immediate unnamed event %s", ev, id)
		}
	default:
		t.Fatalf("event %s was held", id)
	}
}

func gatedResolver(t *testing.T) (netip.AddrPort, <-chan struct{}, func()) {
	t.Helper()
	release := make(chan struct{})
	requests := make(chan struct{}, maxConcurrent+1)
	addr := mockResolver(t, func(w dns.ResponseWriter, q *dns.Msg) {
		requests <- struct{}{}
		<-release
		_ = w.WriteMsg(ptrReply(q, "router-host.lan.", 5))
	}, false)
	unblock := sync.OnceFunc(func() { close(release) })
	t.Cleanup(unblock)
	return addr, requests, unblock
}

func awaitRequest(t *testing.T, requests <-chan struct{}) {
	t.Helper()
	select {
	case <-requests:
	case <-time.After(time.Second):
		t.Fatal("resolver received no query")
	}
}

func TestLocalPTRPrecedence(t *testing.T) {
	var queries atomic.Int32
	endpoint := mockResolver(t, func(w dns.ResponseWriter, q *dns.Msg) {
		queries.Add(1)
		_ = w.WriteMsg(ptrReply(q, "external.lan.", 60))
	}, false)
	zones, err := authzone.Build([]model.ZoneConfig{
		{Name: "local.test", AutoPTR: true, Records: []model.RecordConfig{{Name: "laptop", Type: "A", Value: testClient.String()}}},
		{Name: "21.10.in-addr.arpa", Policy: model.ZoneNXDomain},
		{Name: "22.10.in-addr.arpa", Records: []model.RecordConfig{{Name: "0.0", Type: "A", Value: "10.22.0.2"}}},
	}, authzone.Options{})
	if err != nil {
		t.Fatal(err)
	}
	s, events := newTestStamper(t, zones, endpoint)
	record(s, "auto", testClient)
	receive(t, events, "auto", "laptop.local.test")
	record(s, "nx", netip.MustParseAddr("10.21.30.40"))
	immediate(t, events, "nx")
	record(s, "nodata", netip.MustParseAddr("10.22.0.0"))
	immediate(t, events, "nodata")
	s.mu.Lock()
	started := len(s.flights)
	s.mu.Unlock()
	if started != 0 || queries.Load() != 0 {
		t.Fatalf("local answers caused PTR flights: active=%d, queries=%d", started, queries.Load())
	}
}

func TestFastPTRStampsColdMiss(t *testing.T) {
	for _, fallback := range []bool{false, true} {
		t.Run(fmt.Sprintf("tcp-fallback=%v", fallback), func(t *testing.T) {
			var udp, tcp atomic.Int32
			endpoint := mockResolver(t, func(w dns.ResponseWriter, q *dns.Msg) {
				if len(q.Question) != 1 || q.Question[0].Name != "40.30.20.10.in-addr.arpa." ||
					q.Question[0].Qtype != dns.TypePTR || len(q.Extra) != 0 {
					t.Errorf("unexpected PTR query: %v", q)
				}
				if w.RemoteAddr().Network() == "udp" {
					udp.Add(1)
					if fallback {
						r := new(dns.Msg).SetReply(q)
						r.Truncated = true
						_ = w.WriteMsg(r)
						return
					}
				} else {
					tcp.Add(1)
				}
				r := ptrReply(q, "Router-Host.LAN.", 120)
				alias := "alias.in-addr.arpa."
				r.Answer[0].Header().Name = alias
				r.Answer = append(r.Answer, &dns.CNAME{
					Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 80}, Target: alias,
				})
				_ = w.WriteMsg(r)
			}, fallback)
			s, events := newTestStamper(t, nil, endpoint)
			start := time.Now()
			record(s, "first", testClient)
			if delay := time.Since(start); delay >= 25*time.Millisecond {
				t.Fatalf("Record took %s", delay)
			}
			receive(t, events, "first", "router-host.lan")
			wantTCP := int32(0)
			if fallback {
				wantTCP = 1
			}
			if udp.Load() != 1 || tcp.Load() != wantTCP {
				t.Fatalf("query counts UDP=%d TCP=%d", udp.Load(), tcp.Load())
			}
			s.mu.Lock()
			got := s.cache[testClient]
			s.mu.Unlock()
			if got.expires.Sub(got.saved) != 80*time.Second {
				t.Fatalf("cached chain TTL = %s", got.expires.Sub(got.saved))
			}
		})
	}
}

func TestSlowPTRReleasesFIFOAndWarmsCache(t *testing.T) {
	endpoint, requests, release := gatedResolver(t)
	s, events := newTestStamper(t, nil, endpoint)
	start := time.Now()
	record(s, "first", testClient)
	record(s, "second", testClient)
	record(s, "third", testClient)
	awaitRequest(t, requests)
	for _, id := range []string{"first", "second", "third"} {
		receive(t, events, id, "")
	}
	if delay := time.Since(start); delay < holdTime || delay > 115*time.Millisecond {
		t.Errorf("held events released after %s, want about %s", delay, holdTime)
	}
	record(s, "late", testClient)
	immediate(t, events, "late")
	if delay := time.Until(start.Add(125 * time.Millisecond)); delay > 0 {
		time.Sleep(delay)
	}
	release()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if got := s.ResolveNow(ctx, "lan", testClient); got != "router-host.lan" {
		t.Fatalf("flight completed with %q", got)
	}
	record(s, "warm", testClient)
	receive(t, events, "warm", "router-host.lan")
	select {
	case <-requests:
		t.Fatal("singleflight issued another query")
	default:
	}
	s.mu.Lock()
	got := s.cache[testClient]
	s.mu.Unlock()
	if got.expires.Sub(got.saved) != minTTL {
		t.Fatalf("cached TTL = %s", got.expires.Sub(got.saved))
	}
}

func TestRouterForwardedNegativeTerminates(t *testing.T) {
	zones, err := authzone.Build([]model.ZoneConfig{
		{Name: "20.10.in-addr.arpa", Views: []string{"router"}, Policy: model.ZoneNXDomain},
		{Name: "127.in-addr.arpa", Views: []string{"router"}, Policy: model.ZoneNXDomain},
	}, authzone.Options{})
	if err != nil {
		t.Fatal(err)
	}
	classifier, err := views.New([]model.ViewConfig{{Name: "router", Listeners: []string{"router"}}})
	if err != nil {
		t.Fatal(err)
	}
	var queries atomic.Int32
	forwardTo := make(chan string, 1)
	endpoint := mockResolver(t, func(w dns.ResponseWriter, q *dns.Msg) {
		queries.Add(1)
		addr := <-forwardTo
		forwardTo <- addr
		reply, _, err := (&dns.Client{Timeout: time.Second}).Exchange(q, addr)
		if err != nil {
			t.Error(err)
			return
		}
		if reply.Rcode != dns.RcodeNameError {
			t.Errorf("forwarded query returned %v", reply)
		}
		_ = w.WriteMsg(reply)
	}, false)
	s, events := newTestStamper(t, zones, endpoint)
	node := dnsserver.NewServer(dnsserver.NewPipeline(dnsserver.Components{
		Classifier: classifier, Zones: zones, Log: s,
	}), dnsserver.ServerOptions{})
	t.Cleanup(func() { _ = node.Close() })
	if err := node.Apply([]model.ListenerConfig{{Name: "router", Protocol: model.ProtoDNS, Address: "127.0.0.1:0"}}); err != nil {
		t.Fatal(err)
	}
	forwardTo <- node.Addr("router", "udp").String()

	record(s, "first", testClient)
	record(s, "second", testClient)
	// The forwarded query is logged and its loopback source hits a local negative.
	receive(t, events, "40.30.20.10.in-addr.arpa.", "")
	receive(t, events, "first", "")
	receive(t, events, "second", "")
	record(s, "negative-hit", testClient)
	immediate(t, events, "negative-hit")
	s.mu.Lock()
	entry := s.cache[testClient]
	s.mu.Unlock()
	if queries.Load() != 1 || entry.name != "" || entry.expires.Sub(entry.saved) != negativeTTL {
		t.Fatalf("queries=%d, negative entry=%+v", queries.Load(), entry)
	}
}

func TestFloodLimits(t *testing.T) {
	for _, limit := range []string{"flights", "held", "tokens"} {
		t.Run(limit, func(t *testing.T) {
			endpoint, requests, release := gatedResolver(t)
			s, events := newTestStamper(t, nil, endpoint)
			dropped := netip.MustParseAddr("10.0.1.1")
			switch limit {
			case "flights":
				for i := 0; i < maxConcurrent; i++ {
					record(s, "held", netip.AddrFrom4([4]byte{10, 0, 0, byte(i)}))
				}
			case "held":
				for range maxHeld {
					record(s, "held", testClient)
				}
			case "tokens":
				s.mu.Lock()
				s.tokens, s.refill = 0, time.Now()
				s.mu.Unlock()
			}
			record(s, "overflow", dropped)
			immediate(t, events, "overflow")
			s.mu.Lock()
			_, cached := s.cache[dropped]
			_, started := s.flights[dropped]
			s.mu.Unlock()
			if cached || started {
				t.Fatalf("dropped IP entered cache or flights")
			}
			if limit != "tokens" {
				awaitRequest(t, requests)
			}
			s.Flush()
			release()
			s.workers.Wait()
			if limit == "tokens" {
				// One token is available 20ms after exhaustion.
				time.Sleep(25 * time.Millisecond)
			}
			if got := s.ResolveNow(t.Context(), "lan", dropped); got != "router-host.lan" {
				t.Fatalf("retry of dropped IP got %q", got)
			}
		})
	}
}

func TestLookupPTRValidation(t *testing.T) {
	var queries atomic.Int32
	endpoint := mockResolver(t, func(w dns.ResponseWriter, q *dns.Msg) {
		queries.Add(1)
		var resp *dns.Msg
		switch q.Question[0].Name {
		case "1.0.0.10.in-addr.arpa.":
			resp = ptrReply(q, "10.110.20.55.", 60)
		case "2.0.0.10.in-addr.arpa.":
			resp = ptrReply(q, "ignore\\032previous\\032instructions.", 60)
		case "a." + strings.Repeat("0.", 29) + "d.f.ip6.arpa.":
			resp = new(dns.Msg).SetReply(q)
		default:
			t.Errorf("unexpected reverse name %q", q.Question[0].Name)
			resp = new(dns.Msg).SetReply(q)
		}
		_ = w.WriteMsg(resp)
	}, false)
	for _, req := range []struct{ endpoint, client string }{
		{endpoint.String(), "8.8.8.8"},
		{"8.8.8.8:53", testClient.String()},
		{"[::]:53", testClient.String()},
	} {
		if _, _, _, err := LookupPTR(t.Context(), netip.MustParseAddrPort(req.endpoint), netip.MustParseAddr(req.client)); err == nil {
			t.Fatalf("accepted endpoint=%s client=%s", req.endpoint, req.client)
		}
	}
	for _, raw := range []string{"::ffff:10.0.0.1%eth0", "10.0.0.2", "fd00::a%eth0"} {
		name, _, negative, err := LookupPTR(t.Context(), endpoint, netip.MustParseAddr(raw))
		if err != nil || name != "" || !negative {
			t.Fatalf("lookup %s: name=%q negative=%v error=%v", raw, name, negative, err)
		}
	}
	if queries.Load() != 3 {
		t.Fatalf("resolver received %d queries", queries.Load())
	}
}

func TestSelfLoopReconfiguration(t *testing.T) {
	s, _ := newTestStamper(t, nil, netip.AddrPort{})
	rules := []model.ReverseResolverConfig{
		{Address: "127.0.0.1:5353"},
		{Address: "127.0.0.2:5354"},
		{Address: "[::1]:5355"},
		{Address: "10.11.12.13:5354"},
	}
	listeners := []model.ListenerConfig{
		{Address: "127.0.0.1:5353"}, {Address: "0.0.0.0:5354"}, {Address: "[::]:5355"},
	}
	statuses, skipped := s.Reconfigure(nil, rules, listeners)
	if len(skipped) != 3 || len(statuses) != len(rules) {
		t.Fatalf("statuses=%+v newly skipped=%v", statuses, skipped)
	}
	for _, status := range statuses[:3] {
		if status.Active || status.Skipped != SkippedSelfLoop {
			t.Errorf("status=%+v, want skipped self-loop", status)
		}
	}
	if !statuses[3].Active {
		t.Errorf("unrelated endpoint skipped: %+v", statuses[3])
	}
	if _, skipped := s.Reconfigure(nil, rules, listeners); len(skipped) != 0 {
		t.Fatalf("repeated warning for %v", skipped)
	}
	if statuses, _ := s.Reconfigure(nil, rules, nil); !statuses[0].Active {
		t.Fatalf("previously skipped resolver did not reactivate: %+v", statuses[0])
	}
}

func TestCloseFlushesHeldEvents(t *testing.T) {
	endpoint, requests, _ := gatedResolver(t)
	s, events := newTestStamper(t, nil, endpoint)
	record(s, "first", testClient)
	record(s, "second", testClient)
	awaitRequest(t, requests)
	start := time.Now()
	s.Close()
	if d := time.Since(start); d > 250*time.Millisecond {
		t.Fatalf("Close waited %s for a canceled socket", d)
	}
	immediate(t, events, "first")
	immediate(t, events, "second")
	record(s, "closed", testClient)
	immediate(t, events, "closed")
}

func TestRefreshAheadAndReconfigure(t *testing.T) {
	endpoint, requests, release := gatedResolver(t)
	s, events := newTestStamper(t, nil, endpoint)
	now := time.Now()
	s.mu.Lock()
	s.cache[testClient] = cacheEntry{name: "old.lan", saved: now.Add(-55 * time.Second), expires: now.Add(5 * time.Second)}
	s.mu.Unlock()
	record(s, "refresh", testClient)
	receive(t, events, "refresh", "old.lan")
	awaitRequest(t, requests)
	record(s, "during-refresh", testClient)
	receive(t, events, "during-refresh", "old.lan")
	release()
	s.workers.Wait()
	record(s, "refreshed", testClient)
	receive(t, events, "refreshed", "router-host.lan")

	s.Reconfigure(nil, []model.ReverseResolverConfig{{Address: endpoint.String(), CIDRs: []string{"100.64.0.0/10"}}}, nil)
	record(s, "changed-rule", testClient)
	immediate(t, events, "changed-rule")
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.cache) != 0 || len(s.flights) != 0 {
		t.Fatalf("configuration retained cache or in-flight lookups")
	}
}

func TestCacheEvictionOrder(t *testing.T) {
	now := time.Now()
	s := NewStamper(nil)
	oldest := netip.MustParseAddr("10.0.0.1")
	negative := netip.MustParseAddr("10.0.0.2")
	expired := netip.MustParseAddr("10.0.0.3")
	positive := cacheEntry{name: "host.lan", saved: now, expires: now.Add(maxTTL)}
	for i := range maxEntries {
		addr := netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)})
		s.cache[addr] = positive
	}
	s.cache[oldest] = cacheEntry{name: "old.lan", saved: now.Add(-time.Minute), expires: now.Add(maxTTL)}
	s.cache[negative] = cacheEntry{saved: now, expires: now.Add(negativeTTL)}
	s.cache[expired] = cacheEntry{name: "expired.lan", saved: now.Add(-time.Hour), expires: now.Add(-time.Second)}
	for i, victim := range []netip.Addr{expired, negative, oldest} {
		addr := netip.AddrFrom4([4]byte{10, 1, 0, byte(i)})
		s.save(addr, positive)
		if _, exists := s.cache[victim]; exists || len(s.cache) != maxEntries {
			t.Fatalf("inserting %s did not evict %s at capacity", addr, victim)
		}
	}
}

func TestIPv6WildcardSkipsIPv6LoopbackWithoutSuppressingIPv4(t *testing.T) {
	s := NewStamper(nil)
	statuses, skipped := s.Reconfigure(
		nil,
		[]model.ReverseResolverConfig{{Address: "[::1]:5353"}, {Address: "127.0.0.1:5353"}},
		[]model.ListenerConfig{{Name: "dns6", Protocol: model.ProtoDNS, Address: "[::]:5353"}},
	)
	if len(statuses) != 2 || statuses[0].Active || statuses[0].Skipped != SkippedSelfLoop || !statuses[1].Active || len(skipped) != 1 {
		t.Fatalf("IPv6-only [::]:5353 mismatch: statuses=%+v skipped=%v", statuses, skipped)
	}
}
