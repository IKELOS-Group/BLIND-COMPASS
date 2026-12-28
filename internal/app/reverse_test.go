package app

import (
	"bytes"
	"net"
	"net/http"
	"sync"
	"testing"
	"time"

	"blind-compass/internal/model"
	"github.com/miekg/dns"
)

func TestApp_ReverseResolverStampsQueryLogAndSimulator(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	unblock := sync.OnceFunc(func() { close(release) })
	requested := make(chan struct{}, 1)
	ready := make(chan struct{})
	resolver := &dns.Server{
		PacketConn: pc,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
			select {
			case requested <- struct{}{}:
			default:
			}
			<-release
			r := new(dns.Msg).SetReply(q)
			r.Answer = []dns.RR{&dns.PTR{
				Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: 60},
				Ptr: "test-client.lan.",
			}}
			_ = w.WriteMsg(r)
		}),
		NotifyStartedFunc: func() { close(ready) },
	}
	go func() {
		if err := resolver.ActivateAndServe(); err != nil {
			t.Error(err)
		}
	}()
	t.Cleanup(func() { _ = resolver.Shutdown() })
	t.Cleanup(unblock)
	select {
	case <-ready:
	case <-time.After(time.Second):
		t.Fatal("test resolver did not start")
	}

	a, err := New(Options{DataDir: t.TempDir(), ControlAddr: "127.0.0.1:0", SetupTokenWriter: &bytes.Buffer{}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	if got := a.ReverseResolvers(); got == nil || len(got) != 0 {
		t.Fatalf("empty ReverseResolvers() = %#v", got)
	}
	cfg := testConfig("127.0.0.1:0")
	cfg.ReverseResolvers = []model.ReverseResolverConfig{{Address: pc.LocalAddr().String(), CIDRs: []string{"127.0.0.0/8"}}}
	if _, err := a.Store().Apply(t.Context(), cfg, model.ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := a.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := a.ReverseResolvers(); len(got) != 1 || !got[0].Active {
		t.Fatalf("reverse resolver state = %+v", got)
	}

	dnsAddr := a.ListenerAddr("dns", "udp").String()
	checkReply := func() {
		t.Helper()
		r := queryUDP(t, dnsAddr, "app.int.example.test", dns.TypeA)
		if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 || r.Answer[0].(*dns.A).A.String() != "10.10.0.5" {
			t.Fatalf("unexpected DNS reply: %v", r)
		}
	}
	events, unsubscribe := a.Queries().Subscribe(2)
	defer unsubscribe()
	checkReply()
	select {
	case <-requested:
	case <-time.After(time.Second):
		t.Fatal("PTR query did not reach the resolver")
	}
	select {
	case ev := <-events:
		if ev.ClientName != "" {
			t.Fatalf("unanswered PTR lookup produced hostname %q", ev.ClientName)
		}
	case <-time.After(time.Second):
		t.Fatal("held query event was not released")
	}
	unblock()
	simulate := func() string {
		t.Helper()
		result, err := a.Simulate(t.Context(), model.SimulateRequest{
			Client: "127.0.0.1", Listener: "dns", Name: "app.int.example.test", Type: "A",
		})
		if err != nil || result.Dropped {
			t.Fatalf("simulate = %+v, %v", result, err)
		}
		return result.Event.ClientName
	}
	if got := simulate(); got != "test-client.lan" {
		t.Fatalf("simulator hostname = %q", got)
	}
	checkReply()
	if recent := a.Queries().Recent(1); len(recent) != 1 || recent[0].ClientName != "test-client.lan" {
		t.Fatalf("query log = %+v", recent)
	}

	// A reload pointing to the actual bound listener through Store().Apply must
	// clear the warm cache, skip the resolver, and record a single warning.
	loaded, rev, err := a.Store().Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	next := loaded.Clone()
	next.ReverseResolvers = []model.ReverseResolverConfig{{Address: dnsAddr, CIDRs: []string{"127.0.0.0/8"}}}
	if _, err := a.Store().Apply(t.Context(), next, model.ApplyOptions{ExpectedRevision: rev}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, time.Second, "reverse resolver reload and warning", func() bool {
		status := a.ReverseResolvers()
		if len(status) != 1 || status[0].Active || status[0].Skipped != "matches a listener on this Node" {
			return false
		}
		for _, ev := range a.Events(10) {
			if ev.Code == "reverse-resolver-skipped" && ev.Subject == dnsAddr && ev.Level == model.EventWarn {
				return ev.Count == 1
			}
		}
		return false
	})
	if got := simulate(); got != "" {
		t.Fatalf("previous resolver hostname survived reload: %q", got)
	}
}

func TestApp_PairReverseResolversReplicateAndSkipPerNodeListener(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ready := make(chan struct{})
	resolver := &dns.Server{
		PacketConn: pc,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
			r := new(dns.Msg).SetReply(q)
			r.Answer = []dns.RR{&dns.PTR{
				Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: 60},
				Ptr: "pair-workstation.lan.",
			}}
			_ = w.WriteMsg(r)
		}),
		NotifyStartedFunc: func() { close(ready) },
	}
	go func() { _ = resolver.ActivateAndServe() }()
	t.Cleanup(func() { _ = resolver.Shutdown() })
	<-ready

	primary, secondary, _, secCli := startPair(t, "pri-rev", "sec-rev", nil)
	secDNSAddr := secondary.ListenerAddr("dns", "udp").String()
	_, secRev, err := secondary.Store().Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	rules := []model.ReverseResolverConfig{
		{Address: secDNSAddr, CIDRs: []string{"127.0.0.0/8"}},
		{Address: pc.LocalAddr().String(), CIDRs: []string{"127.0.0.0/8"}},
	}
	decodeJSON[model.ApplyResult](t, secCli.do(http.MethodPut, "/api/v1/config/reverse_resolvers", rules, map[string]string{
		"If-Match": `"` + itoa(secRev) + `"`,
	}), http.StatusOK)

	secStatus := decodeJSON[[]model.ReverseResolverStatus](t, secCli.do(http.MethodGet, "/api/v1/reverse-resolvers", nil, nil), http.StatusOK)
	if len(secStatus) != 2 || secStatus[0].Active || secStatus[0].Skipped == "" || !secStatus[1].Active {
		t.Fatalf("secondary reverse-resolvers status = %+v", secStatus)
	}
	priViaPeer := decodeJSON[[]model.ReverseResolverStatus](t, secCli.do(http.MethodGet, "/api/v1/peer/reverse-resolvers", nil, nil), http.StatusOK)
	if len(priViaPeer) != 2 || !priViaPeer[0].Active || !priViaPeer[1].Active {
		t.Fatalf("primary reverse-resolvers status via peer = %+v", priViaPeer)
	}

	// Secondary skips rule[0] (its own listener) and falls through to rule[1] (mock PTR server).
	sim, err := secondary.Simulate(t.Context(), model.SimulateRequest{
		Client: "127.0.0.1", Listener: "dns", Name: "app.int.example.test", Type: "A",
	})
	if err != nil || sim.Event.ClientName != "pair-workstation.lan" {
		t.Fatalf("secondary simulate = %+v, %v", sim, err)
	}
	_ = primary
}
