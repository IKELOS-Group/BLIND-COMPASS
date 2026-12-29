package e2etest

import (
	"context"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"blind-compass/internal/app"
	"blind-compass/internal/model"
	"blind-compass/internal/upstream/upstreamtest"
)

// The daemon prewarms keys, traces with its own verdict, and drops both the
// validator and the cache when validation is switched off.
func TestE2E_DNSSECPrewarmTraceAndSwitch(t *testing.T) {
	var mu sync.Mutex
	fetched := map[string]bool{}
	signed := testTree.Handler(upstreamtest.StaticHandler)
	ps := newPeerStack(t, upstreamtest.StaticHandler)
	ps2, err := upstreamtest.NewResolver(2, "recording-resolver", func(network string, q *dns.Msg) *dns.Msg {
		mu.Lock()
		fetched[q.Question[0].Name+" "+dns.TypeToString[q.Question[0].Qtype]] = true
		mu.Unlock()
		return signed(network, q)
	})
	if err != nil {
		t.Fatal(err)
	}
	stamp := serveResolver(t, ps, ps2, liarPort)

	prof, _ := plainProfile(t, ps.peer, "peer1")
	cfg := baseTestConfig()
	cfg.VPN.Profiles = []model.WireGuardProfile{prof}
	cfg.Upstream.Hops = model.TwoHop
	cfg.Upstream.Resolvers = []model.HopStamp{{Name: "recording", Operator: "resolver-op", Jurisdiction: "IS", Stamp: stamp}}
	cfg.Upstream.Resolvers = append(cfg.Upstream.Resolvers, upstreamtest.AlternateOperator(cfg.Upstream.Resolvers[0]))
	a, _ := startTestApp(t, cfg, func(o *app.Options) { o.DNSSECPrewarmInterval = time.Second })

	asked := func(questions ...string) bool {
		mu.Lock()
		defer mu.Unlock()
		return !slices.ContainsFunc(questions, func(q string) bool { return !fetched[q] })
	}
	waitUntil(t, 10*time.Second, "prewarm", func() bool { return asked(". DNSKEY", "com. DS", "edu. DS", "uk. DS") })

	trace := func(name string) model.TraceResult {
		t.Helper()
		out, err := a.Trace(context.Background(), model.TraceRequest{Name: name, Type: "A"})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	if out := trace("www.signed."); out.Verdict != model.VerdictSecure || !out.AD || out.DO ||
		len(out.Answer) != 1 || strings.Contains(out.Answer[0], "RRSIG") {
		t.Errorf("trace of a signed name: %+v", out)
	}
	if out := trace("unsigned.example.org."); out.Verdict != model.VerdictInsecure || out.AD || out.Rcode != "NOERROR" {
		t.Errorf("trace of an unsigned name: %+v", out)
	}
	for _, e := range a.Events(500) {
		if e.Subject == "DNSSEC prewarm" {
			t.Errorf("prewarm reported a failure: %+v", e)
		}
	}

	dnsAddr := a.ListenerAddr("dns", "udp").String()
	// The mock sets AD on unsigned data; only our verdict may set it for clients.
	ask := func() *dns.Msg {
		m := new(dns.Msg).SetQuestion("unsigned.example.org.", dns.TypeA)
		m.AuthenticatedData = true
		r, _, err := (&dns.Client{Timeout: 4 * time.Second}).Exchange(m, dnsAddr)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := ask(); r.Rcode != dns.RcodeSuccess || r.AuthenticatedData {
		t.Fatalf("validating: %v", r)
	}
	off := false
	cfg.DNSSEC.Validate = &off
	if _, err := a.Store().Apply(context.Background(), cfg, model.ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	// The cached insecure entry is flushed, so the resolver's AD shows through.
	waitUntil(t, 5*time.Second, "validation off", func() bool { return ask().AuthenticatedData })
}
