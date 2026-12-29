package app

import (
	"errors"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"blind-compass/internal/dns/dnssec/dnssectest"
	"blind-compass/internal/model"
	"blind-compass/internal/upstream/upstreamtest"
)

func TestAppTraceAndDiagnosticPrivacy(t *testing.T) {
	var probes atomic.Int64 // self-test questions, not the fetches to check them
	tree := dnssectest.New()
	tree.AddAdmissionRecords()
	const host = "upstream.example.com"
	ca, err := upstreamtest.NewCA()
	if err != nil {
		t.Fatal(err)
	}
	tlsConfig, err := ca.ServerConfig(host)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var packets atomic.Int64
	var failed atomic.Int64
	started, release := make(chan struct{}, 1), make(chan struct{}, 1)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		packets.Add(1)
		buf, err := io.ReadAll(r.Body)
		q := new(dns.Msg)
		if err != nil || q.Unpack(buf) != nil || len(q.Question) != 1 {
			http.Error(w, "invalid query", http.StatusBadRequest)
			return
		}
		name := q.Question[0].Name
		if name == "example.com." {
			select {
			case started <- struct{}{}:
			default:
			}
			select {
			case <-release:
			case <-r.Context().Done():
				return
			}
		}
		if strings.HasPrefix(name, "private-failed-") {
			failed.Add(1)
			http.Error(w, name, http.StatusBadGateway)
			return
		}
		reply := tree.Handler(upstreamtest.StaticHandler)("", q)
		switch name {
		case "example.com.":
			reply.SetEdns0(1232, false).IsEdns0().Option = []dns.EDNS0{
				&dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeOther, ExtraText: "resolver detail"},
			}
		case "internetsociety.org.", "sigok.verteiltesysteme.net.", "dnssec-failed.org.", "sigfail.verteiltesysteme.net.":
			if q.Question[0].Qtype == dns.TypeA {
				probes.Add(1)
			}
			if opt := q.IsEdns0(); opt == nil || q.CheckingDisabled && !opt.Do() {
				t.Errorf("self-test sent unexpected DNS flags: %v", q)
			}
			if name == "dnssec-failed.org." {
				reply = new(dns.Msg).SetRcode(q, dns.RcodeServerFailure).SetEdns0(1232, false)
				reply.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeDNSBogus}}
			}
		}
		out, _ := reply.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(out)
	})
	srv := &httptest.Server{Listener: addr, Config: &http.Server{Handler: handler}, TLS: tlsConfig}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	a, err := New(Options{
		DataDir: dir, ControlAddr: "127.0.0.1:0", SetupTokenWriter: io.Discard,
		UpstreamRootCAs: ca.Pool(), UpstreamLookupASN: upstreamtest.FixtureASN, UpstreamProbeNames: []string{"probe.example"}, UpstreamSignedName: dnssectest.SignedName,
		UpstreamMaintainInterval: time.Hour, DNSSECPrewarmInterval: -1, CatalogRefreshInterval: -1, ListsRefreshInterval: -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	cfg := testConfig("127.0.0.1:0")
	cfg.DNSSEC.TrustAnchors = []string{tree.Anchor()}
	cfg.Views = append(cfg.Views, model.ViewConfig{Name: "other", Action: model.ViewAllow})
	cfg.Zones = append(cfg.Zones, model.ZoneConfig{Name: "configured.example", Views: []string{"other"}, Policy: model.ZoneNXDomain})
	cfg.Rules = []model.RuleConfig{{Rule: "||example.com^"}}
	cfg.Upstream = model.UpstreamConfig{
		Hops: model.TwoHop, Exclusive: true, PoolSize: 2, MaxRTTMillis: 800,
		Protocols: []string{"doh"}, RetryAfter: model.Duration(500 * time.Millisecond),
		Resolvers: []model.HopStamp{{Name: "test-doh", Operator: "test-resolver",
			Stamp: upstreamtest.DoHStamp(addr.Addr().String(), host, "/dns-query")}},
	}
	cfg.Upstream.Resolvers = append(cfg.Upstream.Resolvers, upstreamtest.AlternateOperator(cfg.Upstream.Resolvers[0]))
	listsDir := filepath.Join(dir, "lists")
	if err := os.WriteFile(filepath.Join(listsDir, "working.txt"), []byte("blocked.example\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg.Blocklists = []model.BlocklistConfig{
		{Name: "working list", URL: "file://" + filepath.Join(listsDir, "working.txt")},
		{Name: "missing list", URL: "file://" + filepath.Join(listsDir, "missing.txt")},
	}
	apply(t, a, cfg)
	if err := a.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	a.engine.SetEgress(recordingEgress{})
	if err := a.engine.VerifyTunnel(t.Context(), recordingEgress{}); err != nil {
		t.Fatal(err)
	}
	if err := a.Filter().Refresh(t.Context()); err == nil {
		t.Fatal("missing list refreshed without error")
	}

	before := packets.Load()
	for _, name := range []string{"nas.home.arpa", "NAS.home.\\097rpa.", "host.configured.example", "printer"} {
		if _, err := a.Trace(t.Context(), model.TraceRequest{Name: name}); !errors.Is(err, model.ErrLocalName) {
			t.Errorf("Trace(%q) error = %v, want ErrLocalName", name, err)
		}
	}
	if delta := packets.Load() - before; delta != 0 {
		t.Fatalf("local traces sent %d upstream requests", delta)
	}
	if _, err := a.Trace(t.Context(), model.TraceRequest{Type: "BOGUS"}); err == nil {
		t.Fatal("trace accepted an unknown record type")
	}

	eventsBefore := a.Events(500)
	type result struct {
		trace model.TraceResult
		err   error
	}
	done := make(chan result, 1)
	go func() {
		trace, err := a.Trace(t.Context(), model.TraceRequest{DO: true, CD: true})
		done <- result{trace, err}
	}()
	t.Cleanup(func() { close(release) })
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("trace did not reach the upstream")
	}
	if _, err := a.Trace(t.Context(), model.TraceRequest{Name: "other.example"}); !errors.Is(err, model.ErrBusy) {
		t.Fatalf("parallel trace error = %v, want ErrBusy", err)
	}
	release <- struct{}{}
	select {
	case got := <-done:
		tr := got.trace
		if got.err != nil || tr.Error != "" || tr.Name != "example.com." || tr.Type != "A" || len(tr.Answer) != 1 ||
			!tr.DO || !tr.CD || !tr.AD || !slices.Equal(tr.EDE, []uint16{dns.ExtendedErrorCodeOther}) {
			t.Fatalf("trace = %+v, %v", tr, got.err)
		}
		if len(tr.Hops) != 2 || tr.Hops[0].Kind != "vpn" || tr.Hops[1].Kind != "resolver" ||
			!tr.Hops[0].Estimated || !tr.Hops[1].Estimated ||
			math.Abs(tr.Hops[0].Millis+tr.Hops[1].Millis-tr.Attempts[0].Millis) > 1e-9 || tr.TotalMillis < tr.Attempts[0].Millis {
			t.Fatalf("trace hops = %+v", tr)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("trace did not finish")
	}
	if len(a.Queries().Recent(10)) != 0 || a.CacheStats().Entries != 0 || a.Status().LookupsPerMinute != 0 {
		t.Fatalf("trace changed query diagnostics or cache: queries %v, cache %+v, rate %f",
			a.Queries().Recent(10), a.CacheStats(), a.Status().LookupsPerMinute)
	}
	if got := a.Events(500); !slices.Equal(got, eventsBefore) {
		t.Fatalf("trace changed diagnostic events: %+v", got)
	}

	// Prime the normal pipeline cache, then verify that the self-test still
	// sends every probe and leaves the cache and query history alone.
	seed := new(dns.Msg).SetQuestion("internetsociety.org.", dns.TypeA)
	_, event := a.pipeline.Handle(t.Context(), model.QueryRequest{
		Msg: seed, Listener: "dns", Client: netip.MustParseAddr("127.0.0.1"), Transport: "simulate",
	})
	if event.Verdict != model.VerdictInsecure || event.Route == nil {
		t.Fatalf("could not prime the cache: %+v", event)
	}
	stats := a.CacheStats()
	before = probes.Load()
	check, err := a.TestDNSSEC(t.Context())
	if err != nil || check.Status != "bad" || check.Leaked != 6 || len(check.Attempts) != 14 {
		t.Fatalf("self-test: %+v, %v", check, err)
	}
	for _, attempt := range check.Attempts {
		if attempt.Route == nil || strings.TrimSuffix(attempt.Route.Resolver, "-backup") != "test-doh" {
			t.Fatalf("missing probe route: %+v", attempt)
		}
		if attempt.Name == "dnssec-failed.org" &&
			(attempt.Rcode != "SERVFAIL" || attempt.AD || !slices.Equal(attempt.EDE, []uint16{dns.ExtendedErrorCodeDNSBogus})) {
			t.Fatalf("missing validation outcome: %+v", attempt)
		}
	}
	// The result is what a client would get. The mock sets AD on everything it
	// answers, and under this test root none of it is secure.
	for _, attempt := range check.Attempts {
		if attempt.AD || attempt.Rcode == "NOERROR" && attempt.Verdict != model.VerdictInsecure {
			t.Errorf("the self-test reported the upstream's word: %+v", attempt)
		}
	}
	// A SERVFAIL is asked once more on the other route, so each of the
	// dnssec-failed.org attempts costs two questions.
	want := int64(len(check.Attempts))
	for _, attempt := range check.Attempts {
		if attempt.Name == "dnssec-failed.org" {
			want++
		}
	}
	if got := probes.Load() - before; got != want || a.CacheStats() != stats || len(a.Queries().Recent(10)) != 0 {
		t.Fatalf("self-test sent %d probes, cache changed from %+v to %+v, queries %v",
			got, stats, a.CacheStats(), a.Queries().Recent(10))
	}

	const client = "192.0.2.61"
	lookup := func(name, transport string) *dns.Msg {
		q := new(dns.Msg).SetQuestion(dns.Fqdn(name), dns.TypeA)
		r, _ := a.pipeline.Handle(t.Context(), model.QueryRequest{
			Msg: q, Listener: "dns", Client: netip.MustParseAddr(client), Transport: transport,
		})
		return r
	}
	secretNames := []string{"private-answer.example", "private-failed-one.example", "private-failed-two.example", "private-failed-three.example"}
	if r := lookup(secretNames[0], "udp"); r == nil || r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 {
		t.Fatalf("real lookup = %v", r)
	}
	for _, name := range secretNames[1:] {
		if r := lookup(name, "doh"); r == nil || r.Rcode != dns.RcodeServerFailure {
			t.Fatalf("real failed lookup = %v", r)
		}
	}
	if failed.Load() < 5 {
		t.Fatalf("fake resolver saw %d failed attempts", failed.Load())
	}
	lookup("nas.home.arpa", "dot")
	lookup("nas.home.arpa", "simulate")
	if got := a.Status().LookupsPerMinute; got != 5 {
		t.Fatalf("lookups/min = %f, want 5", got)
	}
	var codes []string
	for _, event := range a.Events(500) {
		codes = append(codes, event.Kind+"/"+event.Code)
		fields := event.Subject + " " + event.Message
		for _, private := range append(secretNames, client, "example.com.") {
			if strings.Contains(fields, private) {
				t.Errorf("diagnostic event exposes a lookup or client: %+v", event)
			}
		}
	}
	for _, want := range []string{"daemon/started", "config/applied", "lists/refreshed", "lists/failed", "route/admitted", "route/lost", "route/insufficient_disjoint_routes"} {
		if !slices.Contains(codes, want) {
			t.Errorf("missing %s in %v", want, codes)
		}
	}
}

func TestLookupRateWindow(t *testing.T) {
	var rate lookupRate
	now := time.Unix(1000, 0)
	rate.record(now)
	rate.record(now.Add(time.Second))
	if got := rate.recent(now.Add(time.Minute)); got != 1 {
		t.Fatalf("lookups in last minute = %d, want 1", got)
	}
	rate.record(now.Add(time.Minute))
	if got := rate.recent(now.Add(time.Minute)); got != 2 {
		t.Fatalf("lookups after wrap = %d, want 2", got)
	}
}
