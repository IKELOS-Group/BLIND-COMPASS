package app

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"blind-compass/internal/dns/dnssec/dnssectest"
	"blind-compass/internal/model"
	"blind-compass/internal/upstream/upstreamtest"
)

// What the daemon fetches for itself (lists, catalogues, certificates) must not
// be steered by a forged address any more than a client is.
func TestAppOwnLookupsAreValidated(t *testing.T) {
	tree := dnssectest.New()
	tree.AddAdmissionRecords()
	tree.Add("lists.signed. 300 IN A 192.0.2.20", "good.signed. 300 IN A 192.0.2.21")
	ca, err := upstreamtest.NewCA()
	if err != nil {
		t.Fatal(err)
	}
	const host = "upstream.example.com"
	serverTLS, err := ca.ServerConfig(host)
	if err != nil {
		t.Fatal(err)
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf, err := io.ReadAll(r.Body)
		q := new(dns.Msg)
		if err != nil || q.Unpack(buf) != nil || len(q.Question) != 1 {
			http.Error(w, "invalid query", http.StatusBadRequest)
			return
		}
		m := tree.Handler(upstreamtest.StaticHandler)("", q)
		if q.Question[0].Name == "lists.signed." {
			for _, rr := range m.Answer {
				if a, ok := rr.(*dns.A); ok {
					a.A[len(a.A)-1]++
				}
			}
		}
		out, _ := m.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(out)
	})
	srv := &httptest.Server{Listener: listener, Config: &http.Server{Handler: handler}, TLS: serverTLS}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	a, err := New(Options{
		DataDir: t.TempDir(), ControlAddr: "127.0.0.1:0", SetupTokenWriter: io.Discard,
		UpstreamRootCAs: ca.Pool(), UpstreamLookupASN: upstreamtest.FixtureASN, UpstreamMaintainInterval: time.Hour,
		UpstreamSignedName:    dnssectest.SignedName,
		DNSSECPrewarmInterval: -1, CatalogRefreshInterval: -1, ListsRefreshInterval: -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	a.engine.SetEgress(recordingEgress{})
	cfg := testConfig("127.0.0.1:0")
	cfg.DNSSEC.TrustAnchors = []string{tree.Anchor()}
	cfg.Upstream = model.UpstreamConfig{
		Hops: model.TwoHop, Exclusive: true, Protocols: []string{"doh"}, MaxRTTMillis: 800,
		Resolvers: []model.HopStamp{{Name: "test-doh", Operator: "test-resolver",
			Stamp: upstreamtest.DoHStamp(listener.Addr().String(), host, "/dns-query")}},
	}
	cfg.Upstream.Resolvers = append(cfg.Upstream.Resolvers, upstreamtest.AlternateOperator(cfg.Upstream.Resolvers[0]))
	apply(t, a, cfg)
	if err := a.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	a.engine.SetEgress(recordingEgress{})
	if err := a.engine.VerifyTunnel(t.Context(), recordingEgress{}); err != nil {
		t.Fatal(err)
	}

	_, err = a.tunnelClient.Get("https://lists.signed/list.txt")
	if err == nil || !strings.Contains(err.Error(), "SERVFAIL") {
		t.Fatalf("a forged address was followed: %v", err)
	}
	// A correctly signed name resolves; the fetch then fails only for want of a
	// VPN tunnel to dial through.
	_, err = a.tunnelClient.Get("https://good.signed/list.txt")
	if err == nil || !strings.Contains(err.Error(), model.ErrNoEgress.Error()) {
		t.Fatalf("a signed name did not resolve: %v", err)
	}
}
