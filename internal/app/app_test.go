package app

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"blind-compass/internal/dns/dnssec/dnssectest"
	"blind-compass/internal/model"
	"blind-compass/internal/store"
	"blind-compass/internal/upstream/upstreamtest"
)

func testConfig(listenAddr string) *model.Config {
	cfg := store.DefaultConfig()
	cfg.Listeners = []model.ListenerConfig{
		{Name: "dns", Protocol: model.ProtoDNS, Address: listenAddr},
	}
	cfg.Views = []model.ViewConfig{
		{Name: "local", Listeners: []string{"dns"}, ClientCIDRs: []string{"127.0.0.0/8", "::1/128"}, Action: model.ViewAllow},
	}
	cfg.Zones = []model.ZoneConfig{
		{
			Name: "int.example.test",
			Records: []model.RecordConfig{
				{Name: "app", Type: "A", TTL: 300, Value: "10.10.0.5"},
			},
		},
	}
	return cfg
}

func queryUDP(t *testing.T, addr, name string, qtype uint16) *dns.Msg {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	m.RecursionDesired = true
	m.SetEdns0(1232, false)
	c := &dns.Client{Net: "udp", Timeout: 2 * time.Second}
	r, _, err := c.Exchange(m, addr)
	if err != nil {
		t.Fatalf("UDP query %s @ %s: %v", name, addr, err)
	}
	return r
}

func waitFor(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func TestApp_SetupTokenOnlyWithoutUsers(t *testing.T) {
	dir := t.TempDir()
	var tokBuf bytes.Buffer
	a, err := New(Options{
		DataDir:          dir,
		ControlAddr:      "127.0.0.1:0",
		SetupTokenWriter: &tokBuf,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Store().Apply(context.Background(), testConfig("127.0.0.1:0"), model.ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := a.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(tokBuf.String(), "first-run setup token") {
		t.Fatalf("expected setup token on stderr when no users exist, got %q", tokBuf.String())
	}

	// Add a user, restart on same DataDir: no setup token should be printed.
	cfg, rev, err := a.Store().Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	next := cfg.Clone()
	next.Auth.Users = []model.UserConfig{
		{Username: "admin", PasswordHash: "$argon2id$v=19$m=19456,t=2,p=1$MTIzNDU2Nzg5MDEyMzQ1Ng$MTIzNDU2Nzg5MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTI"},
	}
	if _, err := a.Store().Apply(context.Background(), next, model.ApplyOptions{ExpectedRevision: rev}); err != nil {
		t.Fatal(err)
	}
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}

	tokBuf.Reset()
	a2, err := New(Options{
		DataDir:          dir,
		ControlAddr:      "127.0.0.1:0",
		SetupTokenWriter: &tokBuf,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer a2.Close()
	if err := a2.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	if tokBuf.Len() != 0 {
		t.Fatalf("expected no setup token when users exist, got %q", tokBuf.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "setup-token")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("setup token file exists after restart with users: %v", err)
	}
}

func TestApp_BadRuntimeConfigKeepsPreviousDataPlane(t *testing.T) {
	dir := t.TempDir()
	a, err := New(Options{
		DataDir:          dir,
		ControlAddr:      "127.0.0.1:0",
		SetupTokenWriter: &bytes.Buffer{},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()

	cfg := testConfig("127.0.0.1:0")
	if _, err := a.Store().Apply(context.Background(), cfg, model.ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := a.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	dnsAddr := a.ListenerAddr("dns", "udp").String()
	goodRev := a.Status().ActiveRevision

	// Verify initial authoritative zone answers.
	r := queryUDP(t, dnsAddr, "app.int.example.test", dns.TypeA)
	if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 || !strings.Contains(r.Answer[0].String(), "10.10.0.5") {
		t.Fatalf("initial zone query failed: %v", r)
	}

	// Also occupy a TCP port to test listener bind failure on runtime apply.
	busyLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busyLn.Close()

	cur, rev, err := a.Store().Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	bad := cur.Clone()
	bad.Listeners = []model.ListenerConfig{
		{Name: "dns", Protocol: model.ProtoDNS, Address: busyLn.Addr().String()},
	}
	bad.Rules = []model.RuleConfig{{Rule: "||blocked-despite-bad-zone.example^"}}
	if _, err := a.Store().Apply(context.Background(), bad, model.ApplyOptions{ExpectedRevision: rev}); err != nil {
		t.Fatalf("store.Apply unexpectedly failed: %v", err)
	}

	waitFor(t, 3*time.Second, "ConfigError set", func() bool {
		st := a.Status()
		return st.Revision == rev+1 && st.ConfigError != ""
	})

	st := a.Status()
	if st.ActiveRevision != goodRev {
		t.Fatalf("ActiveRevision = %d, want %d", st.ActiveRevision, goodRev)
	}
	if !strings.Contains(st.ConfigError, "listeners:") {
		t.Fatalf("ConfigError missing expected sections: %q", st.ConfigError)
	}

	// Previous listener and previous zone MUST keep serving!
	r = queryUDP(t, dnsAddr, "app.int.example.test", dns.TypeA)
	if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 || !strings.Contains(r.Answer[0].String(), "10.10.0.5") {
		t.Fatalf("previous zone stopped serving after bad config: %v", r)
	}
	// Unaffected filter rule from the same revision MUST have applied!
	r = queryUDP(t, dnsAddr, "blocked-despite-bad-zone.example", dns.TypeA)
	if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 1 || !strings.Contains(r.Answer[0].String(), "0.0.0.0") {
		t.Fatalf("unaffected filter rule did not apply: %v", r)
	}
}

func TestApp_UnchangedSectionsNotRestartedAndSelectiveCacheFlush(t *testing.T) {
	dir := t.TempDir()
	a, err := New(Options{
		DataDir:          dir,
		ControlAddr:      "127.0.0.1:0",
		SetupTokenWriter: &bytes.Buffer{},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()

	// Bind on an explicit free port so we can confirm the listener stays bound.
	cfg := testConfig("127.0.0.1:0")
	if _, err := a.Store().Apply(context.Background(), cfg, model.ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := a.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	origAddr := a.ListenerAddr("dns", "udp").String()

	// Seed an entry directly in the cache to observe flush behavior.
	a.stateMu.Lock()
	c := a.curCache
	a.stateMu.Unlock()
	q := new(dns.Msg).SetQuestion("cached-check.example.", dns.TypeA)
	q.SetEdns0(1232, false)
	_, _, _, err = c.Resolve(context.Background(), "local", q, func(_ context.Context, req *dns.Msg) (*dns.Msg, model.RouteInfo, error) {
		resp := new(dns.Msg).SetReply(req)
		resp.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
			A:   net.IPv4(192, 0, 2, 55),
		}}
		return resp, model.RouteInfo{}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if a.CacheStats().Entries != 1 {
		t.Fatalf("expected 1 cached entry, got %d", a.CacheStats().Entries)
	}

	// Change only Site.Name -> DNS listener must NOT restart and cache must NOT flush.
	cur, rev, err := a.Store().Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	next := cur.Clone()
	next.Site.Name = "renamed-site"
	if _, err := a.Store().Apply(context.Background(), next, model.ApplyOptions{ExpectedRevision: rev}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 3*time.Second, "site revision applied", func() bool {
		return a.Status().ActiveRevision == rev+1
	})
	if got := a.ListenerAddr("dns", "udp").String(); got != origAddr {
		t.Fatalf("DNS listener restarted on Site change: %s -> %s", origAddr, got)
	}
	if a.CacheStats().Entries != 1 {
		t.Fatalf("cache flushed on Site-only change: entries=%d", a.CacheStats().Entries)
	}

	// Change Zones -> cache MUST flush.
	cur, rev, err = a.Store().Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	next = cur.Clone()
	next.Zones[0].Records = append(next.Zones[0].Records, model.RecordConfig{Name: "web", Type: "A", TTL: 300, Value: "10.10.0.6"})
	if _, err := a.Store().Apply(context.Background(), next, model.ApplyOptions{ExpectedRevision: rev}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 3*time.Second, "zone revision applied", func() bool {
		return a.Status().ActiveRevision == rev+1
	})
	if a.CacheStats().Entries != 0 {
		t.Fatalf("expected cache flush after zone change, entries=%d", a.CacheStats().Entries)
	}
}

func TestApp_NonLoopbackControlRequiresTLS(t *testing.T) {
	dir := t.TempDir()
	a, err := New(Options{
		DataDir:          dir,
		ControlAddr:      "0.0.0.0:0",
		SetupTokenWriter: &bytes.Buffer{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Store().Apply(context.Background(), testConfig("127.0.0.1:0"), model.ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := a.Start(context.Background()); err == nil {
		_ = a.Close()
		t.Fatal("expected non-loopback control address without TLS to be refused")
	}

	// With a valid PEM certificate configured, non-loopback control binds and serves TLS.
	certPEM, keyPEM := selfSignedPEM(t, "compass.example.test", net.IPv4(127, 0, 0, 1))
	a2, err := New(Options{
		DataDir:          t.TempDir(),
		ControlAddr:      "0.0.0.0:0",
		SetupTokenWriter: &bytes.Buffer{},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer a2.Close()
	cfg := testConfig("127.0.0.1:0")
	cfg.TLS = model.TLSConfig{
		Mode:    "pem",
		CertPEM: string(certPEM),
		KeyPEM:  model.Secret(keyPEM),
	}
	if _, err := a2.Store().Apply(context.Background(), cfg, model.ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := a2.Start(context.Background()); err != nil {
		t.Fatalf("expected non-loopback control with TLS cert to start: %v", err)
	}
	_, port, err := net.SplitHostPort(a2.ControlAddr())
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	hc := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "compass.example.test"},
		},
	}
	resp, err := hc.Get("https://127.0.0.1:" + port + "/healthz")
	if err != nil {
		t.Fatalf("HTTPS request to non-loopback control server failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK from TLS control server, got %d", resp.StatusCode)
	}
}

func TestApp_OrderlyCloseNoGoroutineLeak(t *testing.T) {
	// Warm up runtime and settle baseline goroutines.
	runtime.GC()
	time.Sleep(50 * time.Millisecond)
	before := runtime.NumGoroutine()

	a, err := New(Options{
		DataDir:          t.TempDir(),
		ControlAddr:      "127.0.0.1:0",
		SetupTokenWriter: &bytes.Buffer{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.Store().Apply(context.Background(), testConfig("127.0.0.1:0"), model.ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := a.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	_ = queryUDP(t, a.ListenerAddr("dns", "udp").String(), "app.int.example.test", dns.TypeA)
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}

	waitFor(t, 3*time.Second, "goroutines to return to baseline", func() bool {
		runtime.GC()
		return runtime.NumGoroutine() <= before+2
	})
}

func selfSignedPEM(t *testing.T, dnsName string, ip net.IP) (certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		IPAddresses:  []net.IP{ip},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

func TestApp_FileBlocklistsUseListsDirectory(t *testing.T) {
	dir := t.TempDir()
	a, err := New(Options{DataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	lists := filepath.Join(dir, "lists")
	if err := os.WriteFile(filepath.Join(dir, "outside-list"), []byte("outside.example.com\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := testConfig("127.0.0.1:0")
	cfg.Blocklists = []model.BlocklistConfig{{Name: "test", Format: "domains", URL: "file://" + filepath.Join(dir, "outside-list")}}
	a.applyRevision(cfg, 1, true)
	if got := a.filter.Match(model.FilterRequest{Name: "outside.example.com", Qtype: dns.TypeA}); got.Action == model.FilterBlock {
		t.Error("loaded a file blocklist from outside the lists directory")
	}
	if info, err := os.Stat(lists); err != nil || info.Mode().Perm() != 0700 {
		t.Fatalf("lists directory permissions: %v %v", info, err)
	}
	if err := os.WriteFile(filepath.Join(lists, "local"), []byte("inside.example.com\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg.Blocklists[0].URL = "file://" + filepath.Join(lists, "local")
	a.applyRevision(cfg, 2, false)
	if got := a.filter.Match(model.FilterRequest{Name: "inside.example.com", Qtype: dns.TypeA}); got.Action != model.FilterBlock {
		t.Errorf("file in lists directory did not block: %+v", got)
	}
}

func TestApp_DNSQueriesStayResponsiveDuringApplies(t *testing.T) {
	a, err := New(Options{DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	cfg := testConfig("127.0.0.1:0")
	cert, key := selfSignedPEM(t, "resolver.example.com", net.IPv4(127, 0, 0, 1))
	sealed, err := a.vault.Seal(key, model.AADTLSKey)
	if err != nil {
		t.Fatal(err)
	}
	cfg.TLS = model.TLSConfig{Mode: "pem", CertPEM: string(cert), KeyPEM: sealed}
	cfg.Listeners = append(cfg.Listeners, model.ListenerConfig{Name: "dot", Protocol: model.ProtoDoT, Address: "127.0.0.1:0"})
	a.applyRevision(cfg, 1, true)
	if got := a.Status().ConfigError; got != "" {
		t.Fatal(got)
	}
	addr := a.ListenerAddr("dns", "udp").String()

	check := func(name string, typ uint16) error {
		const maxLatency = 500 * time.Millisecond
		m := new(dns.Msg).SetQuestion(name, typ)
		c := &dns.Client{Net: "udp", Timeout: maxLatency}
		r, elapsed, err := c.Exchange(m, addr)
		if err != nil {
			return err
		}
		if elapsed >= maxLatency || r.Rcode != dns.RcodeSuccess || len(r.Answer) == 0 {
			return fmt.Errorf("query %s took %v and returned %v", name, elapsed, r)
		}
		return nil
	}
	checkQueries := func() error {
		for _, q := range []struct {
			name string
			typ  uint16
		}{{"localhost.", dns.TypeA}, {"_dns.resolver.arpa.", dns.TypeSVCB}} {
			if err := check(q.name, q.typ); err != nil {
				return fmt.Errorf("%s: %w", q.name, err)
			}
		}
		return nil
	}
	// Force the lock contention that occurs when reconciliation drains a listener.
	a.stateMu.Lock()
	err = checkQueries()
	a.stateMu.Unlock()
	if err != nil {
		t.Error(err)
	}

	var wg sync.WaitGroup
	for range 3 {
		wg.Go(func() {
			for range 100 {
				if err := checkQueries(); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	for i := int64(2); i <= 20; i++ {
		next := cfg.Clone()
		next.Views = slices.Clone(cfg.Views)
		next.Zones = slices.Clone(cfg.Zones)
		next.Zones[0].Records = slices.Clone(cfg.Zones[0].Records)
		next.Listeners = append(next.Listeners, model.ListenerConfig{
			Name: fmt.Sprintf("doh-%d", i), Protocol: model.ProtoDoH, Address: "127.0.0.1:0",
		})
		next.Views[0].ClientCIDRs = []string{"127.0.0.1/32", fmt.Sprintf("192.0.2.%d/32", i)}
		next.Zones[0].Records[0].TTL = uint32(i)
		a.applyRevision(next, i, false)
	}
	wg.Wait()
	if got := a.Status().ConfigError; got != "" {
		t.Fatal(got)
	}
}

type recordingEgress struct{ model.Egress }

func (recordingEgress) Acquire(context.Context) (model.EgressLease, error) {
	return recordingEgress{}, nil
}
func (recordingEgress) AcquireTunnel(context.Context, string) (model.EgressLease, error) {
	return recordingEgress{}, nil
}
func (recordingEgress) Release() {}
func (recordingEgress) Info() model.TunnelInfo {
	return model.TunnelInfo{ID: "test-tunnel", Name: "test-tunnel", Operator: "test-vpn", EndpointAddr: netip.MustParseAddr("192.0.2.254")}
}
func (recordingEgress) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	ap, err := netip.ParseAddrPort(address)
	if err != nil || ap.Addr() != netip.MustParseAddr("127.0.0.1") {
		return nil, errors.New("test egress requires IPv4 loopback")
	}
	return (&net.Dialer{}).DialContext(ctx, network, address)
}

func TestApp_ConfigFailuresDoNotLeakQueries(t *testing.T) {
	// Unsigned fixtures are provably insecure under this signed test root.
	tree := dnssectest.New()
	tree.AddAdmissionRecords()
	for _, section := range []string{"zones", "filter", "views", "upstream", "vpn", "dnssec"} {
		t.Run(section, func(t *testing.T) {
			var mu sync.Mutex
			var forwarded []string
			const host = "upstream.example.com"
			ca, err := upstreamtest.NewCA()
			if err != nil {
				t.Fatal(err)
			}
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { listener.Close() })
			handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				buf, err := io.ReadAll(r.Body)
				q := new(dns.Msg)
				if err != nil || q.Unpack(buf) != nil || len(q.Question) != 1 {
					http.Error(w, "invalid query", http.StatusBadRequest)
					return
				}
				mu.Lock()
				forwarded = append(forwarded, q.Question[0].Name)
				mu.Unlock()
				out, _ := tree.Handler(upstreamtest.StaticHandler)("", q).Pack()
				w.Header().Set("Content-Type", "application/dns-message")
				w.Write(out)
			})
			serverTLS, err := ca.ServerConfig(host)
			if err != nil {
				t.Fatal(err)
			}
			srv := &httptest.Server{Listener: listener, Config: &http.Server{Handler: handler}, TLS: serverTLS}
			srv.StartTLS()
			t.Cleanup(srv.Close)
			a, err := New(Options{DataDir: t.TempDir(), UpstreamRootCAs: ca.Pool(), UpstreamLookupASN: upstreamtest.FixtureASN, DNSSECPrewarmInterval: -1,
				UpstreamSignedName: dnssectest.SignedName})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { a.Close() })
			a.engine.SetEgress(recordingEgress{})

			good := testConfig("127.0.0.1:0")
			good.DNSSEC.TrustAnchors = []string{tree.Anchor()}
			good.Upstream = model.UpstreamConfig{
				Hops: model.TwoHop, Exclusive: true, Protocols: []string{"doh"}, MaxRTTMillis: 1000,
				Resolvers: []model.HopStamp{{Name: "test-doh", Operator: "test-resolver",
					Stamp: upstreamtest.DoHStamp(srv.Listener.Addr().String(), host, "/dns-query")}},
			}
			good.Upstream.Resolvers = append(good.Upstream.Resolvers, upstreamtest.AlternateOperator(good.Upstream.Resolvers[0]))
			good.Views = append(good.Views, model.ViewConfig{Name: "other", Action: model.ViewAllow})
			// Give the engine a working route configuration to fall back to
			// even if the initial revision cannot configure the upstream.
			if err := a.engine.Configure(good.Upstream); err != nil {
				t.Fatal(err)
			}
			fault := func(cfg *model.Config, zone string) {
				cfg.Views = slices.Clone(cfg.Views)
				switch section {
				case "zones":
					cfg.Zones = append(cfg.Zones, model.ZoneConfig{
						Name: zone, Views: []string{"local"}, Policy: model.ZoneFallthrough, File: "missing.zone",
					}, model.ZoneConfig{
						Name: "healthy." + zone, Views: []string{"local"}, Policy: model.ZoneFallthrough,
						Raw: "@ IN A 192.0.2.10",
					})
				case "filter":
					cfg.Blocklists = []model.BlocklistConfig{{Name: "bad", URL: "https://example.com/filter#fragment"}}
					cfg.Rules = []model.RuleConfig{{Rule: "||private.example.com^"}, {Rule: "||new.example.com^"}}
					cfg.Views[0].NoBlocking = true
				case "views":
					cfg.Views[0].NoUpstream = true
					cfg.Views[0].ClientCIDRs = []string{"invalid-cidr"}
				case "upstream":
					cfg.Upstream.Protocols = []string{"invalid-protocol"}
				case "vpn":
					cfg.VPN.Mode = "invalid-mode"
				case "dnssec":
					cfg.DNSSEC.TrustAnchors = []string{"invalid trust anchor"}
				}
			}

			bad := good.Clone()
			fault(bad, "private.example.com")
			a.applyRevision(bad, 1, true)
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			if err := a.engine.VerifyTunnel(ctx, recordingEgress{}); err != nil {
				t.Fatal(err)
			}
			if report, ok := a.engine.RouteReport(recordingEgress{}.Info().ID); !ok || report.Fault != "" {
				t.Fatalf("tunnel not serving: %+v", report)
			}
			addr := a.ListenerAddr("dns", "udp").String()
			check := func(name string, code int) {
				t.Helper()
				if got := queryUDP(t, addr, name, dns.TypeA).Rcode; got != code {
					t.Errorf("%s: rcode %s, want %s", name, dns.RcodeToString[got], dns.RcodeToString[code])
				}
			}
			negativeCode := dns.RcodeServerFailure
			switch section {
			case "zones":
				negativeCode = dns.RcodeNameError
			case "views":
				negativeCode = dns.RcodeRefused
			}
			check("secret.private.example.com", negativeCode)
			if section == "zones" {
				check("healthy.private.example.com", dns.RcodeSuccess)
				check("missing.healthy.private.example.com", dns.RcodeNameError)
				other, err := a.Simulate(t.Context(), model.SimulateRequest{
					Name: "different-view.private.example.com", Listener: "dns", Client: "192.0.2.4",
				})
				if err != nil || other.Event.View != "other" || other.Event.Source != model.SourceUpstream {
					t.Errorf("zone failure escaped its configured view: %+v, %v", other, err)
				}
			}
			if section != "views" {
				check("app.int.example.test", dns.RcodeSuccess)
			}
			if st := a.Status(); !strings.Contains(st.ConfigError, section+":") {
				t.Errorf("missing %s error at boot: %s", section, st.ConfigError)
			}

			a.applyRevision(good, 2, false)
			if section == "dnssec" {
				// Enabling the validator requires the tunnel's routes to be admitted again.
				if err := a.engine.VerifyTunnel(ctx, recordingEgress{}); err != nil {
					t.Fatal(err)
				}
			}
			check("public.example.com", dns.RcodeSuccess)
			validator := a.validator()
			bad = good.Clone()
			fault(bad, "new.example.com")
			a.applyRevision(bad, 3, false)
			if section == "dnssec" {
				if validator == nil || a.validator() != validator || a.engine.Validator() != validator {
					t.Error("failed revision did not retain the previous DNSSEC validator")
				}
				if st := a.Status(); !strings.Contains(st.ConfigError, "dnssec:") {
					t.Errorf("missing DNSSEC error after reload: %s", st.ConfigError)
				}
				check("still-validated.example.com", dns.RcodeSuccess)
			} else {
				check("secret.new.example.com", negativeCode)
			}
			if section != "views" {
				check("app.int.example.test", dns.RcodeSuccess)
			}
			a.applyRevision(good, 4, false)
			check("recovered.example.com", dns.RcodeSuccess)
			mu.Lock()
			defer mu.Unlock()
			for _, name := range forwarded {
				if name == "secret.private.example.com." || name == "secret.new.example.com." ||
					name == "missing.healthy.private.example.com." {
					t.Errorf("upstream received private name %s", name)
				}
			}
		})
	}
}

func TestApp_ACMEControlStartsLocallyAndPromotesToTLS(t *testing.T) {
	for _, cached := range []bool{false, true} {
		name := "cold start"
		if cached {
			name = "cached certificate"
		}
		t.Run(name, func(t *testing.T) {
			a, err := New(Options{DataDir: t.TempDir(), ControlAddr: "0.0.0.0:0", SetupTokenWriter: io.Discard})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if t.Failed() {
					t.Logf("daemon status %+v, TLS status %+v", a.Status(), a.tlsMgr.Status())
				}
				a.Close()
			})
			const domain = "compass.example.test"
			cert, key := selfSignedPEM(t, domain, net.IPv4(127, 0, 0, 1))
			cfg := testConfig("127.0.0.1:0")
			cfg.TLS = model.TLSConfig{Mode: "acme", Domains: []string{domain}, ACME: &model.ACMEConfig{
				Provider: "cloudflare", DirectoryURL: "https://ca.example.test/directory",
				Credentials: map[string]model.Secret{"CF_API_TOKEN": "fixture-token"},
			}}
			saveCert := func(directory string) {
				t.Helper()
				id := fmt.Sprintf("certificate/%x", sha256.Sum256([]byte(directory+"\x00"+domain)))
				sealed, err := a.vault.Seal(append(cert, key...), model.AADTLSKey+":"+id)
				if err != nil {
					t.Fatal(err)
				}
				if err := a.store.KVPut(t.Context(), "acme", id, []byte(sealed)); err != nil {
					t.Fatal(err)
				}
			}
			if cached {
				saveCert(cfg.TLS.ACME.DirectoryURL)
			}
			if _, err := a.Store().Apply(t.Context(), cfg, model.ApplyOptions{}); err != nil {
				t.Fatal(err)
			}
			if err := a.Start(t.Context()); err != nil {
				t.Fatal(err)
			}
			host, port, err := net.SplitHostPort(a.ControlAddr())
			if err != nil {
				t.Fatal(err)
			}
			local := "127.0.0.1:" + port
			checkHealth := func(hc *http.Client, url string) {
				t.Helper()
				resp, err := hc.Get(url + "/healthz")
				if err != nil {
					t.Fatal(err)
				}
				resp.Body.Close()
				if resp.StatusCode != http.StatusOK {
					t.Errorf("health check status %d", resp.StatusCode)
				}
			}
			plain := &http.Client{Timeout: time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
			if !cached {
				if host != "127.0.0.1" {
					t.Fatalf("unready ACME control address %s", a.ControlAddr())
				}
				checkHealth(plain, "http://"+local)
				current, rev, err := a.Store().Load(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				// A new profile with an available certificate exercises the
				// promotion path without a live ACME provider or VPN.
				current.TLS.ACME.DirectoryURL = "https://ca.example.test/ready"
				saveCert(current.TLS.ACME.DirectoryURL)
				if _, err := a.Store().Apply(t.Context(), current, model.ApplyOptions{ExpectedRevision: rev}); err != nil {
					t.Fatal(err)
				}
				waitFor(t, 4*time.Second, "TLS control promotion", func() bool {
					return a.ControlAddr() != local
				})
			}
			addr := netip.MustParseAddrPort(a.ControlAddr())
			if !addr.Addr().IsUnspecified() || fmt.Sprint(addr.Port()) != port {
				t.Fatalf("expected configured wildcard on port %s, got %s", port, addr)
			}
			pool := x509.NewCertPool()
			pool.AppendCertsFromPEM(cert)
			secure := &http.Client{Timeout: time.Second, Transport: &http.Transport{
				DisableKeepAlives: true, TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: domain},
			}}
			checkHealth(secure, "https://"+local)
			if resp, err := plain.Get("http://" + local + "/healthz"); err == nil {
				resp.Body.Close()
				if resp.StatusCode == http.StatusOK {
					t.Error("the promoted listener served plaintext HTTP")
				}
			}
		})
	}
}

func TestApp_HAStartupFailureIsUnappliedAndRetriesOnRevision(t *testing.T) {
	busy := listenNonEphemeral(t)
	defer busy.Close()
	a, err := New(Options{DataDir: t.TempDir(), ControlAddr: "127.0.0.1:0", SetupTokenWriter: io.Discard})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.Close() })
	cfg := testConfig("127.0.0.1:0")
	cfg.HA = model.HAConfig{Mode: model.HAPrimary, ListenAddress: busy.Addr().String(), Token: "test-ha-token"}
	first, err := a.Store().Apply(t.Context(), cfg, model.ApplyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	if st := a.Status(); st.ActiveRevision == first.Revision || !strings.Contains(st.ConfigError, "listen for HA") {
		t.Errorf("HA bind failure was reported as applied: %+v", st)
	}
	busy.Close()
	cfg.Site.Name = "retry HA"
	next, err := a.Store().Apply(t.Context(), cfg, model.ApplyOptions{ExpectedRevision: first.Revision})
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, 2*time.Second, "HA to bind and apply the next revision", func() bool {
		return a.HAAddr() != nil && a.Status().ActiveRevision == next.Revision
	})
}

func TestApp_ZoneRecoveryUsesOnlyCurrentScopes(t *testing.T) {
	dir := t.TempDir()
	a, err := New(Options{DataDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	stableFile := filepath.Join(dir, "zones", "stable.zone")
	if err := os.MkdirAll(filepath.Dir(stableFile), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stableFile, []byte("@ IN A 192.0.2.1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	old := testConfig("127.0.0.1:0")
	old.Views = []model.ViewConfig{
		{Name: "stable", Action: model.ViewAllow, ClientCIDRs: []string{"192.0.2.0/24"}},
		{Name: "local", Action: model.ViewAllow, ClientCIDRs: []string{"127.0.0.0/8"}},
		{Name: "other", Action: model.ViewAllow},
	}
	for _, name := range []string{"removed.test", "narrowed.test", "widened.test", "stable.test", "edited.test"} {
		zone := model.ZoneConfig{Name: name, Views: []string{"local"}, Raw: "@ IN A 192.0.2.1"}
		if name == "stable.test" {
			zone.Views, zone.Raw, zone.File = []string{"stable"}, "", "stable.zone"
		}
		if name == "edited.test" {
			zone.Views = []string{"stable"}
		}
		if name == "narrowed.test" {
			zone.Views = append(zone.Views, "other")
		}
		old.Zones = append(old.Zones, zone)
	}
	a.applyRevision(old, 1, true)
	if err := os.Remove(stableFile); err != nil {
		t.Fatal(err)
	}
	next := old.Clone()
	next.Views = slices.Clone(old.Views)
	next.Views[1].ClientCIDRs = []string{"127.0.0.0/8", "198.51.100.0/24"}
	next.Zones = []model.ZoneConfig{
		{Name: "narrowed.test", Views: []string{"local"}, File: "missing.zone"},
		{Name: "widened.test", Views: []string{"local"}, File: "missing.zone"},
		{Name: "stable.test", Views: []string{"stable"}, File: "stable.zone"},
		{Name: "edited.test", Views: []string{"stable"}, File: "missing.zone"},
		{Name: "healthy.test", Raw: "@ IN A 192.0.2.8"},
	}
	a.applyRevision(next, 2, false)
	if !strings.Contains(a.Status().ConfigError, "zones:") {
		t.Error("zone failure was not reported")
	}
	for _, tc := range []struct {
		name, client string
		want         bool
	}{
		{"removed.test", "127.0.0.1", false},
		{"narrowed.test", "203.0.113.4", false},
		{"narrowed.test", "127.0.0.1", false},
		{"widened.test", "198.51.100.4", false},
		{"stable.test", "192.0.2.4", true},
		{"edited.test", "192.0.2.4", false},
		{"healthy.test", "127.0.0.1", true},
	} {
		out, err := a.Simulate(t.Context(), model.SimulateRequest{Listener: "dns", Name: tc.name, Client: tc.client})
		if err != nil || (len(out.Answer) != 0) != tc.want {
			t.Errorf("%s from %s: answers %v, error %v", tc.name, tc.client, out.Answer, err)
		}
	}
}

func TestApp_SetupTokenFileLifecycle(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "setup-token")
	if err := os.WriteFile(path, []byte("old-token"), 0644); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	a, err := New(Options{DataDir: dir, ControlAddr: "127.0.0.1:0", SetupTokenWriter: &out})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	if err := a.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	token, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("setup token permissions: %v, %v", info, err)
	}
	if bytes.Contains(token, []byte("old-token")) || bytes.Contains(out.Bytes(), bytes.TrimSpace(token)) || !strings.Contains(out.String(), path) {
		t.Fatal("setup token was not rotated privately")
	}
	payload, err := json.Marshal(map[string]string{"username": "admin", "password": "test-password-long", "token": strings.TrimSpace(string(token))})
	if err != nil {
		t.Fatal(err)
	}
	hc := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
	setup := func() int {
		t.Helper()
		resp, err := hc.Post("http://"+a.ControlAddr()+"/api/v1/auth/setup", "application/json", bytes.NewReader(payload))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if code := setup(); code != 200 {
		t.Fatalf("setup returned %d", code)
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("setup file still exists: %v", err)
	}
	if code := setup(); code != 409 {
		t.Errorf("setup token reused: %d", code)
	}
}

func TestApp_FailedSecondStartKeepsSetupToken(t *testing.T) {
	dir := t.TempDir()
	first, err := New(Options{DataDir: dir, ControlAddr: "127.0.0.1:0", SetupTokenWriter: io.Discard})
	if err != nil {
		t.Fatal(err)
	}
	defer first.Close()
	if err := first.Start(t.Context()); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "setup-token")
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	second, err := New(Options{DataDir: dir, ControlAddr: first.ControlAddr(), SetupTokenWriter: io.Discard})
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if err := second.Start(t.Context()); err == nil {
		t.Fatal("second daemon started on an address in use")
	}
	if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, want) {
		t.Errorf("setup token file changed by a failed start: %v", err)
	}
}
