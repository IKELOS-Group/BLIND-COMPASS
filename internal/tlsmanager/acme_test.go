package tlsmanager

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"blind-compass/internal/model"

	"github.com/miekg/dns"
	"golang.org/x/crypto/acme"
)

const (
	acmeDomain = "resolver.example.test"
	txtName    = "_acme-challenge." + acmeDomain + "."
	otherTXT   = "other-client-value"
)

type memoryKV struct {
	model.ConfigStore
	mu   sync.Mutex
	data map[string][]byte
}

func (s *memoryKV) KVGet(_ context.Context, bucket, key string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.data[bucket+"/"+key]), nil
}

func (s *memoryKV) KVPut(_ context.Context, bucket, key string, value []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.data == nil {
		s.data = make(map[string][]byte)
	}
	s.data[bucket+"/"+key] = slices.Clone(value)
	return nil
}

type fakeTXT struct {
	mu      sync.Mutex
	values  []string
	checked int
	writes  int
	deletes int
}

func (f *fakeTXT) resolve(_ context.Context, q *dns.Msg) (*dns.Msg, model.RouteInfo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.checked++
	if len(q.Question) != 1 || q.Question[0].Qtype != dns.TypeTXT || q.Question[0].Name != txtName {
		return nil, model.RouteInfo{}, fmt.Errorf("unexpected TXT query: %v", q.Question)
	}
	r := new(dns.Msg).SetReply(q)
	for _, v := range f.values {
		r.Answer = append(r.Answer, &dns.TXT{
			Hdr: dns.RR_Header{Name: txtName, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
			Txt: []string{v},
		})
	}
	return r, model.RouteInfo{}, nil
}

type fakeACME struct {
	t       *testing.T
	txt     *fakeTXT
	key     *ecdsa.PrivateKey
	host    string
	mu      sync.Mutex
	order   int64
	account []byte
	valid   bool
	cert    []byte
}

func startFakeACME(t *testing.T, txt *fakeTXT) *httptest.Server {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &fakeACME{t: t, txt: txt, key: key}
	server := httptest.NewTLSServer(ca)
	ca.mu.Lock()
	ca.host = server.URL
	ca.mu.Unlock()
	t.Cleanup(server.Close)
	return server
}

func (f *fakeACME) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Replay-Nonce", "test-nonce")
	reply := func(v any) { _ = json.NewEncoder(w).Encode(v) }
	order := func(status string) {
		reply(map[string]any{
			"status": status, "authorizations": []string{f.host + "/authz"},
			"finalize": f.host + "/finalize", "certificate": f.host + "/cert",
		})
	}
	token := func() string { return fmt.Sprintf("token-%d", f.order) }

	var payload []byte
	var jws map[string]string
	if r.Method == http.MethodPost {
		var err error
		if json.NewDecoder(r.Body).Decode(&jws) == nil {
			payload, err = base64.RawURLEncoding.DecodeString(jws["payload"])
		} else {
			err = fmt.Errorf("invalid JWS")
		}
		if err != nil {
			f.t.Error(err)
			http.Error(w, "invalid JWS", http.StatusBadRequest)
			return
		}
	}

	switch r.URL.Path {
	case "/directory":
		reply(map[string]string{"newNonce": f.host + "/nonce", "newAccount": f.host + "/new-account", "newOrder": f.host + "/new-order"})
	case "/nonce":
		w.WriteHeader(http.StatusNoContent)
	case "/new-account":
		protected, _ := base64.RawURLEncoding.DecodeString(jws["protected"])
		var header struct{ JWK json.RawMessage }
		if json.Unmarshal(protected, &header) != nil || len(header.JWK) == 0 {
			f.t.Error("account registration omitted its JWK")
			http.Error(w, "missing account JWK", http.StatusBadRequest)
			return
		}
		w.Header().Set("Location", f.host+"/account")
		if f.account == nil {
			f.account = header.JWK
			w.WriteHeader(http.StatusCreated)
		} else if string(f.account) != string(header.JWK) {
			f.t.Error("renewal generated a different account key")
			http.Error(w, "unexpected account", http.StatusBadRequest)
			return
		}
		reply(map[string]string{"status": "valid"})
	case "/new-order":
		f.order++
		f.valid = false
		w.Header().Set("Location", f.host+"/order")
		w.WriteHeader(http.StatusCreated)
		order("pending")
	case "/authz":
		status := "pending"
		if f.valid {
			status = "valid"
		}
		reply(map[string]any{
			"status": status, "identifier": map[string]string{"type": "dns", "value": acmeDomain},
			"challenges": []map[string]string{{"url": f.host + "/challenge", "status": status, "type": "dns-01", "token": token()}},
		})
	case "/challenge":
		thumbprint := sha256.Sum256(f.account)
		record := sha256.Sum256([]byte(token() + "." + base64.RawURLEncoding.EncodeToString(thumbprint[:])))
		want := base64.RawURLEncoding.EncodeToString(record[:])
		f.txt.mu.Lock()
		ok := slices.Contains(f.txt.values, want) && f.txt.checked >= int(f.order)
		f.txt.mu.Unlock()
		if !ok {
			f.t.Error("challenge accepted without the expected propagated TXT value")
			http.Error(w, "challenge missing", http.StatusBadRequest)
			return
		}
		f.valid = true
		reply(map[string]string{"url": f.host + "/challenge", "status": "valid", "type": "dns-01"})
	case "/order":
		if !f.valid {
			http.Error(w, "challenge incomplete", http.StatusBadRequest)
			return
		}
		order("ready")
	case "/finalize":
		var req struct{ CSR string }
		_ = json.Unmarshal(payload, &req)
		csrDER, _ := base64.RawURLEncoding.DecodeString(req.CSR)
		csr, err := x509.ParseCertificateRequest(csrDER)
		if err != nil || csr.CheckSignature() != nil || !slices.Equal(csr.DNSNames, []string{acmeDomain}) {
			f.t.Error("invalid ACME CSR")
			http.Error(w, "bad CSR", http.StatusBadRequest)
			return
		}
		now := time.Now()
		leaf := &x509.Certificate{
			SerialNumber: big.NewInt(f.order), Subject: pkix.Name{CommonName: acmeDomain}, DNSNames: csr.DNSNames,
			NotBefore: now.Add(-3 * time.Minute), NotAfter: now.Add(90 * 24 * time.Hour),
		}
		if f.order == 1 {
			leaf.NotAfter = now.Add(15 * time.Second)
		}
		der, err := x509.CreateCertificate(rand.Reader, leaf, &x509.Certificate{Subject: pkix.Name{CommonName: "Fake ACME CA"}}, csr.PublicKey, f.key)
		if err != nil {
			f.t.Error(err)
			http.Error(w, "cert failed", http.StatusInternalServerError)
			return
		}
		f.cert = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		order("valid")
	case "/cert":
		w.Header().Set("Content-Type", "application/pem-certificate-chain")
		_, _ = w.Write(f.cert)
	default:
		http.NotFound(w, r)
	}
}

func TestACMEIssueAndRenew(t *testing.T) {
	for _, provider := range []string{"cloudflare", "route53", "rfc2136"} {
		t.Run(provider, func(t *testing.T) {
			txt := &fakeTXT{values: []string{otherTXT}}
			ca := startFakeACME(t, txt)
			caURL, _ := url.Parse(ca.URL)
			var offline atomic.Bool
			opts := Options{
				Vault: &memoryVault{}, Store: &memoryKV{}, Resolver: resolverFunc(txt.resolve),
				Logger: slog.New(slog.NewTextHandler(t.Output(), nil)),
			}
			creds := make(map[string]string)
			opts.TunnelClient = &http.Client{
				Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
					if offline.Load() {
						return nil, model.ErrNoEgress
					}
					switch r.URL.Host {
					case caURL.Host:
						return ca.Client().Transport.RoundTrip(r)
					case "api.cloudflare.com":
						w := httptest.NewRecorder()
						txt.cloudflare(t, w, r)
						return w.Result(), nil
					case "route53.amazonaws.com":
						w := httptest.NewRecorder()
						txt.route53(t, w, r)
						return w.Result(), nil
					default:
						t.Errorf("attempted unexpected HTTP host %q", r.URL.Host)
						return nil, model.ErrNoEgress
					}
				}),
			}
			switch provider {
			case "cloudflare":
				creds["CF_API_TOKEN"] = "fixture-token"
			case "route53":
				creds = map[string]string{
					"AWS_ACCESS_KEY_ID": "FAKEACCESSKEY", "AWS_SECRET_ACCESS_KEY": "fixture-secret",
					"AWS_HOSTED_ZONE_ID": "fixture-zone",
				}
			case "rfc2136":
				creds = startFakeRFC2136(t, txt)
				opts.TunnelDial = (&net.Dialer{}).DialContext
			}
			cfg := model.TLSConfig{Mode: "acme", Domains: []string{acmeDomain}, ACME: &model.ACMEConfig{
				Provider: provider, DirectoryURL: ca.URL + "/directory", Credentials: sealCredentials(opts.Vault, creds),
			}}
			m := New(opts)
			t.Cleanup(func() { _ = m.Close() })
			if err := m.Configure(cfg); err != nil {
				t.Fatal(err)
			}
			m.Start()
			eventually(t, func() bool { return certificateSerial(m.TLSConfig(), acmeDomain) == 1 })
			offline.Store(true)
			eventually(t, func() bool { return strings.Contains(m.Status().LastError, model.ErrNoEgress.Error()) })
			if got := certificateSerial(m.TLSConfig(), acmeDomain); got != 1 {
				t.Fatalf("after failed renewal serving certificate %d", got)
			}
			offline.Store(false)
			eventually(t, func() bool { return certificateSerial(m.TLSConfig(), acmeDomain) == 2 })
			txt.mu.Lock()
			if !slices.Equal(txt.values, []string{otherTXT}) || txt.writes != 2 || txt.deletes != 2 {
				t.Errorf("provider did not preserve unrelated TXT and clean up both challenges: %+v", txt.values)
			}
			txt.mu.Unlock()

			if err := m.Close(); err != nil {
				t.Fatal(err)
			}
			store := opts.Store.(*memoryKV)
			store.mu.Lock()
			if len(store.data) != 2 {
				t.Errorf("expected account and cert in KV, found %d records", len(store.data))
			}
			for k, v := range store.data {
				if !strings.HasPrefix(k, acmeBucket+"/") || !model.Secret(v).IsSealed() {
					t.Error("ACME state was not sealed in the acme bucket")
				}
			}
			store.mu.Unlock()
			offline.Store(true)
			restored := New(opts)
			t.Cleanup(func() { _ = restored.Close() })
			if err := restored.Configure(cfg); err != nil {
				t.Fatal(err)
			}
			restored.Start()
			eventually(t, func() bool { return certificateSerial(restored.TLSConfig(), acmeDomain) == 2 })
			if s := restored.Status(); s.LastError != "" || time.Until(s.NextRenewal) < 50*24*time.Hour {
				t.Fatalf("restored certificate did not preserve its renewal schedule: %+v", s)
			}
		})
	}
}

func sealCredentials(v model.SecretVault, plain map[string]string) map[string]model.Secret {
	values := make(map[string]model.Secret, len(plain))
	for k, v2 := range plain {
		values[k], _ = v.Seal([]byte(v2), model.AADACMEToken)
	}
	return values
}

func (f *fakeTXT) cloudflare(t *testing.T, w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer fixture-token" {
		t.Error("incorrect Cloudflare API token")
	}
	var result any
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/client/v4/zones":
		result = []any{}
		if r.URL.Query().Get("name") == "example.test" {
			result = []map[string]string{{"id": "test-zone", "name": "example.test"}}
		}
	case r.Method == http.MethodPost && r.URL.Path == "/client/v4/zones/test-zone/dns_records":
		var rr cfRecord
		_ = json.NewDecoder(r.Body).Decode(&rr)
		value, err := strconv.Unquote(rr.Content)
		if err != nil || rr.Name != strings.TrimSuffix(txtName, ".") || rr.Type != "TXT" {
			t.Error("incorrect Cloudflare TXT create payload")
		}
		f.values = append(f.values, value)
		f.writes++
		result = map[string]string{"id": "challenge-id"}
	case r.Method == http.MethodDelete && r.URL.Path == "/client/v4/zones/test-zone/dns_records/challenge-id":
		f.values = f.values[:1]
		f.deletes++
		result = map[string]string{"id": "challenge-id"}
	default:
		t.Errorf("unexpected Cloudflare request %s %s", r.Method, r.URL.Path)
		http.NotFound(w, r)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": result})
}

func (f *fakeTXT) route53(t *testing.T, w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !strings.Contains(r.Header.Get("Authorization"), "/us-east-1/route53/aws4_request") ||
		r.Header.Get("X-Amz-Date") == "" || r.Header.Get("X-Amz-Content-Sha256") == "" {
		t.Error("missing Route 53 request signature")
	}
	if r.URL.Path != "/2013-04-01/hostedzone/fixture-zone/rrset" {
		t.Errorf("wrong Route 53 path %s", r.URL.Path)
	}
	if r.Method == http.MethodGet {
		if r.URL.Query().Get("name") != txtName || r.URL.Query().Get("type") != "TXT" {
			t.Error("Route 53 query did not identify the challenge RRset")
		}
		set := route53Set{Name: txtName, Type: "TXT", TTL: 300}
		for _, value := range f.values {
			set.Values = append(set.Values, strconv.Quote(value))
		}
		_ = xml.NewEncoder(w).Encode(struct {
			XMLName xml.Name     `xml:"ListResourceRecordSetsResponse"`
			Sets    []route53Set `xml:"ResourceRecordSets>ResourceRecordSet"`
		}{Sets: []route53Set{set}})
		return
	}
	var req struct {
		XMLName xml.Name
		Changes []route53Change `xml:"ChangeBatch>Changes>Change"`
	}
	if r.Method != http.MethodPost || xml.NewDecoder(r.Body).Decode(&req) != nil || len(req.Changes) != 2 ||
		req.XMLName.Space != "https://route53.amazonaws.com/doc/2013-04-01/" {
		t.Error("Route 53 update omitted the atomic change batch")
		http.Error(w, "invalid change", http.StatusBadRequest)
		return
	}
	var values []string
	for i, change := range req.Changes {
		if change.Set.TTL != 300 || change.Set.Type != "TXT" || change.Set.Name != txtName {
			t.Error("Route 53 did not preserve the existing RRset attributes")
		}
		values = nil
		for _, v := range change.Set.Values {
			value, err := strconv.Unquote(v)
			if err != nil {
				t.Error("wrong Route 53 TXT escaping")
			}
			values = append(values, value)
		}
		if i == 0 && (change.Action != "DELETE" || !slices.Equal(values, f.values)) || i == 1 && change.Action != "CREATE" {
			t.Error("Route 53 did not guard the update with an exact RRset deletion")
		}
	}
	if len(values) > len(f.values) {
		f.writes++
	} else {
		f.deletes++
	}
	f.values = values
	w.WriteHeader(http.StatusOK)
}

func startFakeRFC2136(t *testing.T, txt *fakeTXT) map[string]string {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	const keyName = "key.example.test."
	secret := base64.StdEncoding.EncodeToString([]byte("fixture TSIG secret"))
	started, done := make(chan struct{}), make(chan struct{})
	srv := &dns.Server{
		Listener: listener, Net: "tcp", TsigSecret: map[string]string{keyName: secret},
		NotifyStartedFunc: func() { close(started) },
		MsgAcceptFunc:     func(dns.Header) dns.MsgAcceptAction { return dns.MsgAccept },
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			txt.mu.Lock()
			defer txt.mu.Unlock()
			response := new(dns.Msg).SetReply(r)
			tsig := r.IsTsig()
			if r.Opcode != dns.OpcodeUpdate || tsig == nil || tsig.Hdr.Name != keyName || w.TsigStatus() != nil ||
				len(r.Question) != 1 || r.Question[0].Name != "example.test." || len(r.Ns) != 1 {
				t.Error("incorrect RFC2136 TSIG update")
				response.Rcode = dns.RcodeRefused
			} else if record, ok := r.Ns[0].(*dns.TXT); !ok || len(record.Txt) != 1 || record.Hdr.Name != txtName {
				t.Error("incorrect RFC2136 TXT update record")
				response.Rcode = dns.RcodeRefused
			} else if record.Hdr.Class == dns.ClassNONE {
				txt.values = slices.DeleteFunc(txt.values, func(v string) bool { return v == record.Txt[0] })
				txt.deletes++
			} else if record.Hdr.Class == dns.ClassINET {
				txt.values = append(txt.values, record.Txt[0])
				txt.writes++
			} else {
				t.Error("RFC2136 would delete unintended TXT values")
				response.Rcode = dns.RcodeRefused
			}
			response.SetTsig(keyName, dns.HmacSHA256, 300, time.Now().Unix())
			if err := w.WriteMsg(response); err != nil {
				t.Errorf("writing RFC2136 response: %v", err)
			}
		}),
	}
	go func() {
		defer close(done)
		if err := srv.ActivateAndServe(); err != nil {
			t.Error(err)
		}
	}()
	t.Cleanup(func() {
		_ = srv.Shutdown()
		<-done
	})
	select {
	case <-started:
	case <-t.Context().Done():
		t.Fatal(t.Context().Err())
	}
	return map[string]string{
		"RFC2136_NAMESERVER": listener.Addr().String(), "RFC2136_TSIG_KEY": keyName,
		"RFC2136_TSIG_SECRET": secret, "RFC2136_TSIG_ALGORITHM": "hmac-sha256", "RFC2136_ZONE": "example.test.",
	}
}

func TestACMEFailsClosedWhenTunnelRefuses(t *testing.T) {
	var fallback, attempts atomic.Int32
	observer := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		fallback.Add(1)
	}))
	defer observer.Close()
	opts := Options{
		Vault: &memoryVault{}, Store: &memoryKV{},
		TunnelClient: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.URL.String() != observer.URL+"/directory" {
				fallback.Add(1)
			}
			attempts.Add(1)
			return nil, model.ErrNoEgress
		})},
		TunnelDial: func(context.Context, string, string) (net.Conn, error) {
			fallback.Add(1)
			return nil, model.ErrNoEgress
		},
		Resolver: resolverFunc(func(context.Context, *dns.Msg) (*dns.Msg, model.RouteInfo, error) {
			fallback.Add(1)
			return nil, model.RouteInfo{}, model.ErrNoEgress
		}),
	}
	cfg := model.TLSConfig{Mode: "acme", Domains: []string{acmeDomain}, ACME: &model.ACMEConfig{
		Provider: "rfc2136", DirectoryURL: observer.URL + "/directory", Credentials: sealCredentials(opts.Vault, map[string]string{
			"RFC2136_NAMESERVER": "127.0.0.1:53", "RFC2136_TSIG_KEY": "key.example.test.",
			"RFC2136_TSIG_SECRET": "dGVzdA==", "RFC2136_TSIG_ALGORITHM": "hmac-sha256", "RFC2136_ZONE": "example.test.",
		}),
	}}
	m := New(opts)
	t.Cleanup(func() { _ = m.Close() })
	if err := m.Configure(cfg); err != nil {
		t.Fatal(err)
	}
	m.Start()
	eventually(t, func() bool {
		return attempts.Load() >= 2 && strings.Contains(m.Status().LastError, model.ErrNoEgress.Error())
	})
	_ = m.Close()
	if fallback.Load() != 0 || certificateSerial(m.TLSConfig(), acmeDomain) != 0 {
		t.Fatalf("failing tunnel triggered %d unexpected network attempts or served a certificate", fallback.Load())
	}
	cfg.ACME.Credentials["RFC2136_NAMESERVER"], _ = opts.Vault.Seal([]byte("ns.example.test:53"), model.AADACMEToken)
	invalid := New(opts)
	defer invalid.Close()
	if err := invalid.Configure(cfg); err == nil {
		t.Fatal("RFC2136 accepted a nameserver hostname")
	}
}

type providerFunc func(context.Context, string, string) (cleanupTXT, error)

func (f providerFunc) present(ctx context.Context, name, value string) (cleanupTXT, error) {
	return f(ctx, name, value)
}

func TestACMECleansUpCanceledChallenge(t *testing.T) {
	checking, cleaned := make(chan struct{}), make(chan struct{})
	a := &acmeIssuer{
		opts: Options{Resolver: resolverFunc(func(ctx context.Context, _ *dns.Msg) (*dns.Msg, model.RouteInfo, error) {
			close(checking)
			<-ctx.Done()
			return nil, model.RouteInfo{}, ctx.Err()
		})},
		provider: providerFunc(func(_ context.Context, name, value string) (cleanupTXT, error) {
			return func(ctx context.Context) error {
				if ctx.Err() != nil || name != txtName || value != "challenge-value" {
					t.Error("cleanup did not receive a live context and the original TXT record")
				}
				close(cleaned)
				return nil
			}, nil
		}),
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- a.completeChallenge(ctx, &acme.Client{}, "", nil, txtName, "challenge-value")
	}()
	select {
	case <-checking:
		cancel()
	case <-ctx.Done():
		t.Fatal("propagation check did not start")
	}
	select {
	case err := <-done:
		if err == nil || a.pending != nil {
			t.Fatalf("challenge error %v, pending cleanup %t", err, a.pending != nil)
		}
	case <-time.After(time.Second):
		t.Fatal("challenge did not return after cancellation")
	}
	select {
	case <-cleaned:
	default:
		t.Fatal("canceled challenge skipped cleanup")
	}
}

func TestConfigureLoadsCachedACMECertificate(t *testing.T) {
	opts := Options{
		Vault: &memoryVault{}, Store: &memoryKV{},
		TunnelClient: &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
			t.Error("Configure attempted to contact the ACME server")
			return nil, model.ErrNoEgress
		})},
		Resolver: resolverFunc(func(context.Context, *dns.Msg) (*dns.Msg, model.RouteInfo, error) {
			t.Error("Configure attempted upstream DNS")
			return nil, model.RouteInfo{}, model.ErrNoEgress
		}),
	}
	cfg := model.TLSConfig{
		Mode: "acme", Domains: []string{acmeDomain},
		ACME: &model.ACMEConfig{Provider: "cloudflare", DirectoryURL: "https://ca.example.test/directory",
			Credentials: sealCredentials(opts.Vault, map[string]string{"CF_API_TOKEN": "fixture-token"})},
	}
	issuer, err := newACMEIssuer(opts, cfg)
	if err != nil {
		t.Fatal(err)
	}
	m := New(opts)
	t.Cleanup(func() { m.Close() })
	cert, key := selfSigned(t, acmeDomain, 42)
	if err := issuer.save(t.Context(), issuer.certKey, append(cert, key...)); err != nil {
		t.Fatal(err)
	}
	if err := m.Configure(cfg); err != nil {
		t.Fatal(err)
	}
	if got := certificateSerial(m.TLSConfig(), acmeDomain); got != 42 || m.Status().NextRenewal.IsZero() {
		t.Fatalf("cached certificate unavailable before Start: serial %d, status %+v", got, m.Status())
	}
}
