package tlsmanager

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"blind-compass/internal/model"

	"github.com/miekg/dns"
)

type memoryVault struct {
	mu    sync.Mutex
	items map[model.Secret]vaultItem
}

type vaultItem struct {
	aad   string
	plain []byte
}

func (v *memoryVault) Seal(b []byte, aad string) (model.Secret, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.items == nil {
		v.items = make(map[model.Secret]vaultItem)
	}
	s := model.Secret(fmt.Sprintf("%s%d", model.SealedPrefix, len(v.items)+1))
	v.items[s] = vaultItem{aad: aad, plain: append([]byte(nil), b...)}
	return s, nil
}

func (v *memoryVault) Open(s model.Secret, aad string) ([]byte, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	item, ok := v.items[s]
	if !ok || item.aad != aad {
		return nil, errors.New("wrong seal")
	}
	return append([]byte(nil), item.plain...), nil
}

func selfSigned(t *testing.T, name string, serial int64) ([]byte, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		Subject: pkix.Name{CommonName: name}, DNSNames: []string{name}, SerialNumber: big.NewInt(serial),
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(90 * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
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

func eventually(t *testing.T, predicate func() bool) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for !predicate() {
		select {
		case <-ctx.Done():
			t.Fatal("timed out waiting for condition")
		case <-ticker.C:
		}
	}
}

func certificateSerial(config *tls.Config, name string) int64 {
	got, err := config.GetCertificate(&tls.ClientHelloInfo{ServerName: name})
	if err != nil {
		return 0
	}
	return got.Leaf.SerialNumber.Int64()
}

func TestPEMHotReload(t *testing.T) {
	const name = "resolver.example"
	aCert, aKey := selfSigned(t, name, 1)
	bCert, bKey := selfSigned(t, name, 2)
	vault := &memoryVault{}
	secret, _ := vault.Seal(aKey, model.AADTLSKey)
	m := New(Options{Vault: vault})
	t.Cleanup(func() { _ = m.Close() })
	config := m.TLSConfig("dot")
	if config.MinVersion != tls.VersionTLS12 || config.NextProtos[0] != "dot" {
		t.Fatalf("unexpected TLS defaults: min=%d, ALPN=%v", config.MinVersion, config.NextProtos)
	}
	if _, err := config.GetCertificate(&tls.ClientHelloInfo{}); err == nil {
		t.Fatal("unconfigured TLS returned no error")
	}
	if err := m.Configure(model.TLSConfig{Mode: "pem", CertPEM: string(aCert), KeyPEM: secret}); err != nil {
		t.Fatal(err)
	}
	if err := m.Configure(model.TLSConfig{Mode: "pem", CertPEM: string(bCert), KeyPEM: secret}); err == nil {
		t.Fatal("accepted a certificate/key mismatch")
	}
	if got := certificateSerial(config, name); got != 1 {
		t.Fatalf("initial certificate serial = %d", got)
	}
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	write := func(path string, data []byte) {
		t.Helper()
		if err := os.WriteFile(path+".tmp", data, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(path+".tmp", path); err != nil {
			t.Fatal(err)
		}
	}
	write(certFile, aCert)
	write(keyFile, aKey)
	if err := m.Configure(model.TLSConfig{Mode: "pem", CertFile: certFile, KeyFile: keyFile}); err != nil {
		t.Fatal(err)
	}
	m.Start()
	write(certFile, bCert)
	eventually(t, func() bool { return m.Status().LastError != "" })
	if got := certificateSerial(config, name); got != 1 {
		t.Fatalf("mismatched update replaced serving certificate: serial %d", got)
	}
	write(keyFile, bKey)
	eventually(t, func() bool { return certificateSerial(config, name) == 2 && m.Status().LastError == "" })
	s := m.Status()
	data, _ := json.Marshal(s)
	if s.Mode != "pem" || s.Subject == "" || s.Issuer == "" || len(s.SANs) != 1 || s.SANs[0] != name ||
		s.NotAfter.IsZero() || strings.Contains(string(data), "PRIVATE KEY") {
		t.Fatalf("unexpected public status: %s", data)
	}
	s.SANs[0] = "changed"
	if m.Status().SANs[0] != name {
		t.Fatal("status SANs alias manager state")
	}
}

func TestTailscaleUnixSocket(t *testing.T) {
	const name = "resolver.tail.example.ts.net"
	cert, key := selfSigned(t, name, 2)
	listener, err := net.Listen("unix", filepath.Join(t.TempDir(), "tailscaled.sock"))
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "local-tailscaled.sock" || r.Method != http.MethodGet {
			t.Error("incorrect tailscaled host or method")
		}
		switch r.URL.Path {
		case "/localapi/v0/status":
			_ = json.NewEncoder(w).Encode(map[string][]string{"CertDomains": {name}})
		case "/localapi/v0/cert/" + name:
			if r.URL.Query().Get("type") != "pair" || r.URL.Query().Get("min_validity") == "" {
				t.Error("missing Tailscale cert query params")
			}
			_, _ = w.Write(key)
			_, _ = w.Write(cert)
		default:
			http.NotFound(w, r)
		}
	})}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = server.Serve(listener)
	}()
	t.Cleanup(func() {
		_ = server.Close()
		<-done
	})
	m := New(Options{})
	t.Cleanup(func() { _ = m.Close() })
	m.Start()
	if err := m.Configure(model.TLSConfig{Mode: "tailscale", Tailscale: listener.Addr().String()}); err != nil {
		t.Fatal(err)
	}
	eventually(t, func() bool { return certificateSerial(m.TLSConfig(), name) == 2 })
	until := time.Until(m.Status().NextRenewal)
	if until < 23*time.Hour || until > 24*time.Hour {
		t.Fatalf("Tailscale renewal check due in %v", until)
	}
	if err := m.Configure(model.TLSConfig{Mode: "tailscale", Tailscale: "127.0.0.1:1234"}); err == nil {
		t.Fatal("accepted a non-Unix socket address")
	}
}

type resolverFunc func(context.Context, *dns.Msg) (*dns.Msg, model.RouteInfo, error)

func (f resolverFunc) Resolve(ctx context.Context, m *dns.Msg) (*dns.Msg, model.RouteInfo, error) {
	return f(ctx, m)
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestTailscaleSocketPathValidation(t *testing.T) {
	m := New(Options{})
	t.Cleanup(func() { m.Close() })
	for _, path := range []string{"", "/var/run/tailscale/tailscaled.sock", "/var/run/tailscaled.socket", "tailscaled.sock", "/run/docker.sock"} {
		err := m.Configure(model.TLSConfig{Mode: "tailscale", Tailscale: path})
		wantOK := path == "" || path == "/var/run/tailscale/tailscaled.sock" || path == "/var/run/tailscaled.socket"
		if (err == nil) != wantOK {
			t.Errorf("tailscale_socket %q: %v", path, err)
		}
	}
}
