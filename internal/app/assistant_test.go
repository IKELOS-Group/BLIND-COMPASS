package app_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"blind-compass/internal/app"
	"blind-compass/internal/model"
)

func makeAssistantCert(t *testing.T, dnsName string) (tls.Certificate, string) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "App Test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafKeyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: leafKeyDER}),
	)
	if err != nil {
		t.Fatal(err)
	}
	return pair, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
}

func TestAppAssistantLocalZoneResolution(t *testing.T) {
	cert, caPEM := makeAssistantCert(t, "llm.int.example")
	llm := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"choices":[{"message":{"role":"assistant","content":"OK"}}]}`)
	}))
	llm.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	llm.StartTLS()
	defer llm.Close()

	_, portStr, err := net.SplitHostPort(llm.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	dataDir := t.TempDir()
	a, err := app.New(app.Options{
		DataDir:                dataDir,
		ControlAddr:            "127.0.0.1:0",
		CatalogRefreshInterval: -1,
		ListsRefreshInterval:   -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()

	// Configure split-horizon views where the first answering view ("lan") points
	// llm.int.example to 127.0.0.1 and the second ("guest") points to an unreachable IP.
	cfg, rev, err := a.Store().Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	cfg.Listeners = []model.ListenerConfig{{Name: "dns", Protocol: model.ProtoDNS, Address: "127.0.0.1:0"}}
	cfg.Views = []model.ViewConfig{
		{Name: "lan", ClientCIDRs: []string{"127.0.0.0/8"}, Action: model.ViewAllow},
		{Name: "guest", ClientCIDRs: []string{"192.0.2.0/24"}, Action: model.ViewAllow},
	}
	cfg.Zones = []model.ZoneConfig{
		{
			Name:  "int.example",
			Views: []string{"lan"},
			Records: []model.RecordConfig{
				{Name: "llm", Type: "A", TTL: 60, Value: "127.0.0.1"},
			},
		},
		{
			Name:  "int.example",
			Views: []string{"guest"},
			Records: []model.RecordConfig{
				{Name: "llm", Type: "A", TTL: 60, Value: "192.0.2.250"},
			},
		},
	}
	cfg.Assistant = model.AssistantConfig{
		Enabled:         true,
		URL:             "https://llm.int.example:" + portStr + "/v1",
		CAPEM:           caPEM,
		Model:           "qwen2.5",
		MaxAnswerTokens: 1500,
	}
	if _, err := a.Store().Apply(t.Context(), cfg, model.ApplyOptions{ExpectedRevision: rev}); err != nil {
		t.Fatal(err)
	}

	if err := a.Start(t.Context()); err != nil {
		t.Fatal(err)
	}

	rawToken, err := os.ReadFile(filepath.Join(dataDir, "setup-token"))
	if err != nil {
		t.Fatal(err)
	}
	setupTok := strings.TrimSpace(string(rawToken))

	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, Timeout: 5 * time.Second}
	baseURL := "http://" + a.ControlAddr()

	setupReq, _ := http.NewRequest("POST", baseURL+"/api/v1/auth/setup",
		strings.NewReader(fmt.Sprintf(`{"token":%q,"username":"admin","password":"correct horse battery"}`, setupTok)))
	setupReq.Header.Set("Content-Type", "application/json")
	setupResp, err := client.Do(setupReq)
	if err != nil || setupResp.StatusCode != 200 {
		t.Fatalf("setup failed: %v", err)
	}
	var sess struct{ CSRF string }
	_ = json.NewDecoder(setupResp.Body).Decode(&sess)
	setupResp.Body.Close()

	// Test succeeds via in-process local zone resolution (first answering view -> 127.0.0.1).
	testReq, _ := http.NewRequest("POST", baseURL+"/api/v1/assistant/test", nil)
	testReq.Header.Set("X-CSRF-Token", sess.CSRF)
	resp, err := client.Do(testReq)
	if err != nil {
		t.Fatal(err)
	}
	var res struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&res)
	resp.Body.Close()
	if resp.StatusCode != 200 || !res.OK || res.Error != "" {
		t.Fatalf("assistant test via local zone failed: status=%d res=%+v", resp.StatusCode, res)
	}

	// Remove the local zone and verify the live resolver now fails with "name not in a local zone".
	cfg2, rev2, err := a.Store().Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	cfg2.Zones = nil
	if _, err := a.Store().Apply(t.Context(), cfg2, model.ApplyOptions{ExpectedRevision: rev2}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		if a.Status().ActiveRevision > rev2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for zone removal reconciliation")
		}
		time.Sleep(10 * time.Millisecond)
	}

	testReq2, _ := http.NewRequest("POST", baseURL+"/api/v1/assistant/test", nil)
	testReq2.Header.Set("X-CSRF-Token", sess.CSRF)
	resp2, err := client.Do(testReq2)
	if err != nil {
		t.Fatal(err)
	}
	res = struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}{}
	_ = json.NewDecoder(resp2.Body).Decode(&res)
	resp2.Body.Close()
	if res.OK || !strings.Contains(res.Error, "local zone") {
		t.Fatalf("expected local zone error after removing zone, got %+v", res)
	}

	stResp, err := client.Get(baseURL + "/api/v1/assistant/status")
	if err != nil {
		t.Fatal(err)
	}
	var st struct {
		Enabled   bool   `json:"enabled"`
		LastError string `json:"last_error"`
	}
	_ = json.NewDecoder(stResp.Body).Decode(&st)
	stResp.Body.Close()
	if !st.Enabled || st.LastError != "name not in a local zone" {
		t.Fatalf("unexpected status after missing zone: %+v", st)
	}
}
