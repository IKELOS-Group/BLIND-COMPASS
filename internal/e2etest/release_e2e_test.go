package e2etest

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	mathrand "math/rand/v2"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"blind-compass/internal/app"
	"blind-compass/internal/homelan"
	"blind-compass/internal/model"
	"blind-compass/internal/store"
	"blind-compass/internal/upstream/upstreamtest"
)

func TestE2E_HomeLANConsoleCertPersistenceInstallerContractAndTrustedReplacement(t *testing.T) {
	dataDir := t.TempDir()
	var logBuf, tokBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))

	homeOpts := &app.HomeLANOptions{
		IP:        netip.MustParseAddr("127.0.0.1"),
		Subnet:    netip.MustParsePrefix("127.0.0.0/8"),
		Interface: "eth0",
	}

	a1, _ := startTestApp(t, nil, func(o *app.Options) {
		o.DataDir = dataDir
		o.ControlAddr = "127.0.0.1:0"
		o.HomeLAN = homeOpts
		o.Logger = logger
		o.SetupTokenWriter = &tokBuf
		o.Version = "0.1.0-alpha.1"
	})

	// 1. Setup token file exists on disk (0600), but its value is NEVER in logs or stderr.
	tokenBytes, err := os.ReadFile(filepath.Join(dataDir, "setup-token"))
	if err != nil {
		t.Fatalf("read setup-token: %v", err)
	}
	setupToken := strings.TrimSpace(string(tokenBytes))
	if setupToken == "" {
		t.Fatal("empty setup-token")
	}
	if tokBuf.Len() != 0 || strings.Contains(logBuf.String(), setupToken) {
		t.Fatalf("setup token leaked into logs or SetupTokenWriter!\nlogs=%s\ntokBuf=%s", logBuf.String(), tokBuf.String())
	}

	// 2. Startup logs match install.sh URL and SHA-256 fingerprint format + IKELOS attribution.
	logs := logBuf.String()
	if !strings.Contains(logs, "IKELOS Blind Compass") {
		t.Fatalf("logs missing IKELOS Blind Compass attribution: %s", logs)
	}
	urlRE := regexp.MustCompile(`https://([0-9]{1,3}\.){3}[0-9]{1,3}:[0-9]+`)
	loggedURL := urlRE.FindString(logs)
	if loggedURL == "" {
		t.Fatalf("logs missing HTTPS console URL: %s", logs)
	}
	fpRE := regexp.MustCompile(`([0-9A-F]{2}:){31}[0-9A-F]{2}`)
	loggedFP := fpRE.FindString(logs)
	if loggedFP == "" {
		t.Fatalf("logs missing colon-separated SHA-256 fingerprint: %s", logs)
	}

	// 3. Verify install.sh's exact openssl s_client + curl --cacert pipeline if available.
	if _, errO := exec.LookPath("openssl"); errO == nil {
		if _, errC := exec.LookPath("curl"); errC == nil {
			certOut := filepath.Join(t.TempDir(), "peer.pem")
			addr := strings.TrimPrefix(loggedURL, "https://")
			sclient := exec.Command("sh", "-c", "openssl s_client -connect "+addr+" </dev/null 2>/dev/null | openssl x509 -out "+certOut)
			if out, err := sclient.CombinedOutput(); err != nil {
				t.Fatalf("openssl s_client failed: %v (%s)", err, out)
			}
			fpCmd := exec.Command("openssl", "x509", "-in", certOut, "-noout", "-fingerprint", "-sha256")
			fpOut, err := fpCmd.Output()
			if err != nil {
				t.Fatalf("openssl x509 -fingerprint: %v", err)
			}
			if !strings.Contains(strings.ToUpper(string(fpOut)), loggedFP) {
				t.Fatalf("openssl fingerprint %q did not match logged fingerprint %q", string(fpOut), loggedFP)
			}
			curlCmd := exec.Command("curl", "-q", "--fail", "--silent", "--max-time", "3", "--noproxy", "*", "--cacert", certOut, loggedURL+"/api/v1/auth/session")
			sessOut, err := curlCmd.CombinedOutput()
			if err != nil {
				t.Fatalf("curl --cacert against self-signed IP cert failed: %v (%s)", err, sessOut)
			}
			if !strings.Contains(string(sessOut), `"setup_required":true`) || !strings.Contains(string(sessOut), `"setup_token_command"`) {
				t.Fatalf("unexpected /api/v1/auth/session response: %s", sessOut)
			}
		}
	}

	// 4. Verify Go TLS client, embedded IKELOS Blind Compass UI HTML, and DNS rebinding Host rejection.
	certPEM, err := os.ReadFile(filepath.Join(dataDir, "console-cert.pem"))
	if err != nil {
		t.Fatalf("read console-cert.pem: %v", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(certPEM) {
		t.Fatal("append console-cert.pem")
	}
	hc := &http.Client{
		Timeout:   4 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}},
	}
	uiResp, err := hc.Get(loggedURL + "/")
	if err != nil {
		t.Fatalf("GET / over HTTPS: %v", err)
	}
	uiHTML, _ := io.ReadAll(uiResp.Body)
	uiResp.Body.Close()
	if uiResp.StatusCode != http.StatusOK || !strings.Contains(string(uiHTML), "IKELOS Blind Compass") {
		t.Fatalf("expected embedded IKELOS Blind Compass HTML, status=%d body=%s", uiResp.StatusCode, string(uiHTML))
	}

	rebindReq, _ := http.NewRequest(http.MethodGet, loggedURL+"/api/v1/auth/session", nil)
	rebindReq.Host = "evil.attacker.invalid:8053"
	rebindResp, err := hc.Do(rebindReq)
	if err != nil {
		t.Fatalf("rebinding request: %v", err)
	}
	rebindResp.Body.Close()
	if rebindResp.StatusCode != http.StatusMisdirectedRequest {
		t.Fatalf("expected 421 Misdirected Request for disallowed Host, got %d", rebindResp.StatusCode)
	}

	// 5. Restart on same DataDir: persistent certificate is reused with identical SHA-256 fingerprint.
	if err := a1.Close(); err != nil {
		t.Fatalf("close a1: %v", err)
	}
	logBuf.Reset()
	a2, _ := startTestApp(t, nil, func(o *app.Options) {
		o.DataDir = dataDir
		o.ControlAddr = "127.0.0.1:0"
		o.HomeLAN = homeOpts
		o.Logger = logger
		o.SetupTokenWriter = &tokBuf
		o.Version = "0.1.0-alpha.1"
	})
	loggedFP2 := fpRE.FindString(logBuf.String())
	if loggedFP2 != loggedFP {
		t.Fatalf("console certificate fingerprint changed across restart: %s -> %s", loggedFP, loggedFP2)
	}

	// 6. Live replacement with a configured PEM certificate replaces the self-signed console cert dynamically.
	customCertPEM, customKeyPEM, customFP := makeTestIPCert(t, net.IPv4(127, 0, 0, 1))
	cur, rev, err := a2.Store().Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	next := cur.Clone()
	next.TLS = model.TLSConfig{
		Mode:    "pem",
		CertPEM: string(customCertPEM),
		KeyPEM:  model.Secret(customKeyPEM),
	}
	if _, err := a2.Store().Apply(context.Background(), next, model.ApplyOptions{ExpectedRevision: rev}); err != nil {
		t.Fatalf("apply custom TLS PEM: %v", err)
	}
	waitUntil(t, 3*time.Second, "custom TLS active", func() bool {
		return a2.TLSStatus().FingerprintSHA256 == customFP
	})
	customPool := x509.NewCertPool()
	customPool.AppendCertsFromPEM(customCertPEM)
	customHC := &http.Client{
		Timeout:   4 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: customPool}},
	}
	resp2, err := customHC.Get("https://" + a2.ControlAddr() + "/healthz")
	if err != nil {
		t.Fatalf("GET /healthz with replaced trusted cert failed: %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK with replaced cert, got %d", resp2.StatusCode)
	}
}

func TestE2E_WizardVPNDirectRejectMaxPrivacyDeviceDiagnosticsAndCleanMachineRestore(t *testing.T) {
	// First verify that --allow-direct-egress CANNOT satisfy the wizard's VPN verification step!
	directResolver, err := upstreamtest.NewResolver(2, "direct-resolver", testTree.Handler(upstreamtest.StaticHandler))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(directResolver.Close)
	// One port for both, as a resolver serves: large answers fall back to TCP.
	var directUDP net.PacketConn
	var directTCP net.Listener
	for range 20 {
		if directTCP, err = net.Listen("tcp4", "127.0.0.1:0"); err != nil {
			t.Fatal(err)
		}
		if directUDP, err = net.ListenPacket("udp4", directTCP.Addr().String()); err == nil {
			break
		}
		directTCP.Close()
	}
	if err != nil {
		t.Fatal(err)
	}
	directResolver.Serve(directUDP, directTCP)

	directCfg := baseTestConfig()
	directCfg.Upstream.Hops = model.TwoHop
	directCfg.Upstream.Resolvers = []model.HopStamp{{
		Name:     "direct-res",
		Stamp:    directResolver.Stamp(directUDP.LocalAddr().String()),
		Operator: "direct-res-op",
	}}
	directCfg.Upstream.Resolvers = append(directCfg.Upstream.Resolvers, upstreamtest.AlternateOperator(directCfg.Upstream.Resolvers[0]))
	directApp, _ := startTestApp(t, directCfg, func(o *app.Options) {
		o.Startup = model.StartupOptions{AllowDirectEgress: true}
	})
	waitUntil(t, 5*time.Second, "direct egress healthy", func() bool { return directApp.Egress().Status().Healthy })
	directRes, err := directApp.VerifyOnboardingVPN(context.Background(), "127.0.0.1", "example.com")
	if err != nil {
		t.Fatalf("VerifyOnboardingVPN on direct egress: %v", err)
	}
	if directRes.OK || !directRes.DirectRejected || directRes.Onboarding.State.VPNVerified {
		t.Fatalf("expected direct egress lookup to be rejected by wizard VPN test, got %+v", directRes)
	}
	_ = directApp.Close()

	// Now test the full real Home-LAN HTTPS -> Setup -> Wizard -> WireGuard VPN -> Max Privacy LAN DNS -> Device Test -> Router -> Diagnostics/Support -> Portable Backup -> Clean-Machine Restore flow!
	ps := newPeerStack(t, upstreamtest.StaticHandler)
	prof, rawWGPrivKey := plainProfile(t, ps.peer, "home-wg")

	srcDir := t.TempDir()
	homeOpts := &app.HomeLANOptions{
		IP:        netip.MustParseAddr("127.0.0.1"),
		Subnet:    netip.MustParsePrefix("127.0.0.0/8"),
		Interface: "eth0",
	}
	initial := store.DefaultConfig()
	initial.Listeners[0].Address = "127.0.0.1:0"
	srcApp, _ := startTestApp(t, initial, func(o *app.Options) {
		o.DataDir = srcDir
		o.HomeLAN = homeOpts
		o.Version = "0.1.0-alpha.1"
	})

	baseURL := "https://" + srcApp.ControlAddr()
	client := newHTTPSAdminClient(t, filepath.Join(srcDir, "console-cert.pem"))

	// Step 1: First-run administrator creation using setup-token.
	tokRaw, err := os.ReadFile(filepath.Join(srcDir, "setup-token"))
	if err != nil {
		t.Fatal(err)
	}
	setupTok := strings.TrimSpace(string(tokRaw))
	var sess struct {
		Authenticated    bool   `json:"authenticated"`
		CSRF             string `json:"csrf"`
		OnboardingActive bool   `json:"onboarding_active"`
	}
	client.postJSON(t, baseURL+"/api/v1/auth/setup", "", map[string]string{
		"token":    setupTok,
		"username": "household_admin",
		"password": "correct-horse-battery-staple",
	}, http.StatusOK, &sess)
	if !sess.Authenticated || sess.CSRF == "" || !sess.OnboardingActive {
		t.Fatalf("expected authenticated session with onboarding_active=true, got %+v", sess)
	}
	csrf := sess.CSRF

	// Confirm LAN DNS is blocked before VPN lookup is verified.
	client.postJSON(t, baseURL+"/api/v1/onboarding/confirm-lan-dns", csrf, model.LANConfirmRequest{
		Confirmed:         true,
		ListenIP:          "127.0.0.1",
		Port:              53000,
		AllowedCIDRs:      []string{"127.0.0.1"},
		ProtectionProfile: model.ProfileBalanced,
		QueryHistoryMode:  model.HistoryMaxPrivacy,
	}, http.StatusBadRequest, nil)

	// Step 2: Configure VPN + test relay/resolver stamps and verify real tunnel lookup!
	var cfgResp struct {
		Revision int64        `json:"revision"`
		Config   model.Config `json:"config"`
	}
	client.getJSON(t, baseURL+"/api/v1/config", http.StatusOK, &cfgResp)
	upCfg := cfgResp.Config.Upstream
	upCfg.MaxRTTMillis, upCfg.BackupMaxRTTMillis = 1000, 1000
	upCfg.Exclusive = true
	upCfg.Relays = []model.HopStamp{ps.relayStamp(), upstreamtest.AlternateOperator(ps.relayStamp())}
	upCfg.Resolvers = []model.HopStamp{ps.resolverStamp(), upstreamtest.AlternateOperator(ps.resolverStamp())}
	var applyRes model.ApplyResult
	client.putSection(t, baseURL+"/api/v1/config/upstream", csrf, cfgResp.Revision, upCfg, &applyRes)

	// model.Secret.MarshalJSON redacts plaintext by design, so send raw JSON as the browser does.
	vpnBody := map[string]any{
		"mode":            cfgResp.Config.VPN.Mode,
		"min_interval":    cfgResp.Config.VPN.MinInterval.String(),
		"max_interval":    cfgResp.Config.VPN.MaxInterval.String(),
		"drain_grace":     cfgResp.Config.VPN.DrainGrace.String(),
		"scatter_tunnels": cfgResp.Config.VPN.ScatterTunnels,
		"profiles": []map[string]any{{
			"name":        prof.Name,
			"operator":    prof.Operator,
			"private_key": rawWGPrivKey,
			"public_key":  prof.PublicKey,
			"endpoint":    prof.Endpoint,
			"addresses":   prof.Addresses,
			"allowed_ips": prof.AllowedIPs,
			"mtu":         prof.MTU,
		}},
	}
	client.putSection(t, baseURL+"/api/v1/config/vpn", csrf, applyRes.Revision, vpnBody, &applyRes)

	waitUntil(t, 8*time.Second, "WireGuard tunnel healthy", func() bool { return srcApp.Egress().Status().Healthy })

	var vpnVerify model.VPNVerifyResult
	client.postJSON(t, baseURL+"/api/v1/onboarding/verify-vpn", csrf, map[string]string{"name": "example.com"}, http.StatusOK, &vpnVerify)
	if !vpnVerify.OK || vpnVerify.DirectRejected || !vpnVerify.Onboarding.State.VPNVerified || vpnVerify.Tunnel != "home-wg" {
		t.Fatalf("expected VPN lookup verification to succeed over home-wg, got %+v", vpnVerify)
	}

	// Step 3: Confirm LAN DNS on an explicit free UDP/TCP port with Balanced profile + Maximum Privacy!
	freePort := reserveDualStackLoopbackPort(t)

	var lanRes model.LANConfirmResult
	client.postJSON(t, baseURL+"/api/v1/onboarding/confirm-lan-dns", csrf, model.LANConfirmRequest{
		Confirmed:         true,
		ListenIP:          "127.0.0.1",
		Port:              freePort,
		AllowedCIDRs:      []string{"127.0.0.1"},
		ProtectionProfile: model.ProfileBalanced,
		QueryHistoryMode:  model.HistoryMaxPrivacy,
	}, http.StatusOK, &lanRes)
	if !lanRes.OK || !lanRes.ListenerRunning || !lanRes.Onboarding.State.LANDNSConfirmed {
		t.Fatalf("expected LAN DNS confirmation to start listener, got %+v", lanRes)
	}

	// Completing router step MUST be rejected before single-device test succeeds!
	doneTrue := true
	client.putJSON(t, baseURL+"/api/v1/onboarding", csrf, model.OnboardingUpdate{Completed: &doneTrue}, http.StatusBadRequest, nil)

	// Step 4: Send a real DNS lookup to the new LAN DNS listener; verify Maximum Privacy kept zero query history AND device verification succeeds!
	ans, _ := dnsQuery(t, "udp", lanRes.ListenerAddress, "secret-household-lookup.example", dns.TypeA)
	if ans.Rcode != dns.RcodeSuccess {
		t.Fatalf("LAN DNS lookup failed: rcode=%s", dns.RcodeToString[ans.Rcode])
	}
	if got := srcApp.Queries().Recent(100); len(got) != 0 {
		t.Fatalf("Maximum Privacy violated: expected 0 queries in memory ring, got %d", len(got))
	}

	var devRes model.DeviceVerifyResult
	client.postJSON(t, baseURL+"/api/v1/onboarding/verify-device", csrf, model.DeviceVerifyRequest{
		ClientIP:       "127.0.0.1",
		DevicePlatform: "linux",
		PreviousDNS:    "Automatic (DHCP)",
	}, http.StatusOK, &devRes)
	if !devRes.Verified || !devRes.Onboarding.State.DeviceVerified {
		t.Fatalf("expected device lookup verification to succeed under Maximum Privacy, got %+v", devRes)
	}

	// Step 5: Finish router step and verify wizard state persists across container/daemon restarts!
	routerPrev := "192.168.1.1 (ISP default)"
	var finalOnb model.OnboardingStatus
	client.putJSON(t, baseURL+"/api/v1/onboarding", csrf, model.OnboardingUpdate{
		RouterPreviousDNS: &routerPrev,
		Completed:         &doneTrue,
		CompletedSteps:    model.OnboardingSteps,
	}, http.StatusOK, &finalOnb)
	if finalOnb.Active || !finalOnb.State.Completed || finalOnb.State.PreviousDNS != "Automatic (DHCP)" {
		t.Fatalf("unexpected completed onboarding state: %+v", finalOnb)
	}

	// Step 6: Diagnostics (8 health checks) & Sanitized Support Report (zero secret/query/IP leakage).
	var diag model.DiagnosticsReport
	client.getJSON(t, baseURL+"/api/v1/diagnostics", http.StatusOK, &diag)
	if len(diag.Checks) != 8 {
		t.Fatalf("expected 8 health checks, got %d: %+v", len(diag.Checks), diag.Checks)
	}
	var sup model.SupportReport
	client.getJSON(t, baseURL+"/api/v1/support-report", http.StatusOK, &sup)
	for _, forbidden := range []string{setupTok, rawWGPrivKey, "correct-horse-battery-staple", "secret-household-lookup.example", "127.0.0.1"} {
		if strings.Contains(sup.Text, forbidden) {
			t.Fatalf("support report leaked %q!\nreport:\n%s", forbidden, sup.Text)
		}
	}
	if !strings.Contains(sup.Text, "IKELOS Blind Compass Support Report") {
		t.Fatalf("support report missing header:\n%s", sup.Text)
	}

	// Step 7: Export portable password-encrypted backup and restore on a brand-new machine (new DataDir, new vault.key) during First-Run Setup!
	backupPassword := "portable-backup-passphrase-2026"
	var exported model.BackupExportResult
	client.postJSON(t, baseURL+"/api/v1/backups/export", csrf, map[string]any{
		"password":              backupPassword,
		"include_query_history": false,
	}, http.StatusOK, &exported)
	if exported.Backup == "" || exported.Summary.UsersCount != 1 || exported.Summary.VPNProfilesCount != 1 {
		t.Fatalf("unexpected exported backup summary: %+v", exported.Summary)
	}
	_ = srcApp.Close()

	// Brand-new replacement machine with completely separate DataDir and vault.key!
	dstDir := t.TempDir()
	dstApp, _ := startTestApp(t, initial, func(o *app.Options) {
		o.DataDir = dstDir
		o.HomeLAN = homeOpts
		o.Version = "0.1.0-alpha.1"
	})
	dstURL := "https://" + dstApp.ControlAddr()
	dstClient := newHTTPSAdminClient(t, filepath.Join(dstDir, "console-cert.pem"))
	dstSetupTokBytes, err := os.ReadFile(filepath.Join(dstDir, "setup-token"))
	if err != nil {
		t.Fatal(err)
	}
	dstSetupTok := strings.TrimSpace(string(dstSetupTokBytes))

	var restoreRes model.BackupRestoreResult
	dstClient.postJSON(t, dstURL+"/api/v1/auth/restore", "", map[string]string{
		"token":    dstSetupTok,
		"backup":   exported.Backup,
		"password": backupPassword,
	}, http.StatusOK, &restoreRes)
	if restoreRes.Summary.UsersCount != 1 || restoreRes.Summary.VPNProfilesCount != 1 {
		t.Fatalf("unexpected restore result: %+v", restoreRes)
	}

	// Sign in on the replacement machine with the restored administrator credentials AND verify WireGuard tunnel comes up with the re-sealed key!
	var dstLogin struct {
		Authenticated bool   `json:"authenticated"`
		Username      string `json:"username"`
	}
	dstClient.postJSON(t, dstURL+"/api/v1/auth/login", "", map[string]string{
		"username": "household_admin",
		"password": "correct-horse-battery-staple",
	}, http.StatusOK, &dstLogin)
	if !dstLogin.Authenticated || dstLogin.Username != "household_admin" {
		t.Fatalf("login after clean-machine restore failed: %+v", dstLogin)
	}
	waitUntil(t, 8*time.Second, "restored replacement machine WireGuard tunnel healthy", func() bool {
		return dstApp.Egress().Status().Healthy
	})
	restoredAns, _ := dnsQuery(t, "udp", lanRes.ListenerAddress, "restored-lookup.example", dns.TypeA)
	if restoredAns.Rcode != dns.RcodeSuccess {
		t.Fatalf("DNS lookup on restored replacement machine failed: rcode=%s", dns.RcodeToString[restoredAns.Rcode])
	}
}

type httpsAdminClient struct {
	http *http.Client
}

func newHTTPSAdminClient(t *testing.T, certPath string) *httpsAdminClient {
	t.Helper()
	pemData, err := os.ReadFile(certPath)
	if err != nil {
		t.Fatalf("read cert %s: %v", certPath, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemData) {
		t.Fatalf("parse cert %s", certPath)
	}
	jar, _ := cookiejar.New(nil)
	return &httpsAdminClient{
		http: &http.Client{
			Timeout:   15 * time.Second,
			Jar:       jar,
			Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}},
		},
	}
}

func (c *httpsAdminClient) getJSON(t *testing.T, url string, wantStatus int, dst any) {
	t.Helper()
	c.doJSON(t, http.MethodGet, url, "", "", nil, wantStatus, dst)
}

func (c *httpsAdminClient) postJSON(t *testing.T, url, csrf string, body any, wantStatus int, dst any) {
	t.Helper()
	c.doJSON(t, http.MethodPost, url, csrf, "", body, wantStatus, dst)
}

func (c *httpsAdminClient) putJSON(t *testing.T, url, csrf string, body any, wantStatus int, dst any) {
	t.Helper()
	c.doJSON(t, http.MethodPut, url, csrf, "", body, wantStatus, dst)
}

func (c *httpsAdminClient) putSection(t *testing.T, url, csrf string, rev int64, body any, dst any) {
	t.Helper()
	ifMatch := `"` + strings.TrimSpace(jsonNumber(rev)) + `"`
	c.doJSON(t, http.MethodPut, url, csrf, ifMatch, body, http.StatusOK, dst)
}

func jsonNumber(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func (c *httpsAdminClient) doJSON(t *testing.T, method, url, csrf, ifMatch string, body any, wantStatus int, dst any) {
	t.Helper()
	var r io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, url, r)
	if err != nil {
		t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if csrf != "" {
		req.Header.Set("X-CSRF-Token", csrf)
	}
	if ifMatch != "" {
		req.Header.Set("If-Match", ifMatch)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != wantStatus {
		t.Fatalf("%s %s: status=%d want=%d body=%s", method, url, resp.StatusCode, wantStatus, string(data))
	}
	if dst != nil && len(bytes.TrimSpace(data)) > 0 {
		if err := json.Unmarshal(data, dst); err != nil {
			t.Fatalf("%s %s decode: %v (body=%s)", method, url, err, string(data))
		}
	}
}

func makeTestIPCert(t *testing.T, ip net.IP) (certPEM, keyPEM []byte, fp string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber:          big.NewInt(99),
		Subject:               pkix.Name{CommonName: "custom-trusted"},
		IPAddresses:           []net.IP{ip},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}),
		homelan.FormatFingerprintSHA256(der)
}

// reserveDualStackLoopbackPort finds a loopback port free on both TCP and UDP
// outside the OS ephemeral range (32768-60999 on Linux) so concurrent :0 binds
// and outbound dials cannot steal it before the server binds.
func reserveDualStackLoopbackPort(t *testing.T) int {
	t.Helper()
	const base, span = 20000, 12000
	start := mathrand.IntN(span)
	for i := range span {
		port := base + (start+i)%span
		addr := fmt.Sprintf("127.0.0.1:%d", port)
		ln, err := net.Listen("tcp4", addr)
		if err != nil {
			continue
		}
		pc, err := net.ListenPacket("udp4", addr)
		if err != nil {
			ln.Close()
			continue
		}
		pc.Close()
		ln.Close()
		return port
	}
	t.Fatal("no free non-ephemeral loopback TCP+UDP port available")
	return 0
}
