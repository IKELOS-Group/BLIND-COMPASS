package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"blind-compass/internal/model"
)

type apiClient struct {
	t    *testing.T
	base string
	http *http.Client
	csrf string
}

func newAPIClient(t *testing.T, a *App, token string) *apiClient {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	c := &apiClient{
		t:    t,
		base: "http://" + a.ControlAddr(),
		http: &http.Client{Jar: jar, Timeout: 10 * time.Second},
	}
	if token != "" {
		c.csrf = token
	}
	return c
}

func (c *apiClient) setupAndLogin(setupToken, username, password string) {
	c.t.Helper()
	resp := c.do(http.MethodPost, "/api/v1/auth/setup", map[string]string{
		"token": setupToken, "username": username, "password": password,
	}, nil)
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		c.t.Fatalf("setup failed (%d): %s", resp.StatusCode, body)
	}
	var info struct {
		CSRF string `json:"csrf"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
		resp.Body.Close()
		c.t.Fatal(err)
	}
	resp.Body.Close()
	c.csrf = info.CSRF
}

func (c *apiClient) login(username, password string) int {
	c.t.Helper()
	resp := c.do(http.MethodPost, "/api/v1/auth/login", map[string]string{
		"username": username, "password": password,
	}, nil)
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		var info struct {
			CSRF string `json:"csrf"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
			c.t.Fatal(err)
		}
		c.csrf = info.CSRF
	}
	return resp.StatusCode
}

func (c *apiClient) createToken(name, scope string) string {
	c.t.Helper()
	resp := c.do(http.MethodPost, "/api/v1/tokens", map[string]string{"name": name, "scope": scope}, nil)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		body, _ := io.ReadAll(resp.Body)
		c.t.Fatalf("create token failed (%d): %s", resp.StatusCode, body)
	}
	var out struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		c.t.Fatal(err)
	}
	return out.Token
}

func (c *apiClient) do(method, path string, body any, headers map[string]string) *http.Response {
	c.t.Helper()
	var rdr io.Reader
	ct := ""
	switch v := body.(type) {
	case nil:
	case string:
		rdr = strings.NewReader(v)
		ct = "application/json"
	case []byte:
		rdr = bytes.NewReader(v)
		ct = "application/json"
	default:
		data, err := json.Marshal(v)
		if err != nil {
			c.t.Fatal(err)
		}
		rdr = bytes.NewReader(data)
		ct = "application/json"
	}
	req, err := http.NewRequestWithContext(c.t.Context(), method, c.base+path, rdr)
	if err != nil {
		c.t.Fatal(err)
	}
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	if c.csrf != "" && method != http.MethodGet && method != http.MethodHead {
		req.Header.Set("X-CSRF-Token", c.csrf)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		c.t.Fatal(err)
	}
	return resp
}

func (c *apiClient) doBearer(bearer, method, path string, body any, headers map[string]string) *http.Response {
	c.t.Helper()
	h := map[string]string{"Authorization": "Bearer " + bearer}
	for k, v := range headers {
		h[k] = v
	}
	// Use a fresh client without cookie jar so bearer auth is tested cleanly.
	tmp := &apiClient{t: c.t, base: c.base, http: &http.Client{Timeout: 10 * time.Second}}
	return tmp.do(method, path, body, h)
}

func decodeJSON[T any](t *testing.T, resp *http.Response, wantStatus int) T {
	t.Helper()
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != wantStatus {
		t.Fatalf("HTTP %d, want %d; body: %s", resp.StatusCode, wantStatus, raw)
	}
	var out T
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("decode JSON: %v; body: %s", err, raw)
	}
	return out
}

// listenNonEphemeral binds a free loopback TCP port outside the OS ephemeral
// range (32768-60999 on Linux) so concurrent :0 binds and outbound dials cannot
// steal the port across a close-and-rebind.
func listenNonEphemeral(t *testing.T) net.Listener {
	t.Helper()
	const base, span = 20000, 12000
	start := rand.IntN(span)
	for i := range span {
		port := base + (start+i)%span
		ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
		if err == nil {
			return ln
		}
	}
	t.Fatal("no free non-ephemeral loopback port available")
	return nil
}

func startPair(t *testing.T, primaryName, secondaryName string, customize func(*Options)) (primary, secondary *App, priClient, secClient *apiClient) {
	t.Helper()
	const token = "pair-integration-cluster-token-0123456789"
	free := listenNonEphemeral(t)
	haAddr := free.Addr().String()
	defer free.Close()

	makeApp := func(cfg *model.Config, doSetup bool, beforeStart func()) (*App, *apiClient) {
		var tokBuf bytes.Buffer
		opts := Options{
			DataDir:          t.TempDir(),
			ControlAddr:      "127.0.0.1:0",
			Version:          "test-1.0",
			SetupTokenWriter: &tokBuf,
			HAStatusInterval: 40 * time.Millisecond,
			HAPeerTimeout:    300 * time.Millisecond,
		}
		if customize != nil {
			customize(&opts)
		}
		a, err := New(opts)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = a.Close() })
		if _, err := a.store.Apply(context.Background(), cfg, model.ApplyOptions{}); err != nil {
			t.Fatal(err)
		}
		if beforeStart != nil {
			beforeStart()
		}
		if err := a.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
		cli := newAPIClient(t, a, "")
		if doSetup {
			for line := range strings.Lines(tokBuf.String()) {
				if _, path, ok := strings.Cut(line, "first-run setup token file (one-time use): "); ok {
					setupTok, err := readFileTrim(strings.TrimSpace(path))
					if err == nil && setupTok != "" {
						cli.setupAndLogin(setupTok, "admin", "super-secret-password-1")
					}
				}
			}
		}
		return a, cli
	}

	pc := testConfig("127.0.0.1:0")
	pc.HA = model.HAConfig{
		Mode:          model.HAPrimary,
		NodeName:      primaryName,
		ListenAddress: haAddr,
		Token:         token,
	}
	primary, priClient = makeApp(pc, true, func() { _ = free.Close() })
	ca := primary.HAStatus().CAPEM
	if ca == "" {
		t.Fatalf("primary did not expose CA PEM (config_error=%q)", primary.Status().ConfigError)
	}

	sc := testConfig("127.0.0.1:0")
	sc.HA = model.HAConfig{
		Mode:       model.HASecondary,
		NodeName:   secondaryName,
		PrimaryURL: "https://" + primary.HAAddr().String(),
		CAPEM:      ca,
		Token:      token,
	}
	secondary, secClient = makeApp(sc, false, nil)

	waitFor(t, 5*time.Second, "pair connected and status exchanged", func() bool {
		ps := primary.PairStatus()
		ss := secondary.PairStatus()
		secCfg, _, err := secondary.store.Load(context.Background())
		return err == nil && len(secCfg.Auth.Users) > 0 &&
			ps.Peer != nil && ps.Peer.Reachable &&
			ss.Peer != nil && ss.Peer.Reachable &&
			secondary.HAStatus().Connected
	})
	if code := secClient.login("admin", "super-secret-password-1"); code != http.StatusOK {
		t.Fatalf("secondary login with replicated primary credentials failed: HTTP %d", code)
	}
	return primary, secondary, priClient, secClient
}

func readFileTrim(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(data)), nil
}

func TestApp_NodeNameAndPairStatus(t *testing.T) {
	// Standalone node: default node name, peer is null, shared settings writable.
	standaloneCfg := testConfig("127.0.0.1:0")
	var tokBuf bytes.Buffer
	standalone, err := New(Options{DataDir: t.TempDir(), ControlAddr: "127.0.0.1:0", Version: "v-standalone", SetupTokenWriter: &tokBuf})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = standalone.Close() })
	apply(t, standalone, standaloneCfg)
	if err := standalone.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	sCli := newAPIClient(t, standalone, "")
	for line := range strings.Lines(tokBuf.String()) {
		if _, path, ok := strings.Cut(line, "first-run setup token file (one-time use): "); ok {
			tok, err := readFileTrim(strings.TrimSpace(path))
			if err != nil {
				t.Fatal(err)
			}
			sCli.setupAndLogin(tok, "admin", "super-secret-password-1")
		}
	}

	st := decodeJSON[model.DaemonStatus](t, sCli.do(http.MethodGet, "/api/v1/status", nil, nil), http.StatusOK)
	if st.Node != model.DefaultNodeName() {
		t.Fatalf("standalone status.node = %q, want %q", st.Node, model.DefaultNodeName())
	}
	pairStandalone := decodeJSON[model.PairStatus](t, sCli.do(http.MethodGet, "/api/v1/pair", nil, nil), http.StatusOK)
	if pairStandalone.Mode != model.HAStandalone || pairStandalone.Peer != nil || !pairStandalone.SharedSettings.Writable {
		t.Fatalf("unexpected standalone pair status: %+v", pairStandalone)
	}
	if pairStandalone.Self.Node != model.DefaultNodeName() || pairStandalone.Self.Role != model.HAStandalone {
		t.Fatalf("unexpected standalone self: %+v", pairStandalone.Self)
	}

	// Paired nodes with explicit node names.
	primary, secondary, priCli, secCli := startPair(t, "home-dns-01", "home-dns-02", nil)

	priStatus := decodeJSON[model.DaemonStatus](t, priCli.do(http.MethodGet, "/api/v1/status", nil, nil), http.StatusOK)
	secStatus := decodeJSON[model.DaemonStatus](t, secCli.do(http.MethodGet, "/api/v1/status", nil, nil), http.StatusOK)
	if priStatus.Node != "home-dns-01" || secStatus.Node != "home-dns-02" {
		t.Fatalf("node names = (%q, %q), want (home-dns-01, home-dns-02)", priStatus.Node, secStatus.Node)
	}

	priPair := decodeJSON[model.PairStatus](t, priCli.do(http.MethodGet, "/api/v1/pair", nil, nil), http.StatusOK)
	secPair := decodeJSON[model.PairStatus](t, secCli.do(http.MethodGet, "/api/v1/pair", nil, nil), http.StatusOK)
	if priPair.Mode != model.HAPrimary || priPair.Peer == nil || !priPair.Peer.Reachable || priPair.Peer.Node != "home-dns-02" {
		t.Fatalf("unexpected primary pair status: %+v", priPair)
	}
	if secPair.Mode != model.HASecondary || secPair.Peer == nil || !secPair.Peer.Reachable || secPair.Peer.Node != "home-dns-01" || !secPair.SharedSettings.Writable {
		t.Fatalf("unexpected secondary pair status: %+v", secPair)
	}

	priHA := decodeJSON[model.HAStatus](t, priCli.do(http.MethodGet, "/api/v1/ha", nil, nil), http.StatusOK)
	if !priHA.Connected || len(priHA.Peers) != 1 || priHA.Peers[0].Revision != secondary.HAStatus().PrimaryRevision {
		t.Fatalf("unexpected primary /ha status: %+v (sec primary_revision=%d)", priHA, secondary.HAStatus().PrimaryRevision)
	}

	// Stop primary -> secondary sees peer unreachable and shared_settings.writable = false,
	// while keeping the last known summary and last_seen.
	_ = primary.Close()
	waitFor(t, 2*time.Second, "secondary marks primary unreachable", func() bool {
		ps := secondary.PairStatus()
		return ps.Peer != nil && !ps.Peer.Reachable && !ps.SharedSettings.Writable && ps.SharedSettings.Reason != ""
	})
	secPairDown := decodeJSON[model.PairStatus](t, secCli.do(http.MethodGet, "/api/v1/pair", nil, nil), http.StatusOK)
	if secPairDown.Peer == nil || secPairDown.Peer.Reachable || secPairDown.Peer.Node != "home-dns-01" || secPairDown.Peer.LastSeen.IsZero() {
		t.Fatalf("expected preserved peer summary on outage: %+v", secPairDown.Peer)
	}
	if secPairDown.SharedSettings.Writable || secPairDown.SharedSettings.Reason == "" {
		t.Fatalf("expected shared_settings read-only on outage: %+v", secPairDown.SharedSettings)
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestApp_PeerCallsAndAllowList(t *testing.T) {
	// Standalone: /peer/* must be 404.
	standaloneCfg := testConfig("127.0.0.1:0")
	var tokBuf bytes.Buffer
	standalone, err := New(Options{DataDir: t.TempDir(), ControlAddr: "127.0.0.1:0", SetupTokenWriter: &tokBuf})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = standalone.Close() })
	apply(t, standalone, standaloneCfg)
	if err := standalone.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	sCli := newAPIClient(t, standalone, "")
	for line := range strings.Lines(tokBuf.String()) {
		if _, path, ok := strings.Cut(line, "first-run setup token file (one-time use): "); ok {
			tok, _ := readFileTrim(strings.TrimSpace(path))
			sCli.setupAndLogin(tok, "admin", "super-secret-password-1")
		}
	}
	respStandalone := sCli.do(http.MethodGet, "/api/v1/peer/status", nil, nil)
	respStandalone.Body.Close()
	if respStandalone.StatusCode != http.StatusNotFound {
		t.Fatalf("standalone GET /peer/status = %d, want 404", respStandalone.StatusCode)
	}

	// Paired nodes with captured logs to check privacy.
	var logBuf syncBuffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	primary, secondary, priCli, secCli := startPair(t, "node-primary", "node-secondary", func(o *Options) {
		o.Logger = logger
	})

	// 1. Read route in both directions.
	secFromPri := decodeJSON[model.DaemonStatus](t, priCli.do(http.MethodGet, "/api/v1/peer/status", nil, nil), http.StatusOK)
	if secFromPri.Node != "node-secondary" {
		t.Fatalf("primary -> /peer/status node = %q, want node-secondary", secFromPri.Node)
	}
	priFromSec := decodeJSON[model.DaemonStatus](t, secCli.do(http.MethodGet, "/api/v1/peer/status", nil, nil), http.StatusOK)
	if priFromSec.Node != "node-primary" {
		t.Fatalf("secondary -> /peer/status node = %q, want node-primary", priFromSec.Node)
	}

	// 2. Action route in both directions (cache flush and simulate carrying a looked-up name).
	const secretDomain = "very-private-lookup-name.int.example.test"
	for _, tc := range []struct {
		name string
		cli  *apiClient
	}{
		{"primary->secondary", priCli},
		{"secondary->primary", secCli},
	} {
		_ = decodeJSON[model.CacheStats](t, tc.cli.do(http.MethodPost, "/api/v1/peer/cache/flush", map[string]string{"name": ""}, nil), http.StatusOK)
		sim := decodeJSON[model.SimulateResult](t, tc.cli.do(http.MethodPost, "/api/v1/peer/simulate", model.SimulateRequest{
			Name:   secretDomain,
			Type:   "A",
			Client: "127.0.0.1",
		}, nil), http.StatusOK)
		if strings.TrimSuffix(sim.Event.Name, ".") != secretDomain {
			t.Fatalf("%s simulate name = %q, want %q", tc.name, sim.Event.Name, secretDomain)
		}
	}

	// Looked-up name must never appear in logs or events on either Node.
	if strings.Contains(logBuf.String(), secretDomain) {
		t.Fatalf("looked-up name leaked into daemon logs")
	}
	for _, ev := range append(primary.Events(500), secondary.Events(500)...) {
		if strings.Contains(ev.Message, secretDomain) || strings.Contains(ev.Subject, secretDomain) {
			t.Fatalf("looked-up name leaked into events: %+v", ev)
		}
	}

	// 3. Disallowed routes via /api/v1/peer/... AND directly via CallPeer.
	disallowed := []struct {
		method string
		path   string
		query  string
		body   string
	}{
		{http.MethodGet, "/tokens", "", ""},
		{http.MethodPost, "/tokens", "", `{"name":"x","scope":"admin"}`},
		{http.MethodPost, "/auth/password", "", `{"current":"a","new":"0123456789"}`},
		{http.MethodPut, "/config/ha", "", `{"mode":"standalone"}`},
		{http.MethodPatch, "/config/ha", "", `{"node_name":"hacked"}`},
		{http.MethodPut, "/config/auth", "", `{"users":[]}`},
		{http.MethodGet, "/peer/status", "", ""},
		{http.MethodGet, "/peer/peer/status", "", ""},
		{http.MethodGet, "/queries/stream", "", ""},
		{http.MethodGet, "/config/export", "secrets=sealed", ""},
	}
	for _, tc := range disallowed {
		target := "/api/v1/peer" + tc.path
		if tc.query != "" {
			target += "?" + tc.query
		}
		var body any
		if tc.body != "" {
			body = tc.body
		}
		for _, cli := range []*apiClient{priCli, secCli} {
			r := cli.do(tc.method, target, body, nil)
			r.Body.Close()
			if r.StatusCode != http.StatusNotFound && r.StatusCode != http.StatusForbidden {
				t.Errorf("%s %s status = %d, want 403 or 404", tc.method, target, r.StatusCode)
			}
		}
		// Also verify direct CallPeer rejects on the receiving Node itself.
		res, err := primary.CallPeer(t.Context(), model.PeerRequest{
			Method:      tc.method,
			Path:        tc.path,
			Query:       tc.query,
			ContentType: "application/json",
			Scope:       "admin",
			Body:        []byte(tc.body),
		})
		if err != nil {
			t.Fatalf("direct CallPeer %s %s err: %v", tc.method, tc.path, err)
		}
		if res.Status != http.StatusNotFound && res.Status != http.StatusForbidden {
			t.Errorf("direct CallPeer %s %s status = %d, want 403 or 404", tc.method, tc.path, res.Status)
		}
	}

	// 4. Redacted /config/export IS allowed on Peer.
	expResp := priCli.do(http.MethodGet, "/api/v1/peer/config/export", nil, nil)
	expResp.Body.Close()
	if expResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /peer/config/export status = %d, want 200", expResp.StatusCode)
	}

	// 5. Scope checks: read token cannot run actions; apply token cannot change TLS/HA/auth on Peer.
	readTok := priCli.createToken("reader", "read")
	applyTok := priCli.createToken("applier", "apply")

	rRead := priCli.doBearer(readTok, http.MethodPost, "/api/v1/peer/cache/flush", map[string]string{"name": ""}, nil)
	rRead.Body.Close()
	if rRead.StatusCode != http.StatusForbidden {
		t.Fatalf("read token POST /peer/cache/flush = %d, want 403", rRead.StatusCode)
	}

	_, secRev, _ := secondary.store.Load(t.Context())
	rApplyTLS := priCli.doBearer(applyTok, http.MethodPatch, "/api/v1/peer/config/tls",
		`{"domains":["evil.example.test"]}`, map[string]string{"If-Match": `"` + itoa(secRev) + `"`})
	rApplyTLS.Body.Close()
	if rApplyTLS.StatusCode != http.StatusForbidden {
		t.Fatalf("apply token PATCH /peer/config/tls = %d, want 403", rApplyTLS.StatusCode)
	}

	// 6. Peer unreachable returns 503 with peer_unreachable: true (Primary -> Secondary).
	_ = secondary.Close()
	waitFor(t, 2*time.Second, "primary sees secondary stream closed", func() bool {
		return len(primary.HAStatus().Peers) == 0
	})
	unreach := decodeJSON[struct {
		Error           string `json:"error"`
		PeerUnreachable bool   `json:"peer_unreachable"`
	}](t, priCli.do(http.MethodGet, "/api/v1/peer/status", nil, nil), http.StatusServiceUnavailable)
	if !unreach.PeerUnreachable || unreach.Error == "" {
		t.Fatalf("expected peer_unreachable: true on 503 (pri->sec), got %+v", unreach)
	}

	// 7. Peer unreachable in the other direction (Secondary -> Primary).
	primary2, _, _, secCli2 := startPair(t, "node-p2", "node-s2", nil)
	_ = primary2.Close()
	unreach2 := decodeJSON[struct {
		Error           string `json:"error"`
		PeerUnreachable bool   `json:"peer_unreachable"`
	}](t, secCli2.do(http.MethodGet, "/api/v1/peer/status", nil, nil), http.StatusServiceUnavailable)
	if !unreach2.PeerUnreachable || unreach2.Error == "" {
		t.Fatalf("expected peer_unreachable: true on 503 (sec->pri), got %+v", unreach2)
	}
}

func TestApp_SecondaryForwarding(t *testing.T) {
	primary, secondary, priCli, secCli := startPair(t, "pri-fwd", "sec-fwd", nil)

	// 1. PUT /config/site on Secondary forwards to Primary and waits for replication.
	_, secRev, _ := secondary.store.Load(t.Context())
	res := decodeJSON[model.ApplyResult](t, secCli.do(http.MethodPut, "/api/v1/config/site",
		`{"name":"edited-on-secondary","base_domain":"int.example.test"}`,
		map[string]string{"If-Match": `"` + itoa(secRev) + `"`}), http.StatusOK)
	if !res.Changed || res.Revision <= secRev {
		t.Fatalf("unexpected forwarded site apply result: %+v (prev rev %d)", res, secRev)
	}
	priCfg, _, _ := primary.store.Load(t.Context())
	secCfg, curSecRev, _ := secondary.store.Load(t.Context())
	if priCfg.Site.Name != "edited-on-secondary" || secCfg.Site.Name != "edited-on-secondary" {
		t.Fatalf("site not synced: primary=%q secondary=%q", priCfg.Site.Name, secCfg.Site.Name)
	}
	if res.Revision != curSecRev {
		t.Fatalf("returned revision %d != secondary current revision %d", res.Revision, curSecRev)
	}

	// 2. Stale If-Match on Secondary returns 409 Conflict.
	staleResp := secCli.do(http.MethodPatch, "/api/v1/config/site",
		`{"name":"stale"}`, map[string]string{"If-Match": `"` + itoa(secRev) + `"`})
	staleResp.Body.Close()
	if staleResp.StatusCode != http.StatusConflict {
		t.Fatalf("stale If-Match status = %d, want 409", staleResp.StatusCode)
	}

	// 3. PUT /config/zones/{index}/records on Secondary forwards and replicates back.
	resRec := decodeJSON[model.ApplyResult](t, secCli.do(http.MethodPut, "/api/v1/config/zones/0/records",
		`[{"name":"forwarded","type":"A","value":"10.20.30.40"}]`,
		map[string]string{"If-Match": `"` + itoa(curSecRev) + `"`}), http.StatusOK)
	if !resRec.Changed {
		t.Fatalf("expected records change: %+v", resRec)
	}
	priCfg, _, _ = primary.store.Load(t.Context())
	secCfg, curSecRev, _ = secondary.store.Load(t.Context())
	if len(priCfg.Zones[0].Records) != 1 || priCfg.Zones[0].Records[0].Name != "forwarded" ||
		len(secCfg.Zones[0].Records) != 1 || secCfg.Zones[0].Records[0].Name != "forwarded" {
		t.Fatalf("zone records not replicated: pri=%+v sec=%+v", priCfg.Zones[0].Records, secCfg.Zones[0].Records)
	}

	// 4. POST /rules/block on Secondary forwards and replicates back.
	resRule := decodeJSON[model.ApplyResult](t, secCli.do(http.MethodPost, "/api/v1/rules/block",
		`{"domain":"blocked-from-secondary.example.test"}`, nil), http.StatusOK)
	if !resRule.Changed {
		t.Fatalf("expected rule change: %+v", resRule)
	}
	priCfg, _, _ = primary.store.Load(t.Context())
	secCfg, curSecRev, _ = secondary.store.Load(t.Context())
	if len(priCfg.Rules) == 0 || len(secCfg.Rules) == 0 {
		t.Fatalf("rules not replicated: pri=%+v sec=%+v", priCfg.Rules, secCfg.Rules)
	}

	// 5. POST /wireguard/import on Secondary forwards to Primary and replicates back.
	wgConf := "[Interface]\nPrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\nAddress = 10.9.0.2/32\n[Peer]\nPublicKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nEndpoint = 198.51.100.10:51820\n"
	impRes := decodeJSON[struct {
		Revision int64                  `json:"revision"`
		Profile  model.WireGuardProfile `json:"profile"`
	}](t, secCli.do(http.MethodPost, "/api/v1/wireguard/import", map[string]string{
		"text":     wgConf,
		"name":     "imported-from-sec",
		"operator": "test-op",
	}, map[string]string{"If-Match": `"` + itoa(curSecRev) + `"`}), http.StatusOK)
	if impRes.Profile.Name != "imported-from-sec" || impRes.Profile.PrivateKey != model.RedactedMarker {
		t.Fatalf("unexpected import response: %+v", impRes)
	}
	priCfg, _, _ = primary.store.Load(t.Context())
	secCfg, curSecRev, _ = secondary.store.Load(t.Context())
	if len(priCfg.VPN.Profiles) != 1 || len(secCfg.VPN.Profiles) != 1 {
		t.Fatalf("imported profile not replicated: pri=%d sec=%d", len(priCfg.VPN.Profiles), len(secCfg.VPN.Profiles))
	}

	// 6. POST /config/apply on Secondary splits replicated (site) -> Primary and per-Node (telemetry) -> Secondary.
	expResp := secCli.do(http.MethodGet, "/api/v1/config/export", nil, nil)
	expBytes, _ := io.ReadAll(expResp.Body)
	expResp.Body.Close()
	if expResp.StatusCode != http.StatusOK {
		t.Fatalf("export status = %d", expResp.StatusCode)
	}
	editedYAML := strings.Replace(string(expBytes), "name: edited-on-secondary", "name: split-apply-site", 1)
	editedYAML = strings.Replace(editedYAML, "ring_size: 2000", "ring_size: 4321", 1)
	applyResp := secCli.do(http.MethodPost, "/api/v1/config/apply", []byte(editedYAML), map[string]string{
		"Content-Type": "application/yaml",
		"If-Match":     `"` + itoa(curSecRev) + `"`,
	})
	applyRes := decodeJSON[model.ApplyResult](t, applyResp, http.StatusOK)
	if !applyRes.Changed {
		t.Fatalf("expected split apply to report changes: %+v", applyRes)
	}
	priCfg, _, _ = primary.store.Load(t.Context())
	secCfg, curSecRev, _ = secondary.store.Load(t.Context())
	if priCfg.Site.Name != "split-apply-site" || secCfg.Site.Name != "split-apply-site" {
		t.Fatalf("replicated site not updated: pri=%q sec=%q", priCfg.Site.Name, secCfg.Site.Name)
	}
	if secCfg.Telemetry.RingSize != 4321 {
		t.Fatalf("secondary local telemetry.ring_size = %d, want 4321", secCfg.Telemetry.RingSize)
	}
	if priCfg.Telemetry.RingSize == 4321 {
		t.Fatalf("secondary per-Node telemetry leaked to primary")
	}

	// 7. Authorization on Secondary: read token cannot write replicated sections.
	secReadTok := secCli.createToken("sec-reader", "read")
	rForbidden := secCli.doBearer(secReadTok, http.MethodPatch, "/api/v1/config/site",
		`{"name":"unauthorized"}`, map[string]string{"If-Match": `"` + itoa(curSecRev) + `"`})
	rForbidden.Body.Close()
	if rForbidden.StatusCode != http.StatusForbidden {
		t.Fatalf("read token PATCH /config/site on secondary = %d, want 403", rForbidden.StatusCode)
	}

	// 8. Per-Node section write on Secondary stays local even when Primary is stopped,
	//    while replicated section write returns 503 peer_unreachable: true.
	_ = priCli
	_ = primary.Close()
	waitFor(t, 2*time.Second, "secondary sees primary unreachable", func() bool {
		ps := secondary.PairStatus()
		return !ps.SharedSettings.Writable && ps.SharedSettings.Reason != ""
	})
	downRes := decodeJSON[struct {
		Error           string `json:"error"`
		PeerUnreachable bool   `json:"peer_unreachable"`
	}](t, secCli.do(http.MethodPatch, "/api/v1/config/site",
		`{"name":"while-down"}`, map[string]string{"If-Match": `"` + itoa(curSecRev) + `"`}), http.StatusServiceUnavailable)
	if !downRes.PeerUnreachable {
		t.Fatalf("expected peer_unreachable: true when primary down, got %+v", downRes)
	}
	localRes := decodeJSON[model.ApplyResult](t, secCli.do(http.MethodPatch, "/api/v1/config/telemetry",
		`{"ring_size":1234}`, map[string]string{"If-Match": `"` + itoa(curSecRev) + `"`}), http.StatusOK)
	if !localRes.Changed {
		t.Fatalf("per-Node telemetry write on secondary should succeed while primary is down")
	}
}

func TestApp_ReplicatedAccountsAndPasswordForwarding(t *testing.T) {
	primary, secondary, priCli, secCli := startPair(t, "pri-auth", "sec-auth", nil)

	// 1. API tokens stay per-Node.
	priTok := priCli.createToken("pri-only", "read")
	secTok := secCli.createToken("sec-only", "read")

	r1 := priCli.doBearer(priTok, http.MethodGet, "/api/v1/status", nil, nil)
	r1.Body.Close()
	r2 := secCli.doBearer(priTok, http.MethodGet, "/api/v1/status", nil, nil)
	r2.Body.Close()
	r3 := secCli.doBearer(secTok, http.MethodGet, "/api/v1/status", nil, nil)
	r3.Body.Close()
	r4 := priCli.doBearer(secTok, http.MethodGet, "/api/v1/status", nil, nil)
	r4.Body.Close()
	if r1.StatusCode != http.StatusOK || r2.StatusCode != http.StatusUnauthorized ||
		r3.StatusCode != http.StatusOK || r4.StatusCode != http.StatusUnauthorized {
		t.Fatalf("tokens were not per-Node: priOnPri=%d priOnSec=%d secOnSec=%d secOnPri=%d",
			r1.StatusCode, r2.StatusCode, r3.StatusCode, r4.StatusCode)
	}

	// 2. Password change made on Secondary forwards to Primary and replicates back.
	pwResp := secCli.do(http.MethodPost, "/api/v1/auth/password", map[string]string{
		"current": "super-secret-password-1",
		"new":     "new-pair-password-9999",
	}, nil)
	pwInfo := decodeJSON[struct {
		Authenticated bool   `json:"authenticated"`
		Username      string `json:"username"`
		CSRF          string `json:"csrf"`
	}](t, pwResp, http.StatusOK)
	if !pwInfo.Authenticated || pwInfo.Username != "admin" || pwInfo.CSRF == "" {
		t.Fatalf("unexpected password change response: %+v", pwInfo)
	}
	secCli.csrf = pwInfo.CSRF

	// Current Secondary session still works with the refreshed cookie.
	_ = decodeJSON[model.DaemonStatus](t, secCli.do(http.MethodGet, "/api/v1/status", nil, nil), http.StatusOK)

	// Old session on Primary is invalidated by the replicated password change.
	oldPriResp := priCli.do(http.MethodGet, "/api/v1/status", nil, nil)
	oldPriResp.Body.Close()
	if oldPriResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("old primary session after secondary password change = %d, want 401", oldPriResp.StatusCode)
	}

	// Old password fails on both Nodes; new password succeeds on both Nodes.
	freshPri := newAPIClient(t, primary, "")
	freshSec := newAPIClient(t, secondary, "")
	if code := freshPri.login("admin", "super-secret-password-1"); code != http.StatusUnauthorized {
		t.Fatalf("old password on primary = %d, want 401", code)
	}
	if code := freshSec.login("admin", "super-secret-password-1"); code != http.StatusUnauthorized {
		t.Fatalf("old password on secondary = %d, want 401", code)
	}
	if code := freshPri.login("admin", "new-pair-password-9999"); code != http.StatusOK {
		t.Fatalf("new password on primary = %d, want 200", code)
	}
	if code := freshSec.login("admin", "new-pair-password-9999"); code != http.StatusOK {
		t.Fatalf("new password on secondary = %d, want 200", code)
	}

	// 3. Account edit via POST /config/apply on Secondary forwards to Primary and replicates back.
	//    An apply-scope token must NOT be able to edit accounts on Secondary.
	secApplyTok := secCli.createToken("sec-apply", "apply")
	expResp := secCli.do(http.MethodGet, "/api/v1/config/export", nil, nil)
	expBytes, _ := io.ReadAll(expResp.Body)
	expResp.Body.Close()
	_, secRev, _ := secondary.store.Load(t.Context())
	// Valid bcrypt hash for "operator-pass-1234" (cost 4).
	opHash := "$2a$04$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234"
	addedUserYAML := strings.Replace(string(expBytes),
		"  users:\n    - username: admin\n      password_hash: <redacted>",
		"  users:\n    - username: admin\n      password_hash: <redacted>\n    - username: operator\n      password_hash: "+opHash, 1)
	if !strings.Contains(addedUserYAML, "username: operator") {
		t.Fatalf("failed to patch exported YAML for test:\n%s", string(expBytes))
	}
	rApplyDenied := secCli.doBearer(secApplyTok, http.MethodPost, "/api/v1/config/apply", []byte(addedUserYAML), map[string]string{
		"Content-Type": "application/yaml",
		"If-Match":     `"` + itoa(secRev) + `"`,
	})
	rApplyDenied.Body.Close()
	if rApplyDenied.StatusCode != http.StatusForbidden {
		t.Fatalf("apply token changing auth.users on secondary = %d, want 403", rApplyDenied.StatusCode)
	}

	resAdd := decodeJSON[model.ApplyResult](t, secCli.do(http.MethodPost, "/api/v1/config/apply", []byte(addedUserYAML), map[string]string{
		"Content-Type": "application/yaml",
		"If-Match":     `"` + itoa(secRev) + `"`,
	}), http.StatusOK)
	if !resAdd.Changed {
		t.Fatalf("expected auth.users change: %+v", resAdd)
	}
	priCfg, _, _ := primary.store.Load(t.Context())
	secCfg, _, _ := secondary.store.Load(t.Context())
	if len(priCfg.Auth.Users) != 2 || len(secCfg.Auth.Users) != 2 {
		t.Fatalf("new account not replicated: pri=%d sec=%d", len(priCfg.Auth.Users), len(secCfg.Auth.Users))
	}

	// 4. When Primary is down, password change on Secondary returns 503 peer_unreachable: true.
	_ = primary.Close()
	waitFor(t, 2*time.Second, "secondary marks primary unreachable", func() bool {
		return !secondary.PairStatus().SharedSettings.Writable
	})
	pwDown := decodeJSON[struct {
		Error           string `json:"error"`
		PeerUnreachable bool   `json:"peer_unreachable"`
	}](t, secCli.do(http.MethodPost, "/api/v1/auth/password", map[string]string{
		"current": "new-pair-password-9999",
		"new":     "another-password-1234",
	}, nil), http.StatusServiceUnavailable)
	if !pwDown.PeerUnreachable {
		t.Fatalf("expected peer_unreachable: true on password change while primary down, got %+v", pwDown)
	}
}

func TestApp_PairPauseControl(t *testing.T) {
	type nodeRes struct {
		OK    bool   `json:"ok"`
		Error string `json:"error,omitempty"`
	}
	type pauseRes struct {
		This   nodeRes             `json:"this"`
		Peer   *nodeRes            `json:"peer,omitempty"`
		Pauses []model.PauseStatus `json:"pauses"`
	}

	primary, secondary, priCli, secCli := startPair(t, "pri-pause", "sec-pause", nil)

	// 1. Default in Pair pauses both Nodes (called on Primary).
	rBoth := decodeJSON[pauseRes](t, priCli.do(http.MethodPost, "/api/v1/pauses",
		map[string]any{"seconds": 120}, nil), http.StatusOK)
	if !rBoth.This.OK || rBoth.Peer == nil || !rBoth.Peer.OK || len(rBoth.Pauses) != 1 {
		t.Fatalf("unexpected pair pause response: %+v", rBoth)
	}
	if len(primary.Filter().Paused()) != 1 || len(secondary.Filter().Paused()) != 1 {
		t.Fatalf("expected both nodes paused: pri=%d sec=%d", len(primary.Filter().Paused()), len(secondary.Filter().Paused()))
	}

	// 2. Default DELETE /pauses on Secondary resumes both Nodes.
	rResume := decodeJSON[pauseRes](t, secCli.do(http.MethodDelete, "/api/v1/pauses",
		map[string]any{}, nil), http.StatusOK)
	if !rResume.This.OK || rResume.Peer == nil || !rResume.Peer.OK || len(rResume.Pauses) != 0 {
		t.Fatalf("unexpected pair resume response: %+v", rResume)
	}
	if len(primary.Filter().Paused()) != 0 || len(secondary.Filter().Paused()) != 0 {
		t.Fatalf("expected both nodes resumed: pri=%d sec=%d", len(primary.Filter().Paused()), len(secondary.Filter().Paused()))
	}

	// 3. "nodes": "this" pauses only the called Node.
	rThis := decodeJSON[pauseRes](t, priCli.do(http.MethodPost, "/api/v1/pauses",
		map[string]any{"seconds": 120, "nodes": "this"}, nil), http.StatusOK)
	if !rThis.This.OK || rThis.Peer != nil {
		t.Fatalf("expected this-only pause response: %+v", rThis)
	}
	if len(primary.Filter().Paused()) != 1 || len(secondary.Filter().Paused()) != 0 {
		t.Fatalf("expected only primary paused: pri=%d sec=%d", len(primary.Filter().Paused()), len(secondary.Filter().Paused()))
	}

	// 4. Invalid nodes value returns 400.
	bad := priCli.do(http.MethodPost, "/api/v1/pauses", map[string]any{"seconds": 60, "nodes": "all"}, nil)
	bad.Body.Close()
	if bad.StatusCode != http.StatusBadRequest {
		t.Fatalf("invalid nodes status = %d, want 400", bad.StatusCode)
	}

	// 5. Peer unreachable: local pause still applies and peer reports ok: false with error.
	_ = secondary.Close()
	waitFor(t, 2*time.Second, "primary sees secondary closed", func() bool {
		return len(primary.HAStatus().Peers) == 0
	})
	rUnreach := decodeJSON[pauseRes](t, priCli.do(http.MethodPost, "/api/v1/pauses",
		map[string]any{"seconds": 180, "nodes": "both", "client": "10.0.0.5"}, nil), http.StatusOK)
	if !rUnreach.This.OK || rUnreach.Peer == nil || rUnreach.Peer.OK || rUnreach.Peer.Error == "" {
		t.Fatalf("expected local ok and peer error when peer down: %+v", rUnreach)
	}
	if len(primary.Filter().Paused()) != 2 {
		t.Fatalf("expected local pause applied on primary despite unreachable peer, got %d pauses", len(primary.Filter().Paused()))
	}

	// 6. Reverse direction: Primary unreachable when pausing from Secondary.
	primary2, secondary2, _, secCli2 := startPair(t, "pri-pause2", "sec-pause2", nil)
	_ = primary2.Close()
	rSecUnreach := decodeJSON[pauseRes](t, secCli2.do(http.MethodPost, "/api/v1/pauses",
		map[string]any{"seconds": 120}, nil), http.StatusOK)
	if !rSecUnreach.This.OK || rSecUnreach.Peer == nil || rSecUnreach.Peer.OK || rSecUnreach.Peer.Error == "" {
		t.Fatalf("expected secondary local ok and peer error when primary down: %+v", rSecUnreach)
	}
	if len(secondary2.Filter().Paused()) != 1 {
		t.Fatalf("expected local pause applied on secondary despite unreachable primary")
	}
}

func itoa(n int64) string {
	return string(jsonMust(n))
}

func jsonMust(v any) []byte {
	b, _ := json.Marshal(v)
	return b
}

func TestApp_HAReconfigureStatusExchangeNoDeadlock(t *testing.T) {
	primary, secondary, _, _ := startPair(t, "pri-reconf", "sec-reconf", func(o *Options) {
		o.HAStatusInterval = 1 * time.Millisecond
		o.HAPeerTimeout = 500 * time.Millisecond
	})
	_ = primary

	origCfg, _, err := secondary.store.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	origHA := origCfg.HA

	done := make(chan error, 1)
	go func() {
		for i := range 20 {
			cur, rev, err := secondary.store.Load(context.Background())
			if err != nil {
				done <- err
				return
			}
			next := cur.Clone()
			if i%2 == 0 {
				next.HA = model.HAConfig{Mode: model.HAStandalone, NodeName: origHA.NodeName}
			} else {
				next.HA = origHA
			}
			res, err := secondary.store.Apply(context.Background(), next, model.ApplyOptions{ExpectedRevision: rev})
			if err != nil {
				if err == model.ErrRevisionConflict {
					continue
				}
				done <- err
				return
			}
			deadline := time.Now().Add(3 * time.Second)
			for secondary.Status().ActiveRevision < res.Revision {
				if time.Now().After(deadline) {
					done <- context.DeadlineExceeded
					return
				}
				time.Sleep(5 * time.Millisecond)
			}
		}
		done <- nil
	}()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("HA reconfigure failed (likely deadlock): %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("deadlock between HA reconfiguration and status exchange")
	}
}

func TestApp_SecondaryRejectsInvalidUpstreamStamp(t *testing.T) {
	primary, secondary, _, secCli := startPair(t, "pri-actfail", "sec-actfail", nil)

	_, priRev, err := primary.store.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	_, secRev, err := secondary.store.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	resp := secCli.do(http.MethodPatch, "/api/v1/config/upstream", map[string]any{
		"resolvers": []map[string]any{
			{"name": "broken-resolver", "stamp": "sdns://not-valid-base64!!!", "operator": "test-op"},
		},
	}, map[string]string{"If-Match": `"` + itoa(secRev) + `"`})
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != http.StatusUnprocessableEntity || !bytes.Contains(raw, []byte("upstream.resolvers[0].stamp")) {
		t.Fatalf("forwarded write status = %d, want 422 with a stamp error; body: %s", resp.StatusCode, raw)
	}
	for _, node := range []struct {
		name string
		app  *App
		rev  int64
	}{{"Primary", primary, priRev}, {"Secondary", secondary, secRev}} {
		if _, got, err := node.app.store.Load(t.Context()); err != nil || got != node.rev {
			t.Errorf("%s revision = %d, error = %v, want unchanged revision %d", node.name, got, err, node.rev)
		}
	}
}

func startAsymmetricPair(t *testing.T) (primary, secondary *App, priCli, secCli *apiClient) {
	t.Helper()
	primary, secondary, priCli, secCli = startPair(t, "pri-asym", "sec-asym", nil)

	// Give Primary an extra listener ("dmz-only") that Secondary lacks, plus
	// Primary-only and mixed-scope views, zones, blocklists, and rules.
	pCfg, pRev, err := primary.store.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	next := pCfg.Clone()
	next.Listeners = append(next.Listeners, model.ListenerConfig{
		Name:     "dmz-only",
		Protocol: model.ProtoDNS,
		Address:  "127.0.0.1:0",
	})
	next.Views = []model.ViewConfig{
		{Name: "dmz", Listeners: []string{"dmz-only"}, ClientCIDRs: []string{"10.99.0.0/24"}, Action: model.ViewAllow},
		{Name: "local", Listeners: []string{"dns"}, ClientCIDRs: []string{"127.0.0.0/8", "::1/128"}, Action: model.ViewAllow},
		{Name: "both", Listeners: []string{"dns", "dmz-only"}, ClientCIDRs: []string{"10.50.0.0/24"}, Action: model.ViewAllow},
	}
	next.Zones = []model.ZoneConfig{
		{
			Name:  "dmz.example.test",
			Views: []string{"dmz"},
			Records: []model.RecordConfig{
				{Name: "gw", Type: "A", TTL: 300, Value: "10.99.0.1"},
			},
		},
		{
			Name:  "int.example.test",
			Views: []string{"local"},
			Records: []model.RecordConfig{
				{Name: "app", Type: "A", TTL: 300, Value: "10.10.0.5"},
			},
		},
		{
			Name:  "shared.example.test",
			Views: []string{"local", "dmz"},
			Records: []model.RecordConfig{
				{Name: "pub", Type: "A", TTL: 300, Value: "10.1.0.1", Views: []string{"local"}},
				{Name: "priv", Type: "A", TTL: 300, Value: "10.99.0.2", Views: []string{"dmz"}},
			},
		},
	}
	next.Blocklists = []model.BlocklistConfig{
		{Name: "dmz-list", URL: "https://example.test/dmz.txt", Views: []string{"dmz"}},
		{Name: "local-list", URL: "https://example.test/local.txt", Views: []string{"local"}},
		{Name: "both-list", URL: "https://example.test/both.txt", Views: []string{"local", "dmz"}},
	}
	next.Rules = []model.RuleConfig{
		{Rule: "||dmz-only.test^", Views: []string{"dmz"}, Comment: "primary only"},
		{Rule: "||local-only.test^", Views: []string{"local"}, Comment: "shared local"},
		{Rule: "||both-views.test^", Views: []string{"local", "dmz"}, Comment: "mixed scope"},
	}
	res, err := primary.store.Apply(t.Context(), next, model.ApplyOptions{ExpectedRevision: pRev})
	if err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, "secondary synced projected asymmetric config", func() bool {
		if secondary.HAStatus().PrimaryRevision < res.Revision {
			return false
		}
		ps := secondary.PairStatus()
		return ps.Peer != nil && ps.Peer.Reachable && ps.Peer.Summary.Revision >= res.Revision
	})
	return primary, secondary, priCli, secCli
}

func TestApp_SecondaryRecordsEditResolvesZoneByIdentity(t *testing.T) {
	primary, secondary, _, secCli := startAsymmetricPair(t)

	secCfg, secRev, err := secondary.store.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	// On Secondary, dmz.example.test was dropped by projectViews, so index 0 is int.example.test.
	if len(secCfg.Zones) != 2 || secCfg.Zones[0].Name != "int.example.test" || secCfg.Zones[1].Name != "shared.example.test" {
		t.Fatalf("unexpected projected secondary zones: %+v", secCfg.Zones)
	}

	// 1. Edit records of Secondary index 0 (int.example.test -> Primary index 1).
	res := decodeJSON[model.ApplyResult](t, secCli.do(http.MethodPut, "/api/v1/config/zones/0/records",
		`[{"name":"app","type":"A","value":"10.10.0.99"}]`,
		map[string]string{"If-Match": `"` + itoa(secRev) + `"`}), http.StatusOK)
	if !res.Changed {
		t.Fatalf("expected records change: %+v", res)
	}

	priCfg, _, _ := primary.store.Load(t.Context())
	if len(priCfg.Zones) != 3 {
		t.Fatalf("primary lost zones: got %d", len(priCfg.Zones))
	}
	if priCfg.Zones[0].Name != "dmz.example.test" || len(priCfg.Zones[0].Records) != 1 || priCfg.Zones[0].Records[0].Name != "gw" || priCfg.Zones[0].Records[0].Value != "10.99.0.1" {
		t.Fatalf("primary zone 0 (dmz.example.test) was overwritten: %+v", priCfg.Zones[0])
	}
	if priCfg.Zones[1].Name != "int.example.test" || len(priCfg.Zones[1].Records) != 1 || priCfg.Zones[1].Records[0].Value != "10.10.0.99" {
		t.Fatalf("primary zone 1 (int.example.test) was not updated: %+v", priCfg.Zones[1])
	}

	// 2. Edit records of Secondary index 1 (shared.example.test -> Primary index 2),
	//    which also contains a Primary-only record scoped to "dmz".
	_, secRev, _ = secondary.store.Load(t.Context())
	res2 := decodeJSON[model.ApplyResult](t, secCli.do(http.MethodPut, "/api/v1/config/zones/1/records",
		`[{"name":"pub","type":"A","value":"10.1.0.2","views":["local"]}]`,
		map[string]string{"If-Match": `"` + itoa(secRev) + `"`}), http.StatusOK)
	if !res2.Changed {
		t.Fatalf("expected shared zone records change: %+v", res2)
	}
	priCfg, _, _ = primary.store.Load(t.Context())
	sharedRecs := priCfg.Zones[2].Records
	if len(sharedRecs) != 2 {
		t.Fatalf("primary shared zone lost hidden dmz record: %+v", sharedRecs)
	}
	hasPub, hasPriv := false, false
	for _, rec := range sharedRecs {
		if rec.Name == "pub" && rec.Value == "10.1.0.2" {
			hasPub = true
		}
		if rec.Name == "priv" && rec.Value == "10.99.0.2" && slices.Equal(rec.Views, []string{"dmz"}) {
			hasPriv = true
		}
	}
	if !hasPub || !hasPriv {
		t.Fatalf("unexpected primary shared zone records: %+v", sharedRecs)
	}
}

func TestApp_SecondaryApplyAndSectionsPreservePrimaryOnlySettings(t *testing.T) {
	primary, secondary, _, secCli := startAsymmetricPair(t)

	// 1. Export on Secondary, change ONLY telemetry.ring_size, apply -> Primary must not be touched at all.
	_, priRevBefore, _ := primary.store.Load(t.Context())
	expResp := secCli.do(http.MethodGet, "/api/v1/config/export", nil, nil)
	expBytes, _ := io.ReadAll(expResp.Body)
	expResp.Body.Close()
	if expResp.StatusCode != http.StatusOK {
		t.Fatalf("export status = %d", expResp.StatusCode)
	}
	_, secRev, _ := secondary.store.Load(t.Context())
	onlyLocalYAML := strings.Replace(string(expBytes), "ring_size: 2000", "ring_size: 3456", 1)
	res1 := decodeJSON[model.ApplyResult](t, secCli.do(http.MethodPost, "/api/v1/config/apply", []byte(onlyLocalYAML), map[string]string{
		"Content-Type": "application/yaml",
		"If-Match":     `"` + itoa(secRev) + `"`,
	}), http.StatusOK)
	if !res1.Changed {
		t.Fatalf("expected local telemetry change: %+v", res1)
	}
	priCfg, priRevAfter, _ := primary.store.Load(t.Context())
	if priRevAfter != priRevBefore {
		t.Fatalf("Primary revision advanced from %d to %d even though only telemetry changed", priRevBefore, priRevAfter)
	}
	if len(priCfg.Views) != 3 || len(priCfg.Zones) != 3 || len(priCfg.Blocklists) != 3 || len(priCfg.Rules) != 3 {
		t.Fatalf("Primary lost projected items on local-only apply: views=%d zones=%d lists=%d rules=%d",
			len(priCfg.Views), len(priCfg.Zones), len(priCfg.Blocklists), len(priCfg.Rules))
	}

	// 2. Per-section PUT /config/zones on Secondary adds a visible zone without deleting dmz.example.test.
	secCfg, secRev, _ := secondary.store.Load(t.Context())
	nextZones := append(slices.Clone(secCfg.Zones), model.ZoneConfig{
		Name: "added.example.test", Views: []string{"local"},
		Records: []model.RecordConfig{{Name: "a", Type: "A", Value: "10.2.0.1"}},
	})
	_ = decodeJSON[model.ApplyResult](t, secCli.do(http.MethodPut, "/api/v1/config/zones", nextZones, map[string]string{
		"If-Match": `"` + itoa(secRev) + `"`,
	}), http.StatusOK)
	priCfg, _, _ = primary.store.Load(t.Context())
	if len(priCfg.Zones) != 4 || priCfg.Zones[0].Name != "dmz.example.test" {
		t.Fatalf("Primary lost dmz.example.test after PUT /config/zones: %+v", priCfg.Zones)
	}

	// 3. Per-section PUT /config/views, /config/blocklists, /config/rules preserve Primary-only entries.
	secCfg, secRev, _ = secondary.store.Load(t.Context())
	nextViews := slices.Clone(secCfg.Views)
	nextViews[0].NoBlocking = true // edit "local"
	_ = decodeJSON[model.ApplyResult](t, secCli.do(http.MethodPut, "/api/v1/config/views", nextViews, map[string]string{
		"If-Match": `"` + itoa(secRev) + `"`,
	}), http.StatusOK)
	priCfg, _, _ = primary.store.Load(t.Context())
	if len(priCfg.Views) != 3 || priCfg.Views[0].Name != "dmz" || !priCfg.Views[1].NoBlocking || !slices.Contains(priCfg.Views[2].Listeners, "dmz-only") {
		t.Fatalf("Primary views corrupted after PUT /config/views: %+v", priCfg.Views)
	}

	secCfg, secRev, _ = secondary.store.Load(t.Context())
	nextLists := append(slices.Clone(secCfg.Blocklists), model.BlocklistConfig{
		Name: "added-list", URL: "https://example.test/added.txt", Views: []string{"local"},
	})
	_ = decodeJSON[model.ApplyResult](t, secCli.do(http.MethodPut, "/api/v1/config/blocklists", nextLists, map[string]string{
		"If-Match": `"` + itoa(secRev) + `"`,
	}), http.StatusOK)
	priCfg, _, _ = primary.store.Load(t.Context())
	if len(priCfg.Blocklists) != 4 || priCfg.Blocklists[0].Name != "dmz-list" || !slices.Contains(priCfg.Blocklists[2].Views, "dmz") {
		t.Fatalf("Primary blocklists corrupted after PUT /config/blocklists: %+v", priCfg.Blocklists)
	}

	secCfg, secRev, _ = secondary.store.Load(t.Context())
	nextRules := append(slices.Clone(secCfg.Rules), model.RuleConfig{
		Rule: "||added-rule.test^", Views: []string{"local"},
	})
	_ = decodeJSON[model.ApplyResult](t, secCli.do(http.MethodPut, "/api/v1/config/rules", nextRules, map[string]string{
		"If-Match": `"` + itoa(secRev) + `"`,
	}), http.StatusOK)
	priCfg, _, _ = primary.store.Load(t.Context())
	if len(priCfg.Rules) != 4 || priCfg.Rules[0].Rule != "||dmz-only.test^" || !slices.Contains(priCfg.Rules[2].Views, "dmz") {
		t.Fatalf("Primary rules corrupted after PUT /config/rules: %+v", priCfg.Rules)
	}

	// 4. Ambiguous edit (deleting a view/blocklist that also covers Primary-only listeners/views) must answer 409.
	secCfg, secRev, _ = secondary.store.Load(t.Context())
	dropBothView := []model.ViewConfig{secCfg.Views[0]} // drops "both" which also has "dmz-only"
	r409View := secCli.do(http.MethodPut, "/api/v1/config/views", dropBothView, map[string]string{
		"If-Match": `"` + itoa(secRev) + `"`,
	})
	r409View.Body.Close()
	if r409View.StatusCode != http.StatusConflict {
		t.Fatalf("deleting mixed-listener view from secondary status = %d, want 409", r409View.StatusCode)
	}

	dropBothList := []model.BlocklistConfig{secCfg.Blocklists[0], secCfg.Blocklists[2]} // drops "both-list"
	r409List := secCli.do(http.MethodPut, "/api/v1/config/blocklists", dropBothList, map[string]string{
		"If-Match": `"` + itoa(secRev) + `"`,
	})
	r409List.Body.Close()
	if r409List.StatusCode != http.StatusConflict {
		t.Fatalf("deleting mixed-view blocklist from secondary status = %d, want 409", r409List.StatusCode)
	}

	// Colliding with a Primary-only view name must answer 409.
	collideView := append(slices.Clone(secCfg.Views), model.ViewConfig{
		Name: "dmz", Listeners: []string{"dns"}, Action: model.ViewAllow,
	})
	r409Collide := secCli.do(http.MethodPut, "/api/v1/config/views", collideView, map[string]string{
		"If-Match": `"` + itoa(secRev) + `"`,
	})
	r409Collide.Body.Close()
	if r409Collide.StatusCode != http.StatusConflict {
		t.Fatalf("adding view colliding with Primary-only view status = %d, want 409", r409Collide.StatusCode)
	}

	// 5. Full POST /config/apply changing both shared (site) and per-Node (telemetry) preserves all Primary-only entries.
	exp2Resp := secCli.do(http.MethodGet, "/api/v1/config/export", nil, nil)
	exp2Bytes, _ := io.ReadAll(exp2Resp.Body)
	exp2Resp.Body.Close()
	_, secRev, _ = secondary.store.Load(t.Context())
	mixedYAML := strings.Replace(string(exp2Bytes), "ring_size: 3456", "ring_size: 4567", 1)
	mixedYAML = strings.Replace(mixedYAML, "site:\n  name: \"\"", "site:\n  name: merged-apply", 1)
	_ = decodeJSON[model.ApplyResult](t, secCli.do(http.MethodPost, "/api/v1/config/apply", []byte(mixedYAML), map[string]string{
		"Content-Type": "application/yaml",
		"If-Match":     `"` + itoa(secRev) + `"`,
	}), http.StatusOK)
	priCfg, _, _ = primary.store.Load(t.Context())
	secCfg, _, _ = secondary.store.Load(t.Context())
	if priCfg.Site.Name != "merged-apply" || secCfg.Telemetry.RingSize != 4567 {
		t.Fatalf("unexpected merged apply result: pri.site=%q sec.ring=%d", priCfg.Site.Name, secCfg.Telemetry.RingSize)
	}
	if len(priCfg.Views) != 3 || len(priCfg.Zones) != 4 || len(priCfg.Blocklists) != 4 || len(priCfg.Rules) != 4 {
		t.Fatalf("Primary lost entries on full apply: views=%d zones=%d lists=%d rules=%d",
			len(priCfg.Views), len(priCfg.Zones), len(priCfg.Blocklists), len(priCfg.Rules))
	}
}

func TestApp_SecondaryFullApplyCommitsSharedAndAuthAtomically(t *testing.T) {
	primary, secondary, _, secCli := startPair(t, "pri-atomic", "sec-atomic", nil)

	_, priRevBefore, _ := primary.store.Load(t.Context())
	expResp := secCli.do(http.MethodGet, "/api/v1/config/export", nil, nil)
	expBytes, _ := io.ReadAll(expResp.Body)
	expResp.Body.Close()
	if expResp.StatusCode != http.StatusOK {
		t.Fatalf("export status = %d", expResp.StatusCode)
	}
	_, secRev, _ := secondary.store.Load(t.Context())

	opHash := "$2a$04$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234"
	editedYAML := strings.Replace(string(expBytes), "site:\n  name: \"\"", "site:\n  name: atomic-site", 1)
	editedYAML = strings.Replace(editedYAML,
		"  users:\n    - username: admin\n      password_hash: <redacted>",
		"  users:\n    - username: admin\n      password_hash: <redacted>\n    - username: operator\n      password_hash: "+opHash, 1)
	if !strings.Contains(editedYAML, "atomic-site") || !strings.Contains(editedYAML, "username: operator") {
		t.Fatalf("failed to patch YAML:\n%s", string(expBytes))
	}

	res := decodeJSON[model.ApplyResult](t, secCli.do(http.MethodPost, "/api/v1/config/apply", []byte(editedYAML), map[string]string{
		"Content-Type": "application/yaml",
		"If-Match":     `"` + itoa(secRev) + `"`,
	}), http.StatusOK)
	if !res.Changed {
		t.Fatalf("expected changes: %+v", res)
	}

	priCfg, priRevAfter, _ := primary.store.Load(t.Context())
	secCfg, _, _ := secondary.store.Load(t.Context())
	if priCfg.Site.Name != "atomic-site" || len(priCfg.Auth.Users) != 2 {
		t.Fatalf("primary missing atomic changes: site=%q users=%d", priCfg.Site.Name, len(priCfg.Auth.Users))
	}
	if secCfg.Site.Name != "atomic-site" || len(secCfg.Auth.Users) != 2 {
		t.Fatalf("secondary missing replicated atomic changes: site=%q users=%d", secCfg.Site.Name, len(secCfg.Auth.Users))
	}
	if priRevAfter != priRevBefore+1 {
		t.Fatalf("shared settings and auth committed in %d Primary revisions (before=%d after=%d), want 1 atomic commit",
			priRevAfter-priRevBefore, priRevBefore, priRevAfter)
	}

	// Verify dry_run=1 validates shared + auth + local without committing either Node.
	exp2Resp := secCli.do(http.MethodGet, "/api/v1/config/export", nil, nil)
	exp2Bytes, _ := io.ReadAll(exp2Resp.Body)
	exp2Resp.Body.Close()
	_, secRev, _ = secondary.store.Load(t.Context())
	_, priRevNow, _ := primary.store.Load(t.Context())
	dryYAML := strings.Replace(string(exp2Bytes), "name: atomic-site", "name: dry-run-site", 1)
	dryYAML = strings.Replace(dryYAML, "ring_size: 2000", "ring_size: 6543", 1)
	dryRes := decodeJSON[model.ApplyResult](t, secCli.do(http.MethodPost, "/api/v1/config/apply?dry_run=1", []byte(dryYAML), map[string]string{
		"Content-Type": "application/yaml",
		"If-Match":     `"` + itoa(secRev) + `"`,
	}), http.StatusOK)
	if !dryRes.Changed || len(dryRes.Changes) < 2 {
		t.Fatalf("expected dry_run to report shared and local changes: %+v", dryRes)
	}
	_, priRevAfterDry, _ := primary.store.Load(t.Context())
	_, secRevAfterDry, _ := secondary.store.Load(t.Context())
	if priRevAfterDry != priRevNow || secRevAfterDry != secRev {
		t.Fatalf("dry_run mutated revisions: pri %d->%d sec %d->%d", priRevNow, priRevAfterDry, secRev, secRevAfterDry)
	}

	// Verify atomic failure on Primary: invalid site.base_domain combined with a valid new user commits NEITHER.
	badComboYAML := strings.Replace(string(exp2Bytes), "base_domain: \"\"", "base_domain: \"bad domain with spaces\"", 1)
	badComboYAML = strings.Replace(badComboYAML,
		"    - username: operator\n      password_hash: <redacted>",
		"    - username: operator\n      password_hash: <redacted>\n    - username: should-not-exist\n      password_hash: "+opHash, 1)
	badResp := secCli.do(http.MethodPost, "/api/v1/config/apply", []byte(badComboYAML), map[string]string{
		"Content-Type": "application/yaml",
		"If-Match":     `"` + itoa(secRev) + `"`,
	})
	badResp.Body.Close()
	if badResp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("invalid combined apply status = %d, want 422", badResp.StatusCode)
	}
	priAfterBad, priRevAfterBad, _ := primary.store.Load(t.Context())
	if priRevAfterBad != priRevNow || len(priAfterBad.Auth.Users) != 2 {
		t.Fatalf("failed combined apply partially committed: rev %d->%d users=%d", priRevNow, priRevAfterBad, len(priAfterBad.Auth.Users))
	}
}
