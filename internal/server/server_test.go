package server_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"blind-compass/internal/archive"
	"blind-compass/internal/model"
	"blind-compass/internal/server"
	"blind-compass/internal/server/servertest"
	"blind-compass/internal/upstream/upstreamtest"
)

const (
	password   = "correct horse battery"
	setupToken = "setup-token-for-tests"
)

type env struct {
	t    *testing.T
	fake *servertest.Fake
	url  string
	c    *http.Client
	csrf string
}

func newEnv(t *testing.T, cfg *model.Config) *env {
	t.Helper()
	return newEnvWithArchive(t, cfg, nil)
}

func newEnvWithArchive(t *testing.T, cfg *model.Config, a *archive.Archive) *env {
	t.Helper()
	fake, err := servertest.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { fake.Close() })
	if cfg != nil {
		if err := fake.Seed(cfg); err != nil {
			t.Fatal(err)
		}
	}
	srv, err := server.New(server.Options{Controller: fake, Vault: fake.Vault, SetupToken: setupToken, Archive: a})
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(l) }()
	jar, _ := cookiejar.New(nil)
	tr := &http.Transport{}
	t.Cleanup(func() {
		tr.CloseIdleConnections()
		srv.Close()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	return &env{t: t, fake: fake, url: "http://" + l.Addr().String(), c: &http.Client{Jar: jar, Transport: tr, Timeout: 10 * time.Second}}
}

type response struct {
	status int
	body   string
	header http.Header
}

// do sends a request; headers are key, value pairs. A string body is raw.
func (e *env) do(method, path string, body any, headers ...string) response {
	e.t.Helper()
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		rd = strings.NewReader(b)
	default:
		data, err := json.Marshal(b)
		if err != nil {
			e.t.Fatal(err)
		}
		rd = bytes.NewReader(data)
	}
	req, err := http.NewRequest(method, e.url+path, rd)
	if err != nil {
		e.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if e.csrf != "" {
		req.Header.Set("X-CSRF-Token", e.csrf)
	}
	for i := 0; i < len(headers); i += 2 {
		if headers[i] == "Host" {
			req.Host = headers[i+1]
		} else {
			req.Header.Set(headers[i], headers[i+1])
		}
	}
	res, err := e.c.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	data, _ := io.ReadAll(res.Body)
	return response{res.StatusCode, string(data), res.Header}
}

func (e *env) want(status int, r response) response {
	e.t.Helper()
	if r.status != status {
		e.t.Fatalf("status %d, want %d: %s", r.status, status, r.body)
	}
	return r
}

func (e *env) signIn(r response) {
	e.t.Helper()
	var s struct{ CSRF string }
	if err := json.Unmarshal([]byte(e.want(200, r).body), &s); err != nil || s.CSRF == "" {
		e.t.Fatal("no CSRF token", err)
	}
	e.csrf = s.CSRF
}

func (e *env) setup() {
	e.t.Helper()
	e.signIn(e.do("POST", "/api/v1/auth/setup", map[string]string{"token": setupToken, "username": "admin", "password": password}))
}

func (e *env) revision() string {
	e.t.Helper()
	return e.want(200, e.do("GET", "/api/v1/config", nil)).header.Get("ETag")
}

func (e *env) token(scope string) string {
	e.t.Helper()
	var out struct{ Token string }
	r := e.want(201, e.do("POST", "/api/v1/tokens", map[string]string{"name": scope, "scope": scope}))
	_ = json.Unmarshal([]byte(r.body), &out)
	return out.Token
}

func (e *env) stored() *model.Config {
	e.t.Helper()
	c, _, err := e.fake.Store().Load(context.Background())
	if err != nil {
		e.t.Fatal(err)
	}
	return c
}

func TestSetupLoginSession(t *testing.T) {
	e := newEnv(t, servertest.Demo())
	if r := e.want(200, e.do("GET", "/api/v1/auth/session", nil)); !strings.Contains(r.body, `"setup_required":true`) {
		t.Fatal(r.body)
	}
	e.want(401, e.do("GET", "/api/v1/config", nil))
	e.want(403, e.do("POST", "/api/v1/auth/setup", map[string]string{"token": "nope", "username": "admin", "password": password}))
	e.want(400, e.do("POST", "/api/v1/auth/setup", map[string]string{"token": setupToken, "username": "admin", "password": "short"}))
	r := e.do("POST", "/api/v1/auth/setup", map[string]string{"token": setupToken, "username": "admin", "password": password})
	cookie := r.header.Get("Set-Cookie")
	for _, attr := range []string{"HttpOnly", "SameSite=Strict"} {
		if !strings.Contains(cookie, attr) {
			t.Errorf("cookie lacks %s: %s", attr, cookie)
		}
	}
	e.signIn(r)
	e.want(409, e.do("POST", "/api/v1/auth/setup", map[string]string{"token": setupToken, "username": "x", "password": password}))
	e.want(200, e.do("GET", "/api/v1/config", nil))
	e.want(200, e.do("POST", "/api/v1/auth/logout", nil))
	e.want(401, e.do("GET", "/api/v1/config", nil))
	e.csrf = ""
	e.want(401, e.do("POST", "/api/v1/auth/login", map[string]string{"username": "admin", "password": "wrong password!"}))
	e.want(401, e.do("POST", "/api/v1/auth/login", map[string]string{"username": "ghost", "password": password}))
	e.signIn(e.do("POST", "/api/v1/auth/login", map[string]string{"username": "admin", "password": password}))

	e.signIn(e.do("POST", "/api/v1/auth/password", map[string]string{"current": password, "new": "a different passphrase"}))
	e.want(200, e.do("GET", "/api/v1/config", nil))
	e.want(401, e.do("POST", "/api/v1/auth/login", map[string]string{"username": "admin", "password": password}))
}

func TestBcryptUpgrade(t *testing.T) {
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	cfg := servertest.Demo()
	cfg.Auth.Users = []model.UserConfig{{Username: "admin", PasswordHash: model.Secret(hash)}}
	e := newEnv(t, cfg)
	e.signIn(e.do("POST", "/api/v1/auth/login", map[string]string{"username": "admin", "password": password}))
	plain, err := e.fake.Vault.Open(e.stored().Auth.Users[0].PasswordHash, model.AADPasswordHash)
	if err != nil || !strings.HasPrefix(string(plain), "$argon2id$") {
		t.Fatal("hash not upgraded", err)
	}
	e.want(200, e.do("GET", "/api/v1/config", nil))
	e.signIn(e.do("POST", "/api/v1/auth/login", map[string]string{"username": "admin", "password": password}))
}

func TestThrottle(t *testing.T) {
	e := newEnv(t, nil)
	e.setup()
	bad := map[string]string{"username": "admin", "password": "wrong password!"}
	for range 5 {
		e.want(401, e.do("POST", "/api/v1/auth/login", bad))
	}
	r := e.want(429, e.do("POST", "/api/v1/auth/login", map[string]string{"username": "admin", "password": password}))
	if n, _ := strconv.Atoi(r.header.Get("Retry-After")); n <= 0 {
		t.Fatal("no Retry-After")
	}
}

func TestCSRFHostOriginHeaders(t *testing.T) {
	e := newEnv(t, servertest.Demo())
	e.setup()
	pause := map[string]any{"seconds": 60}
	csrf := e.csrf
	e.csrf = ""
	e.want(403, e.do("POST", "/api/v1/pauses", pause))
	e.want(403, e.do("POST", "/api/v1/pauses", pause, "X-CSRF-Token", "forged"))
	e.csrf = csrf
	e.want(403, e.do("POST", "/api/v1/pauses", pause, "Origin", "http://evil.example"))
	e.want(403, e.do("GET", "/api/v1/config", nil, "Origin", "null"))
	e.want(200, e.do("POST", "/api/v1/pauses", pause, "Origin", e.url))
	// Form-encodable content types are not accepted.
	e.want(415, e.do("POST", "/api/v1/auth/login", "x", "Content-Type", "text/plain"))

	for _, host := range []string{"evil.example", "evil.example:80", "10.9.9.9", "compass.int.example.com.evil.example"} {
		e.want(421, e.do("GET", "/api/v1/healthz", nil, "Host", host))
	}
	for _, host := range []string{"localhost:1", "127.0.0.1", "[::1]:53", "compass.int.example.com", "COMPASS.int.example.com.:443"} {
		e.want(200, e.do("GET", "/api/v1/healthz", nil, "Host", host))
	}
	r := e.want(200, e.do("GET", "/api/v1/status", nil))
	csp := r.header.Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'self';") || strings.Contains(csp, "unsafe-inline") {
		t.Error("weak CSP", csp)
	}
	if r.header.Get("Cache-Control") != "no-store" || r.header.Get("Access-Control-Allow-Origin") != "" {
		t.Error("cache or CORS headers wrong")
	}
	e.want(413, e.do("POST", "/api/v1/config/apply", strings.Repeat("#", 5<<20), "Content-Type", "application/yaml"))
}

func TestTokenScopes(t *testing.T) {
	e := newEnv(t, servertest.Demo())
	e.setup()
	read, apply, admin := e.token("read"), e.token("apply"), e.token("admin")
	list := e.want(200, e.do("GET", "/api/v1/tokens", nil))
	for _, tok := range []string{read, apply, admin} {
		if strings.Contains(list.body, tok) {
			t.Fatal("token listed again")
		}
	}
	yml := e.want(200, e.do("GET", "/api/v1/config/export", nil)).body
	e.csrf = ""
	e.c.Jar, _ = cookiejar.New(nil)
	as := func(tok, method, path string, body any, h ...string) response {
		return e.do(method, path, body, append(h, "Authorization", "Bearer "+tok)...)
	}
	e.want(401, as("bct_unknown", "GET", "/api/v1/status", nil))
	e.want(200, as(read, "GET", "/api/v1/status", nil))
	e.want(200, as(read, "GET", "/api/v1/metrics", nil))
	e.want(401, e.do("GET", "/api/v1/metrics", nil))
	e.want(401, e.do("GET", "/metrics", nil))
	e.want(200, e.do("GET", "/healthz", nil))
	e.want(403, as(read, "POST", "/api/v1/egress/rotate", nil))
	e.want(403, as(read, "GET", "/api/v1/config/export?secrets=sealed", nil))
	e.want(403, as(apply, "GET", "/api/v1/config/export?secrets=sealed", nil))
	e.want(403, as(apply, "GET", "/api/v1/tokens", nil))
	e.want(200, as(apply, "POST", "/api/v1/egress/rotate", nil))
	e.want(200, as(apply, "POST", "/api/v1/config/apply", yml, "Content-Type", "application/yaml"))
	evil := yml[:strings.Index(yml, "auth:")] + "auth:\n  users:\n    - username: mallory\n      password_hash: \"$argon2id$v=19$m=64,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2g\"\n"
	e.want(403, as(apply, "POST", "/api/v1/config/apply", evil, "Content-Type", "application/yaml"))
	sealed := e.want(200, as(admin, "GET", "/api/v1/config/export?secrets=sealed", nil)).body
	if !strings.Contains(sealed, model.SealedPrefix) {
		t.Fatal("sealed export has no envelopes")
	}
	e.want(200, as(admin, "POST", "/api/v1/config/apply?dry_run=1", sealed, "Content-Type", "application/yaml"))
	e.want(403, as(admin, "POST", "/api/v1/auth/password", map[string]string{"current": password, "new": "another long one"}))
}

// TestSecretsNeverEcho seeds every secret field and scans every GET route and
// the error paths for the plaintext, the stored envelope and token hashes.
func TestSecretsNeverEcho(t *testing.T) {
	secrets := []string{
		"SECRETwgPrivateKeyAAAAAAAAAAAAAAAAAAAAAAAAA=", "SECRETwgPresharedKeyAAAAAAAAAAAAAAAAAAAAAAA=",
		"SECRETmullvadKeyAAAAAAAAAAAAAAAAAAAAAAAAAAA=", "SECRET-tls-private-key", "SECRET-acme-token", "SECRET-ha-token",
	}
	cfg := servertest.Demo()
	cfg.VPN.Profiles[0].PrivateKey, cfg.VPN.Profiles[0].PresharedKey = model.Secret(secrets[0]), model.Secret(secrets[1])
	cfg.VPN.Mullvad = &model.MullvadConfig{PrivateKey: model.Secret(secrets[2]), Addresses: []string{"10.64.0.2/32"}}
	cfg.TLS.KeyPEM = model.Secret(secrets[3])
	cfg.TLS.ACME = &model.ACMEConfig{Email: "a@example.com", Provider: "cloudflare", Credentials: map[string]model.Secret{"token": model.Secret(secrets[4])}}
	cfg.HA.Token = model.Secret(secrets[5])
	e := newEnv(t, cfg)
	e.setup()
	tok := e.token("admin")

	banned := append([]string{model.SealedPrefix, "$argon2id$", password, tok, setupToken}, secrets...)
	check := func(name string, r response) {
		t.Helper()
		for _, s := range banned {
			if strings.Contains(r.body, s) {
				t.Errorf("%s leaks %q: %.300s", name, s, r.body)
			}
		}
	}
	for _, path := range []string{"/auth/session", "/tokens", "/config", "/config/export", "/status", "/egress", "/upstream", "/lists",
		"/pauses", "/queries", "/cache", "/mullvad/locations", "/tls", "/ha", "/metrics", "/healthz"} {
		check(path, e.want(200, e.do("GET", "/api/v1"+path, nil)))
	}
	rev := e.revision()
	check("bad section", e.do("PUT", "/api/v1/config/ha", `{"mode":"bogus","token":"SECRET-ha-token"}`, "If-Match", rev))
	check("unknown field", e.do("PUT", "/api/v1/config/ha", `{"tokn":"SECRET-ha-token"}`, "If-Match", rev))
	check("wrong type", e.do("PUT", "/api/v1/config/vpn", `{"profiles":"`+secrets[0]+`"}`, "If-Match", rev))
	check("bad yaml", e.do("POST", "/api/v1/config/apply", "vpn:\n  profiles: "+secrets[0]+"\n", "Content-Type", "application/yaml"))
	check("bad import", e.do("POST", "/api/v1/wireguard/import", map[string]string{"text": secrets[0]}, "If-Match", rev))
	check("import", e.want(200, e.do("POST", "/api/v1/wireguard/import", map[string]string{
		"name": "new", "operator": "acme", "text": "PrivateKey = " + secrets[0] + "\nPublicKey = AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=\nEndpoint = 192.0.2.9:51820\nAddress = 10.9.0.2/32"},
		"If-Match", rev)))

	// Redaction markers and patches keep the stored values.
	e.want(200, e.do("PATCH", "/api/v1/config/ha", `{"server_name":"a.example"}`, "If-Match", e.revision()))
	var view struct{ Config model.Config }
	_ = json.Unmarshal([]byte(e.want(200, e.do("GET", "/api/v1/config", nil)).body), &view)
	e.want(200, e.do("PUT", "/api/v1/config/vpn", view.Config.VPN, "If-Match", e.revision()))
	got := e.stored()
	for path, want := range map[*model.Secret]string{&got.HA.Token: secrets[5], &got.VPN.Profiles[0].PrivateKey: secrets[0]} {
		aad := model.AADHAToken
		if want == secrets[0] {
			aad = model.AADWireGuardPrivateKey
		}
		if b, err := e.fake.Vault.Open(*path, aad); err != nil || string(b) != want {
			t.Error("secret not preserved", err)
		}
	}
}

func TestUpstreamSettingsRoundTrip(t *testing.T) {
	cfg := servertest.Demo()
	cfg.Upstream.ODoHShare = nil
	cfg.Upstream.Relays = []model.HopStamp{{Name: "legacy-relay", Stamp: upstreamtest.RelayStamp("192.0.2.1:443"), Operator: "custom", ASN: 64500}}
	e := newEnv(t, cfg)
	e.setup()
	read := func() model.UpstreamConfig {
		t.Helper()
		var view struct{ Config model.Config }
		r := e.want(200, e.do("GET", "/api/v1/config", nil))
		if err := json.Unmarshal([]byte(r.body), &view); err != nil {
			t.Fatal(err)
		}
		return view.Config.Upstream
	}

	got := read()
	if got.ODoHShare == nil || *got.ODoHShare != 50 {
		t.Fatalf("missing default ODoH share in config response: %+v", got)
	}
	for _, share := range []int{0, 100} {
		got.ODoHShare, got.PoolSize = new(share), 2
		e.want(200, e.do("PUT", "/api/v1/config/upstream", got, "If-Match", e.revision()))
		got = read()
		if got.ODoHShare == nil || *got.ODoHShare != share || got.PoolSize != 2 || len(got.Relays) != 1 || got.Relays[0].ASN != 64500 {
			t.Fatalf("upstream settings did not round-trip for share %d: %+v", share, got)
		}
	}
	for _, tc := range []struct{ patch, field string }{
		{`{"odoh_share":-1}`, "upstream.odoh_share"},
		{`{"odoh_share":101}`, "upstream.odoh_share"},
		{`{"pool_size":1}`, "upstream.pool_size"},
		{`{"pool_size":65}`, "upstream.pool_size"},
	} {
		r := e.want(422, e.do("PATCH", "/api/v1/config/upstream", tc.patch, "If-Match", e.revision()))
		if !strings.Contains(r.body, `"path":"`+tc.field+`"`) {
			t.Fatal(r.body)
		}
	}
}

func TestDirectEgressImmutable(t *testing.T) {
	e := newEnv(t, servertest.Demo())
	e.setup()
	rev := e.revision()
	for _, section := range []string{"vpn", "upstream", "site", "tls"} {
		for _, field := range []string{"direct_egress_allowed", "allow_direct_egress", "direct"} {
			e.want(400, e.do("PATCH", "/api/v1/config/"+section, `{"`+field+`":true}`, "If-Match", rev))
		}
	}
	// Status only: there is no route that writes egress.
	for _, method := range []string{"POST", "PUT", "PATCH", "DELETE"} {
		if r := e.do(method, "/api/v1/egress", `{"direct_egress_allowed":true}`); r.status < 400 {
			t.Fatal(method, r.status)
		}
	}
	e.want(400, e.do("POST", "/api/v1/config/apply", "version: 1\nallow_direct_egress: true\n", "Content-Type", "application/yaml"))
	if r := e.want(200, e.do("GET", "/api/v1/egress", nil)); !strings.Contains(r.body, `"direct_egress_allowed":false`) {
		t.Fatal(r.body)
	}
}

func TestRevisionsAndValidation(t *testing.T) {
	e := newEnv(t, servertest.Demo())
	e.setup()
	rev := e.revision()
	e.want(428, e.do("PUT", "/api/v1/config/site", `{"name":"x"}`))
	e.want(200, e.do("PUT", "/api/v1/config/site", `{"name":"x","base_domain":"int.example.com"}`, "If-Match", rev))
	e.want(409, e.do("PUT", "/api/v1/config/site", `{"name":"y"}`, "If-Match", rev))
	e.want(409, e.do("POST", "/api/v1/config/apply", "version: 1\n", "Content-Type", "application/yaml", "If-Match", rev))
	r := e.want(422, e.do("PUT", "/api/v1/config/views", `[{"name":"v","client_cidrs":["nope"]}]`, "If-Match", e.revision()))
	if !strings.Contains(r.body, `"path":"views[0].client_cidrs[0]"`) {
		t.Fatal(r.body)
	}
	e.want(200, e.do("PUT", "/api/v1/config/zones/0/records", `[{"name":"a","type":"A","value":"192.0.2.1"}]`, "If-Match", e.revision()))
	if z := e.stored().Zones; len(z[0].Records) != 1 || len(z[1].Records) != 1 {
		t.Fatal("wrong zone changed", z)
	}
	before := e.revision()
	if r := e.want(200, e.do("PUT", "/api/v1/config/cache?dry_run=1", `{"max_entries":5}`, "If-Match", before)); !strings.Contains(r.body, "cache: updated") || e.revision() != before {
		t.Fatal("dry run", r.body)
	}
	// One-click actions replace the opposite rule.
	e.want(200, e.do("POST", "/api/v1/rules/block", map[string]string{"domain": "Track.Example.com."}))
	e.want(200, e.do("POST", "/api/v1/rules/allow", map[string]string{"domain": "track.example.com"}))
	var found []string
	for _, rule := range e.stored().Rules {
		if strings.Contains(rule.Rule, "track.example.com") {
			found = append(found, rule.Rule)
		}
	}
	if len(found) != 1 || found[0] != "@@||track.example.com^" {
		t.Fatal(found)
	}
	e.want(400, e.do("POST", "/api/v1/rules/block", map[string]string{"domain": "a^$client=1.2.3.4"}))
}

func TestQueryStream(t *testing.T) {
	e := newEnv(t, servertest.Demo())
	e.setup()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", e.url+"/api/v1/queries/stream", nil)
	res, err := e.c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	lines := bufio.NewScanner(res.Body)
	if !lines.Scan() || lines.Text() != ": connected" {
		t.Fatal("no preamble")
	}
	e.fake.Record(model.QueryEvent{Name: "streamed.example"})
	for lines.Scan() {
		if strings.HasPrefix(lines.Text(), "data: ") {
			if !strings.Contains(lines.Text(), "streamed.example") {
				t.Fatal(lines.Text())
			}
			break
		}
	}
	// Signing out ends the stream at the next event.
	e.want(200, e.do("POST", "/api/v1/auth/logout", nil))
	ended := make(chan struct{})
	go func() {
		for lines.Scan() {
		}
		close(ended)
	}()
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-ended:
			return
		case <-tick.C:
			e.fake.Record(model.QueryEvent{Name: "after.example"})
		}
	}
}

func TestSimulateListenerAndCA(t *testing.T) {
	cfg := servertest.Demo()
	cfg.Views[0].Listeners = []string{"dot"}
	cfg.HA = model.HAConfig{Mode: model.HAPrimary, ListenAddress: "127.0.0.1:9443", Token: "cluster-token-value"}
	e := newEnv(t, cfg)
	e.setup()
	for listener, want := range map[string]string{
		"":    `"view":"lan","listener":"dot"`, // auto finds the listener that admits the client
		"dot": `"view":"lan","listener":"dot"`,
		"dns": `"view":"","listener":"dns"`,
	} {
		r := e.want(200, e.do("POST", "/api/v1/simulate", map[string]string{"name": "a.example", "client": "10.110.20.55", "listener": listener}))
		if !strings.Contains(r.body, want) {
			t.Errorf("listener %q: %s", listener, r.body)
		}
	}
	if r := e.want(200, e.do("GET", "/api/v1/ha", nil)); !strings.Contains(r.body, `"ca_pem":"-----BEGIN CERTIFICATE-----`) {
		t.Fatal(r.body)
	}
}

func TestApplyScopeProtectsCredentialAndPersistenceConfig(t *testing.T) {
	cfg := servertest.Demo()
	cfg.HA.Token = "fixture-cluster-token"
	cfg.TLS.ACME = &model.ACMEConfig{
		Provider: "cloudflare", DirectoryURL: "https://ca.example.test/directory",
		Credentials: map[string]model.Secret{"CF_API_TOKEN": "fixture-credential"},
	}
	e := newEnv(t, cfg)
	e.setup()
	apply, admin := e.token("apply"), e.token("admin")
	e.csrf, e.c.Jar = "", nil
	call := func(scope, method, path string, body any, headers ...string) response {
		return e.do(method, "/api/v1/config/"+path, body, append(headers, "Authorization", "Bearer "+scope)...)
	}
	rev := e.want(200, e.do("GET", "/api/v1/config", nil, "Authorization", "Bearer "+apply)).header.Get("ETag")
	yml := e.want(200, call(apply, "GET", "export", nil)).body
	yaml := []string{"Content-Type", "application/yaml", "If-Match", rev}
	section := []string{"If-Match", rev}
	e.want(200, call(apply, "POST", "apply", yml, yaml...))
	e.want(200, call(apply, "PATCH", "ha", map[string]any{"token": model.RedactedMarker}, section...))
	for _, tc := range []struct {
		section, field, before, after string
		patch                         any
	}{
		{"ha", "mode", "standalone", "primary", map[string]any{"mode": "primary", "listen_address": "127.0.0.1:9000"}},
		{"tls", "directory_url", "https://ca.example.test/directory", "https://other-ca.example.test/directory",
			map[string]any{"acme": map[string]string{"directory_url": "https://other-ca.example.test/directory"}}},
		{"telemetry", "persist_queries", "false", "true", map[string]bool{"persist_queries": true}},
	} {
		e.want(403, call(apply, "PATCH", tc.section+"?dry_run=1", tc.patch, section...))
		changed := strings.Replace(yml, tc.field+": "+tc.before, tc.field+": "+tc.after, 1)
		switch tc.section {
		case "ha":
			changed = strings.Replace(changed, "mode: primary", "mode: primary\n  listen_address: 127.0.0.1:9000", 1)
		case "telemetry":
			changed = strings.Replace(yml, "telemetry:\n", "telemetry:\n  persist_queries: true\n", 1)
		}
		if changed == yml {
			t.Fatalf("fixture did not change exported %s", tc.section)
		}
		e.want(403, call(apply, "POST", "apply?dry_run=1", changed, yaml...))
		e.want(200, call(admin, "PATCH", tc.section+"?dry_run=1", tc.patch, section...))
	}
}

func TestDNSSECConfigRequiresAdmin(t *testing.T) {
	e := newEnv(t, servertest.Demo())
	e.setup()
	apply, admin := e.token("apply"), e.token("admin")
	exported := e.want(200, e.do("GET", "/api/v1/config/export", nil)).body
	yml := strings.Replace(exported, "dnssec:\n  validate: true", "dnssec:\n  validate: false", 1)
	if yml == exported {
		t.Fatal("fixture did not change exported DNSSEC settings")
	}
	for _, tc := range []struct {
		method, path, mediaType, body string
	}{
		{"PUT", "dnssec", "application/json", `{"validate":false}`},
		{"PATCH", "dnssec", "application/merge-patch+json", `{"negative_trust_anchors":["corp.example"]}`},
		{"POST", "apply", "application/yaml", yml},
	} {
		t.Run(tc.method, func(t *testing.T) {
			resp := e.do(tc.method, "/api/v1/config/"+tc.path, tc.body,
				"Authorization", "Bearer "+apply, "Content-Type", tc.mediaType, "If-Match", e.revision())
			if resp.status != 403 || !strings.Contains(resp.body, "DNSSEC") {
				t.Fatalf("status = %d, body = %s, want 403 explaining DNSSEC permissions", resp.status, resp.body)
			}
		})
	}
	rev := e.revision()
	e.want(200, e.do("PATCH", "/api/v1/config/dnssec", `{"validate":true}`,
		"Authorization", "Bearer "+apply, "If-Match", rev))
	e.want(200, e.do("PUT", "/api/v1/config/dnssec", `{"validate":false}`,
		"Authorization", "Bearer "+admin, "If-Match", rev))
}
