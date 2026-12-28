package app

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"blind-compass/internal/model"
	"blind-compass/internal/oidc/oidctest"
	"blind-compass/internal/store"
)

const testOIDCPath = "/api/v1/auth/oidc/pocket"
const testSCIMPath = "/api/v1/scim/v2/pocket"

func currentAuthRevision(t *testing.T, a *App) map[string]string {
	t.Helper()
	_, rev, err := a.store.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return map[string]string{"If-Match": `"` + itoa(rev) + `"`}
}

func expectHTTP(t *testing.T, resp *http.Response, code int) {
	t.Helper()
	defer resp.Body.Close()
	if resp.StatusCode != code {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("HTTP %d, want %d: %s", resp.StatusCode, code, b)
	}
}

func pairOIDCLogin(t *testing.T, c *apiClient, p *oidctest.Provider, sid string) {
	t.Helper()
	c.http.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	start := c.do(http.MethodGet, testOIDCPath+"/start", nil, nil)
	expectHTTP(t, start, http.StatusSeeOther)
	callback := p.Authorize(start.Header.Get("Location"), oidctest.Identity{SessionID: sid})
	if !strings.HasPrefix(callback, c.base+"/") {
		t.Fatalf("unexpected callback URL %q", callback)
	}
	res := c.do(http.MethodGet, strings.TrimPrefix(callback, c.base), nil, nil)
	expectHTTP(t, res, http.StatusSeeOther)
	if got := res.Header.Get("Location"); got != "/#/" {
		t.Fatalf("OIDC login redirected to %q", got)
	}
	info := decodeJSON[struct {
		Kind string `json:"auth_kind"`
		CSRF string `json:"csrf"`
	}](t, c.do(http.MethodGet, "/api/v1/auth/session", nil, nil), http.StatusOK)
	if info.Kind != "oidc" || info.CSRF == "" {
		t.Fatalf("no OIDC session: %+v", info)
	}
	c.csrf = info.CSRF
}

func TestApp_HAOIDCAndSCIM(t *testing.T) {
	p := oidctest.New(t)
	primary, secondary, priClient, secClient := startPair(t, "pri-oidc", "sec-oidc", nil)
	raw, _ := json.Marshal(p.Realm(true))
	var realm map[string]any
	_ = json.Unmarshal(raw, &realm)
	realm["client_secret"], realm["scim_token"] = oidctest.ClientSecret, oidctest.SCIMToken
	expectHTTP(t, secClient.do(http.MethodPut, "/api/v1/auth/realms", []map[string]any{realm}, currentAuthRevision(t, secondary)), http.StatusOK)
	var priorSecret model.Secret
	for _, a := range []*App{primary, secondary} {
		cfg, _, err := a.store.Load(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		r, found := cfg.Auth.Realm("pocket")
		if !found || !r.ClientSecret.IsSealed() || !r.SCIMToken.IsSealed() || r.ClientSecret == priorSecret {
			t.Fatalf("realm secrets were not sealed separately: found %t", found)
		}
		cs, csErr := a.vault.Open(r.ClientSecret, model.AADOIDCClientSecret)
		st, stErr := a.vault.Open(r.SCIMToken, model.AADSCIMToken)
		if string(cs) != oidctest.ClientSecret || string(st) != oidctest.SCIMToken || csErr != nil || stErr != nil {
			t.Fatal("replicated credentials could not be opened")
		}
		priorSecret = r.ClientSecret
	}

	expectHTTP(t, secClient.do(http.MethodGet, "/api/v1/peer/scim/v2/pocket/Users", nil, nil), http.StatusForbidden)
	_, priRev, _ := primary.store.Load(t.Context())
	_, secRev, _ := secondary.store.Load(t.Context())
	bearer := map[string]string{"Authorization": "Bearer " + oidctest.SCIMToken, "Content-Type": "application/scim+json"}
	user := decodeJSON[struct{ ID string }](t, secClient.do(http.MethodPost, testSCIMPath+"/Users", map[string]any{
		"externalId": oidctest.Subject, "userName": "alice", "active": true,
	}, bearer), http.StatusCreated)
	if user.ID == "" {
		t.Fatal("missing SCIM user ID")
	}
	expectHTTP(t, secClient.do(http.MethodPost, testSCIMPath+"/Groups", map[string]any{
		"displayName": oidctest.Group, "members": []map[string]string{{"value": user.ID}},
	}, bearer), http.StatusCreated)
	expectHTTP(t, secClient.do(http.MethodGet, testSCIMPath+"/Users/"+user.ID, nil, bearer), http.StatusOK)
	for _, v := range []struct {
		a         *App
		configRev int64
	}{{primary, priRev}, {secondary, secRev}} {
		_, rev, _ := v.a.store.Load(t.Context())
		if rev != v.configRev || v.a.store.SCIMRevision() != 2 {
			t.Fatalf("provisioning revisions: config %d, SCIM %d", rev, v.a.store.SCIMRevision())
		}
	}

	toggle := map[string]bool{"local_disabled": true}
	expectHTTP(t, secClient.do(http.MethodPut, "/api/v1/auth/local", toggle, currentAuthRevision(t, secondary)), http.StatusForbidden)
	pairOIDCLogin(t, priClient, p, "primary-session")
	pairOIDCLogin(t, secClient, p, "secondary-session")
	expectHTTP(t, secClient.do(http.MethodPut, "/api/v1/auth/local", toggle, currentAuthRevision(t, secondary)), http.StatusOK)
	for _, a := range []*App{primary, secondary} {
		cfg, _, _ := a.store.Load(t.Context())
		if !cfg.Auth.LocalDisabled {
			t.Fatal("local sign-in toggle did not replicate")
		}
	}

	postLogout := func(c *apiClient, id string) {
		body := url.Values{"logout_token": {p.Logout(id, oidctest.Subject, "")}}.Encode()
		expectHTTP(t, c.do(http.MethodPost, testOIDCPath+"/backchannel-logout", body,
			map[string]string{"Content-Type": "application/x-www-form-urlencoded"}), http.StatusOK)
	}
	assertLogoutReplicated := func() {
		want := max(primary.store.SCIMRevision(), secondary.store.SCIMRevision())
		waitFor(t, 5*time.Second, "logout replicated", func() bool {
			return primary.store.SCIMRevision() == secondary.store.SCIMRevision() &&
				primary.store.SCIMRevision() >= want &&
				primary.store.IsOIDCRevoked("pocket", oidctest.Subject, "", time.Time{}) &&
				secondary.store.IsOIDCRevoked("pocket", oidctest.Subject, "", time.Time{})
		})
		for _, c := range []*apiClient{priClient, secClient} {
			expectHTTP(t, c.do(http.MethodGet, "/api/v1/config", nil, nil), http.StatusUnauthorized)
		}
	}
	postLogout(priClient, "primary-logout")
	assertLogoutReplicated()
	pairOIDCLogin(t, priClient, p, "primary-session-2")
	pairOIDCLogin(t, secClient, p, "secondary-session-2")
	postLogout(secClient, "primary-logout")
	expectHTTP(t, secClient.do(http.MethodGet, "/api/v1/config", nil, nil), http.StatusOK)
	postLogout(secClient, "secondary-logout")
	assertLogoutReplicated()

	pairOIDCLogin(t, priClient, p, "primary-session-3")
	pairOIDCLogin(t, secClient, p, "secondary-session-3")
	cfg, _, _ := primary.store.Load(t.Context())
	if err := primary.haMgr.Configure(model.HAConfig{Mode: model.HAStandalone}); err != nil {
		t.Fatal(err)
	}
	expectHTTP(t, secClient.do(http.MethodGet, testSCIMPath+"/Users", nil, bearer), http.StatusServiceUnavailable)
	postLogout(secClient, "outbox-logout")
	expectHTTP(t, secClient.do(http.MethodGet, "/api/v1/config", nil, nil), http.StatusUnauthorized)
	expectHTTP(t, priClient.do(http.MethodGet, "/api/v1/config", nil, nil), http.StatusOK)
	if err := primary.haMgr.Configure(cfg.HA); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, "retry outbox drained", func() bool {
		return primary.store.SCIMRevision() == 5 && secondary.store.SCIMRevision() == 5
	})
	assertLogoutReplicated()
}

func TestApp_HASCIMAdoptsPrimaryRevisionAfterRepairing(t *testing.T) {
	p := oidctest.New(t)
	primary, secondary, priClient, secClient := startPair(t, "pri-scim", "sec-scim", nil)
	realm := map[string]any{"id": "pocket", "enabled": true, "issuer": p.Issuer, "client_id": oidctest.ClientID,
		"ca_pem": p.CAPEM, "allowed_groups": []string{oidctest.Group}, "scim_enabled": true, "scim_token": oidctest.SCIMToken}
	expectHTTP(t, priClient.do(http.MethodPut, "/api/v1/auth/realms", []map[string]any{realm},
		currentAuthRevision(t, primary)), http.StatusOK)
	waitFor(t, 5*time.Second, "realm replicated", func() bool {
		cfg, _, err := secondary.store.Load(t.Context())
		return err == nil && len(cfg.Auth.Realms) == 1
	})
	cfg, _, err := secondary.store.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	bearer := map[string]string{"Authorization": "Bearer " + oidctest.SCIMToken, "Content-Type": "application/scim+json"}
	for _, peerRevision := range []int64{0, 1} {
		if err := secondary.haMgr.Configure(model.HAConfig{Mode: model.HAStandalone}); err != nil {
			t.Fatal(err)
		}
		stale := model.SCIMSnapshot{Revision: 100, Users: []model.SCIMUser{
			{ID: "standalone", Realm: "pocket", UserName: "standalone", ExternalID: "old-identity", Active: true},
		}, Groups: []model.SCIMGroup{{ID: "standalone-group", Realm: "pocket", Members: []string{"standalone"}}}}
		if err := secondary.store.ApplySCIMSnapshot(t.Context(), stale); err != nil {
			t.Fatal(err)
		}
		if err := secondary.haMgr.Configure(cfg.HA); err != nil {
			t.Fatal(err)
		}
		waitFor(t, 5*time.Second, "pair reconnected", func() bool { return secondary.HAStatus().Connected })
		got := secondary.store.SCIMSnapshot()
		if got.Revision != peerRevision || len(got.Users) != int(peerRevision) || len(got.Groups) != 0 ||
			len(got.Users) != 0 && got.Users[0].ID == "standalone" {
			t.Fatalf("Secondary kept standalone SCIM after pairing: %+v", got)
		}
		user := decodeJSON[struct{ ID string }](t, secClient.do(http.MethodPost, testSCIMPath+"/Users",
			map[string]string{"userName": "replicated-" + itoa(peerRevision)}, bearer), http.StatusCreated)
		got = secondary.store.SCIMSnapshot()
		found := false
		for _, u := range got.Users {
			found = found || u.ID == user.ID
		}
		if !found || got.Revision != peerRevision+1 {
			t.Fatalf("forwarded write returned before replication of %q: %+v", user.ID, got)
		}
	}
}

func TestApp_ForwardedYAMLRealmRemovalPrunesSCIM(t *testing.T) {
	primary, secondary, priClient, secClient := startPair(t, "pri-prune", "sec-prune", nil)
	cfg, _, err := secondary.store.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	backup, err := store.ExportYAML(cfg, store.Redacted)
	if err != nil {
		t.Fatal(err)
	}
	realm := map[string]string{"id": "pocket"}
	addRealm := func() {
		t.Helper()
		expectHTTP(t, secClient.do(http.MethodPut, "/api/v1/auth/realms", []map[string]string{realm},
			currentAuthRevision(t, secondary)), http.StatusOK)
	}
	addRealm()
	now := time.Now().UTC()
	dir := model.SCIMSnapshot{Revision: 10,
		Users: []model.SCIMUser{{ID: "old-user", Realm: "pocket"}}, Groups: []model.SCIMGroup{{ID: "old-group", Realm: "pocket"}},
		Revocations: []model.OIDCRevocation{{Realm: "pocket", Sub: "old-sub", RevokedAt: now, ExpiresAt: now.Add(time.Hour)}},
	}
	if err := primary.store.ApplySCIMSnapshot(t.Context(), dir); err != nil {
		t.Fatal(err)
	}
	waitFor(t, 5*time.Second, "directory replicated", func() bool { return secondary.store.SCIMRevision() == dir.Revision })
	headers := currentAuthRevision(t, secondary)
	headers["Content-Type"] = "application/yaml"
	expectHTTP(t, secClient.do(http.MethodPost, "/api/v1/config/apply?dry_run=1", string(backup), headers), http.StatusOK)
	if got := primary.store.SCIMRevision(); got != dir.Revision {
		t.Fatalf("dry run advanced directory revision to %d", got)
	}
	expectHTTP(t, secClient.do(http.MethodPost, "/api/v1/config/apply", string(backup), headers), http.StatusOK)
	for _, a := range []*App{primary, secondary} {
		got := a.store.SCIMSnapshot()
		cfg, _, err := a.store.Load(t.Context())
		if err != nil || len(cfg.Auth.Realms) != 0 || got.Revision != dir.Revision+1 ||
			len(got.Users)+len(got.Groups)+len(got.Revocations) != 0 {
			t.Fatalf("realm deletion: config %+v, directory %+v, error %v", cfg, got, err)
		}
	}
	addRealm()
	res := decodeJSON[struct {
		Users, Groups []json.RawMessage
	}](t, priClient.do(http.MethodGet, "/api/v1/auth/realms/pocket/scim", nil, nil), http.StatusOK)
	if len(res.Users)+len(res.Groups) != 0 {
		t.Fatalf("recreated realm inherited directory: %+v", res)
	}
}

func TestApp_ApplyConfigFileAuthPresenceAndRecovery(t *testing.T) {
	a, err := New(Options{DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	const hash = "$2a$04$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234"
	path := filepath.Join(t.TempDir(), "auth.yml")
	applyFile := func(body string) model.AuthConfig {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := a.ApplyConfigFile(t.Context(), path); err != nil {
			t.Fatal(err)
		}
		cfg, _, err := a.store.Load(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return cfg.Auth
	}
	auth := applyFile("auth:\n  users:\n  - username: admin\n    password_hash: " + hash + "\n")
	if len(auth.Users) != 1 {
		t.Fatal("CLI did not install user")
	}
	auth = applyFile("auth:\n  local_disabled: true\n  realms:\n  - id: pocket\n    enabled: true\n    issuer: https://id.example.test\n    client_id: compass\n    allowed_groups: [admins]\n    scim_enabled: true\n    scim_token: provisioning-token-long\n")
	if !auth.LocalDisabled || len(auth.Users) != 1 || len(auth.Realms) != 1 {
		t.Fatalf("realms-only update did not preserve users: %+v", auth)
	}
	auth = applyFile("auth:\n  users:\n  - username: recovery\n    password_hash: " + hash + "\n")
	if !auth.LocalDisabled || len(auth.Realms) != 1 || auth.Users[0].Username != "recovery" {
		t.Fatalf("users-only update did not preserve realms: %+v", auth)
	}
	auth = applyFile("auth:\n  local_disabled: false\n  realms: []\n")
	if auth.LocalDisabled || len(auth.Realms) != 0 || auth.Users[0].Username != "recovery" {
		t.Fatalf("CLI did not restore local sign-in: %+v", auth)
	}
}
