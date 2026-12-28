package server_test

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/bcrypt"

	"blind-compass/internal/model"
	"blind-compass/internal/oidc/oidctest"
	"blind-compass/internal/store"
)

const (
	pocketAuth = "/api/v1/auth/oidc/pocket"
	pocketSCIM = "/api/v1/scim/v2/pocket"
)

func configWithRealm(t *testing.T, p *oidctest.Provider, scim bool) *model.Config {
	t.Helper()
	cfg := store.DefaultConfig()
	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Auth = model.AuthConfig{
		Users:  []model.UserConfig{{Username: "admin", PasswordHash: model.Secret(hash)}},
		Realms: []model.RealmConfig{p.Realm(scim)},
	}
	return cfg
}

func (e *env) pocketLogin(p *oidctest.Provider, identity oidctest.Identity, code string) response {
	e.t.Helper()
	e.c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	start := e.want(http.StatusSeeOther, e.do(http.MethodGet, pocketAuth+"/start", nil))
	if !strings.Contains(start.header.Get("Set-Cookie"), "SameSite=Lax") ||
		!strings.Contains(start.header.Get("Set-Cookie"), "Max-Age=600") ||
		!strings.Contains(start.header.Get("Set-Cookie"), "HttpOnly") {
		e.t.Fatalf("unexpected flow cookie: %s", start.header.Get("Set-Cookie"))
	}
	callback := p.Authorize(start.header.Get("Location"), identity)
	if !strings.HasPrefix(callback, e.url+"/") {
		e.t.Fatalf("unexpected callback URL %q", callback)
	}
	res := e.want(http.StatusSeeOther, e.do(http.MethodGet, strings.TrimPrefix(callback, e.url), nil))
	want := "/#/"
	if code != "" {
		want += "?auth_error=" + code
	}
	if got := res.header.Get("Location"); got != want {
		e.t.Fatalf("OIDC redirect = %q, want %q", got, want)
	}
	if code == "" {
		e.signIn(e.do(http.MethodGet, "/api/v1/auth/session", nil))
	}
	return res
}

func (e *env) scim(method, subpath string, body any) response {
	e.t.Helper()
	return e.do(method, pocketSCIM+subpath, body, "Content-Type", "application/scim+json", "Authorization", "Bearer "+oidctest.SCIMToken)
}

func decodeResponse[T any](t *testing.T, r response) T {
	t.Helper()
	var out T
	if err := json.Unmarshal([]byte(r.body), &out); err != nil {
		t.Fatalf("decode response: %v: %s", err, r.body)
	}
	return out
}

func TestOIDCPKCECallbackAndLocalLockout(t *testing.T) {
	p := oidctest.New(t)
	e := newEnv(t, configWithRealm(t, p, false))
	e.signIn(e.do(http.MethodPost, "/api/v1/auth/login", map[string]string{"username": "admin", "password": password}))
	localOff := map[string]bool{"local_disabled": true}
	e.want(http.StatusForbidden, e.do(http.MethodPut, "/api/v1/auth/local", localOff, "If-Match", e.revision()))
	e.want(http.StatusOK, e.do(http.MethodPost, "/api/v1/auth/realms/test", map[string]string{
		"id": "pocket", "issuer": p.Issuer, "ca_pem": p.CAPEM,
	}))
	e.pocketLogin(p, oidctest.Identity{Algorithm: "ES256", UserName: "alice", Groups: []string{oidctest.Group}}, "")
	session := decodeResponse[map[string]any](t, e.want(http.StatusOK, e.do(http.MethodGet, "/api/v1/auth/session", nil)))
	if session["username"] != "pocket/alice" || session["auth_kind"] != "oidc" || session["auth_realm"] != "pocket" ||
		session["setup_required"] != false || session["local_enabled"] != true {
		t.Fatalf("session = %+v", session)
	}
	e.want(http.StatusForbidden, e.do(http.MethodPost, "/api/v1/auth/password", map[string]string{"current": password, "new": "another password"}))
	e.want(http.StatusOK, e.do(http.MethodPut, "/api/v1/auth/local", localOff, "If-Match", e.revision()))
	e.want(http.StatusUnauthorized, e.do(http.MethodPost, "/api/v1/auth/login", map[string]string{"username": "admin", "password": password}))
	e.want(http.StatusForbidden, e.do(http.MethodPut, "/api/v1/auth/realms", []model.RealmConfig{}, "If-Match", e.revision()))

	e.pocketLogin(p, oidctest.Identity{UserName: "fallback", UserInfoSubject: "different-subject"}, "token_invalid")
	e.pocketLogin(p, oidctest.Identity{}, "")
	e.pocketLogin(p, oidctest.Identity{UserName: "alice", Groups: []string{"unrelated"}}, "not_authorized")
	invalid := e.want(http.StatusSeeOther, e.do(http.MethodGet, pocketAuth+"/callback?state=invalid&code=invalid", nil))
	if invalid.header.Get("Location") != "/#/?auth_error=invalid_state" {
		t.Fatalf("invalid state redirect = %q", invalid.header.Get("Location"))
	}
}

func TestApplyTokenCannotChangeAuthentication(t *testing.T) {
	p := oidctest.New(t)
	cfg := configWithRealm(t, p, false)
	cfg.Auth.Realms = append(cfg.Auth.Realms, model.RealmConfig{ID: "disabled"})
	e := newEnv(t, cfg)
	e.signIn(e.do(http.MethodPost, "/api/v1/auth/login", map[string]string{"username": "admin", "password": password}))
	token := e.token("apply")
	sealed := e.stored()
	for _, tc := range []struct {
		name   string
		change func(*model.AuthConfig)
	}{
		{"local", func(a *model.AuthConfig) { a.LocalDisabled = true }},
		{"realm add", func(a *model.AuthConfig) { a.Realms = append(a.Realms, model.RealmConfig{ID: "third"}) }},
		{"realm edit", func(a *model.AuthConfig) { a.Realms[0].Name = "different" }},
		{"realm remove", func(a *model.AuthConfig) { a.Realms = a.Realms[:1] }},
		{"realm reorder", func(a *model.AuthConfig) { a.Realms[0], a.Realms[1] = a.Realms[1], a.Realms[0] }},
		{"user add", func(a *model.AuthConfig) {
			a.Users = append(a.Users, model.UserConfig{Username: "new", PasswordHash: cfg.Auth.Users[0].PasswordHash})
		}},
		{"user edit", func(a *model.AuthConfig) { a.Users[0].PasswordHash = cfg.Auth.Users[0].PasswordHash }},
		{"user remove", func(a *model.AuthConfig) { a.Users = nil }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			next := sealed.Clone()
			tc.change(&next.Auth)
			y, err := store.ExportPlaintextYAML(next)
			if err != nil {
				t.Fatal(err)
			}
			for _, path := range []string{"/api/v1/config/apply", "/api/v1/config/apply?dry_run=1"} {
				res := e.do(http.MethodPost, path, string(y), "Content-Type", "application/yaml", "Authorization", "Bearer "+token)
				if res.status != http.StatusForbidden {
					t.Fatalf("%s: apply status = %d: %s", path, res.status, res.body)
				}
			}
		})
	}
}

func TestRealmDiscoveryUsesDraft(t *testing.T) {
	p := oidctest.New(t)
	cfg := configWithRealm(t, p, false)
	cfg.Auth.Realms[0].Address = "127.0.0.1:1"
	e := newEnv(t, cfg)
	e.signIn(e.do(http.MethodPost, "/api/v1/auth/login", map[string]string{"username": "admin", "password": password}))
	for _, tc := range []struct {
		name, issuer, address, ca string
		wantOK                    bool
	}{
		{"cleared address", p.Issuer, "", p.CAPEM, true},
		{"cleared CA", p.Issuer, p.Address, "", false},
		{"cleared issuer", "", p.Address, p.CAPEM, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := e.want(http.StatusOK, e.do(http.MethodPost, "/api/v1/auth/realms/test", map[string]string{
				"id": "pocket", "issuer": tc.issuer, "address": tc.address, "ca_pem": tc.ca,
			}))
			got := decodeResponse[struct {
				OK    bool   `json:"ok"`
				Error string `json:"error"`
			}](t, res)
			if got.OK != tc.wantOK || tc.name == "cleared issuer" && got.Error != "invalid identity provider issuer" {
				t.Fatalf("discovery result = %+v, want ok=%t", got, tc.wantOK)
			}
		})
	}
}

func TestOIDCConcurrentFlows(t *testing.T) {
	p := oidctest.New(t)
	cfg := configWithRealm(t, p, false)
	other := p.Realm(false)
	other.ID = "other"
	cfg.Auth.Realms = append(cfg.Auth.Realms, other)
	e := newEnv(t, cfg)
	e.c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	for _, realm := range []string{"pocket", "other"} {
		t.Run(realm, func(t *testing.T) {
			start := func(realm, name string) string {
				t.Helper()
				res := e.want(http.StatusSeeOther, e.do(http.MethodGet, "/api/v1/auth/oidc/"+realm+"/start", nil))
				return strings.TrimPrefix(p.Authorize(res.header.Get("Location"), oidctest.Identity{UserName: name}), e.url)
			}
			first, second := start("pocket", "first"), start(realm, "second")
			for _, cb := range []struct{ path, user string }{{second, realm + "/second"}, {first, "pocket/first"}} {
				res := e.want(http.StatusSeeOther, e.do(http.MethodGet, cb.path, nil))
				if got := res.header.Get("Location"); got != "/#/" {
					t.Fatalf("callback for %s redirected to %q", cb.user, got)
				}
				session := decodeResponse[struct{ Username string }](t, e.want(http.StatusOK, e.do(http.MethodGet, "/api/v1/auth/session", nil)))
				if session.Username != cb.user {
					t.Fatalf("session username = %q, want %q", session.Username, cb.user)
				}
			}
		})
	}
	for range 10 {
		e.want(http.StatusSeeOther, e.do(http.MethodGet, pocketAuth+"/start", nil))
	}
	callback, err := url.Parse(e.url + pocketAuth + "/callback")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, c := range e.c.Jar.Cookies(callback) {
		if strings.HasPrefix(c.Name, "bc_oidc_flow_") {
			n++
		}
	}
	if n != 8 {
		t.Fatalf("flow cookies after abandoned attempts = %d, want 8", n)
	}
}

func TestOIDCThrottleSharedAcrossEndpoints(t *testing.T) {
	e := newEnv(t, nil)
	e.c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	for range 60 {
		e.want(http.StatusSeeOther, e.do(http.MethodGet, pocketAuth+"/start", nil))
	}
	for _, endpoint := range []struct{ method, path string }{
		{http.MethodGet, "/start"},
		{http.MethodGet, "/callback"},
		{http.MethodPost, "/backchannel-logout"},
	} {
		res := e.want(http.StatusTooManyRequests, e.do(endpoint.method, pocketAuth+endpoint.path, nil))
		if res.header.Get("Retry-After") == "" {
			t.Fatal("throttled response omitted Retry-After")
		}
	}
}

func TestSCIMDirectoryAdminContract(t *testing.T) {
	p := oidctest.New(t)
	e := newEnv(t, configWithRealm(t, p, true))
	now := time.Now().UTC()
	snap := model.SCIMSnapshot{Revision: 12, Users: []model.SCIMUser{
		{ID: "alice", Realm: "pocket", UserName: "alice-login", DisplayName: "Alice", ExternalID: "subject", Active: true, UpdatedAt: now},
		{ID: "bob", Realm: "pocket", UserName: "bob-login", UpdatedAt: now},
		{ID: "carol", Realm: "other", UserName: "carol-login", UpdatedAt: now},
	}, Groups: []model.SCIMGroup{
		{ID: "admins", Realm: "pocket", DisplayName: "Admins", ExternalID: oidctest.Group, Members: []string{"alice"}, UpdatedAt: now},
		{ID: "staff", Realm: "pocket", DisplayName: "Staff", UpdatedAt: now},
		{ID: "other", Realm: "other", DisplayName: "Other", Members: []string{"carol"}, UpdatedAt: now},
	}}
	if err := e.fake.Store().ApplySCIMSnapshot(t.Context(), snap); err != nil {
		t.Fatal(err)
	}
	e.signIn(e.do(http.MethodPost, "/api/v1/auth/login", map[string]string{"username": "admin", "password": password}))
	res := e.want(http.StatusOK, e.do(http.MethodGet, "/api/v1/auth/realms/pocket/scim", nil))
	got := decodeResponse[map[string]any](t, res)
	stamp := now.Format(time.RFC3339Nano)
	want := map[string]any{"revision": float64(12),
		"users": []any{
			map[string]any{"id": "alice", "user_name": "alice-login", "display_name": "Alice", "external_id": "subject",
				"active": true, "groups": []any{"Admins"}, "updated_at": stamp},
			map[string]any{"id": "bob", "user_name": "bob-login", "display_name": "", "external_id": "",
				"active": false, "groups": []any{}, "updated_at": stamp},
		},
		"groups": []any{
			map[string]any{"id": "admins", "display_name": "Admins", "external_id": oidctest.Group, "member_count": float64(1),
				"matches_allowed": true, "updated_at": stamp},
			map[string]any{"id": "staff", "display_name": "Staff", "external_id": "", "member_count": float64(0),
				"matches_allowed": false, "updated_at": stamp},
		},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("directory contract = %s", res.body)
	}
}

func TestSCIMCollectionBounds(t *testing.T) {
	p := oidctest.New(t)
	e := newEnv(t, configWithRealm(t, p, true))
	snap := model.SCIMSnapshot{Revision: 10}
	for i := range store.MaxSCIMUsersPerRealm {
		id := fmt.Sprintf("user-%04d", i)
		snap.Users = append(snap.Users, model.SCIMUser{ID: id, Realm: "pocket", UserName: id})
	}
	for i := range store.MaxSCIMGroupsPerRealm {
		id := fmt.Sprintf("group-%03d", i)
		snap.Groups = append(snap.Groups, model.SCIMGroup{ID: id, Realm: "pocket", DisplayName: id})
	}
	if err := e.fake.Store().ApplySCIMSnapshot(t.Context(), snap); err != nil {
		t.Fatal(err)
	}
	for _, resource := range []struct {
		collection string
		body       map[string]string
	}{
		{"/Users", map[string]string{"userName": "overflow"}},
		{"/Groups", map[string]string{"displayName": "overflow"}},
	} {
		res := e.want(http.StatusBadRequest, e.scim(http.MethodPost, resource.collection, resource.body))
		if got := decodeResponse[map[string]any](t, res)["scimType"]; got != "tooMany" {
			t.Fatalf("%s capacity error = %s", resource.collection, res.body)
		}
	}
	type page struct {
		Total int                   `json:"totalResults"`
		Count int                   `json:"itemsPerPage"`
		Start int                   `json:"startIndex"`
		Users []struct{ ID string } `json:"Resources"`
	}
	for _, tc := range []struct {
		query        string
		start, count int
	}{
		{"", 1, 1000},
		{"?startIndex=2&count=99999", 2, 1000},
		{"?startIndex=2001", 2001, 48},
		{"?count=0", 1, 0},
	} {
		got := decodeResponse[page](t, e.want(http.StatusOK, e.scim(http.MethodGet, "/Users"+tc.query, nil)))
		if got.Total != len(snap.Users) || got.Start != tc.start || got.Count != tc.count || len(got.Users) != tc.count ||
			tc.count > 0 && got.Users[0].ID != snap.Users[tc.start-1].ID {
			t.Fatalf("pagination %q: start=%d, count=%d, total=%d, resources=%d", tc.query, got.Start, got.Count, got.Total, len(got.Users))
		}
	}
	discovery := decodeResponse[struct {
		Filter struct {
			Supported  bool `json:"supported"`
			MaxResults int  `json:"maxResults"`
		} `json:"filter"`
	}](t, e.want(http.StatusOK, e.scim(http.MethodGet, "/ServiceProviderConfig", nil)))
	if !discovery.Filter.Supported || discovery.Filter.MaxResults != 1000 {
		t.Fatalf("filter discovery = %+v", discovery.Filter)
	}

	snap.Revision++
	snap.Users = snap.Users[:9]
	for i := range snap.Users {
		snap.Users[i].DisplayName = strings.Repeat("x", 1<<20)
	}
	if err := e.fake.Store().ApplySCIMSnapshot(t.Context(), snap); err != nil {
		t.Fatal(err)
	}
	first := decodeResponse[page](t, e.want(http.StatusOK, e.scim(http.MethodGet, "/Users", nil)))
	next := decodeResponse[page](t, e.want(http.StatusOK, e.scim(http.MethodGet, fmt.Sprintf("/Users?startIndex=%d", first.Count+1), nil)))
	if first.Count != 7 || next.Total != 9 || next.Count != 2 || next.Users[0].ID != snap.Users[7].ID {
		t.Fatalf("large pages: first has %d users, next has %d of %d", first.Count, next.Count, next.Total)
	}
}

func TestSCIMLifecycleAndLiveRevocation(t *testing.T) {
	p := oidctest.New(t)
	e := newEnv(t, configWithRealm(t, p, true))
	admin := "/api/v1/auth/realms/pocket/scim"
	identity := oidctest.Identity{UserName: "idp-name", SessionID: "before-deactivation", Groups: []string{oidctest.Group}}
	e.pocketLogin(p, identity, "not_provisioned")
	e.want(http.StatusUnauthorized, e.do(http.MethodGet, pocketSCIM+"/Users", nil))
	for _, path := range []string{"/ServiceProviderConfig", "/ResourceTypes", "/Schemas"} {
		res := e.want(http.StatusOK, e.scim(http.MethodGet, path, nil))
		if res.header.Get("Content-Type") != "application/scim+json" {
			t.Errorf("SCIM metadata content type: %s", res.header.Get("Content-Type"))
		}
	}
	userBody := map[string]any{"externalId": oidctest.Subject, "userName": "directory-name", "active": true, "emails": []any{"ignored"}}
	user := decodeResponse[map[string]any](t, e.want(http.StatusCreated, e.scim(http.MethodPost, "/Users", userBody)))
	uid := user["id"].(string)
	userPath := "/Users/" + uid
	groupBody := map[string]any{"displayName": "directory-group", "externalId": oidctest.Group, "members": []any{map[string]string{"value": uid}}}
	group := decodeResponse[map[string]any](t, e.want(http.StatusCreated, e.scim(http.MethodPost, "/Groups", groupBody)))
	groupPath := "/Groups/" + group["id"].(string)
	initialRev := e.fake.Store().SCIMRevision()
	retry := decodeResponse[map[string]any](t, e.want(http.StatusOK, e.scim(http.MethodPost, "/Users", userBody)))
	if retry["id"] != uid || e.fake.Store().SCIMRevision() != initialRev {
		t.Fatal("retry duplicated user or advanced its revision")
	}
	q := url.Values{"filter": {`externalId eq "` + oidctest.Subject + `"`}, "startIndex": {"1"}, "count": {"1"}}
	users := decodeResponse[map[string]any](t, e.want(http.StatusOK, e.scim(http.MethodGet, "/Users?"+q.Encode(), nil)))
	if users["totalResults"] != float64(1) || users["itemsPerPage"] != float64(1) {
		t.Fatalf("filtered user list = %+v", users)
	}
	e.want(http.StatusOK, e.scim(http.MethodGet, userPath, nil))
	e.want(http.StatusOK, e.scim(http.MethodGet, groupPath, nil))
	for _, path := range []string{userPath, groupPath} {
		e.want(http.StatusNotImplemented, e.scim(http.MethodPatch, path, nil))
	}

	e.pocketLogin(p, identity, "")
	session := decodeResponse[map[string]any](t, e.do(http.MethodGet, "/api/v1/auth/session", nil))
	if session["username"] != "pocket/directory-name" {
		t.Fatalf("SCIM username was ignored: %+v", session)
	}
	view := decodeResponse[struct {
		Groups []struct {
			Matches bool `json:"matches_allowed"`
		}
	}](t, e.want(http.StatusOK, e.do(http.MethodGet, admin, nil)))
	if len(view.Groups) != 1 || !view.Groups[0].Matches {
		t.Fatalf("SCIM admin group match missing: %+v", view)
	}
	token := e.token("read")
	stream := e.openSCIMStream()
	userBody["active"] = false
	e.want(http.StatusOK, e.scim(http.MethodPut, userPath, userBody))
	e.assertSCIMRevoked(stream, token)
	e.pocketLogin(p, identity, "not_provisioned")
	userBody["active"] = true
	e.want(http.StatusOK, e.scim(http.MethodPut, userPath, userBody))

	identity.SessionID = "before-group-removal"
	e.pocketLogin(p, identity, "")
	token, stream = e.token("read"), e.openSCIMStream()
	groupBody["members"] = []any{}
	e.want(http.StatusOK, e.scim(http.MethodPut, groupPath, groupBody))
	e.assertSCIMRevoked(stream, token)
	e.pocketLogin(p, identity, "not_authorized")
	groupBody["members"] = []any{map[string]string{"value": uid}}
	e.want(http.StatusOK, e.scim(http.MethodPut, groupPath, groupBody))

	identity.SessionID = "before-logout"
	e.pocketLogin(p, identity, "")
	token, stream = e.token("read"), e.openSCIMStream()
	logout := url.Values{"logout_token": {p.Logout("logout-1", "", identity.SessionID)}}.Encode()
	e.want(http.StatusOK, e.do(http.MethodPost, pocketAuth+"/backchannel-logout", logout, "Content-Type", "application/x-www-form-urlencoded"))
	e.assertSCIMRevoked(stream, token)
	rev := e.fake.Store().SCIMRevision()
	identity.SessionID = "new-session"
	e.pocketLogin(p, identity, "")
	e.want(http.StatusOK, e.do(http.MethodPost, pocketAuth+"/backchannel-logout", logout, "Content-Type", "application/x-www-form-urlencoded"))
	e.want(http.StatusOK, e.do(http.MethodGet, "/api/v1/config", nil))
	if e.fake.Store().SCIMRevision() != rev {
		t.Fatal("replayed logout advanced the SCIM revision")
	}

	e.want(http.StatusOK, e.do(http.MethodPut, "/api/v1/auth/local", map[string]bool{"local_disabled": true}, "If-Match", e.revision()))
	e.want(http.StatusForbidden, e.do(http.MethodDelete, admin, nil))
	e.want(http.StatusOK, e.do(http.MethodPut, "/api/v1/auth/local", map[string]bool{"local_disabled": false}, "If-Match", e.revision()))
	e.want(http.StatusNoContent, e.scim(http.MethodDelete, groupPath, nil))
	e.want(http.StatusNoContent, e.scim(http.MethodDelete, userPath, nil))
	e.want(http.StatusNotFound, e.scim(http.MethodGet, groupPath, nil))
	e.want(http.StatusNotFound, e.scim(http.MethodGet, userPath, nil))
}

func (e *env) openSCIMStream() *bufio.Reader {
	e.t.Helper()
	resp, err := e.c.Get(e.url + "/api/v1/queries/stream")
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { resp.Body.Close() })
	if resp.StatusCode != http.StatusOK {
		e.t.Fatalf("stream status = %d", resp.StatusCode)
	}
	stream := bufio.NewReader(resp.Body)
	if line, err := stream.ReadString('\n'); err != nil || line != ": connected\n" {
		e.t.Fatalf("stream connection = %q, %v", line, err)
	}
	if _, err := stream.ReadString('\n'); err != nil {
		e.t.Fatal(err)
	}
	return stream
}

func (e *env) assertSCIMRevoked(stream *bufio.Reader, token string) {
	e.t.Helper()
	e.want(http.StatusUnauthorized, e.do(http.MethodGet, "/api/v1/config", nil))
	e.want(http.StatusUnauthorized, e.do(http.MethodGet, "/api/v1/config", nil, "Authorization", "Bearer "+token))
	if _, err := stream.ReadByte(); !errors.Is(err, io.EOF) {
		e.t.Fatalf("stream survived revocation: %v", err)
	}
}
