package server

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"time"

	"blind-compass/internal/model"
	"blind-compass/internal/oidc"
	"blind-compass/internal/store"
)

const (
	oidcPath         = "/api/v1/auth/oidc"
	flowCookiePrefix = "bc_oidc_flow_"
	flowTTL          = 10 * time.Minute
	maxFlowCookies   = 8
	oidcAttemptLimit = 60
)

type oidcFlowState struct {
	State       string
	Verifier    string
	Nonce       string
	Redirect    string
	Fingerprint [32]byte
	Created     time.Time
}

func newOIDCFlowCipher() (cipher.AEAD, error) {
	var key [32]byte
	_, _ = rand.Read(key[:])
	block, err := aes.NewCipher(key[:])
	clear(key[:])
	if err != nil {
		return nil, err
	}
	return cipher.NewGCMWithRandomNonce(block)
}

func realmFingerprint(realm model.RealmConfig) [32]byte {
	b, _ := json.Marshal(realm)
	return sha256.Sum256(b)
}

func oidcFlowCookieName(realm, state string) string {
	const prefixLength = 12
	if !model.ValidRealmID(realm) || len(state) < prefixLength {
		return ""
	}
	prefix := state[:prefixLength]
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
	for i := range len(prefix) {
		if !strings.ContainsRune(alphabet, rune(prefix[i])) {
			return ""
		}
	}
	return flowCookiePrefix + realm + "_" + prefix
}

func (s *Server) flowCookie(w http.ResponseWriter, r *http.Request, name, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: oidcPath, HttpOnly: true,
		SameSite: http.SameSiteLaxMode, Secure: s.secure(r), MaxAge: maxAge})
}

func (s *Server) pruneFlowCookies(w http.ResponseWriter, r *http.Request) {
	var names []string
	for _, cookie := range r.Cookies() {
		if strings.HasPrefix(cookie.Name, flowCookiePrefix) {
			names = append(names, cookie.Name)
		}
	}
	for _, name := range names[:max(0, len(names)-maxFlowCookies+1)] {
		s.flowCookie(w, r, name, "", -1)
	}
}

func (s *Server) allowOIDCAttempt(w http.ResponseWriter, r *http.Request) bool {
	if wait := s.reserve(map[string]int{"oidc:" + s.clientKey(r): oidcAttemptLimit}); wait > 0 {
		tooMany(w, wait)
		return false
	}
	return true
}

func oidcRedirect(w http.ResponseWriter, r *http.Request, code string) {
	target := "/#/"
	if code != "" {
		target += "?auth_error=" + code
	}
	http.Redirect(w, r, target, http.StatusSeeOther)
}

func (s *Server) oidcRealm(ctx context.Context, id string) (model.RealmConfig, *oidc.Client, error) {
	cfg, _, err := s.ctl.Store().Load(ctx)
	if err != nil {
		return model.RealmConfig{}, nil, err
	}
	realm, found := cfg.Auth.Realm(id)
	if !found || !realm.Enabled {
		return model.RealmConfig{}, nil, model.ErrSCIMNotFound
	}
	client, err := s.oidcClients.ForRealm(realm)
	return realm, client, err
}

func (s *Server) oidcCallbackURL(r *http.Request, id string) string {
	scheme := "http"
	if s.secure(r) {
		scheme = "https"
	}
	return (&url.URL{Scheme: scheme, Host: r.Host, Path: oidcPath + "/" + id + "/callback"}).String()
}

func (s *Server) handleOIDCStart(w http.ResponseWriter, r *http.Request) {
	if !s.allowOIDCAttempt(w, r) {
		return
	}
	realm, client, err := s.oidcRealm(r.Context(), r.PathValue("realm"))
	if err != nil {
		if errors.Is(err, model.ErrSCIMNotFound) {
			oidcRedirect(w, r, "access_denied")
		} else {
			oidcRedirect(w, r, "idp_unreachable")
		}
		return
	}
	doc, err := client.Discovery(r.Context())
	if err != nil {
		oidcRedirect(w, r, "idp_unreachable")
		return
	}
	flow := oidcFlowState{
		State: randomString(), Nonce: randomString(), Verifier: randomString(),
		Redirect: s.oidcCallbackURL(r, realm.ID), Fingerprint: realmFingerprint(realm), Created: s.opts.Now(),
	}
	raw, _ := json.Marshal(flow)
	sealed := s.oidcFlow.Seal(nil, nil, raw, []byte("oidc-flow:"+realm.ID))
	s.pruneFlowCookies(w, r)
	s.flowCookie(w, r, oidcFlowCookieName(realm.ID, flow.State), base64.RawURLEncoding.EncodeToString(sealed), int(flowTTL.Seconds()))
	target, _ := url.Parse(doc.AuthorizationEndpoint)
	q := target.Query()
	q.Set("response_type", "code")
	q.Set("client_id", realm.ClientID)
	q.Set("redirect_uri", flow.Redirect)
	q.Set("scope", strings.Join(realm.Scopes, " "))
	q.Set("state", flow.State)
	q.Set("nonce", flow.Nonce)
	challenge := sha256.Sum256([]byte(flow.Verifier))
	q.Set("code_challenge", base64.RawURLEncoding.EncodeToString(challenge[:]))
	q.Set("code_challenge_method", "S256")
	target.RawQuery = q.Encode()
	http.Redirect(w, r, target.String(), http.StatusSeeOther)
}

func (s *Server) loadOIDCFlow(r *http.Request, realm, name, state string, now time.Time) (oidcFlowState, bool) {
	var flow oidcFlowState
	cookie, err := r.Cookie(name)
	if err != nil || len(cookie.Value) > 4096 {
		return flow, false
	}
	sealed, err := base64.RawURLEncoding.DecodeString(cookie.Value)
	if err != nil {
		return flow, false
	}
	raw, err := s.oidcFlow.Open(nil, nil, sealed, []byte("oidc-flow:"+realm))
	if err != nil || json.Unmarshal(raw, &flow) != nil {
		return flow, false
	}
	return flow, equal(flow.State, state) &&
		flow.Redirect == s.oidcCallbackURL(r, realm) && !now.Before(flow.Created) && now.Sub(flow.Created) < flowTTL
}

func (s *Server) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	if !s.allowOIDCAttempt(w, r) {
		return
	}
	id := r.PathValue("realm")
	q := r.URL.Query()
	state := q.Get("state")
	name := oidcFlowCookieName(id, state)
	if len(q["state"]) != 1 || name == "" {
		oidcRedirect(w, r, "invalid_state")
		return
	}
	now := s.opts.Now()
	flow, valid := s.loadOIDCFlow(r, id, name, state, now)
	s.flowCookie(w, r, name, "", -1)
	if !valid {
		oidcRedirect(w, r, "invalid_state")
		return
	}
	if code := q.Get("error"); code != "" {
		if code != "access_denied" {
			code = "idp_error"
		}
		oidcRedirect(w, r, code)
		return
	}
	if len(q["code"]) != 1 || q.Get("code") == "" {
		oidcRedirect(w, r, "idp_error")
		return
	}
	realm, client, err := s.oidcRealm(r.Context(), id)
	if err != nil || flow.Fingerprint != realmFingerprint(realm) {
		oidcRedirect(w, r, "invalid_state")
		return
	}
	var secret []byte
	if realm.ClientSecret != "" {
		secret, err = s.opts.Vault.Open(realm.ClientSecret, model.AADOIDCClientSecret)
		defer clear(secret)
		if err != nil {
			oidcRedirect(w, r, "idp_error")
			return
		}
	}
	tokens, err := client.Exchange(r.Context(), q.Get("code"), flow.Redirect, flow.Verifier, string(secret))
	if err != nil {
		code := "idp_error"
		if errors.Is(err, oidc.ErrUnreachable) {
			code = "idp_unreachable"
		}
		oidcRedirect(w, r, code)
		return
	}
	identity, err := client.VerifyIDToken(r.Context(), tokens.IDToken, flow.Nonce, s.opts.Now())
	if err != nil {
		code := "token_invalid"
		if errors.Is(err, oidc.ErrUnreachable) {
			code = "idp_unreachable"
		}
		oidcRedirect(w, r, code)
		return
	}
	if realm.SCIMEnabled {
		username, ok := s.ctl.Store().CheckSCIMAccess(id, identity.Sub, realm.AllowedGroups)
		if !ok {
			code := "not_provisioned"
			if username != "" {
				code = "not_authorized"
			}
			oidcRedirect(w, r, code)
			return
		}
		identity.Username = username
	} else if doc, _ := client.Discovery(r.Context()); doc.UserinfoEndpoint != "" && tokens.AccessToken != "" &&
		(identity.Groups == nil || identity.Username == identity.Sub) {
		profile, err := client.UserInfo(r.Context(), tokens.AccessToken, identity.Sub)
		if err != nil {
			code := "token_invalid"
			if errors.Is(err, oidc.ErrUnreachable) {
				code = "idp_unreachable"
			}
			oidcRedirect(w, r, code)
			return
		}
		if identity.Groups == nil {
			identity.Groups = profile.Groups
		}
		if identity.Username == identity.Sub && profile.Username != "" {
			identity.Username = profile.Username
		}
	}
	current, _, err := s.oidcRealm(r.Context(), id)
	sess := &session{kind: kindOIDC, realm: id, sub: identity.Sub, sid: identity.SID,
		display: id + "/" + identity.Username, groups: identity.Groups, created: now}
	if err != nil || !reflect.DeepEqual(current, realm) || !s.sessionAllowed(model.AuthConfig{Realms: []model.RealmConfig{current}}, sess) {
		oidcRedirect(w, r, "not_authorized")
		return
	}
	s.saveSession(w, r, sess)
	s.setupMu.Lock()
	s.clearSetupToken()
	s.setupMu.Unlock()
	oidcRedirect(w, r, "")
}

func (s *Server) handleOIDCLogout(w http.ResponseWriter, r *http.Request) {
	if !s.allowOIDCAttempt(w, r) {
		return
	}
	realm, client, err := s.oidcRealm(r.Context(), r.PathValue("realm"))
	if err != nil {
		fail(w, http.StatusBadRequest, "invalid logout token")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, oidc.MaxTokenSize*3+64)
	if r.ParseForm() != nil || len(r.PostForm["logout_token"]) != 1 {
		fail(w, http.StatusBadRequest, "invalid logout token")
		return
	}
	token := r.PostForm.Get("logout_token")
	now := s.opts.Now().UTC()
	logout, err := client.VerifyLogoutToken(r.Context(), token, now)
	if err != nil {
		fail(w, http.StatusBadRequest, "invalid logout token")
		return
	}
	key := "jti:" + logout.JTI
	if logout.JTI == "" {
		key = "jwt:" + digest(token)
	}
	req := model.SCIMRequest{Realm: realm.ID, Sub: logout.Sub, SID: logout.SID,
		LogoutID: key, LogoutToken: token, RevokedAt: now}
	if err := s.acceptLogout(r.Context(), req, s.isSecondary()); err != nil {
		fail(w, http.StatusServiceUnavailable, "logout unavailable")
		return
	}
	w.WriteHeader(http.StatusOK)
}

// The sealed HA channel carries the Secondary's verified logout event and the
// receipt time, so retrying after an outage preserves the original cutoff.
func (s *Server) acceptLogout(ctx context.Context, req model.SCIMRequest, secondary bool) error {
	key := sha256.Sum256([]byte(req.Realm + "\x00" + req.LogoutID))
	v := model.OIDCRevocation{Realm: req.Realm, Sub: req.Sub, SID: req.SID,
		RevokedAt: req.RevokedAt, ExpiresAt: req.RevokedAt.Add(model.OIDCRevocationTTL)}
	replayID := hex.EncodeToString(key[:])
	if !secondary {
		st := s.ctl.Store()
		defer st.LockAuthWrite()()
		cfg, _, err := st.Load(ctx)
		if err != nil {
			return err
		}
		if realm, ok := cfg.Auth.Realm(req.Realm); !ok || !realm.Enabled {
			return model.ErrSCIMNotFound
		}
		accepted, err := st.RecordOIDCLogout(ctx, replayID, v)
		if accepted && err == nil {
			s.sweepSessions(ctx)
		}
		return err
	}
	s.logoutMu.Lock()
	now := s.opts.Now()
	for id, expires := range s.logoutIDs {
		if !expires.After(now) {
			delete(s.logoutIDs, id)
		}
	}
	if _, replay := s.logoutIDs[key]; replay || s.ctl.Store().OIDCLogoutSeen(replayID) {
		s.logoutMu.Unlock()
		return nil
	}
	s.ctl.Store().RevokeOIDCLocal(v)
	s.logoutIDs[key] = v.ExpiresAt
	s.logoutMu.Unlock()
	s.sweepSessions(ctx)
	// ForwardSCIM queues a verified logout when the Primary is unavailable.
	_, _ = s.ctl.ForwardSCIM(ctx, req)
	return nil
}

func (s *Server) handleRealmTest(w http.ResponseWriter, r *http.Request) {
	var realm model.RealmConfig
	if !decode(w, r, &realm) {
		return
	}
	realm = store.Normalize(&model.Config{Auth: model.AuthConfig{Realms: []model.RealmConfig{realm}}}).Auth.Realms[0]
	testFailed := func(message string) { ok(w, map[string]any{"ok": false, "error": message}) }
	if !model.ValidAssistantURL(realm.Issuer) {
		testFailed("invalid identity provider issuer")
		return
	}
	client, err := s.oidcClients.ForRealm(realm)
	if err != nil {
		testFailed(err.Error())
		return
	}
	doc, err := client.Discovery(r.Context())
	if err != nil {
		testFailed(err.Error())
		return
	}
	keys, err := client.Keys(r.Context())
	if err != nil {
		testFailed(err.Error())
		return
	}
	ok(w, map[string]any{"ok": true, "issuer": doc.Issuer, "jwks_keys": keys,
		"backchannel_logout_supported": doc.BackchannelLogoutSupported})
}
