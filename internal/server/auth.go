package server

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"

	"blind-compass/internal/model"
)

const (
	cookieName  = "bc_session"
	csrfHeader  = "X-CSRF-Token"
	tokenBucket = "api_tokens"
	tokenPrefix = "bct_"
	minPassword = 10
)

type scope int

const (
	scopeRead scope = iota + 1
	scopeApply
	scopeAdmin
)

var scopeNames = map[string]scope{"read": scopeRead, "apply": scopeApply, "admin": scopeAdmin}

const (
	kindLocal = "local"
	kindOIDC  = "oidc"
)

type session struct {
	kind    string
	realm   string
	sub     string
	sid     string
	display string
	groups  []string
	user    string
	hash    model.Secret // stored password hash at login; a change revokes
	csrf    string
	created time.Time
	used    time.Time
}

// principal is who is calling: a browser session or an API token.
type principal struct {
	user    string
	scope   scope
	session *session
	id      string // session map key
}

type principalKey struct{}

func who(r *http.Request) principal {
	p, _ := r.Context().Value(principalKey{}).(principal)
	return p
}

func randomString() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // never fails
	return base64.RawURLEncoding.EncodeToString(b)
}

func digest(s string) string {
	d := sha256.Sum256([]byte(s))
	return hex.EncodeToString(d[:])
}

func equal(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(digest(a)), []byte(digest(b))) == 1
}

// ---- password hashing ----

const (
	argonMemory  = 19 * 1024 // KiB, OWASP minimum profile
	argonTime    = 2
	argonThreads = 1
)

func hashPassword(pw string) string {
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	key := argon2.IDKey([]byte(pw), salt, argonTime, argonMemory, argonThreads, 32)
	enc := base64.RawStdEncoding.EncodeToString
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s", argonMemory, argonTime, argonThreads, enc(salt), enc(key))
}

func verifyPassword(hash, pw string) bool {
	if strings.HasPrefix(hash, "$2") {
		return bcrypt.CompareHashAndPassword([]byte(hash), []byte(pw)) == nil
	}
	parts := strings.Split(hash, "$")
	if len(parts) != 6 || parts[1] != "argon2id" || parts[2] != "v=19" {
		return false
	}
	var m, t uint32
	var p uint8
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &m, &t, &p); err != nil {
		return false
	}
	// Bound imported parameters so a hostile hash cannot exhaust the host.
	if m > 256*1024 || t == 0 || t > 16 || p == 0 {
		return false
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(parts[4])
	want, err2 := base64.RawStdEncoding.DecodeString(parts[5])
	if err1 != nil || err2 != nil || len(want) == 0 || len(want) > 128 {
		return false
	}
	got := argon2.IDKey([]byte(pw), salt, t, m, p, uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1
}

var dummyArgon = hashPassword(randomString())

func (s *Server) openHash(sealed model.Secret) string {
	b, err := s.opts.Vault.Open(sealed, model.AADPasswordHash)
	if err != nil {
		s.log.Error("cannot open a stored password hash")
		return ""
	}
	return string(b)
}

// checkPassword does the same amount of work whether or not the user exists.
func (s *Server) checkPassword(cfg *model.Config, username, pw string) (user *model.UserConfig, hash string) {
	s.hashing <- struct{}{}
	defer func() { <-s.hashing }()
	for i := range cfg.Auth.Users {
		if cfg.Auth.Users[i].Username == username {
			user = &cfg.Auth.Users[i]
		}
	}
	if user != nil {
		hash = s.openHash(user.PasswordHash)
		if verifyPassword(hash, pw) {
			return user, hash
		}
		return nil, ""
	}
	dummy := dummyArgon
	if len(cfg.Auth.Users) > 0 {
		// Mimic the cost of the real accounts (imported bcrypt differs).
		if h := s.openHash(cfg.Auth.Users[0].PasswordHash); strings.HasPrefix(h, "$2") {
			dummy = h
		}
	}
	verifyPassword(dummy, pw)
	return nil, ""
}

// ---- throttling ----

type attempts struct {
	n     int
	until time.Time // lock expiry
	last  time.Time
}

func (s *Server) clientKey(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	if s.proxied(r) {
		if a, err := netip.ParseAddr(lastForwarded(r, "X-Forwarded-For")); err == nil {
			host = a.Unmap().String()
		}
	}
	if a, err := netip.ParseAddr(host); err == nil && a.Is6() && !a.Is4In6() {
		p, _ := a.WithZone("").Prefix(64)
		return p.String()
	}
	return host
}

// reserve counts an attempt before it is verified, so parallel guesses cannot
// slip past the limit. A positive result is the time left on a lock.
func (s *Server) reserve(limits map[string]int) time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.opts.Now()
	if len(s.throttle) > 4096 {
		for k, a := range s.throttle {
			if now.After(a.until) && now.Sub(a.last) > 15*time.Minute {
				delete(s.throttle, k)
			}
		}
	}
	for k := range limits {
		if a := s.throttle[k]; a != nil && now.Before(a.until) {
			return a.until.Sub(now)
		}
	}
	for k, limit := range limits {
		a := s.throttle[k]
		if a == nil || now.Sub(a.last) > 15*time.Minute {
			a = &attempts{}
			s.throttle[k] = a
		}
		a.n++
		a.last = now
		if a.n >= limit {
			a.until = now.Add(min(30*time.Second<<min(a.n-limit, 5), 15*time.Minute))
		}
	}
	return 0
}

func (s *Server) forget(limits map[string]int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k := range limits {
		delete(s.throttle, k)
	}
}

func tooMany(w http.ResponseWriter, wait time.Duration) {
	w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
	fail(w, http.StatusTooManyRequests, "too many attempts; try again later")
}

// ---- sessions ----

func (s *Server) startSession(w http.ResponseWriter, r *http.Request, user string, hash model.Secret) *session {
	return s.saveSession(w, r, &session{kind: kindLocal, user: user, hash: hash, created: s.opts.Now()})
}

func (s *Server) saveSession(w http.ResponseWriter, r *http.Request, sess *session) *session {
	now := s.opts.Now()
	sess.csrf, sess.used = randomString(), now
	id := randomString()
	s.mu.Lock()
	for k, v := range s.sessions {
		if s.expired(v, now) {
			delete(s.sessions, k)
		}
	}
	s.sessions[digest(id)] = sess
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{
		Name: cookieName, Value: id, Path: "/", HttpOnly: true,
		SameSite: http.SameSiteStrictMode, Secure: s.secure(r),
	})
	return sess
}

func (s *Server) expired(v *session, now time.Time) bool {
	return now.Sub(v.used) > s.opts.SessionIdle || now.Sub(v.created) > s.opts.SessionMax
}

// sessionFor validates the cookie. touch extends the idle window; background
// polling and streams pass false so an unattended tab still times out.
func (s *Server) sessionFor(r *http.Request, touch bool) (principal, bool) {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return principal{}, false
	}
	id := digest(c.Value)
	cfg, _, err := s.ctl.Store().Load(r.Context())
	if err != nil {
		return principal{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.sessions[id]
	if v == nil {
		return principal{}, false
	}
	now := s.opts.Now()
	if s.expired(v, now) || !s.sessionAllowed(cfg.Auth, v) {
		delete(s.sessions, id)
		return principal{}, false
	}
	if touch {
		v.used = now
	}
	return principal{user: v.username(), scope: scopeAdmin, session: v, id: id}, true
}

func (v *session) username() string {
	if v.realm != "" {
		return v.display
	}
	return v.user
}

func (s *Server) sessionAllowed(auth model.AuthConfig, v *session) bool {
	if v.realm == "" {
		return !auth.LocalDisabled && slices.ContainsFunc(auth.Users, func(u model.UserConfig) bool {
			return u.Username == v.user && u.PasswordHash == v.hash
		})
	}
	r, found := auth.Realm(v.realm)
	if !found || !r.Enabled || s.ctl.Store().IsOIDCRevoked(v.realm, v.sub, v.sid, v.created) {
		return false
	}
	if r.SCIMEnabled {
		_, allowed := s.ctl.Store().CheckSCIMAccess(v.realm, v.sub, r.AllowedGroups)
		return allowed
	}
	return slices.ContainsFunc(v.groups, func(group string) bool {
		return slices.ContainsFunc(r.AllowedGroups, func(allowed string) bool {
			return model.GroupNameMatches(group, allowed)
		})
	})
}

func (s *Server) sweepSessions(ctx context.Context) {
	cfg, _, err := s.ctl.Store().Load(ctx)
	if err != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.opts.Now()
	for id, v := range s.sessions {
		if s.expired(v, now) || !s.sessionAllowed(cfg.Auth, v) {
			delete(s.sessions, id)
		}
	}
	close(s.authChanged)
	s.authChanged = make(chan struct{})
}

func (s *Server) watchSessionValidity() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.authChanged
}

type apiToken struct {
	Owner      string    `json:"owner,omitempty"`
	OwnerRealm string    `json:"owner_realm,omitempty"`
	OwnerSub   string    `json:"owner_sub,omitempty"`
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Scope      string    `json:"scope"`
	Created    time.Time `json:"created"`
}

// OwnerSID is local token metadata and is kept out of API token responses.
type storedAPIToken struct {
	apiToken
	OwnerSID string `json:"owner_sid,omitempty"`
}

func (s *Server) tokenFor(ctx context.Context, bearer string) (principal, bool) {
	if !strings.HasPrefix(bearer, tokenPrefix) {
		return principal{}, false
	}
	key := digest(bearer)
	raw, err := s.ctl.Store().KVGet(ctx, tokenBucket, key)
	if err != nil || raw == nil {
		return principal{}, false
	}
	var t storedAPIToken
	if json.Unmarshal(raw, &t) != nil || scopeNames[t.Scope] == 0 {
		return principal{}, false
	}
	if t.OwnerRealm != "" {
		cfg, _, err := s.ctl.Store().Load(ctx)
		if err != nil {
			return principal{}, false
		}
		r, found := cfg.Auth.Realm(t.OwnerRealm)
		if !found || !r.Enabled || s.ctl.Store().IsOIDCRevoked(t.OwnerRealm, t.OwnerSub, "", t.Created) ||
			t.OwnerSID != "" && s.ctl.Store().IsOIDCRevoked(t.OwnerRealm, t.OwnerSub, t.OwnerSID, t.Created) {
			return principal{}, false
		}
		if r.SCIMEnabled {
			if _, ok := s.ctl.Store().CheckSCIMAccess(t.OwnerRealm, t.OwnerSub, r.AllowedGroups); !ok {
				return principal{}, false
			}
		}
	}
	s.mu.Lock()
	s.tokenUsed[t.ID] = s.opts.Now()
	s.mu.Unlock()
	return principal{user: "token:" + t.Name, scope: scopeNames[t.Scope]}, true
}

// authenticate resolves the caller from a bearer token or session cookie.
func (s *Server) authenticate(r *http.Request) (principal, bool) {
	if h := r.Header.Get("Authorization"); h != "" {
		bearer, ok := strings.CutPrefix(h, "Bearer ")
		if !ok {
			return principal{}, false
		}
		return s.tokenFor(r.Context(), bearer)
	}
	return s.sessionFor(r, r.Header.Get("X-Background") == "")
}

// guard wraps a handler with authentication, scope and CSRF checks.
func (s *Server) guard(need scope, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		p, ok := s.authenticate(r)
		if !ok {
			fail(w, http.StatusUnauthorized, "authentication required")
			return
		}
		if p.session != nil && r.Method != http.MethodGet && r.Method != http.MethodHead &&
			!equal(r.Header.Get(csrfHeader), p.session.csrf) {
			fail(w, http.StatusForbidden, "missing or wrong CSRF token")
			return
		}
		if p.scope < need {
			fail(w, http.StatusForbidden, "token scope does not allow this")
			return
		}
		h(w, r.WithContext(context.WithValue(r.Context(), principalKey{}, p)))
	}
}

// ---- handlers ----

type publicRealm struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type sessionInfo struct {
	Authenticated     bool          `json:"authenticated"`
	SetupRequired     bool          `json:"setup_required"`
	LocalEnabled      bool          `json:"local_enabled"`
	Realms            []publicRealm `json:"realms"`
	Username          string        `json:"username,omitempty"`
	AuthKind          string        `json:"auth_kind,omitempty"`
	AuthRealm         string        `json:"auth_realm,omitempty"`
	CSRF              string        `json:"csrf,omitempty"`
	HomeLAN           bool          `json:"home_lan,omitempty"`
	ConsoleURL        string        `json:"console_url,omitempty"`
	SetupTokenCommand string        `json:"setup_token_command,omitempty"`
	CertSelfSigned    *bool         `json:"cert_self_signed,omitempty"`
	OnboardingActive  bool          `json:"onboarding_active,omitempty"`
}

func describeSession(auth model.AuthConfig, sess *session) sessionInfo {
	info := sessionInfo{SetupRequired: auth.SetupRequired(), LocalEnabled: !auth.LocalDisabled, Realms: []publicRealm{}}
	if info.SetupRequired {
		info.SetupTokenCommand = model.SetupTokenDockerCommand
	}
	for _, r := range auth.Realms {
		if r.Enabled {
			info.Realms = append(info.Realms, publicRealm{ID: r.ID, Name: r.Name})
		}
	}
	if sess != nil {
		info.Authenticated, info.Username, info.CSRF = true, sess.username(), sess.csrf
		info.AuthKind, info.AuthRealm = sess.kind, sess.realm
	}
	return info
}

func (s *Server) enrichSessionInfo(r *http.Request, info *sessionInfo) {
	rc, ok := s.ctl.(model.ReleaseController)
	if !ok {
		return
	}
	if h := rc.HomeLAN(); h != nil && h.Enabled {
		info.HomeLAN = true
		info.ConsoleURL = h.ConsoleURL
		selfSigned := h.SelfSigned
		info.CertSelfSigned = &selfSigned
	}
	if info.Authenticated {
		if onb, err := rc.OnboardingStatus(r.Context(), s.callerIP(r)); err == nil {
			info.OnboardingActive = onb.Active
		}
	}
}

func (s *Server) handleSession(w http.ResponseWriter, r *http.Request) {
	cfg, _, err := s.ctl.Store().Load(r.Context())
	if err != nil {
		s.storeError(w, err)
		return
	}
	p, _ := s.sessionFor(r, false)
	info := describeSession(cfg.Auth, p.session)
	s.enrichSessionInfo(r, &info)
	ok(w, info)
}

type credentials struct {
	Token    string `json:"token,omitempty"` // setup only
	Username string `json:"username"`
	Password string `json:"password"`
}

var usernameRE = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,64}$`)

func passwordProblem(pw string) string {
	if len(pw) < minPassword || len(pw) > 1024 {
		return fmt.Sprintf("password must be %d to 1024 characters", minPassword)
	}
	return ""
}

func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	var in credentials
	if !decode(w, r, &in) {
		return
	}
	limits := map[string]int{"setup:" + s.clientKey(r): 5}
	if wait := s.reserve(limits); wait > 0 {
		tooMany(w, wait)
		return
	}
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	cfg, rev, err := s.ctl.Store().Load(r.Context())
	if err != nil {
		s.storeError(w, err)
		return
	}
	if !cfg.Auth.SetupRequired() {
		fail(w, http.StatusConflict, "setup already completed")
		return
	}
	if s.setupToken == "" || !equal(in.Token, s.setupToken) {
		fail(w, http.StatusForbidden, "wrong setup token")
		return
	}
	if !usernameRE.MatchString(in.Username) {
		fail(w, http.StatusBadRequest, "username may use letters, digits and . _ @ - (max 64)")
		return
	}
	if msg := passwordProblem(in.Password); msg != "" {
		fail(w, http.StatusBadRequest, msg)
		return
	}
	next := cfg.Clone()
	next.Auth.LocalDisabled = false
	next.Auth.Users = []model.UserConfig{{Username: in.Username, PasswordHash: model.Secret(hashPassword(in.Password))}}
	if _, err := s.ctl.Store().Apply(r.Context(), next, model.ApplyOptions{ExpectedRevision: rev}); err != nil {
		s.storeError(w, err)
		return
	}
	s.clearSetupToken()
	s.forget(limits)
	if rc, ok := s.ctl.(model.ReleaseController); ok {
		if err := rc.StartOnboarding(r.Context()); err != nil {
			s.log.Warn("initialize onboarding state after setup", "error", err)
		}
	}
	s.finishLogin(w, r, in.Username)
}

// clearSetupToken is called with setupMu held.
func (s *Server) clearSetupToken() {
	s.setupToken = ""
	if path := s.opts.SetupTokenPath; path != "" {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			s.log.Warn("remove completed setup token file", "error", err)
		}
	}
}

func (s *Server) finishLogin(w http.ResponseWriter, r *http.Request, username string) {
	cfg, _, err := s.ctl.Store().Load(r.Context())
	if err != nil {
		s.storeError(w, err)
		return
	}
	i := slices.IndexFunc(cfg.Auth.Users, func(u model.UserConfig) bool { return u.Username == username })
	if i < 0 || cfg.Auth.LocalDisabled {
		fail(w, http.StatusUnauthorized, "wrong username or password")
		return
	}
	sess := s.startSession(w, r, username, cfg.Auth.Users[i].PasswordHash)
	info := describeSession(cfg.Auth, sess)
	s.enrichSessionInfo(r, &info)
	ok(w, info)
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var in credentials
	if !decode(w, r, &in) {
		return
	}
	limits := map[string]int{"ip:" + s.clientKey(r): 5, "user:" + digest(in.Username): 20}
	if wait := s.reserve(limits); wait > 0 {
		tooMany(w, wait)
		return
	}
	cfg, rev, err := s.ctl.Store().Load(r.Context())
	if err != nil {
		s.storeError(w, err)
		return
	}
	user, hash := s.checkPassword(cfg, in.Username, in.Password)
	if cfg.Auth.LocalDisabled {
		fail(w, http.StatusUnauthorized, "local password sign-in is disabled")
		return
	}
	if user == nil || len(in.Password) > 1024 {
		fail(w, http.StatusUnauthorized, "wrong username or password")
		return
	}
	s.forget(limits)
	if strings.HasPrefix(hash, "$2") && !s.isSecondary() {
		if err := s.setPassword(r.Context(), cfg, rev, in.Username, in.Password); err != nil {
			// The login is still valid; the upgrade is retried next time.
			s.log.Warn("password hash upgrade failed", "error", err)
		}
	}
	s.finishLogin(w, r, in.Username)
}

func (s *Server) setPassword(ctx context.Context, cfg *model.Config, rev int64, username, pw string) error {
	next := cfg.Clone()
	i := slices.IndexFunc(next.Auth.Users, func(u model.UserConfig) bool { return u.Username == username })
	if i < 0 {
		return errors.New("no such user")
	}
	next.Auth.Users[i].PasswordHash = model.Secret(hashPassword(pw))
	_, err := s.ctl.Store().Apply(ctx, next, model.ApplyOptions{ExpectedRevision: rev})
	return err
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	delete(s.sessions, who(r).id)
	s.mu.Unlock()
	http.SetCookie(w, &http.Cookie{Name: cookieName, Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: s.secure(r)})
	ok(w, struct{}{})
}

func (s *Server) handlePassword(w http.ResponseWriter, r *http.Request) {
	p := who(r)
	if p.session == nil || p.session.realm != "" {
		fail(w, http.StatusForbidden, "password changes need a local password session")
		return
	}
	var in struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if !decode(w, r, &in) {
		return
	}
	limits := map[string]int{"pw:" + s.clientKey(r): 5}
	if wait := s.reserve(limits); wait > 0 {
		tooMany(w, wait)
		return
	}
	cfg, rev, applied, err := s.ctl.SyncedConfig(r.Context())
	if err != nil {
		s.storeError(w, err)
		return
	}
	if user, _ := s.checkPassword(cfg, p.user, in.Current); user == nil {
		fail(w, http.StatusForbidden, "current password is wrong")
		return
	}
	s.forget(limits)
	if msg := passwordProblem(in.New); msg != "" {
		fail(w, http.StatusBadRequest, msg)
		return
	}
	if s.isSecondary() {
		pair := s.ctl.PairStatus()
		if pair.Peer == nil || !pair.Peer.Reachable {
			failPeerUnreachable(w, "The Primary is unreachable; passwords can only be changed when the Primary is online.")
			return
		}
		if applied <= 0 || pair.Peer.Summary.Revision > applied {
			s.storeError(w, model.ErrRevisionConflict)
			return
		}
		if !s.verifyRevisionUnchanged(w, r, rev, applied) {
			return
		}
		res, err := s.ctl.ForwardAuth(r.Context(), model.AuthUpdate{
			ExpectedRevision: applied,
			Username:         p.user,
			PasswordHash:     hashPassword(in.New),
		})
		if err != nil {
			if errors.Is(err, model.ErrPeerUnreachable) {
				failPeerUnreachable(w, "The Primary is unreachable; passwords can only be changed when the Primary is online.")
				return
			}
			s.storeError(w, err)
			return
		}
		if res.Changed {
			if _, synced := s.waitForReplication(w, r, res.Revision); !synced {
				return
			}
		}
	} else {
		if err := s.setPassword(r.Context(), cfg, rev, p.user, in.New); err != nil {
			s.storeError(w, err)
			return
		}
	}
	// Every other session ends; this one gets a fresh cookie.
	s.mu.Lock()
	for k, v := range s.sessions {
		if v.user == p.user {
			delete(s.sessions, k)
		}
	}
	s.mu.Unlock()
	s.finishLogin(w, r, p.user)
}

type tokenView struct {
	apiToken
	LastUsed *time.Time `json:"last_used,omitempty"`
}

func (s *Server) tokens(ctx context.Context) (map[string]apiToken, error) {
	raw, err := s.ctl.Store().KVList(ctx, tokenBucket)
	if err != nil {
		return nil, err
	}
	out := map[string]apiToken{}
	for k, v := range raw {
		var t apiToken
		if json.Unmarshal(v, &t) == nil {
			out[k] = t
		}
	}
	return out, nil
}

func (s *Server) handleTokenList(w http.ResponseWriter, r *http.Request) {
	all, err := s.tokens(r.Context())
	if err != nil {
		s.storeError(w, err)
		return
	}
	out := []tokenView{}
	s.mu.Lock()
	for _, t := range all {
		v := tokenView{apiToken: t}
		if at, found := s.tokenUsed[t.ID]; found {
			v.LastUsed = &at
		}
		out = append(out, v)
	}
	s.mu.Unlock()
	slices.SortFunc(out, func(a, b tokenView) int { return a.Created.Compare(b.Created) })
	ok(w, out)
}

func (s *Server) handleTokenCreate(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Name  string `json:"name"`
		Scope string `json:"scope"`
	}
	if !decode(w, r, &in) {
		return
	}
	in.Name = strings.TrimSpace(in.Name)
	if in.Name == "" || len(in.Name) > 64 || scopeNames[in.Scope] == 0 {
		fail(w, http.StatusBadRequest, "name (max 64) and scope read, apply or admin are required")
		return
	}
	secret := tokenPrefix + randomString()
	t := apiToken{ID: digest(randomString())[:16], Name: in.Name, Scope: in.Scope, Created: s.opts.Now().UTC()}
	var sid string
	if p := who(r); p.session != nil && p.session.realm != "" {
		t.Owner, t.OwnerRealm, t.OwnerSub = p.user, p.session.realm, p.session.sub
		sid = p.session.sid
	}
	raw, _ := json.Marshal(storedAPIToken{apiToken: t, OwnerSID: sid})
	if err := s.ctl.Store().KVPut(r.Context(), tokenBucket, digest(secret), raw); err != nil {
		s.storeError(w, err)
		return
	}
	reply(w, http.StatusCreated, struct {
		apiToken
		Token string `json:"token"` // shown only here
	}{t, secret})
}

func (s *Server) handleTokenDelete(w http.ResponseWriter, r *http.Request) {
	all, err := s.tokens(r.Context())
	if err != nil {
		s.storeError(w, err)
		return
	}
	for key, t := range all {
		if t.ID != r.PathValue("id") {
			continue
		}
		if err := s.ctl.Store().KVDelete(r.Context(), tokenBucket, key); err != nil {
			s.storeError(w, err)
			return
		}
		s.mu.Lock()
		delete(s.tokenUsed, t.ID)
		s.mu.Unlock()
		ok(w, struct{}{})
		return
	}
	fail(w, http.StatusNotFound, "no such token")
}
