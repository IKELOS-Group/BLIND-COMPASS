// Package oidctest serves a local identity provider for protocol integration tests.
package oidctest

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"blind-compass/internal/model"
)

const (
	ClientID     = "compass +:client"
	ClientSecret = "the +: client secret"
	SCIMToken    = "scim-test-bearer-1234"
	Subject      = "pocket-user-01"
	Group        = "compass-admin"
)

type Identity struct {
	Algorithm       string
	Subject         string
	SessionID       string
	UserName        string
	Groups          []string
	UserInfoSubject string
}

type exchange struct {
	nonce, challenge, redirect string
	identity                   Identity
	used                       bool
}

type Provider struct {
	Issuer        string
	CAPEM         string
	Address       string
	DiscoveryHits atomic.Int32
	JWKSHits      atomic.Int32
	BadEndpoint   atomic.Bool

	t     testing.TB
	rsa   *rsa.PrivateKey
	ec    *ecdsa.PrivateKey
	mu    sync.Mutex
	codes map[string]exchange
}

func New(t testing.TB) *Provider {
	t.Helper()
	return NewWithHost(t, "")
}

func NewWithHost(t testing.TB, host string) *Provider {
	t.Helper()
	r, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p := &Provider{t: t, rsa: r, ec: ec, codes: make(map[string]exchange)}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(p.serve))
	p.Address = srv.Listener.Addr().String()
	if host == "" {
		host = p.Address
	} else {
		_, port, _ := net.SplitHostPort(p.Address)
		host = net.JoinHostPort(host, port)
	}
	p.Issuer = "https://" + host + "/pocket"
	srv.StartTLS()
	t.Cleanup(srv.Close)
	p.CAPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}))
	return p
}

func (p *Provider) Realm(scim bool) model.RealmConfig {
	return model.RealmConfig{
		ID: "pocket", Name: "Pocket ID", Enabled: true, Issuer: p.Issuer, CAPEM: p.CAPEM, ClientID: ClientID,
		ClientSecret: ClientSecret, AllowedGroups: []string{Group}, SCIMEnabled: scim, SCIMToken: SCIMToken,
	}
}

func (p *Provider) Authorize(location string, identity Identity) string {
	p.t.Helper()
	target, err := url.Parse(location)
	if err != nil || strings.SplitN(location, "?", 2)[0] != p.Issuer+"/authorize" {
		p.t.Fatalf("invalid authorization redirect %q: %v", location, err)
	}
	q := target.Query()
	if q.Get("client_id") != ClientID || q.Get("response_type") != "code" ||
		!strings.Contains(q.Get("scope"), "openid") || q.Get("code_challenge_method") != "S256" ||
		len(q.Get("code_challenge")) != 43 || q.Get("nonce") == "" || q.Get("state") == "" ||
		q.Get("redirect_uri") == "" {
		p.t.Fatalf("incomplete authorization request: %v", q)
	}
	if identity.Subject == "" {
		identity.Subject = Subject
	}
	code := rand.Text()
	p.mu.Lock()
	p.codes[code] = exchange{nonce: q.Get("nonce"), challenge: q.Get("code_challenge"),
		redirect: q.Get("redirect_uri"), identity: identity}
	p.mu.Unlock()
	return q.Get("redirect_uri") + "?" + (url.Values{"state": {q.Get("state")}, "code": {code}}).Encode()
}

func base64URL(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func (p *Provider) Sign(alg, kid string, claims map[string]any) string {
	p.t.Helper()
	h, _ := json.Marshal(map[string]string{"alg": alg, "kid": kid})
	b, _ := json.Marshal(claims)
	input := base64URL(h) + "." + base64URL(b)
	sum := sha256.Sum256([]byte(input))
	var sig []byte
	var err error
	switch alg {
	case "RS256":
		sig, err = rsa.SignPKCS1v15(rand.Reader, p.rsa, crypto.SHA256, sum[:])
	case "ES256":
		var r, s *big.Int
		r, s, err = ecdsa.Sign(rand.Reader, p.ec, sum[:])
		if err == nil {
			sig = make([]byte, 64)
			r.FillBytes(sig[:32])
			s.FillBytes(sig[32:])
		}
	default:
		sig = sum[:]
	}
	if err != nil {
		p.t.Error(err)
	}
	return input + "." + base64URL(sig)
}

func (p *Provider) Logout(jti, sub, sid string) string {
	return p.Sign("RS256", "rsa", map[string]any{
		"iss": p.Issuer, "aud": ClientID, "iat": time.Now().Unix(), "sub": sub, "sid": sid, "jti": jti,
		"events": map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}},
	})
}

func (p *Provider) serve(w http.ResponseWriter, r *http.Request) {
	send := func(v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	switch r.URL.Path {
	case "/pocket/.well-known/openid-configuration":
		p.DiscoveryHits.Add(1)
		token := p.Issuer + "/token"
		if p.BadEndpoint.Load() {
			token = "https://somewhere.invalid/token"
		}
		send(map[string]any{
			"issuer": p.Issuer, "authorization_endpoint": p.Issuer + "/authorize", "token_endpoint": token,
			"jwks_uri": p.Issuer + "/jwks", "userinfo_endpoint": p.Issuer + "/userinfo", "backchannel_logout_supported": true,
		})
	case "/pocket/jwks":
		p.JWKSHits.Add(1)
		send(map[string]any{"keys": []map[string]string{
			{"kid": "rsa", "kty": "RSA", "alg": "RS256", "use": "sig",
				"n": base64URL(p.rsa.N.Bytes()), "e": base64URL(big.NewInt(int64(p.rsa.E)).Bytes())},
			{"kid": "ec", "kty": "EC", "alg": "ES256", "use": "sig", "crv": "P-256",
				"x": base64URL(p.ec.X.FillBytes(make([]byte, 32))), "y": base64URL(p.ec.Y.FillBytes(make([]byte, 32)))},
		}})
	case "/pocket/token":
		if r.Method != http.MethodPost || r.ParseForm() != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		id, secret, ok := r.BasicAuth()
		if r.Form.Get("client_id") != ClientID || r.Form.Get("grant_type") != "authorization_code" ||
			ok && (id != url.QueryEscape(ClientID) || secret != url.QueryEscape(ClientSecret)) {
			http.Error(w, "invalid client", http.StatusBadRequest)
			return
		}
		code := r.Form.Get("code")
		p.mu.Lock()
		x, found := p.codes[code]
		sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		if !found || x.used || x.challenge != base64URL(sum[:]) || x.redirect != r.Form.Get("redirect_uri") {
			p.mu.Unlock()
			http.Error(w, "invalid PKCE proof", http.StatusBadRequest)
			return
		}
		x.used = true
		p.codes[code] = x
		p.mu.Unlock()
		alg, kid := x.identity.Algorithm, "rsa"
		if alg == "" {
			alg = "RS256"
		} else if alg == "ES256" {
			kid = "ec"
		}
		claims := map[string]any{
			"iss": p.Issuer, "aud": ClientID, "iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix(),
			"nonce": x.nonce, "sub": x.identity.Subject, "sid": x.identity.SessionID,
			"preferred_username": x.identity.UserName,
		}
		if x.identity.Groups != nil {
			claims["groups"] = x.identity.Groups
		}
		send(map[string]string{"id_token": p.Sign(alg, kid, claims), "access_token": code})
	case "/pocket/userinfo":
		p.mu.Lock()
		x, found := p.codes[strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")]
		p.mu.Unlock()
		if !found || !x.used {
			http.Error(w, "invalid token", http.StatusUnauthorized)
			return
		}
		sub := x.identity.UserInfoSubject
		if sub == "" {
			sub = x.identity.Subject
		}
		send(map[string]any{"sub": sub, "preferred_username": "pocket-profile", "groups": []string{Group}})
	default:
		http.NotFound(w, r)
	}
}
