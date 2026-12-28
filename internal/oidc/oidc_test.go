package oidc_test

import (
	"errors"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"blind-compass/internal/oidc"
	"blind-compass/internal/oidc/oidctest"
)

func TestVerifyOIDCTokenTypesAndSignatures(t *testing.T) {
	p := oidctest.New(t)
	wrong := oidctest.New(t)
	clients := oidc.NewClients(nil)
	t.Cleanup(clients.Close)
	realm := p.Realm(false)
	realm.UsernameClaim, realm.GroupsClaim = "preferred_username", "groups"
	c, err := clients.ForRealm(realm)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	base := func() map[string]any {
		return map[string]any{"iss": p.Issuer, "aud": []string{"other", oidctest.ClientID}, "azp": oidctest.ClientID,
			"nonce": "nonce", "sub": oidctest.Subject, "sid": "sid",
			"preferred_username": "alice", "groups": []string{"admins"}, "iat": now.Unix(), "exp": now.Add(time.Minute).Unix()}
	}
	for _, tc := range []struct {
		name, alg, kid string
		provider       *oidctest.Provider
		change         func(map[string]any)
		valid          bool
	}{
		{"rsa", "RS256", "rsa", p, nil, true},
		{"ecdsa", "ES256", "ec", p, nil, true},
		{"none", "none", "rsa", p, nil, false},
		{"hmac", "HS256", "rsa", p, nil, false},
		{"wrong key", "RS256", "rsa", wrong, nil, false},
		{"wrong key type", "ES256", "rsa", p, nil, false},
		{"wrong nonce", "RS256", "rsa", p, func(m map[string]any) { m["nonce"] = "wrong" }, false},
		{"wrong azp", "RS256", "rsa", p, func(m map[string]any) { m["azp"] = "wrong" }, false},
		{"expired", "RS256", "rsa", p, func(m map[string]any) { m["exp"] = now.Add(-61 * time.Second).Unix() }, false},
		{"not before", "RS256", "rsa", p, func(m map[string]any) { m["nbf"] = now.Add(time.Minute + time.Second).Unix() }, false},
		{"events present", "RS256", "rsa", p, func(m map[string]any) { m["events"] = nil }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claims := base()
			if tc.change != nil {
				tc.change(claims)
			}
			token := tc.provider.Sign(tc.alg, tc.kid, claims)
			id, err := c.VerifyIDToken(t.Context(), token, "nonce", now)
			if tc.valid {
				if err != nil || id.Sub != oidctest.Subject || id.Username != "alice" || len(id.Groups) != 1 || id.SID != "sid" {
					t.Fatalf("identity = %+v, %v", id, err)
				}
			} else if !errors.Is(err, oidc.ErrTokenInvalid) {
				t.Fatalf("invalid ID token accepted or mislabeled: %v", err)
			}
		})
	}
	logout := p.Logout("event-1", oidctest.Subject, "")
	if _, err := c.VerifyIDToken(t.Context(), logout, "nonce", now); !errors.Is(err, oidc.ErrTokenInvalid) {
		t.Fatalf("logout accepted as ID token: %v", err)
	}
	if out, err := c.VerifyLogoutToken(t.Context(), logout, now); err != nil || out.JTI != "event-1" || out.Sub != oidctest.Subject {
		t.Fatalf("logout verification = %+v, %v", out, err)
	}
	claims := base()
	if _, err := c.VerifyLogoutToken(t.Context(), p.Sign("RS256", "rsa", claims), now); !errors.Is(err, oidc.ErrTokenInvalid) {
		t.Fatalf("ID token accepted as logout: %v", err)
	}
	claims["events"] = map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}}
	if _, err := c.VerifyLogoutToken(t.Context(), p.Sign("RS256", "rsa", claims), now); !errors.Is(err, oidc.ErrTokenInvalid) {
		t.Fatalf("logout with nonce accepted: %v", err)
	}
	delete(claims, "nonce")
	claims["iat"] = now.Add(-16 * time.Minute).Unix()
	if _, err := c.VerifyLogoutToken(t.Context(), p.Sign("RS256", "rsa", claims), now); !errors.Is(err, oidc.ErrTokenInvalid) {
		t.Fatalf("old logout token accepted: %v", err)
	}
	for _, kid := range []string{"unknown-1", "unknown-2", "unknown-3"} {
		_, _ = c.VerifyIDToken(t.Context(), p.Sign("RS256", kid, base()), "nonce", now)
	}
	if n := p.JWKSHits.Load(); n != 2 {
		t.Fatalf("JWKS requests for cached and unknown kids = %d, want 2", n)
	}
}

func TestDiscoveryPinsOriginAndCA(t *testing.T) {
	p := oidctest.NewWithHost(t, "example.com")

	// Use the provider's test certificate DNS name with an explicit local-zone resolver.
	resolve := func(host string) []netip.Addr {
		if host != "example.com" {
			t.Errorf("unexpected local DNS lookup for %q", host)
		}
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	}
	clients := oidc.NewClients(resolve)
	t.Cleanup(clients.Close)
	r := p.Realm(false)
	c, err := clients.ForRealm(r)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 12 {
		wg.Go(func() {
			if doc, err := c.Discovery(t.Context()); err != nil || doc.Issuer != p.Issuer {
				t.Errorf("discovery = %+v, %v", doc, err)
			}
		})
	}
	wg.Wait()
	if n := p.DiscoveryHits.Load(); n != 1 {
		t.Fatalf("discovery requests = %d, want 1", n)
	}

	noDNS := oidc.NewClients(nil)
	t.Cleanup(noDNS.Close)
	c, _ = noDNS.ForRealm(r)
	if _, err := c.Discovery(t.Context()); !errors.Is(err, oidc.ErrUnreachable) {
		t.Fatalf("resolved a DNS name without a configured local resolver: %v", err)
	}
	r.Address = p.Address
	c, _ = noDNS.ForRealm(r)
	if _, err := c.Discovery(t.Context()); err != nil {
		t.Fatal(err)
	}

	p.BadEndpoint.Store(true)
	r.ID = "cross-origin"
	c, _ = clients.ForRealm(r)
	for range 2 {
		if _, err := c.Discovery(t.Context()); !errors.Is(err, oidc.ErrDiscovery) {
			t.Fatalf("cross-origin token endpoint accepted: %v", err)
		}
	}
	if n := p.DiscoveryHits.Load(); n != 3 {
		t.Fatalf("discovery requests after cached failure = %d, want 3", n)
	}
	if p.JWKSHits.Load() != 0 {
		t.Fatal("invalid discovery triggered a JWKS request")
	}

	r.ID = "invalid-ca"
	r.CAPEM = strings.Replace(p.CAPEM, "CERTIFICATE", "PRIVATE KEY", 1)
	if _, err := clients.ForRealm(r); !errors.Is(err, oidc.ErrDiscovery) {
		t.Fatalf("invalid CA accepted: %v", err)
	}
}
