// Package oidc implements OIDC against an explicitly configured issuer.
package oidc

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"blind-compass/internal/model"
)

var (
	ErrUnreachable  = errors.New("identity provider unreachable")
	ErrDiscovery    = errors.New("invalid identity provider discovery")
	ErrJWKS         = errors.New("invalid identity provider keys")
	ErrExchange     = errors.New("identity provider rejected token exchange")
	ErrTokenInvalid = errors.New("invalid identity token")
)

const (
	cacheTTL           = 15 * time.Minute
	failureTTL         = 15 * time.Second
	unknownKeyInterval = 30 * time.Second
	maxResponse        = 1 << 20
)

type Discovery struct {
	Issuer                     string `json:"issuer"`
	AuthorizationEndpoint      string `json:"authorization_endpoint"`
	TokenEndpoint              string `json:"token_endpoint"`
	JWKSURI                    string `json:"jwks_uri"`
	UserinfoEndpoint           string `json:"userinfo_endpoint"`
	BackchannelLogoutSupported bool   `json:"backchannel_logout_supported"`
}

type Clients struct {
	resolveLocal func(host string) []netip.Addr
	mu           sync.Mutex
	cache        map[[32]byte]*Client
}

func NewClients(resolveLocal func(host string) []netip.Addr) *Clients {
	return &Clients{resolveLocal: resolveLocal, cache: make(map[[32]byte]*Client)}
}

type Client struct {
	realm model.RealmConfig
	http  *http.Client
	used  time.Time // accessed under Clients.mu

	mu          sync.Mutex
	doc         Discovery
	docErr      error
	docUntil    time.Time
	keys        []jwk
	keysErr     error
	keysUntil   time.Time
	lastUnknown time.Time
}

func (cs *Clients) ForRealm(r model.RealmConfig) (*Client, error) {
	data, _ := json.Marshal(r)
	fingerprint := sha256.Sum256(data)
	cs.mu.Lock()
	defer cs.mu.Unlock()
	now := time.Now()
	if c := cs.cache[fingerprint]; c != nil {
		c.used = now
		return c, nil
	}
	c, err := newClient(r, cs.resolveLocal)
	if err != nil {
		return nil, err
	}
	if len(cs.cache) >= 128 {
		var oldest [32]byte
		t := now
		for key, other := range cs.cache {
			if !other.used.After(t) {
				oldest, t = key, other.used
			}
		}
		cs.cache[oldest].http.CloseIdleConnections()
		delete(cs.cache, oldest)
	}
	c.used = now
	cs.cache[fingerprint] = c
	return c, nil
}

func (cs *Clients) Close() {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	for _, c := range cs.cache {
		c.http.CloseIdleConnections()
	}
	clear(cs.cache)
}

func newClient(r model.RealmConfig, resolveLocal func(string) []netip.Addr) (*Client, error) {
	if !model.ValidAssistantURL(r.Issuer) {
		return nil, ErrDiscovery
	}
	issuer, _ := url.Parse(r.Issuer)
	var roots *x509.CertPool
	if r.CAPEM != "" {
		roots = x509.NewCertPool()
		if strings.Contains(r.CAPEM, "PRIVATE KEY") || !roots.AppendCertsFromPEM([]byte(r.CAPEM)) {
			return nil, ErrDiscovery
		}
	}
	override, port, hasPort, valid := model.ParseAssistantAddress(r.Address)
	if r.Address != "" && (!valid || issuer.Scheme == "http" && !override.IsLoopback()) {
		return nil, ErrDiscovery
	}
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	transport := &http.Transport{
		Proxy:               nil,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots},
		TLSHandshakeTimeout: 4 * time.Second,
		IdleConnTimeout:     time.Minute,
		MaxIdleConnsPerHost: 4,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			host, dialPort, err := net.SplitHostPort(address)
			if err != nil || host != issuer.Hostname() || dialPort != effectivePort(issuer) {
				return nil, ErrDiscovery
			}
			var targets []netip.Addr
			switch {
			case override.IsValid():
				targets = []netip.Addr{override}
				if hasPort {
					dialPort = strconv.Itoa(int(port))
				}
			default:
				if ip, err := netip.ParseAddr(host); err == nil {
					targets = []netip.Addr{ip}
				} else if resolveLocal != nil {
					targets = resolveLocal(host)
				}
			}
			for _, target := range targets {
				target = target.Unmap()
				if !target.IsValid() || target.Zone() != "" || issuer.Scheme == "http" && !target.IsLoopback() {
					continue
				}
				conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(target.String(), dialPort))
				if err == nil {
					return conn, nil
				}
			}
			return nil, ErrUnreachable
		},
	}
	return &Client{realm: r, http: &http.Client{
		Transport: transport, Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func effectivePort(u *url.URL) string {
	if p := u.Port(); p != "" {
		return p
	}
	if u.Scheme == "https" {
		return "443"
	}
	return "80"
}

func sameOrigin(raw string, issuer *url.URL) bool {
	u, err := url.Parse(raw)
	return err == nil && u.User == nil && u.Opaque == "" && !strings.Contains(raw, "#") &&
		u.Scheme == issuer.Scheme && u.Hostname() == issuer.Hostname() &&
		!strings.HasSuffix(u.Host, ":") && effectivePort(u) == effectivePort(issuer)
}

func (c *Client) discover(ctx context.Context) (Discovery, error) {
	if time.Now().Before(c.docUntil) {
		return c.doc, c.docErr
	}
	doc, err := c.fetchDiscovery(ctx)
	if err != nil && ctx.Err() != nil {
		return doc, err
	}
	if err == nil && doc.JWKSURI != c.doc.JWKSURI {
		c.keys, c.keysErr, c.keysUntil = nil, nil, time.Time{}
	}
	c.doc, c.docErr = doc, err
	ttl := cacheTTL
	if err != nil {
		ttl = failureTTL
	}
	c.docUntil = time.Now().Add(ttl)
	return doc, err
}

func (c *Client) Discovery(ctx context.Context) (Discovery, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.discover(ctx)
}

func (c *Client) fetchDiscovery(ctx context.Context) (Discovery, error) {
	issuer, _ := url.Parse(c.realm.Issuer)
	target := strings.TrimRight(c.realm.Issuer, "/") + "/.well-known/openid-configuration"
	var doc Discovery
	if err := c.request(ctx, target, nil, "", "", "", &doc, ErrDiscovery); err != nil {
		return Discovery{}, err
	}
	if doc.Issuer != c.realm.Issuer || !sameOrigin(doc.AuthorizationEndpoint, issuer) ||
		!sameOrigin(doc.TokenEndpoint, issuer) || !sameOrigin(doc.JWKSURI, issuer) ||
		doc.UserinfoEndpoint != "" && !sameOrigin(doc.UserinfoEndpoint, issuer) {
		return Discovery{}, ErrDiscovery
	}
	return doc, nil
}

func (c *Client) request(ctx context.Context, target string, form url.Values, clientID, secret, bearer string, dst any, invalid error) error {
	method := http.MethodGet
	var body io.Reader
	if form != nil {
		method, body = http.MethodPost, strings.NewReader(form.Encode())
	}
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		return invalid
	}
	req.Header.Set("Accept", "application/json")
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if secret != "" {
		req.SetBasicAuth(url.QueryEscape(clientID), url.QueryEscape(secret))
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return ErrUnreachable
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode >= http.StatusInternalServerError {
			return ErrUnreachable
		}
		return invalid
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return ErrUnreachable
	}
	if len(data) > maxResponse || json.Unmarshal(data, dst) != nil {
		return invalid
	}
	return nil
}

type Tokens struct {
	IDToken     string `json:"id_token"`
	AccessToken string `json:"access_token"`
}

func (c *Client) Exchange(ctx context.Context, code, redirect, verifier, secret string) (Tokens, error) {
	doc, err := c.Discovery(ctx)
	if err != nil {
		return Tokens{}, err
	}
	form := url.Values{
		"grant_type": {"authorization_code"}, "client_id": {c.realm.ClientID},
		"code": {code}, "redirect_uri": {redirect}, "code_verifier": {verifier},
	}
	var tokens Tokens
	if err := c.request(ctx, doc.TokenEndpoint, form, c.realm.ClientID, secret, "", &tokens, ErrExchange); err != nil {
		return Tokens{}, err
	}
	return tokens, nil
}

func (c *Client) UserInfo(ctx context.Context, accessToken, sub string) (Identity, error) {
	doc, err := c.Discovery(ctx)
	if err != nil {
		return Identity{}, err
	}
	var claims claimsMap
	if doc.UserinfoEndpoint == "" || accessToken == "" {
		return Identity{}, ErrTokenInvalid
	}
	if err := c.request(ctx, doc.UserinfoEndpoint, nil, "", "", accessToken, &claims, ErrTokenInvalid); err != nil {
		return Identity{}, err
	}
	if claims.text("sub") != sub || sub == "" {
		return Identity{}, ErrTokenInvalid
	}
	return c.identity(claims), nil
}

func (c *Client) Keys(ctx context.Context) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	doc, err := c.discover(ctx)
	if err != nil {
		return 0, err
	}
	keys, err := c.jwks(ctx, doc, false)
	return len(keys), err
}

func (c *Client) jwks(ctx context.Context, doc Discovery, refresh bool) ([]jwk, error) {
	if !refresh && time.Now().Before(c.keysUntil) {
		return c.keys, c.keysErr
	}
	var set struct {
		Keys []jwk `json:"keys"`
	}
	err := c.request(ctx, doc.JWKSURI, nil, "", "", "", &set, ErrJWKS)
	if err != nil && ctx.Err() != nil {
		return nil, err
	}
	if err == nil {
		for i := range set.Keys {
			set.Keys[i].parse()
		}
		set.Keys = retainSigningKeys(set.Keys)
		if len(set.Keys) == 0 {
			err = ErrJWKS
		}
	}
	if err == nil {
		c.keys, c.keysErr, c.keysUntil = set.Keys, nil, time.Now().Add(cacheTTL)
	} else if !refresh || !time.Now().Before(c.keysUntil) {
		c.keys, c.keysErr, c.keysUntil = nil, err, time.Now().Add(failureTTL)
	}
	return set.Keys, err
}
