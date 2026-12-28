package oidc

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	_ "crypto/sha256"
	_ "crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"slices"
	"strings"
	"time"
)

const (
	MaxTokenSize = 16 << 10
	logoutEvent  = "http://schemas.openid.net/event/backchannel-logout"
)

type jwk struct {
	Kid    string `json:"kid"`
	Kty    string `json:"kty"`
	Use    string `json:"use"`
	Alg    string `json:"alg"`
	N      string `json:"n"`
	E      string `json:"e"`
	Crv    string `json:"crv"`
	X      string `json:"x"`
	Y      string `json:"y"`
	public crypto.PublicKey
}

func (k *jwk) parse() {
	if k.Use != "" && k.Use != "sig" {
		return
	}
	decode := base64.RawURLEncoding.Strict().DecodeString
	switch k.Kty {
	case "RSA":
		n, nerr := decode(k.N)
		e, eerr := decode(k.E)
		modulus, exponent := new(big.Int).SetBytes(n), new(big.Int).SetBytes(e)
		if nerr == nil && eerr == nil && modulus.BitLen() >= 2048 &&
			exponent.BitLen() <= 31 && exponent.Int64() >= 3 && exponent.Bit(0) == 1 {
			k.public = &rsa.PublicKey{N: modulus, E: int(exponent.Int64())}
		}
	case "EC":
		var curve elliptic.Curve
		switch k.Crv {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		case "P-521":
			curve = elliptic.P521()
		default:
			return
		}
		size := (curve.Params().BitSize + 7) / 8
		xb, xerr := decode(k.X)
		yb, yerr := decode(k.Y)
		x, y := new(big.Int).SetBytes(xb), new(big.Int).SetBytes(yb)
		if xerr == nil && yerr == nil && len(xb) == size && len(yb) == size && curve.IsOnCurve(x, y) {
			k.public = &ecdsa.PublicKey{Curve: curve, X: x, Y: y}
		}
	case "OKP":
		x, err := decode(k.X)
		if k.Crv == "Ed25519" && err == nil && len(x) == ed25519.PublicKeySize {
			k.public = ed25519.PublicKey(x)
		}
	}
}

func retainSigningKeys(keys []jwk) []jwk {
	return slices.DeleteFunc(keys, func(k jwk) bool {
		return k.public == nil || k.Alg != "" && !signatureAlgorithms[k.Alg].accepts(k.public)
	})
}

type signatureAlgorithm struct {
	hash      crypto.Hash
	keyType   string
	curveBits int
	pss       bool
}

var signatureAlgorithms = map[string]signatureAlgorithm{
	"RS256": {hash: crypto.SHA256, keyType: "RSA"},
	"RS384": {hash: crypto.SHA384, keyType: "RSA"},
	"RS512": {hash: crypto.SHA512, keyType: "RSA"},
	"PS256": {hash: crypto.SHA256, keyType: "RSA", pss: true},
	"PS384": {hash: crypto.SHA384, keyType: "RSA", pss: true},
	"PS512": {hash: crypto.SHA512, keyType: "RSA", pss: true},
	"ES256": {hash: crypto.SHA256, keyType: "EC", curveBits: 256},
	"ES384": {hash: crypto.SHA384, keyType: "EC", curveBits: 384},
	"ES512": {hash: crypto.SHA512, keyType: "EC", curveBits: 521},
	"EdDSA": {keyType: "OKP"},
}

func (alg signatureAlgorithm) accepts(public crypto.PublicKey) bool {
	switch key := public.(type) {
	case *rsa.PublicKey:
		return alg.keyType == "RSA"
	case *ecdsa.PublicKey:
		return alg.keyType == "EC" && key.Curve.Params().BitSize == alg.curveBits
	case ed25519.PublicKey:
		return alg.keyType == "OKP"
	default:
		return false
	}
}

func (alg signatureAlgorithm) verify(public crypto.PublicKey, input, sig []byte) bool {
	if alg.keyType == "OKP" {
		return ed25519.Verify(public.(ed25519.PublicKey), input, sig)
	}
	hash := alg.hash.New()
	_, _ = hash.Write(input)
	digest := hash.Sum(nil)
	switch key := public.(type) {
	case *rsa.PublicKey:
		if alg.pss {
			return rsa.VerifyPSS(key, alg.hash, digest, sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) == nil
		}
		return rsa.VerifyPKCS1v15(key, alg.hash, digest, sig) == nil
	case *ecdsa.PublicKey:
		size := (alg.curveBits + 7) / 8
		return len(sig) == 2*size && ecdsa.Verify(key, digest, new(big.Int).SetBytes(sig[:size]), new(big.Int).SetBytes(sig[size:]))
	default:
		return false
	}
}

type claimsMap map[string]json.RawMessage

func (m claimsMap) text(name string) string {
	var s string
	_ = json.Unmarshal(m[name], &s)
	return s
}

func (m claimsMap) strings(name string) []string {
	var s []string
	if json.Unmarshal(m[name], &s) != nil {
		return nil
	}
	return s
}

func (m claimsMap) numericDate(name string) (float64, bool) {
	var n *float64
	if json.Unmarshal(m[name], &n) != nil || n == nil {
		return 0, false
	}
	return *n, true
}

func (c *Client) verifiedClaims(ctx context.Context, raw string) (claimsMap, error) {
	if len(raw) > MaxTokenSize {
		return nil, ErrTokenInvalid
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return nil, ErrTokenInvalid
	}
	decode := base64.RawURLEncoding.Strict().DecodeString
	headerBytes, hErr := decode(parts[0])
	payload, pErr := decode(parts[1])
	sig, sErr := decode(parts[2])
	if hErr != nil || pErr != nil || sErr != nil || len(sig) == 0 {
		return nil, ErrTokenInvalid
	}
	var header struct {
		Alg  string   `json:"alg"`
		Kid  string   `json:"kid"`
		Crit []string `json:"crit"`
	}
	var claims claimsMap
	if json.Unmarshal(headerBytes, &header) != nil || len(header.Crit) != 0 ||
		json.Unmarshal(payload, &claims) != nil || claims == nil {
		return nil, ErrTokenInvalid
	}
	alg, ok := signatureAlgorithms[header.Alg]
	if !ok {
		return nil, ErrTokenInvalid
	}

	c.mu.Lock()
	doc, err := c.discover(ctx)
	if err != nil {
		c.mu.Unlock()
		return nil, err
	}
	keys, err := c.jwks(ctx, doc, false)
	if err != nil {
		c.mu.Unlock()
		return nil, err
	}
	if header.Kid != "" && !slices.ContainsFunc(keys, func(key jwk) bool { return key.Kid == header.Kid }) &&
		time.Since(c.lastUnknown) >= unknownKeyInterval {
		c.lastUnknown = time.Now()
		if fresh, err := c.jwks(ctx, doc, true); err == nil {
			keys = fresh
		}
	}
	c.mu.Unlock()
	input := []byte(parts[0] + "." + parts[1])
	for _, key := range keys {
		if (header.Kid == "" || key.Kid == header.Kid) && (key.Alg == "" || key.Alg == header.Alg) &&
			alg.accepts(key.public) && alg.verify(key.public, input, sig) {
			return claims, nil
		}
	}
	return nil, ErrTokenInvalid
}

func (c *Client) audience(claims claimsMap) (int, bool) {
	if aud := claims.text("aud"); aud != "" {
		return 1, aud == c.realm.ClientID
	}
	auds := claims.strings("aud")
	return len(auds), slices.Contains(auds, c.realm.ClientID)
}

type Identity struct {
	Sub      string
	SID      string
	Username string
	Groups   []string
}

func (c *Client) identity(claims claimsMap) Identity {
	return Identity{
		Sub: claims.text("sub"), SID: claims.text("sid"),
		Username: firstClaim(claims, c.realm.UsernameClaim, "email"),
		Groups:   claims.strings(c.realm.GroupsClaim),
	}
}

func firstClaim(claims claimsMap, names ...string) string {
	for _, name := range names {
		if value := claims.text(name); value != "" {
			return value
		}
	}
	return ""
}

func (c *Client) VerifyIDToken(ctx context.Context, token, nonce string, now time.Time) (Identity, error) {
	claims, err := c.verifiedClaims(ctx, token)
	if err != nil {
		return Identity{}, err
	}
	n := float64(now.UnixNano()) / 1e9
	count, aud := c.audience(claims)
	iat, hasIAT := claims.numericDate("iat")
	exp, hasExp := claims.numericDate("exp")
	nbf, hasNBF := claims.numericDate("nbf")
	id := c.identity(claims)
	if claims["events"] != nil || claims.text("iss") != c.realm.Issuer || !aud ||
		count > 1 && claims["azp"] != nil && claims.text("azp") != c.realm.ClientID ||
		!hasIAT || iat > n+60 || !hasExp || exp <= n-60 ||
		claims["nbf"] != nil && (!hasNBF || nbf > n+60) || id.Sub == "" ||
		nonce == "" || subtle.ConstantTimeCompare([]byte(claims.text("nonce")), []byte(nonce)) != 1 {
		return Identity{}, ErrTokenInvalid
	}
	if id.Username == "" {
		id.Username = id.Sub
	}
	return id, nil
}

type Logout struct {
	Sub string
	SID string
	JTI string
}

func (c *Client) VerifyLogoutToken(ctx context.Context, token string, now time.Time) (Logout, error) {
	claims, err := c.verifiedClaims(ctx, token)
	if err != nil {
		return Logout{}, err
	}
	var events map[string]json.RawMessage
	var event map[string]json.RawMessage
	if json.Unmarshal(claims["events"], &events) != nil ||
		json.Unmarshal(events[logoutEvent], &event) != nil || event == nil {
		return Logout{}, ErrTokenInvalid
	}
	n := float64(now.UnixNano()) / 1e9
	_, aud := c.audience(claims)
	iat, hasIAT := claims.numericDate("iat")
	exp, hasExp := claims.numericDate("exp")
	logout := Logout{Sub: claims.text("sub"), SID: claims.text("sid"), JTI: claims.text("jti")}
	if claims["nonce"] != nil || claims.text("iss") != c.realm.Issuer || !aud ||
		!hasIAT || iat > n+60 || iat < n-15*60 || claims["exp"] != nil && (!hasExp || exp <= n-60) ||
		logout.Sub == "" && logout.SID == "" {
		return Logout{}, ErrTokenInvalid
	}
	return logout, nil
}
