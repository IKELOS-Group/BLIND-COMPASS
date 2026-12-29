package upstream

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"

	"github.com/cloudflare/circl/hpke"
	"github.com/miekg/dns"

	"blind-compass/internal/model"
)

const (
	odohContentType = "application/oblivious-dns-message"
	dohContentType  = "application/dns-message"
	odohQuery       = 1
	odohResponse    = 2
	odohPadBlock    = 128
	odohVersion     = 1

	odohKEMX25519 = hpke.KEM_X25519_HKDF_SHA256
	odohKEMP256   = hpke.KEM_P256_HKDF_SHA256
	odohKDF       = hpke.KDF_HKDF_SHA256
	odohAES128    = hpke.AEAD_AES128GCM
	odohAES256    = hpke.AEAD_AES256GCM
	odohChaCha20  = hpke.AEAD_ChaCha20Poly1305
)

var errODoHDecrypt = errors.New("ODoH response authentication failed")

// odohConfig is a target's HPKE key from its ObliviousDoHConfigs.
type odohConfig struct {
	suite hpke.Suite
	kdf   hpke.KDF
	aead  hpke.AEAD
	key   []byte
	keyID []byte
}

// parseODoHConfigs validates the whole list and returns the first supported config.
func parseODoHConfigs(b []byte) (*odohConfig, error) {
	r := &fieldReader{b: b}
	all := &fieldReader{b: r.field()}
	if r.bad || len(r.b) != 0 || len(all.b) == 0 {
		return nil, errors.New("malformed ObliviousDoHConfigs")
	}
	var selected *odohConfig
	for len(all.b) > 0 {
		version := all.u16()
		contents := all.field()
		if all.bad || len(contents) == 0 {
			return nil, errors.New("malformed ObliviousDoHConfig")
		}
		if version != odohVersion {
			continue
		}
		c := &fieldReader{b: contents}
		kem, kdf, aead := hpke.KEM(c.u16()), hpke.KDF(c.u16()), hpke.AEAD(c.u16())
		pk := c.field()
		if c.bad || len(c.b) != 0 || len(pk) == 0 {
			return nil, errors.New("malformed ODoH v1 HPKE config")
		}
		if kem.IsValid() {
			if _, err := kem.Scheme().UnmarshalBinaryPublicKey(pk); err != nil {
				return nil, fmt.Errorf("malformed ODoH v1 HPKE public key: %w", err)
			}
		}
		if selected != nil || (kem != odohKEMX25519 && kem != odohKEMP256) || kdf != odohKDF ||
			(aead != odohAES128 && aead != odohAES256 && aead != odohChaCha20) {
			continue
		}
		selected = &odohConfig{
			suite: hpke.NewSuite(kem, kdf, aead),
			kdf:   kdf,
			aead:  aead,
			key:   pk,
			keyID: kdf.Expand(kdf.Extract(contents, nil), []byte("odoh key id"), uint(kdf.ExtractSize())),
		}
	}
	if selected == nil {
		return nil, errors.New("no supported ODoH v1 HPKE config")
	}
	return selected, nil
}

// fieldReader reads the u16 and u16-length-prefixed fields of RFC 9230.
type fieldReader struct {
	b   []byte
	bad bool
}

func (r *fieldReader) take(n int) []byte {
	if r.bad || len(r.b) < n {
		r.bad = true
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

func (r *fieldReader) u16() uint16 {
	v := r.take(2)
	if v == nil {
		return 0
	}
	return binary.BigEndian.Uint16(v)
}

func (r *fieldReader) field() []byte { return r.take(int(r.u16())) }

func appendField(b, v []byte) []byte {
	return append(binary.BigEndian.AppendUint16(b, uint16(len(v))), v...)
}

// seal encrypts a query and returns the function that opens its response.
func (c *odohConfig) seal(query []byte) ([]byte, func([]byte) ([]byte, error), error) {
	kem, _, _ := c.suite.Params()
	pk, err := kem.Scheme().UnmarshalBinaryPublicKey(c.key)
	if err != nil {
		return nil, nil, fmt.Errorf("target key: %w", err)
	}
	sender, err := c.suite.NewSender(pk, []byte("odoh query"))
	if err != nil {
		return nil, nil, err
	}
	enc, sealer, err := sender.Setup(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	padding := (odohPadBlock - len(query)%odohPadBlock) % odohPadBlock
	plain := appendField(appendField(nil, query), make([]byte, padding))
	ct, err := sealer.Seal(plain, appendField([]byte{odohQuery}, c.keyID))
	if err != nil {
		return nil, nil, err
	}
	msg := appendField(appendField([]byte{odohQuery}, c.keyID), append(enc, ct...))

	open := func(b []byte) ([]byte, error) {
		r := &fieldReader{b: b}
		typ := r.take(1)
		nonce := r.field()
		sealed := r.field()
		if r.bad || len(r.b) != 0 || typ[0] != odohResponse ||
			len(nonce) < int(max(c.aead.KeySize(), c.aead.NonceSize())) {
			return nil, errors.New("malformed ODoH response")
		}
		secret := sealer.Export([]byte("odoh response"), c.aead.KeySize())
		prk := c.kdf.Extract(secret, appendField(slices.Clone(plain), nonce))
		a, err := c.aead.New(c.kdf.Expand(prk, []byte("odoh key"), c.aead.KeySize()))
		if err != nil {
			return nil, err
		}
		out, err := a.Open(nil, c.kdf.Expand(prk, []byte("odoh nonce"), c.aead.NonceSize()), sealed,
			appendField([]byte{odohResponse}, nonce))
		if err != nil {
			return nil, errODoHDecrypt
		}
		p := &fieldReader{b: out}
		answer := p.field()
		padding := p.field()
		if p.bad || len(p.b) != 0 {
			return nil, errors.New("malformed ODoH plaintext")
		}
		for _, b := range padding {
			if b != 0 {
				return nil, errors.New("malformed ODoH response padding")
			}
		}
		return answer, nil
	}
	return msg, open, nil
}

// httpsHop is an HTTPS server reached at a known address over the tunnel.
type httpsHop struct {
	host   string // TLS name and Host header
	port   uint16
	addrs  []netip.Addr
	path   string
	hashes [][]byte // SHA-256 of a TBS certificate that must be in the chain
}

// httpStatus is a non-200 answer.
type httpStatus int

func (s httpStatus) Error() string { return fmt.Sprintf("https: status %d", int(s)) }

// post runs one POST and insists on a reply of the same content type.
func (h httpsHop) post(ctx context.Context, d model.TunnelDialer, roots *x509.CertPool, rawQuery, contentType string, body []byte) ([]byte, error) {
	return h.do(ctx, d, roots, http.MethodPost, rawQuery, contentType, body)
}

// get fetches a small document.
func (h httpsHop) get(ctx context.Context, d model.TunnelDialer, roots *x509.CertPool) ([]byte, error) {
	return h.do(ctx, d, roots, http.MethodGet, "", "", nil)
}

// transport dials only the stamp address through the supplied tunnel.
func (h httpsHop) transport(d model.TunnelDialer, roots *x509.CertPool) *http.Transport {
	cfg := &tls.Config{ServerName: h.host, RootCAs: roots, MinVersion: tls.VersionTLS13}
	if len(h.hashes) > 0 {
		cfg.VerifyConnection = func(cs tls.ConnectionState) error {
			for _, chain := range cs.VerifiedChains {
				for _, c := range chain {
					sum := sha256.Sum256(c.RawTBSCertificate)
					if slices.ContainsFunc(h.hashes, func(x []byte) bool { return bytes.Equal(x, sum[:]) }) {
						return nil
					}
				}
			}
			return errors.New("no certificate matches the stamp pins")
		}
	}
	return &http.Transport{
		Proxy:             nil, // a proxy would leave the tunnel
		ForceAttemptHTTP2: true,
		TLSClientConfig:   cfg,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return d.DialContext(ctx, "tcp", netip.AddrPortFrom(h.addrs[0], h.port).String())
		},
	}
}

func (h httpsHop) authority() string {
	return net.JoinHostPort(h.host, fmt.Sprint(h.port))
}

// do keeps target key fetches and plain DoH requests on one-off transports.
func (h httpsHop) do(ctx context.Context, d model.TunnelDialer, roots *x509.CertPool, method, rawQuery, contentType string, body []byte) ([]byte, error) {
	tr := h.transport(d, roots)
	tr.DisableKeepAlives = true
	defer tr.CloseIdleConnections()
	return h.request(ctx, tr, method, rawQuery, contentType, body)
}

type httpsIOError struct{ err error }

func (e httpsIOError) Error() string { return "https: " + e.err.Error() }
func (e httpsIOError) Unwrap() error { return e.err }

func (h httpsHop) request(ctx context.Context, tr http.RoundTripper, method, rawQuery, contentType string, body []byte) ([]byte, error) {
	u := url.URL{
		Scheme:   "https",
		Host:     h.authority(),
		Path:     h.path,
		RawQuery: rawQuery,
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
		req.Header.Set("Accept", contentType)
	}
	req.Header.Set("User-Agent", "") // nothing identifying
	// RoundTrip does not follow redirects, which could point anywhere.
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return nil, httpsIOError{err}
	}
	defer resp.Body.Close()
	const limit = maxDNSPacket + 1024
	out, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if len(out) > limit {
		return nil, errors.New("https: response too large")
	}
	if err != nil {
		return nil, httpsIOError{err}
	}
	if resp.StatusCode != http.StatusOK {
		return nil, httpStatus(resp.StatusCode)
	}
	if contentType != "" && resp.Header.Get("Content-Type") != contentType {
		return nil, errors.New("https: unexpected content type")
	}
	return out, nil
}

func unpackReply(q *dns.Msg, b []byte) (*dns.Msg, error) {
	r := new(dns.Msg)
	if err := r.Unpack(b); err != nil {
		return nil, fmt.Errorf("unpack response: %w", err)
	}
	if err := checkReply(q, r); err != nil {
		return nil, err
	}
	if r.Truncated {
		return nil, errors.New("response truncated")
	}
	return r, nil
}

func exchangeODoH(ctx context.Context, relay *relayClient, target Stamp, c *odohConfig, q *dns.Msg) (*dns.Msg, error) {
	msg, err := q.Pack()
	if err != nil {
		return nil, fmt.Errorf("pack query: %w", err)
	}
	body, open, err := c.seal(msg)
	if err != nil {
		return nil, err
	}
	params := url.Values{"targethost": {target.Host}, "targetpath": {target.Path}}
	b, err := relay.post(ctx, params.Encode(), body)
	if err != nil {
		return nil, err
	}
	plain, err := open(b)
	if err != nil {
		return nil, err
	}
	return unpackReply(q, plain)
}

// exchangeDoH is the 2-hop only plain DoH exchange.
func exchangeDoH(ctx context.Context, d model.TunnelDialer, roots *x509.CertPool, resolver httpsHop, q *dns.Msg) (*dns.Msg, error) {
	padded := q.Copy()
	if opt := padded.IsEdns0(); opt != nil {
		n := padded.Len() + 4 // option header
		opt.Option = append(opt.Option, &dns.EDNS0_PADDING{Padding: make([]byte, (odohPadBlock-n%odohPadBlock)%odohPadBlock)})
	}
	msg, err := padded.Pack()
	if err != nil {
		return nil, fmt.Errorf("pack query: %w", err)
	}
	b, err := resolver.post(ctx, d, roots, "", dohContentType, msg)
	if err != nil {
		return nil, err
	}
	return unpackReply(q, b)
}
