package upstreamtest

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/cloudflare/circl/hpke"
	"github.com/miekg/dns"
)

const odohType = "application/oblivious-dns-message"

// CA is a throwaway certificate authority.
type CA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

// NewCA creates an authority valid for a day.
func NewCA() (*CA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "upstreamtest CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	return &CA{cert, key}, err
}

// Pool trusts this authority only.
func (c *CA) Pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(c.cert)
	return p
}

// ServerConfig returns a TLS config with a certificate for the given names.
func (c *CA) ServerConfig(hosts ...string) (*tls.Config, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tpl.IPAddresses = append(tpl.IPAddresses, ip)
		} else {
			tpl.DNSNames = append(tpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, c.cert, &key.PublicKey, c.key)
	if err != nil {
		return nil, err
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}, nil
}

var odohSuite = hpke.NewSuite(hpke.KEM_X25519_HKDF_SHA256, hpke.KDF_HKDF_SHA256, hpke.AEAD_AES128GCM)

func field(b, v []byte) []byte {
	return append(binary.BigEndian.AppendUint16(b, uint16(len(v))), v...)
}

func readField(b []byte) (v, rest []byte, ok bool) {
	if len(b) < 2 || len(b)-2 < int(binary.BigEndian.Uint16(b)) {
		return nil, nil, false
	}
	n := 2 + int(binary.BigEndian.Uint16(b))
	return b[2:n], b[n:], true
}

// ODoHTarget is a mock ODoH target (RFC 9230).
type ODoHTarget struct {
	handler        Handler
	key            atomic.Pointer[odohKeyPair]
	Queries        atomic.Int64
	Fetches        atomic.Int64 // requests for the key document
	Mismatch       atomic.Bool  // answer 401 as after a key rotation
	CorruptNext    atomic.Bool  // damage the next otherwise valid encrypted response
	NonzeroPadding atomic.Bool  // send authenticated nonzero response padding
}

type odohKeyPair struct {
	config []byte // ObliviousDoHConfigContents
	secret []byte
}

// NewODoHTarget creates a target with a fresh key.
func NewODoHTarget(h Handler) (*ODoHTarget, error) {
	if h == nil {
		h = StaticHandler
	}
	t := &ODoHTarget{handler: h}
	return t, t.Rotate()
}

// Rotate replaces the key; queries sealed with the old one get 401.
func (t *ODoHTarget) Rotate() error {
	pk, sk, err := hpke.KEM_X25519_HKDF_SHA256.Scheme().GenerateKeyPair()
	if err != nil {
		return err
	}
	pkb, err := pk.MarshalBinary()
	if err != nil {
		return err
	}
	skb, err := sk.MarshalBinary()
	if err != nil {
		return err
	}
	config := []byte{0, 0x20, 0, 0x01, 0, 0x01}
	t.key.Store(&odohKeyPair{config: field(config, pkb), secret: skb})
	return nil
}

// Configs is the target's ObliviousDoHConfigs.
func (t *ODoHTarget) Configs() []byte { return field(nil, field([]byte{0, 1}, t.key.Load().config)) }

// ServeHTTP serves the key document and answers oblivious queries.
func (t *ODoHTarget) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if req.Method == http.MethodGet && req.URL.Path == "/.well-known/odohconfigs" {
		t.Fetches.Add(1)
		w.Write(t.Configs())
		return
	}
	key := t.key.Load()
	body, err := io.ReadAll(io.LimitReader(req.Body, 70000))
	if err != nil || req.Method != http.MethodPost || req.Header.Get("Content-Type") != odohType || len(body) < 1 || body[0] != 1 {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	keyID, rest, ok1 := readField(body[1:])
	sealed, _, ok2 := readField(rest)
	if !ok1 || !ok2 || len(sealed) < 32 || t.Mismatch.Load() {
		http.Error(w, "key mismatch", http.StatusUnauthorized)
		return
	}
	kdf, aead := hpke.KDF_HKDF_SHA256, hpke.AEAD_AES128GCM
	wantID := kdf.Expand(kdf.Extract(key.config, nil), []byte("odoh key id"), uint(kdf.ExtractSize()))
	sk, err := hpke.KEM_X25519_HKDF_SHA256.Scheme().UnmarshalBinaryPrivateKey(key.secret)
	if err != nil || !bytes.Equal(keyID, wantID) {
		http.Error(w, "key mismatch", http.StatusUnauthorized)
		return
	}
	receiver, err := odohSuite.NewReceiver(sk, []byte("odoh query"))
	if err != nil {
		http.Error(w, "setup", http.StatusInternalServerError)
		return
	}
	opener, err := receiver.Setup(sealed[:32])
	if err != nil {
		http.Error(w, "setup", http.StatusBadRequest)
		return
	}
	plain, err := opener.Open(sealed[32:], field([]byte{1}, keyID))
	if err != nil {
		http.Error(w, "open", http.StatusBadRequest)
		return
	}
	query, _, ok := readField(plain)
	q := new(dns.Msg)
	if !ok || q.Unpack(query) != nil {
		http.Error(w, "query", http.StatusBadRequest)
		return
	}
	t.Queries.Add(1)
	answer, err := t.handler("https", q).Pack()
	if err != nil {
		http.Error(w, "answer", http.StatusInternalServerError)
		return
	}
	nonce := make([]byte, 16)
	rand.Read(nonce)
	secret := opener.Export([]byte("odoh response"), aead.KeySize())
	prk := kdf.Extract(secret, field(bytes.Clone(plain), nonce))
	a, err := aead.New(kdf.Expand(prk, []byte("odoh key"), aead.KeySize()))
	if err != nil {
		http.Error(w, "aead", http.StatusInternalServerError)
		return
	}
	var padding []byte
	if t.NonzeroPadding.Load() {
		padding = []byte{0, 1, 0}
	}
	ct := a.Seal(nil, kdf.Expand(prk, []byte("odoh nonce"), aead.NonceSize()),
		field(field(nil, answer), padding), field([]byte{2}, nonce))
	if t.CorruptNext.Swap(false) {
		ct[len(ct)-1] ^= 1
	}
	w.Header().Set("Content-Type", odohType)
	w.Write(field(field([]byte{2}, nonce), ct))
}

// ODoHRelay is a mock ODoH relay that forwards with the supplied client.
type ODoHRelay struct {
	Client  *http.Client
	Queries atomic.Int64
}

// ServeHTTP forwards a query to https://targethost/targetpath.
func (r *ODoHRelay) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	host, path := req.URL.Query().Get("targethost"), req.URL.Query().Get("targetpath")
	if req.Method != http.MethodPost || host == "" || path == "" {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	r.Queries.Add(1)
	out, err := http.NewRequestWithContext(req.Context(), http.MethodPost, "https://"+host+path, req.Body)
	if err != nil {
		http.Error(w, "bad target", http.StatusBadRequest)
		return
	}
	out.Header.Set("Content-Type", req.Header.Get("Content-Type"))
	resp, err := r.Client.Do(out)
	if err != nil {
		http.Error(w, "target unreachable", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	w.Header().Set("Content-Type", resp.Header.Get("Content-Type"))
	w.WriteHeader(resp.StatusCode)
	io.Copy(w, resp.Body)
}
