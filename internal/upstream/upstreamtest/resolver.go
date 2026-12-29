package upstreamtest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ameshkov/dnscrypt/v2/xsecretbox"
	"github.com/cloudflare/circl/kem/xwing"
	"github.com/miekg/dns"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/nacl/box"
	"golang.org/x/crypto/nacl/secretbox"
)

// Handler answers one DNS query. network is "udp" or "tcp".
type Handler func(network string, q *dns.Msg) *dns.Msg

// StaticHandler simulates a validating resolver with a fixed A record.
func StaticHandler(_ string, q *dns.Msg) *dns.Msg {
	r := new(dns.Msg)
	r.SetReply(q)
	r.RecursionAvailable = true
	if strings.EqualFold(q.Question[0].Name, "dnssec-failed.org.") {
		r.Rcode = dns.RcodeServerFailure
		return r
	}
	r.AuthenticatedData = true
	if q.Question[0].Qtype == dns.TypeA {
		r.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
			A:   net.IPv4(192, 0, 2, 1),
		}}
	}
	return r
}

const pqExt = "PQD\x01\x00\x03\x01\x01\x04\xc0\x04\x60"

// Resolver is a mock DNSCrypt v2 resolver.
type Resolver struct {
	server
	faults
	es           uint16
	providerName string
	handler      Handler
	public       ed25519.PublicKey
	private      ed25519.PrivateKey
	magic        [8]byte
	secret       []byte // X25519 scalar or X-Wing private key
	certKey      []byte // matching public key

	published atomic.Pointer[CertOptions]
	UDP, TCP  atomic.Int64 // encrypted queries per transport
	Certs     atomic.Int64 // certificate requests
}

// CertOptions shapes the certificate the resolver publishes.
type CertOptions struct {
	Serial    uint32
	NotBefore time.Time
	NotAfter  time.Time
	Tamper    bool // break the signature
}

// NewResolver returns a resolver using es-version 1, 2 or 3 (X-Wing).
func NewResolver(es uint16, providerName string, h Handler) (*Resolver, error) {
	if !strings.HasPrefix(providerName, "2.dnscrypt-cert.") {
		providerName = "2.dnscrypt-cert." + providerName
	}
	if h == nil {
		h = StaticHandler
	}
	r := &Resolver{es: es, providerName: providerName, handler: h}
	r.init()
	var err error
	if r.public, r.private, err = ed25519.GenerateKey(rand.Reader); err != nil {
		return nil, err
	}
	rand.Read(r.magic[:])
	switch es {
	case 1, 2:
		r.secret = make([]byte, 32)
		rand.Read(r.secret)
		r.certKey, err = curve25519.X25519(r.secret, curve25519.Basepoint)
	case 3:
		r.secret, r.certKey, err = xwing.GenerateKeyPairPacked(rand.Reader)
	default:
		err = fmt.Errorf("unknown es-version %d", es)
	}
	if err != nil {
		return nil, err
	}
	r.SetCert(CertOptions{Serial: 1, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)})
	return r, nil
}

// SetCert changes the published certificate.
func (r *Resolver) SetCert(o CertOptions) { r.published.Store(&o) }

// Stamp is the resolver's stamp when it is reachable at addr (ip:port).
func (r *Resolver) Stamp(addr string) string { return DNSCryptStamp(addr, r.public, r.providerName) }

// Serve answers datagrams from pc and streams from l; either may be nil.
func (r *Resolver) Serve(pc net.PacketConn, l net.Listener) { r.serve(pc, l, r.handle) }

func (r *Resolver) cert() []byte {
	o := r.published.Load()
	signed := append([]byte(nil), r.certKey...)
	signed = append(signed, r.magic[:]...)
	signed = binary.BigEndian.AppendUint32(signed, o.Serial)
	signed = binary.BigEndian.AppendUint32(signed, uint32(o.NotBefore.Unix()))
	signed = binary.BigEndian.AppendUint32(signed, uint32(o.NotAfter.Unix()))
	if r.es == 3 {
		signed = append(signed, pqExt...)
	}
	c := binary.BigEndian.AppendUint16([]byte("DNSC"), r.es)
	c = append(c, 0, 0)
	sig := ed25519.Sign(r.private, signed)
	if o.Tamper {
		sig[0] ^= 1
	}
	return append(append(c, sig...), signed...)
}

func (r *Resolver) handle(network string, msg []byte) []byte {
	if !bytes.HasPrefix(msg, r.magic[:]) {
		return r.handleCert(network, msg)
	}
	if network == "udp" {
		r.UDP.Add(1)
	} else {
		r.TCP.Add(1)
	}
	f, drop := r.next()
	if drop || !r.sleep(f.Delay) {
		return nil
	}

	rest := msg[8:]
	var key [32]byte
	keyLen := 32
	if r.es == 3 {
		keyLen = xwing.CiphertextSize
	}
	if len(rest) < keyLen+12+xsecretbox.TagSize {
		return nil
	}
	peer, clientNonce, sealed := rest[:keyLen], rest[keyLen:keyLen+12], rest[keyLen+12:]
	switch r.es {
	case 1:
		var pk, sk [32]byte
		copy(pk[:], peer)
		copy(sk[:], r.secret)
		box.Precompute(&key, &pk, &sk)
	case 2:
		var pk, sk [32]byte
		copy(pk[:], peer)
		copy(sk[:], r.secret)
		k, err := xsecretbox.SharedKey(sk, pk)
		if err != nil {
			return nil
		}
		key = k
	case 3:
		ss := xwing.Decapsulate(peer, r.secret)
		c := r.cert()
		info := "DNSCrypt-PQ-v1" + string(c[4:8]) + string(r.certKey) + string(r.magic[:]) + string(c[1296:1320]) + string(peer)
		k, err := hkdf.Key(sha256.New, ss, append([]byte{0, 3}, r.magic[:]...), info, 32)
		if err != nil {
			return nil
		}
		copy(key[:], k)
	}
	var nonce [24]byte
	copy(nonce[:], clientNonce)
	var plain []byte
	if r.es == 1 {
		var ok bool
		if plain, ok = secretbox.Open(nil, sealed, &nonce, &key); !ok {
			return nil
		}
	} else {
		var err error
		if plain, err = xsecretbox.Open(nil, nonce[:], sealed, key[:]); err != nil {
			return nil
		}
	}
	i := bytes.LastIndexByte(plain, 0x80)
	q := new(dns.Msg)
	if i < 0 || q.Unpack(plain[:i]) != nil || len(q.Question) != 1 {
		return nil
	}
	resp := r.handler(network, q)
	if resp == nil {
		return nil
	}

	rand.Read(nonce[12:])
	seal := func(m *dns.Msg) []byte {
		b, err := m.Pack()
		if err != nil {
			return nil
		}
		var p []byte
		if r.es == 3 {
			p = []byte{0, 0} // no resumption ticket
		}
		p = append(append(p, b...), 0x80)
		for len(p)%64 != 0 {
			p = append(p, 0)
		}
		out := append([]byte("r6fnvWj8"), nonce[:]...)
		if r.es == 1 {
			return secretbox.Seal(out, p, &nonce, &key)
		}
		return append(out, xsecretbox.Seal(nil, nonce[:], p, key[:])...)
	}
	out := seal(resp)
	// As real resolvers do: never amplify over UDP.
	if network == "udp" && len(out) > len(msg) {
		tc := new(dns.Msg)
		tc.SetReply(q)
		tc.Truncated = true
		if f.ZeroTruncatedID {
			tc.Id = 0
		}
		out = seal(tc)
	}
	if f.Mangle != nil {
		out = f.Mangle(out)
	}
	return out
}

func (r *Resolver) handleCert(network string, msg []byte) []byte {
	q := new(dns.Msg)
	if q.Unpack(msg) != nil || len(q.Question) != 1 || q.Question[0].Qtype != dns.TypeTXT ||
		!strings.EqualFold(q.Question[0].Name, dns.Fqdn(r.providerName)) {
		return nil
	}
	r.Certs.Add(1)
	resp := new(dns.Msg)
	resp.SetReply(q)
	var txt []string
	for c := r.cert(); len(c) > 0; {
		n := min(len(c), 255)
		var s strings.Builder
		for _, b := range c[:n] {
			fmt.Fprintf(&s, "\\%03d", b)
		}
		txt, c = append(txt, s.String()), c[n:]
	}
	resp.Answer = []dns.RR{&dns.TXT{
		Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
		Txt: txt,
	}}
	if o := q.IsEdns0(); network == "udp" {
		size := dns.MinMsgSize
		if o != nil {
			size = int(o.UDPSize())
		}
		if resp.Len() > size {
			resp.Answer, resp.Truncated = nil, true
		}
	}
	b, err := resp.Pack()
	if err != nil {
		return nil
	}
	return b
}
