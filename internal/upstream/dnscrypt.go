package upstream

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/ameshkov/dnscrypt/v2/xsecretbox"
	"github.com/cloudflare/circl/kem/xwing"
	"github.com/miekg/dns"
	"golang.org/x/crypto/nacl/box"
	"golang.org/x/crypto/nacl/secretbox"

	"blind-compass/internal/model"
)

const (
	esXSalsa20  = 1
	esXChaCha20 = 2
	esXWing     = 3

	certLen   = 124
	pqCertLen = 1320
	// A resolver truncates rather than answer with more than it was sent.
	minUDPQuery  = 512
	maxDNSPacket = 65535

	// Relays drop, and resolvers truncate over UDP, a reply larger than the
	// query, so queries are padded to the largest answer we want back: the
	// advertised 1232 bytes over UDP (1328 once padded and sealed, 1344 being
	// what still fits a 1420 byte tunnel behind a relay header over IPv6). Over
	// a relayed stream they are padded to 4096, the most the protocol allows,
	// which carries answers up to roughly 4 kB.
	udpQuery        = 1344
	relayedTCPQuery = 4096
	// ipUDPHeaders is what IPv6 and UDP take of the tunnel MTU.
	ipUDPHeaders  = 48
	certUDPQuery  = 1252 // with the relay header; fits any tunnel MTU
	certTCPQuery  = 3200
	anonHeaderLen = 28

	classicOverhead = 8 + 32 + 12 + xsecretbox.TagSize
	pqOverhead      = 8 + xwing.CiphertextSize + 12 + xsecretbox.TagSize
)

// Test-only overrides for query padding sizes; zero uses the defaults above.
var (
	testUDPQuery        int
	testRelayedTCPQuery int
)

var (
	certMagic     = []byte("DNSC")
	resolverMagic = []byte("r6fnvWj8")
	// anonMagic starts an Anonymized DNSCrypt packet addressed to a relay.
	anonMagic = []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0}
	// pqExtensions pins the only X-Wing profile: HKDF-SHA256, XChaCha20-Poly1305.
	pqExtensions = []byte{'P', 'Q', 'D', 1, 0, esXWing, 1, 1, 0x04, 0xc0, 0x04, 0x60}
)

type cert struct {
	es          uint16
	serial      uint32
	notBefore   time.Time
	notAfter    time.Time
	clientMagic [8]byte
	publicKey   []byte
	raw         []byte
}

func parseCert(b []byte, providerKey ed25519.PublicKey, now time.Time) (*cert, error) {
	if len(b) < certLen || !bytes.Equal(b[:4], certMagic) {
		return nil, errors.New("not a DNSCrypt certificate")
	}
	c := &cert{es: binary.BigEndian.Uint16(b[4:]), raw: b}
	pkEnd := 104
	switch c.es {
	case esXSalsa20, esXChaCha20:
	case esXWing:
		pkEnd = 72 + xwing.PublicKeySize
		if len(b) < pqCertLen || !bytes.Equal(b[1308:1320], pqExtensions) {
			return nil, errors.New("unsupported post-quantum certificate profile")
		}
	default:
		return nil, fmt.Errorf("unsupported es-version %d", c.es)
	}
	if !ed25519.Verify(providerKey, b[72:], b[8:72]) {
		return nil, errors.New("certificate signature invalid")
	}
	c.publicKey = b[72:pkEnd]
	copy(c.clientMagic[:], b[pkEnd:])
	c.serial = binary.BigEndian.Uint32(b[pkEnd+8:])
	c.notBefore = time.Unix(int64(binary.BigEndian.Uint32(b[pkEnd+12:])), 0)
	c.notAfter = time.Unix(int64(binary.BigEndian.Uint32(b[pkEnd+16:])), 0)
	if now.Before(c.notBefore) || !now.Before(c.notAfter) {
		return nil, errors.New("certificate not currently valid")
	}
	return c, nil
}

// refreshAt is when a freshly fetched certificate should be fetched again.
func (c *cert) refreshAt(now time.Time) time.Time {
	early := c.notAfter.Add(-min(time.Hour, c.notAfter.Sub(c.notBefore)/4))
	if t := now.Add(time.Hour); t.Before(early) {
		return t
	}
	return early
}

// txtBytes undoes the presentation escaping miekg/dns applies to TXT strings.
func txtBytes(ss []string) []byte {
	var out []byte
	for _, s := range ss {
		for i := 0; i < len(s); i++ {
			c := s[i]
			if c == '\\' && i+1 < len(s) {
				i++
				c = s[i]
				if i+2 < len(s) && isDigit(s[i]) && isDigit(s[i+1]) && isDigit(s[i+2]) {
					c = (s[i]-'0')*100 + (s[i+1]-'0')*10 + (s[i+2] - '0')
					i += 2
				} else if c == 't' {
					c = '\t'
				} else if c == 'r' {
					c = '\r'
				} else if c == 'n' {
					c = '\n'
				}
			}
			out = append(out, c)
		}
	}
	return out
}

func isDigit(b byte) bool { return b >= '0' && b <= '9' }

// path is how packets reach a DNSCrypt resolver: through a relay, or in 2-hop
// mode straight to it. It is fixed per route so no code path can drop the relay.
type path struct {
	dial   string // where the socket goes
	header []byte // relay header, nil without a relay
}

func newPath(relay *server, resolver *server) (path, error) {
	if relay == nil {
		return path{dial: resolver.stamp.Addr}, nil
	}
	ap, err := netip.ParseAddrPort(resolver.stamp.Addr)
	if err != nil {
		return path{}, err
	}
	ip := ap.Addr().As16()
	h := append(bytes.Clone(anonMagic), ip[:]...)
	return path{dial: relay.stamp.Addr, header: binary.BigEndian.AppendUint16(h, ap.Port())}, nil
}

// roundTrip sends one packet and reads one reply on a socket of its own, and
// closes it on return or cancellation.
func (p path) roundTrip(ctx context.Context, d model.TunnelDialer, network string, packet []byte) ([]byte, error) {
	conn, err := d.DialContext(ctx, network, p.dial)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", network, err)
	}
	defer conn.Close()
	// Only the context ends a read. A socket deadline of its own could fire
	// before ctx.Err is set, blaming the route for the caller's timeout.
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	msg := append(bytes.Clone(p.header), packet...)
	if network == "tcp" {
		return exchangeStream(conn, msg)
	}
	if _, err := conn.Write(msg); err != nil {
		return nil, fmt.Errorf("write: %w", err)
	}
	buf := make([]byte, maxDNSPacket)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, fmt.Errorf("read: %w", err)
	}
	return buf[:n], nil
}

func exchangeStream(conn net.Conn, msg []byte) ([]byte, error) {
	if len(msg) > maxDNSPacket {
		return nil, errors.New("query too large")
	}
	if _, err := conn.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(msg))), msg...)); err != nil {
		return nil, fmt.Errorf("write: %w", err)
	}
	var l [2]byte
	if _, err := io.ReadFull(conn, l[:]); err != nil {
		return nil, fmt.Errorf("read: %w", err)
	}
	buf := make([]byte, binary.BigEndian.Uint16(l[:]))
	if _, err := io.ReadFull(conn, buf); err != nil {
		return nil, fmt.Errorf("read: %w", err)
	}
	return buf, nil
}

// checkReply rejects anything that is not an answer to q.
func checkReply(q, r *dns.Msg) error {
	if !r.Response || r.Id != q.Id {
		return errors.New("response ID mismatch")
	}
	// A truncated or error reply may omit the question.
	if len(r.Question) == 0 && (r.Truncated || r.Rcode != dns.RcodeSuccess) {
		return nil
	}
	if len(r.Question) != 1 || !strings.EqualFold(r.Question[0].Name, q.Question[0].Name) ||
		r.Question[0].Qtype != q.Question[0].Qtype || r.Question[0].Qclass != q.Question[0].Qclass {
		return errors.New("response question mismatch")
	}
	return nil
}

// fetchCert asks for the provider's certificates over the route's own path. A
// nil error means the result is signed by the stamp's key and valid now.
func fetchCert(ctx context.Context, d model.TunnelDialer, p path, st Stamp) (*cert, error) {
	networks := []string{"udp", "tcp"}
	if p.header != nil {
		// A post-quantum certificate does not fit a relayed datagram, and the
		// relay drops it without a word.
		networks = []string{"tcp", "udp"}
	}
	r, err := certResponse(ctx, d, p, st, networks...)
	if err != nil {
		return nil, fmt.Errorf("fetch certificate: %w", err)
	}
	c, err := selectCert(r, st.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("fetch certificate: %w", err)
	}
	return c, nil
}

// certResponse sends the plaintext certificate query the protocol requires,
// trying the next network if one fails or its answer is truncated.
func certResponse(ctx context.Context, d model.TunnelDialer, p path, st Stamp, networks ...string) (*dns.Msg, error) {
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(st.ProviderName), dns.TypeTXT)
	q.Id = randomID()
	// Room for a post-quantum certificate.
	q.SetEdns0(4096, false)
	var errs []error
	for i, network := range networks {
		packet, err := packCertQuery(q, p.header != nil, network)
		if err != nil {
			return nil, err
		}
		c, cancel := ctx, context.CancelFunc(func() {})
		if dl, ok := ctx.Deadline(); ok && i < len(networks)-1 {
			// Leave the next network half the time.
			c, cancel = context.WithTimeout(ctx, time.Until(dl)/2)
		}
		b, err := p.roundTrip(c, d, network, packet)
		cancel()
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", network, err))
			continue
		}
		// A truncated datagram may not parse.
		if network == "udp" && len(b) > 2 && b[2]&0x02 != 0 {
			errs = append(errs, errors.New("udp: response truncated"))
			continue
		}
		r := new(dns.Msg)
		if err := r.Unpack(b); err != nil {
			return nil, err
		}
		return r, checkReply(q, r)
	}
	return nil, errors.Join(errs...)
}

// packCertQuery pads a relayed certificate query with an EDNS0 padding option.
func packCertQuery(q *dns.Msg, relayed bool, network string) ([]byte, error) {
	if !relayed {
		return q.Pack()
	}
	size := certUDPQuery - anonHeaderLen
	if network == "tcp" {
		size = certTCPQuery
	}
	padded := q.Copy()
	opt := padded.IsEdns0()
	opt.Option = append(opt.Option, &dns.EDNS0_PADDING{Padding: make([]byte, max(0, size-q.Len()-4))})
	return padded.Pack()
}

// selectCert picks the valid certificate with the highest serial, then the
// highest es-version.
func selectCert(r *dns.Msg, providerKey ed25519.PublicKey) (*cert, error) {
	var best *cert
	lastErr := errors.New("no certificate in response")
	for _, rr := range r.Answer {
		txt, ok := rr.(*dns.TXT)
		if !ok {
			continue
		}
		c, err := parseCert(txtBytes(txt.Txt), providerKey, time.Now())
		if err != nil {
			lastErr = err
			continue
		}
		if best == nil || c.serial > best.serial || (c.serial == best.serial && c.es > best.es) {
			best = c
		}
	}
	if best == nil {
		return nil, lastErr
	}
	return best, nil
}

// pad applies ISO/IEC 7816-4 padding to a multiple of 64 bytes.
func pad(b []byte, minLen int) []byte {
	n := max(len(b)+1, minLen)
	n = (n + 63) / 64 * 64
	out := make([]byte, n)
	copy(out, b)
	out[len(b)] = 0x80
	return out
}

func unpad(b []byte) ([]byte, error) {
	i := bytes.LastIndexByte(b, 0x80)
	if i < 0 || len(bytes.Trim(b[i+1:], "\x00")) != 0 {
		return nil, errors.New("invalid padding")
	}
	return b[:i], nil
}

// sealedQuery is one encrypted query and what is needed to open its answer.
type sealedQuery struct {
	packet []byte
	es     uint16
	key    [32]byte
	nonce  [12]byte
}

// sealQuery uses a fresh ephemeral key (or KEM encapsulation) every time so a
// resolver cannot link two queries.
func sealQuery(c *cert, msg []byte, network string, relayed bool, mtu int) (*sealedQuery, error) {
	s := &sealedQuery{es: c.es}
	rand.Read(s.nonce[:])
	var nonce [24]byte
	copy(nonce[:], s.nonce[:])

	overhead := classicOverhead
	// The KEM ciphertext already makes a post-quantum query large.
	minLen := minUDPQuery
	if c.es == esXWing {
		overhead, minLen = pqOverhead, 64
	}
	if network == "tcp" {
		var r [1]byte
		rand.Read(r[:])
		minLen = len(msg) + 1 + int(r[0])
	}
	s.packet = append(s.packet, c.clientMagic[:]...)
	switch c.es {
	case esXWing:
		ss, ct, err := xwing.Encapsulate(c.publicKey, nil)
		if err != nil {
			return nil, fmt.Errorf("encapsulate: %w", err)
		}
		info := "DNSCrypt-PQ-v1" + string(c.raw[4:8]) + string(c.publicKey) + string(c.clientMagic[:]) +
			string(c.raw[1296:1320]) + string(ct)
		key, err := hkdf.Key(sha256.New, ss, append([]byte{0, esXWing}, c.clientMagic[:]...), info, 32)
		if err != nil {
			return nil, err
		}
		copy(s.key[:], key)
		s.packet = append(s.packet, ct...)
	default:
		sk, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		var secret, peer [32]byte
		copy(secret[:], sk.Bytes())
		copy(peer[:], c.publicKey)
		if c.es == esXChaCha20 {
			if s.key, err = xsecretbox.SharedKey(secret, peer); err != nil {
				return nil, fmt.Errorf("key agreement: %w", err)
			}
		} else {
			box.Precompute(&s.key, &peer, &secret)
		}
		s.packet = append(s.packet, sk.PublicKey().Bytes()...)
	}
	s.packet = append(s.packet, s.nonce[:]...)
	plain := pad(msg, minLen)
	size := 0
	switch {
	case network == "udp":
		size = udpQuery
		if testUDPQuery > 0 {
			size = testUDPQuery
		}
		if mtu > 0 {
			size = min(size, mtu-ipUDPHeaders-anonHeaderLen)
		}
	case relayed:
		size = relayedTCPQuery
		if testRelayedTCPQuery > 0 {
			size = testRelayedTCPQuery
		}
	}
	if len(plain) < size-overhead {
		// Exactly that size, not rounded to a block.
		plain = append(plain, make([]byte, size-overhead-len(plain))...)
	}
	if c.es == esXSalsa20 {
		s.packet = secretbox.Seal(s.packet, plain, &nonce, &s.key)
	} else {
		s.packet = append(s.packet, xsecretbox.Seal(nil, nonce[:], plain, s.key[:])...)
	}
	return s, nil
}

func (s *sealedQuery) open(b []byte) ([]byte, error) {
	if len(b) < len(resolverMagic)+24+xsecretbox.TagSize || !bytes.Equal(b[:8], resolverMagic) {
		return nil, errors.New("response magic mismatch")
	}
	var nonce [24]byte
	copy(nonce[:], b[8:32])
	if !bytes.Equal(nonce[:12], s.nonce[:]) {
		return nil, errors.New("response nonce mismatch")
	}
	var plain []byte
	if s.es == esXSalsa20 {
		var ok bool
		if plain, ok = secretbox.Open(nil, b[32:], &nonce, &s.key); !ok {
			return nil, errors.New("response authentication failed")
		}
	} else {
		var err error
		if plain, err = xsecretbox.Open(nil, nonce[:], b[32:], s.key[:]); err != nil {
			return nil, fmt.Errorf("response: %w", err)
		}
	}
	if s.es == esXWing {
		// A control block (resumption ticket) precedes the answer. Tickets
		// are deliberately unused: they would let the resolver link queries.
		if len(plain) < 2 || len(plain) < 2+int(binary.BigEndian.Uint16(plain)) {
			return nil, errors.New("response control block truncated")
		}
		plain = plain[2+int(binary.BigEndian.Uint16(plain)):]
	}
	return unpad(plain)
}

// exchangeDNSCrypt sends q over each network in turn, on the same path, while
// the answer is truncated: UDP first, then the tunnel's TCP.
func exchangeDNSCrypt(ctx context.Context, d model.TunnelDialer, p path, c *cert, q *dns.Msg, networks ...string) (*dns.Msg, error) {
	msg, err := q.Pack()
	if err != nil {
		return nil, fmt.Errorf("pack query: %w", err)
	}
	for i, network := range networks {
		s, err := sealQuery(c, msg, network, p.header != nil, d.Info().MTU)
		if err != nil {
			return nil, err
		}
		b, err := p.roundTrip(ctx, d, network, s.packet)
		if err != nil {
			return nil, err
		}
		plain, err := s.open(b)
		if err != nil {
			return nil, err
		}
		r := new(dns.Msg)
		if err := r.Unpack(plain); err != nil {
			return nil, fmt.Errorf("unpack response: %w", err)
		}
		// Some resolvers zero the ID of a truncated UDP reply. The box already
		// authenticates it and its nonce ties it to this query, and nothing is
		// taken from it: it only sends us on to TCP.
		if r.Truncated && network == "udp" && i < len(networks)-1 {
			continue
		}
		if err := checkReply(q, r); err != nil {
			return nil, err
		}
		if !r.Truncated {
			return r, nil
		}
	}
	return nil, errors.New("response truncated")
}

func randomID() uint16 {
	var b [2]byte
	rand.Read(b[:])
	return binary.BigEndian.Uint16(b[:])
}
