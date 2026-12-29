package upstream

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// Stamp protocol identifiers (https://dnscrypt.info/stamps-specifications).
const (
	StampDNSCrypt      = 0x01
	StampDoH           = 0x02
	StampODoHTarget    = 0x05
	StampDNSCryptRelay = 0x81
	StampODoHRelay     = 0x85
)

// Stamp is a decoded sdns:// stamp.
type Stamp struct {
	Proto        byte
	Props        uint64
	Addr         string // ip:port; empty when the stamp only names a host
	PublicKey    []byte // DNSCrypt provider key
	ProviderName string // DNSCrypt
	Hashes       [][]byte
	Host         string // hostname[:port]
	Path         string
}

var errShortStamp = errors.New("truncated stamp")

type stampReader struct {
	b   []byte
	err error
}

func (r *stampReader) take(n int) []byte {
	if r.err != nil || len(r.b) < n {
		r.err = errShortStamp
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

// lp reads a length-prefixed field.
func (r *stampReader) lp() []byte {
	l := r.take(1)
	if l == nil {
		return nil
	}
	return r.take(int(l[0]))
}

// vlp reads a set of fields; the high length bit means another one follows.
func (r *stampReader) vlp() (out [][]byte) {
	for {
		l := r.take(1)
		if l == nil {
			return nil
		}
		v := r.take(int(l[0] & 0x7f))
		if len(v) > 0 {
			out = append(out, v)
		}
		if l[0]&0x80 == 0 || r.err != nil {
			return out
		}
	}
}

// ParseStamp decodes DNSCrypt, DoH, ODoH target and relay stamps.
func ParseStamp(s string) (Stamp, error) {
	rest, ok := strings.CutPrefix(strings.TrimSpace(s), "sdns://")
	if !ok {
		return Stamp{}, errors.New("stamp does not start with sdns://")
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(rest, "="))
	if err != nil {
		return Stamp{}, fmt.Errorf("stamp encoding: %w", err)
	}
	if len(b) == 0 {
		return Stamp{}, errShortStamp
	}
	st := Stamp{Proto: b[0]}
	r := &stampReader{b: b[1:]}
	if st.Proto != StampDNSCryptRelay {
		if p := r.take(8); p != nil {
			st.Props = binary.LittleEndian.Uint64(p)
		}
	}
	switch st.Proto {
	case StampDNSCrypt:
		st.Addr = string(r.lp())
		st.PublicKey = r.lp()
		st.ProviderName = string(r.lp())
		if r.err == nil && (len(st.PublicKey) != 32 || st.ProviderName == "") {
			return Stamp{}, errors.New("stamp: bad DNSCrypt provider key or name")
		}
	case StampDNSCryptRelay:
		st.Addr = string(r.lp())
	case StampDoH, StampODoHRelay:
		st.Addr = string(r.lp())
		st.Hashes = r.vlp()
		st.Host = string(r.lp())
		st.Path = string(r.lp())
		// Trailing bootstrap addresses are ignored: hosts resolve through
		// admitted routes only.
	case StampODoHTarget:
		st.Host = string(r.lp())
		st.Path = string(r.lp())
	default:
		return Stamp{}, fmt.Errorf("unsupported stamp type 0x%02x", st.Proto)
	}
	if r.err != nil {
		return Stamp{}, r.err
	}
	if st.Addr != "" {
		if st.Addr, err = withPort(st.Addr); err != nil {
			return Stamp{}, err
		}
	}
	switch st.Proto {
	case StampDNSCrypt, StampDNSCryptRelay:
		if st.Addr == "" {
			return Stamp{}, errors.New("stamp: missing address")
		}
	default:
		if st.Host == "" {
			return Stamp{}, errors.New("stamp: missing host")
		}
	}
	return st, nil
}

// ParseHopStamp checks that a configured stamp belongs to its relay or resolver list.
func ParseHopStamp(raw string, relay bool) (Stamp, error) {
	st, err := ParseStamp(raw)
	if err != nil {
		return Stamp{}, err
	}
	if relay != (st.Proto == StampDNSCryptRelay || st.Proto == StampODoHRelay) {
		return Stamp{}, fmt.Errorf("stamp type 0x%02x does not belong here", st.Proto)
	}
	return st, nil
}

// withPort normalises "ip", "ip:port", "[v6]" and "[v6]:port". Only literal
// addresses are accepted: a hostname here would need a lookup.
func withPort(a string) (string, error) {
	if ap, err := netip.ParseAddrPort(a); err == nil {
		return ap.String(), nil
	}
	ip, err := netip.ParseAddr(strings.Trim(a, "[]"))
	if err != nil {
		return "", errors.New("stamp: address is not a literal IP")
	}
	return netip.AddrPortFrom(ip, 443).String(), nil
}

// hostPort splits a stamp host into name and port, defaulting to 443.
func hostPort(h string) (string, uint16) {
	if name, p, err := net.SplitHostPort(h); err == nil {
		if n, err := strconv.ParseUint(p, 10, 16); err == nil {
			return name, uint16(n)
		}
	}
	return strings.Trim(h, "[]"), 443
}
