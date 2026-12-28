package model

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

// IsReverseAddressAllowed reports whether addr is in the private, loopback,
// link-local, unique-local, or RFC 6598 CGNAT (Tailscale) ranges permitted for
// both Reverse Resolver endpoints and reverse-queried client addresses.
// Unspecified, multicast, broadcast, and public WAN addresses are rejected.
func IsReverseAddressAllowed(addr netip.Addr) bool {
	addr = addr.WithZone("").Unmap()
	if !addr.IsValid() || addr.IsUnspecified() || addr.IsMulticast() {
		return false
	}
	if addr.Is4() && addr == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return false
	}
	return addr.IsPrivate() || addr.IsLoopback() || addr.IsLinkLocalUnicast() || cgnatPrefix.Contains(addr)
}

// IsReversePrefixAllowed reports whether every address covered by p stays
// within the ranges accepted by IsReverseAddressAllowed.
func IsReversePrefixAllowed(p netip.Prefix) bool {
	if !p.IsValid() {
		return false
	}
	addr := p.Masked().Addr()
	if addr.Zone() != "" || addr.Is4In6() {
		return false
	}
	for _, allowed := range []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("172.16.0.0/12"),
		netip.MustParsePrefix("192.168.0.0/16"),
		netip.MustParsePrefix("127.0.0.0/8"),
		netip.MustParsePrefix("169.254.0.0/16"),
		cgnatPrefix,
		netip.MustParsePrefix("::1/128"),
		netip.MustParsePrefix("fc00::/7"),
		netip.MustParsePrefix("fe80::/10"),
	} {
		if allowed.Addr().BitLen() == addr.BitLen() && allowed.Contains(addr) && p.Bits() >= allowed.Bits() {
			return true
		}
	}
	return false
}

// ParseReverseEndpoint parses a Reverse Resolver endpoint ("ip" or "ip:port",
// defaulting port to 53), rejecting hostnames, IPv6 zones, port 0, and public
// or unspecified addresses.
func ParseReverseEndpoint(raw string) (netip.AddrPort, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.AddrPort{}, errors.New("address is required")
	}
	if strings.Contains(s, "%") {
		return netip.AddrPort{}, errors.New("address must not contain an IPv6 zone")
	}
	// Bare IPv4 or bare unbracketed IPv6 without port -> default port 53.
	if addr, err := netip.ParseAddr(s); err == nil {
		if addr.Is4In6() {
			addr = addr.Unmap()
		}
		if !IsReverseAddressAllowed(addr) {
			return netip.AddrPort{}, fmt.Errorf("address %s must be a private, local, or CGNAT IP literal", addr)
		}
		return netip.AddrPortFrom(addr, 53), nil
	}
	// Bracketed IPv6 without port: "[fd00::1]".
	if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
		addr, err := netip.ParseAddr(s[1 : len(s)-1])
		if err != nil {
			return netip.AddrPort{}, errors.New("address must be an IP literal, not a hostname")
		}
		if addr.Is4In6() {
			addr = addr.Unmap()
		}
		if !IsReverseAddressAllowed(addr) {
			return netip.AddrPort{}, fmt.Errorf("address %s must be a private, local, or CGNAT IP literal", addr)
		}
		return netip.AddrPortFrom(addr, 53), nil
	}
	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		return netip.AddrPort{}, errors.New("address must be an IP literal or ip:port")
	}
	if strings.Contains(host, "%") {
		return netip.AddrPort{}, errors.New("address must not contain an IPv6 zone")
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.AddrPort{}, errors.New("address must be an IP literal, not a hostname")
	}
	if addr.Is4In6() {
		addr = addr.Unmap()
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port == 0 {
		return netip.AddrPort{}, errors.New("port must be between 1 and 65535")
	}
	if !IsReverseAddressAllowed(addr) {
		return netip.AddrPort{}, fmt.Errorf("address %s must be a private, local, or CGNAT IP literal", addr)
	}
	return netip.AddrPortFrom(addr, uint16(port)), nil
}

// ValidClientHostname normalizes raw (lowercased, trailing dot stripped) and
// accepts only strict LDH DNS hostnames (1..253 bytes, labels 1..63 bytes of
// [a-z0-9-], no leading or trailing hyphen) that do not parse as IP literals.
func ValidClientHostname(raw string) (string, bool) {
	s := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
	if len(s) == 0 || len(s) > 253 {
		return "", false
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return "", false
	}
	labels := strings.Split(s, ".")
	allNumericLast := true
	for li, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return "", false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", false
		}
		for i := 0; i < len(label); i++ {
			ch := label[i]
			isDigit := ch >= '0' && ch <= '9'
			isAlpha := ch >= 'a' && ch <= 'z'
			if !isDigit && !isAlpha && ch != '-' {
				return "", false
			}
			if li == len(labels)-1 && !isDigit {
				allNumericLast = false
			}
		}
	}
	if len(labels) > 1 && allNumericLast {
		return "", false
	}
	return s, true
}
