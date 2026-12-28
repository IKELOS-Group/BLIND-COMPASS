// Package vpn is the userspace WireGuard egress pool.
package vpn

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"blind-compass/internal/model"
)

const (
	defaultMTU       = 1420
	defaultKeepalive = 25
)

// ParseConf reads a wg-quick .conf with one peer. Name, Operator and
// Jurisdiction are not part of the format; the caller fills them in. The keys
// are returned as plaintext Secrets for the store to seal. Directives that
// blind-compass does not apply (DNS, Table, PostUp, ...) become warnings.
func ParseConf(data []byte) (model.WireGuardProfile, []string, error) {
	var p model.WireGuardProfile
	var warnings []string
	var section string
	peers := 0

	sc := bufio.NewScanner(bytes.NewReader(data))
	for n := 1; sc.Scan(); n++ {
		line, _, _ := strings.Cut(sc.Text(), "#")
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") {
			section = strings.ToLower(line)
			switch section {
			case "[interface]":
			case "[peer]":
				if peers++; peers > 1 {
					return p, nil, errors.New("only one [Peer] is supported")
				}
			default:
				return p, nil, fmt.Errorf("line %d: unknown section", n)
			}
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			// The line is not echoed: it may hold key material.
			return p, nil, fmt.Errorf("line %d: expected key = value", n)
		}
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		var err error
		switch section + strings.ToLower(key) {
		case "[interface]privatekey":
			p.PrivateKey = model.Secret(value)
		case "[interface]address":
			p.Addresses = append(p.Addresses, splitList(value)...)
		case "[interface]mtu":
			p.MTU, err = strconv.Atoi(value)
		case "[peer]publickey":
			p.PublicKey = value
		case "[peer]presharedkey":
			p.PresharedKey = model.Secret(value)
		case "[peer]endpoint":
			p.Endpoint = value
		case "[peer]allowedips":
			p.AllowedIPs = append(p.AllowedIPs, splitList(value)...)
		case "[peer]persistentkeepalive":
			if !strings.EqualFold(value, "off") {
				p.PersistentKeepalive, err = strconv.Atoi(value)
			}
		default:
			if section == "" {
				return p, nil, fmt.Errorf("line %d: setting outside a section", n)
			}
			warnings = append(warnings, fmt.Sprintf("line %d: %s is ignored", n, key))
		}
		if err != nil {
			return p, nil, fmt.Errorf("line %d: %s must be a number", n, key)
		}
	}
	if err := sc.Err(); err != nil {
		return p, nil, fmt.Errorf("read config: %w", err)
	}
	if err := checkKey(string(p.PrivateKey)); err != nil {
		return p, nil, fmt.Errorf("PrivateKey: %w", err)
	}
	if p.PresharedKey != "" {
		if err := checkKey(string(p.PresharedKey)); err != nil {
			return p, nil, fmt.Errorf("PresharedKey: %w", err)
		}
	}
	if err := checkPeer(p); err != nil {
		return p, nil, err
	}
	return p, warnings, nil
}

func splitList(s string) []string {
	var out []string
	for _, v := range strings.Split(s, ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func checkKey(s string) error {
	b, err := base64.StdEncoding.DecodeString(s)
	defer clear(b)
	if err != nil || len(b) != 32 {
		return errors.New("must be a base64 32-byte key")
	}
	return nil
}

// checkPeer validates everything in a profile except its secrets.
func checkPeer(p model.WireGuardProfile) error {
	if _, err := parseEndpoint(p.Endpoint); err != nil {
		return err
	}
	if err := checkKey(p.PublicKey); err != nil {
		return fmt.Errorf("PublicKey: %w", err)
	}
	if _, err := parseAddresses(p.Addresses); err != nil {
		return err
	}
	for _, a := range p.AllowedIPs {
		if _, err := netip.ParsePrefix(a); err != nil {
			return fmt.Errorf("allowed IP %q: not a CIDR prefix", a)
		}
	}
	if p.MTU != 0 && (p.MTU < 576 || p.MTU > 65535) {
		return fmt.Errorf("MTU %d is out of range", p.MTU)
	}
	if p.PersistentKeepalive < 0 || p.PersistentKeepalive > 65535 {
		return errors.New("persistent keepalive is out of range")
	}
	return nil
}

func parseEndpoint(s string) (netip.AddrPort, error) {
	ap, err := netip.ParseAddrPort(s)
	if err != nil || ap.Addr().Zone() != "" || ap.Port() == 0 {
		return netip.AddrPort{}, fmt.Errorf("endpoint %q must be a literal ip:port; hostnames are rejected because resolving them needs plaintext DNS", s)
	}
	return ap, nil
}

func parseAddresses(list []string) ([]netip.Addr, error) {
	if len(list) == 0 {
		return nil, errors.New("at least one tunnel address is required")
	}
	out := make([]netip.Addr, 0, len(list))
	for _, s := range list {
		if pfx, err := netip.ParsePrefix(s); err == nil {
			out = append(out, pfx.Addr())
		} else if a, err := netip.ParseAddr(s); err == nil && a.Zone() == "" {
			out = append(out, a)
		} else {
			return nil, fmt.Errorf("address %q is not an IP or CIDR", s)
		}
	}
	return out, nil
}
