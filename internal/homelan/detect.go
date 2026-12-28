// Package homelan selects the address and TLS identity for the local console.
package homelan

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"syscall"

	"blind-compass/internal/model"
)

type InterfaceCandidate struct {
	Name                       string
	Up, Loopback, PointToPoint bool
	Prefixes                   []netip.Prefix
}

func HostInterfaces() ([]InterfaceCandidate, error) {
	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make([]InterfaceCandidate, 0, len(interfaces))
	for _, iface := range interfaces {
		candidate := InterfaceCandidate{
			Name: iface.Name, Up: iface.Flags&net.FlagUp != 0,
			Loopback:     iface.Flags&net.FlagLoopback != 0,
			PointToPoint: iface.Flags&net.FlagPointToPoint != 0,
		}
		addrs, err := iface.Addrs()
		if err != nil {
			return nil, fmt.Errorf("read addresses for %s: %w", iface.Name, err)
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok {
				continue
			}
			ip, ok := netip.AddrFromSlice(ipNet.IP)
			if !ok {
				continue
			}
			ones, bits := ipNet.Mask.Size()
			if ipNet.IP.To4() != nil {
				ip = ip.Unmap()
				if bits == 128 {
					ones -= 96
				}
			}
			if prefix := netip.PrefixFrom(ip, ones); bits != 0 && prefix.IsValid() {
				candidate.Prefixes = append(candidate.Prefixes, prefix)
			}
		}
		out = append(out, candidate)
	}
	return out, nil
}

type Selection struct {
	IP        netip.Addr
	Subnet    netip.Prefix
	Interface string
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

func Resolve(spec string, candidates []InterfaceCandidate) (Selection, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return Selection{}, errors.New("--home-lan requires auto or a LAN IPv4 address")
	}
	auto := strings.EqualFold(spec, "auto")
	var requested netip.Addr
	if !auto {
		addr, err := netip.ParseAddr(spec)
		if err != nil || !addr.Is4() || strings.Contains(spec, ":") || !(addr.IsPrivate() || cgnat.Contains(addr)) {
			return Selection{}, fmt.Errorf("--home-lan=%q requires a private or CGNAT IPv4 address", spec)
		}
		requested = addr
	}
	matches := make(map[netip.Addr]Selection)
	for _, iface := range candidates {
		if auto && !autoEligible(iface) {
			continue
		}
		for _, prefix := range iface.Prefixes {
			ip := prefix.Addr()
			if !prefix.IsValid() || !(auto && ip.Is4() && ip.IsPrivate() || !auto && ip == requested) {
				continue
			}
			// Prefer an actual network over a host route, then use stable tie-breakers.
			prev, found := matches[ip]
			if !found || betterPrefix(iface.Name, prefix, prev) {
				matches[ip] = Selection{IP: ip, Subnet: prefix, Interface: iface.Name}
			}
		}
	}
	if !auto {
		selection := matches[requested]
		selection.IP = requested
		return withSubnet(selection), nil
	}
	switch len(matches) {
	case 0:
		return Selection{}, errors.New("no private LAN IPv4 interface was found. Set --home-lan=<LAN IPv4> explicitly")
	case 1:
		for _, selection := range matches {
			return withSubnet(selection), nil
		}
	}
	names := make([]string, 0, len(matches))
	for _, match := range matches {
		names = append(names, fmt.Sprintf("%s (%s)", match.IP, match.Interface))
	}
	slices.Sort(names)
	return Selection{}, fmt.Errorf("multiple private LAN IPv4 addresses were found (%s). Set --home-lan=<LAN IPv4> explicitly", strings.Join(names, ", "))
}

func betterPrefix(name string, prefix netip.Prefix, prev Selection) bool {
	if (prefix.Bits() == 32) != (prev.Subnet.Bits() == 32) {
		return prefix.Bits() != 32
	}
	if name != prev.Interface {
		return name < prev.Interface
	}
	return prefix.Bits() > prev.Subnet.Bits()
}

func withSubnet(s Selection) Selection {
	if !s.Subnet.IsValid() || s.Subnet.Bits() == 32 {
		s.Subnet = netip.PrefixFrom(s.IP, 24)
	}
	s.Subnet = s.Subnet.Masked()
	return s
}

func autoEligible(iface InterfaceCandidate) bool {
	if !iface.Up || iface.Loopback || iface.PointToPoint || iface.Name == "lo" {
		return false
	}
	for _, prefix := range []string{"docker", "br-", "veth", "virbr", "podman", "cni", "flannel", "cali", "tun", "tap", "wg", "tailscale", "utun", "zt", "lxc"} {
		if strings.HasPrefix(iface.Name, prefix) {
			return false
		}
	}
	return true
}

func ProbeDNS53(ip netip.Addr) model.PreflightCheck {
	check := model.PreflightCheck{ID: "port53", Title: "DNS port 53 availability"}
	if !ip.Is4() {
		check.Status = "warn"
		check.Summary = "A LAN IPv4 address is required to check DNS port 53."
		return check
	}
	addr := netip.AddrPortFrom(ip, 53).String()
	tcp, tcpErr := net.Listen("tcp4", addr)
	if tcpErr == nil {
		tcp.Close()
	}
	udp, udpErr := net.ListenPacket("udp4", addr)
	if udpErr == nil {
		udp.Close()
	}
	err := errors.Join(tcpErr, udpErr)
	switch {
	case err == nil:
		check.Status = "ok"
		check.Summary = fmt.Sprintf("TCP and UDP %s:53 are available.", ip)
	case errors.Is(err, syscall.EADDRINUSE):
		check.Status = "warn"
		check.Summary = "Another service, such as systemd-resolved, is listening on DNS port 53."
		check.Resolution = "Identify the listener with ss -tulnp 'sport = :53'. Configure the stub to listen only on 127.0.0.53 or choose another LAN IP."
	case errors.Is(err, syscall.EACCES), errors.Is(err, syscall.EPERM):
		check.Status = "warn"
		check.Summary = "The current process lacks permission to bind DNS port 53."
		check.Resolution = "Use CAP_NET_BIND_SERVICE (granted by the default Compose file) or configure net.ipv4.ip_unprivileged_port_start=53."
	default:
		check.Status = "warn"
		check.Summary = "Could not bind TCP and UDP DNS port 53 on the selected LAN address."
		check.Resolution = "Verify that the selected LAN IP is assigned to this host."
	}
	if err != nil {
		check.Detail = err.Error()
	}
	return check
}
