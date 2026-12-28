package reverse

import (
	"net"
	"net/netip"
	"slices"

	"blind-compass/internal/model"
)

// SkippedSelfLoop is the status reason for an endpoint bound by this Node.
const SkippedSelfLoop = "matches a listener on this Node"

type resolverRule struct {
	endpoint netip.AddrPort
	prefixes []netip.Prefix
}

type configuration struct {
	zones    model.ZoneViewEngine
	rules    []resolverRule
	statuses []model.ReverseResolverStatus
}

func (c *configuration) endpoint(addr netip.Addr) netip.AddrPort {
	if !model.IsReverseAddressAllowed(addr) {
		return netip.AddrPort{}
	}
	for _, rule := range c.rules {
		if len(rule.prefixes) == 0 || slices.ContainsFunc(rule.prefixes, func(p netip.Prefix) bool { return p.Contains(addr) }) {
			return rule.endpoint
		}
	}
	return netip.AddrPort{}
}

func configure(zones model.ZoneViewEngine, rules []model.ReverseResolverConfig, listeners []model.ListenerConfig) *configuration {
	cfg := &configuration{zones: zones, statuses: make([]model.ReverseResolverStatus, 0, len(rules))}
	own := listenerEndpoints(listeners)
	for _, rule := range rules {
		status := model.ReverseResolverStatus{Address: rule.Address, CIDRs: slices.Clone(rule.CIDRs)}
		endpoint, err := model.ParseReverseEndpoint(rule.Address)
		switch {
		case err != nil:
			status.Skipped = err.Error()
		case own[endpoint] || own[netip.AddrPortFrom(wildcardFor(endpoint.Addr()), endpoint.Port())] && endpoint.Addr().IsLoopback():
			status.Skipped = SkippedSelfLoop
		default:
			parsed := resolverRule{endpoint: endpoint}
			for _, cidr := range rule.CIDRs {
				prefix, err := netip.ParsePrefix(cidr)
				if err != nil || !model.IsReversePrefixAllowed(prefix) {
					status.Skipped = "invalid client CIDR"
					break
				}
				parsed.prefixes = append(parsed.prefixes, prefix)
			}
			if status.Skipped == "" {
				status.Active = true
				cfg.rules = append(cfg.rules, parsed)
			}
		}
		cfg.statuses = append(cfg.statuses, status)
	}
	return cfg
}

func wildcardFor(addr netip.Addr) netip.Addr {
	if addr.Is4() {
		return netip.IPv4Unspecified()
	}
	return netip.IPv6Unspecified()
}

func listenerEndpoints(listeners []model.ListenerConfig) map[netip.AddrPort]bool {
	own := make(map[netip.AddrPort]bool, len(listeners))
	var local []netip.Addr
	var loaded bool
	for _, listener := range listeners {
		endpoint, err := netip.ParseAddrPort(listener.Address)
		if err != nil || endpoint.Port() == 0 {
			continue
		}
		addr := normalize(endpoint.Addr())
		own[netip.AddrPortFrom(addr, endpoint.Port())] = true
		if !addr.IsUnspecified() {
			continue
		}
		if !loaded {
			loaded = true
			addrs, _ := net.InterfaceAddrs()
			for _, iface := range addrs {
				if ip, ok := iface.(*net.IPNet); ok {
					if addr, ok := netip.AddrFromSlice(ip.IP); ok {
						local = append(local, normalize(addr))
					}
				}
			}
		}
		for _, ip := range local {
			if ip.BitLen() == addr.BitLen() {
				own[netip.AddrPortFrom(ip, endpoint.Port())] = true
			}
		}
	}
	return own
}
