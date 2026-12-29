package upstream

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"blind-compass/internal/model"
	"blind-compass/internal/netasn"
)

func normOperator(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "unknown" {
		return ""
	}
	return s
}

// KnownOperator reports whether a configured operator can participate in a route.
func KnownOperator(s string) bool { return normOperator(s) != "" }

func normJurisdiction(s string) string { return strings.ToUpper(strings.TrimSpace(s)) }

type policy struct {
	threeHop      bool
	distinctJuris bool
	exclude       []string // normalised
	lookupASN     func(netip.Addr) (uint32, bool)
}

func (p policy) allowsOperators(vpn model.TunnelInfo, relay, resolver *server) bool {
	if resolver == nil || (relay == nil) == p.threeHop {
		return false
	}
	vpnOp := normOperator(vpn.Operator)
	if vpn.Direct {
		vpnOp = "direct"
	}
	ops := []string{vpnOp, resolver.operator}
	juris := []string{normJurisdiction(vpn.Jurisdiction), resolver.jurisdiction}
	if slices.Contains(p.exclude, resolver.operator) {
		return false
	}
	if relay != nil {
		// Relays only understand their own protocol.
		if relay.protocol() != resolver.protocol() || slices.Contains(p.exclude, relay.operator) {
			return false
		}
		ops = append(ops, relay.operator)
		juris = append(juris, relay.jurisdiction)
	}
	for i, op := range ops {
		if op == "" || slices.Contains(ops[i+1:], op) {
			return false
		}
	}
	if p.distinctJuris {
		known := slices.DeleteFunc(juris, func(j string) bool { return j == "" })
		slices.Sort(known)
		if len(slices.Compact(known)) < 2 {
			return false
		}
	}
	return true
}

// stampAddress returns a literal stamp address or an IP used as the HTTPS host.
func stampAddress(st Stamp) netip.Addr {
	if ap, err := netip.ParseAddrPort(st.Addr); err == nil {
		return ap.Addr()
	}
	host, _ := hostPort(st.Host)
	addr, _ := netip.ParseAddr(host)
	return addr
}

type networkHop struct {
	name    string
	addrs   []netip.Addr
	pending bool
}

func hopNetwork(name string, s *server, addrs []netip.Addr) networkHop {
	if len(addrs) == 0 {
		if addr := stampAddress(s.stamp); addr.IsValid() {
			addrs = []netip.Addr{addr}
		}
	}
	return networkHop{name, addrs, s.stamp.Host != ""}
}

type hopNetworkID struct {
	name   string
	asn    uint32
	prefix netip.Prefix
}

// allows applies the anti-collusion rule. Only candidate selection may defer
// checking a hostname without an address. Admission and sends check all hops.
func (p policy) allows(vpn model.TunnelInfo, r *route, allowUnresolved bool) error {
	if !p.allowsOperators(vpn, r.relay, r.resolver) {
		return errors.New("route violates the operator policy on this tunnel")
	}
	var hops [3]networkHop
	n := 0
	if !vpn.Direct {
		hops[n] = vpnNetwork(vpn)
		n++
	}
	resolverAddrs := r.targetAddrs
	if r.relay != nil {
		hops[n] = hopNetwork("relay", r.relay, r.hop.addrs)
		n++
	} else if r.resolver.protocol() == protoDoH {
		resolverAddrs = r.hop.addrs
	}
	hops[n] = hopNetwork("resolver", r.resolver, resolverAddrs)

	return p.allowsNetworks(hops[:n+1], allowUnresolved)
}

func networkPrefix(addr netip.Addr) netip.Prefix {
	addr = addr.Unmap()
	bits := 48
	if addr.Is4() {
		bits = 24
	}
	return netip.PrefixFrom(addr, bits).Masked()
}

func vpnNetwork(info model.TunnelInfo) networkHop {
	return networkHop{name: "VPN", addrs: []netip.Addr{info.EndpointAddr}}
}

func (p policy) allowsNetworks(hops []networkHop, allowUnresolved bool) error {
	lookup := p.lookupASN
	if lookup == nil {
		lookup = netasn.Lookup
	}
	var storage [3]hopNetworkID
	seen := storage[:0]
	for _, hop := range hops {
		if allowUnresolved && hop.pending && len(hop.addrs) == 0 {
			continue
		}
		unknown := func() error {
			reason := rejectedNetworkUnknown
			if hop.name == "VPN" {
				reason = rejection(model.FaultVPNNetworkUnknown)
			}
			return probeRejection{reason, fmt.Errorf("network of the %s is unknown", hop.name)}
		}
		if len(hop.addrs) == 0 {
			return unknown()
		}
		otherHops := len(seen)
		for _, addr := range hop.addrs {
			addr = addr.Unmap()
			if !addr.IsValid() || addr.IsUnspecified() {
				return unknown()
			}
			asn, ok := lookup(addr)
			if !ok || asn == 0 {
				return unknown()
			}
			prefix := networkPrefix(addr)
			for _, other := range seen[:otherHops] {
				if asn == other.asn || prefix == other.prefix {
					reason := rejectedNetworkOverlap
					if other.name == "VPN" {
						reason = rejection(model.FaultVPNNetworkOverlap)
					}
					return probeRejection{reason,
						fmt.Errorf("%s and %s share a network", other.name, hop.name)}
				}
			}
			seen = append(seen, hopNetworkID{hop.name, asn, prefix})
		}
	}
	return nil
}
