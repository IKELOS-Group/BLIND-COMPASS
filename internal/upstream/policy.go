package upstream

import (
	"slices"
	"strings"

	"blind-compass/internal/model"
)

func normOperator(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "unknown" {
		return ""
	}
	return s
}

func normJurisdiction(s string) string { return strings.ToUpper(strings.TrimSpace(s)) }

type policy struct {
	threeHop      bool
	distinctJuris bool
	exclude       []string // normalised
}

// allows is the anti-collusion rule. It runs when a pair is formed and again
// before every send, because the tunnel is only known then.
func (p policy) allows(vpn model.TunnelInfo, relay, resolver *server) bool {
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
