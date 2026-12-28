package authzone

import (
	"blind-compass/internal/model"
	"github.com/miekg/dns"
)

const maxCNAMEs = 16

func parent(name string) string {
	if i, end := dns.NextLabel(name, 0); !end {
		return name[i:]
	}
	return "."
}

func child(label, name string) string {
	if name == "." {
		return label + "."
	}
	return label + "." + name
}

func (e *Engine) findZone(view, name string) *zone {
	for {
		if z := e.views[view][name]; z != nil {
			return z
		}
		if z := e.global[name]; z != nil {
			return z
		}
		if name == "." {
			return nil
		}
		name = parent(name)
	}
}

// cut returns the first delegation encountered down from the apex.
func (z *zone) cut(name string) string {
	var cut string
	for owner := name; owner != z.name; owner = parent(owner) {
		if len(z.nodes[owner][dns.TypeNS]) != 0 {
			cut = owner
		}
	}
	return cut
}

func (z *zone) match(name string) (rrsets, bool) {
	if node, exists := z.nodes[name]; exists {
		return node, true
	}
	// Only the closest existing ancestor can be the source of a wildcard.
	for ancestor := parent(name); ; ancestor = parent(ancestor) {
		if _, exists := z.nodes[ancestor]; exists {
			node, exists := z.nodes[child("*", ancestor)]
			return node, exists
		}
	}
}

// Lookup resolves a DNS question against the data visible to view.
func (e *Engine) Lookup(view string, q dns.Question) model.AuthResult {
	if q.Qclass != 0 && q.Qclass != dns.ClassINET && q.Qclass != dns.ClassANY {
		return model.AuthResult{}
	}
	if _, valid := dns.IsDomainName(q.Name); !valid {
		return model.AuthResult{}
	}
	var result model.AuthResult
	owner := dns.Fqdn(q.Name)
	for hops := 0; ; hops++ {
		name := dns.CanonicalName(owner)
		z := e.findZone(view, name)
		// DS belongs to the parent when a locally served child is delegated.
		if q.Qtype == dns.TypeDS && z != nil && z.name == name && name != "." {
			if above := e.findZone(view, parent(name)); above != nil &&
				above.policy != model.ZoneNXDomain && above.cut(name) == name {
				z = above
			}
		}

		if z == nil {
			ptr := e.reverseRecord(view, name)
			if ptr != nil {
				return ptr.lookup(result, owner, q.Qtype)
			}
			return leaveLocal(result, owner)
		}
		if z.policy == model.ZoneNXDomain {
			start(&result, z.name)
			return negative(result, z.soa, dns.RcodeNameError)
		}
		if cut := z.cut(name); cut != "" {
			sets := z.nodes[cut]
			if cut == name && q.Qtype == dns.TypeDS {
				start(&result, z.name)
				if ds := sets[dns.TypeDS]; len(ds) != 0 {
					result.Answer = appendCopies(result.Answer, ds, owner)
					return result
				}
				return negative(result, z.soa, dns.RcodeSuccess)
			}
			if result.Handled {
				return leaveLocal(result, owner)
			}
			start(&result, z.name)
			result.Ns = appendCopies(nil, sets[dns.TypeNS], "")
			result.Extra = e.additional(view, result.Ns, z)
			return result
		}

		node, exists := z.match(name)
		if !exists && z.policy == model.ZoneFallthrough {
			return leaveLocal(result, owner)
		}
		start(&result, z.name)
		if !exists {
			return negative(result, z.soa, dns.RcodeNameError)
		}
		if q.Qtype == dns.TypeANY && len(node) != 0 {
			if aliases := node[dns.TypeCNAME]; len(aliases) != 0 {
				result.Answer = appendCopies(result.Answer, aliases, owner)
			} else {
				// RFC 8482 permits a synthesized HINFO for non-aliases.
				result.Answer = append(result.Answer, minimalANY(owner))
			}
			return result
		}
		if set := node[q.Qtype]; len(set) != 0 {
			result.Answer = appendCopies(result.Answer, set, owner)
			result.Extra = e.additional(view, set, nil)
			return result
		}
		aliases := node[dns.TypeCNAME]
		if len(aliases) == 0 {
			return negative(result, z.soa, dns.RcodeSuccess)
		}
		if hops == maxCNAMEs {
			return model.AuthResult{Handled: true, Zone: result.Zone, Rcode: dns.RcodeServerFailure}
		}
		result.Answer = appendCopies(result.Answer, aliases, owner)
		owner = aliases[0].(*dns.CNAME).Target
	}
}

func start(result *model.AuthResult, zoneName string) {
	if !result.Handled {
		result.Handled = true
		result.Zone = zoneName
	}
}

func leaveLocal(result model.AuthResult, target string) model.AuthResult {
	if result.Handled {
		result.Chase = target
	}
	return result
}

func negative(result model.AuthResult, soa *dns.SOA, rcode int) model.AuthResult {
	copy := *soa
	copy.Hdr.Ttl = min(copy.Hdr.Ttl, copy.Minttl)
	result.Ns = []dns.RR{&copy}
	result.Rcode = rcode
	return result
}

func minimalANY(owner string) dns.RR {
	return &dns.HINFO{Hdr: header(owner, dns.TypeHINFO, defaultTTL), Cpu: "RFC8482"}
}

func appendCopies(out, set []dns.RR, owner string) []dns.RR {
	for _, rr := range set {
		copy := dns.Copy(rr)
		if owner != "" {
			copy.Header().Name = owner
		}
		out = append(out, copy)
	}
	return out
}

func (e *Engine) additional(view string, set []dns.RR, referral *zone) []dns.RR {
	var extra []dns.RR
	var seen map[string]bool
	for _, rr := range set {
		var target string
		switch rr := rr.(type) {
		case *dns.NS:
			target = rr.Ns
		case *dns.MX:
			target = rr.Mx
		case *dns.SRV:
			target = rr.Target
		default:
			continue
		}

		name := dns.CanonicalName(target)
		if name == "." || seen[name] {
			continue
		}
		if seen == nil {
			seen = make(map[string]bool)
		}
		seen[name] = true
		var node rrsets
		if referral != nil {
			// Glue is exact address data from the delegating zone.
			node = referral.nodes[name]
		} else if z := e.findZone(view, name); z != nil &&
			z.policy != model.ZoneNXDomain && z.cut(name) == "" {
			node, _ = z.match(name)
		}
		extra = appendCopies(extra, node[dns.TypeA], target)
		extra = appendCopies(extra, node[dns.TypeAAAA], target)
	}
	return extra
}
