package authzone

import (
	"encoding/hex"
	"strings"

	"blind-compass/internal/model"
	"github.com/miekg/dns"
)

type reverseIndex map[string]*ptrNode

type ptrNode struct {
	records []dns.RR
	soa     *dns.SOA
}

func (e *Engine) buildReverse(view string) reverseIndex {
	index := make(reverseIndex)
	add := func(z *zone) {
		if !z.autoPTR || z.policy == model.ZoneNXDomain {
			return
		}
		for owner, sets := range z.nodes {
			if wildcardOwner(owner) || e.findZone(view, owner) != z || z.cut(owner) != "" {
				continue
			}
			for _, rr := range sets[dns.TypeA] {
				name, _ := dns.ReverseAddr(rr.(*dns.A).A.String())
				index.add(name, owner, "in-addr.arpa.", rr.Header().Ttl)
			}
			for _, rr := range sets[dns.TypeAAAA] {
				// Preserve the IPv6 reverse namespace even for IPv4-mapped AAAA.
				addr := hex.EncodeToString(rr.(*dns.AAAA).AAAA.To16())
				var name strings.Builder
				for i := len(addr) - 1; i >= 0; i-- {
					name.WriteByte(addr[i])
					name.WriteByte('.')
				}
				name.WriteString("ip6.arpa.")
				index.add(name.String(), owner, "ip6.arpa.", rr.Header().Ttl)
			}
		}
	}
	for name, z := range e.global {
		if e.views[view][name] == nil {
			add(z)
		}
	}
	for _, z := range e.views[view] {
		add(z)
	}
	for _, node := range index {
		node.records = normalizeSet(node.records)
		node.soa.Serial = serial(records{node.soa.Hdr.Name: {dns.TypePTR: node.records}})
	}
	return index
}

func wildcardOwner(name string) bool {
	for name != "." {
		if strings.HasPrefix(name, "*.") {
			return true
		}
		name = parent(name)
	}
	return false
}

func (index reverseIndex) add(name, target, apex string, ttl uint32) {
	node := index[name]
	if node == nil {
		node = &ptrNode{soa: makeSOA(name, child("ns", apex), 0)}
		index[name] = node
	}
	node.records = append(node.records, &dns.PTR{Hdr: header(name, dns.TypePTR, ttl), Ptr: target})
}

func (e *Engine) reverseRecord(view, name string) *ptrNode {
	if index, exists := e.byViewPTR[view]; exists {
		return index[name]
	}
	return e.reverse[name]
}

func (node *ptrNode) lookup(result model.AuthResult, owner string, typ uint16) model.AuthResult {
	start(&result, node.soa.Hdr.Name)
	switch typ {
	case dns.TypePTR:
		result.Answer = appendCopies(result.Answer, node.records, owner)
	case dns.TypeANY:
		result.Answer = append(result.Answer, minimalANY(owner))
	default:
		return negative(result, node.soa, dns.RcodeSuccess)
	}
	return result
}
