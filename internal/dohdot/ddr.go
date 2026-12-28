package dohdot

import (
	"net"
	"net/netip"
	"strings"

	"blind-compass/internal/model"

	"github.com/miekg/dns"
)

const ddrZone = "resolver.arpa."
const ddrOwner = "_dns." + ddrZone

// DDRAnswer builds the SVCB RRset for _dns.resolver.arpa. Pass DNS names
// from the active certificate SANs. Unbound (port 0) endpoints are skipped.
func DDRAnswer(listeners []model.ListenerConfig, certNames []string) []dns.RR {
	var records []dns.RR
	seen := make(map[string]bool)
	for _, listener := range listeners {
		addr, err := netip.ParseAddrPort(listener.Address)
		if err != nil || addr.Port() == 0 {
			continue
		}
		for _, name := range certNames {
			target := dns.CanonicalName(name)
			if _, err := netip.ParseAddr(strings.TrimSuffix(target, ".")); err == nil {
				continue
			}
			if _, ok := dns.IsDomainName(target); !ok || target == "." || strings.Contains(target, "*") ||
				dns.IsSubDomain(ddrZone, target) {
				continue
			}
			rr := ddrRecord(listener.Protocol, addr, target)
			if rr == nil {
				continue
			}
			if key := rr.String(); !seen[key] {
				seen[key] = true
				records = append(records, rr)
			}
		}
	}
	return records
}

func ddrRecord(proto model.ListenerProtocol, addr netip.AddrPort, target string) *dns.SVCB {
	var alpn []string
	var defaultPort uint16
	switch proto {
	case model.ProtoDoT:
		alpn, defaultPort = []string{"dot"}, 853
	case model.ProtoDoH:
		alpn, defaultPort = []string{"h2", "http/1.1"}, 443
	default:
		return nil
	}
	rr := &dns.SVCB{
		Hdr:      dns.RR_Header{Name: ddrOwner, Rrtype: dns.TypeSVCB, Class: dns.ClassINET, Ttl: 300},
		Priority: 1,
		Target:   target,
		Value:    []dns.SVCBKeyValue{&dns.SVCBAlpn{Alpn: alpn}},
	}
	if addr.Port() != defaultPort {
		rr.Value = append(rr.Value, &dns.SVCBPort{Port: addr.Port()})
	}
	ip := addr.Addr().Unmap()
	if !ip.IsUnspecified() && ip.Zone() == "" {
		if ip.Is4() {
			rr.Value = append(rr.Value, &dns.SVCBIPv4Hint{Hint: []net.IP{ip.AsSlice()}})
		} else {
			rr.Value = append(rr.Value, &dns.SVCBIPv6Hint{Hint: []net.IP{ip.AsSlice()}})
		}
	}
	if proto == model.ProtoDoH {
		rr.Value = append(rr.Value, &dns.SVCBDoHPath{Template: dnsQueryPath + "{?dns}"})
	}
	return rr
}

// DDRLookup handles the locally served resolver.arpa zone. Callers should
// use it before forwarding a question upstream.
func DDRLookup(q dns.Question, listeners []model.ListenerConfig, certNames []string) model.AuthResult {
	name := dns.CanonicalName(q.Name)
	if !dns.IsSubDomain(ddrZone, name) {
		return model.AuthResult{}
	}
	result := model.AuthResult{Handled: true, Rcode: dns.RcodeSuccess, Zone: ddrZone}
	if name == ddrOwner && q.Qtype == dns.TypeSVCB && q.Qclass == dns.ClassINET {
		result.Answer = DDRAnswer(listeners, certNames)
		seen := make(map[string]bool)
		for _, rr := range result.Answer {
			svc := rr.(*dns.SVCB)
			for _, param := range svc.Value {
				hdr := dns.RR_Header{Name: svc.Target, Class: dns.ClassINET, Ttl: svc.Hdr.Ttl}
				var additional dns.RR
				switch value := param.(type) {
				case *dns.SVCBIPv4Hint:
					hdr.Rrtype = dns.TypeA
					additional = &dns.A{Hdr: hdr, A: value.Hint[0]}
				case *dns.SVCBIPv6Hint:
					hdr.Rrtype = dns.TypeAAAA
					additional = &dns.AAAA{Hdr: hdr, AAAA: value.Hint[0]}
				default:
					continue
				}
				if key := additional.String(); !seen[key] {
					seen[key] = true
					result.Extra = append(result.Extra, additional)
				}
			}
		}
	}
	return result
}
