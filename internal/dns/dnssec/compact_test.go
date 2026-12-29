package dnssec

import (
	"testing"

	"github.com/miekg/dns"
)

// compact replaces the response with an RFC 9824 answer from zone: the SOA and
// one NSEC at owner listing types.
func compact(zone, owner string, rcode int, types ...uint16) func(*testTree, *dns.Msg) {
	return func(tr *testTree, m *dns.Msg) {
		z := tr.zones[zone]
		m.Rcode, m.Answer, m.Ns = rcode, nil, nil
		z.soa(m)
		nsec := &dns.NSEC{
			Hdr:        dns.RR_Header{Name: owner, Rrtype: dns.TypeNSEC, Class: dns.ClassINET, Ttl: 300},
			NextDomain: `\000.` + owner, TypeBitMap: types,
		}
		m.Ns = append(m.Ns, z.signedSet([]dns.RR{nsec}, owner)...)
	}
}

// compact3 is the NSEC3 form (RFC 9824 section 4).
func compact3(owner string, rcode int, types ...uint16) func(*testTree, *dns.Msg) {
	return func(tr *testTree, m *dns.Msg) {
		z := tr.zones["zone.test."]
		m.Rcode, m.Answer, m.Ns = rcode, nil, nil
		z.soa(m)
		hash := dns.HashName(owner, dns.SHA1, 0, "")
		next := []byte(hash)
		if last := &next[len(next)-1]; *last == 'V' {
			*last = 'U'
		} else if *last == '9' {
			*last = 'A'
		} else {
			*last++
		}
		r := &dns.NSEC3{
			Hdr:  dns.RR_Header{Name: hash + ".zone.test.", Rrtype: dns.TypeNSEC3, Class: dns.ClassINET, Ttl: 300},
			Hash: dns.SHA1, NextDomain: string(next), HashLength: 20, TypeBitMap: types,
		}
		m.Ns = append(m.Ns, z.signedSet([]dns.RR{r}, r.Hdr.Name)...)
	}
}

func TestCompactDenial(t *testing.T) {
	const (
		name = "nx.zone.test."
		ok   = dns.RcodeSuccess
		nx   = dns.RcodeNameError
	)
	absent := []uint16{dns.TypeRRSIG, dns.TypeNSEC, dns.TypeNXNAME}
	with := func(types ...uint16) []uint16 { return append(types, absent...) }
	run(t, treeConfig{}, []check{
		{name: "NXDOMAIN with NXNAME", qname: name, response: compact("zone.test.", name, nx, absent...), want: Secure},
		{name: "NOERROR with NXNAME", qname: name, response: compact("zone.test.", name, ok, absent...), want: Secure},
		{name: "NXNAME answers ANY", qname: name, qtype: dns.TypeANY, response: compact("zone.test.", name, ok, absent...), want: Secure},
		// The bitmap lists NSEC and RRSIG, but the name does not exist.
		{name: "NXNAME answers NSEC", qname: name, qtype: dns.TypeNSEC, response: compact("zone.test.", name, ok, absent...), want: Secure},
		{name: "NXNAME answers NSEC, NXDOMAIN", qname: name, qtype: dns.TypeNSEC, response: compact("zone.test.", name, nx, absent...), want: Secure},
		// Signature queries are never checked.
		{name: "queried RRSIG", qname: name, qtype: dns.TypeRRSIG, response: compact("zone.test.", name, ok, absent...), want: Insecure},
		{name: "NSEC at a name that exists", qname: "www.zone.test.", qtype: dns.TypeNSEC,
			response: compact("zone.test.", "www.zone.test.", ok, dns.TypeA, dns.TypeRRSIG, dns.TypeNSEC), code: 6},
		{name: "no-data", qname: "www.zone.test.", qtype: dns.TypeAAAA,
			response: compact("zone.test.", "www.zone.test.", ok, dns.TypeA, dns.TypeRRSIG, dns.TypeNSEC), want: Secure},
		{name: "empty non-terminal", qname: "ent.zone.test.",
			response: compact("zone.test.", "ent.zone.test.", ok, dns.TypeRRSIG, dns.TypeNSEC), want: Secure},
		{name: "NXDOMAIN without NXNAME", qname: name,
			response: compact("zone.test.", name, nx, dns.TypeRRSIG, dns.TypeNSEC), code: 6},
		{name: "NXNAME with the queried type, NOERROR", qname: name, response: compact("zone.test.", name, ok, with(dns.TypeA)...), code: 6},
		{name: "NXNAME with the queried type, NXDOMAIN", qname: name, response: compact("zone.test.", name, nx, with(dns.TypeA)...), code: 6},
		{name: "NXNAME with another type, NOERROR", qname: name, response: compact("zone.test.", name, ok, with(dns.TypeMX)...), code: 6},
		{name: "NXNAME with another type, NXDOMAIN", qname: name, response: compact("zone.test.", name, nx, with(dns.TypeMX)...), code: 6},
		{name: "NXNAME with NS", qname: name, qtype: dns.TypeDS, response: compact("zone.test.", name, ok, with(dns.TypeNS)...), code: 6},
		{name: "owner is not the query name", qname: name, response: compact("zone.test.", "other.zone.test.", nx, absent...), code: 6},
		{name: "owner is not the query name, NOERROR", qname: name, response: compact("zone.test.", "other.zone.test.", ok, absent...), code: 6},
		{name: "NXDOMAIN with data for the name", qname: "www.zone.test.", response: func(tr *testTree, m *dns.Msg) {
			data := m.Answer
			compact("zone.test.", "www.zone.test.", nx, absent...)(tr, m)
			m.Answer = data
		}, code: 6},
		{name: "signed by a sibling zone", qname: name, response: compact("other.test.", name, nx, absent...), code: 6},
		{name: "tampered", qname: name, response: func(tr *testTree, m *dns.Msg) {
			compact("zone.test.", name, nx, absent...)(tr, m)
			eachSig(m.Ns, corrupt)
		}, code: 6},
		{name: "queried NXNAME", qname: name, qtype: dns.TypeNXNAME, response: compact("zone.test.", name, ok, absent...), code: 30},
		{name: "NSEC3 NXDOMAIN", qname: name, response: compact3(name, nx, dns.TypeNXNAME), code: 6},
		{name: "NSEC3 NOERROR", qname: name, response: compact3(name, ok, dns.TypeNXNAME), code: 6},
		{name: "NSEC3 NXNAME with a type", qname: name, response: compact3(name, nx, dns.TypeA, dns.TypeNXNAME), code: 6},
		{name: "NSEC3 NXNAME with RRSIG", qname: name, response: compact3(name, ok, dns.TypeRRSIG, dns.TypeNXNAME), code: 6},
	})
}

// The DS walk through a compact zone: every label below it is "nonexistent".
func TestCompactDelegationProof(t *testing.T) {
	tr := newTree(t, treeConfig{})
	srv := tr.server()
	srv.hook = func(name string, qtype uint16, m *dns.Msg) {
		if qtype == dns.TypeDS && dns.IsSubDomain("nx.zone.test.", name) {
			compact("zone.test.", name, dns.RcodeNameError, dns.TypeRRSIG, dns.TypeNSEC, dns.TypeNXNAME)(tr, m)
		}
	}
	m := tr.query("a.nx.zone.test.", dns.TypeA)
	forge("a.nx.zone.test.")(tr, m)
	got := New(tr.options()).Validate(t.Context(), m.Question[0], m, srv.fetch)
	if got.EDE != 10 || srv.calls["a.nx.zone.test. DS"] != 1 {
		t.Errorf("%+v %v", got, srv.calls)
	}
}
