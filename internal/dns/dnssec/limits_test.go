package dnssec

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// sameTag returns n distinct keys sharing k's key tag: swapping 16-bit words
// of the public key leaves the RFC 4034 appendix B checksum unchanged.
func sameTag(t *testing.T, k *dns.DNSKEY, n int) []dns.RR {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	var out []dns.RR
	for i := 1; len(out) < n; i++ {
		b := append([]byte(nil), raw...)
		b[0], b[1], b[2*i], b[2*i+1] = b[2*i], b[2*i+1], b[0], b[1]
		c := *k
		c.PublicKey = base64.StdEncoding.EncodeToString(b)
		if c.KeyTag() != k.KeyTag() {
			t.Fatal("key tag changed")
		}
		out = append(out, &c)
	}
	return out
}

// badSigs returns n distinct signatures that name the right key but fail.
func badSigs(sig *dns.RRSIG, n int) []dns.RR {
	var out []dns.RR
	for i := range n {
		c := *sig
		c.Expiration += uint32(i + 1)
		out = append(out, &c)
	}
	return out
}

func TestLimits(t *testing.T) {
	zoneDNSKEY := func(f func(*dns.Msg)) func(string, uint16, *dns.Msg) {
		return func(name string, qtype uint16, m *dns.Msg) {
			if name == "zone.test." && qtype == dns.TypeDNSKEY {
				f(m)
			}
		}
	}
	// Forged signatures placed ahead of the genuine one.
	forged := func(n int) func(*testTree, *dns.Msg) {
		return func(_ *testTree, m *dns.Msg) {
			sig := m.Answer[1].(*dns.RRSIG)
			m.Answer = append(badSigs(sig, n), m.Answer...)
		}
	}
	chain := func(n int) func(*testTree) {
		return func(tr *testTree) {
			z := tr.zones["zone.test."]
			for i := range n {
				z.add(fmt.Sprintf("c%d.zone.test. 300 IN CNAME c%d.zone.test.", i, i+1))
			}
			z.add(fmt.Sprintf("c%d.zone.test. 300 IN A 192.0.2.1", n))
		}
	}
	deep := strings.Repeat("a.", 110) + "zone.test."
	// An unsigned answer makes the insecurity proof walk every label.
	unsignedAnswer := func(_ *testTree, m *dns.Msg) {
		m.Rcode, m.Ns = dns.RcodeSuccess, nil
		m.Answer = []dns.RR{rr(t, deep+" 300 IN A 192.0.2.1")}
	}

	run(t, treeConfig{}, []check{
		{name: "signatures per RRset: within", qname: "www.zone.test.", response: forged(MaxSigsPerRRset - 1), want: Secure},
		{name: "signatures per RRset: over", reason: "limit exceeded: signatures per RRset", qname: "www.zone.test.", response: forged(MaxSigsPerRRset), code: 6},
		{name: "verifications per response", reason: "limit exceeded: signature verifications", qname: "nope.zone.test.", response: func(tr *testTree, m *dns.Msg) {
			z := tr.zones["zone.test."]
			for i := range MaxVerifications {
				set := []dns.RR{rr(t, fmt.Sprintf("n%d.zone.test. 300 IN NSEC z.zone.test. A RRSIG NSEC", i))}
				m.Ns = append(m.Ns, z.signedSet(set, set[0].Header().Name)...)
			}
		}, code: 6},
		{name: "keys per tag", reason: "limit exceeded: keys per tag", qname: "www.zone.test.", tree: func(tr *testTree) {
			z := tr.zones["zone.test."]
			for _, k := range sameTag(t, z.key, MaxKeysPerTag) {
				z.put(k)
			}
		}, code: 6},
		{name: "keys per zone", reason: "limit exceeded: keys per zone", qname: "www.zone.test.", fetched: zoneDNSKEY(func(m *dns.Msg) {
			for range MaxKeysPerZone {
				m.Answer = append(m.Answer, dns.Copy(m.Answer[0]))
			}
		}), code: 6},
		{name: "DS digests", reason: "limit exceeded: DS digests", qname: "www.zone.test.", tree: func(tr *testTree) {
			test := tr.zones["test."]
			good := test.data["zone.test."][dns.TypeDS][0].(*dns.DS)
			for i := range MaxDSDigests {
				c := *good
				c.Digest = fmt.Sprintf("%064x", i)
				test.put(&c)
			}
			// The genuine DS sorts last.
			set := test.data["zone.test."][dns.TypeDS]
			test.data["zone.test."][dns.TypeDS] = append(set[1:], set[0])
		}, code: 6},
		{name: "CNAME chain: within", qname: "c0.zone.test.", tree: chain(MaxCNAMEHops), want: Secure},
		{name: "CNAME chain: over", reason: "limit exceeded: CNAME chain length", qname: "c0.zone.test.", tree: chain(MaxCNAMEHops + 1), code: 6},
		{name: "CNAME loop", reason: "limit exceeded: CNAME chain length", qname: "c0.zone.test.", tree: func(tr *testTree) {
			tr.zones["zone.test."].add("c0.zone.test. 300 IN CNAME c0.zone.test.")
		}, response: func(_ *testTree, m *dns.Msg) { m.Answer = m.Answer[:2] }, code: 6},
		{name: "fetches", reason: "limit exceeded: fetches", qname: deep, response: unsignedAnswer, code: 6},
		{name: "records", reason: "limit exceeded: records", qname: "www.zone.test.", response: func(_ *testTree, m *dns.Msg) {
			for range MaxRecords {
				m.Answer = append(m.Answer, m.Answer[0])
			}
		}, code: 6},
	})

	run(t, treeConfig{zoneNSEC3: &nsec3Config{}}, []check{
		// The encloser search hashes one name per label.
		{name: "NSEC3 hashes", reason: "limit exceeded: NSEC3 hashes", qname: "a.b.c.d.e.nope.zone.test.", options: func(o *Options) { o.Limits.NSEC3Hashes = 4 }, code: 6},
		{name: "NSEC3 hashes: within default", qname: "a.b.c.d.e.nope.zone.test.", want: Secure},
	})
}

func TestLimitReason(t *testing.T) {
	tr := newTree(t, treeConfig{})
	m := tr.query(strings.Repeat("a.", 110)+"zone.test.", dns.TypeA)
	m.Rcode, m.Ns = dns.RcodeSuccess, nil
	m.Answer = []dns.RR{rr(t, m.Question[0].Name+" 300 IN A 192.0.2.1")}
	srv := tr.server()
	start := time.Now()
	got := New(tr.options()).Validate(t.Context(), m.Question[0], m, srv.fetch)
	if got.Status != Bogus || got.Reason != "limit exceeded: fetches" {
		t.Errorf("%+v", got)
	}
	if srv.count() > MaxFetches || time.Since(start) > 10*time.Second {
		t.Errorf("%d fetches in %v", srv.count(), time.Since(start))
	}
}
