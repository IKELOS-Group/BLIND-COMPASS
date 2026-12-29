package dnssec

import (
	"context"
	"encoding/base64"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

type check struct {
	name  string
	qname string
	qtype uint16
	// tree changes the zones, response the answer, fetched a fetched message.
	tree     func(*testTree)
	response func(*testTree, *dns.Msg)
	fetched  func(name string, qtype uint16, m *dns.Msg)
	options  func(*Options)
	want     Status
	code     uint16
	// reason, when set, must appear in Result.Reason.
	reason string
}

func run(t *testing.T, config treeConfig, checks []check) {
	for _, c := range checks {
		t.Run(c.name, func(t *testing.T) {
			tr := newTree(t, config)
			if c.tree != nil {
				c.tree(tr)
			}
			o := tr.options()
			if c.options != nil {
				c.options(&o)
			}
			if c.qtype == 0 {
				c.qtype = dns.TypeA
			}
			srv := tr.server()
			srv.hook = c.fetched
			m := tr.query(c.qname, c.qtype)
			if c.response != nil {
				c.response(tr, m)
			}
			before := m.String()
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			got := New(o).Validate(ctx, m.Question[0], m, srv.fetch)
			if got.Status != c.want || (c.want == Bogus && got.EDE != c.code) {
				t.Fatalf("got %v code %d (%s), want %v code %d\n%s", got.Status, got.EDE, got.Reason, c.want, c.code, m)
			}
			if !strings.Contains(got.Reason, c.reason) {
				t.Errorf("reason %q, want %q", got.Reason, c.reason)
			}
			if m.String() != before {
				t.Error("response was modified")
			}
		})
	}
}

// drop removes the records matching f.
func drop(rrs []dns.RR, f func(dns.RR) bool) []dns.RR { return slices.DeleteFunc(rrs, f) }

func isType(t uint16) func(dns.RR) bool {
	return func(r dns.RR) bool { return r.Header().Rrtype == t }
}

func sigsCovering(t uint16) func(dns.RR) bool {
	return func(r dns.RR) bool { s, ok := r.(*dns.RRSIG); return ok && s.TypeCovered == t }
}

func eachSig(rrs []dns.RR, f func(*dns.RRSIG)) {
	for _, r := range rrs {
		if s, ok := r.(*dns.RRSIG); ok {
			f(s)
		}
	}
}

func corrupt(s *dns.RRSIG) {
	b, _ := base64.StdEncoding.DecodeString(s.Signature)
	b[len(b)/2] ^= 1
	s.Signature = base64.StdEncoding.EncodeToString(b)
}

func TestAlgorithms(t *testing.T) {
	for _, alg := range []uint8{5, 7, 8, 10, 13, 14, 15} {
		t.Run(dns.AlgorithmToString[alg], func(t *testing.T) {
			run(t, treeConfig{rootAlg: alg, tldAlg: alg, zoneAlg: alg}, []check{
				{name: "positive", qname: "www.zone.test.", want: Secure},
				{name: "nxdomain", qname: "no.zone.test.", want: Secure},
				{name: "tampered", qname: "www.zone.test.", response: func(_ *testTree, m *dns.Msg) { eachSig(m.Answer, corrupt) }, code: 6},
			})
		})
	}
}

// forge replaces the response with an unsigned address for name.
func forge(name string) func(*testTree, *dns.Msg) {
	return func(tr *testTree, m *dns.Msg) {
		m.Rcode, m.Ns = dns.RcodeSuccess, nil
		m.Answer = []dns.RR{rr(tr.t, name+" 300 IN A 203.0.113.1")}
	}
}

func wildcardCNAME(tr *testTree) {
	tr.zones["zone.test."].add("*.wc.zone.test. 300 IN CNAME www.zone.test.")
}

// shared cases must hold whichever denial scheme the zones use.
func positiveAndDenial() []check {
	return []check{
		{name: "positive", qname: "www.zone.test.", want: Secure},
		{name: "mixed case", qname: "WwW.ZoNe.TeSt.", want: Secure},
		{name: "cname", qname: "alias.zone.test.", want: Secure},
		{name: "cname across zones", qname: "cross.zone.test.", want: Secure},
		{name: "cname to insecure", qname: "topl.zone.test.", want: Insecure},
		{name: "cname to nxdomain", qname: "dangling.zone.test.", want: Secure},
		{name: "cname qtype", qname: "cross.zone.test.", qtype: dns.TypeCNAME, want: Secure},
		{name: "cname target tampered", qname: "cross.zone.test.", response: func(_ *testTree, m *dns.Msg) {
			m.Answer = drop(m.Answer, func(r dns.RR) bool {
				s, ok := r.(*dns.RRSIG)
				return ok && s.SignerName == "other.test."
			})
		}, code: 10},
		{name: "dname", qname: "host.dn.zone.test.", want: Secure},
		{name: "dname to nxdomain", qname: "nope.dn.zone.test.", want: Secure},
		{name: "dname wrong synthesis", qname: "host.dn.zone.test.", response: func(_ *testTree, m *dns.Msg) {
			for _, r := range m.Answer {
				if c, ok := r.(*dns.CNAME); ok {
					c.Target = "www.zone.test."
				}
			}
		}, code: 6},
		{name: "dname unsigned", qname: "host.dn.zone.test.", response: func(_ *testTree, m *dns.Msg) {
			m.Answer = drop(m.Answer, sigsCovering(dns.TypeDNAME))
		}, code: 10},
		{name: "wildcard", qname: "x.wild.zone.test.", want: Secure},
		{name: "wildcard deep", qname: "x.y.wild.zone.test.", want: Secure},
		{name: "wildcard literal", qname: "*.wild.zone.test.", want: Secure},
		{name: "wildcard without proof", qname: "x.wild.zone.test.", response: func(_ *testTree, m *dns.Msg) { m.Ns = nil }, code: 10},
		{name: "wildcard over existing name", qname: "x.wild.zone.test.", response: func(tr *testTree, m *dns.Msg) {
			// Replay the expansion for a name that exists.
			for _, r := range m.Answer {
				r.Header().Name = "y.www.wild.zone.test."
			}
			m.Question[0].Name = "y.www.wild.zone.test."
			tr.zones["zone.test."].add("www.wild.zone.test. 300 IN A 192.0.2.9")
			m.Ns = nil
			tr.zones["zone.test."].prove(m, "www.wild.zone.test.")
		}, code: 6},
		{name: "nxdomain", qname: "nope.zone.test.", want: Secure},
		{name: "nxdomain deep", qname: "a.b.c.nope.zone.test.", want: Secure},
		{name: "nodata", qname: "www.zone.test.", qtype: dns.TypeAAAA, want: Secure},
		{name: "nodata empty non-terminal", qname: "ent.zone.test.", want: Secure},
		{name: "nodata wildcard", qname: "x.wild.zone.test.", qtype: dns.TypeAAAA, want: Secure},
		{name: "nodata DS secure delegation", qname: "plain.test.", qtype: dns.TypeDS, want: Secure},
		{name: "DS", qname: "zone.test.", qtype: dns.TypeDS, want: Secure},
		{name: "DNSKEY", qname: "zone.test.", qtype: dns.TypeDNSKEY, want: Secure},
		{name: "root DNSKEY", qname: ".", qtype: dns.TypeDNSKEY, want: Secure},
		{name: "apex SOA", qname: "zone.test.", qtype: dns.TypeSOA, want: Secure},
		{name: "nxdomain proof missing", qname: "nope.zone.test.", response: func(_ *testTree, m *dns.Msg) {
			m.Ns = drop(m.Ns, func(r dns.RR) bool { return r.Header().Rrtype != dns.TypeSOA && !sigsCovering(dns.TypeSOA)(r) })
		}, code: 6},
		{name: "nxdomain wrong interval", qname: "nope.zone.test.", response: func(tr *testTree, m *dns.Msg) {
			m.Ns = nil
			z := tr.zones["zone.test."]
			z.soa(m)
			z.prove(m, "zzz.zone.test.")
		}, code: 6},
		{name: "nxdomain forged for existing name", qname: "www.zone.test.", response: func(tr *testTree, m *dns.Msg) {
			m.Answer, m.Rcode = nil, dns.RcodeNameError
			z := tr.zones["zone.test."]
			z.soa(m)
			z.prove(m, "zone.test.", "nope.zone.test.", "*.zone.test.")
		}, code: 6},
		{name: "ANY positive", qname: "www.zone.test.", qtype: dns.TypeANY, want: Secure},
		{name: "ANY empty non-terminal", qname: "ent.zone.test.", qtype: dns.TypeANY, want: Secure},
		{name: "ANY forged nodata", qname: "www.zone.test.", qtype: dns.TypeANY, response: func(tr *testTree, m *dns.Msg) {
			m.Answer = nil
			z := tr.zones["zone.test."]
			z.soa(m)
			z.prove(m, "www.zone.test.")
		}, code: 6},
		{name: "unsigned below a CNAME", qname: "x.alias.zone.test.", response: forge("x.alias.zone.test."), code: 10},
		{name: "unsigned below a DNAME", qname: "x.y.dn.zone.test.", response: forge("x.y.dn.zone.test."), code: 10},
		{name: "unsigned below a wildcard CNAME", qname: "a.b.wc.zone.test.", tree: wildcardCNAME, response: forge("a.b.wc.zone.test."), code: 10},
		{name: "unsigned below a replayed wildcard CNAME", qname: "a.b.wc.zone.test.", tree: wildcardCNAME, response: forge("a.b.wc.zone.test."),
			fetched: func(name string, qtype uint16, m *dns.Msg) {
				if name == "b.wc.zone.test." && qtype == dns.TypeDS {
					m.Ns = nil
				}
			}, code: 10},
		{name: "nodata forged for existing type", qname: "www.zone.test.", response: func(tr *testTree, m *dns.Msg) {
			m.Answer = nil
			z := tr.zones["zone.test."]
			z.soa(m)
			z.prove(m, "www.zone.test.")
		}, code: 6},
		{name: "nodata from the parent of a delegation", qname: "zone.test.", qtype: dns.TypeA, response: func(tr *testTree, m *dns.Msg) {
			m.Ns = nil
			z := tr.zones["test."]
			z.soa(m)
			z.prove(m, "zone.test.")
		}, code: 6},
		{name: "nxdomain below a delegation from the parent", qname: "nope.zone.test.", response: func(tr *testTree, m *dns.Msg) {
			m.Ns = nil
			z := tr.zones["test."]
			z.soa(m)
			z.prove(m, "test.", "zone.test.", "nope.zone.test.", "*.zone.test.", "*.test.")
		}, code: 6},
		{name: "unsigned SOA", qname: "nope.zone.test.", response: func(_ *testTree, m *dns.Msg) {
			m.Ns = drop(m.Ns, sigsCovering(dns.TypeSOA))
		}, code: 10},
		{name: "NXDOMAIN with data", qname: "www.zone.test.", response: func(_ *testTree, m *dns.Msg) { m.Rcode = dns.RcodeNameError }, code: 6},
		{name: "stripped to empty", qname: "www.zone.test.", response: func(_ *testTree, m *dns.Msg) { m.Answer, m.Ns = nil, nil }, code: 10},
	}
}

func TestNSEC(t *testing.T) { run(t, treeConfig{}, positiveAndDenial()) }

func TestNSEC3(t *testing.T) {
	config := func() *nsec3Config { return &nsec3Config{salt: "AABB", iterations: 2} }
	run(t, treeConfig{tldNSEC3: config(), zoneNSEC3: config()}, positiveAndDenial())
}

func TestOptOut(t *testing.T) {
	run(t, treeConfig{tldNSEC3: &nsec3Config{optOut: true}}, []check{
		{name: "secure delegation", qname: "www.zone.test.", want: Secure},
		{name: "insecure delegation", qname: "www.plain.test.", want: Insecure},
		{name: "DS of insecure delegation", qname: "plain.test.", qtype: dns.TypeDS, want: Insecure},
		{name: "nxdomain in opt-out span", qname: "nope.test.", want: Insecure},
		// The name may be an unsigned delegation, so nothing said about it can
		// be required to be signed.
		{name: "nodata in opt-out span", qname: "nope.test.", response: func(_ *testTree, m *dns.Msg) { m.Rcode = dns.RcodeSuccess }, want: Insecure},
	})
}

func TestNSEC3Iterations(t *testing.T) {
	at := func(n uint16) treeConfig { return treeConfig{zoneNSEC3: &nsec3Config{iterations: n}} }
	run(t, at(100), []check{
		{name: "100 nxdomain", qname: "nope.zone.test.", want: Secure},
		{name: "100 nodata", qname: "www.zone.test.", qtype: dns.TypeAAAA, want: Secure},
	})
	run(t, at(101), []check{
		{name: "101 nxdomain", qname: "nope.zone.test.", code: 27},
		{name: "101 nodata", qname: "www.zone.test.", qtype: dns.TypeAAAA, code: 27},
		{name: "101 wildcard", qname: "x.wild.zone.test.", code: 27},
		{name: "101 forged signature is not believed", qname: "nope.zone.test.", response: func(_ *testTree, m *dns.Msg) {
			eachSig(m.Ns, func(s *dns.RRSIG) {
				if s.TypeCovered == dns.TypeNSEC3 {
					corrupt(s)
				}
			})
		}, fetched: func(name string, qtype uint16, m *dns.Msg) {
			if name == "nope.zone.test." && qtype == dns.TypeDS {
				eachSig(m.Ns, func(s *dns.RRSIG) {
					if s.TypeCovered == dns.TypeNSEC3 {
						corrupt(s)
					}
				})
			}
		}, code: 6},
	})
}

func TestInsecureDelegation(t *testing.T) {
	strip := func(name string, qtype uint16, m *dns.Msg) {
		if name == "plain.test." && qtype == dns.TypeDS {
			m.Ns = nil
		}
	}
	for label, nsec3 := range map[string]*nsec3Config{"nsec": nil, "nsec3": {salt: "01"}} {
		t.Run(label, func(t *testing.T) {
			run(t, treeConfig{tldNSEC3: nsec3}, []check{
				{name: "proven", qname: "www.plain.test.", want: Insecure},
				{name: "proven negative", qname: "nope.plain.test.", want: Insecure},
				{name: "junk signature", qname: "www.plain.test.", response: func(tr *testTree, m *dns.Msg) {
					m.Answer = append(m.Answer, tr.zones["zone.test."].sign(m.Answer))
				}, want: Insecure},
				{name: "no proof", qname: "www.plain.test.", fetched: strip, code: 10},
				{name: "unsigned in secure zone", qname: "www.zone.test.", response: func(_ *testTree, m *dns.Msg) {
					m.Answer = drop(m.Answer, isType(dns.TypeRRSIG))
				}, code: 10},
				{name: "proof claims signed child is unsigned", qname: "www.zone.test.", response: func(_ *testTree, m *dns.Msg) {
					m.Answer = drop(m.Answer, isType(dns.TypeRRSIG))
				}, fetched: func(name string, qtype uint16, m *dns.Msg) {
					if name == "zone.test." && qtype == dns.TypeDS {
						m.Answer = nil
					}
				}, code: 10},
			})
		})
	}
}

func TestUnsupportedDS(t *testing.T) {
	ds := func(f func(*dns.DS)) func(*testTree) {
		return func(tr *testTree) {
			for _, r := range tr.zones["test."].data["zone.test."][dns.TypeDS] {
				f(r.(*dns.DS))
			}
		}
	}
	run(t, treeConfig{}, []check{
		{name: "unsupported algorithm", qname: "www.zone.test.", tree: ds(func(d *dns.DS) { d.Algorithm = dns.ED448 }), want: Insecure},
		{name: "digest type 5", qname: "www.zone.test.", tree: ds(func(d *dns.DS) { d.DigestType = 5 }), want: Insecure},
		{name: "digest type 3", qname: "www.zone.test.", tree: ds(func(d *dns.DS) { d.DigestType = 3 }), want: Insecure},
		{name: "wrong digest", qname: "www.zone.test.", tree: ds(func(d *dns.DS) { d.Digest = strings.Repeat("00", 32) }), code: 9},
	})
	for _, digest := range []uint8{1, 2, 4} {
		tr := newTree(t, treeConfig{})
		zone := tr.zones["zone.test."]
		good := zone.key.ToDS(digest)
		good.Hdr.Ttl = 3600
		bad := *good
		bad.DigestType = 5
		tr.zones["test."].data["zone.test."][dns.TypeDS] = []dns.RR{&bad, good}
		v := New(tr.options())
		var used []uint8
		v.toDS = func(k *dns.DNSKEY, d uint8) *dns.DS { used = append(used, d); return k.ToDS(d) }
		m := tr.query("www.zone.test.", dns.TypeA)
		if got := v.Validate(t.Context(), m.Question[0], m, tr.server().fetch); got.Status != Secure {
			t.Errorf("digest %d: %v %s", digest, got.Status, got.Reason)
		}
		if slices.Contains(used, 5) || !slices.Contains(used, digest) {
			t.Errorf("digest %d: ToDS called with %v", digest, used)
		}
	}
	// A DS set with only type 5 must not reach ToDS(5) either.
	tr := newTree(t, treeConfig{})
	tr.zones["test."].data["zone.test."][dns.TypeDS][0].(*dns.DS).DigestType = 5
	v := New(tr.options())
	v.toDS = func(k *dns.DNSKEY, d uint8) *dns.DS {
		if d == 5 {
			t.Error("ToDS(5) called")
		}
		return k.ToDS(d)
	}
	m := tr.query("www.zone.test.", dns.TypeA)
	if got := v.Validate(t.Context(), m.Question[0], m, tr.server().fetch); got.Status != Insecure {
		t.Error(got.Status, got.Reason)
	}
}

func TestBogus(t *testing.T) {
	period := func(from, to time.Duration) func(*testTree) {
		return func(tr *testTree) {
			z := tr.zones["zone.test."]
			z.inception, z.expiration = testNow.Add(from), testNow.Add(to)
		}
	}
	// Only the answer is mistimed; the chain above it stays valid.
	mistimed := func(from, to time.Duration) func(*testTree, *dns.Msg) {
		return func(tr *testTree, m *dns.Msg) {
			period(from, to)(tr)
			fresh := tr.query("www.zone.test.", dns.TypeA)
			m.Answer = fresh.Answer
			period(-24*time.Hour, 24*time.Hour)(tr)
		}
	}
	dnskey := func(f func(name string, m *dns.Msg)) func(string, uint16, *dns.Msg) {
		return func(name string, qtype uint16, m *dns.Msg) {
			if name == "zone.test." && qtype == dns.TypeDNSKEY {
				f(name, m)
			}
		}
	}
	run(t, treeConfig{}, []check{
		{name: "expired", qname: "www.zone.test.", response: mistimed(-48*time.Hour, -time.Hour), code: 7},
		{name: "not yet valid", qname: "www.zone.test.", response: mistimed(time.Hour, 48*time.Hour), code: 8},
		{name: "expires before inception", qname: "www.zone.test.", response: mistimed(time.Hour, -time.Hour), code: 25},
		{name: "expired DNSKEY signature", qname: "www.zone.test.", tree: period(-48*time.Hour, -time.Hour), code: 7},
		{name: "tampered signature", qname: "www.zone.test.", response: func(_ *testTree, m *dns.Msg) { eachSig(m.Answer, corrupt) }, code: 6},
		{name: "tampered rdata", qname: "www.zone.test.", response: func(_ *testTree, m *dns.Msg) {
			m.Answer[0].(*dns.A).A[3]++
		}, code: 6},
		{name: "AD bit with garbage", qname: "www.zone.test.", response: func(_ *testTree, m *dns.Msg) {
			m.AuthenticatedData = true
			eachSig(m.Answer, corrupt)
		}, code: 6},
		{name: "extra unsigned answer", qname: "www.zone.test.", response: func(_ *testTree, m *dns.Msg) {
			m.Answer = append(m.Answer, rr(t, "evil.zone.test. 300 IN A 203.0.113.1"))
		}, code: 6},
		{name: "unsigned additional ignored", qname: "www.zone.test.", response: func(_ *testTree, m *dns.Msg) {
			m.Extra = append(m.Extra, rr(t, "evil.zone.test. 300 IN A 203.0.113.1"))
		}, want: Secure},
		{name: "missing RRSIG", qname: "www.zone.test.", response: func(_ *testTree, m *dns.Msg) {
			m.Answer = drop(m.Answer, isType(dns.TypeRRSIG))
		}, code: 10},
		{name: "missing DNSKEY", qname: "www.zone.test.", fetched: dnskey(func(_ string, m *dns.Msg) { m.Answer = nil }), code: 9},
		{name: "unsigned DNSKEY", qname: "www.zone.test.", fetched: dnskey(func(_ string, m *dns.Msg) {
			m.Answer = drop(m.Answer, isType(dns.TypeRRSIG))
		}), code: 10},
		{name: "injected DNSKEY", qname: "www.zone.test.", fetched: dnskey(func(name string, m *dns.Msg) {
			key, _ := newKey(t, name, dns.ECDSAP256SHA256)
			m.Answer = append(m.Answer, key)
		}), code: 6},
		{name: "wrong signer: sibling", qname: "www.zone.test.", response: func(_ *testTree, m *dns.Msg) {
			eachSig(m.Answer, func(s *dns.RRSIG) { s.SignerName = "other.test." })
		}, code: 6},
		{name: "wrong signer: not a zone", qname: "www.zone.test.", response: func(_ *testTree, m *dns.Msg) {
			eachSig(m.Answer, func(s *dns.RRSIG) { s.SignerName = "www.zone.test." })
		}, code: 6},
		{name: "wrong signer: parent", qname: "www.zone.test.", response: func(_ *testTree, m *dns.Msg) {
			eachSig(m.Answer, func(s *dns.RRSIG) { s.SignerName = "test." })
		}, code: 6},
		{name: "REVOKE key", qname: "www.zone.test.", tree: func(tr *testTree) {
			z := tr.zones["zone.test."]
			z.key.Flags |= dns.REVOKE
			ds := z.key.ToDS(dns.SHA256)
			ds.Hdr.Ttl = 3600
			tr.zones["test."].data["zone.test."][dns.TypeDS] = []dns.RR{ds}
		}, code: 9},
		{name: "non-zone key", qname: "www.zone.test.", tree: func(tr *testTree) {
			z := tr.zones["zone.test."]
			z.key.Flags = dns.SEP
			tr.zones["test."].data["zone.test."][dns.TypeDS] = []dns.RR{z.key.ToDS(dns.SHA256)}
		}, code: 9},
		{name: "wrong anchor", qname: "www.zone.test.", options: func(o *Options) { o.TrustAnchors = DefaultTrustAnchors() }, code: 9},
		{name: "wildcard-expanded NSEC", qname: "nope.zone.test.", response: func(tr *testTree, m *dns.Msg) {
			z := tr.zones["zone.test."]
			nsec := rr(t, "*.zone.test. 300 IN NSEC zzzz.zone.test. A RRSIG NSEC")
			m.Ns = nil
			z.soa(m)
			m.Ns = append(m.Ns, z.signedSet([]dns.RR{nsec}, "m.zone.test.")...)
		}, code: 6},
	})
}

func TestNegativeTrustAnchor(t *testing.T) {
	garbage := func(_ *testTree, m *dns.Msg) { eachSig(m.Answer, corrupt) }
	nta := func(name string) func(*Options) {
		return func(o *Options) { o.NegativeTrustAnchors = []string{name} }
	}
	run(t, treeConfig{}, []check{
		{name: "at", qname: "zone.test.", qtype: dns.TypeSOA, options: nta("Zone.Test"), response: garbage, want: Insecure},
		{name: "below", qname: "www.zone.test.", options: nta("test."), response: garbage, want: Insecure},
		{name: "cname into", qname: "cross.zone.test.", options: nta("other.test"), want: Insecure},
		{name: "sibling", qname: "www.zone.test.", options: nta("other.test"), response: garbage, code: 6},
	})
}

func TestUnusableResponses(t *testing.T) {
	tr := newTree(t, treeConfig{})
	v := New(tr.options())
	good := tr.query("www.zone.test.", dns.TypeA)
	q := good.Question[0]
	servfail, truncated, other := good.Copy(), good.Copy(), good.Copy()
	servfail.Rcode = dns.RcodeServerFailure
	truncated.Truncated = true
	other.Question[0].Name = "x.test."
	for name, m := range map[string]*dns.Msg{"nil": nil, "servfail": servfail, "truncated": truncated, "other question": other} {
		got := v.Validate(t.Context(), q, m, tr.server().fetch)
		if got.Status != Bogus || got.Transient != (name != "other question") {
			t.Errorf("%s: %+v", name, got)
		}
	}
	failing := func(context.Context, string, uint16) (*dns.Msg, error) { return nil, errors.New("down") }
	if got := v.Validate(t.Context(), q, good, failing); got.Status != Bogus || !got.Transient || got.EDE != 23 {
		t.Errorf("fetch error: %+v", got)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got := v.Validate(ctx, q, good, tr.server().fetch); got.Status != Bogus || !got.Transient {
		t.Errorf("cancelled: %+v", got)
	}
}
