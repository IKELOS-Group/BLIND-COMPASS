package dnssec

import (
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// publishKey makes keys the DNSKEY set of zone.test and ds its DS set.
func publishKey(tr *testTree, keys []dns.RR, ds ...dns.RR) {
	tr.zones["zone.test."].data["zone.test."][dns.TypeDNSKEY] = keys
	tr.zones["test."].data["zone.test."][dns.TypeDS] = ds
}

func dsOf(k *dns.DNSKEY, digest uint8) *dns.DS {
	ds := k.ToDS(digest)
	ds.Hdr.Ttl = 3600
	return ds
}

func TestDigestPreference(t *testing.T) {
	sets := func(f func(sha1, sha2 *dns.DS) []dns.RR) func(*testTree) {
		return func(tr *testTree) {
			k := tr.zones["zone.test."].key
			tr.zones["test."].data["zone.test."][dns.TypeDS] = f(dsOf(k, dns.SHA1), dsOf(k, dns.SHA256))
		}
	}
	wrong := func(ds *dns.DS) *dns.DS { ds.Digest = strings.Repeat("0", len(ds.Digest)); return ds }
	run(t, treeConfig{}, []check{
		{name: "SHA-1 alone", qname: "www.zone.test.", tree: sets(func(a, _ *dns.DS) []dns.RR { return []dns.RR{a} }), want: Secure},
		{name: "SHA-1 ignored beside SHA-256", qname: "www.zone.test.",
			tree: sets(func(a, b *dns.DS) []dns.RR { return []dns.RR{a, wrong(b)} }), code: 9},
		{name: "SHA-1 ignored beside SHA-384", qname: "www.zone.test.", tree: func(tr *testTree) {
			k := tr.zones["zone.test."].key
			tr.zones["test."].data["zone.test."][dns.TypeDS] = []dns.RR{dsOf(k, dns.SHA1), wrong(dsOf(k, dns.SHA384))}
		}, code: 9},
		{name: "good SHA-256 beside bad SHA-1", qname: "www.zone.test.",
			tree: sets(func(a, b *dns.DS) []dns.RR { return []dns.RR{wrong(a), b} }), want: Secure},
		// A SHA-256 DS nothing could use does not disqualify the SHA-1 one.
		{name: "SHA-256 of an unsupported algorithm", qname: "www.zone.test.", tree: sets(func(a, b *dns.DS) []dns.RR {
			b.Algorithm = dns.ED448
			return []dns.RR{a, b}
		}), want: Secure},
	})
}

func TestMixedAlgorithmDS(t *testing.T) {
	mixed := func(breakSupported bool) func(*testTree) {
		return func(tr *testTree) {
			k := tr.zones["zone.test."].key
			good, other := dsOf(k, dns.SHA256), dsOf(k, dns.SHA256)
			other.Algorithm, other.KeyTag = dns.ED448, other.KeyTag+1
			if breakSupported {
				good.Digest = strings.Repeat("0", len(good.Digest))
			}
			tr.zones["test."].data["zone.test."][dns.TypeDS] = []dns.RR{other, good}
		}
	}
	run(t, treeConfig{}, []check{
		{name: "secure through the supported DS", qname: "www.zone.test.", tree: mixed(false), want: Secure},
		{name: "no downgrade when it fails", qname: "www.zone.test.", tree: mixed(true), code: 9},
		{name: "no downgrade on a bad signature", qname: "www.zone.test.", tree: mixed(false),
			response: func(_ *testTree, m *dns.Msg) { eachSig(m.Answer, corrupt) }, code: 6},
		{name: "no downgrade on stripped keys", qname: "www.zone.test.", tree: mixed(false),
			fetched: func(name string, qtype uint16, m *dns.Msg) {
				if name == "zone.test." && qtype == dns.TypeDNSKEY {
					m.Answer = nil
				}
			}, code: 9},
	})
}

// resign rewrites the NSEC3 records of a response and signs them again.
func resign(zone string, change func(i int, r *dns.NSEC3)) func(*testTree, *dns.Msg) {
	return func(tr *testTree, m *dns.Msg) {
		var out []dns.RR
		n := 0
		for _, r := range m.Ns {
			if sigsCovering(dns.TypeNSEC3)(r) {
				continue
			}
			nsec3, ok := r.(*dns.NSEC3)
			if !ok {
				out = append(out, r)
				continue
			}
			change(n, nsec3)
			n++
			out = append(out, tr.zones[zone].signedSet([]dns.RR{nsec3}, nsec3.Hdr.Name)...)
		}
		m.Ns = out
	}
}

// extraNSEC3 appends one more signed record after applying change.
func extraNSEC3(change func(*dns.NSEC3)) func(*testTree, *dns.Msg) {
	return func(tr *testTree, m *dns.Msg) {
		z := tr.zones["zone.test."]
		c := *z.nsec3Chain()[0]
		c.Hdr.Name = strings.Repeat("0", 32) + ".zone.test."
		change(&c)
		m.Ns = append(m.Ns, z.signedSet([]dns.RR{&c}, c.Hdr.Name)...)
	}
}

func TestNSEC3Parameters(t *testing.T) {
	const name = "nope.zone.test."
	all := func(f func(*dns.NSEC3)) func(*testTree, *dns.Msg) {
		return resign("zone.test.", func(_ int, r *dns.NSEC3) { f(r) })
	}
	hash := func(r *dns.NSEC3) { r.Hash = 2 }
	flags := func(r *dns.NSEC3) { r.Flags = 2 }
	run(t, treeConfig{zoneNSEC3: &nsec3Config{salt: "AA"}}, []check{
		{name: "baseline re-signed", qname: name, response: all(func(*dns.NSEC3) {}), want: Secure},
		{name: "unknown hash algorithm", qname: name, response: all(hash), code: 6},
		{name: "unknown flags", qname: name, response: all(flags), code: 6},
		{name: "unknown hash record ignored", qname: name, response: extraNSEC3(hash), want: Secure},
		{name: "unknown flags record ignored", qname: name, response: extraNSEC3(flags), want: Secure},
		{name: "mixed iterations", qname: name, response: extraNSEC3(func(r *dns.NSEC3) { r.Iterations = 1 }), code: 6, reason: "mixed NSEC3 parameters"},
		{name: "mixed salt", qname: name, response: extraNSEC3(func(r *dns.NSEC3) { r.Salt = "BB" }), code: 6, reason: "mixed NSEC3 parameters"},
	})
}

func TestWildcardUnderOptOut(t *testing.T) {
	run(t, treeConfig{zoneNSEC3: &nsec3Config{optOut: true}}, []check{
		{name: "expansion", qname: "x.wild.zone.test.", want: Insecure},
		{name: "no-data", qname: "x.wild.zone.test.", qtype: dns.TypeAAAA, want: Insecure},
		{name: "exact name stays secure", qname: "www.zone.test.", want: Secure},
	})
}

func TestDNAMEOccludes(t *testing.T) {
	const name = "x.dn.zone.test."
	// Deny a name below the DNAME using the records around the DNAME.
	deny := func(proved ...string) func(*testTree, *dns.Msg) {
		return func(tr *testTree, m *dns.Msg) {
			z := tr.zones["zone.test."]
			m.Rcode, m.Answer, m.Ns = dns.RcodeNameError, nil, nil
			z.soa(m)
			z.prove(m, proved...)
		}
	}
	run(t, treeConfig{}, []check{
		{name: "NSEC", qname: name, response: deny(name, "*.dn.zone.test."), code: 6},
	})
	run(t, treeConfig{zoneNSEC3: &nsec3Config{}}, []check{
		{name: "NSEC3", qname: name, response: deny("dn.zone.test.", name, "*.dn.zone.test."), code: 6},
	})
}

func TestMalformedKeysAndSignatures(t *testing.T) {
	run(t, treeConfig{}, []check{
		{name: "protocol 2", qname: "www.zone.test.", tree: func(tr *testTree) {
			k := tr.zones["zone.test."].key
			k.Protocol = 2
			publishKey(tr, []dns.RR{k}, dsOf(k, dns.SHA256))
		}, code: 9},
		{name: "more labels than the owner", qname: "www.zone.test.", response: func(_ *testTree, m *dns.Msg) {
			eachSig(m.Answer, func(s *dns.RRSIG) { s.Labels = 4 })
		}, code: 6, reason: "label count"},
	})
}

func TestAnchorBelowRoot(t *testing.T) {
	tr := newTree(t, treeConfig{})
	anchor := tr.zones["zone.test."].key.ToDS(dns.SHA256)
	o := tr.options()
	o.TrustAnchors = []*dns.DS{anchor}
	v, srv := New(o), tr.server()
	if got := validate(t, v, tr, srv, "www.zone.test."); got.Status != Secure || srv.count() != 1 || len(got.Zones) != 1 {
		t.Errorf("below the anchor: %+v %v", got, srv.calls)
	}
	if got := validate(t, v, tr, srv, "host.other.test."); got.Status != Insecure || srv.count() != 1 {
		t.Errorf("outside the anchor: %+v %v", got, srv.calls)
	}
	// With the root as well, the deeper anchor wins even over a wrong DS.
	tr.zones["test."].data["zone.test."][dns.TypeDS][0].(*dns.DS).Digest = strings.Repeat("0", 64)
	o.TrustAnchors = append(tr.options().TrustAnchors, anchor)
	srv = tr.server()
	if got := validate(t, New(o), tr, srv, "www.zone.test."); got.Status != Secure || srv.count() != 1 {
		t.Errorf("both anchors: %+v %v", got, srv.calls)
	}
}

// smallKeyTree builds the tree with zone.test signed by an RSA key of bits,
// which crypto/rsa only generates and signs with on request.
func smallKeyTree(t *testing.T, bits int) *testTree {
	t.Helper()
	t.Setenv("GODEBUG", "rsa1024min=0")
	keyBits[dns.RSASHA256] = bits
	defer func() { keyBits[dns.RSASHA256] = 1024 }()
	return newTree(t, treeConfig{zoneAlg: dns.RSASHA256})
}

func TestSmallRSAKeys(t *testing.T) {
	// What the standard library does, and hence why this needs handling.
	t.Run("crypto/rsa", func(t *testing.T) {
		for bits, works := range map[int]bool{512: false, 1024: true} {
			tr := smallKeyTree(t, bits)
			m := tr.query("www.zone.test.", dns.TypeA)
			t.Setenv("GODEBUG", "")
			err := m.Answer[1].(*dns.RRSIG).Verify(tr.zones["zone.test."].key, m.Answer[:1])
			if (err == nil) != works {
				t.Errorf("%d bits: %v", bits, err)
			}
		}
	})

	strongKey, _ := newKey(t, "zone.test.", dns.RSASHA256)
	smallKey := smallKeyTree(t, 512).zones["zone.test."].key
	for _, c := range []struct {
		name string
		bits int
		// change alters the zones, strip the DNSKEY reply.
		change func(*testTree)
		strip  func(*dns.Msg)
		want   Status
	}{
		{name: "1024 bits", bits: 1024, want: Secure},
		{name: "512 bits", bits: 512, want: Bogus},
		{name: "every DS names a small key", bits: 512, want: Bogus, change: func(tr *testTree) {
			k := tr.zones["zone.test."].key
			publishKey(tr, []dns.RR{k}, dsOf(k, dns.SHA256), dsOf(k, dns.SHA384))
		}},
		// The attack: a zone with a usable key too, which the reply withholds.
		{name: "strong key stripped", bits: 512, want: Bogus, change: func(tr *testTree) {
			k := tr.zones["zone.test."].key
			publishKey(tr, []dns.RR{k, strongKey}, dsOf(k, dns.SHA256), dsOf(strongKey, dns.SHA256))
		}, strip: func(m *dns.Msg) {
			m.Answer = drop(m.Answer, func(r dns.RR) bool { k, ok := r.(*dns.DNSKEY); return ok && k.PublicKey == strongKey.PublicKey })
		}},
		{name: "small key substituted", bits: 1024, want: Bogus, strip: func(m *dns.Msg) {
			m.Answer = []dns.RR{smallKey}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			tr := smallKeyTree(t, c.bits)
			if c.change != nil {
				c.change(tr)
			}
			srv := tr.server()
			srv.hook = func(name string, qtype uint16, m *dns.Msg) {
				if c.strip != nil && name == "zone.test." && qtype == dns.TypeDNSKEY {
					c.strip(m)
				}
			}
			// Every reply is signed now, while the small key may still sign:
			// only validation has to run under Go's default limit.
			m := tr.query("www.zone.test.", dns.TypeA)
			srv.replies = map[string]*dns.Msg{}
			for _, q := range coldFetches {
				name, qtype, _ := strings.Cut(q, " ")
				srv.replies[q] = tr.query(name, dns.StringToType[qtype])
			}
			t.Setenv("GODEBUG", "")
			v := New(tr.options())
			for _, pass := range []string{"cold", "warm"} {
				got := v.Validate(t.Context(), m.Question[0], m, srv.fetch)
				if got.Status != c.want {
					t.Errorf("%s: %v %d %s, want %v", pass, got.Status, got.EDE, got.Reason, c.want)
				}
			}
			if c.want != Bogus && srv.calls["zone.test. DNSKEY"] != 1 {
				t.Errorf("DNSKEY fetched %d times", srv.calls["zone.test. DNSKEY"])
			}
		})
	}
}
