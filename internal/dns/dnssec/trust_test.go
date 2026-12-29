package dnssec

import (
	"crypto"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func signedEvilZone(t *testing.T, tr *testTree) []dns.RR {
	t.Helper()
	evil := tr.zone("evil.test.", dns.ECDSAP256SHA256)
	tr.zones["test."].delegate(evil)
	return evil.signedSet([]dns.RR{rr(t, "pwn.evil.test. 300 IN A 203.0.113.66")}, "pwn.evil.test.")
}

func TestAnswerHoldsOnlyTheFollowedChain(t *testing.T) {
	for name, c := range map[string]struct {
		qname string
		extra func(*testTree) []dns.RR
	}{
		"signed stranger": {"www.zone.test.", func(tr *testTree) []dns.RR { return signedEvilZone(t, tr) }},
		"unsigned stranger": {"www.zone.test.", func(*testTree) []dns.RR {
			return []dns.RR{rr(t, "decoy.plain.test. 300 IN A 203.0.113.66")}
		}},
		"other type at the name": {"www.zone.test.", func(*testTree) []dns.RR {
			return []dns.RR{rr(t, "www.zone.test. 300 IN TXT \"x\"")}
		}},
		"second DNAME": {"host.dn.zone.test.", func(*testTree) []dns.RR {
			return []dns.RR{rr(t, "zone.test. 300 IN DNAME plain.test.")}
		}},
	} {
		t.Run(name, func(t *testing.T) {
			tr := newTree(t, treeConfig{})
			m := tr.query(c.qname, dns.TypeA)
			m.Answer = append(c.extra(tr), m.Answer...)
			got := New(tr.options()).Validate(t.Context(), m.Question[0], m, tr.server().fetch)
			if got.Status != Bogus || got.Transient {
				t.Fatalf("%v %s", got.Status, got.Reason)
			}
		})
	}
}

func TestInsecureResultStillClampsVerifiedTTLs(t *testing.T) {
	tr := newTree(t, treeConfig{})
	tr.zones["zone.test."].add("out.zone.test. 300 IN CNAME www.plain.test.")
	m := tr.query("out.zone.test.", dns.TypeA)
	inflate(m)
	_, _, out := clamped(t, tr, tr.options(), m, Insecure)
	if out.AuthenticatedData || out.Answer[0].Header().Ttl != 300 {
		t.Fatalf("verified CNAME not clamped: %v", out.Answer)
	}
}

func dummySig(owner string, covered uint16, signer string) *dns.RRSIG {
	return &dns.RRSIG{
		Hdr:         dns.RR_Header{Name: owner, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: 300},
		TypeCovered: covered, Algorithm: dns.ECDSAP256SHA256, Labels: uint8(dns.CountLabel(owner)), OrigTtl: 300,
		Expiration: uint32(testNow.Add(time.Hour).Unix()), Inception: uint32(testNow.Add(-time.Hour).Unix()),
		KeyTag: 1, SignerName: signer, Signature: "AAAA",
	}
}

func TestClaimedSignerCannotEscapeATrustAnchor(t *testing.T) {
	for name, negative := range map[string]bool{"positive": false, "negative": true} {
		t.Run(name, func(t *testing.T) {
			tr := newTree(t, treeConfig{})
			o := tr.options()
			o.TrustAnchors = []*dns.DS{tr.zones["zone.test."].key.ToDS(dns.SHA256)}
			m := new(dns.Msg).SetQuestion("www.zone.test.", dns.TypeA)
			m.Response = true
			if negative {
				m.Rcode = dns.RcodeNameError
				m.Ns = []dns.RR{rr(t, "a.zone.test. 300 IN NSEC z.zone.test. A RRSIG NSEC"), dummySig("a.zone.test.", dns.TypeNSEC, "test.")}
			} else {
				m.Answer = []dns.RR{rr(t, "www.zone.test. 300 IN A 203.0.113.66"), dummySig("www.zone.test.", dns.TypeA, "test.")}
			}
			got := New(o).Validate(t.Context(), m.Question[0], m, tr.server().fetch)
			if got.Status != Bogus {
				t.Fatalf("%v %s", got.Status, got.Reason)
			}
		})
	}
}

func TestParentSignatureCannotBypassAChildAnchor(t *testing.T) {
	tr := newTree(t, treeConfig{})
	o := tr.options()
	o.TrustAnchors = append(o.TrustAnchors, tr.zones["zone.test."].key.ToDS(dns.SHA256))
	m := new(dns.Msg).SetQuestion("www.zone.test.", dns.TypeA)
	m.Response = true
	m.Answer = tr.zones["test."].signedSet([]dns.RR{rr(t, "www.zone.test. 300 IN A 203.0.113.66")}, "www.zone.test.")
	got := New(o).Validate(t.Context(), m.Question[0], m, tr.server().fetch)
	if got.Status != Bogus {
		t.Fatalf("%v %s", got.Status, got.Reason)
	}
}

func TestDNAMEAboveAnAnchorCannotRedirectBelowIt(t *testing.T) {
	tr := newTree(t, treeConfig{})
	island := tr.zone("island.plain.test.", dns.ECDSAP256SHA256)
	island.add("www.island.plain.test. 300 IN A 192.0.2.55")
	tr.zones["plain.test."].delegate(island)
	evil := tr.zone("evil.test.", 0)
	tr.zones["test."].delegate(evil)
	o := tr.options()
	o.TrustAnchors = append(o.TrustAnchors, island.key.ToDS(dns.SHA256))

	honest := tr.query("www.island.plain.test.", dns.TypeA)
	if got := New(o).Validate(t.Context(), honest.Question[0], honest, tr.server().fetch); got.Status != Secure {
		t.Fatalf("honest island: %v %s", got.Status, got.Reason)
	}
	m := new(dns.Msg).SetQuestion("www.island.plain.test.", dns.TypeA)
	m.Response = true
	m.Answer = []dns.RR{
		rr(t, "plain.test. 300 IN DNAME evil.test."),
		rr(t, "www.island.plain.test. 300 IN CNAME www.island.evil.test."),
		rr(t, "www.island.evil.test. 300 IN A 203.0.113.66"),
	}
	got := New(o).Validate(t.Context(), m.Question[0], m, tr.server().fetch)
	if got.Status != Bogus {
		t.Fatalf("%v %s", got.Status, got.Reason)
	}
}

// rotate replaces the key of zone.test and the DS that names it.
func rotate(t *testing.T, tr *testTree) {
	t.Helper()
	z := tr.zones["zone.test."]
	z.key, z.priv = newKey(t, "zone.test.", dns.ECDSAP256SHA256)
	publishKey(tr, []dns.RR{z.key}, dsOf(z.key, dns.SHA256))
}

func TestCachedKeysAreBoundToTheDSInForce(t *testing.T) {
	tr := newTree(t, treeConfig{})
	// The DS for zone.test. and its signature last a minute.
	tr.zones["test."].expiration = testNow.Add(time.Minute)
	tr.zones["test."].data["zone.test."][dns.TypeDS][0].Header().Ttl = 60
	now := testNow
	o := tr.options()
	o.Now = func() time.Time { return now }
	v := New(o)
	old := tr.query("www.zone.test.", dns.TypeA)
	if got := v.Validate(t.Context(), old.Question[0], old, tr.server().fetch); got.Status != Secure {
		t.Fatalf("first: %v %s", got.Status, got.Reason)
	}
	now = testNow.Add(2 * time.Minute)
	tr.zones["test."].inception, tr.zones["test."].expiration = now.Add(-time.Hour), now.Add(24*time.Hour)
	rotate(t, tr)
	fresh := tr.query("www.zone.test.", dns.TypeA)
	if got := v.Validate(t.Context(), fresh.Question[0], fresh, tr.server().fetch); got.Status != Secure {
		t.Errorf("new key: %v %s", got.Status, got.Reason)
	}
	if got := v.Validate(t.Context(), old.Question[0], old, tr.server().fetch); got.Status != Bogus {
		t.Errorf("replaced key: %v %s", got.Status, got.Reason)
	}
}

func TestCacheLifetimeIsCappedAtADay(t *testing.T) {
	c := newCache(4)
	k := cacheKey{"zone.test.", dns.TypeDS}
	c.put(k, &entry{expires: testNow.Add(1000 * time.Hour)}, testNow)
	if c.get(k, testNow.Add(23*time.Hour)) == nil || c.get(k, testNow.Add(25*time.Hour)) != nil {
		t.Fatal("entry lifetime is not capped at 24 hours")
	}
}

func TestUnknownKeyRefetchesCachedKeysOnce(t *testing.T) {
	tr := newTree(t, treeConfig{})
	z := tr.zones["zone.test."]
	ksk, kskPriv := z.key, z.priv
	oldKey, oldPriv := newKey(t, "zone.test.", dns.ECDSAP256SHA256)
	newZSK, newPriv := newKey(t, "zone.test.", dns.ECDSAP256SHA256)
	// The DS names the KSK; the DNSKEY set is signed by it.
	response := func(zsk *dns.DNSKEY, priv crypto.Signer, name string) (*dns.Msg, FetchFunc) {
		publishKey(tr, []dns.RR{ksk, zsk}, dsOf(ksk, dns.SHA256))
		z.key, z.priv = ksk, kskPriv
		srv := tr.server()
		srv.replies = map[string]*dns.Msg{}
		for _, q := range []string{". DNSKEY", "test. DS", "test. DNSKEY", "zone.test. DS", "zone.test. DNSKEY", name + " DS"} {
			owner, qtype, _ := strings.Cut(q, " ")
			srv.replies[q] = tr.query(owner, dns.StringToType[qtype])
		}
		set := []dns.RR{rr(t, name+" 300 IN A 192.0.2.1")}
		m := new(dns.Msg).SetQuestion(name, dns.TypeA)
		m.Response = true
		m.Answer = append(set, signWith(t, z, zsk, priv, set))
		return m, srv.fetch
	}
	v := New(tr.options())
	for _, step := range []struct {
		key  *dns.DNSKEY
		priv crypto.Signer
		name string
	}{{oldKey, oldPriv, "www.zone.test."}, {newZSK, newPriv, "new.zone.test."}} {
		m, fetch := response(step.key, step.priv, step.name)
		if got := v.Validate(t.Context(), m.Question[0], m, fetch); got.Status != Secure {
			t.Fatalf("%s: %v %s", step.name, got.Status, got.Reason)
		}
	}
}

func TestSignatureWindowUsesSerialArithmetic(t *testing.T) {
	for name, window := range map[string][2]time.Duration{
		"expiration more than 2^31 ahead": {-time.Hour, (1<<31 + 1000) * time.Second},
		"inception after expiration":      {time.Hour, -time.Hour},
		"expires this second":             {-time.Hour, 0},
	} {
		t.Run(name, func(t *testing.T) {
			tr := newTree(t, treeConfig{})
			z := tr.zones["zone.test."]
			z.inception, z.expiration = testNow.Add(window[0]), testNow.Add(window[1])
			m := tr.query("www.zone.test.", dns.TypeA)
			got := New(tr.options()).Validate(t.Context(), m.Question[0], m, tr.server().fetch)
			if got.Status != Bogus {
				t.Fatalf("%v expires %v", got.Status, got.Expires)
			}
		})
	}
}

func TestCompactDenialAcceptsOnlyItsDefinedShapes(t *testing.T) {
	const name = "nx.zone.test."
	nx := dns.RcodeNameError
	run(t, treeConfig{}, []check{
		{name: "NSEC3 with NXNAME", qname: name, response: compact3(name, nx, dns.TypeNXNAME), code: 6},
		{name: "NXNAME alone", qname: name, response: compact("zone.test.", name, nx, dns.TypeNXNAME), code: 6},
		{name: "NXNAME without NSEC", qname: name, response: compact("zone.test.", name, nx, dns.TypeRRSIG, dns.TypeNXNAME), code: 6},
		{name: "NXNAME without RRSIG", qname: name, response: compact("zone.test.", name, nx, dns.TypeNSEC, dns.TypeNXNAME), code: 6},
	})
}

func TestWildcardAliasAtDSIsNotCachedPastItsProof(t *testing.T) {
	tr := newTree(t, treeConfig{})
	wildcardCNAME(tr)
	z := tr.zones["zone.test."]
	short := testNow.Add(time.Minute)
	srv := tr.server()
	srv.hook = func(name string, qtype uint16, m *dns.Msg) {
		if name != "x.wc.zone.test." || qtype != dns.TypeDS {
			return
		}
		long := z.expiration
		z.expiration = short
		var out []dns.RR
		for _, r := range m.Ns {
			if n, ok := r.(*dns.NSEC); ok {
				out = append(out, z.signedSet([]dns.RR{n}, n.Hdr.Name)...)
			}
		}
		z.expiration, m.Ns = long, out
	}
	v := New(tr.options())
	s := v.newSession(t.Context(), srv.fetch)
	defer s.cancel()
	if _, f := s.walk("x.wc.zone.test."); f != nil {
		t.Fatal(f.reason)
	}
	e := v.cache.get(cacheKey{"x.wc.zone.test.", dns.TypeDS}, testNow)
	if e == nil || e.expires.After(short) || e.sigExpires.After(short) {
		t.Fatalf("cached past its proof: %+v", e)
	}
}

func TestClampDropsDuplicates(t *testing.T) {
	tr := newTree(t, treeConfig{})
	m := tr.query("www.zone.test.", dns.TypeA)
	m.Answer = append(m.Answer, dns.Copy(m.Answer[0]))
	_, _, out := clamped(t, tr, tr.options(), m, Secure)
	if len(out.Answer) != 2 {
		t.Fatalf("%v", out.Answer)
	}
}
