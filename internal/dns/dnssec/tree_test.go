package dnssec

// An in-memory signed DNS hierarchy. Nothing here touches the network.

import (
	"context"
	"crypto"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

var testNow = time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)

type nsec3Config struct {
	iterations uint16
	salt       string
	optOut     bool
}

type testZone struct {
	t     testing.TB
	name  string
	alg   uint8
	key   *dns.DNSKEY
	priv  crypto.Signer
	data  map[string]map[uint16][]dns.RR
	nsec3 *nsec3Config
	// signed is false for zones without DNSSEC.
	signed                bool
	inception, expiration time.Time
}

type testTree struct {
	t     testing.TB
	zones map[string]*testZone
}

var keyBits = map[uint8]int{
	dns.RSASHA1: 1024, dns.RSASHA1NSEC3SHA1: 1024, dns.RSASHA256: 1024, dns.RSASHA512: 1024,
	dns.ECDSAP256SHA256: 256, dns.ECDSAP384SHA384: 384, dns.ED25519: 256,
}

func rr(t testing.TB, s string) dns.RR {
	t.Helper()
	r, err := dns.NewRR(s)
	if err != nil {
		t.Fatalf("%q: %v", s, err)
	}
	return r
}

func newKey(t testing.TB, name string, alg uint8) (*dns.DNSKEY, crypto.Signer) {
	t.Helper()
	key := &dns.DNSKEY{
		Hdr:   dns.RR_Header{Name: name, Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
		Flags: dns.ZONE | dns.SEP, Protocol: 3, Algorithm: alg,
	}
	priv, err := key.Generate(keyBits[alg])
	// The library refuses to sign with key tag 0, which one key in 65536 has.
	for err == nil && key.KeyTag() == 0 {
		priv, err = key.Generate(keyBits[alg])
	}
	if err != nil {
		t.Fatal(err)
	}
	return key, priv.(crypto.Signer)
}

func (tr *testTree) zone(name string, alg uint8) *testZone {
	tr.t.Helper()
	z := &testZone{
		t: tr.t, name: name, alg: alg, signed: alg != 0, data: map[string]map[uint16][]dns.RR{},
		inception: testNow.Add(-24 * time.Hour), expiration: testNow.Add(10 * 24 * time.Hour),
	}
	z.add(name + " 3600 IN SOA ns. admin. 1 7200 900 1209600 300")
	z.add(name + " 3600 IN NS ns.invalid.")
	if z.signed {
		z.key, z.priv = newKey(tr.t, name, alg)
		z.put(z.key)
	}
	tr.zones[name] = z
	return z
}

func (z *testZone) put(r dns.RR) {
	h := r.Header()
	name := dns.CanonicalName(h.Name)
	if z.data[name] == nil {
		z.data[name] = map[uint16][]dns.RR{}
	}
	z.data[name][h.Rrtype] = append(z.data[name][h.Rrtype], r)
}

func (z *testZone) add(s string) { z.put(rr(z.t, s)) }

// delegate records child in z, with a DS when child is signed.
func (z *testZone) delegate(child *testZone) {
	z.add(child.name + " 3600 IN NS ns.invalid.")
	if child.signed {
		ds := child.key.ToDS(dns.SHA256)
		ds.Hdr.Ttl = 3600
		z.put(ds)
	}
}

func (z *testZone) sign(set []dns.RR) *dns.RRSIG {
	z.t.Helper()
	return signWith(z.t, z, z.key, z.priv, set)
}

func signWith(t testing.TB, z *testZone, key *dns.DNSKEY, priv crypto.Signer, set []dns.RR) *dns.RRSIG {
	t.Helper()
	sig := &dns.RRSIG{
		Hdr:       dns.RR_Header{Ttl: set[0].Header().Ttl},
		Algorithm: key.Algorithm, KeyTag: key.KeyTag(), SignerName: z.name,
		Inception: uint32(z.inception.Unix()), Expiration: uint32(z.expiration.Unix()),
	}
	if err := sig.Sign(priv, set); err != nil {
		t.Fatal(err)
	}
	return sig
}

// signedSet returns copies of set, renamed to owner, followed by its signature.
func (z *testZone) signedSet(set []dns.RR, owner string) []dns.RR {
	var out []dns.RR
	for _, r := range set {
		out = append(out, dns.Copy(r))
	}
	if z.signed {
		out = append(out, z.sign(set))
	}
	for _, r := range out {
		r.Header().Name = owner
	}
	return out
}

func (z *testZone) isDelegation(name string) bool {
	return name != z.name && len(z.data[name][dns.TypeNS]) > 0
}

// names returns the owners in z, with empty non-terminals if ents is set.
func (z *testZone) names(ents bool) []string {
	seen := map[string]bool{}
	for name := range z.data {
		if z.nsec3 != nil && z.nsec3.optOut && z.isDelegation(name) && z.data[name][dns.TypeDS] == nil {
			continue
		}
		seen[name] = true
		for p := name; ents && p != z.name; p = parent(p) {
			seen[parent(p)] = true
		}
	}
	var names []string
	for name := range seen {
		names = append(names, name)
	}
	slices.SortFunc(names, canonicalCompare)
	return names
}

func (z *testZone) bitmap(name string) []uint16 {
	var types []uint16
	for t := range z.data[name] {
		types = append(types, t)
	}
	if len(types) > 0 && (!z.isDelegation(name) || z.data[name][dns.TypeDS] != nil) {
		types = append(types, dns.TypeRRSIG)
	}
	if z.nsec3 == nil {
		types = append(types, dns.TypeNSEC, dns.TypeRRSIG)
	}
	slices.Sort(types)
	return slices.Compact(types)
}

func (z *testZone) nsecChain() []*dns.NSEC {
	names := z.names(false)
	var out []*dns.NSEC
	for i, name := range names {
		out = append(out, &dns.NSEC{
			Hdr:        dns.RR_Header{Name: name, Rrtype: dns.TypeNSEC, Class: dns.ClassINET, Ttl: 300},
			NextDomain: names[(i+1)%len(names)], TypeBitMap: z.bitmap(name),
		})
	}
	return out
}

func (z *testZone) nsec3Chain() []*dns.NSEC3 {
	c := z.nsec3
	hashes := map[string]string{}
	var order []string
	for _, name := range z.names(true) {
		h := dns.HashName(name, dns.SHA1, c.iterations, c.salt)
		hashes[h] = name
		order = append(order, h)
	}
	slices.Sort(order)
	var out []*dns.NSEC3
	for i, h := range order {
		owner := strings.ToLower(h) + "." + strings.TrimPrefix(z.name, ".")
		r := &dns.NSEC3{
			Hdr:  dns.RR_Header{Name: owner, Rrtype: dns.TypeNSEC3, Class: dns.ClassINET, Ttl: 300},
			Hash: dns.SHA1, Iterations: c.iterations, Salt: c.salt, SaltLength: uint8(len(c.salt) / 2),
			NextDomain: order[(i+1)%len(order)], HashLength: 20, TypeBitMap: z.bitmap(hashes[h]),
		}
		if c.optOut {
			r.Flags = 1
		}
		out = append(out, r)
	}
	return out
}

// denialRR picks the record matching name, or else the one covering it.
func (z *testZone) denialRR(name string) dns.RR {
	z.t.Helper()
	if z.nsec3 == nil {
		chain := z.nsecChain()
		best := chain[len(chain)-1]
		for _, r := range chain {
			if canonicalCompare(r.Hdr.Name, name) <= 0 {
				best = r
			}
		}
		return best
	}
	chain := z.nsec3Chain()
	for _, r := range chain {
		if r.Match(name) {
			return r
		}
	}
	for _, r := range chain {
		if r.Cover(name) {
			return r
		}
	}
	z.t.Fatalf("no NSEC3 for %s", name)
	return nil
}

func (z *testZone) exists(name string) bool { return slices.Contains(z.names(true), name) }

// prove appends the signed denial records for each name, once each.
func (z *testZone) prove(m *dns.Msg, names ...string) {
	if !z.signed {
		return
	}
	seen := map[string]bool{}
	for _, name := range names {
		r := z.denialRR(name)
		if !seen[r.Header().Name] {
			seen[r.Header().Name] = true
			m.Ns = append(m.Ns, z.signedSet([]dns.RR{r}, r.Header().Name)...)
		}
	}
}

func (z *testZone) soa(m *dns.Msg) {
	m.Ns = append(m.Ns, z.signedSet(z.data[z.name][dns.TypeSOA], z.name)...)
}

func (tr *testTree) authority(name string, qtype uint16) *testZone {
	for n := name; ; n = parent(n) {
		if z := tr.zones[n]; z != nil && (qtype != dns.TypeDS || n != name || name == ".") {
			return z
		}
		if n == "." {
			return tr.zones["."]
		}
	}
}

// encloserOf returns the closest existing ancestor and the next closer name.
func (z *testZone) encloserOf(name string) (ce, next string) {
	next, ce = name, parent(name)
	for !z.exists(ce) {
		next, ce = ce, parent(ce)
	}
	return ce, next
}

// query answers like a validating-aware recursive resolver with CD=1.
func (tr *testTree) query(qname string, qtype uint16) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(qname, qtype)
	m.Response = true
	name := dns.CanonicalName(qname)
	for range 40 {
		z := tr.authority(name, qtype)
		var dname string
		for p := name; p != z.name && p != "."; {
			p = parent(p)
			if z.data[p][dns.TypeDNAME] != nil {
				dname = p
			}
		}
		if dname != "" {
			set := z.data[dname][dns.TypeDNAME]
			target := strings.TrimSuffix(name, dname) + set[0].(*dns.DNAME).Target
			m.Answer = append(m.Answer, z.signedSet(set, dname)...)
			m.Answer = append(m.Answer, &dns.CNAME{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 300}, Target: target})
			name = target
			continue
		}
		node, owner := z.data[name], name
		wild := false
		if !z.exists(name) {
			ce, next := z.encloserOf(name)
			if node = z.data[wildcardOf(ce)]; node == nil {
				m.Rcode = dns.RcodeNameError
				z.soa(m)
				if z.nsec3 == nil {
					z.prove(m, name, wildcardOf(ce))
				} else {
					z.prove(m, ce, next, wildcardOf(ce))
				}
				return m
			}
			owner, wild = wildcardOf(ce), true
		}
		wildcardProof := func() {
			_, next := z.encloserOf(name)
			if z.nsec3 == nil {
				z.prove(m, name)
			} else {
				z.prove(m, next)
			}
		}
		if qtype == dns.TypeANY && len(node) > 0 {
			for _, set := range node {
				m.Answer = append(m.Answer, z.signedSet(set, name)...)
			}
			return m
		}
		set := node[qtype]
		if set == nil && node[dns.TypeCNAME] != nil {
			set = node[dns.TypeCNAME]
		}
		if set != nil {
			// Signed under the zone's owner name (the wildcard's, if expanded).
			m.Answer = append(m.Answer, z.signedSet(set, name)...)
			if wild && z.signed {
				wildcardProof()
			}
			if c, ok := set[0].(*dns.CNAME); ok && qtype != dns.TypeCNAME {
				name = dns.CanonicalName(c.Target)
				continue
			}
			return m
		}
		z.soa(m)
		switch {
		case wild:
			ce, next := z.encloserOf(name)
			if z.nsec3 == nil {
				z.prove(m, name, owner)
			} else {
				z.prove(m, ce, next, owner)
			}
		case z.nsec3 != nil && !slices.Contains(z.names(true), name):
			ce, next := z.encloserOf(name)
			z.prove(m, ce, next)
		case z.nsec3 != nil && z.nsec3.optOut && z.isDelegation(name) && node[dns.TypeDS] == nil:
			ce, next := z.encloserOf(name)
			z.prove(m, ce, next)
		default:
			z.prove(m, name)
		}
		return m
	}
	return m
}

// server is the fake fetch: it counts calls and lets tests tamper or block.
type server struct {
	tree *testTree
	mu   sync.Mutex
	// calls counts fetches by "name TYPE".
	calls map[string]int
	total int
	hook  func(name string, qtype uint16, m *dns.Msg)
	gate  chan struct{}
	// replies, when set, are served instead of signing on demand.
	replies map[string]*dns.Msg
}

func (s *server) fetch(ctx context.Context, name string, qtype uint16) (*dns.Msg, error) {
	s.mu.Lock()
	s.total++
	s.calls[name+" "+dns.TypeToString[qtype]]++
	gate := s.gate
	s.mu.Unlock()
	if gate != nil {
		select {
		case <-gate:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var m *dns.Msg
	if s.replies != nil {
		m = s.replies[name+" "+dns.TypeToString[qtype]].Copy()
	} else {
		m = s.tree.query(name, qtype)
	}
	if s.hook != nil {
		s.hook(name, qtype, m)
	}
	return m, nil
}

func (s *server) callsTo(key string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls[key]
}

func (s *server) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.total
}

func (tr *testTree) server() *server { return &server{tree: tr, calls: map[string]int{}} }

func (tr *testTree) options() Options {
	ds := tr.zones["."].key.ToDS(dns.SHA256)
	return Options{TrustAnchors: []*dns.DS{ds}, Now: func() time.Time { return testNow }}
}

type treeConfig struct {
	rootAlg, tldAlg, zoneAlg uint8
	tldNSEC3, zoneNSEC3      *nsec3Config
}

// newTree builds . -> test. -> {zone.test., other.test., plain.test. (unsigned)}.
func newTree(t testing.TB, c treeConfig) *testTree {
	t.Helper()
	def := func(a uint8) uint8 {
		if a == 0 {
			return dns.ECDSAP256SHA256
		}
		return a
	}
	tr := &testTree{t: t, zones: map[string]*testZone{}}
	root := tr.zone(".", def(c.rootAlg))
	tld := tr.zone("test.", def(c.tldAlg))
	tld.nsec3 = c.tldNSEC3
	zone := tr.zone("zone.test.", def(c.zoneAlg))
	zone.nsec3 = c.zoneNSEC3
	other := tr.zone("other.test.", def(c.zoneAlg))
	plain := tr.zone("plain.test.", 0)
	root.delegate(tld)
	tld.delegate(zone)
	tld.delegate(other)
	tld.delegate(plain)
	for _, s := range []string{
		"www.zone.test. 300 IN A 192.0.2.1",
		"alias.zone.test. 300 IN CNAME www.zone.test.",
		"cross.zone.test. 300 IN CNAME host.other.test.",
		"dangling.zone.test. 300 IN CNAME missing.other.test.",
		"topl.zone.test. 300 IN CNAME www.plain.test.",
		"*.wild.zone.test. 300 IN A 192.0.2.2",
		"dn.zone.test. 300 IN DNAME other.test.",
		"a.ent.zone.test. 300 IN A 192.0.2.3",
	} {
		zone.add(s)
	}
	other.add("host.other.test. 300 IN A 192.0.2.4")
	plain.add("www.plain.test. 300 IN A 192.0.2.5")
	return tr
}
