// Package dnssectest serves a small signed DNS tree for tests: a signed root,
// any number of signed top-level zones, and a provable insecure delegation for
// every other top-level name, so that unsigned fixtures validate as insecure.
package dnssectest

import (
	"crypto"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

const ttl = 300

type zone struct {
	name string
	key  *dns.DNSKEY
	priv crypto.Signer
	// records holds the zone's data by owner and type.
	records map[string]map[uint16][]dns.RR
}

// Tree is safe for concurrent use once its records have been added.
type Tree struct {
	// Lifetime is how long new signatures stay valid.
	Lifetime time.Duration

	mu    sync.Mutex
	zones map[string]*zone
}

// New returns a tree holding only the signed root.
func New() *Tree {
	t := &Tree{Lifetime: 24 * time.Hour, zones: map[string]*zone{}}
	t.addZone(".")
	return t
}

func (t *Tree) addZone(name string) *zone {
	key := &dns.DNSKEY{
		Hdr:   dns.RR_Header{Name: name, Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: ttl},
		Flags: dns.ZONE | dns.SEP, Protocol: 3, Algorithm: dns.ECDSAP256SHA256,
	}
	priv, err := key.Generate(256)
	// The library refuses to sign with key tag 0, which one key in 65536 has.
	for err == nil && key.KeyTag() == 0 {
		priv, err = key.Generate(256)
	}
	if err != nil {
		panic(err)
	}
	z := &zone{name: name, key: key, priv: priv.(crypto.Signer), records: map[string]map[uint16][]dns.RR{}}
	t.zones[name] = z
	z.add(key)
	z.add(&dns.SOA{
		Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: ttl},
		Ns:  "ns.invalid.", Mbox: "host.invalid.", Serial: 1, Refresh: 3600, Retry: 600, Expire: 86400, Minttl: ttl,
	})
	return z
}

func (z *zone) add(rr dns.RR) {
	name := dns.CanonicalName(rr.Header().Name)
	if z.records[name] == nil {
		z.records[name] = map[uint16][]dns.RR{}
	}
	z.records[name][rr.Header().Rrtype] = append(z.records[name][rr.Header().Rrtype], rr)
}

// Add parses records into the signed top-level zone that holds them, creating
// and delegating the zone when it is new.
func (t *Tree) Add(records ...string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, text := range records {
		rr, err := dns.NewRR(text)
		if err != nil {
			panic(err)
		}
		labels := dns.SplitDomainName(rr.Header().Name)
		name := dns.CanonicalName(labels[len(labels)-1])
		z := t.zones[name]
		if z == nil {
			z = t.addZone(name)
			ds := z.key.ToDS(dns.SHA256)
			ds.Hdr.Ttl = ttl
			t.zones["."].add(ds)
		}
		z.add(rr)
	}
}

// SignedName is the name AddAdmissionRecords signs, to be configured as the one
// admission probes.
const SignedName = "www.signed."

// AddAdmissionRecords adds what route admission asks a resolver for, beyond the
// root's keys, when the daemon validates.
func (t *Tree) AddAdmissionRecords() {
	t.Add(SignedName + " 300 IN A 192.0.2.10")
}

// Anchor is the root's DS record, to be configured as the trust anchor.
func (t *Tree) Anchor() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.zones["."].key.ToDS(dns.SHA256).String()
}

// Handler answers what the tree knows and leaves the rest, which is unsigned by
// construction, to fallback.
func (t *Tree) Handler(fallback func(string, *dns.Msg) *dns.Msg) func(string, *dns.Msg) *dns.Msg {
	return func(network string, q *dns.Msg) *dns.Msg {
		if m := t.Answer(q); m != nil {
			return m
		}
		return fallback(network, q)
	}
}

// Answer replies as a resolver would, or returns nil for a name outside the
// signed zones.
func (t *Tree) Answer(q *dns.Msg) *dns.Msg {
	t.mu.Lock()
	defer t.mu.Unlock()
	name, qtype := dns.CanonicalName(q.Question[0].Name), q.Question[0].Qtype
	labels := dns.SplitDomainName(name)
	z := t.zones["."]
	if len(labels) > 0 {
		top := dns.CanonicalName(labels[len(labels)-1])
		// A DS set belongs to the parent of the name it describes.
		if child := t.zones[top]; child != nil && !(qtype == dns.TypeDS && name == top) {
			z = child
		} else if child == nil && !(qtype == dns.TypeDS && len(labels) == 1) {
			return nil
		}
	}
	opt := q.IsEdns0()
	do := opt != nil && opt.Do()
	m := new(dns.Msg).SetReply(q)
	m.RecursionAvailable, m.AuthenticatedData = true, true
	if opt != nil {
		m.SetEdns0(1232, do)
	}
	switch set := z.records[name]; {
	case len(set[qtype]) > 0:
		m.Answer = t.signed(z, set[qtype], do)
	case set != nil && qtype == dns.TypeNSEC:
		m.Answer = t.nsecAt(z, name, do)
	case z.name == "." && qtype == dns.TypeDS && len(labels) == 1 && t.zones[name] == nil:
		// An unsigned delegation: NS but no DS at this name.
		m.Ns = append(t.signed(z, z.records["."][dns.TypeSOA], do),
			t.denial(z, name, `\000.`+name, []uint16{dns.TypeNS}, do)...)
	case set != nil:
		m.Ns = append(t.signed(z, z.records[z.name][dns.TypeSOA], do), t.nsecAt(z, name, do)...)
	default:
		m.Rcode = dns.RcodeNameError
		m.Ns = append(t.signed(z, z.records[z.name][dns.TypeSOA], do), t.nsecCovering(z, name, do)...)
		m.Ns = append(m.Ns, t.nsecCovering(z, "*."+strings.TrimPrefix(z.name, "."), do)...)
	}
	return m
}

func (t *Tree) signed(z *zone, set []dns.RR, do bool) []dns.RR {
	out := make([]dns.RR, len(set))
	for i, rr := range set {
		out[i] = dns.Copy(rr)
	}
	if !do {
		return out
	}
	now := time.Now()
	sig := &dns.RRSIG{
		Hdr:       dns.RR_Header{Name: set[0].Header().Name, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: set[0].Header().Ttl},
		Algorithm: z.key.Algorithm, SignerName: z.name, KeyTag: z.key.KeyTag(),
		Inception: uint32(now.Add(-time.Hour).Unix()), Expiration: uint32(now.Add(t.Lifetime).Unix()),
	}
	if err := sig.Sign(z.priv, out); err != nil {
		panic(err)
	}
	return append(out, sig)
}

func (t *Tree) denial(z *zone, owner, next string, types []uint16, do bool) []dns.RR {
	types = append(slices.Clone(types), dns.TypeRRSIG, dns.TypeNSEC)
	slices.Sort(types)
	return t.signed(z, []dns.RR{&dns.NSEC{
		Hdr:        dns.RR_Header{Name: owner, Rrtype: dns.TypeNSEC, Class: dns.ClassINET, Ttl: ttl},
		NextDomain: next, TypeBitMap: types,
	}}, do)
}

// sortKey orders names of letters, digits, hyphens and "*" canonically.
func sortKey(name string) string {
	labels := dns.SplitDomainName(name)
	slices.Reverse(labels)
	return strings.Join(labels, "\x00")
}

func (z *zone) names() []string {
	var names []string
	for name := range z.records {
		names = append(names, name)
	}
	slices.SortFunc(names, func(a, b string) int { return strings.Compare(sortKey(a), sortKey(b)) })
	return names
}

func (t *Tree) nsecAt(z *zone, name string, do bool) []dns.RR {
	names := z.names()
	i := slices.Index(names, name)
	var types []uint16
	for rtype := range z.records[name] {
		types = append(types, rtype)
	}
	return t.denial(z, name, names[(i+1)%len(names)], types, do)
}

// nsecCovering proves that nothing exists at name.
func (t *Tree) nsecCovering(z *zone, name string, do bool) []dns.RR {
	names := z.names()
	previous := names[0]
	for _, n := range names {
		if sortKey(n) < sortKey(name) {
			previous = n
		}
	}
	return t.nsecAt(z, previous, do)
}
