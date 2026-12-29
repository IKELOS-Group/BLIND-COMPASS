package dnssec

import (
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// denial holds the authenticated NSEC or NSEC3 records of one zone.
type denial struct {
	s     *session
	zone  string
	nsec  []*dns.NSEC
	nsec3 []*dns.NSEC3
	// ttl and expires are the minima over those records.
	ttl     time.Duration
	expires time.Time
}

// denial authenticates the NSEC and NSEC3 RRsets in sets signed by z.
func (s *session) denial(sets []*rrset, z trust) (*denial, *failure) {
	d := &denial{s: s, zone: z.zone}
	var first *failure
	signed := false
	for _, set := range sets {
		signed = signed || len(set.sigs) > 0
		if set.rtype != dns.TypeNSEC && set.rtype != dns.TypeNSEC3 {
			continue
		}
		if !slices.ContainsFunc(set.sigs, func(sig *dns.RRSIG) bool { return dns.CanonicalName(sig.SignerName) == z.zone }) {
			continue
		}
		if set.rtype == dns.TypeNSEC3 && (parent(set.name) != z.zone || set.name == z.zone) {
			continue
		}
		p, f := s.verifyIn(set, z)
		if f == nil && p.labels != ownerLabels(set.name) {
			// A replayed wildcard expansion would forge the proven interval.
			f = bogus(dns.ExtendedErrorCodeDNSBogus, "%s: wildcard-expanded denial record", set.name)
		}
		if f != nil {
			if first == nil {
				first = f
			}
			continue
		}
		for _, rr := range set.rrs {
			switch r := rr.(type) {
			case *dns.NSEC:
				// A copy: the signed original may have to be verified again.
				c := *r
				c.NextDomain = dns.CanonicalName(c.NextDomain)
				if dns.IsSubDomain(z.zone, c.NextDomain) {
					d.nsec = append(d.nsec, &c)
				}
			case *dns.NSEC3:
				if r.Hash != dns.SHA1 || r.Flags > 1 {
					continue
				}
				// Checked after verification, so the count cannot be forged,
				// and before any hashing.
				if r.Iterations > MaxNSEC3Iterations {
					return nil, s.exceed(dns.ExtendedErrorCodeUnsupportedNSEC3IterValue, "NSEC3 iterations")
				}
				if len(d.nsec3) > 0 && (r.Iterations != d.nsec3[0].Iterations || !strings.EqualFold(r.Salt, d.nsec3[0].Salt)) {
					return nil, bogus(dns.ExtendedErrorCodeDNSBogus, "%s: mixed NSEC3 parameters", z.zone)
				}
				d.nsec3 = append(d.nsec3, r)
			}
		}
		first := d.expires.IsZero()
		if first || p.expires.Before(d.expires) {
			d.expires = p.expires
		}
		if first || p.ttl < d.ttl {
			d.ttl = p.ttl
		}
	}
	if len(d.nsec) == 0 && len(d.nsec3) == 0 {
		switch {
		case first != nil:
			return nil, first
		case !signed:
			return nil, bogus(dns.ExtendedErrorCodeRRSIGsMissing, "%s: unsigned denial", z.zone)
		}
		return nil, bogus(dns.ExtendedErrorCodeDNSBogus, "%s: no denial proof", z.zone)
	}
	return d, nil
}

func (d *denial) fail(name, why string) *failure {
	if d.s.limit != nil {
		return d.s.limit
	}
	return bogus(dns.ExtendedErrorCodeDNSBogus, "%s: %s", name, why)
}

func has(bitmap []uint16, t uint16) bool { return slices.Contains(bitmap, t) }

// isDelegation reports the parent side of a zone cut.
func isDelegation(bitmap []uint16) bool {
	return has(bitmap, dns.TypeNS) && !has(bitmap, dns.TypeSOA)
}

// occludes reports that a record at an ancestor of a name says nothing about
// the name itself (RFC 6840 section 4.1).
func occludes(bitmap []uint16) bool {
	return isDelegation(bitmap) || has(bitmap, dns.TypeDNAME)
}

// nonexistent reports the RFC 9824 signal that a name, although it owns the
// record, does not exist. That is defined for NSEC only, with exactly the NSEC,
// RRSIG and NXNAME bits (section 3.1).
func (d *denial) nonexistent(bitmap []uint16) bool {
	return len(d.nsec3) == 0 && len(bitmap) == 3 &&
		has(bitmap, dns.TypeNXNAME) && has(bitmap, dns.TypeNSEC) && has(bitmap, dns.TypeRRSIG)
}

// contradicts reports NXNAME next to evidence that the name exists.
func (d *denial) contradicts(bitmap []uint16) bool {
	return has(bitmap, dns.TypeNXNAME) && !d.nonexistent(bitmap)
}

// denies checks the bitmap of a record matching name, proving qtype absent.
func (d *denial) denies(name string, qtype uint16, bitmap []uint16) *failure {
	switch {
	case d.contradicts(bitmap):
		return d.fail(name, "NXNAME alongside other types")
	case d.nonexistent(bitmap):
		// The name does not exist, so no type does, NSEC and RRSIG included.
		return nil
	case qtype == dns.TypeANY && len(bitmap) > 0:
		// Only an empty non-terminal has nothing to answer ANY with.
		return d.fail(name, "NODATA for ANY at a name with records")
	case has(bitmap, qtype) || has(bitmap, dns.TypeCNAME):
		return d.fail(name, "denial bitmap contains the type")
	case qtype == dns.TypeDS && name != "." && has(bitmap, dns.TypeSOA):
		return d.fail(name, "DS denial from the child zone")
	case qtype != dns.TypeDS && isDelegation(bitmap):
		return d.fail(name, "denial from the parent of a delegation")
	}
	return nil
}

func (d *denial) match(name string) *dns.NSEC {
	for _, r := range d.nsec {
		if r.Hdr.Name == name {
			return r
		}
	}
	return nil
}

// cover returns the NSEC proving that name owns no records.
func (d *denial) cover(name string) *dns.NSEC {
	if !dns.IsSubDomain(d.zone, name) {
		return nil
	}
	for _, r := range d.nsec {
		owner, next := r.Hdr.Name, r.NextDomain
		if canonicalCompare(owner, name) >= 0 {
			continue
		}
		last := canonicalCompare(next, owner) <= 0
		if !last && canonicalCompare(name, next) >= 0 {
			continue
		}
		if below(name, owner) && occludes(r.TypeBitMap) {
			continue
		}
		return r
	}
	return nil
}

// emptyNonTerminal reports that a covered name exists because of r.NextDomain.
func emptyNonTerminal(name string, r *dns.NSEC) bool { return below(r.NextDomain, name) }

// encloser derives the closest existing ancestor of a covered name.
func encloser(name string, r *dns.NSEC) string {
	a, b := commonAncestor(name, r.Hdr.Name), commonAncestor(name, r.NextDomain)
	if dns.CountLabel(a) > dns.CountLabel(b) {
		return a
	}
	return b
}

// hash returns the NSEC3 hash of name, computed at most once per validation.
func (d *denial) hash(name string) string {
	p := d.nsec3[0]
	k := hashKey{name, p.Salt, p.Iterations}
	if h, ok := d.s.hashes[k]; ok {
		return h
	}
	if len(d.s.hashes) >= d.s.v.limits.NSEC3Hashes {
		d.s.exceed(dns.ExtendedErrorCodeDNSBogus, "NSEC3 hashes")
		return ""
	}
	h := dns.HashName(name, p.Hash, p.Iterations, p.Salt)
	d.s.hashes[k] = h
	return h
}

func ownerHash(r *dns.NSEC3) string {
	label, _, _ := strings.Cut(r.Hdr.Name, ".")
	return strings.ToUpper(label)
}

func (d *denial) match3(name string) *dns.NSEC3 {
	h := d.hash(name)
	for _, r := range d.nsec3 {
		if h != "" && ownerHash(r) == h {
			return r
		}
	}
	return nil
}

// cover3 is NSEC3.Cover over an already computed hash.
func (d *denial) cover3(name string) *dns.NSEC3 {
	h := d.hash(name)
	if h == "" || !dns.IsSubDomain(d.zone, name) {
		return nil
	}
	for _, r := range d.nsec3 {
		owner, next := ownerHash(r), strings.ToUpper(r.NextDomain)
		switch {
		case h == owner:
		case owner < next && owner < h && h < next,
			owner >= next && (h > owner || h < next):
			return r
		}
	}
	return nil
}

func optOut(r *dns.NSEC3) bool { return r.Flags&1 != 0 }

// encloser3 performs the closest encloser proof (RFC 5155 section 8.3). When
// name itself has a record it is returned with a nil cover.
func (d *denial) encloser3(name string) (ce string, match, nextCloser *dns.NSEC3, f *failure) {
	for ce = name; dns.IsSubDomain(d.zone, ce); ce = parent(ce) {
		if match = d.match3(ce); match != nil {
			if ce == name {
				return ce, match, nil, nil
			}
			if occludes(match.TypeBitMap) {
				break
			}
			nextCloser = d.cover3(suffix(name, dns.CountLabel(ce)+1))
			if nextCloser == nil {
				break
			}
			return ce, match, nextCloser, nil
		}
		if ce == "." || d.s.limit != nil {
			break
		}
	}
	return "", nil, nil, d.fail(name, "no closest encloser proof")
}

// delegation interprets the denial of a DS at name.
func (d *denial) delegation(name string) (dsState, *failure) {
	fromBitmap := func(bitmap []uint16) (dsState, *failure) {
		switch {
		case d.contradicts(bitmap):
			return 0, d.fail(name, "NXNAME alongside other types")
		case has(bitmap, dns.TypeDS):
			return 0, d.fail(name, "DS exists but was not returned")
		case has(bitmap, dns.TypeSOA):
			return 0, d.fail(name, "DS denial from the child zone")
		case has(bitmap, dns.TypeNS):
			return dsInsecure, nil
		}
		return dsNotCut, nil
	}
	if len(d.nsec3) == 0 {
		if r := d.match(name); r != nil {
			return fromBitmap(r.TypeBitMap)
		}
		// Nonexistent or empty non-terminal: either way, no zone cut.
		if d.cover(name) != nil {
			return dsNotCut, nil
		}
		return 0, d.fail(name, "no proof about DS")
	}
	_, match, next, f := d.encloser3(name)
	switch {
	case f != nil:
		return 0, f
	case next == nil:
		return fromBitmap(match.TypeBitMap)
	case optOut(next):
		return dsInsecure, nil
	}
	return dsNotCut, nil
}

// nodata proves that name exists without qtype.
func (d *denial) nodata(name string, qtype uint16) (insecure bool, f *failure) {
	if len(d.nsec3) == 0 {
		if r := d.match(name); r != nil {
			return false, d.denies(name, qtype, r.TypeBitMap)
		}
		r := d.cover(name)
		if r == nil {
			return false, d.fail(name, "no NODATA proof")
		}
		if emptyNonTerminal(name, r) {
			return false, nil
		}
		w := d.match(wildcardOf(encloser(name, r)))
		if w == nil || has(w.TypeBitMap, dns.TypeNXNAME) {
			return false, d.fail(name, "no wildcard NODATA proof")
		}
		return false, d.denies(w.Hdr.Name, qtype, w.TypeBitMap)
	}
	ce, match, next, f := d.encloser3(name)
	if f != nil {
		return false, f
	}
	if next == nil {
		return false, d.denies(name, qtype, match.TypeBitMap)
	}
	if qtype == dns.TypeDS && optOut(next) {
		return true, nil
	}
	w := d.match3(wildcardOf(ce))
	if w == nil || has(w.TypeBitMap, dns.TypeNXNAME) {
		return false, d.fail(name, "no wildcard NODATA proof")
	}
	return optOut(next), d.denies(wildcardOf(ce), qtype, w.TypeBitMap)
}

// nxdomain proves that neither name nor a matching wildcard exists.
func (d *denial) nxdomain(name string) (insecure bool, f *failure) {
	if len(d.nsec3) == 0 {
		// Compact denial: one record at the name itself, and the RCODE may
		// have been restored to NXDOMAIN (RFC 9824 section 5.1).
		if m := d.match(name); m != nil && d.nonexistent(m.TypeBitMap) {
			return false, nil
		}
		r := d.cover(name)
		if r == nil || emptyNonTerminal(name, r) {
			return false, d.fail(name, "name not proven absent")
		}
		wild := wildcardOf(encloser(name, r))
		if w := d.cover(wild); w == nil || emptyNonTerminal(wild, w) {
			return false, d.fail(name, "wildcard not proven absent")
		}
		return false, nil
	}
	ce, match, next, f := d.encloser3(name)
	if f != nil {
		return false, f
	}
	if next == nil {
		if d.nonexistent(match.TypeBitMap) {
			return false, nil
		}
		return false, d.fail(name, "name not proven absent")
	}
	if d.cover3(wildcardOf(ce)) == nil {
		return false, d.fail(name, "wildcard not proven absent")
	}
	return optOut(next), nil
}

// wildcard proves that no closer match than *.<last labels of name> exists.
func (d *denial) wildcard(name string, labels int) (insecure bool, f *failure) {
	if len(d.nsec3) == 0 {
		r := d.cover(name)
		if r == nil || emptyNonTerminal(name, r) || encloser(name, r) != suffix(name, labels) {
			return false, d.fail(name, "wildcard expansion not proven")
		}
		return false, nil
	}
	next := d.cover3(suffix(name, labels+1))
	if next == nil {
		return false, d.fail(name, "wildcard expansion not proven")
	}
	return optOut(next), nil
}
