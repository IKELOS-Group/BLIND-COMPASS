package dnssec

import (
	"encoding/base64"
	"math/big"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// trust is the security state reached by walking down to a name.
type trust struct {
	// zone is the deepest secure zone at or above the name, unless insecure.
	zone     string
	keys     []*dns.DNSKEY
	insecure bool
	// ds is what the keys were matched against, and bound how long the facts
	// that led here hold.
	ds     []*dns.DS
	bound  bound
	cached bool
}

// bound is how long a chain fact may be relied on: nothing authenticated by a
// record outlives that record.
type bound struct {
	expires, sigExpires time.Time
}

// earlier returns the earlier of two times, where zero means unlimited.
func earlier(a, b time.Time) time.Time {
	if a.IsZero() || (!b.IsZero() && b.Before(a)) {
		return b
	}
	return a
}

var insecureTrust = trust{insecure: true}

// walk builds the chain of trust from an anchor down to target.
func (s *session) walk(target string) (trust, *failure) {
	anchor, anchorDS := s.anchorFor(target)
	if anchor == "" || s.v.negativeAnchor(target) {
		s.unsecured(target, StepAnchor, s.v.unanchored(target))
		return insecureTrust, nil
	}
	if len(usableDS(anchorDS)) == 0 {
		s.unsecured(anchor, StepAnchor, "the trust anchor for "+anchor+" uses no supported algorithm and digest")
		return insecureTrust, nil
	}
	z, f := s.zoneKeys(anchor, anchorDS, bound{})
	if f != nil || z.insecure {
		return z, at(f, anchor, StepDNSKEY)
	}
	for _, name := range chainNames(anchor, target) {
		d, f := s.delegation(name, z)
		if f != nil {
			return trust{}, at(f, name, StepDS)
		}
		switch d.state {
		case dsInsecure:
			if s.explain != nil {
				s.unsecured(name, StepDS, d.why.describe(name))
			}
			return insecureTrust, nil
		case dsSecure:
			if z, f = s.zoneKeys(name, d.ds, bound{d.expires, d.sigExpires}); f != nil || z.insecure {
				return z, at(f, name, StepDNSKEY)
			}
		}
	}
	return z, nil
}

// usableDS returns the DS records that may establish trust: those with a
// supported algorithm and digest, without SHA-1 ones when a stronger digest is
// among them (RFC 4509 section 3).
func usableDS(set []*dns.DS) []*dns.DS {
	var out []*dns.DS
	strong := false
	for _, ds := range set {
		if supportedAlgorithm(ds.Algorithm) && supportedDigest(ds.DigestType) {
			out = append(out, ds)
			strong = strong || ds.DigestType != dns.SHA1
		}
	}
	if strong {
		out = slices.DeleteFunc(out, func(ds *dns.DS) bool { return ds.DigestType == dns.SHA1 })
	}
	return out
}

// minRSABits is the smallest modulus crypto/rsa will verify with.
const minRSABits = 1024

// weakRSA reports a well-formed RSA key too small to be verified with.
func weakRSA(k *dns.DNSKEY) bool {
	switch k.Algorithm {
	case dns.RSASHA1, dns.RSASHA1NSEC3SHA1, dns.RSASHA256, dns.RSASHA512:
	default:
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(k.PublicKey)
	if err != nil || len(raw) < 3 {
		return false
	}
	// RFC 3110: exponent length in one byte, or zero and then two.
	length, off := int(raw[0]), 1
	if length == 0 {
		length, off = int(raw[1])<<8|int(raw[2]), 3
	}
	if length == 0 || off+length >= len(raw) {
		return false
	}
	return new(big.Int).SetBytes(raw[off+length:]).BitLen() < minRSABits
}

// zoneKeys authenticates the DNSKEY set of zone against its DS set, which
// holds for as long as above says.
func (s *session) zoneKeys(zone string, dsset []*dns.DS, above bound) (trust, *failure) {
	k := cacheKey{zone, dns.TypeDNSKEY}
	secure := func(keys []*dns.DNSKEY, own bound, cached bool, tag uint16, alg uint8) (trust, *failure) {
		s.linked(zone, tag, alg)
		b := bound{earlier(own.expires, above.expires), earlier(own.sigExpires, above.sigExpires)}
		s.rely(zone, b.sigExpires)
		return trust{zone: zone, keys: keys, ds: dsset, bound: b, cached: cached}, nil
	}
	// Cached keys count only while the DS set now in force still names one.
	if e := s.lookup(k); e != nil && s.matches(e.keys, dsset) {
		return secure(e.keys, bound{e.expires, e.sigExpires}, true, e.keyTag, e.algorithm)
	}
	return s.fetchKeys(zone, dsset, above)
}

// fetchKeys is zoneKeys without the cache read. Only a set that verifies
// against dsset is stored, so a failure leaves what is cached in place.
func (s *session) fetchKeys(zone string, dsset []*dns.DS, above bound) (trust, *failure) {
	k := cacheKey{zone, dns.TypeDNSKEY}
	secure := func(keys []*dns.DNSKEY, own bound, cached bool, tag uint16, alg uint8) (trust, *failure) {
		s.linked(zone, tag, alg)
		b := bound{earlier(own.expires, above.expires), earlier(own.sigExpires, above.sigExpires)}
		s.rely(zone, b.sigExpires)
		return trust{zone: zone, keys: keys, ds: dsset, bound: b, cached: cached}, nil
	}
	msg, f := s.get(k)
	if f != nil {
		return trust{}, f
	}
	missing := func(why string) (trust, *failure) {
		return trust{}, bogus(dns.ExtendedErrorCodeDNSKEYMissing, "%s DNSKEY: %s", zone, why)
	}
	set := find(group(msg.Answer), zone, dns.TypeDNSKEY)
	if set == nil {
		return missing("none returned")
	}
	if len(set.rrs) > s.v.limits.KeysPerZone {
		return trust{}, s.exceed(dns.ExtendedErrorCodeDNSBogus, "keys per zone")
	}
	var keys []*dns.DNSKEY
	byTag := map[uint16][]*dns.DNSKEY{}
	for _, rr := range set.rrs {
		key, ok := rr.(*dns.DNSKEY)
		// A revoked key neither matches a DS nor signs anything else, and an
		// RSA key too small to verify with is no key at all: a zone with only
		// such keys is bogus, since size is not an unsupported algorithm.
		if !ok || key.Flags&dns.ZONE == 0 || key.Flags&dns.REVOKE != 0 || key.Protocol != 3 || weakRSA(key) {
			continue
		}
		keys = append(keys, key)
		byTag[key.KeyTag()] = append(byTag[key.KeyTag()], key)
	}
	var trusted []*dns.DNSKEY
	for _, ds := range usableDS(dsset) {
		candidates := byTag[ds.KeyTag]
		if len(candidates) > s.v.limits.KeysPerTag {
			return trust{}, s.exceed(dns.ExtendedErrorCodeDNSBogus, "keys per tag")
		}
		for _, key := range candidates {
			if key.Algorithm != ds.Algorithm {
				continue
			}
			if s.digests >= s.v.limits.DSDigests {
				return trust{}, s.exceed(dns.ExtendedErrorCodeDNSBogus, "DS digests")
			}
			s.digests++
			if got := s.v.toDS(key, ds.DigestType); got != nil && strings.EqualFold(got.Digest, ds.Digest) && !slices.Contains(trusted, key) {
				trusted = append(trusted, key)
			}
		}
	}
	if len(trusted) == 0 {
		return missing("no key matches the DS set")
	}
	p, f := s.verify(set, zone, trusted)
	if f != nil {
		return trust{}, f
	}
	own := bound{earlier(s.now.Add(p.ttl), above.expires), earlier(p.expires, above.sigExpires)}
	s.store(k, &entry{keys: keys, expires: own.expires, sigExpires: own.sigExpires, keyTag: p.keyTag, algorithm: p.algorithm})
	return secure(keys, own, false, p.keyTag, p.algorithm)
}

// matches reports whether some DS names one of keys.
func (s *session) matches(keys []*dns.DNSKEY, dsset []*dns.DS) bool {
	for _, ds := range usableDS(dsset) {
		for _, key := range keys {
			if key.KeyTag() != ds.KeyTag || key.Algorithm != ds.Algorithm {
				continue
			}
			if got := s.v.toDS(key, ds.DigestType); got != nil && strings.EqualFold(got.Digest, ds.Digest) {
				return true
			}
		}
	}
	return false
}

// verifyIn verifies set with the keys of the zone t. A signature by a key that
// cached keys do not include may mean the zone rolled its keys since, so they
// are fetched once more before the data is called bogus. Whatever happens to
// that fetch, data that failed against keys at hand is never merely transient.
func (s *session) verifyIn(set *rrset, t trust) (proof, *failure) {
	keys, again := s.refetched[t.zone]
	if !again {
		keys = t.keys
	}
	p, f := s.verify(set, t.zone, keys)
	if f == nil || !f.unknownKey || !t.cached || again {
		return p, f
	}
	keys = s.rollover(t)
	s.refetched[t.zone] = keys
	p, after := s.verify(set, t.zone, keys)
	if after != nil && after.transient {
		return proof{}, f
	}
	return p, after
}

// minRefetchInterval is how soon after fetching a zone's keys again over one
// route they may be fetched over it once more.
const minRefetchInterval = 10 * time.Second

// refetches records when keys were last fetched again, by source, so that one
// route cannot hold back another's.
type refetches struct {
	mu   sync.Mutex
	last map[flightKey]time.Time
}

func (r *refetches) recent(k flightKey, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	last, ok := r.last[k]
	return ok && now.Sub(last) < minRefetchInterval
}

// done records a finished fetch. Recording the end, not the start, lets lookups
// that arrive while it is under way share it.
func (r *refetches) done(k flightKey, now time.Time, limit int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.last) >= limit {
		for old, last := range r.last {
			if now.Sub(last) >= minRefetchInterval {
				delete(r.last, old)
			}
		}
		// Full of live entries: forget only the oldest, so that no route
		// can refetch early by filling the table.
		if len(r.last) >= limit {
			var oldest flightKey
			var at time.Time
			for old, last := range r.last {
				if at.IsZero() || last.Before(at) {
					oldest, at = old, last
				}
			}
			delete(r.last, oldest)
		}
	}
	if r.last == nil {
		r.last = map[flightKey]time.Time{}
	}
	r.last[k] = now
}

// rollover returns the keys of t's zone to try after an unknown-key failure:
// those just fetched, or else the newest that are cached.
func (s *session) rollover(t trust) []*dns.DNSKEY {
	k := cacheKey{t.zone, dns.TypeDNSKEY}
	source, _ := s.ctx.Value(sourceKey{}).(string)
	id := flightKey{source, k}
	if !s.v.refetches.recent(id, s.v.now()) {
		delete(s.futures, k)
		fresh, f := s.fetchKeys(t.zone, t.ds, t.bound)
		s.v.refetches.done(id, s.v.now(), s.v.limits.CacheEntries)
		if f == nil {
			return fresh.keys
		}
	}
	if e := s.v.cache.get(k, s.now); e != nil && s.matches(e.keys, t.ds) {
		return e.keys
	}
	return t.keys
}

// delegation authenticates what the secure zone z says about a DS at name.
func (s *session) delegation(name string, z trust) (*entry, *failure) {
	k := cacheKey{name, dns.TypeDS}
	if e := s.lookup(k); e != nil {
		s.rely("", e.sigExpires)
		return e, nil
	}
	msg, f := s.get(k)
	if f != nil {
		return nil, f
	}
	answer := group(msg.Answer)

	found := func(state dsState, ds []*dns.DS, p proof, why unsigned) (*entry, *failure) {
		e := &entry{
			state: state, ds: ds, why: why,
			expires:    earlier(s.now.Add(p.ttl), z.bound.expires),
			sigExpires: earlier(p.expires, z.bound.sigExpires),
		}
		s.store(k, e)
		return e, nil
	}
	if set := find(answer, name, dns.TypeDS); set != nil {
		p, f := s.verifyIn(set, z)
		if f != nil {
			return nil, f
		}
		if p.labels != ownerLabels(name) {
			return nil, bogus(dns.ExtendedErrorCodeDNSBogus, "%s DS: wildcard expansion", name)
		}
		var ds []*dns.DS
		for _, rr := range set.rrs {
			if d, ok := rr.(*dns.DS); ok {
				ds = append(ds, d)
			}
		}
		if len(usableDS(ds)) == 0 {
			return found(dsInsecure, nil, p, unsupportedDS)
		}
		return found(dsSecure, ds, p, 0)
	}
	// An alias at name, or a DNAME above it, also rules out a zone cut.
	for _, set := range answer {
		if (set.rtype == dns.TypeCNAME && set.name == name) || (set.rtype == dns.TypeDNAME && below(name, set.name)) {
			p, f := s.verifyIn(set, z)
			if f == nil && p.labels < ownerLabels(set.name) {
				// Without this a replayed wildcard would hide a delegation.
				var d *denial
				if d, f = s.denial(group(msg.Ns), z); f == nil {
					var optOut bool
					if optOut, f = d.wildcard(set.name, p.labels); f == nil {
						// The fact holds no longer than the proof of it.
						p.ttl, p.expires = min(p.ttl, d.ttl), earlier(p.expires, d.expires)
						if optOut {
							return found(dsInsecure, nil, p, noDSByOptOut)
						}
					}
				}
			}
			if f != nil {
				return nil, f
			}
			return found(dsNotCut, nil, p, 0)
		}
	}
	d, f := s.denial(group(msg.Ns), z)
	if f != nil {
		return nil, f
	}
	state, f := d.delegation(name)
	if f != nil {
		return nil, f
	}
	var why unsigned
	if state == dsInsecure {
		switch {
		case len(d.nsec3) == 0:
			why = noDSByNSEC
		case d.match3(name) != nil:
			why = noDSByNSEC3
		default:
			why = noDSByOptOut
		}
	}
	return found(state, nil, proof{ttl: d.ttl, expires: d.expires}, why)
}
