package dnssec

import (
	"time"

	"github.com/miekg/dns"
)

// rrset is a class IN RRset with its signatures. Records are private copies
// with canonical owner names.
type rrset struct {
	name  string
	rtype uint16
	rrs   []dns.RR
	sigs  []*dns.RRSIG
	// sig and proven are set once a signature has verified.
	sig    *dns.RRSIG
	proven *proof
}

// group collects records into RRsets. Signatures covering nothing are dropped.
func group(records []dns.RR) []*rrset {
	type key struct {
		name  string
		rtype uint16
	}
	index := map[key]*rrset{}
	var sets []*rrset
	var sigs []*dns.RRSIG
	for _, rr := range records {
		h := rr.Header()
		if h.Class != dns.ClassINET || h.Rrtype == dns.TypeOPT {
			continue
		}
		c := dns.Copy(rr)
		c.Header().Name = dns.CanonicalName(h.Name)
		if sig, ok := c.(*dns.RRSIG); ok {
			sigs = append(sigs, sig)
			continue
		}
		k := key{c.Header().Name, h.Rrtype}
		set := index[k]
		if set == nil {
			set = &rrset{name: k.name, rtype: k.rtype}
			index[k] = set
			sets = append(sets, set)
		}
		set.rrs = append(set.rrs, c)
	}
	for _, sig := range sigs {
		if set := index[key{sig.Hdr.Name, sig.TypeCovered}]; set != nil {
			set.sigs = append(set.sigs, sig)
		}
	}
	return sets
}

func find(sets []*rrset, name string, rtype uint16) *rrset {
	for _, s := range sets {
		if s.name == name && s.rtype == rtype {
			return s
		}
	}
	return nil
}

func supportedAlgorithm(a uint8) bool {
	switch a {
	case dns.RSASHA1, dns.RSASHA1NSEC3SHA1, dns.RSASHA256, dns.RSASHA512,
		dns.ECDSAP256SHA256, dns.ECDSAP384SHA384, dns.ED25519:
		return true
	}
	return false
}

// supportedDigest lists usable DS digest types. Type 5 must never be passed to
// ToDS: the library computes SHA-512 for it, but IANA assigns it to GOST.
func supportedDigest(d uint8) bool {
	return d == dns.SHA1 || d == dns.SHA256 || d == dns.SHA384
}

// proof describes the signature that authenticated an RRset.
type proof struct {
	labels  int
	origTTL uint32
	ttl     time.Duration
	expires time.Time
	// The key whose signature verified.
	keyTag    uint16
	algorithm uint8
}

// inWindow compares a signature's times with now in RFC 1982 serial
// arithmetic: the signature is over once now reaches its expiration.
func inWindow(sig *dns.RRSIG, now time.Time) bool {
	t := uint32(now.Unix())
	return int32(sig.Expiration-sig.Inception) >= 0 && int32(t-sig.Inception) >= 0 && int32(sig.Expiration-t) > 0
}

func timeFailure(sig *dns.RRSIG, now time.Time, set *rrset) *failure {
	what := set.name + " " + dns.TypeToString[set.rtype]
	switch {
	case int32(sig.Expiration-sig.Inception) < 0:
		return bogus(dns.ExtendedErrorCodeSignatureExpiredBeforeValid, "%s: signature expires before inception", what)
	case int32(sig.Expiration-uint32(now.Unix())) <= 0:
		return bogus(dns.ExtendedErrorCodeSignatureExpired, "%s: signature expired", what)
	}
	return bogus(dns.ExtendedErrorCodeSignatureNotYetValid, "%s: signature not yet valid", what)
}

// verify authenticates set with the keys of zone and records the reliance.
func (s *session) verify(set *rrset, zone string, keys []*dns.DNSKEY) (proof, *failure) {
	if s.limit != nil {
		return proof{}, s.limit
	}
	if err := s.ctx.Err(); err != nil {
		return proof{}, &failure{code: dns.ExtendedErrorCodeNetworkError, reason: "validation cancelled", transient: true}
	}
	what := set.name + " " + dns.TypeToString[set.rtype]
	var first *failure
	note := func(f *failure) {
		if first == nil {
			first = f
		}
	}
	labels := ownerLabels(set.name)
	attempts, unknown := 0, false
	for _, sig := range set.sigs {
		switch {
		case sig.TypeCovered != set.rtype || dns.CanonicalName(sig.SignerName) != zone || !dns.IsSubDomain(zone, set.name):
			note(bogus(dns.ExtendedErrorCodeDNSBogus, "%s: wrong signer", what))
			continue
		case int(sig.Labels) > labels || int(sig.Labels) < dns.CountLabel(zone):
			note(bogus(dns.ExtendedErrorCodeDNSBogus, "%s: invalid signature label count", what))
			continue
		case !supportedAlgorithm(sig.Algorithm):
			note(bogus(dns.ExtendedErrorCodeUnsupportedDNSKEYAlgorithm, "%s: unsupported algorithm", what))
			continue
		case !inWindow(sig, s.now):
			note(timeFailure(sig, s.now, set))
			continue
		}
		var candidates []*dns.DNSKEY
		for _, k := range keys {
			if k.Algorithm == sig.Algorithm && k.KeyTag() == sig.KeyTag {
				candidates = append(candidates, k)
			}
		}
		if len(candidates) > s.v.limits.KeysPerTag {
			return proof{}, s.exceed(dns.ExtendedErrorCodeDNSBogus, "keys per tag")
		}
		if len(candidates) == 0 {
			unknown = true
			note(bogus(dns.ExtendedErrorCodeDNSKEYMissing, "%s: no key for signature", what))
		}
		for _, k := range candidates {
			if attempts >= s.v.limits.SigsPerRRset {
				return proof{}, s.exceed(dns.ExtendedErrorCodeDNSBogus, "signatures per RRset")
			}
			attempts++
			if s.verifications >= s.v.limits.Verifications {
				return proof{}, s.exceed(dns.ExtendedErrorCodeDNSBogus, "signature verifications")
			}
			s.verifications++
			if sig.Verify(k, set.rrs) != nil {
				note(bogus(dns.ExtendedErrorCodeDNSBogus, "%s: signature does not verify", what))
				continue
			}
			left := time.Duration(int32(sig.Expiration-uint32(s.now.Unix()))) * time.Second
			ttl := sig.OrigTtl
			for _, rr := range set.rrs {
				ttl = min(ttl, rr.Header().Ttl)
			}
			p := proof{
				labels:    int(sig.Labels),
				keyTag:    sig.KeyTag,
				algorithm: sig.Algorithm,
				origTTL:   sig.OrigTtl,
				ttl:       min(time.Duration(ttl)*time.Second, left),
				expires:   time.Unix(s.now.Unix(), 0).Add(left),
			}
			s.rely(zone, p.expires)
			set.sig, set.proven = sig, &p
			return p, nil
		}
	}
	if first == nil {
		first = bogus(dns.ExtendedErrorCodeRRSIGsMissing, "%s: RRSIG missing", what)
	}
	failed := *first
	failed.unknownKey = unknown
	return proof{}, &failed
}
