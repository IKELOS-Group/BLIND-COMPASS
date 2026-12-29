package dnssec

import (
	"slices"
	"time"

	"github.com/miekg/dns"
)

// coveredRecord is one authenticated record and the bounds its signature puts
// on its TTL.
type coveredRecord struct {
	rr      dns.RR
	origTTL uint32
	expires time.Time
}

type coverage struct {
	answer, authority []coveredRecord
}

// cover collects what was verified: each proven RRset with the signature that
// proved it, and each CNAME synthesised from a proven DNAME.
func cover(a answer, authority []*rrset) *coverage {
	var c coverage
	add := func(to *[]coveredRecord, set, signed *rrset) {
		if signed.proven == nil {
			return
		}
		rrs := set.rrs
		if set == signed {
			rrs = append(rrs[:len(rrs):len(rrs)], signed.sig)
		}
		for _, rr := range rrs {
			*to = append(*to, coveredRecord{rr, signed.proven.origTTL, signed.proven.expires})
		}
	}
	for _, set := range a.sets {
		if dname := a.synthesised[set]; dname != nil {
			add(&c.answer, set, dname)
		} else {
			add(&c.answer, set, set)
		}
	}
	for _, set := range authority {
		add(&c.authority, set, set)
	}
	return &c
}

// Clamp returns response as far as result, its verdict from Validate, vouches
// for it. The response is not modified.
//
// For a Secure result the answer and authority sections keep only records that
// were authenticated (of the RRSIGs, the one that verified), each with its TTL
// lowered to at most the signature's original TTL and the time left until the
// signature expires. Every additional record except OPT is dropped, and AD is
// set. The caller removes RRSIG and NSEC records for clients that did not ask.
//
// An Insecure response keeps all its records, with AD cleared; those that did
// verify along the way have their TTLs lowered in the same way. A Bogus one
// yields nil.
func (v *Validator) Clamp(response *dns.Msg, result Result) *dns.Msg {
	if response == nil || result.Status == Bogus || (result.Status == Secure && result.covered == nil) {
		return nil
	}
	out := response.Copy()
	out.AuthenticatedData = result.Status == Secure
	if result.covered == nil {
		return out
	}
	secure := result.Status == Secure
	now := v.now()
	keep := func(rrs []dns.RR, covered []coveredRecord) []dns.RR {
		var kept []dns.RR
		for _, rr := range rrs {
			// The same record twice is one record.
			if secure && slices.ContainsFunc(kept, func(k dns.RR) bool { return dns.IsDuplicate(k, rr) }) {
				continue
			}
			verified := false
			for _, c := range covered {
				if !dns.IsDuplicate(rr, c.rr) {
					continue
				}
				left := max(c.expires.Sub(now)/time.Second, 0)
				h := rr.Header()
				h.Ttl = uint32(min(time.Duration(min(h.Ttl, c.origTTL)), left))
				verified = true
				break
			}
			if verified || !secure {
				kept = append(kept, rr)
			}
		}
		return kept
	}
	out.Answer = keep(out.Answer, result.covered.answer)
	out.Ns = keep(out.Ns, result.covered.authority)
	if !secure {
		return out
	}
	var extra []dns.RR
	for _, rr := range out.Extra {
		if rr.Header().Rrtype == dns.TypeOPT {
			extra = append(extra, rr)
		}
	}
	out.Extra = extra
	return out
}
