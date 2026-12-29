package dnssec

import (
	"context"
	"slices"

	"github.com/miekg/dns"
)

// Validate decides whether response, a resolver's DO=1 CD=1 answer to
// question, is secure, insecure or bogus. The response is not modified and its
// AD bit is ignored.
//
// The verdict covers the answer section and, for negative and wildcard
// answers, the authority records forming the proof (including any SOA of a
// negative answer). Other authority records and the additional section are not
// authenticated; callers should drop them before presenting data as secure.
func (v *Validator) Validate(ctx context.Context, question dns.Question, response *dns.Msg, fetch FetchFunc) Result {
	s := v.newSession(ctx, fetch)
	defer s.cancel()
	insecure, f := s.validate(question, response)
	if insecure {
		return s.result(Insecure, f)
	}
	return s.result(Secure, f)
}

// answer is the analysed answer section.
type answer struct {
	sets []*rrset
	// synthesised maps each CNAME derived from a DNAME, which carries no
	// signature, to that DNAME.
	synthesised map[*rrset]*rrset
	// name is where the alias chain ends; negative reports that it has no
	// data of the queried type.
	name     string
	negative bool
}

func (s *session) follow(qname string, qtype uint16, sets []*rrset) (answer, *failure) {
	a := answer{sets: sets, synthesised: map[*rrset]*rrset{}, name: qname}
	// followed holds the RRsets on the chain from the question to its end; an
	// answer may hold nothing else.
	followed := map[*rrset]bool{}
	done := func() (answer, *failure) {
		for _, set := range sets {
			if !followed[set] {
				return a, bogus(dns.ExtendedErrorCodeDNSBogus, "%s %s: not part of the answer chain", set.name, dns.TypeToString[set.rtype])
			}
		}
		return a, nil
	}
	for hops := 0; ; hops++ {
		if hops > s.v.limits.CNAMEHops {
			return a, s.exceed(dns.ExtendedErrorCodeDNSBogus, "CNAME chain length")
		}
		var dname, cname *rrset
		data := false
		for _, set := range sets {
			if set.rtype == dns.TypeDNAME && below(a.name, set.name) {
				if dname != nil {
					return a, bogus(dns.ExtendedErrorCodeDNSBogus, "%s: more than one DNAME applies", a.name)
				}
				dname = set
			}
			if set.name != a.name {
				continue
			}
			if set.rtype == dns.TypeCNAME {
				cname = set
			}
			if set.rtype == qtype || qtype == dns.TypeANY {
				data = true
			}
		}
		target := ""
		if cname != nil {
			c, ok := cname.rrs[0].(*dns.CNAME)
			if !ok || len(cname.rrs) != 1 {
				return a, bogus(dns.ExtendedErrorCodeDNSBogus, "%s: invalid CNAME RRset", a.name)
			}
			target = dns.CanonicalName(c.Target)
		}
		// follow records the alias used for this hop.
		use := func(set *rrset) {
			if set != nil {
				followed[set] = true
			}
		}
		switch {
		case dname != nil:
			// A trust anchor below the DNAME's owner vouches for what is under
			// it; nothing above the anchor may redirect that.
			if anchor, _ := s.anchorFor(a.name); anchor != "" && !dns.IsSubDomain(anchor, dname.name) {
				return a, bogus(dns.ExtendedErrorCodeDNSBogus, "%s: DNAME above the trust anchor %s", a.name, anchor)
			}
			use(dname)
			use(cname)
			d, ok := dname.rrs[0].(*dns.DNAME)
			if !ok || len(dname.rrs) != 1 {
				return a, bogus(dns.ExtendedErrorCodeDNSBogus, "%s: invalid DNAME RRset", dname.name)
			}
			prefix := a.name
			if dname.name != "." {
				prefix = a.name[:len(a.name)-len(dname.name)]
			}
			synth := dns.CanonicalName(d.Target)
			if synth == "." {
				synth = prefix
			} else {
				synth = prefix + synth
			}
			if _, ok := dns.IsDomainName(synth); !ok {
				return a, bogus(dns.ExtendedErrorCodeDNSBogus, "%s: DNAME result too long", a.name)
			}
			if cname != nil {
				if target != synth {
					return a, bogus(dns.ExtendedErrorCodeDNSBogus, "%s: CNAME does not follow from DNAME", a.name)
				}
				a.synthesised[cname] = dname
			}
			if qtype == dns.TypeCNAME && cname != nil {
				return done()
			}
			a.name = synth
		case data:
			for _, set := range sets {
				if set.name == a.name && (set.rtype == qtype || qtype == dns.TypeANY) {
					use(set)
				}
			}
			return done()
		case cname != nil:
			use(cname)
			a.name = target
		default:
			a.negative = true
			return done()
		}
	}
}

// signers lists, deepest first, the zones that claim to have signed set. The
// claims only guide what to fetch ahead: which zone must have signed is decided
// by walking to the name itself.
func signers(set *rrset) []string {
	var out []string
	for _, sig := range set.sigs {
		z := dns.CanonicalName(sig.SignerName)
		// A DS lives in the parent, so its signer is a proper ancestor.
		if !dns.IsSubDomain(z, set.name) || (set.rtype == dns.TypeDS && z == set.name && z != ".") || slices.Contains(out, z) {
			continue
		}
		out = append(out, z)
	}
	slices.SortFunc(out, func(a, b string) int { return dns.CountLabel(b) - dns.CountLabel(a) })
	return out
}

// proofName is the name whose chain must show that unsigned data is allowed.
func proofName(name string, rtype uint16) string {
	if rtype == dns.TypeDS {
		return parent(name)
	}
	return name
}

// negativeSigners lists the zones that may have signed a denial for name.
func negativeSigners(name string, qtype uint16, authority []*rrset) []string {
	var out []string
	for _, set := range authority {
		if set.rtype != dns.TypeNSEC && set.rtype != dns.TypeNSEC3 && set.rtype != dns.TypeSOA {
			continue
		}
		for _, sig := range set.sigs {
			z := dns.CanonicalName(sig.SignerName)
			if !dns.IsSubDomain(z, name) || (qtype == dns.TypeDS && z == name && z != ".") || slices.Contains(out, z) {
				continue
			}
			out = append(out, z)
		}
	}
	slices.SortFunc(out, func(a, b string) int { return dns.CountLabel(b) - dns.CountLabel(a) })
	return out
}

func (s *session) validate(q dns.Question, m *dns.Msg) (insecure bool, f *failure) {
	unusable := func(why string) (bool, *failure) {
		return false, &failure{code: dns.ExtendedErrorCodeNetworkError, reason: why, transient: true}
	}
	switch {
	case m == nil:
		return unusable("no response")
	case m.Truncated:
		return unusable("truncated response")
	case m.Rcode != dns.RcodeSuccess && m.Rcode != dns.RcodeNameError:
		return unusable("response code " + dns.RcodeToString[m.Rcode])
	}
	// RFC 9824 section 3.5: the caller must answer FORMERR and not forward.
	if q.Qtype == dns.TypeNXNAME {
		return false, bogus(dns.ExtendedErrorCodeInvalidQueryType, "NXNAME cannot be queried")
	}
	qname := dns.CanonicalName(q.Name)
	if len(m.Question) != 1 || dns.CanonicalName(m.Question[0].Name) != qname ||
		m.Question[0].Qtype != q.Qtype || m.Question[0].Qclass != q.Qclass {
		return false, bogus(dns.ExtendedErrorCodeDNSBogus, "response does not match the question")
	}
	// Signatures are not themselves signed, so RRSIG queries cannot be checked.
	if q.Qclass != dns.ClassINET || q.Qtype == dns.TypeRRSIG {
		s.unsecured(qname, StepResponse, "queries of this class or type cannot be validated")
		return true, nil
	}
	if s.v.negativeAnchor(qname) {
		s.unsecured(qname, StepAnchor, s.v.unanchored(qname))
		return true, nil
	}
	if len(m.Answer)+len(m.Ns) > s.v.limits.Records {
		return false, s.exceed(dns.ExtendedErrorCodeDNSBogus, "records")
	}
	authority := group(m.Ns)
	a, f := s.follow(qname, q.Qtype, group(m.Answer))
	if f != nil {
		return false, f
	}
	if !a.negative && m.Rcode == dns.RcodeNameError {
		return false, bogus(dns.ExtendedErrorCodeDNSBogus, "NXDOMAIN with an answer")
	}

	// One parallel round for everything the signatures show will be needed.
	for _, set := range a.sets {
		if a.synthesised[set] != nil {
			continue
		}
		s.prefetchSigned(proofName(set.name, set.rtype), deepest(signers(set)))
	}
	negative := negativeSigners(a.name, q.Qtype, authority)
	if a.negative {
		s.prefetchSigned(proofName(a.name, q.Qtype), deepest(negative))
	}

	// A part that could not be checked does not end the search for one that
	// fails: the response is transient only if nothing in it does.
	var unfetched *failure
	for _, set := range a.sets {
		if a.synthesised[set] != nil {
			continue
		}
		unsigned, f := s.validateSet(set, authority)
		if f != nil {
			if !f.transient {
				return false, f
			}
			unfetched = f
		}
		insecure = insecure || unsigned
	}
	if a.negative {
		unsigned, f := s.validateNegative(a.name, q.Qtype, m.Rcode, authority)
		if f != nil {
			return false, f
		}
		insecure = insecure || unsigned
	}
	if unfetched != nil {
		return false, unfetched
	}
	s.covered = cover(a, authority)
	return insecure, nil
}

// deepest returns the first of zones listed deepest first, or "".
func deepest(zones []string) string {
	if len(zones) == 0 {
		return ""
	}
	return zones[0]
}

func (s *session) validateSet(set *rrset, authority []*rrset) (insecure bool, f *failure) {
	if s.v.negativeAnchor(set.name) {
		s.unsecured(set.name, StepAnchor, s.v.unanchored(set.name))
		return true, nil
	}
	name := proofName(set.name, set.rtype)
	return s.settle(name, deepest(signers(set)), func(t trust) (bool, *failure) {
		p, f := s.verifyIn(set, t)
		if f != nil {
			return false, at(f, t.zone, StepSignature)
		}
		s.signed(set, t.zone, p)
		if p.labels < ownerLabels(set.name) {
			d, f := s.denial(authority, t)
			if f != nil {
				return false, at(f, t.zone, StepDenial)
			}
			insecure, f := d.wildcard(set.name, p.labels)
			return insecure, at(f, t.zone, StepDenial)
		}
		return false, nil
	})
}

// vouches reports whether signatures by signer can settle data about name: no
// trust anchor lies between the two.
func (s *session) vouches(signer, name string) bool {
	anchor, _ := s.anchorFor(name)
	return signer != "" && anchor != "" && dns.IsSubDomain(anchor, signer) && !s.v.negativeAnchor(name)
}

// prefetchSigned is prefetch for data about name that claims to be signed by
// signer: the chain to the signer is all that settle should need.
func (s *session) prefetchSigned(name, signer string) {
	if s.vouches(signer, name) {
		name = signer
	}
	s.prefetch(name, signer)
}

// settle checks data about name against the zone that must have signed it. A
// securely chained signer whose check passes is enough, as a signature by a
// secure ancestor shows the name is in its authority; this costs nothing once
// the signer's keys are cached. In every other case, and always before calling
// anything insecure, the zone is found by walking to the name itself, so that
// what a response claims about its signer cannot lower the bar.
func (s *session) settle(name, signer string, check func(trust) (bool, *failure)) (insecure bool, f *failure) {
	var tried string
	var failed *failure
	if s.vouches(signer, name) {
		if t, f := s.walk(signer); f == nil && !t.insecure && t.zone == signer {
			insecure, failed = check(t)
			if failed == nil && !insecure {
				return false, nil
			}
			tried = signer
		}
	}
	t, f := s.walk(name)
	// Data that failed to verify stays failed when the walk cannot be finished.
	if f != nil && f.transient && failed != nil && !failed.transient {
		return false, failed
	}
	if f != nil || t.insecure {
		return f == nil, f
	}
	if t.zone != tried {
		insecure, failed = check(t)
	}
	// Signed, yet insecure: only an opt-out range leaves room for that.
	if insecure && failed == nil && s.explain != nil {
		s.unsecured(t.zone, StepDenial, "an NSEC3 opt-out range in "+t.zone+" could hide an unsigned delegation")
	}
	return insecure, failed
}

func (s *session) validateNegative(name string, qtype uint16, rcode int, authority []*rrset) (insecure bool, f *failure) {
	if s.v.negativeAnchor(name) {
		s.unsecured(name, StepAnchor, s.v.unanchored(name))
		return true, nil
	}
	return s.settle(proofName(name, qtype), deepest(negativeSigners(name, qtype, authority)), func(t trust) (bool, *failure) {
		for _, set := range authority {
			if set.rtype != dns.TypeSOA {
				continue
			}
			if set.name != t.zone {
				return false, at(bogus(dns.ExtendedErrorCodeDNSBogus, "%s: SOA does not belong to %s", set.name, t.zone), t.zone, StepDenial)
			}
			p, f := s.verifyIn(set, t)
			if f != nil {
				return false, at(f, t.zone, StepSignature)
			}
			s.signed(set, t.zone, p)
		}
		d, f := s.denial(authority, t)
		if f != nil {
			return false, at(f, t.zone, StepDenial)
		}
		var insecure bool
		if rcode == dns.RcodeNameError {
			insecure, f = d.nxdomain(name)
		} else {
			insecure, f = d.nodata(name, qtype)
		}
		return insecure, at(f, t.zone, StepDenial)
	})
}
