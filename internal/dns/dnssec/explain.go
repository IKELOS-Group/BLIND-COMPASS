package dnssec

import (
	"cmp"
	"context"
	"slices"

	"github.com/miekg/dns"
)

// The steps of a validation that an End can name.
const (
	StepAnchor    = "trust anchor"
	StepDNSKEY    = "DNSKEY"
	StepDS        = "DS"
	StepSignature = "signature"
	StepDenial    = "denial of existence"
	StepResponse  = "response"
)

// Chain accounts for a verdict.
type Chain struct {
	// Links are the zones validated, from the trust anchor downwards.
	Links []Link
	// Signatures are those verified over the response itself.
	Signatures []Signature
	// End says where and why the chain stopped short of a secure verdict: nil
	// for a secure one.
	End *End
}

// Link is a validated zone and the key that signed its DNSKEY set.
type Link struct {
	Zone      string
	KeyTag    uint16
	Algorithm uint8
}

// Signature is a verified signature over records of the response.
type Signature struct {
	Name      string
	Type      uint16
	Signer    string
	KeyTag    uint16
	Algorithm uint8
}

// End is where an insecure or bogus verdict was reached.
type End struct {
	Zone, Step, Reason string
}

// ValidateExplained is Validate with an account of how the verdict was reached,
// for diagnostics. Validate itself collects none.
func (v *Validator) ValidateExplained(ctx context.Context, question dns.Question, response *dns.Msg, fetch FetchFunc) (Result, *Chain) {
	s := v.newSession(ctx, fetch)
	defer s.cancel()
	chain := &Chain{}
	s.explain = chain
	insecure, f := s.validate(question, response)
	status := Secure
	if insecure {
		status = Insecure
	}
	result := s.result(status, f)
	switch result.Status {
	case Secure:
		chain.End = nil
	case Bogus:
		if s.limit != nil {
			f = s.limit
		}
		chain.End = &End{Zone: f.zone, Step: cmp.Or(f.step, StepResponse), Reason: f.reason}
	}
	slices.SortFunc(chain.Links, func(a, b Link) int {
		return cmp.Or(cmp.Compare(dns.CountLabel(a.Zone), dns.CountLabel(b.Zone)), cmp.Compare(a.Zone, b.Zone))
	})
	return result, chain
}

// at records where f happened, unless that is already known.
func at(f *failure, zone, step string) *failure {
	if f != nil && f.step == "" {
		f.zone, f.step = zone, step
	}
	return f
}

// linked notes a zone as validated.
func (s *session) linked(zone string, tag uint16, alg uint8) {
	if s.explain == nil || slices.ContainsFunc(s.explain.Links, func(l Link) bool { return l.Zone == zone }) {
		return
	}
	s.explain.Links = append(s.explain.Links, Link{zone, tag, alg})
}

// signed notes a verified signature over part of the response.
func (s *session) signed(set *rrset, signer string, p proof) {
	if s.explain != nil {
		s.explain.Signatures = append(s.explain.Signatures, Signature{set.name, set.rtype, signer, p.keyTag, p.algorithm})
	}
}

// unsecured notes why something is insecure. The first reason stands.
func (s *session) unsecured(zone, step, reason string) {
	if s.explain != nil && s.explain.End == nil {
		s.explain.End = &End{zone, step, reason}
	}
}

// unsigned is why a delegation is insecure.
type unsigned uint8

const (
	noDSByNSEC unsigned = iota + 1
	noDSByNSEC3
	noDSByOptOut
	unsupportedDS
)

func (u unsigned) describe(name string) string {
	switch u {
	case noDSByNSEC:
		return "no DS for " + name + ", proven by NSEC"
	case noDSByNSEC3:
		return "no DS for " + name + ", proven by NSEC3"
	case noDSByOptOut:
		return "no DS for " + name + ": it lies in an NSEC3 opt-out range"
	}
	return "the DS set of " + name + " uses no supported algorithm and digest"
}
