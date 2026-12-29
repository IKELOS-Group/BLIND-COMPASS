package upstream

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand/v2"

	"github.com/miekg/dns"

	"blind-compass/internal/dns/dnssec"
	"blind-compass/internal/model"
)

// cannotCarry is how a route that loses the large probe is described.
const cannotCarry = "cannot carry DNSSEC answers larger than 1232 bytes"

// An admission burst is eight probes either way. With our own validator it
// asks whether a route carries DNSSEC material intact; without one the
// upstream is the only validator, so it asks whether the resolver validates.

type probeKind uint8

const (
	probePlain  probeKind = iota // loss and latency only
	probeSigned                  // without a validator: must come back with AD
	probeBogus                   // without a validator: must be SERVFAIL
	probeProof                   // small, and must validate
	probeBulk                    // large, must validate, and not timed
)

type admissionProbe struct {
	kind  probeKind
	name  string
	qtype uint16
}

// admissionProbes is the burst for one route.
func (e *Engine) admissionProbes(validating bool) []admissionProbe {
	probes := make([]admissionProbe, 0, burstSize)
	if validating {
		var label [6]byte
		for i := range label {
			label[i] = byte(rand.Uint32())
		}
		missing := "bc-" + hex.EncodeToString(label[:]) + "." + dns.Fqdn(e.opts.SignedName)
		probes = append(probes,
			admissionProbe{probeProof, e.opts.SignedName, dns.TypeA},
			admissionProbe{probeProof, e.opts.SignedName, dns.TypeDS},
			admissionProbe{probeProof, missing, dns.TypeA},
			// The root's keys are over 1232 bytes, and every cold validation
			// needs them: a route that cannot bring them back is of no use.
			admissionProbe{probeBulk, e.opts.KeyZone, dns.TypeDNSKEY})
	} else {
		probes = append(probes,
			admissionProbe{probeSigned, e.opts.SignedName, dns.TypeA},
			admissionProbe{probeBogus, e.opts.BogusName, dns.TypeA})
	}
	names := e.opts.ProbeNames
	offset := rand.IntN(len(names))
	for i := 0; len(probes) < burstSize; i++ {
		probes = append(probes, admissionProbe{probePlain, names[(offset+i)%len(names)], dns.TypeA})
	}
	return probes
}

// query is the probe as sent. With a validator nothing leaves without CD.
func (p admissionProbe) query(validating bool) (*dns.Msg, error) {
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(p.name), p.qtype)
	if validating {
		q.CheckingDisabled = true
		q.SetEdns0(udpPayloadSize, true)
	} else {
		q.AuthenticatedData = true
	}
	return prepare(q)
}

func (p admissionProbe) String() string {
	return dns.Fqdn(p.name) + " " + dns.TypeToString[p.qtype]
}

// validateOn judges a reply from r with the daemon's validator, fetching the
// chain of trust over that same route. It does not need r to be admitted.
func (e *Engine) validateOn(ctx context.Context, t *tunnel, set settings, d model.TunnelDialer, r *route, purpose string, q, resp *dns.Msg) dnssec.Result {
	ctx, cancel := context.WithTimeout(ctx, 3*set.probeTimeout())
	defer cancel()
	fetch := func(ctx context.Context, name string, qtype uint16) (*dns.Msg, error) {
		out, err := admissionProbe{name: name, qtype: qtype}.query(true)
		if err != nil {
			return nil, err
		}
		c, cancel := context.WithTimeout(ctx, set.probeTimeout())
		defer cancel()
		return e.send(c, t, set, d, r, out)
	}
	// Keyed by route, so that one route is never judged on another's reply.
	ctx = dnssec.WithSource(ctx, purpose+"|"+d.Info().ID+"|"+r.key())
	return set.validator.Validate(ctx, q.Question[0], resp, fetch)
}

// checkMaterial requires a probe's reply to be secure.
func (e *Engine) checkMaterial(ctx context.Context, t *tunnel, set settings, d model.TunnelDialer, r *route, q, resp *dns.Msg) error {
	switch result := e.validateOn(ctx, t, set, d, r, "admission", q, resp); result.Status {
	case dnssec.Secure:
		return nil
	case dnssec.Insecure:
		return errors.New("arrived unsigned")
	default:
		return fmt.Errorf("did not validate: %s", result.Reason)
	}
}

// checkHost refuses a bogus address answer for one of the engine's own lookups
// and drops records the verdict does not cover. Unsigned zones are accepted.
func (e *Engine) checkHost(ctx context.Context, t *tunnel, set settings, d model.TunnelDialer, r *route, q, resp *dns.Msg) (*dns.Msg, error) {
	result := e.validateOn(ctx, t, set, d, r, "host", q, resp)
	if result.Status == dnssec.Bogus {
		return nil, &bogusHost{result.Reason, result.Transient}
	}
	return set.validator.Clamp(resp, result), nil
}

var errNoAddress = errors.New("no address")

// bogusHost is an address answer the validator refused.
type bogusHost struct {
	reason    string
	transient bool
}

func (b *bogusHost) Error() string { return "address lookup failed DNSSEC validation: " + b.reason }

// reportForgedHost counts a bogus address answer against r, as one given to a
// client would be, unless the validator has been replaced since.
func (e *Engine) reportForgedHost(set settings, r *route, t model.TunnelInfo) {
	e.mu.Lock()
	defer e.mu.Unlock()
	// Checked and counted under one lock: a verdict of the validator just
	// replaced must not count under the new one.
	if set.generation == e.set.generation {
		e.reportValidationFailureLocked(r.info(t))
	}
}

// Validator is the one set by SetValidator, nil when validation is off.
func (e *Engine) Validator() *dnssec.Validator {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.set.validator
}

// SetValidator tells the engine which validator judges what routes answer, nil
// when validation is off. Switching it on or off changes what a route is tested
// for, so every route is admitted afresh. Anything still under way was judged
// by the old one and is discarded when it finishes.
func (e *Engine) SetValidator(v *dnssec.Validator) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if v == e.set.validator {
		return
	}
	toggled := (e.set.validator == nil) != (v == nil)
	e.set.validator = v
	e.set.generation++
	for _, t := range e.tunnels {
		// Addresses and rejections reached under the old policy are reached
		// again, and no new caller joins a lookup begun under it.
		clear(t.hosts)
		clear(t.hostLookups)
		clear(t.bad)
		if toggled {
			e.dropRoutesLocked(t, func(*route) bool { return true })
		}
		e.startFillLocked(t)
	}
}
