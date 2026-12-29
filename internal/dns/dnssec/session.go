package dnssec

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/miekg/dns"
)

// failure explains a bogus outcome.
type failure struct {
	code      uint16
	reason    string
	transient bool
	// zone and step place the failure, for ValidateExplained.
	zone, step string
	// unknownKey marks a signature made by a key that was not at hand.
	unknownKey bool
}

func bogus(code uint16, format string, args ...any) *failure {
	return &failure{code: code, reason: fmt.Sprintf(format, args...)}
}

type future struct {
	done chan struct{}
	msg  *dns.Msg
	err  error
}

type hashKey struct {
	name, salt string
	iterations uint16
}

// lookahead is how many uncached labels prefetch asks about at once; an
// ordinary name (com, example.com, www.example.com) fits.
const lookahead = 3

// session is the state of one validation. Apart from the futures' own
// goroutines it is used by a single goroutine.
type session struct {
	v      *Validator
	ctx    context.Context
	cancel context.CancelFunc
	fetch  FetchFunc
	now    time.Time
	// minLeft makes cached entries with less lifetime left count as missing.
	minLeft time.Duration

	futures map[cacheKey]*future
	// memo holds facts validated here, even those too short-lived to cache.
	memo   map[cacheKey]*entry
	hashes map[hashKey]string
	// refetched holds the keys fetched again after an unknown-key failure.
	refetched map[string][]*dns.DNSKEY

	verifications int
	digests       int
	// limit is set once a cap is exceeded and overrides every other outcome.
	limit *failure

	expires time.Time
	zones   map[string]bool
	covered *coverage
	// explain collects the account for ValidateExplained; nil otherwise.
	explain *Chain
}

func (v *Validator) newSession(ctx context.Context, fetch FetchFunc) *session {
	ctx, cancel := context.WithCancel(ctx)
	return &session{
		v: v, ctx: ctx, cancel: cancel, fetch: fetch, now: v.now(),
		futures: map[cacheKey]*future{}, memo: map[cacheKey]*entry{},
		hashes: map[hashKey]string{}, refetched: map[string][]*dns.DNSKEY{}, zones: map[string]bool{},
	}
}

// exceed records that a resource cap was hit.
func (s *session) exceed(code uint16, what string) *failure {
	if s.limit == nil {
		s.limit = bogus(code, "limit exceeded: %s", what)
	}
	return s.limit
}

func (s *session) rely(zone string, sigExpires time.Time) {
	if zone != "" {
		s.zones[zone] = true
	}
	if !sigExpires.IsZero() && (s.expires.IsZero() || sigExpires.Before(s.expires)) {
		s.expires = sigExpires
	}
}

func (s *session) result(status Status, f *failure) Result {
	if s.limit != nil {
		f = s.limit
	}
	r := Result{Status: status, Expires: s.expires}
	if f != nil {
		r.Status, r.EDE, r.Reason, r.Transient = Bogus, f.code, f.reason, f.transient
	}
	if r.Status != Bogus {
		r.covered = s.covered
	}
	for z := range s.zones {
		r.Zones = append(r.Zones, z)
	}
	slices.Sort(r.Zones)
	return r
}

// start issues a fetch in the background unless one is already under way.
func (s *session) start(k cacheKey) (*future, *failure) {
	if f := s.futures[k]; f != nil {
		return f, nil
	}
	if len(s.futures) >= s.v.limits.Fetches {
		// Not sticky: an unused speculative prefetch must not fail a response.
		return nil, bogus(dns.ExtendedErrorCodeDNSBogus, "limit exceeded: fetches")
	}
	f := &future{done: make(chan struct{})}
	s.futures[k] = f
	go func() {
		defer close(f.done)
		f.msg, f.err = s.v.flights.do(s.ctx, k, s.fetch)
	}()
	return f, nil
}

// get returns the fetched response for k.
func (s *session) get(k cacheKey) (*dns.Msg, *failure) {
	f, fail := s.start(k)
	if fail != nil {
		return nil, s.exceed(fail.code, "fetches")
	}
	<-f.done
	what := k.owner + " " + dns.TypeToString[k.rtype]
	switch {
	case f.err != nil:
		return nil, &failure{code: dns.ExtendedErrorCodeNetworkError, reason: "fetch " + what + " failed", transient: true}
	case f.msg == nil || f.msg.Truncated ||
		(f.msg.Rcode != dns.RcodeSuccess && f.msg.Rcode != dns.RcodeNameError):
		return nil, &failure{code: dns.ExtendedErrorCodeNetworkError, reason: "fetch " + what + ": unusable response", transient: true}
	case len(f.msg.Answer)+len(f.msg.Ns) > s.v.limits.Records:
		return nil, s.exceed(dns.ExtendedErrorCodeDNSBogus, "records")
	}
	return f.msg, nil
}

func (s *session) lookup(k cacheKey) *entry {
	if e := s.memo[k]; e != nil {
		return e
	}
	if e := s.v.cache.get(k, s.now); e != nil && e.expires.Sub(s.now) > s.minLeft {
		return e
	}
	return nil
}

func (s *session) store(k cacheKey, e *entry) {
	s.memo[k] = e
	s.v.cache.put(k, e, s.now)
}

// anchorFor returns the closest trust anchor at or above name.
func (s *session) anchorFor(name string) (string, []*dns.DS) {
	for {
		if ds := s.v.anchors[name]; ds != nil {
			return name, ds
		}
		if name == "." {
			return "", nil
		}
		name = parent(name)
	}
}

// chainNames lists the names from just below anchor down to target.
func chainNames(anchor, target string) []string {
	var names []string
	for name := target; name != anchor; name = parent(name) {
		names = append(names, name)
	}
	slices.Reverse(names)
	return names
}

// prefetch requests, all at once, whatever walk(target) may need and the cache
// does not hold. signer, when known, limits the key requests to the zones on
// the way to it; otherwise every name above target might be one. It looks only
// lookahead uncached names below the deepest zone known to be secure, so that a
// deep name cannot fan out into a fetch per label; walk asks for the rest as it
// reaches them, and stops where the delegations stop being secure.
func (s *session) prefetch(target, signer string) {
	anchor, _ := s.anchorFor(target)
	if anchor == "" || s.v.negativeAnchor(target) {
		return
	}
	names := chainNames(anchor, target)
	secure := -1
	for i, name := range names {
		if e := s.lookup(cacheKey{name, dns.TypeDS}); e != nil && e.state == dsSecure {
			secure = i
		}
	}
	uncached := 0
	for i, name := range append([]string{anchor}, names...) {
		if name != anchor {
			if e := s.lookup(cacheKey{name, dns.TypeDS}); e != nil {
				if e.state == dsInsecure {
					return
				}
				if e.state == dsNotCut {
					continue
				}
			} else {
				// i counts the anchor, so names[secure] is at secure+1.
				if i > secure+1 {
					if uncached++; uncached > lookahead {
						return
					}
				}
				s.start(cacheKey{name, dns.TypeDS})
			}
		}
		wanted := name != target
		if signer != "" {
			wanted = dns.IsSubDomain(name, signer)
		}
		if wanted && s.lookup(cacheKey{name, dns.TypeDNSKEY}) == nil {
			s.start(cacheKey{name, dns.TypeDNSKEY})
		}
	}
}
