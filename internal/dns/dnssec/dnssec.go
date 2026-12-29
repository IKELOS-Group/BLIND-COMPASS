// Package dnssec validates DNS responses locally (RFC 4033-4035, 5155, 6840,
// 9276, 9904), so that no upstream resolver has to be trusted.
//
// The package never performs I/O of its own: every DNSKEY and DS record it
// needs is obtained through a caller-supplied FetchFunc.
package dnssec

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// Default resource limits (KeyTrap, CVE-2023-50387; NSEC3 exhaustion,
// CVE-2023-50868). Exceeding one makes the response bogus.
const (
	// MaxSigsPerRRset caps signature verifications attempted on one RRset.
	MaxSigsPerRRset = 8
	// MaxVerifications caps signature verifications for one response,
	// including those needed to build the chain of trust.
	MaxVerifications = 128
	// MaxKeysPerTag caps the DNSKEYs tried for one key tag and algorithm.
	MaxKeysPerTag = 4
	// MaxKeysPerZone caps the size of a DNSKEY set.
	MaxKeysPerZone = 32
	// MaxDSDigests caps DNSKEY digests computed for one response.
	MaxDSDigests = 64
	// MaxNSEC3Iterations is the highest accepted NSEC3 iteration count.
	MaxNSEC3Iterations = 100
	// MaxNSEC3Hashes caps distinct names hashed for one response.
	MaxNSEC3Hashes = 128
	// MaxCNAMEHops caps the CNAME/DNAME chain; it matches the pipeline.
	MaxCNAMEHops = 16
	// MaxFetches caps the DNSKEY and DS lookups one validation may request.
	// A fully signed ip6.arpa name needs about 70.
	MaxFetches = 96
	// MaxRecords caps answer plus authority records in any one message.
	MaxRecords = 512
	// DefaultCacheEntries bounds the cache of validated DNSKEY and DS facts.
	DefaultCacheEntries = 4096
	// FetchTimeout bounds one shared fetch, whatever its waiters' deadlines.
	FetchTimeout = 5 * time.Second
	// prewarmParallel caps the zones Prewarm validates at once.
	prewarmParallel = 8
)

// Status is the outcome of a validation. The zero value is Bogus.
type Status uint8

const (
	// Bogus data must not be given to clients.
	Bogus Status = iota
	// Insecure data is provably unsigned (or deliberately not validated).
	Insecure
	// Secure data is authenticated from a trust anchor.
	Secure
)

func (s Status) String() string {
	switch s {
	case Secure:
		return "secure"
	case Insecure:
		return "insecure"
	}
	return "bogus"
}

// Result describes a validation.
type Result struct {
	Status Status
	// EDE is the RFC 8914 extended error code; meaningful only when Bogus.
	EDE uint16
	// Reason is a short explanation of a Bogus result.
	Reason string
	// Expires is the earliest expiration among the RRSIGs relied on. It is
	// zero when no signature was relied on. Caches must not outlive it.
	Expires time.Time
	// Zones lists the secure zones relied on, sorted.
	Zones []string
	// Transient marks a Bogus result caused by a failed or unusable fetch or
	// response rather than by data that failed to verify.
	Transient bool
	// covered holds the records a Secure verdict authenticated, for Clamp.
	covered *coverage
}

// FetchFunc returns the response to a query for (name, qtype) sent with DO=1
// and CD=1 over the same route as the response being validated. It is called
// concurrently and must honour ctx. The returned message must not be modified
// afterwards. A call whose waiters have all gone is cancelled but may still be
// returning after Validate has.
type FetchFunc func(ctx context.Context, name string, qtype uint16) (*dns.Msg, error)

// Limits overrides resource caps. Zero fields take the package defaults.
type Limits struct {
	SigsPerRRset  int
	Verifications int
	KeysPerTag    int
	KeysPerZone   int
	DSDigests     int
	NSEC3Hashes   int
	CNAMEHops     int
	Fetches       int
	Records       int
	CacheEntries  int
}

// Options configures a Validator. The zero value is ready for production use.
type Options struct {
	// TrustAnchors are DS records; empty means DefaultTrustAnchors.
	TrustAnchors []*dns.DS
	// NegativeTrustAnchors are domains at or below which nothing is validated.
	NegativeTrustAnchors []string
	// Now is the clock used for signature validity and cache lifetimes.
	Now    func() time.Time
	Limits Limits
}

// DefaultTrustAnchors returns the compiled-in IANA root anchors.
func DefaultTrustAnchors() []*dns.DS {
	anchor := func(tag uint16, digest string) *dns.DS {
		return &dns.DS{
			Hdr:    dns.RR_Header{Name: ".", Rrtype: dns.TypeDS, Class: dns.ClassINET},
			KeyTag: tag, Algorithm: dns.RSASHA256, DigestType: dns.SHA256, Digest: digest,
		}
	}
	return []*dns.DS{
		anchor(20326, "E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D"),
		anchor(38696, "683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16"),
	}
}

// Validator validates responses. It is safe for concurrent use.
type Validator struct {
	anchors map[string][]*dns.DS
	nta     []string
	now     func() time.Time
	limits  Limits
	cache   *cache
	flights flights
	// refetches limits how often unknown key tags cause keys to be fetched.
	refetches refetches
	// toDS is DNSKEY.ToDS; tests replace it to observe digest types.
	toDS func(*dns.DNSKEY, uint8) *dns.DS
}

// New returns a Validator.
func New(o Options) *Validator {
	l := o.Limits
	def := func(v *int, d int) {
		if *v <= 0 {
			*v = d
		}
	}
	def(&l.SigsPerRRset, MaxSigsPerRRset)
	def(&l.Verifications, MaxVerifications)
	def(&l.KeysPerTag, MaxKeysPerTag)
	def(&l.KeysPerZone, MaxKeysPerZone)
	def(&l.DSDigests, MaxDSDigests)
	def(&l.NSEC3Hashes, MaxNSEC3Hashes)
	def(&l.CNAMEHops, MaxCNAMEHops)
	def(&l.Fetches, MaxFetches)
	def(&l.Records, MaxRecords)
	def(&l.CacheEntries, DefaultCacheEntries)
	v := &Validator{
		anchors: map[string][]*dns.DS{},
		now:     o.Now,
		limits:  l,
		cache:   newCache(l.CacheEntries),
		toDS:    (*dns.DNSKEY).ToDS,
	}
	if v.now == nil {
		v.now = time.Now
	}
	anchors := o.TrustAnchors
	if len(anchors) == 0 {
		anchors = DefaultTrustAnchors()
	}
	for _, ds := range anchors {
		c := *ds
		c.Hdr.Name = dns.CanonicalName(c.Hdr.Name)
		v.anchors[c.Hdr.Name] = append(v.anchors[c.Hdr.Name], &c)
	}
	for _, name := range o.NegativeTrustAnchors {
		if name = strings.TrimSpace(name); name != "" {
			v.nta = append(v.nta, dns.CanonicalName(name))
		}
	}
	return v
}

func (v *Validator) negativeAnchor(name string) bool {
	return slices.ContainsFunc(v.nta, func(a string) bool { return dns.IsSubDomain(a, name) })
}

// unanchored is why nothing about name can be validated.
func (v *Validator) unanchored(name string) string {
	if v.negativeAnchor(name) {
		return "a negative trust anchor covers " + name
	}
	return "no trust anchor covers " + name
}

// Prewarm validates and caches the root DNSKEY set and the DS and DNSKEY sets
// of each listed zone (typically TLDs). Failures are joined; the zones that
// succeeded stay cached.
func (v *Validator) Prewarm(ctx context.Context, zones []string, fetch FetchFunc) error {
	return v.Refresh(ctx, zones, 0, fetch)
}

// Refresh is Prewarm that also fetches again whatever expires within the given
// time, so that a caller running it periodically keeps the zones cached.
func (v *Validator) Refresh(ctx context.Context, zones []string, within time.Duration, fetch FetchFunc) error {
	var (
		mu   sync.Mutex
		wg   sync.WaitGroup
		errs []error
	)
	slots := make(chan struct{}, prewarmParallel)
	for _, name := range append([]string{"."}, zones...) {
		name = dns.CanonicalName(name)
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			s := v.newSession(ctx, fetch)
			defer s.cancel()
			s.minLeft = within
			s.prefetch(name, name)
			if _, f := s.walk(name); f != nil {
				mu.Lock()
				errs = append(errs, errors.New(name+": "+f.reason))
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	return errors.Join(errs...)
}
