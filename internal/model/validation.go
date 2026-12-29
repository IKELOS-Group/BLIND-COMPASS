package model

import (
	"context"
	"errors"
	"time"

	"github.com/miekg/dns"
)

// Verdicts of local DNSSEC validation. An empty verdict means an answer was not
// validated here.
const (
	VerdictSecure   = "secure"
	VerdictInsecure = "insecure"
	VerdictBogus    = "bogus"
)

// Validation is what local DNSSEC validation concluded about one answer.
type Validation struct {
	Verdict string
	EDE     uint16 // why a bogus answer was rejected
	Reason  string
	// Transient marks a bogus verdict reached because the material to check the
	// answer could not be fetched, not because the answer was shown to be wrong.
	Transient bool
	Expires   time.Time // when the signatures relied on expire; zero if none
}

// ErrNoDisjointRoute means no admitted route avoids both operators of another.
var ErrNoDisjointRoute = errors.New("no operator-disjoint upstream route")

// RoutedUpstream is an upstream that lets a validator choose routes.
type RoutedUpstream interface {
	UpstreamResolver
	// ResolveOn sends q over the tunnel and route that via describes, and fails
	// if that route is gone.
	ResolveOn(ctx context.Context, q *dns.Msg, via RouteInfo) (*dns.Msg, error)
	// ResolveExcluding sends q over a route that shares neither the relay
	// operator nor the resolver operator of avoid.
	ResolveExcluding(ctx context.Context, q *dns.Msg, avoid RouteInfo) (*dns.Msg, RouteInfo, error)
	// ReportValidationFailure records that a route returned data that failed
	// validation while a disjoint route validated the same question.
	ReportValidationFailure(bad RouteInfo)
}
