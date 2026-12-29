package dnsserver

import (
	"context"
	"slices"

	"github.com/miekg/dns"

	"blind-compass/internal/dns/dnssec"
	"blind-compass/internal/model"
)

// SelfResolver looks up names the daemon needs for itself (lists, catalogues,
// certificate authorities), judged as a client's lookup would be: bogus data
// comes back as SERVFAIL. Validator returns nil when validation is off.
type SelfResolver struct {
	Upstream  model.UpstreamResolver
	Validator func() *dnssec.Validator
}

// Resolve looks q up through the upstream, validating the answer.
func (r SelfResolver) Resolve(ctx context.Context, q *dns.Msg) (*dns.Msg, model.RouteInfo, error) {
	v := r.Validator()
	if v == nil {
		return validating{upstream: r.Upstream}.unvalidated(ctx, q)
	}
	msg, route, err := validating{validator: v, upstream: r.Upstream}.Resolve(ctx, q)
	if err != nil || len(q.Question) != 1 {
		return msg, route, err
	}
	// As a client would get it: nothing it did not ask for.
	clientView(msg, q, q.Question[0].Qtype, msg.AuthenticatedData)
	if q.IsEdns0() == nil {
		msg.Extra = slices.DeleteFunc(msg.Extra, func(rr dns.RR) bool { return rr.Header().Rrtype == dns.TypeOPT })
	}
	return msg, route, nil
}
