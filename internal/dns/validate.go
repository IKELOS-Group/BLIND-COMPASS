package dnsserver

import (
	"context"
	"slices"
	"time"

	"github.com/miekg/dns"

	"blind-compass/internal/dns/cache"
	"blind-compass/internal/dns/dnssec"
	"blind-compass/internal/model"
	"blind-compass/internal/telemetry"
)

// validationBudget leaves a verdict time to reach the client, and the cache,
// before the query's own deadline.
const validationBudget = queryTimeout - 400*time.Millisecond

// validating is a cache.Resolver that checks what the upstream returns. It runs
// inside the cache's resolver callback, so that coalesced misses share one
// validation, optimistic refreshes validate too, and only checked data is
// stored.
type validating struct {
	validator *dnssec.Validator
	upstream  model.UpstreamResolver
	metrics   *telemetry.Metrics
	// again asks over another route; nil means the upstream's own way of
	// doing so, if it has one.
	again retryFunc
	// note, when set, is told of a retry. Such a lookup is being traced, and is
	// not counted against any route.
	note func(model.TraceRetry)
	// explain, when set, is told how each verdict was reached.
	explain func(model.Validation, *dnssec.Chain)
}

type retryFunc func(context.Context, *dns.Msg, model.RouteInfo) (*dns.Msg, model.RouteInfo, error)

func (s validating) retry() (retryFunc, bool) {
	if s.again != nil {
		return s.again, true
	}
	if routed, ok := s.upstream.(model.RoutedUpstream); ok {
		return routed.ResolveExcluding, true
	}
	return nil, false
}

func (s validating) Resolve(ctx context.Context, q *dns.Msg) (*dns.Msg, model.RouteInfo, error) {
	ctx, cancel := context.WithTimeout(ctx, validationBudget)
	defer cancel()
	// We are the validator, so the resolver is told not to be one (CD): its
	// SERVFAIL for a broken zone would hide the data we have to judge, and
	// negative and custom trust anchors could not work.
	client := q
	q = q.Copy()
	q.CheckingDisabled = true
	// Without DO no resolver sends the signatures, and every signed zone would
	// look bogus. Set here so that no caller can forget it.
	if opt := q.IsEdns0(); opt != nil {
		opt.SetDo()
	} else {
		q.SetEdns0(maxUDPSize, true)
	}
	msg, route, err := s.upstream.Resolve(ctx, q.Copy())
	if err != nil {
		return nil, route, err
	}
	msg, route = s.failover(ctx, q, msg, route)
	msg.CheckingDisabled = client.CheckingDisabled
	if client.CheckingDisabled {
		msg.AuthenticatedData = false
		return msg, route, nil
	}
	// The cache, or the pipeline bypassing it, rejects a mismatched response.
	if !cache.Matches(msg, q) {
		return msg, route, nil
	}
	verdict, out, via := s.judge(ctx, q, msg, route)
	if out == nil {
		out = servfail(client, verdict.EDE)
	} else {
		out.CheckingDisabled = client.CheckingDisabled
	}
	return s.conclude(ctx, verdict, out, via)
}

// judge validates msg and, when it is bogus, asks over another route. It
// returns the verdict, the answer it covers (nil for bogus) and the route to
// attribute it to.
func (s validating) judge(ctx context.Context, q, msg *dns.Msg, route model.RouteInfo) (model.Validation, *dns.Msg, model.RouteInfo) {
	first, out := s.check(ctx, q, msg, route)
	if first.Verdict != model.VerdictBogus {
		return first, out, route
	}

	final := first
	if again, ok := s.retry(); ok && ctx.Err() == nil && len(q.Question) == 1 {
		s.metrics.ObserveDisjointRetry()
		record := model.TraceRetry{First: route, FirstVerdict: first.Verdict, Reason: first.Reason}
		second, via, err := again(ctx, q.Copy(), route)
		switch {
		case err != nil:
			record.Error = err.Error()
		case !cache.Matches(second, q) || !answered(second):
			record.Error = "the other route gave no answer"
		default:
			second.CheckingDisabled = q.CheckingDisabled
			retry, out := s.check(ctx, q, second, via)
			record.Route, record.Verdict = &via, retry.Verdict
			if retry.Verdict != model.VerdictBogus {
				// A failed fetch does not show that the first route lied.
				if routed, ok := s.upstream.(model.RoutedUpstream); ok && s.note == nil && !first.Transient {
					routed.ReportValidationFailure(route)
					s.metrics.ObserveReportedRoute()
				}
				s.tell(record)
				return retry, out, via
			}
			if first.Transient && !retry.Transient {
				final = retry
			}
		}
		s.tell(record)
	}
	if final.Transient {
		final.EDE = dns.ExtendedErrorCodeNetworkError
	}
	return final, nil, route
}

func (s validating) tell(r model.TraceRetry) {
	if s.note != nil {
		s.note(r)
	}
}

func (s validating) conclude(ctx context.Context, v model.Validation, msg *dns.Msg, route model.RouteInfo) (*dns.Msg, model.RouteInfo, error) {
	if v.Verdict != "" {
		s.metrics.ObserveVerdict(v.Verdict)
	}
	cache.SetValidation(ctx, v)
	return msg, route, nil
}

// failover asks once more, over a route with other operators, when the
// resolver failed or refused. The first reply stands unless that one answers.
func (s validating) failover(ctx context.Context, q, msg *dns.Msg, route model.RouteInfo) (*dns.Msg, model.RouteInfo) {
	again, ok := s.retry()
	if !ok || ctx.Err() != nil || msg.Rcode != dns.RcodeServerFailure && msg.Rcode != dns.RcodeRefused {
		return msg, route
	}
	s.metrics.ObserveDisjointRetry()
	record := model.TraceRetry{First: route, Reason: "the resolver answered " + dns.RcodeToString[msg.Rcode]}
	second, via, err := again(ctx, q.Copy(), route)
	if err != nil {
		record.Error = err.Error()
	} else if !cache.Matches(second, q) || !answered(second) {
		record.Error = "the other route gave no answer"
	}
	if record.Error != "" {
		s.tell(record)
		return msg, route
	}
	record.Route = &via
	s.tell(record)
	return second, via
}

// unvalidated resolves with validation off. A resolver that failed or refused is
// still asked about once more, over a route with other operators.
func (s validating) unvalidated(ctx context.Context, q *dns.Msg) (*dns.Msg, model.RouteInfo, error) {
	msg, route, err := s.upstream.Resolve(ctx, q.Copy())
	if err != nil {
		return nil, route, err
	}
	msg, route = s.failover(ctx, q, msg, route)
	return msg, route, nil
}

// answered reports a response that makes a claim about the name; any other is
// an upstream failure, passed through without being validated.
func answered(msg *dns.Msg) bool {
	return msg.Rcode == dns.RcodeSuccess || msg.Rcode == dns.RcodeNameError
}

// check validates one response, fetching the chain over the route it came from.
func (s validating) check(ctx context.Context, q, msg *dns.Msg, route model.RouteInfo) (model.Validation, *dns.Msg) {
	if len(q.Question) != 1 {
		return model.Validation{Verdict: model.VerdictBogus, EDE: dns.ExtendedErrorCodeDNSBogus, Reason: "no question to validate against"}, nil
	}
	if !answered(msg) {
		// Keeps the extended errors, but no unchecked records.
		msg.AuthenticatedData = false
		msg.Answer, msg.Ns = nil, nil
		msg.Extra = slices.DeleteFunc(msg.Extra, func(rr dns.RR) bool { return rr.Header().Rrtype != dns.TypeOPT })
		return model.Validation{}, msg
	}
	source := route.TunnelID + "|" + route.Relay + "|" + route.Resolver
	var (
		result dnssec.Result
		chain  *dnssec.Chain
	)
	if ctx := dnssec.WithSource(ctx, source); s.explain == nil {
		result = s.validator.Validate(ctx, q.Question[0], msg, s.fetch(route))
	} else {
		result, chain = s.validator.ValidateExplained(ctx, q.Question[0], msg, s.fetch(route))
	}
	v := model.Validation{EDE: result.EDE, Reason: result.Reason, Transient: result.Transient, Expires: result.Expires}
	switch result.Status {
	case dnssec.Secure:
		v.Verdict = model.VerdictSecure
	case dnssec.Insecure:
		v.Verdict = model.VerdictInsecure
	default:
		v.Verdict, v.Expires = model.VerdictBogus, time.Time{}
	}
	if s.explain != nil {
		s.explain(v, chain)
	}
	if v.Verdict == model.VerdictBogus {
		return v, nil
	}
	return v, s.validator.Clamp(msg, result)
}

func (s validating) fetch(route model.RouteInfo) dnssec.FetchFunc {
	return func(ctx context.Context, name string, qtype uint16) (*dns.Msg, error) {
		s.metrics.ObserveValidationFetch()
		q := chainQuery(name, qtype)
		var (
			msg *dns.Msg
			err error
		)
		if routed, ok := s.upstream.(model.RoutedUpstream); ok {
			msg, err = routed.ResolveOn(ctx, q, route)
		} else {
			msg, _, err = s.upstream.Resolve(ctx, q)
		}
		if err == nil && !cache.Matches(msg, q) {
			err = cache.ErrInvalidResponse
		}
		return msg, err
	}
}

// chainQuery asks for a DS or DNSKEY set with its signatures.
func chainQuery(name string, qtype uint16) *dns.Msg {
	q := new(dns.Msg).SetQuestion(name, qtype)
	q.AuthenticatedData, q.CheckingDisabled = true, true
	q.SetEdns0(maxUDPSize, true)
	return q
}

func servfail(q *dns.Msg, ede uint16) *dns.Msg {
	out := new(dns.Msg).SetRcode(q, dns.RcodeServerFailure)
	out.RecursionAvailable = true
	opt := q.IsEdns0()
	out.SetEdns0(maxUDPSize, opt != nil && opt.Do())
	o := out.IsEdns0()
	o.Option = append(o.Option, &dns.EDNS0_EDE{InfoCode: ede})
	return out
}

// CheckTraced judges a traced response as the pipeline judges a client's,
// including the retry over another route, which again performs without
// counting it against that route. It returns the response reduced to what the
// verdict covers (nil for a bogus one), the route it came from, the retry if
// there was one, and how the final verdict was reached.
func CheckTraced(ctx context.Context, v *dnssec.Validator, upstream model.UpstreamResolver,
	again func(context.Context, *dns.Msg, model.RouteInfo) (*dns.Msg, model.RouteInfo, error),
	q, msg *dns.Msg, route model.RouteInfo) (model.Validation, *dns.Msg, model.RouteInfo, *model.TraceRetry, *model.TraceChain) {
	var (
		retry    *model.TraceRetry
		verdicts []model.Validation
		chains   []*dnssec.Chain
	)
	s := validating{validator: v, upstream: upstream, again: again, note: func(r model.TraceRetry) {
		// The second of two retries keeps the first one's starting point.
		if retry != nil {
			r.First, r.FirstVerdict, r.Reason = retry.First, retry.FirstVerdict, retry.Reason
		}
		retry = &r
	}, explain: func(v model.Validation, c *dnssec.Chain) {
		verdicts, chains = append(verdicts, v), append(chains, c)
	}}
	msg, route = s.failover(ctx, q, msg.Copy(), route)
	verdict, out, used := s.judge(ctx, q, msg, route)
	// A retry after a failed resolver is only judged now.
	if retry != nil && retry.Route != nil && retry.Verdict == "" {
		retry.Verdict = verdict.Verdict
	}
	// With a retry there are two accounts: keep the one the verdict is from.
	var chain *model.TraceChain
	for i, v := range verdicts {
		if v.Verdict == verdict.Verdict && v.Reason == verdict.Reason {
			chain = traceChain(chains[i])
		}
	}
	return verdict, out, used, retry, chain
}

func traceChain(c *dnssec.Chain) *model.TraceChain {
	out := &model.TraceChain{Links: []model.ChainLink{}}
	for _, l := range c.Links {
		out.Links = append(out.Links, model.ChainLink{Zone: l.Zone, KeyTag: l.KeyTag, Algorithm: dns.AlgorithmToString[l.Algorithm]})
	}
	for _, g := range c.Signatures {
		out.Signatures = append(out.Signatures, model.ChainSignature{Name: g.Name, Type: dns.TypeToString[g.Type],
			Signer: g.Signer, KeyTag: g.KeyTag, Algorithm: dns.AlgorithmToString[g.Algorithm]})
	}
	if c.End != nil {
		out.End = &model.ChainEnd{Zone: c.End.Zone, Step: c.End.Step, Reason: c.End.Reason}
	}
	return out
}

// PrewarmFetch fetches chain material over any route.
func PrewarmFetch(upstream model.UpstreamResolver) dnssec.FetchFunc {
	return validating{upstream: upstream}.anyRoute
}

func (s validating) anyRoute(ctx context.Context, name string, qtype uint16) (*dns.Msg, error) {
	q := chainQuery(name, qtype)
	msg, _, err := s.upstream.Resolve(ctx, q)
	if err == nil && !cache.Matches(msg, q) {
		err = cache.ErrInvalidResponse
	}
	return msg, err
}

// clientView removes what the client did not ask to see. AD is set only on our
// own secure verdict, for a client that signalled it understands it.
func clientView(out, request *dns.Msg, qtype uint16, secure bool) {
	opt := request.IsEdns0()
	do := opt != nil && opt.Do()
	out.AuthenticatedData = secure && (do || request.AuthenticatedData)
	if do {
		return
	}
	strip := func(rr dns.RR) bool {
		switch t := rr.Header().Rrtype; t {
		case dns.TypeRRSIG, dns.TypeNSEC, dns.TypeNSEC3:
			return t != qtype
		}
		return false
	}
	out.Answer = slices.DeleteFunc(out.Answer, strip)
	out.Ns = slices.DeleteFunc(out.Ns, strip)
	out.Extra = slices.DeleteFunc(out.Extra, strip)
}
