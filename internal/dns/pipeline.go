// Package dnsserver implements the shared DNS query pipeline and DNS listeners.
package dnsserver

import (
	"context"
	"errors"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"blind-compass/internal/dns/cache"
	"blind-compass/internal/dns/dnssec"
	"blind-compass/internal/model"
	"blind-compass/internal/telemetry"
	"github.com/miekg/dns"
)

const (
	maxUDPSize   = 1232
	queryTimeout = 5 * time.Second
	maxCNAMEHops = 16
)

// Components is the pipeline configuration for one query. Callers own the
// lifetime of its components, including any cache workers.
type Components struct {
	Classifier model.ViewClassifier
	Zones      model.ZoneViewEngine
	Filter     model.FilterEngine
	Cache      *cache.Cache
	Upstream   model.UpstreamResolver
	Log        model.QueryLog
	Metrics    *telemetry.Metrics
	// Validator checks upstream answers with DNSSEC; nil trusts the resolver.
	Validator *dnssec.Validator
}

type Pipeline struct {
	components atomic.Pointer[Components]
}

var _ model.QueryHandler = (*Pipeline)(nil)

func NewPipeline(c Components) *Pipeline {
	p := &Pipeline{}
	p.SetComponents(c)
	return p
}

func (p *Pipeline) SetComponents(c Components) { p.components.Store(&c) }

type query struct {
	*Components
	request model.QueryRequest
	view    model.ViewConfig
	event   model.QueryEvent
	opt     *dns.OPT
	ede     []uint16
	chased  [maxCNAMEHops + 1]string
	// exempt is set once a local zone or a custom rewrite chose the name being
	// resolved, which the answer checks never second-guess.
	exempt bool
}

func (p *Pipeline) Handle(ctx context.Context, req model.QueryRequest) (*dns.Msg, model.QueryEvent) {
	c := p.components.Load()
	if c == nil {
		c = &Components{}
	}
	now := time.Now()
	q := query{
		Components: c,
		request:    req,
		event:      model.QueryEvent{Time: now, Listener: req.Listener, Transport: req.Transport},
	}
	if req.Client.IsValid() {
		q.event.Client = req.Client.String()
	}
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	msg := q.handle(ctx)
	code := -1
	if msg != nil {
		q.finish(msg)
		q.event.AD = msg.AuthenticatedData
		if q.opt != nil {
			q.event.EDE = q.ede
		}
		code = msg.Rcode
		for _, rr := range msg.Answer {
			q.event.Answers = append(q.event.Answers, rr.String())
		}
	}
	switch {
	case code < 0:
		q.event.Rcode = "DROP"
	case code == dns.RcodeBadVers:
		q.event.Rcode = "BADVERS"
	default:
		q.event.Rcode = dns.RcodeToString[code]
		if q.event.Rcode == "" {
			q.event.Rcode = strconv.Itoa(code)
		}
	}
	elapsed := time.Since(now)
	q.event.Millis = float64(elapsed) / float64(time.Millisecond)
	if req.Transport != "simulate" {
		if c.Metrics != nil {
			c.Metrics.ObserveQuery(q.event.View, q.event.Source, code, req.Transport, elapsed)
		}
		if c.Log != nil {
			c.Log.Record(q.event)
		}
	}
	return msg, q.event
}

func (q *query) handle(ctx context.Context) *dns.Msg {
	in := q.request.Msg
	if in == nil {
		return q.local(dns.RcodeFormatError, model.SourceFailed)
	}
	q.opt = in.IsEdns0()
	q.event.DO, q.event.CD = q.opt != nil && q.opt.Do(), in.CheckingDisabled
	if len(in.Question) == 1 {
		q.event.Name = in.Question[0].Name
		q.event.Type = dns.Type(in.Question[0].Qtype).String()
	}
	if len(in.Question) != 1 || in.Response {
		return q.local(dns.RcodeFormatError, model.SourceFailed)
	}
	if in.Opcode != dns.OpcodeQuery {
		return q.local(dns.RcodeNotImplemented, model.SourceFailed)
	}
	question := in.Question[0]
	name, valid := canonicalName(question.Name)
	if !valid || !validEDNS(in) {
		return q.local(dns.RcodeFormatError, model.SourceFailed)
	}
	if question.Qclass != dns.ClassINET {
		return q.local(dns.RcodeRefused, model.SourceRefused)
	}
	if q.opt != nil && q.opt.Version() != 0 {
		return q.local(dns.RcodeBadVers, model.SourceFailed)
	}
	question.Name = name
	// NXNAME is a signal inside denial records, never a question (RFC 9824).
	if q.Validator != nil && question.Qtype == dns.TypeNXNAME {
		return q.local(dns.RcodeFormatError, model.SourceFailed)
	}

	if q.Classifier == nil {
		return q.local(dns.RcodeRefused, model.SourceRefused)
	}
	view, ok := q.Classifier.Classify(q.request.Listener, q.request.Client)
	if !ok {
		return q.local(dns.RcodeRefused, model.SourceRefused)
	}
	q.view, q.event.View = view, view.Name
	switch view.Action {
	case model.ViewDrop:
		q.event.Source = model.SourceRefused
		return nil
	case "", model.ViewAllow:
	default:
		return q.local(dns.RcodeRefused, model.SourceRefused)
	}
	return q.resolve(ctx, question, 0)
}

func (q *query) resolve(ctx context.Context, ask dns.Question, depth int) *dns.Msg {
	if depth > maxCNAMEHops || slices.Contains(q.chased[:depth], ask.Name) {
		return q.cnameFailure()
	}
	q.chased[depth] = ask.Name
	// Checked at every depth: a rewrite may point at an internal name, which
	// must be answered here and never sent upstream.
	if q.Zones != nil {
		zone := q.Zones.Lookup(q.view.Name, ask)
		if zone.Handled {
			out := q.local(zone.Rcode, model.SourceAuth)
			out.Answer, out.Ns, out.Extra = zone.Answer, zone.Ns, zone.Extra
			out.Authoritative = !referral(out)
			if zone.Chase != "" {
				hops := depth
				for _, rr := range zone.Answer {
					if _, ok := rr.(*dns.CNAME); !ok {
						continue
					}
					owner, valid := canonicalName(rr.Header().Name)
					if !valid || hops == maxCNAMEHops || slices.Contains(q.chased[:hops], owner) {
						return q.cnameFailure()
					}
					q.chased[hops] = owner
					hops++
				}
				q.exempt = true
				return q.chase(ctx, ask, out, zone.Chase, max(depth, hops-1))
			}
			return out
		}
	}
	if out := q.special(ask); out != nil {
		return out
	}

	verdict := q.match(ask)
	if verdict.Action == model.FilterBlock || verdict.Action == model.FilterRewrite {
		return q.filtered(ctx, ask, verdict, depth)
	}
	if verdict.Action == model.FilterAllow {
		q.event.Rule, q.event.List = verdict.Rule, verdict.List
	}
	if q.view.NoUpstream {
		return q.local(dns.RcodeRefused, model.SourceRefused)
	}

	out := q.upstream(ctx, ask)
	if out.Rcode != dns.RcodeSuccess && out.Rcode != dns.RcodeNameError {
		// An error response can still carry addresses a client would use.
		if checked := q.checkAnswer(ask, verdict, out); checked.Action == model.FilterBlock {
			q.event.Error = ""
			return q.filtered(ctx, ask, checked, depth)
		}
		return out
	}

	var aliases map[string]string
	for _, rr := range out.Answer {
		cname, ok := rr.(*dns.CNAME)
		if !ok {
			continue
		}
		target, valid := canonicalName(cname.Target)
		if !valid {
			return q.cnameFailure()
		}
		owner, valid := canonicalName(cname.Hdr.Name)
		if !valid {
			return q.cnameFailure()
		}
		if aliases == nil {
			aliases = make(map[string]string)
		}
		if previous := aliases[owner]; previous != "" && previous != target {
			return q.cnameFailure()
		}
		aliases[owner] = target
		if verdict.Action == model.FilterAllow {
			continue
		}
		matched := q.match(dns.Question{Name: target, Qtype: ask.Qtype, Qclass: ask.Qclass})
		if matched.Action == model.FilterBlock || matched.Action == model.FilterRewrite {
			return q.filtered(ctx, ask, matched, depth)
		}
	}
	// Inspect aliases in chain order even when answer records are shuffled.
	for owner, hops := ask.Name, depth; aliases[owner] != ""; hops++ {
		owner = aliases[owner]
		if hops == maxCNAMEHops || slices.Contains(q.chased[:hops+1], owner) {
			return q.cnameFailure()
		}
		q.chased[hops+1] = owner
	}
	if checked := q.checkAnswer(ask, verdict, out); checked.Action == model.FilterBlock {
		return q.filtered(ctx, ask, checked, depth)
	}
	return out
}

// checkAnswer applies the answer checks, unless an exception covers the lookup.
func (q *query) checkAnswer(ask dns.Question, verdict model.FilterVerdict, out *dns.Msg) model.FilterVerdict {
	if q.Filter == nil || q.exempt || q.view.NoBlocking || verdict.Action == model.FilterAllow {
		return model.FilterVerdict{}
	}
	return q.Filter.CheckAnswer(model.FilterRequest{
		View: q.view.Name, Client: q.request.Client, Name: ask.Name, Qtype: ask.Qtype,
	}, out.Answer)
}

func referral(msg *dns.Msg) bool {
	return msg.Rcode == dns.RcodeSuccess && len(msg.Answer) == 0 && len(msg.Ns) != 0 &&
		msg.Ns[0].Header().Rrtype == dns.TypeNS
}

func (q *query) match(ask dns.Question) model.FilterVerdict {
	if q.Filter == nil {
		return model.FilterVerdict{}
	}
	v := q.Filter.Match(model.FilterRequest{
		View: q.view.Name, Client: q.request.Client, Name: ask.Name, Qtype: ask.Qtype,
	})
	if q.view.NoBlocking && v.Action == model.FilterBlock {
		return model.FilterVerdict{}
	}
	return v
}

func (q *query) filtered(ctx context.Context, ask dns.Question, v model.FilterVerdict, depth int) *dns.Msg {
	q.event.Rule, q.event.List, q.event.Protection = v.Rule, v.List, v.Protection
	source := model.SourceRewrite
	q.ede = nil
	if v.Action == model.FilterBlock {
		source = model.SourceBlocked
		q.setEDE(dns.ExtendedErrorCodeBlocked)
	}
	out := q.local(v.Rcode, source)
	owner := ask.Name
	if depth == 0 {
		owner = q.request.Msg.Question[0].Name
	}
	for _, rr := range v.Answer {
		rr = dns.Copy(rr)
		rr.Header().Name = owner
		out.Answer = append(out.Answer, rr)
	}
	if v.Action == model.FilterRewrite && v.RewriteCNAME != "" {
		if len(out.Answer) == 0 {
			out.Answer = []dns.RR{&dns.CNAME{
				Hdr:    dns.RR_Header{Name: owner, Rrtype: dns.TypeCNAME, Class: ask.Qclass, Ttl: 30},
				Target: dns.Fqdn(v.RewriteCNAME),
			}}
		}
		if ask.Qtype != dns.TypeCNAME && ask.Qtype != dns.TypeANY {
			q.exempt = q.exempt || v.List == "custom"
			return q.chase(ctx, ask, out, v.RewriteCNAME, depth)
		}
	}
	return out
}

func (q *query) chase(ctx context.Context, ask dns.Question, out *dns.Msg, target string, depth int) *dns.Msg {
	name, valid := canonicalName(target)
	if !valid {
		return q.cnameFailure()
	}
	source, rule, list := q.event.Source, q.event.Rule, q.event.List
	ask.Name = name
	next := q.resolve(ctx, ask, depth+1)
	out.Rcode = next.Rcode
	out.Truncated = next.Truncated
	switch next.Rcode {
	case dns.RcodeSuccess, dns.RcodeNameError:
		out.Answer = slices.Concat(out.Answer, next.Answer)
		out.Ns = slices.Concat(out.Ns, next.Ns)
		out.Extra = slices.Concat(out.Extra, next.Extra)
	default:
		out.Authoritative = false
		out.Answer, out.Ns, out.Extra = nil, nil, nil
		return out
	}
	// The reply now includes local records, which were not validated.
	q.event.Verdict = ""
	if q.event.Source != model.SourceBlocked {
		q.event.Source, q.event.Rule, q.event.List = source, rule, list
	}
	return out
}

func (q *query) cnameFailure() *dns.Msg {
	q.event.Error = "invalid or looping CNAME chain"
	q.setEDE(dns.ExtendedErrorCodeInvalidData)
	return q.local(dns.RcodeServerFailure, model.SourceFailed)
}

func (q *query) upstream(ctx context.Context, ask dns.Question) *dns.Msg {
	in := new(dns.Msg).SetQuestion(ask.Name, ask.Qtype)
	in.CheckingDisabled = q.request.Msg.CheckingDisabled
	in.AuthenticatedData = !in.CheckingDisabled
	// Validation needs the signatures, whatever the client asked for. That also
	// lets clients with and without DO share one fetch and cache entry.
	validate := q.Validator != nil && !in.CheckingDisabled
	in.SetEdns0(maxUDPSize, validate || q.opt != nil && q.opt.Do())

	var resolve cache.Resolver
	if q.Upstream != nil {
		resolve = validating{upstream: q.Upstream, metrics: q.Metrics}.unvalidated
		if q.Validator != nil {
			resolve = validating{validator: q.Validator, upstream: q.Upstream, metrics: q.Metrics}.Resolve
		}
	}
	var (
		out   *dns.Msg
		route model.RouteInfo
		state cache.State
		err   error

		validation model.Validation
	)
	switch {
	case q.Cache != nil && !q.request.BypassCache:
		out, route, validation, state, err = q.Cache.ResolveValidated(ctx, q.view.Name, in, resolve)
	case resolve != nil:
		vctx, slot := cache.WithValidation(ctx)
		out, route, err = resolve(vctx, in.Copy())
		validation = *slot
		if err == nil {
			err = ctx.Err()
		}
		if err == nil && !cache.Matches(out, in) {
			err = cache.ErrInvalidResponse
		}
	default:
		err = model.ErrNoEgress
	}
	if route != (model.RouteInfo{}) {
		q.event.Route = &route
	}

	switch {
	case errors.Is(err, model.ErrNoEgress):
		q.event.Error = "no verified VPN egress available"
	case errors.Is(err, cache.ErrBusy):
		q.event.Error = "too many lookups in flight"
	case errors.Is(err, model.ErrNoRoute):
		q.event.Error = "no admitted upstream route available"
	case errors.Is(err, context.DeadlineExceeded):
		q.event.Error = "upstream query timed out"
	case errors.Is(err, context.Canceled):
		q.event.Error = "upstream query canceled"
	case errors.Is(err, cache.ErrInvalidResponse):
		q.event.Error = "invalid upstream DNS response"
	case err != nil:
		q.event.Error = "upstream query failed"
	}
	if err != nil {
		code := dns.ExtendedErrorCodeNetworkError
		if errors.Is(err, model.ErrNoEgress) || errors.Is(err, model.ErrNoRoute) {
			code = dns.ExtendedErrorCodeNoReachableAuthority
		} else if errors.Is(err, cache.ErrInvalidResponse) {
			code = dns.ExtendedErrorCodeInvalidData
		}
		q.setEDE(code)
		return q.local(dns.RcodeServerFailure, model.SourceFailed)
	}

	q.event.Verdict = validation.Verdict
	q.ede = model.EDECodes(out)
	switch state {
	case cache.Fresh:
		q.event.Source = model.SourceCache
	case cache.Stale:
		q.event.Source = model.SourceStale
		if out.Rcode == dns.RcodeNameError {
			q.ede = append(q.ede, dns.ExtendedErrorCodeStaleNXDOMAINAnswer)
		} else {
			q.ede = append(q.ede, dns.ExtendedErrorCodeStaleAnswer)
		}
	default:
		q.event.Source = model.SourceUpstream
	}
	if out.Rcode == dns.RcodeServerFailure {
		q.event.Source = model.SourceFailed
		q.event.Error = "upstream returned SERVFAIL"
		if state == cache.Fresh {
			q.ede = append(q.ede, dns.ExtendedErrorCodeCachedError)
		} else if len(q.ede) == 0 {
			q.setEDE(dns.ExtendedErrorCodeOther)
		}
	}
	switch {
	case validation.Verdict != model.VerdictBogus:
	case validation.Transient:
		q.event.Error = "DNSSEC validation material could not be fetched"
	default:
		q.event.Error = "DNSSEC validation failed: " + validation.Reason
	}
	out.Authoritative = false
	if q.Validator != nil {
		// A stale reply is never marked authentic.
		clientView(out, q.request.Msg, ask.Qtype, validation.Verdict == model.VerdictSecure && state != cache.Stale)
	} else if !q.request.Msg.AuthenticatedData && (q.opt == nil || !q.opt.Do()) {
		out.AuthenticatedData = false
	}
	return out
}

func (q *query) local(rcode int, source string) *dns.Msg {
	q.event.Source, q.event.Verdict = source, ""
	return &dns.Msg{MsgHdr: dns.MsgHdr{Rcode: rcode}}
}

func (q *query) setEDE(code uint16) {
	q.ede = []uint16{code}
}

func validEDNS(in *dns.Msg) bool {
	for _, rr := range in.Answer {
		if rr.Header().Rrtype == dns.TypeOPT {
			return false
		}
	}
	for _, rr := range in.Ns {
		if rr.Header().Rrtype == dns.TypeOPT {
			return false
		}
	}
	count := 0
	for _, rr := range in.Extra {
		if rr.Header().Rrtype == dns.TypeOPT {
			count++
			if count > 1 || rr.Header().Name != "." {
				return false
			}
		}
	}
	return true
}

func (q *query) finish(out *dns.Msg) {
	in := q.request.Msg
	out.Response, out.RecursionAvailable, out.Zero = true, true, false
	if in != nil {
		out.Id, out.Opcode = in.Id, in.Opcode
		out.RecursionDesired, out.CheckingDisabled = in.RecursionDesired, in.CheckingDisabled
		if len(in.Question) == 1 {
			question := in.Question[0]
			if _, valid := canonicalName(question.Name); valid {
				question.Name = dns.Fqdn(question.Name)
				out.Question = []dns.Question{question}
			}
		}
	}
	// An upstream OPT or signature covers a different wire transaction.
	out.Answer = withoutOptions(out.Answer)
	out.Ns = withoutOptions(out.Ns)
	out.Extra = withoutOptions(out.Extra)
	if q.opt != nil {
		out.Extra = out.Extra[:len(out.Extra):len(out.Extra)]
		out.SetEdns0(maxUDPSize, q.opt.Do())
		opt := out.IsEdns0()
		for _, code := range q.ede {
			opt.Option = append(opt.Option, &dns.EDNS0_EDE{InfoCode: code})
		}
	} else if out.Rcode > 15 {
		out.Rcode = dns.RcodeServerFailure
	}
}

func withoutOptions(section []dns.RR) []dns.RR {
	isOption := func(rr dns.RR) bool {
		kind := rr.Header().Rrtype
		return kind == dns.TypeOPT || kind == dns.TypeTSIG
	}
	if slices.ContainsFunc(section, isOption) {
		return slices.DeleteFunc(slices.Clone(section), isOption)
	}
	return section
}

func canonicalName(name string) (string, bool) {
	if _, ok := dns.IsDomainName(name); !ok {
		return "", false
	}
	name = dns.Fqdn(name)
	if strings.ContainsRune(name, '\\') {
		// Normalize presentation escapes before checking local DNS boundaries.
		var wire [255]byte
		if _, err := dns.PackDomainName(name, wire[:], 0, nil, false); err != nil {
			return "", false
		}
		var err error
		name, _, err = dns.UnpackDomainName(wire[:], 0)
		if err != nil {
			return "", false
		}
	}
	return dns.CanonicalName(name), true
}

func (q *query) special(ask dns.Question) *dns.Msg {
	rcode, local := specialRcode(ask.Name)
	do := q.opt != nil && q.opt.Do()
	if !local || zoneLookup(ask, do, q.request.Msg.CheckingDisabled) {
		return nil
	}
	out := q.local(rcode, model.SourceAuth)
	if rcode == dns.RcodeSuccess {
		h := dns.RR_Header{Name: ask.Name, Rrtype: ask.Qtype, Class: ask.Qclass, Ttl: 60}
		switch ask.Qtype {
		case dns.TypeA:
			out.Answer = []dns.RR{&dns.A{Hdr: h, A: net.IPv4(127, 0, 0, 1)}}
		case dns.TypeAAAA:
			out.Answer = []dns.RR{&dns.AAAA{Hdr: h, AAAA: net.IPv6loopback}}
		}
	}
	return out
}

// zoneLookup reports a query about a top-level zone, which goes upstream though
// other single-label names are kept here. DS and DNSKEY always do; NS and SOA
// only for a client that shows it is validating, with DO or CD.
func zoneLookup(ask dns.Question, do, cd bool) bool {
	if dns.CountLabel(ask.Name) != 1 || ask.Name == "localhost." {
		return false
	}
	if _, local := localZones[ask.Name]; local {
		return false
	}
	switch ask.Qtype {
	case dns.TypeDS, dns.TypeDNSKEY:
		return true
	case dns.TypeNS, dns.TypeSOA:
		return do || cd
	}
	return false
}

// IsLocalName checks the pipeline's special-use handling and configured zone
// boundaries without selecting a view or running the query.
func IsLocalName(question dns.Question, do, cd bool, zones []model.ZoneConfig) bool {
	name, ok := canonicalName(question.Name)
	if !ok {
		return true
	}
	question.Name = name
	if _, local := specialRcode(name); local && !zoneLookup(question, do, cd) {
		return true
	}
	for _, z := range zones {
		if zone, ok := canonicalName(z.Name); ok && dns.IsSubDomain(zone, name) {
			return true
		}
	}
	return false
}

func specialRcode(name string) (int, bool) {
	if dns.IsSubDomain("localhost.", name) {
		return dns.RcodeSuccess, true
	}
	if name == "use-application-dns.net." || dns.CountLabel(name) == 1 {
		return dns.RcodeNameError, true
	}
	for offset, end := 0, false; !end; offset, end = dns.NextLabel(name, offset) {
		if _, local := localZones[name[offset:]]; local {
			return dns.RcodeNameError, true
		}
	}
	return 0, false
}

// RFC 6303 reverse zones and special-use or private namespaces.
var localZones = func() map[string]struct{} {
	zero, _ := dns.ReverseAddr("::")
	loopback, _ := dns.ReverseAddr("::1")
	zones := make(map[string]struct{})
	for _, zone := range []string{
		"invalid.", "test.", "local.", "internal.", "home.arpa.",
		"0.in-addr.arpa.", "10.in-addr.arpa.", "127.in-addr.arpa.",
		"254.169.in-addr.arpa.", "168.192.in-addr.arpa.", "2.0.192.in-addr.arpa.",
		"100.51.198.in-addr.arpa.", "113.0.203.in-addr.arpa.", "255.255.255.255.in-addr.arpa.",
		"c.f.ip6.arpa.", "d.f.ip6.arpa.", "8.e.f.ip6.arpa.", "9.e.f.ip6.arpa.",
		"a.e.f.ip6.arpa.", "b.e.f.ip6.arpa.", "8.b.d.0.1.0.0.2.ip6.arpa.",
		zero, loopback,
	} {
		zones[zone] = struct{}{}
	}
	for i := 16; i <= 31; i++ {
		zones[strconv.Itoa(i)+".172.in-addr.arpa."] = struct{}{}
	}
	for i := 64; i <= 127; i++ {
		zones[strconv.Itoa(i)+".100.in-addr.arpa."] = struct{}{}
	}
	return zones
}()
