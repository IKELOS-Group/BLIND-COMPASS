package upstream

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/miekg/dns"

	"blind-compass/internal/model"
)

type rejection string

const (
	admitted               rejection = "admitted"
	rejectedSlow           rejection = "slow"
	rejectedLossy          rejection = "lossy"
	rejectedDNSSEC         rejection = "dnssec"
	rejectedMaterial       rejection = "dnssec_material"
	rejectedFailed         rejection = "failed"
	rejectedLost           rejection = "lost"
	rejectedNetworkUnknown rejection = "network_unknown"
	rejectedNetworkOverlap rejection = "network_overlap"
	rejectedBogus          rejection = "bogus_data"
)

type probeRejection struct {
	reason rejection
	err    error
}

func (r probeRejection) Error() string { return r.err.Error() }
func (r probeRejection) Unwrap() error { return r.err }

func rejectionOf(err error) rejection {
	if r, ok := err.(probeRejection); ok {
		return r.reason
	}
	return rejectedFailed
}

// Round up so a median just over the limit never looks equal to it.
func (r *route) medianMillisCeil() int64 {
	return (r.rtt + time.Millisecond - 1).Milliseconds()
}

func (e *Engine) routeEvent(t *tunnel, r *route, code rejection, reason string) {
	if e.opts.Event == nil || e.tunnels[t.info.ID] != t {
		return
	}
	level := model.EventWarn
	var message string
	switch code {
	case admitted:
		level, message = model.EventInfo, "passed its tests and is ready for lookups."
		if e.set.isBackup(r) {
			message = "passed its tests and is kept as a backup route."
		}
	case rejectedSlow:
		message = fmt.Sprintf("took %d ms (median), over the %d ms limit.", r.medianMillisCeil(), e.set.backupRTT.Milliseconds())
	case rejectedLossy:
		message = "lost one or more test lookups."
	case rejectedDNSSEC:
		message = "did not validate a signed test name."
		if r.bogusAccepted {
			message = "did not reject a bogus test name."
		}
	case rejectedMaterial:
		message = "does not carry DNSSEC data intact."
		if strings.Contains(reason, cannotCarry) {
			message = cannotCarry + "."
		}
	case rejectedFailed:
		message = "could not complete its tests."
	case rejectedLost:
		message = "was quarantined after repeated lookup failures."
	case rejectedBogus:
		message = "was quarantined after returning data that failed DNSSEC validation."
	case rejectedNetworkUnknown, rejectedNetworkOverlap, rejection(model.FaultVPNNetworkUnknown), rejection(model.FaultVPNNetworkOverlap):
		message = "was rejected because the " + reason + "."
	}
	relay := r.relayName()
	if relay == "" {
		relay = t.info.Name
	}
	subject := relay + " → " + r.resolver.name
	e.opts.Event(model.Event{
		Kind: "route", Code: string(code), Subject: subject,
		Message: subject + " " + message, Level: level,
	})
}

func (e *Engine) odohDisagreement(target *server) {
	if e.opts.Event != nil {
		e.opts.Event(model.Event{Kind: "route", Code: "odoh_key_disagreement", Level: model.EventWarn,
			Subject: target.name, Message: target.name + " returned different keys across VPN exits. New confirmations are paused for one hour."})
	}
}

func (t *tunnel) resetRouteMinimumLocked() {
	t.minimumReported = false
	if t.strandedReported {
		t.reported, t.strandedReported, t.degradedReported = false, false, false
	}
}

func (e *Engine) noteRouteMinimumLocked(t *tunnel) {
	if e.tunnels[t.info.ID] != t {
		return
	}
	if e.hasServingPairLocked(t) {
		t.resetRouteMinimumLocked()
		return
	}
	if !t.minimumReported && e.opts.Event != nil {
		t.minimumReported = true
		fault := e.reportRoutesLocked(t).Fault
		reason := "needs a route within the latency limit and a route with other operators before it can serve lookups."
		if e.lastResortLocked(t, e.eligibleRoutesLocked(t, t.info)) {
			reason = "is serving from its backup route only: no route within the latency limit works."
		}
		switch fault {
		case model.FaultVPNNetworkUnknown:
			reason = "has an unknown VPN endpoint ASN."
		case model.FaultVPNNetworkOverlap:
			reason = "shares a VPN network with every otherwise eligible route."
		}
		e.opts.Event(model.Event{Kind: "route", Code: string(fault), Level: model.EventWarn,
			Subject: t.info.Name, Message: t.info.Name + " " + reason})
	}
}

// RouteReport summarizes the policy and route tests on a known tunnel.
func (e *Engine) RouteReport(id string) (model.RouteReport, bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	t := e.tunnels[id]
	if t == nil {
		return model.RouteReport{}, false
	}
	return e.reportRoutesLocked(t), true
}

func (e *Engine) reportRoutesLocked(t *tunnel) model.RouteReport {
	e.syncBogusLocked(t, time.Now())
	report := model.RouteReport{LimitMillis: millis(e.set.maxRTT), Admitted: len(t.routes)}
	if !e.hasServingPairLocked(t) {
		report.Fault = model.FaultInsufficientDisjointRoutes
	}
	var candidates, vpnOverlaps int
	count := func(relay, resolver *server) {
		if !e.set.policy.allowsOperators(t.info, relay, resolver) {
			return
		}
		candidates++
		err := t.candidateError(e.set.policy, relay, resolver)
		if err == nil {
			report.Eligible++
		} else if rejectionOf(err) == rejection(model.FaultVPNNetworkOverlap) {
			vpnOverlaps++
		}
	}
	for _, resolver := range e.resolvers {
		if resolver.protocol() == protoODoH &&
			(e.set.odohReserve(t.info) == 0 || e.usableKeyLocked(resolver.stamp.Host, t.info) == nil) {
			continue
		}
		if e.set.policy.threeHop {
			for _, relay := range e.relays {
				count(relay, resolver)
			}
		} else {
			count(nil, resolver)
		}
	}
	if report.Fault != "" && !t.info.Direct {
		switch {
		case e.set.policy.allowsNetworks([]networkHop{vpnNetwork(t.info)}, false) != nil:
			report.Fault = model.FaultVPNNetworkUnknown
		case candidates > 0 && vpnOverlaps == candidates:
			report.Fault = model.FaultVPNNetworkOverlap
		}
	}
	best := func(ms float64) {
		if ms > 0 && (report.BestMillis == 0 || ms < report.BestMillis) {
			report.BestMillis = ms
		}
	}
	for _, r := range t.routes {
		best(millis(r.rtt))
	}
	report.BackupOnly = e.lastResortLocked(t, e.eligibleRoutesLocked(t, t.info))
	// Backups alone do not serve: latency is what keeps the tunnel out.
	if !t.primaryLost && len(e.set.primaries(t.routes)) == 0 {
		report.TooSlow, report.Admitted = len(t.routes), 0
	}
	for _, q := range t.bad {
		// Only pairs that latency alone kept out count towards the fastest: a
		// higher limit would not admit the others.
		switch q.reason {
		case rejectedSlow:
			best(q.status.RTTMillis)
			report.TooSlow++
		case rejectedLossy:
			report.Lossy++
		case rejectedDNSSEC, rejectedMaterial:
			report.NoDNSSEC++
		default:
			report.Failed++
		}
	}
	report.Tested = report.Admitted + report.TooSlow + report.Lossy + report.NoDNSSEC + report.Failed
	return report
}

const historySize = model.RouteHistoryWindow / model.RouteHistoryStep

type pair struct{ relay, resolver string }

type routeHistory [historySize]struct {
	model.RoutePoint
	total time.Duration
}

func (t *tunnel) recordHistory(r *route, now time.Time, elapsed time.Duration, failed bool) {
	k := pair{r.relayName(), r.resolver.name}
	h := t.history[k]
	if h == nil {
		if t.history == nil {
			t.history = make(map[pair]*routeHistory)
		}
		h = new(routeHistory)
		t.history[k] = h
	}
	at := now.UTC().Truncate(model.RouteHistoryStep)
	index := at.Unix() / int64(model.RouteHistoryStep/time.Second)
	b := &h[(index%int64(historySize)+int64(historySize))%int64(historySize)]
	if !b.At.Equal(at) {
		b.RoutePoint, b.total = model.RoutePoint{At: at}, 0
	}
	b.Queries++
	if failed {
		b.Failures++
	} else {
		b.total += elapsed
	}
}

func (h *routeHistory) points(now time.Time) []model.RoutePoint {
	cutoff := now.Truncate(model.RouteHistoryStep).Add(-model.RouteHistoryWindow)
	out := []model.RoutePoint{}
	for _, b := range h {
		if b.Queries == 0 || !b.At.After(cutoff) {
			continue
		}
		p := b.RoutePoint
		if n := p.Queries - p.Failures; n > 0 {
			p.Millis = millis(b.total) / float64(n)
		}
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b model.RoutePoint) int { return a.At.Compare(b.At) })
	return out
}

func (e *Engine) RouteHistory() []model.RouteHistory {
	e.mu.Lock()
	defer e.mu.Unlock()
	out := []model.RouteHistory{}
	now := time.Now()
	for id, t := range e.tunnels {
		for k, h := range t.history {
			if points := h.points(now); len(points) > 0 {
				out = append(out, model.RouteHistory{TunnelID: id, Relay: k.relay, Resolver: k.resolver, Points: points})
			}
		}
	}
	slices.SortFunc(out, func(a, b model.RouteHistory) int {
		if n := cmp.Compare(a.TunnelID, b.TunnelID); n != 0 {
			return n
		}
		if n := cmp.Compare(a.Relay, b.Relay); n != 0 {
			return n
		}
		return cmp.Compare(a.Resolver, b.Resolver)
	})
	return out
}

type traceContextKey struct{}

type lookupTrace struct {
	attempts []model.TraceAttempt
	relayRTT []time.Duration
}

// traceAttempt records the attempt launched nth.
func (e *Engine) traceAttempt(trace *lookupTrace, t *tunnel, info model.TunnelInfo, r *route, n int, d time.Duration, err error) {
	for len(trace.attempts) <= n {
		trace.attempts = append(trace.attempts, model.TraceAttempt{})
		trace.relayRTT = append(trace.relayRTT, 0)
	}
	e.mu.Lock()
	trace.attempts[n] = model.TraceAttempt{Route: r.info(info), Millis: millis(d)}
	trace.relayRTT[n] = t.relayRTT[r.relayName()]
	e.mu.Unlock()
	if err != nil {
		trace.attempts[n].Error = err.Error()
	}
}

func (t *lookupTrace) win(n int) { t.attempts[n].Won = true }

// Trace sends q like Resolve does and reports every attempt. Its estimates
// cover the relay and resolver legs of the winning attempt.
// An observer sees a successful answer and may rewrite its DNSSEC outcome.
func (e *Engine) Trace(ctx context.Context, q *dns.Msg, observe ...func(*model.TraceResult, *dns.Msg, model.RouteInfo)) (model.TraceResult, error) {
	trace := lookupTrace{}
	start := time.Now()
	msg, via, err := e.resolve(ctx, q, &trace, nil)
	out := model.TraceResult{
		TotalMillis: millis(time.Since(start)),
		Answer:      []string{}, Hops: []model.TraceHop{}, Attempts: append([]model.TraceAttempt{}, trace.attempts...),
	}
	if q != nil && len(q.Question) == 1 {
		opt := q.IsEdns0()
		out.DO, out.CD = opt != nil && opt.Do(), q.CheckingDisabled
		out.Name = q.Question[0].Name
		out.Type = dns.TypeToString[q.Question[0].Qtype]
	}
	if err != nil {
		out.Error = err.Error()
		return out, nil
	}
	out.AD, out.EDE = msg.AuthenticatedData, model.EDECodes(msg)
	out.Rcode = dns.RcodeToString[msg.Rcode]
	if out.Rcode == "" {
		out.Rcode = strconv.Itoa(msg.Rcode)
	}
	for _, rr := range msg.Answer {
		out.Answer = append(out.Answer, rr.String())
	}
	for _, o := range observe {
		o(&out, msg, via)
	}
	for i, a := range out.Attempts {
		if !a.Won {
			continue
		}
		ri := a.Route
		remaining := a.Millis
		if ri.Relay != "" {
			d := min(millis(trace.relayRTT[i]), remaining)
			out.Hops = append(out.Hops, model.TraceHop{Kind: "relay", Name: ri.Relay, Operator: ri.RelayOperator, Millis: d, Estimated: true})
			remaining -= d
		}
		out.Hops = append(out.Hops, model.TraceHop{Kind: "resolver", Name: ri.Resolver, Operator: ri.ResolverOperator, Millis: remaining, Estimated: true})
		break
	}
	return out, nil
}
