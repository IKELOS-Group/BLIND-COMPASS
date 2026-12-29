package upstream

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/miekg/dns"

	"blind-compass/internal/model"
)

const (
	// maxLies reports within lieWindow quarantine a route.
	maxLies   = 3
	lieWindow = 10 * time.Minute
)

var _ model.RoutedUpstream = (*Engine)(nil)

// routeLocked finds the admitted route that answered as via.
func (e *Engine) routeLocked(via model.RouteInfo) (*tunnel, *route) {
	t := e.tunnels[via.TunnelID]
	if t == nil {
		return nil, nil
	}
	for _, r := range t.routes {
		if r.relayName() == via.Relay && r.resolver.name == via.Resolver {
			return t, r
		}
	}
	return t, nil
}

// ResolveOn sends q over one particular admitted route, resending it once if the
// first attempt is slow or fails. It holds the route's tunnel open for the call
// and returns only when both attempts have ended.
func (e *Engine) ResolveOn(ctx context.Context, q *dns.Msg, via model.RouteInfo) (*dns.Msg, error) {
	out, err := prepare(q)
	if err != nil {
		return nil, err
	}
	e.mu.Lock()
	egress := e.egress
	if e.closed || egress == nil {
		e.mu.Unlock()
		return nil, fmt.Errorf("upstream closed: %w", model.ErrNoRoute)
	}
	// Added under mu, so Close, which sets closed under it, waits for this call.
	e.wg.Add(1)
	e.mu.Unlock()
	defer e.wg.Done()
	d, err := egress.AcquireTunnel(ctx, via.TunnelID)
	if err != nil {
		return nil, fmt.Errorf("upstream: tunnel is gone: %w: %w", model.ErrNoRoute, err)
	}
	defer d.Release()

	info := d.Info()
	e.mu.Lock()
	set := e.set
	t, r := e.routeLocked(via)
	if t != nil && info.Direct {
		e.dropRoutesLocked(t, isODoH)
		t, r = e.routeLocked(via)
	}
	// A chain fetch is a query: it leaves only on a route a lookup could use.
	usable := func() bool {
		if e.tunnels[via.TunnelID] != t {
			return false
		}
		eligible := e.eligibleRoutesLocked(t, info)
		return slices.Contains(eligible, r) && e.usableLocked(t, eligible)
	}
	if r == nil || !usable() {
		e.mu.Unlock()
		return nil, fmt.Errorf("upstream: route is gone: %w", model.ErrNoRoute)
	}
	// Held like a probe's, so the connection outlives the route if that is
	// dropped while the fetch is under way.
	if client := r.relayClient; client != nil {
		client.probes++
		defer func() {
			e.mu.Lock()
			defer e.mu.Unlock()
			client.probes--
			e.pruneRelayClientsLocked(t)
		}()
	}
	e.mu.Unlock()

	var wg sync.WaitGroup
	defer wg.Wait()
	actx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(e.ctx, cancel)()
	type result struct {
		msg *dns.Msg
		d   time.Duration
		err error
	}
	results := make(chan result, 2)
	pending, sent := 0, 0
	start := func() {
		if sent == 2 {
			return
		}
		sent++
		pending++
		attempt := out.Copy()
		wg.Go(func() {
			c, done := context.WithTimeout(actx, 2*set.retryAfter)
			defer done()
			began := time.Now()
			e.mu.Lock()
			ready := usable()
			e.mu.Unlock()
			if !ready {
				results <- result{err: model.ErrNoRoute}
				return
			}
			m, err := e.send(c, t, set, d, r, attempt)
			results <- result{m, time.Since(began), err}
		})
	}
	start()
	timer := time.NewTimer(set.retryAfter)
	defer timer.Stop()
	var errs []error
	failedExchange := false
	for pending > 0 {
		select {
		case <-timer.C:
			start()
		case <-ctx.Done():
			return nil, ctx.Err()
		case res := <-results:
			pending--
			if res.err != nil {
				errs = append(errs, res.err)
				failedExchange = failedExchange || exchangeFailed(res.err)
				start()
				continue
			}
			e.recordReply(t, r, res.d, res.msg)
			restore(q, res.msg)
			return res.msg, nil
		}
	}
	if ctx.Err() == nil && e.ctx.Err() == nil && failedExchange {
		e.record(t, r, 0, errors.Join(errs...))
	}
	return nil, fmt.Errorf("%w: %w", model.ErrNoRoute, errors.Join(errs...))
}

// ResolveExcluding is Resolve restricted to routes that are operator-disjoint
// from avoid.
func (e *Engine) ResolveExcluding(ctx context.Context, q *dns.Msg, avoid model.RouteInfo) (*dns.Msg, model.RouteInfo, error) {
	return e.resolve(ctx, q, nil, &avoid)
}

// TraceExcluding is ResolveExcluding for a traced lookup, which is not counted
// against any route.
func (e *Engine) TraceExcluding(ctx context.Context, q *dns.Msg, avoid model.RouteInfo) (*dns.Msg, model.RouteInfo, error) {
	return e.resolve(ctx, q, &lookupTrace{}, &avoid)
}

const bogusQuarantineReason = "returned data that failed DNSSEC validation"

func (e *Engine) bogusQuarantinedLocked(key string, now time.Time) (bogusQuarantine, bool) {
	q, ok := e.bogus[key]
	if !ok {
		return bogusQuarantine{}, false
	}
	if !now.Before(q.until) {
		delete(e.bogus, key)
		return bogusQuarantine{}, false
	}
	return q, true
}

func (e *Engine) findPairLocked(relayName, resolverName string) (relay, resolver *server, ok bool) {
	for _, s := range e.resolvers {
		if s.name == resolverName {
			resolver = s
			break
		}
	}
	if resolver == nil {
		return nil, nil, false
	}
	if relayName == "" {
		if e.set.policy.threeHop {
			return nil, nil, false
		}
		return nil, resolver, true
	}
	if !e.set.policy.threeHop {
		return nil, nil, false
	}
	for _, s := range e.relays {
		if s.name == relayName {
			relay = s
			break
		}
	}
	if relay == nil {
		return nil, nil, false
	}
	return relay, resolver, true
}

// syncBogusLocked reflects active engine-wide bogus-data quarantines into t.bad
// and removes expired ones so route status, reports and admission agree.
func (e *Engine) syncBogusLocked(t *tunnel, now time.Time) {
	for k, q := range e.bogus {
		if !now.Before(q.until) {
			delete(e.bogus, k)
		}
	}
	for k, q := range t.bad {
		if q.reason == rejectedBogus {
			if _, active := e.bogus[k]; !active {
				delete(t.bad, k)
			}
		}
	}
	for k, bq := range e.bogus {
		if existing, ok := t.bad[k]; ok && existing.reason == rejectedBogus {
			existing.until = bq.until
			t.bad[k] = existing
			continue
		}
		relay, resolver, ok := e.findPairLocked(bq.route.Relay, bq.route.Resolver)
		if !ok || !e.set.policy.allowsOperators(t.info, relay, resolver) {
			continue
		}
		r := &route{relay: relay, resolver: resolver}
		s := r.status(t.info, routeQuarantined)
		s.Reason = bq.reason
		if t.bad == nil {
			t.bad = map[string]quarantine{}
		}
		t.bad[k] = quarantine{status: s, until: bq.until, reason: rejectedBogus}
	}
}

// ReportValidationFailure counts a route as failing, and quarantines it
// engine-wide on the third report within ten minutes.
func (e *Engine) ReportValidationFailure(bad model.RouteInfo) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.reportValidationFailureLocked(bad)
}

func (e *Engine) reportValidationFailureLocked(bad model.RouteInfo) {
	// Counted by name across tunnels: rotation must not reset the tally.
	key := bad.Relay + "|" + bad.Resolver
	now := time.Now()
	if e.lies == nil {
		e.lies = map[string][]time.Time{}
	}
	lies := slices.DeleteFunc(e.lies[key], func(at time.Time) bool { return now.Sub(at) >= lieWindow })
	lies = append(lies, now)
	e.lies[key] = lies[max(0, len(lies)-maxLies):]
	t, r := e.routeLocked(bad)
	if r != nil {
		t.recordHistory(r, now, 0, true)
		r.queries++
		r.failures++
		r.loss = r.loss*0.9 + 10
	}
	if len(lies) < maxLies {
		return
	}
	until := now.Add(e.opts.QuarantineFor)
	info := bad
	if r != nil {
		info = r.info(t.info)
	}
	if e.bogus == nil {
		e.bogus = map[string]bogusQuarantine{}
	}
	e.bogus[key] = bogusQuarantine{until: until, route: info, reason: bogusQuarantineReason}
	emitted := false
	for _, tun := range e.tunnels {
		var dropped *route
		for _, x := range tun.routes {
			if x.key() == key {
				dropped = x
				break
			}
		}
		if dropped != nil {
			e.lostLocked(tun, dropped)
			s := dropped.status(tun.info, routeQuarantined)
			s.Reason = bogusQuarantineReason
			tun.bad[key] = quarantine{status: s, until: until, reason: rejectedBogus}
			e.dropRoutesLocked(tun, func(x *route) bool { return x.key() == key })
			e.routeEvent(tun, dropped, rejectedBogus, bogusQuarantineReason)
			emitted = true
			e.startFillLocked(tun)
			continue
		}
		e.syncBogusLocked(tun, now)
	}
	if !emitted {
		if relay, resolver, ok := e.findPairLocked(info.Relay, info.Resolver); ok {
			for _, tun := range e.tunnels {
				if e.set.policy.allowsOperators(tun.info, relay, resolver) {
					e.routeEvent(tun, &route{relay: relay, resolver: resolver}, rejectedBogus, bogusQuarantineReason)
					break
				}
			}
		}
	}
}
