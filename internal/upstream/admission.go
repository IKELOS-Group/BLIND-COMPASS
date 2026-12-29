package upstream

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"blind-compass/internal/model"
)

const burstSize = 8

// tunnelLocked returns the state for d, creating it on first sight.
func (e *Engine) tunnelLocked(d model.TunnelDialer) *tunnel {
	info := d.Info()
	t := e.tunnels[info.ID]
	if t == nil {
		t = &tunnel{
			admit: make(chan struct{}, 1), bad: map[string]quarantine{},
			relayRTT: map[string]time.Duration{}, hosts: map[string]hostEntry{},
			changed: make(chan struct{}), keyTried: map[string]keyAttempt{},
			relayClients: map[relayClientKey]*relayClient{}, hostLookups: map[string]*hostLookup{},
		}
		t.ctx, t.cancel = context.WithCancel(e.ctx)
		e.tunnels[info.ID] = t
	}
	t.dialer, t.info = d, info
	e.syncBogusLocked(t, time.Now())
	return t
}

// VerifyTunnel benchmarks and admits routes for d. It returns nil as soon as the
// tunnel meets the serving minimum, or after one route proves connectivity when ctx
// ends or candidates run out. A verified tunnel keeps filling in the background.
// The resolver separately enforces the minimum before serving.
func (e *Engine) VerifyTunnel(ctx context.Context, d model.TunnelDialer) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return fmt.Errorf("upstream closed: %w", model.ErrNoRoute)
	}
	t := e.tunnelLocked(d)
	e.startFillLocked(t)
	for t.filling && !e.hasServingPairLocked(t) && ctx.Err() == nil && t.ctx.Err() == nil {
		changed := t.changed
		e.mu.Unlock()
		select {
		case <-changed:
		case <-ctx.Done():
		case <-t.ctx.Done():
		}
		e.mu.Lock()
	}
	if e.tunnels[t.info.ID] == t {
		eligible := e.eligibleRoutesLocked(t, t.info)
		if len(eligible) > 0 {
			t.wasServing = t.wasServing || e.set.serving(eligible)
			return nil
		}
	}
	return fmt.Errorf("tunnel %s: %w (%s)", t.info.Name, model.ErrNoRoute, rejections(t.bad))
}

// operatorsDisjoint is the anti-collusion test between two routes, each given by
// its relay operator ("" for none) and resolver operator: no operator of one may
// take part in the other, in either role. A route with a relay is never counted
// as disjoint from one without.
func operatorsDisjoint(relayA, resolverA, relayB, resolverB string) bool {
	if (relayA == "") != (relayB == "") || resolverA == resolverB {
		return false
	}
	return relayA == "" || (relayA != relayB && relayA != resolverB && resolverA != relayB)
}

func (r *route) operators() (relay, resolver string) {
	if r.relay != nil {
		relay = r.relay.operator
	}
	return relay, r.resolver.operator
}

func operatorDisjoint(a, b *route) bool {
	relayA, resolverA := a.operators()
	relayB, resolverB := b.operators()
	return operatorsDisjoint(relayA, resolverA, relayB, resolverB)
}

func (e *Engine) hasServingPairLocked(t *tunnel) bool {
	return e.set.serving(e.eligibleRoutesLocked(t, t.info))
}

func hasDisjointPair(routes []*route) bool {
	return slices.ContainsFunc(routes, func(r *route) bool { return partnered(routes, r) })
}

// signalLocked wakes whoever waits for t to change.
func (t *tunnel) signalLocked() {
	close(t.changed)
	t.changed = make(chan struct{})
}

// rejections summarises why candidates were quarantined.
func rejections(bad map[string]quarantine) string {
	count := map[string]int{}
	for _, q := range bad {
		switch q.reason {
		case rejectedSlow:
			count["rtt"]++
		case rejectedLossy:
			count["loss"]++
		case rejectedDNSSEC, rejectedMaterial:
			count["dnssec"]++
		case rejectedLost:
			count["repeated query failures"]++
		case rejectedBogus:
			count[string(rejectedBogus)]++
		case rejectedNetworkUnknown:
			count["unknown network"]++
		case rejectedNetworkOverlap:
			count["shared network"]++
		default:
			count["failed"]++
		}
	}
	var out []string
	for r, n := range count {
		out = append(out, fmt.Sprintf("%d %s", n, r))
	}
	slices.Sort(out)
	if len(out) == 0 {
		return "no eligible candidates"
	}
	return strings.Join(out, ", ")
}

// startFillLocked refills a short pool in the background. The run is bounded by
// AdmitTimeout and ends with the tunnel.
func (e *Engine) startFillLocked(t *tunnel) {
	if e.closed || t.ctx.Err() != nil {
		return
	}
	if t.filling {
		t.again = true
		return
	}
	eligible := e.eligibleRoutesLocked(t, t.info)
	if len(e.set.primaries(eligible)) >= e.set.poolSize && e.set.serving(eligible) && !e.odohWorkLocked(t) {
		return
	}
	t.filling = true
	e.wg.Add(1)
	go func() {
		defer e.wg.Done()
		for more := true; more; {
			ctx, cancel := context.WithTimeout(t.ctx, e.opts.AdmitTimeout)
			e.fill(ctx, t)
			cancel()
			e.mu.Lock()
			more = t.again && t.ctx.Err() == nil
			t.again = false
			t.filling = more
			t.signalLocked()
			e.mu.Unlock()
		}
	}()
}

// fill admits routes until the pool is full or candidates or time run out.
// DNSCrypt goes first because ODoH needs it to look up hostnames.
func (e *Engine) fill(ctx context.Context, t *tunnel) {
	select {
	case t.admit <- struct{}{}:
	case <-ctx.Done():
		return
	}
	defer func() {
		e.mu.Lock()
		e.noteRouteMinimumLocked(t)
		stranded := t.wasServing && t.ctx.Err() == nil &&
			!e.hasServingPairLocked(t) && e.reportLocked(t)
		e.mu.Unlock()
		<-t.admit
		if stranded {
			e.tunnelFailed(t)
		}
	}()

	e.mu.Lock()
	set, reserve, d := e.set, e.set.odohReserve(t.info), t.dialer
	due := t.expiredRouteHosts(time.Now())
	e.mu.Unlock()
	// Refresh existing routes before judging the tunnel's serving minimum.
	var refresh sync.WaitGroup
	for host := range due {
		refresh.Go(func() { _, _ = e.lookup(ctx, t, d, host) })
	}
	refresh.Wait()

	plain := []string{protoDNSCrypt, protoDoH}
	if reserve == 0 {
		e.admit(ctx, t, set, plain, set.poolSize)
		return
	}
	// Half the run at most, so that a search for a DNSCrypt backup that finds
	// none still leaves time to fetch keys and try ODoH.
	first, cancel := context.WithTimeout(ctx, e.opts.AdmitTimeout/2)
	e.admit(first, t, set, plain, max(1, set.poolSize-reserve))
	cancel()
	e.fetchKeys(ctx, t, d)
	e.admit(ctx, t, set, []string{protoODoH}, reserve)
	// Slots ODoH could not use go back to DNSCrypt.
	e.admit(ctx, t, set, plain, set.poolSize)
}

// interleave orders candidates round-robin across shuffled operators, so that
// operators running a hundred servers do not crowd out the rest.
func interleave(servers []*server) []*server {
	groups := map[string][]*server{}
	for _, s := range servers {
		groups[s.operator] = append(groups[s.operator], s)
	}
	var order [][]*server
	for _, g := range groups {
		rand.Shuffle(len(g), func(i, j int) { g[i], g[j] = g[j], g[i] })
		order = append(order, g)
	}
	rand.Shuffle(len(order), func(i, j int) { order[i], order[j] = order[j], order[i] })
	out := make([]*server, 0, len(servers))
	for i := 0; len(out) < len(servers); i++ {
		for _, g := range order {
			if i < len(g) {
				out = append(out, g[i])
			}
		}
	}
	return out
}

type sampler struct {
	relays    []*server // [nil] in 2-hop mode
	resolvers []*server
	tried     map[string]bool
	skip      func(string) bool
	relayNext int
	resNext   int
}

// candidateAllowed checks literal and cached addresses before spending a probe.
// Caller holds Engine.mu.
func (t *tunnel) candidateAllowed(p policy, relay, resolver *server) bool {
	return t.candidateError(p, relay, resolver) == nil
}

func (t *tunnel) candidateError(p policy, relay, resolver *server) error {
	cached := func(s *server) []netip.Addr {
		if stampAddress(s.stamp).IsValid() {
			return nil
		}
		host, _ := hostPort(s.stamp.Host)
		return t.cachedHost(host, time.Now())
	}
	r := route{relay: relay, resolver: resolver}
	switch resolver.protocol() {
	case protoODoH:
		if relay != nil {
			r.hop.addrs = cached(relay)
		}
		r.targetAddrs = cached(resolver)
	case protoDoH:
		r.hop.addrs = cached(resolver)
	}
	return p.allows(t.info, &r, true)
}

// batch picks up to n untried, policy-compliant pairs. Prefer candidates
// that restore disjointness, then alternate fast relays with exploration.
// At a full ODoH allocation, only replacements that can restore service
// without exceeding the allocation are useful. Caller holds Engine.mu.
func (s *sampler) batch(t *tunnel, set settings, eligible []*route, n int, fullODoH bool) []*route {
	used := map[string]bool{}
	for _, r := range t.routes {
		used["relay "+r.relayName()], used["resolver "+r.resolver.name] = true, true
	}
	var fast []*server
	for _, r := range s.relays {
		if r != nil {
			if d, ok := t.relayRTT[r.name]; ok && d <= set.maxRTT {
				fast = append(fast, r)
			}
		}
	}
	slices.SortFunc(fast, func(a, b *server) int { return int(t.relayRTT[a.name] - t.relayRTT[b.name]) })

	primaries := set.primaries(eligible)
	serving := set.serving(eligible)
	pair := func(relay *server, repair bool) (*route, int) {
		var fallback *route
		var fallbackNext int
		for i := range s.resolvers {
			idx := (s.resNext + i) % len(s.resolvers)
			r := &route{relay: relay, resolver: s.resolvers[idx]}
			key := r.key()
			if s.tried[key] || (s.skip != nil && s.skip(key)) || !t.candidateAllowed(set.policy, r.relay, r.resolver) {
				continue
			}
			if _, bad := t.bad[key]; bad || slices.ContainsFunc(t.routes, func(a *route) bool { return a.key() == key }) {
				continue
			}
			// A backup not kept is not worth probing again until one is needed.
			if _, spare := t.spare[key]; spare && serving {
				continue
			}
			if fullODoH && !set.odohReplacement(eligible, r, set.odohReserve(t.info)) {
				continue
			}
			partner := partnered(primaries, r)
			if repair && !partner {
				continue
			}
			if isODoH(r) && len(set.primaries(t.routes)) >= set.poolSize && !partner {
				// Skip a candidate that would be trimmed even with a perfect score.
				routes := append(set.primaries(t.routes), r)
				prospective := append(slices.Clone(eligible), r)
				odoh := countODoH(routes)
				if set.trimRouteIndex(routes, prospective, odoh, odoh > set.odohReserve(t.info)) == len(routes)-1 {
					continue
				}
			}
			if !used["resolver "+r.resolver.name] {
				return r, idx + 1
			}
			if fallback == nil {
				fallback, fallbackNext = r, idx+1
			}
		}
		return fallback, fallbackNext
	}

	var out []*route
	pick := func(repair bool) (*route, int) {
		if len(out)%2 == 1 {
			for _, relay := range fast {
				if r, next := pair(relay, repair); r != nil {
					return r, next
				}
			}
		}
		var fallback *route
		var fallbackRelay, fallbackResolver int
		for i := range s.relays {
			idx := (s.relayNext + i) % len(s.relays)
			r, next := pair(s.relays[idx], repair)
			if r == nil {
				continue
			}
			if !used["relay "+r.relayName()] {
				s.relayNext = idx + 1
				return r, next
			}
			if fallback == nil {
				fallback, fallbackRelay, fallbackResolver = r, idx+1, next
			}
		}
		if fallback != nil {
			s.relayNext = fallbackRelay
		}
		return fallback, fallbackResolver
	}

	// With a primary in hand, only a route with other operators is wanted.
	repair := len(primaries) > 0 && !serving
	for len(out) < n {
		r, next := pick(repair)
		if r == nil && repair && !fullODoH {
			// A different combination of two new routes may be needed.
			repair = false
			r, next = pick(false)
		}
		if r == nil {
			break
		}
		s.resNext = next
		s.tried[r.key()] = true
		used["relay "+r.relayName()], used["resolver "+r.resolver.name] = true, true
		out = append(out, r)
	}
	return out
}

// odohReplacement reports that r, though ODoH's share is full, would give the
// tunnel its serving minimum.
func (s settings) odohReplacement(eligible []*route, r *route, reserve int) bool {
	return reserve > 0 && !s.serving(eligible) &&
		slices.ContainsFunc(s.primaries(eligible), func(a *route) bool {
			return operatorDisjoint(a, r)
		})
}

// admit benchmarks pairs of the given protocols until t has target primaries
// and its serving minimum. MaxCandidates bounds the general sample and,
// separately, the search for a route to retry on.
func (e *Engine) admit(ctx context.Context, t *tunnel, set settings, protocols []string, target int) {
	want := func(s *server) bool { return slices.Contains(protocols, s.protocol()) }
	odoh := slices.Contains(protocols, protoODoH)
	room := func(eligible []*route) bool {
		primaries := set.primaries(eligible)
		if odoh {
			return countODoH(primaries) < target || !set.serving(eligible)
		}
		// Even a full pool needs candidates below the serving minimum.
		return len(primaries) < target || !set.serving(eligible)
	}
	e.mu.Lock()
	if odoh && (e.set.odohReserve(t.info) == 0 || !slices.ContainsFunc(t.routes, isDNSCrypt)) {
		e.mu.Unlock()
		return
	}
	s := &sampler{
		tried: map[string]bool{},
		skip: func(key string) bool {
			_, bad := e.bogusQuarantinedLocked(key, time.Now())
			return bad
		},
	}
	s.resolvers = interleave(slices.DeleteFunc(slices.Clone(e.resolvers), func(x *server) bool {
		// No usable key means waiting, not a failure to quarantine.
		return !want(x) || (odoh && e.usableKeyLocked(x.stamp.Host, t.info) == nil)
	}))
	if set.policy.threeHop {
		s.relays = interleave(slices.DeleteFunc(slices.Clone(e.relays), func(x *server) bool { return !want(x) }))
	} else {
		s.relays = []*server{nil}
	}
	d := t.dialer
	e.mu.Unlock()
	if len(s.relays) == 0 || len(s.resolvers) == 0 {
		return
	}
	var general, disjoint int
	for ctx.Err() == nil {
		e.mu.Lock()
		var batch []*route
		eligible := e.eligibleRoutesLocked(t, t.info)
		tried := &general
		if len(set.primaries(eligible)) > 0 && !set.serving(eligible) {
			tried = &disjoint
		}
		if room(eligible) && *tried < e.opts.MaxCandidates {
			fullODoH := odoh && countODoH(set.primaries(eligible)) >= target
			batch = s.batch(t, set, eligible, min(e.opts.Concurrency, e.opts.MaxCandidates-*tried), fullODoH)
		}
		e.mu.Unlock()
		if len(batch) == 0 {
			return
		}
		*tried += len(batch)

		rctx, cancel := context.WithCancel(ctx)
		var wg sync.WaitGroup
		for _, r := range batch {
			wg.Add(1)
			go func() {
				defer wg.Done()
				err := e.probe(rctx, t, set, d, r)
				e.mu.Lock()
				defer e.mu.Unlock()
				defer e.releaseRelayProbeLocked(t, r)
				// A probe cut short, or one that lost its key, says nothing
				// about the pair.
				if err != nil && (rctx.Err() != nil || errors.Is(err, errNoODoHKey)) {
					return
				}
				e.verdictLocked(t, r, err, room(e.eligibleRoutesLocked(t, t.info)))
				if !room(e.eligibleRoutesLocked(t, t.info)) {
					cancel()
				}
			}()
		}
		wg.Wait()
		cancel()
	}
}

// verdictLocked admits or quarantines a probed route under the current policy.
func (e *Engine) verdictLocked(t *tunnel, r *route, err error, room bool) {
	if bq, bad := e.bogusQuarantinedLocked(r.key(), time.Now()); bad {
		s := r.status(t.info, routeQuarantined)
		s.Reason = bq.reason
		t.bad[r.key()] = quarantine{status: s, until: bq.until, reason: rejectedBogus}
		return
	}
	// The validator changed while this probe ran: neither verdict stands.
	if r.generation != e.set.generation {
		return
	}
	if isODoH(r) {
		reserve := e.set.odohReserve(t.info)
		eligible := e.eligibleRoutesLocked(t, t.info)
		// The share is of primaries; a backup does not take from it.
		if reserve == 0 || !slices.ContainsFunc(eligible, isDNSCrypt) ||
			!(err == nil && e.set.isBackup(r)) && countODoH(e.set.primaries(eligible)) >= reserve &&
				!e.set.odohReplacement(eligible, r, reserve) {
			return
		}
	}
	if r.relay != nil {
		d := r.rtt
		if d == 0 || rejectionOf(err) == rejectedLossy {
			d = time.Hour
		}
		if old, ok := t.relayRTT[r.relay.name]; !ok || d < old {
			t.relayRTT[r.relay.name] = d
		}
	}
	if err == nil {
		err = e.set.admissionError(r)
	}
	if err != nil {
		e.quarantineLocked(t, r, rejectionOf(err), err.Error())
		return
	}
	// The configuration may have changed while the probe ran. A backup is
	// always taken in, and trimmed if the pool has better ones.
	listed := func(set []*server, s *server) bool { return s == nil || slices.Contains(set, s) }
	backup := e.set.isBackup(r)
	if (room || backup) && listed(e.relays, r.relay) && listed(e.resolvers, r.resolver) &&
		e.keyedLocked(t.info, r) {
		if err := e.set.policy.allows(t.info, r, false); err != nil {
			e.quarantineLocked(t, r, rejectionOf(err), err.Error())
			return
		}
		if !r.currentAddresses(t, time.Now()) {
			return
		}
		delete(t.bad, r.key())
		t.routes = append(t.routes, r)
		t.streak, t.reported = 0, false
		if !backup {
			t.primaryLost = false
		}
		e.trimLocked(t)
		t.signalLocked()
		if slices.Contains(t.routes, r) {
			e.routeEvent(t, r, admitted, "")
		}
	}
}

// trimLocked drops, among primaries, ODoH beyond its share, then the slowest
// plain routes above the pool limit, keeping a DNSCrypt route for the hostname
// lookups. Backups are trimmed by their own rule.
func (e *Engine) trimLocked(t *tunnel) {
	defer e.pruneRelayClientsLocked(t)
	defer func() {
		if e.hasServingPairLocked(t) {
			t.resetRouteMinimumLocked()
		}
	}()
	defer e.trimBackupsLocked(t)
	reserve := e.set.odohReserve(t.info)
	if !slices.ContainsFunc(t.routes, isDNSCrypt) {
		reserve = 0
	}
	for {
		primaries := e.set.primaries(t.routes)
		odoh := countODoH(primaries)
		surplus := odoh > reserve
		if !surplus && len(primaries) <= e.set.poolSize {
			return
		}
		worst := e.set.trimRouteIndex(primaries, e.eligibleRoutesLocked(t, t.info), odoh, surplus)
		if worst < 0 {
			return
		}
		t.routes = slices.DeleteFunc(t.routes, func(r *route) bool { return r == primaries[worst] })
	}
}

func (s settings) trimRouteIndex(routes, eligible []*route, odoh int, surplus bool) int {
	worst, bestRank := -1, 0
	hasPair := s.serving(eligible)
	for i, r := range routes {
		if surplus && !isODoH(r) || isDNSCrypt(r) && odoh > 0 && len(routes)-odoh == 1 {
			continue
		}
		rank := 0
		index := slices.Index(eligible, r)
		switch {
		case index < 0:
			rank = -1 // keep usable routes ahead of expired or rejected routes
		case !surplus && isODoH(r):
			rank++ // prefer dropping a plain route within share
		}
		if index >= 0 {
			if hasPair && !s.servingExcept(eligible, index) {
				rank += 4 // preserve a serving pair when possible
			}
			if !hasPair && !sameOperatorPairElsewhere(eligible, index) {
				rank += 2 // keep operator diversity while trying to form a pair
			}
		}
		if worst < 0 || rank < bestRank || rank == bestRank && score(r) > score(routes[worst]) {
			worst, bestRank = i, rank
		}
	}
	return worst
}

func sameOperatorPairElsewhere(routes []*route, index int) bool {
	r := routes[index]
	for i, other := range routes {
		if i != index && r.resolver.operator == other.resolver.operator &&
			(r.relay == nil && other.relay == nil ||
				r.relay != nil && other.relay != nil && r.relay.operator == other.relay.operator) {
			return true
		}
	}
	return false
}

func (e *Engine) dropRoutesLocked(t *tunnel, drop func(*route) bool) {
	before := len(t.routes)
	t.routes = slices.DeleteFunc(t.routes, drop)
	e.trimLocked(t)
	if len(t.routes) < before {
		e.noteRouteMinimumLocked(t)
	}
}

// prepareRoute fills in what a candidate needs before its first exchange.
func (e *Engine) prepareRoute(ctx context.Context, t *tunnel, d model.TunnelDialer, r *route) error {
	switch r.resolver.protocol() {
	case protoDNSCrypt:
		p, err := newPath(r.relay, r.resolver)
		if err != nil {
			return errors.New("unusable address")
		}
		r.path = p
		if _, err := e.routeCert(ctx, d, r); err != nil {
			return fmt.Errorf("certificate: %w", err)
		}
		return nil
	case protoODoH:
		if d.Info().Direct {
			return errDirectODoH
		}
		var err error
		r.hop, err = e.hop(ctx, t, d, r.relay.stamp)
		if err != nil {
			return networkResolutionError("relay", err)
		}
		// Check the tunnel's own resolution. The relay still gets the hostname
		// and can resolve it to a different address (for example through geo DNS).
		target, err := e.hop(ctx, t, d, r.resolver.stamp)
		if err != nil {
			return networkResolutionError("resolver", err)
		}
		r.targetAddrs = target.addrs
		return nil
	}
	var err error
	r.hop, err = e.hop(ctx, t, d, r.resolver.stamp)
	if err != nil {
		return networkResolutionError("resolver", err)
	}
	return nil
}

func networkResolutionError(hop string, err error) error {
	return probeRejection{rejectedNetworkUnknown, fmt.Errorf("network of the %s is unknown: %w", hop, err)}
}

// hop turns an HTTPS stamp into addresses, looking the host up over admitted
// DNSCrypt routes of this tunnel if the stamp has none. HTTPS dials the first.
func (e *Engine) hop(ctx context.Context, t *tunnel, d model.TunnelDialer, st Stamp) (httpsHop, error) {
	host, port := hostPort(st.Host)
	h := httpsHop{host: host, port: port, path: st.Path, hashes: st.Hashes}
	if st.Addr != "" {
		ap, err := netip.ParseAddrPort(st.Addr)
		if err != nil {
			return h, err
		}
		h.addrs, h.port = []netip.Addr{ap.Addr()}, ap.Port()
		return h, nil
	}
	if a, err := netip.ParseAddr(host); err == nil {
		h.addrs = []netip.Addr{a}
		return h, nil
	}
	var err error
	h.addrs, err = e.lookup(ctx, t, d, host)
	if err != nil {
		return h, fmt.Errorf("resolve host: %w", err)
	}
	return h, nil
}

func canonicalHost(host string) string { return strings.ToLower(dns.Fqdn(host)) }

func resolvedStampHost(st Stamp) string {
	if st.Host == "" || stampAddress(st).IsValid() {
		return ""
	}
	host, _ := hostPort(st.Host)
	return canonicalHost(host)
}

// addressHosts returns the primary HTTPS hop and, for ODoH, the target.
func (r *route) addressHosts() (hop, target string) {
	switch r.resolver.protocol() {
	case protoODoH:
		if r.relay != nil {
			hop = resolvedStampHost(r.relay.stamp)
		}
		target = resolvedStampHost(r.resolver.stamp)
	case protoDoH:
		hop = resolvedStampHost(r.resolver.stamp)
	}
	return hop, target
}

// Caller holds Engine.mu. An expired or superseded answer cannot authorize a send.
func (r *route) currentAddresses(t *tunnel, now time.Time) bool {
	hop, target := r.addressHosts()
	return (hop == "" || slices.Equal(t.cachedHost(hop, now), r.hop.addrs) && len(r.hop.addrs) > 0) &&
		(target == "" || slices.Equal(t.cachedHost(target, now), r.targetAddrs) && len(r.targetAddrs) > 0)
}

func (t *tunnel) cachedHost(host string, now time.Time) []netip.Addr {
	cached := t.hosts[canonicalHost(host)]
	if now.Before(cached.expires) {
		return cached.addrs
	}
	return nil
}

func (t *tunnel) expiredRouteHosts(now time.Time) map[string]struct{} {
	due := map[string]struct{}{}
	for _, r := range t.routes {
		hop, target := r.addressHosts()
		for _, host := range [...]string{hop, target} {
			if host != "" && t.cachedHost(host, now) == nil {
				due[host] = struct{}{}
			}
		}
	}
	return due
}

func (e *Engine) applyHostResultLocked(t *tunnel, host string, entry hostEntry, err error) {
	if err != nil {
		delete(t.hosts, host)
	} else {
		t.hosts[host] = entry
	}
	e.dropRoutesLocked(t, func(r *route) bool {
		hop, target := r.addressHosts()
		if host != hop && host != target {
			return false
		}
		if err != nil {
			return true
		}
		if host == hop {
			r.hop.addrs = entry.addrs
		}
		if host == target {
			r.targetAddrs = entry.addrs
		}
		if e.set.policy.allows(t.info, r, false) != nil {
			return true
		}
		if isODoH(r) && host == hop {
			r.relayClient = e.relayClientLocked(t, t.dialer, r.relay.name, r.hop)
		}
		return false
	})
	t.signalLocked()
}

func (e *Engine) lookup(ctx context.Context, t *tunnel, d model.TunnelDialer, host string) ([]netip.Addr, error) {
	host = canonicalHost(host)
	e.mu.Lock()
	set := e.set
	if cached := t.cachedHost(host, time.Now()); len(cached) != 0 {
		e.mu.Unlock()
		return cached, nil
	}
	if t.hostLookups == nil {
		t.hostLookups = map[string]*hostLookup{}
	}
	if inflight := t.hostLookups[host]; inflight != nil {
		e.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-inflight.done:
			return inflight.entry.addrs, inflight.err
		}
	}
	inflight := &hostLookup{done: make(chan struct{}), err: model.ErrNoRoute}
	t.hostLookups[host] = inflight
	// Choosing reads the routes' health, which queries update under the lock.
	order := e.set.hostRoutes(t.routes)
	e.mu.Unlock()
	var lied *route
	for _, r := range order {
		inflight.entry, inflight.err = e.lookupAddresses(ctx, t, set, d, r, host)
		var bogus *bogusHost
		if errors.As(inflight.err, &bogus) {
			// A failed fetch does not show that the route lied.
			if !bogus.transient && lied == nil {
				lied = r
			}
			continue
		}
		// As for a client, the first route is reported once another's answer,
		// with or without addresses, is not bogus.
		if lied != nil && (inflight.err == nil || errors.Is(inflight.err, errNoAddress)) {
			e.reportForgedHost(set, lied, d.Info())
		}
		if inflight.err == nil {
			break
		}
	}
	e.mu.Lock()
	switch {
	case set.generation != e.set.generation:
		inflight.entry, inflight.err = hostEntry{}, errors.New("the DNSSEC validator changed during the lookup")
	case t.ctx.Err() == nil:
		e.applyHostResultLocked(t, host, inflight.entry, inflight.err)
	}
	if t.hostLookups[host] == inflight {
		delete(t.hostLookups, host)
	}
	close(inflight.done)
	e.mu.Unlock()
	return inflight.entry.addrs, inflight.err
}

var carrierGradeNAT = netip.MustParsePrefix("100.64.0.0/10")

func (e *Engine) lookupAddresses(ctx context.Context, t *tunnel, set settings, d model.TunnelDialer, r *route, host string) (hostEntry, error) {
	var entry hostEntry
	for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
		q := new(dns.Msg)
		q.SetQuestion(dns.Fqdn(host), qtype)
		if set.validator != nil {
			q.CheckingDisabled = true
			q.SetEdns0(udpPayloadSize, true)
		}
		out, err := prepare(q)
		if err != nil {
			return hostEntry{}, err
		}
		c, cancel := context.WithTimeout(ctx, set.probeTimeout())
		resp, err := e.send(c, t, set, d, r, out)
		cancel()
		if err != nil {
			return hostEntry{}, err
		}
		if resp.Rcode != dns.RcodeSuccess && resp.Rcode != dns.RcodeNameError {
			return hostEntry{}, fmt.Errorf("address lookup returned %s", dns.RcodeToString[resp.Rcode])
		}
		if set.validator != nil {
			if resp, err = e.checkHost(ctx, t, set, d, r, out, resp); err != nil {
				return hostEntry{}, err
			}
		}
		for _, rr := range resp.Answer {
			var addr netip.Addr
			switch rr := rr.(type) {
			case *dns.A:
				if qtype == dns.TypeA {
					addr, _ = netip.AddrFromSlice(rr.A.To4())
				}
			case *dns.AAAA:
				if qtype == dns.TypeAAAA {
					addr, _ = netip.AddrFromSlice(rr.AAAA.To16())
				}
			}
			addr = addr.Unmap()
			if addr.IsGlobalUnicast() && !addr.IsPrivate() && !carrierGradeNAT.Contains(addr) {
				entry.addrs = append(entry.addrs, addr)
				ttl := min(max(time.Duration(rr.Header().Ttl)*time.Second, time.Minute), time.Hour)
				expires := time.Now().Add(ttl)
				if entry.expires.IsZero() || expires.Before(entry.expires) {
					entry.expires = expires
				}
			}
		}
	}
	if len(entry.addrs) == 0 {
		return hostEntry{}, errNoAddress
	}
	return entry, nil
}

// hostRoutes orders the DNSCrypt routes a hop's name is asked on, as a lookup of
// the daemon's own would be: a primary first; then a route with other operators
// to retry on, a backup if no primary has them; then the other primaries, and a
// backup last. Without backups it is two attempts.
func (s settings) hostRoutes(routes []*route) []*route {
	primaries, backups := s.split(slices.DeleteFunc(slices.Clone(routes), func(r *route) bool { return !isDNSCrypt(r) }))
	if len(primaries) == 0 {
		primaries, backups = backups, nil
	}
	if len(primaries) == 0 {
		return nil
	}
	first := p2(primaries)
	second := another(primaries, first)
	if len(backups) == 0 {
		return []*route{first, second}
	}
	order := []*route{first}
	if !operatorDisjoint(first, second) {
		if i := slices.IndexFunc(backups, func(r *route) bool { return operatorDisjoint(first, r) }); i >= 0 {
			second = backups[i]
		}
	}
	if second != first {
		order = append(order, second)
	}
	for _, r := range append(primaries, backups[0]) {
		if !slices.Contains(order, r) {
			order = append(order, r)
		}
	}
	return order
}

// probe measures a burst of valid replies. The caller applies the current
// admission limits under the engine lock, since they can change during a probe.
func (e *Engine) probe(ctx context.Context, t *tunnel, set settings, d model.TunnelDialer, r *route) error {
	r.generation = set.generation
	if err := set.policy.allows(d.Info(), r, true); err != nil {
		return err
	}
	c, cancel := context.WithTimeout(ctx, 2*set.probeTimeout())
	err := e.prepareRoute(c, t, d, r)
	if err == nil {
		err = set.policy.allows(d.Info(), r, false)
	}
	if err == nil && isODoH(r) {
		err = e.holdRelayClient(t, d, r)
		if err == nil {
			err = r.relayClient.warm(c)
		}
	}
	cancel()
	if err != nil {
		return err
	}

	type sample struct {
		rtt      time.Duration
		ad       bool
		servfail bool
		err      error // the exchange failed
		material error // the reply lost DNSSEC material
	}
	validating := set.validator != nil
	probes := e.admissionProbes(validating)
	samples := make([]sample, len(probes))
	var wg sync.WaitGroup
	for i, p := range probes {
		wg.Add(1)
		go func() {
			defer wg.Done()
			q, err := p.query(validating)
			if err != nil {
				samples[i].err = err
				return
			}
			c, cancel := context.WithTimeout(ctx, set.probeTimeout())
			defer cancel()
			began := time.Now()
			resp, err := e.send(c, t, set, d, r, q)
			s := sample{rtt: time.Since(began), err: err}
			if err == nil {
				s.ad = resp.AuthenticatedData
				s.servfail = resp.Rcode == dns.RcodeServerFailure
				if resp.Rcode != dns.RcodeSuccess && resp.Rcode != dns.RcodeNameError &&
					!(p.kind == probeBogus && s.servfail) {
					s.err = fmt.Errorf("invalid answer: %s", dns.RcodeToString[resp.Rcode])
					// The plain probes show whether the resolver answers at all.
					if p.kind >= probeProof {
						s.material, s.err = s.err, nil
						if p.kind == probeBulk {
							s.material = fmt.Errorf("%s (%w)", cannotCarry, s.material)
						}
					}
				} else if p.kind >= probeProof {
					s.material = e.checkMaterial(ctx, t, set, d, r, q, resp)
				}
			} else if p.kind == probeBulk && exchangeFailed(err) {
				// A large answer that never arrives is the route's size limit.
				s.material, s.err = fmt.Errorf("%s (%w)", cannotCarry, err), nil
			}
			samples[i] = s
		}()
	}
	wg.Wait()

	var rtts []time.Duration
	var failed []error
	var lost error
	bogusAccepted, validated := false, false
	for i, s := range samples {
		p := probes[i]
		if s.err != nil {
			if errors.Is(s.err, errNoODoHKey) {
				return s.err
			}
			failed = append(failed, s.err)
		}
		// A route too narrow for the keys also fails whatever needs them, so the
		// key set's own failure is the one to report.
		if s.material != nil && (lost == nil || p.kind == probeBulk) {
			lost = fmt.Errorf("dnssec material: %s: %w", p, s.material)
		}
		switch p.kind {
		case probeBogus:
			bogusAccepted = s.err == nil && !s.servfail
			continue
		case probeSigned:
			validated = s.ad
		case probeBulk:
			continue
		}
		if s.err == nil {
			rtts = append(rtts, s.rtt)
		}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	r.lastProbe = time.Now()
	r.loss = 100 * float64(len(failed)) / burstSize
	if n := len(rtts); n > 0 {
		slices.Sort(rtts)
		r.rtt = (rtts[(n-1)/2] + rtts[n/2]) / 2
	}
	if len(failed) > 0 {
		return probeRejection{rejectedLossy, fmt.Errorf("loss: %d of %d probes failed: %w", len(failed), burstSize, failed[0])}
	}
	r.ewma = r.rtt
	if validating {
		r.dnssec = lost == nil
		if lost != nil {
			return probeRejection{rejectedMaterial, lost}
		}
		return nil
	}
	r.bogusAccepted = bogusAccepted
	r.dnssec = validated && !bogusAccepted
	return nil
}

func (set settings) admissionError(r *route) error {
	// Only recommend a higher limit for routes that pass all other checks.
	if !r.dnssec {
		if set.validator != nil {
			return probeRejection{rejectedMaterial, errors.New("dnssec material: not carried intact")}
		}
		if r.bogusAccepted {
			return probeRejection{rejectedDNSSEC, errors.New("dnssec: bogus name was not rejected")}
		}
		return probeRejection{rejectedDNSSEC, errors.New("dnssec: signed name was not validated")}
	}
	if r.rtt > set.backupRTT {
		limit := "limit"
		if set.backupRTT > set.maxRTT {
			limit = "backup limit"
		}
		return probeRejection{rejectedSlow, fmt.Errorf("rtt: median %d ms over the %d ms %s", r.medianMillisCeil(), set.backupRTT.Milliseconds(), limit)}
	}
	return nil
}

// Rebenchmark probes every admitted route again, gives quarantined pairs a new
// chance and refills the pools.
func (e *Engine) Rebenchmark(ctx context.Context) error {
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return fmt.Errorf("upstream closed: %w", model.ErrNoRoute)
	}
	var tunnels []*tunnel
	for _, t := range e.tunnels {
		tunnels = append(tunnels, t)
	}
	e.wg.Add(1)
	e.mu.Unlock()
	defer e.wg.Done()

	var errs []error
	for _, t := range tunnels {
		c, cancel := context.WithTimeout(ctx, e.opts.AdmitTimeout)
		stop := context.AfterFunc(t.ctx, cancel)
		e.reprobe(c, t)
		e.fill(c, t)
		stop()
		cancel()
		e.mu.Lock()
		if len(t.routes) == 0 && e.tunnels[t.info.ID] == t {
			errs = append(errs, fmt.Errorf("tunnel %s: %w", t.info.Name, model.ErrNoRoute))
		}
		e.mu.Unlock()
	}
	return errors.Join(append(errs, ctx.Err())...)
}

func (e *Engine) reprobe(ctx context.Context, t *tunnel) {
	e.mu.Lock()
	clear(t.bad)
	e.syncBogusLocked(t, time.Now())
	clear(t.relayRTT)
	clear(t.keyTried)
	clear(t.hosts)
	clear(t.spare)
	set, d := e.set, t.dialer
	e.trimLocked(t)
	old := slices.Clone(t.routes)
	e.mu.Unlock()
	e.reprobeRoutes(ctx, t, set, d, old)
}

// reprobeRoutes probes admitted routes again. Each keeps its place until there
// is a verdict, which may move it between the classes or quarantine it.
func (e *Engine) reprobeRoutes(ctx context.Context, t *tunnel, set settings, d model.TunnelDialer, old []*route) {
	var wg sync.WaitGroup
	slots := make(chan struct{}, e.opts.Concurrency)
	for _, r := range old {
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			// Probe a copy: the live route keeps serving until there is a verdict.
			fresh := &route{relay: r.relay, resolver: r.resolver}
			err := e.probe(ctx, t, set, d, fresh)
			e.mu.Lock()
			defer e.mu.Unlock()
			defer e.releaseRelayProbeLocked(t, fresh)
			if err != nil && (ctx.Err() != nil || errors.Is(err, errNoODoHKey)) {
				return
			}
			i := slices.Index(t.routes, r)
			if i < 0 || fresh.generation != e.set.generation {
				return
			}
			if bq, bad := e.bogusQuarantinedLocked(fresh.key(), time.Now()); bad {
				e.lostLocked(t, r)
				e.dropRoutesLocked(t, func(prior *route) bool { return prior == r })
				s := fresh.status(t.info, routeQuarantined)
				s.Reason = bq.reason
				t.bad[fresh.key()] = quarantine{status: s, until: bq.until, reason: rejectedBogus}
				return
			}
			if err == nil {
				err = e.set.policy.allows(t.info, fresh, false)
			}
			if err == nil && !fresh.currentAddresses(t, time.Now()) {
				err = errors.New("route hostname addresses are no longer current")
			}
			if err == nil {
				err = e.set.admissionError(fresh)
			}
			if err != nil {
				// Too slow even for a backup is not the same as failing.
				if rejectionOf(err) != rejectedSlow {
					e.lostLocked(t, r)
				}
				e.dropRoutesLocked(t, func(prior *route) bool { return prior == r })
				e.quarantineLocked(t, fresh, rejectionOf(err), err.Error())
				return
			}
			fresh.queries, fresh.failures = r.queries, r.failures
			t.routes[i] = fresh
			if !e.set.isBackup(fresh) {
				t.primaryLost = false
			}
			e.trimLocked(t)
			e.noteRouteMinimumLocked(t)
			t.signalLocked()
		}()
	}
	wg.Wait()
}
