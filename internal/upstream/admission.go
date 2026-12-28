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
		}
		t.ctx, t.cancel = context.WithCancel(e.ctx)
		e.tunnels[info.ID] = t
	}
	t.dialer, t.info = d, info
	return t
}

// VerifyTunnel benchmarks and admits routes for d. It returns nil as soon as the
// tunnel can serve with a disjoint retry, or with whatever was admitted when ctx
// ends or candidates run out; the pool keeps filling in the background. Limits
// are never relaxed to get a route.
func (e *Engine) VerifyTunnel(ctx context.Context, d model.TunnelDialer) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return fmt.Errorf("upstream closed: %w", model.ErrNoRoute)
	}
	t := e.tunnelLocked(d)
	e.startFillLocked(t)
	for t.filling && !hasDisjointPair(t.routes) && ctx.Err() == nil && t.ctx.Err() == nil {
		changed := t.changed
		e.mu.Unlock()
		select {
		case <-changed:
		case <-ctx.Done():
		case <-t.ctx.Done():
		}
		e.mu.Lock()
	}
	if len(t.routes) > 0 && e.tunnels[t.info.ID] == t {
		return nil
	}
	return fmt.Errorf("tunnel %s: %w (%s)", t.info.Name, model.ErrNoRoute, rejections(t.bad))
}

// hasDisjointPair reports whether a hedged retry can avoid both operators.
func hasDisjointPair(routes []*route) bool {
	for i, a := range routes {
		for _, b := range routes[i+1:] {
			if a.resolver.operator != b.resolver.operator && (a.relay == nil || a.relay.operator != b.relay.operator) {
				return true
			}
		}
	}
	return false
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
		case rejectedDNSSEC:
			count["dnssec"]++
		case rejectedLost:
			count["repeated query failures"]++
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
	if len(t.routes) >= e.set.poolSize && !e.odohWorkLocked(t) {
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
	defer func() { <-t.admit }()

	e.mu.Lock()
	set, reserve, d := e.set, e.odohReserveLocked(), t.dialer
	e.mu.Unlock()
	plain := []string{protoDNSCrypt, protoDoH}
	if reserve == 0 {
		e.admit(ctx, t, set, plain, set.poolSize)
		return
	}
	e.admit(ctx, t, set, plain, max(1, set.poolSize-reserve))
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
	relayNext int
	resNext   int
}

// batch picks up to n untried policy-compliant pairs. Every other pick reuses a
// relay already measured as fast; the rest explore. Caller holds Engine.mu.
func (s *sampler) batch(t *tunnel, set settings, n int) []*route {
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

	var out []*route
	pair := func(relay *server) bool {
		var fallback *route
		for i := range s.resolvers {
			idx := (s.resNext + i) % len(s.resolvers)
			r := &route{relay: relay, resolver: s.resolvers[idx]}
			if s.tried[r.key()] || !set.policy.allows(t.info, r.relay, r.resolver) {
				continue
			}
			if _, bad := t.bad[r.key()]; bad || slices.ContainsFunc(t.routes, func(a *route) bool { return a.key() == r.key() }) {
				continue
			}
			if used["resolver "+r.resolver.name] {
				if fallback == nil {
					fallback = r
				}
				continue
			}
			fallback = r
			s.resNext = idx + 1
			break
		}
		if fallback == nil {
			return false
		}
		s.tried[fallback.key()] = true
		used["relay "+fallback.relayName()], used["resolver "+fallback.resolver.name] = true, true
		out = append(out, fallback)
		return true
	}
	for misses, fi := 0, 0; len(out) < n && misses <= len(s.relays)+len(fast); {
		var relay *server
		if len(out)%2 == 1 && fi < len(fast) {
			relay = fast[fi]
			fi++
		} else {
			// Prefer a relay not yet in use, scanning from the cursor.
			relay = s.relays[s.relayNext%len(s.relays)]
			for i := range s.relays {
				c := s.relays[(s.relayNext+i)%len(s.relays)]
				if c == nil || !used["relay "+c.name] {
					relay = c
					s.relayNext += i
					break
				}
			}
			s.relayNext++
		}
		if pair(relay) {
			misses = 0
		} else {
			misses++
		}
	}
	return out
}

// admit benchmarks pairs of the given protocols until t has target routes.
func (e *Engine) admit(ctx context.Context, t *tunnel, set settings, protocols []string, target int) {
	want := func(s *server) bool { return slices.Contains(protocols, s.protocol()) }
	odoh := slices.Contains(protocols, protoODoH)
	have := func() int {
		if odoh {
			return countODoH(t.routes)
		}
		return len(t.routes)
	}
	e.mu.Lock()
	s := &sampler{tried: map[string]bool{}}
	s.resolvers = interleave(slices.DeleteFunc(slices.Clone(e.resolvers), func(x *server) bool {
		// No usable key means waiting, not a failure to quarantine.
		return !want(x) || (odoh && e.usableKeyLocked(x.stamp.Host, t.info.ID) == nil)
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
	for tried := 0; tried < e.opts.MaxCandidates && ctx.Err() == nil; {
		e.mu.Lock()
		var batch []*route
		if have() < target {
			batch = s.batch(t, set, min(e.opts.Concurrency, e.opts.MaxCandidates-tried))
		}
		e.mu.Unlock()
		if len(batch) == 0 {
			return
		}
		tried += len(batch)

		rctx, cancel := context.WithCancel(ctx)
		var wg sync.WaitGroup
		for _, r := range batch {
			wg.Add(1)
			go func() {
				defer wg.Done()
				err := e.probe(rctx, t, set, d, r)
				e.mu.Lock()
				defer e.mu.Unlock()
				// A probe cut short, or one that lost its key, says nothing
				// about the pair.
				if err != nil && (rctx.Err() != nil || !e.keyedLocked(t.info.ID, r)) {
					return
				}
				e.verdictLocked(t, r, err, have() < target)
				if have() >= target {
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
	// The configuration may have changed while the probe ran.
	listed := func(set []*server, s *server) bool { return s == nil || slices.Contains(set, s) }
	if room && listed(e.relays, r.relay) && listed(e.resolvers, r.resolver) &&
		e.set.policy.allows(t.info, r.relay, r.resolver) && e.keyedLocked(t.info.ID, r) {
		delete(t.bad, r.key())
		t.routes = append(t.routes, r)
		t.streak, t.reported = 0, false
		e.trimLocked(t)
		t.signalLocked()
		if slices.Contains(t.routes, r) {
			e.routeEvent(t, r, admitted)
		}
	}
}

// trimLocked drops the slowest routes over the pool size: ODoH beyond its
// share first, then the others, keeping one DNSCrypt route for the lookups that
// any remaining ODoH route needs.
func (e *Engine) trimLocked(t *tunnel) {
	for len(t.routes) > e.set.poolSize {
		odoh := countODoH(t.routes)
		surplus := odoh > e.odohReserveLocked()
		if !surplus && odoh > 0 && len(t.routes)-odoh < 2 {
			return
		}
		worst := -1
		for i, r := range t.routes {
			if (r.resolver.protocol() == protoODoH) == surplus && (worst < 0 || score(r) > score(t.routes[worst])) {
				worst = i
			}
		}
		if worst < 0 {
			return
		}
		t.routes = slices.Delete(t.routes, worst, worst+1)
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
		var err error
		r.hop, err = e.hop(ctx, t, d, r.relay.stamp)
		return err
	}
	var err error
	r.hop, err = e.hop(ctx, t, d, r.resolver.stamp)
	return err
}

// hop turns an HTTPS stamp into an address to dial, looking the host up over
// admitted DNSCrypt routes of this tunnel if the stamp has none.
func (e *Engine) hop(ctx context.Context, t *tunnel, d model.TunnelDialer, st Stamp) (httpsHop, error) {
	host, port := hostPort(st.Host)
	h := httpsHop{host: host, port: port, path: st.Path, hashes: st.Hashes}
	if st.Addr != "" {
		ap, err := netip.ParseAddrPort(st.Addr)
		if err != nil {
			return h, err
		}
		h.addr, h.port = ap.Addr(), ap.Port()
		return h, nil
	}
	if a, err := netip.ParseAddr(host); err == nil {
		h.addr = a
		return h, nil
	}
	var err error
	h.addr, err = e.lookup(ctx, t, d, host)
	if err != nil {
		return h, fmt.Errorf("resolve relay host: %w", err)
	}
	return h, nil
}

func (e *Engine) lookup(ctx context.Context, t *tunnel, d model.TunnelDialer, host string) (netip.Addr, error) {
	e.mu.Lock()
	set := e.set
	cached, ok := t.hosts[host]
	var routes []*route
	for _, r := range t.routes {
		if r.resolver.protocol() == protoDNSCrypt {
			routes = append(routes, r)
		}
	}
	// Choosing reads the routes' health, which queries update under the lock.
	var first, second *route
	if len(routes) > 0 {
		first = p2(routes)
		second = backup(routes, first)
	}
	e.mu.Unlock()
	if ok && time.Now().Before(cached.expires) {
		return cached.addr, nil
	}
	if first == nil {
		return netip.Addr{}, model.ErrNoRoute
	}
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(host), dns.TypeA)
	out, err := prepare(q)
	if err != nil {
		return netip.Addr{}, err
	}
	for _, r := range []*route{first, second} {
		c, cancel := context.WithTimeout(ctx, set.probeTimeout())
		var resp *dns.Msg
		resp, err = e.send(c, t, set, d, r, out)
		cancel()
		if err != nil {
			continue
		}
		for _, rr := range resp.Answer {
			a, ok := rr.(*dns.A)
			if !ok {
				continue
			}
			if ip, ok := netip.AddrFromSlice(a.A.To4()); ok {
				ttl := min(max(time.Duration(a.Hdr.Ttl)*time.Second, time.Minute), time.Hour)
				e.mu.Lock()
				t.hosts[host] = hostEntry{ip, time.Now().Add(ttl)}
				e.mu.Unlock()
				return ip, nil
			}
		}
		err = errors.New("no address")
	}
	return netip.Addr{}, err
}

// probe measures a burst of valid replies. The caller applies the current
// admission limits under the engine lock, since they can change during a probe.
func (e *Engine) probe(ctx context.Context, t *tunnel, set settings, d model.TunnelDialer, r *route) error {
	c, cancel := context.WithTimeout(ctx, 2*set.probeTimeout())
	err := e.prepareRoute(c, t, d, r)
	cancel()
	if err != nil {
		return err
	}

	type sample struct {
		rtt    time.Duration
		signed bool
		err    error
	}
	samples := make([]sample, burstSize)
	names := e.opts.ProbeNames
	offset := rand.IntN(len(names))
	var wg sync.WaitGroup
	for i := range burstSize {
		wg.Add(1)
		go func() {
			defer wg.Done()
			name := names[(offset+i)%len(names)]
			q := new(dns.Msg)
			if i == 0 {
				name = e.opts.SignedName
			}
			q.SetQuestion(dns.Fqdn(name), dns.TypeA)
			q.AuthenticatedData = i == 0
			out, err := prepare(q)
			if err != nil {
				samples[i].err = err
				return
			}
			c, cancel := context.WithTimeout(ctx, set.probeTimeout())
			defer cancel()
			began := time.Now()
			resp, err := e.send(c, t, set, d, r, out)
			s := sample{rtt: time.Since(began), err: err}
			if err == nil {
				if resp.Rcode != dns.RcodeSuccess && resp.Rcode != dns.RcodeNameError {
					s.err = fmt.Errorf("invalid answer: %s", dns.RcodeToString[resp.Rcode])
				}
				s.signed = i == 0 && resp.AuthenticatedData
			}
			samples[i] = s
		}()
	}
	wg.Wait()

	var rtts []time.Duration
	var failed []error
	for _, s := range samples {
		if s.err != nil {
			failed = append(failed, s.err)
			continue
		}
		rtts = append(rtts, s.rtt)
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
	r.dnssec = samples[0].signed
	return nil
}

func (set settings) admissionError(r *route) error {
	// Only recommend a higher limit for routes that pass all other checks.
	if set.requireDNSSEC && !r.dnssec {
		return probeRejection{rejectedDNSSEC, errors.New("dnssec: signed name was not validated")}
	}
	if r.rtt > set.maxRTT {
		return probeRejection{rejectedSlow, fmt.Errorf("rtt: median %d ms over the %d ms limit", r.medianMillisCeil(), set.maxRTT.Milliseconds())}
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
	clear(t.relayRTT)
	clear(t.keyTried)
	set, d := e.set, t.dialer
	old := slices.Clone(t.routes)
	e.mu.Unlock()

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
			if err != nil && (ctx.Err() != nil || errors.Is(err, errNoODoHKey)) {
				return
			}
			e.mu.Lock()
			defer e.mu.Unlock()
			i := slices.Index(t.routes, r)
			if i < 0 {
				return
			}
			if err == nil {
				err = e.set.admissionError(fresh)
			}
			if err != nil {
				t.routes = slices.Delete(t.routes, i, i+1)
				e.quarantineLocked(t, fresh, rejectionOf(err), err.Error())
				return
			}
			fresh.queries, fresh.failures = r.queries, r.failures
			t.routes[i] = fresh
		}()
	}
	wg.Wait()
}
