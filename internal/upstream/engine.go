package upstream

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"blind-compass/internal/model"
)

const (
	protoDNSCrypt = "dnscrypt"
	protoODoH     = "odoh"
	protoDoH      = "doh"

	routeActive      = "active"
	routeQuarantined = "quarantined"

	defaultPoolSize   = 6
	defaultMaxRTT     = 90 * time.Millisecond
	defaultRetryAfter = 1200 * time.Millisecond

	maxConsecutiveFailures = 3
	maxLossPercent         = 30
	udpPayloadSize         = 1232
)

// Options are the engine's fixed dependencies. The zero value works, apart from
// Egress, which may be set later with SetEgress.
type Options struct {
	Egress model.Egress
	Event  model.EventFunc // nil discards
	// OnTunnelFailure is told that a whole tunnel seems dead. It is called from
	// a query and must not block.
	OnTunnelFailure func(tunnelID string)
	// ODoHConfigs replaces the built-in fetch of a target's
	// ObliviousDoHConfigs. What it returns is usable on every tunnel.
	ODoHConfigs func(ctx context.Context, targetHost string) ([]byte, error)
	// RootCAs verifies HTTPS relays; nil means the system roots.
	RootCAs *x509.CertPool

	ProbeNames []string // queried during admission
	SignedName string   // DNSSEC-signed name probed for the AD bit

	AdmitTimeout     time.Duration // bound on one admission run
	MaxCandidates    int           // pairs tried per admission run
	Concurrency      int           // pairs benchmarked at once
	QuarantineFor    time.Duration // before a rejected pair is tried again
	MaintainInterval time.Duration // how often short pools are refilled

	ListBaseURL string // where RefreshLists downloads from
}

func (o *Options) setDefaults() {
	if len(o.ProbeNames) == 0 {
		o.ProbeNames = []string{"example.com", "wikipedia.org", "debian.org", "iana.org", "kernel.org", "mozilla.org", "ietf.org"}
	}
	if o.SignedName == "" {
		o.SignedName = "internetsociety.org"
	}
	if o.AdmitTimeout <= 0 {
		o.AdmitTimeout = 30 * time.Second
	}
	if o.MaxCandidates <= 0 {
		o.MaxCandidates = 96
	}
	if o.Concurrency <= 0 {
		o.Concurrency = 6
	}
	if o.QuarantineFor <= 0 {
		o.QuarantineFor = 5 * time.Minute
	}
	if o.MaintainInterval <= 0 {
		o.MaintainInterval = 30 * time.Second
	}
	if o.ListBaseURL == "" {
		o.ListBaseURL = listBaseURL
	}
}

// settings is the part of the configuration the engine acts on.
type settings struct {
	hops          model.HopMode
	policy        policy
	protocols     []string
	poolSize      int
	maxRTT        time.Duration
	retryAfter    time.Duration
	requireDNSSEC bool
	exclusive     bool
	extraResolver []*server
	extraRelay    []*server
}

// qualifies reports whether a probed route meets the admission limits.
func (s settings) qualifies(r *route) bool {
	return r.rtt <= s.maxRTT && (r.dnssec || !s.requireDNSSEC)
}

// probeTimeout bounds one exchange during admission.
func (s settings) probeTimeout() time.Duration { return max(s.retryAfter, 2*s.maxRTT) }

func parseSettings(c model.UpstreamConfig) (settings, error) {
	s := settings{
		hops:          c.Hops,
		poolSize:      c.PoolSize,
		maxRTT:        time.Duration(c.MaxRTTMillis) * time.Millisecond,
		retryAfter:    c.RetryAfter.D(),
		requireDNSSEC: c.RequireDNSSEC,
		exclusive:     c.Exclusive,
	}
	if s.hops == "" {
		s.hops = model.ThreeHop
	}
	if s.hops != model.ThreeHop && s.hops != model.TwoHop {
		return s, fmt.Errorf("upstream: unknown hop mode %q", s.hops)
	}
	if s.poolSize <= 0 {
		s.poolSize = defaultPoolSize
	}
	if s.maxRTT <= 0 {
		s.maxRTT = defaultMaxRTT
	}
	if s.retryAfter <= 0 {
		s.retryAfter = defaultRetryAfter
	}
	s.policy = policy{threeHop: s.hops == model.ThreeHop, distinctJuris: c.RequireDistinctJurisdictions}
	for _, op := range c.ExcludeOperators {
		s.policy.exclude = append(s.policy.exclude, normOperator(op))
	}
	s.protocols = slices.Clone(c.Protocols) // the caller keeps its slice
	if len(s.protocols) == 0 {
		s.protocols = []string{protoDNSCrypt} // ODoH and DoH are opt-in
	}
	for _, p := range s.protocols {
		if p != protoDNSCrypt && p != protoODoH && !(p == protoDoH && s.hops == model.TwoHop) {
			return s, fmt.Errorf("upstream: protocol %q is not available in %s mode", p, s.hops)
		}
	}
	parse := func(hs []model.HopStamp, types ...byte) ([]*server, error) {
		var out []*server
		for _, h := range hs {
			st, err := ParseStamp(h.Stamp)
			if err != nil {
				return nil, fmt.Errorf("upstream: %s: %w", h.Name, err)
			}
			if !slices.Contains(types, st.Proto) {
				return nil, fmt.Errorf("upstream: %s: stamp type 0x%02x does not belong here", h.Name, st.Proto)
			}
			out = append(out, &server{name: h.Name, operator: normOperator(h.Operator),
				jurisdiction: normJurisdiction(h.Jurisdiction), stamp: st})
		}
		return out, nil
	}
	var err error
	if s.extraResolver, err = parse(c.Resolvers, StampDNSCrypt, StampDoH, StampODoHTarget); err != nil {
		return s, err
	}
	s.extraRelay, err = parse(c.Relays, StampDNSCryptRelay, StampODoHRelay)
	return s, err
}

// route is one admitted (or candidate) relay and resolver pair on one tunnel.
type route struct {
	relay    *server // nil only in 2-hop mode
	resolver *server

	path path // DNSCrypt

	certMu    sync.Mutex
	cert      *cert
	refreshAt time.Time

	hop httpsHop // ODoH relay, or DoH resolver

	// guarded by Engine.mu
	ewma      time.Duration
	rtt       time.Duration // admission median
	loss      float64       // percent
	queries   uint64
	failures  uint64
	streak    int
	dnssec    bool
	lastProbe time.Time
}

func (r *route) relayName() string {
	if r.relay == nil {
		return ""
	}
	return r.relay.name
}

func (r *route) key() string { return r.relayName() + "|" + r.resolver.name }

func (r *route) info(t model.TunnelInfo) model.RouteInfo {
	i := model.RouteInfo{
		TunnelID:         t.ID,
		TunnelName:       t.Name,
		VPNOperator:      t.Operator,
		Resolver:         r.resolver.name,
		ResolverOperator: r.resolver.operator,
		Protocol:         r.resolver.protocol(),
		RTTMillis:        millis(r.rtt),
	}
	if r.relay != nil {
		i.Relay, i.RelayOperator = r.relay.name, r.relay.operator
	}
	return i
}

func millis(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }

type quarantine struct {
	status model.RouteStatus
	until  time.Time
	reason rejection
}

type hostEntry struct {
	addr    netip.Addr
	expires time.Time
}

// tunnel is everything the engine knows about one tunnel instance.
type tunnel struct {
	ctx    context.Context
	cancel context.CancelFunc
	admit  chan struct{} // one admission run at a time

	// guarded by Engine.mu
	dialer   model.TunnelDialer
	info     model.TunnelInfo
	routes   []*route
	bad      map[string]quarantine
	relayRTT map[string]time.Duration
	history  map[pair]*routeHistory
	hosts    map[string]hostEntry
	filling  bool
	again    bool          // refill once more when the current run ends
	changed  chan struct{} // closed and replaced when a route or a run lands
	keyTried map[string]keyAttempt
	streak   int // queries in a row that no route answered
	reported bool
}

type serialMark struct {
	serial   uint32
	notAfter time.Time
}

// Engine implements model.UpstreamResolver and model.TunnelVerifier.
type Engine struct {
	opts     Options
	curated  curated
	pinned   map[string]signedList // the embedded lists: who each curated name is
	listKey  string
	listBase string
	ctx      context.Context
	cancel   context.CancelFunc
	wg       sync.WaitGroup

	mu         sync.Mutex
	closed     bool
	egress     model.Egress
	set        settings
	lists      map[string]signedList
	resolvers  []*server
	relays     []*server
	withheld   []model.RouteStatus // curated entries whose identity changed
	tunnels    map[string]*tunnel
	serials    map[string]serialMark
	keys       map[string][]*odohKey // by target host
	rejectedAt map[string]time.Time  // last 401-driven refresh, by target host
}

var (
	_ model.UpstreamResolver = (*Engine)(nil)
	_ model.TunnelVerifier   = (*Engine)(nil)
)

// New verifies the embedded signed lists and returns an engine with the default
// configuration.
func New(o Options) (*Engine, error) {
	o.setDefaults()
	cur, err := loadCurated()
	if err != nil {
		return nil, err
	}
	lists, err := embeddedLists(listPublicKey)
	if err != nil {
		return nil, err
	}
	set, err := parseSettings(model.UpstreamConfig{})
	if err != nil {
		return nil, err
	}
	e := &Engine{
		opts: o, curated: cur, pinned: maps.Clone(lists), lists: lists, listKey: listPublicKey, listBase: o.ListBaseURL,
		egress: o.Egress, set: set,
		tunnels: map[string]*tunnel{}, serials: map[string]serialMark{}, keys: map[string][]*odohKey{}, rejectedAt: map[string]time.Time{},
	}
	e.ctx, e.cancel = context.WithCancel(context.Background())
	e.rebuildLocked()
	e.wg.Add(1)
	go e.maintain()
	return e, nil
}

// SetEgress breaks the construction cycle with the VPN pool.
func (e *Engine) SetEgress(eg model.Egress) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.egress = eg
}

// Configure replaces the policy and candidates. Routes that no longer qualify
// are dropped before it returns; replacements are admitted in the background.
func (e *Engine) Configure(c model.UpstreamConfig) error {
	set, err := parseSettings(c)
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.set = set
	for _, t := range e.tunnels {
		clear(t.bad)
	}
	e.rebuildLocked()
	for _, t := range e.tunnels {
		e.startFillLocked(t)
	}
	return nil
}

// rebuildLocked recomputes the candidates and drops routes that left them.
func (e *Engine) rebuildLocked() {
	resolvers, relays, withheld := builtinServers(e.curated, e.pinned, e.lists)
	e.withheld = withheld
	merge := func(builtin, extra []*server) []*server {
		// Both results are filtered in place below, which must never reach the
		// configured slices.
		if e.set.exclusive && len(extra) > 0 {
			return slices.Clone(extra)
		}
		// A configured entry overrides the built-in one of the same name.
		builtin = slices.DeleteFunc(builtin, func(b *server) bool {
			return slices.ContainsFunc(extra, func(x *server) bool { return x.name == b.name })
		})
		return append(builtin, extra...)
	}
	enabled := func(s *server) bool { return slices.Contains(e.set.protocols, s.protocol()) }
	e.resolvers = slices.DeleteFunc(merge(resolvers, e.set.extraResolver), func(s *server) bool { return !enabled(s) })
	e.relays = slices.DeleteFunc(merge(relays, e.set.extraRelay), func(s *server) bool { return !enabled(s) })
	if e.set.hops == model.TwoHop {
		e.relays = nil
	}
	current := func(set []*server, s *server) bool {
		return s == nil || slices.ContainsFunc(set, func(x *server) bool { return reflect.DeepEqual(x, s) })
	}
	for _, t := range e.tunnels {
		t.routes = slices.DeleteFunc(t.routes, func(r *route) bool {
			return !current(e.relays, r.relay) || !current(e.resolvers, r.resolver) ||
				!e.set.policy.allows(t.info, r.relay, r.resolver) || !e.set.qualifies(r)
		})
		e.trimLocked(t)
	}
}

// Close stops background work and waits for it.
func (e *Engine) Close() error {
	e.mu.Lock()
	e.closed = true
	clear(e.tunnels)
	e.mu.Unlock()
	e.cancel()
	e.wg.Wait()
	return nil
}

// ForgetTunnel drops all state for a closed tunnel and stops its work.
func (e *Engine) ForgetTunnel(id string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if t := e.tunnels[id]; t != nil {
		t.cancel()
		delete(e.tunnels, id)
	}
}

func (e *Engine) maintain() {
	defer e.wg.Done()
	tick := time.NewTicker(e.opts.MaintainInterval)
	defer tick.Stop()
	for {
		select {
		case <-e.ctx.Done():
			return
		case now := <-tick.C:
			e.mu.Lock()
			for _, t := range e.tunnels {
				// Keys age out while a route sits in the pool.
				t.routes = slices.DeleteFunc(t.routes, func(r *route) bool { return !e.keyedLocked(t.info.ID, r) })
				for k, q := range t.bad {
					if now.After(q.until) {
						delete(t.bad, k)
					}
				}
				e.startFillLocked(t)
			}
			e.mu.Unlock()
		}
	}
}

// prepare builds the query that leaves this host: only the question and the
// DNSSEC flags survive, so ECS, cookies, NSID and other options never do.
func prepare(q *dns.Msg) (*dns.Msg, error) {
	if q == nil || q.Opcode != dns.OpcodeQuery || len(q.Question) != 1 {
		return nil, errors.New("upstream: only single-question queries are supported")
	}
	m := &dns.Msg{
		MsgHdr: dns.MsgHdr{
			Id:                randomID(),
			RecursionDesired:  q.RecursionDesired,
			AuthenticatedData: q.AuthenticatedData,
			CheckingDisabled:  q.CheckingDisabled,
		},
		Question: []dns.Question{q.Question[0]},
	}
	o := q.IsEdns0()
	m.SetEdns0(udpPayloadSize, o != nil && o.Do())
	return m, nil
}

// restore gives the client back its own ID, question and EDNS presence.
func restore(q, r *dns.Msg) {
	r.Id = q.Id
	r.Question = []dns.Question{q.Question[0]}
	r.Extra = slices.DeleteFunc(r.Extra, func(rr dns.RR) bool { return rr.Header().Rrtype == dns.TypeOPT })
	if o := q.IsEdns0(); o != nil {
		r.SetEdns0(udpPayloadSize, o.Do())
	}
}

func score(r *route) float64 { return float64(r.ewma) * (1 + r.loss/10) }

// p2 is power-of-two-choices over the smoothed latency.
func p2(routes []*route) *route {
	if len(routes) == 1 {
		return routes[0]
	}
	i := rand.IntN(len(routes))
	j := rand.IntN(len(routes) - 1)
	if j >= i {
		j++
	}
	if score(routes[j]) < score(routes[i]) {
		return routes[j]
	}
	return routes[i]
}

// exploreOneIn is how often pick ignores the scores.
const exploreOneIn = 16

// pick is p2 with a little exploration. The slowest route loses every p2 draw,
// so without it a route that measured badly once would never be measured again.
func pick(routes []*route) *route {
	if rand.IntN(exploreOneIn) == 0 {
		return routes[rand.IntN(len(routes))]
	}
	return p2(routes)
}

// backup picks the retry route: a different relay and resolver operator if
// possible, otherwise any other route, otherwise the same one.
func backup(routes []*route, first *route) *route {
	var disjoint, other []*route
	for _, r := range routes {
		if r == first {
			continue
		}
		other = append(other, r)
		if r.resolver.operator != first.resolver.operator &&
			(r.relay == nil || r.relay.operator != first.relay.operator) {
			disjoint = append(disjoint, r)
		}
	}
	switch {
	case len(disjoint) > 0:
		return p2(disjoint)
	case len(other) > 0:
		return p2(other)
	}
	return first
}

// Resolve sends q over an admitted route of the leased tunnel.
func (e *Engine) Resolve(ctx context.Context, q *dns.Msg) (*dns.Msg, model.RouteInfo, error) {
	return e.resolve(ctx, q, nil)
}

func (e *Engine) resolve(ctx context.Context, q *dns.Msg, trace *lookupTrace) (*dns.Msg, model.RouteInfo, error) {
	var none model.RouteInfo
	out, err := prepare(q)
	if err != nil {
		return nil, none, err
	}
	e.mu.Lock()
	egress, closed := e.egress, e.closed
	e.mu.Unlock()
	if closed {
		return nil, none, fmt.Errorf("upstream closed: %w", model.ErrNoRoute)
	}
	if egress == nil {
		return nil, none, model.ErrNoEgress
	}
	lease, err := egress.Acquire(ctx)
	if err != nil {
		return nil, none, err
	}
	defer lease.Release()
	info := lease.Info()

	e.mu.Lock()
	t := e.tunnels[info.ID]
	set := e.set
	var routes []*route
	var first, second *route
	if t != nil {
		for _, r := range t.routes {
			if set.policy.allows(info, r.relay, r.resolver) && e.keyedLocked(info.ID, r) {
				routes = append(routes, r)
			}
		}
		if len(routes) == 0 {
			if trace == nil {
				e.startFillLocked(t)
			}
		} else {
			first = pick(routes)
			second = backup(routes, first)
		}
	}
	e.mu.Unlock()
	if first == nil {
		return nil, none, model.ErrNoRoute
	}

	actx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(e.ctx, cancel)()
	if trace != nil {
		actx = context.WithValue(actx, traceContextKey{}, true)
	}

	type result struct {
		r    *route
		msg  *dns.Msg
		d    time.Duration
		err  error
		last bool
	}
	results := make(chan result, 2)
	var wg sync.WaitGroup
	if trace != nil {
		defer func() {
			// Every started attempt has returned before we release the lease,
			// including the canceled loser of a hedge.
			close(results)
			for res := range results {
				e.traceAttempt(trace, t, info, res.r, res.last, res.d, res.err)
			}
		}()
	}
	start := func(r *route, last bool) {
		wg.Add(1)
		// Packing writes into the message, so each attempt needs its own.
		out := out.Copy()
		go func() {
			defer wg.Done()
			c, done := context.WithTimeout(actx, 2*set.retryAfter)
			defer done()
			began := time.Now()
			m, err := e.send(c, t, set, lease, r, out)
			results <- result{r, m, time.Since(began), err, last}
		}()
	}
	start(first, false)
	timer := time.NewTimer(set.retryAfter)
	defer timer.Stop()

	pending, retried, slow := 1, false, false
	retry := func() {
		if !retried {
			retried = true
			pending++
			start(second, true)
		}
	}
	var errs []error
	for pending > 0 {
		select {
		case <-timer.C:
			slow = !retried
			retry()
		case <-ctx.Done():
			cancel()
			wg.Wait()
			return nil, none, ctx.Err()
		case res := <-results:
			pending--
			if trace != nil {
				e.traceAttempt(trace, t, info, res.r, res.last, res.d, res.err)
			}
			if ctx.Err() != nil || e.ctx.Err() != nil {
				errs = append(errs, context.Canceled)
				continue
			}
			if res.err != nil {
				errs = append(errs, res.err)
				if trace == nil {
					e.record(t, res.r, 0, res.err)
				}
				retry()
				continue
			}
			cancel()
			wg.Wait()
			// A first route that was too slow to beat the retry lost a query.
			if trace == nil {
				if res.last && slow && pending > 0 {
					e.record(t, first, 0, context.DeadlineExceeded)
				}
				e.record(t, res.r, res.d, nil)
			} else {
				trace.win(res.last)
			}
			restore(q, res.msg)
			e.mu.Lock()
			ri := res.r.info(info)
			e.mu.Unlock()
			return res.msg, ri, nil
		}
	}
	wg.Wait()
	if ctx.Err() != nil {
		return nil, none, ctx.Err()
	}
	if trace == nil && e.ctx.Err() == nil {
		e.queryFailed(t)
	}
	return nil, none, fmt.Errorf("%w: %w", model.ErrNoRoute, errors.Join(errs...))
}

// send is the only way a query leaves: the anti-collusion rule runs here again.
func (e *Engine) send(ctx context.Context, t *tunnel, set settings, d model.TunnelDialer, r *route, q *dns.Msg) (*dns.Msg, error) {
	if !set.policy.allows(d.Info(), r.relay, r.resolver) {
		return nil, errors.New("route violates the operator policy on this tunnel")
	}
	switch r.resolver.protocol() {
	case protoDNSCrypt:
		c, err := e.routeCert(ctx, d, r)
		if err != nil {
			return nil, err
		}
		return exchangeDNSCrypt(ctx, d, r.path, c, q, "udp", "tcp")
	case protoODoH:
		host := r.resolver.stamp.Host
		e.mu.Lock()
		key := e.usableKeyLocked(host, d.Info().ID)
		e.mu.Unlock()
		if key == nil {
			return nil, errNoODoHKey
		}
		resp, err := exchangeODoH(ctx, d, e.opts.RootCAs, r.hop, r.resolver.stamp, key, q)
		var status httpStatus
		if errors.As(err, &status) && status == http.StatusUnauthorized {
			e.keyRejected(host, key, ctx.Value(traceContextKey{}) == nil)
		}
		return resp, err
	}
	return exchangeDoH(ctx, d, e.opts.RootCAs, r.hop, q)
}

// routeCert returns the route's certificate, fetching it through the route's
// own path when due. A failed refresh keeps a certificate that is still valid.
func (e *Engine) routeCert(ctx context.Context, d model.TunnelDialer, r *route) (*cert, error) {
	r.certMu.Lock()
	defer r.certMu.Unlock()
	now := time.Now()
	valid := r.cert != nil && now.Before(r.cert.notAfter)
	if valid && now.Before(r.refreshAt) {
		return r.cert, nil
	}
	st := r.resolver.stamp
	c, err := fetchCert(ctx, d, r.path, st)
	if err == nil {
		err = e.checkSerial(st, c)
	}
	if err != nil {
		if valid {
			r.refreshAt = now.Add(time.Minute)
			return r.cert, nil
		}
		return nil, err
	}
	// Near expiry the early refresh time is already past; without a floor every
	// query would fetch again until the resolver publishes a successor.
	r.cert, r.refreshAt = c, c.refreshAt(now)
	if soonest := now.Add(time.Minute); r.refreshAt.Before(soonest) {
		r.refreshAt = soonest
	}
	return c, nil
}

// checkSerial rejects a resolver being rolled back to an older certificate.
func (e *Engine) checkSerial(st Stamp, c *cert) error {
	key := string(st.PublicKey) + st.ProviderName
	e.mu.Lock()
	defer e.mu.Unlock()
	if m, ok := e.serials[key]; ok && c.serial < m.serial && time.Now().Before(m.notAfter) {
		return errors.New("certificate serial went backwards")
	}
	e.serials[key] = serialMark{c.serial, c.notAfter}
	return nil
}

// record updates a route's health and quarantines it when it keeps failing.
func (e *Engine) record(t *tunnel, r *route, d time.Duration, err error) {
	e.mu.Lock()
	if e.tunnels[t.info.ID] == t {
		t.recordHistory(r, time.Now(), d, err != nil)
	}
	r.queries++
	if err == nil {
		// The admission burst includes connection setup and its own congestion,
		// so the first real query may replace it with a lower value.
		if r.ewma == 0 || (r.queries == 1 && d < r.ewma) {
			r.ewma = d
		} else {
			r.ewma = (4*r.ewma + d) / 5
		}
		r.loss *= 0.9
		r.streak = 0
		t.streak, t.reported = 0, false
		e.mu.Unlock()
		return
	}
	r.failures++
	r.streak++
	r.loss = r.loss*0.9 + 10
	dead := false
	i := slices.Index(t.routes, r)
	if i >= 0 && (r.streak >= maxConsecutiveFailures || (r.queries >= 10 && r.loss > maxLossPercent)) {
		t.routes = slices.Delete(t.routes, i, i+1)
		e.quarantineLocked(t, r, rejectedLost, "repeated query failures")
		dead = len(t.routes) == 0 && e.reportLocked(t)
		e.startFillLocked(t)
	}
	e.mu.Unlock()
	if dead {
		e.tunnelFailed(t)
	}
}

func (e *Engine) queryFailed(t *tunnel) {
	e.mu.Lock()
	t.streak++
	dead := t.streak >= maxConsecutiveFailures && e.reportLocked(t)
	e.mu.Unlock()
	if dead {
		e.tunnelFailed(t)
	}
}

// reportLocked makes sure a dead tunnel is reported once until it recovers.
func (e *Engine) reportLocked(t *tunnel) bool {
	if t.reported || e.tunnels[t.info.ID] != t {
		return false
	}
	t.reported = true
	return true
}

func (e *Engine) tunnelFailed(t *tunnel) {
	if e.opts.OnTunnelFailure != nil {
		e.mu.Lock()
		id := t.info.ID
		e.mu.Unlock()
		e.opts.OnTunnelFailure(id)
	}
}

func (e *Engine) quarantineLocked(t *tunnel, r *route, code rejection, reason string) {
	s := r.status(t.info, routeQuarantined)
	s.Reason = reason
	t.bad[r.key()] = quarantine{status: s, until: time.Now().Add(e.opts.QuarantineFor), reason: code}
	e.routeEvent(t, r, code)
}

func (r *route) status(t model.TunnelInfo, state string) model.RouteStatus {
	return model.RouteStatus{
		RouteInfo:   r.info(t),
		State:       state,
		EWMAMillis:  millis(r.ewma),
		LossPercent: r.loss,
		Queries:     r.queries,
		Failures:    r.failures,
		DNSSEC:      r.dnssec,
		LastProbe:   r.lastProbe,
	}
}

// Status lists admitted and quarantined routes of every tunnel.
func (e *Engine) Status() model.UpstreamStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	s := model.UpstreamStatus{Hops: e.set.hops, Routes: []model.RouteStatus{}}
	for _, t := range e.tunnels {
		for _, r := range t.routes {
			s.Routes = append(s.Routes, r.status(t.info, routeActive))
		}
		for _, q := range t.bad {
			s.Routes = append(s.Routes, q.status)
		}
		s.Routes = append(s.Routes, e.odohStatusLocked(t)...)
		if len(t.routes) == 0 {
			if s.Stranded == nil {
				s.Stranded = map[string]model.RouteReport{}
			}
			s.Stranded[t.info.ID] = e.reportRoutesLocked(t)
		}
	}
	s.Routes = append(s.Routes, e.withheld...)
	slices.SortFunc(s.Routes, func(a, b model.RouteStatus) int {
		return strings.Compare(a.TunnelID+"|"+a.State+"|"+a.Relay+"|"+a.Resolver,
			b.TunnelID+"|"+b.State+"|"+b.Relay+"|"+b.Resolver)
	})
	return s
}
