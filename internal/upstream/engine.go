package upstream

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/netip"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"

	"blind-compass/internal/dns/dnssec"
	"blind-compass/internal/model"
)

const (
	protoDNSCrypt = "dnscrypt"
	protoODoH     = "odoh"
	protoDoH      = "doh"

	routeActive      = "active"
	routeQuarantined = "quarantined"

	defaultPoolSize  = 6
	defaultMaxRTT    = model.DefaultMaxRTTMillis * time.Millisecond
	defaultBackupRTT = model.DefaultBackupMaxRTTMillis * time.Millisecond

	// maxAttempts bounds the exchanges one lookup may send, primaries and
	// backups together. Past its first two, it adds at most waveSize primaries
	// at a time and maxBackups backups in all.
	maxAttempts       = 8
	waveSize          = 2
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
	// OnTunnelFailure reports a tunnel that can no longer serve lookups.
	// It is called from a query or an admission run and must not block.
	OnTunnelFailure func(tunnelID string)
	// OnBackupAnswer is told why a backup route answered a lookup. It must not
	// block.
	OnBackupAnswer func(reason string)
	// ODoHConfigs replaces the built-in fetch of a target's
	// ObliviousDoHConfigs for tests. Its results still need exit agreement.
	ODoHConfigs func(ctx context.Context, targetHost string) ([]byte, error)
	// Test hooks for the key clock and the randomized delay between observations.
	ODoHNow                        func() time.Time
	ODoHConfirmMin, ODoHConfirmMax time.Duration
	// RootCAs verifies HTTPS relays; nil means the system roots.
	RootCAs *x509.CertPool
	// LookupASN maps an address to its routed ASN. Nil uses the embedded table.
	LookupASN func(netip.Addr) (uint32, bool)

	ProbeNames []string // queried during admission
	SignedName string   // DNSSEC-signed name, probed for A and DS and for a denial below it
	BogusName  string   // DNSSEC-bogus name expected to return SERVFAIL
	KeyZone    string   // zone whose DNSKEY set is probed

	AdmitTimeout     time.Duration // bound on one admission run
	MaxCandidates    int           // pairs tried per admission run
	Concurrency      int           // pairs benchmarked at once
	QuarantineFor    time.Duration // before a rejected pair is tried again
	MaintainInterval time.Duration // how often short pools are refilled
	// BackupProbeInterval is how often an idle backup route is tested again.
	BackupProbeInterval time.Duration

	ListBaseURL string // where RefreshLists downloads from
}

func (o *Options) setDefaults() {
	if o.ODoHNow == nil {
		o.ODoHNow = time.Now
	}
	if o.ODoHConfirmMin <= 0 {
		o.ODoHConfirmMin = odohConfirmMin
	}
	if o.ODoHConfirmMax <= 0 {
		o.ODoHConfirmMax = odohConfirmMax
	}
	o.ODoHConfirmMax = max(o.ODoHConfirmMin, o.ODoHConfirmMax)
	if len(o.ProbeNames) == 0 {
		o.ProbeNames = []string{"example.com", "wikipedia.org", "debian.org", "iana.org", "kernel.org", "mozilla.org", "ietf.org"}
	}
	if o.SignedName == "" {
		o.SignedName = "internetsociety.org"
	}
	if o.BogusName == "" {
		o.BogusName = "dnssec-failed.org"
	}
	if o.KeyZone == "" {
		o.KeyZone = "." // about 1.4 kB, and needed by every cold validation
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
	if o.BackupProbeInterval <= 0 {
		o.BackupProbeInterval = 5 * time.Minute
	}
	if o.ListBaseURL == "" {
		o.ListBaseURL = listBaseURL
	}
}

// settings is the part of the configuration the engine acts on.
type settings struct {
	hops       model.HopMode
	policy     policy
	protocols  []string
	poolSize   int
	odohShare  int
	maxRTT     time.Duration // of a primary route
	backupRTT  time.Duration // of a backup route; never below maxRTT
	retryAfter time.Duration
	// validator judges routes' DNSSEC material; nil when validation is off.
	// It is set by SetValidator, not by the upstream configuration.
	validator *dnssec.Validator
	// generation moves with every change of validator. What was judged under an
	// earlier one is discarded rather than cached or admitted.
	generation    uint64
	exclusive     bool
	extraResolver []*server
	extraRelay    []*server
}

// qualifies reports whether a probed route meets the admission limits.
func (s settings) qualifies(r *route) bool {
	return s.admissionError(r) == nil
}

// probeTimeout bounds one exchange during admission. A route at the backup limit
// needs room for a large answer that is asked for again over TCP.
func (s settings) probeTimeout() time.Duration {
	return max(s.retryAfter, 2*s.maxRTT, 4*s.backupRTT)
}

func parseSettings(c model.UpstreamConfig) (settings, error) {
	s := settings{
		hops:       c.Hops,
		poolSize:   c.PoolSize,
		odohShare:  c.ODoHSharePercent(),
		maxRTT:     time.Duration(c.MaxRTTMillis) * time.Millisecond,
		backupRTT:  time.Duration(c.BackupMaxRTTMillis) * time.Millisecond,
		retryAfter: c.RetryAfter.D(),
		exclusive:  c.Exclusive,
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
	if s.poolSize < 2 {
		return s, errors.New("upstream: pool_size must be at least 2 to allow two operator-disjoint routes")
	}
	if s.odohShare < 0 || s.odohShare > 100 {
		return s, errors.New("upstream: odoh_share must be between 0 and 100")
	}
	if s.maxRTT <= 0 {
		s.maxRTT = defaultMaxRTT
	}
	if s.backupRTT <= 0 {
		s.backupRTT = max(defaultBackupRTT, s.maxRTT)
	}
	if s.backupRTT < s.maxRTT {
		return s, errors.New("upstream: backup_max_rtt_ms must not be below max_rtt_ms")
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
	parse := func(hs []model.HopStamp, relay bool) ([]*server, error) {
		var out []*server
		for _, h := range hs {
			st, err := ParseHopStamp(h.Stamp, relay)
			if err != nil {
				return nil, fmt.Errorf("upstream: %s: %w", h.Name, err)
			}
			out = append(out, &server{name: h.Name, operator: normOperator(h.Operator),
				jurisdiction: normJurisdiction(h.Jurisdiction), stamp: st})
		}
		return out, nil
	}
	var err error
	if s.extraResolver, err = parse(c.Resolvers, false); err != nil {
		return s, err
	}
	s.extraRelay, err = parse(c.Relays, true)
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

	hop         httpsHop     // ODoH relay, or DoH resolver
	relayClient *relayClient // ODoH only
	targetAddrs []netip.Addr // ODoH target addresses observed through this tunnel

	// guarded by Engine.mu
	ewma          time.Duration
	rtt           time.Duration // admission median
	loss          float64       // percent
	queries       uint64
	failures      uint64
	streak        int
	dnssec        bool   // passed the DNSSEC test of the mode it was probed in
	generation    uint64 // of the validator it was probed under
	bogusAccepted bool
	lastProbe     time.Time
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

type bogusQuarantine struct {
	until  time.Time
	route  model.RouteInfo
	reason string
}

type hostLookup struct {
	done  chan struct{}
	entry hostEntry
	err   error
}

type hostEntry struct {
	addrs   []netip.Addr
	expires time.Time
}

// tunnel is everything the engine knows about one tunnel instance.
type tunnel struct {
	ctx          context.Context
	cancel       context.CancelFunc
	admit        chan struct{}  // one admission run at a time
	relayClosing sync.WaitGroup // detached clients; added under Engine.mu

	// guarded by Engine.mu
	dialer           model.TunnelDialer
	info             model.TunnelInfo
	routes           []*route
	bad              map[string]quarantine
	relayRTT         map[string]time.Duration
	history          map[pair]*routeHistory
	hosts            map[string]hostEntry
	hostLookups      map[string]*hostLookup
	filling          bool
	again            bool          // refill once more when the current run ends
	changed          chan struct{} // closed and replaced when a route or a run lands
	keyTried         map[string]keyAttempt
	relayClients     map[relayClientKey]*relayClient
	streak           int // queries in a row that no route answered
	reported         bool
	minimumReported  bool
	wasServing       bool
	strandedReported bool
	primaryLost      bool                 // a primary failed and none has been admitted since
	probing          bool                 // backups are being probed again
	spare            map[string]time.Time // backups that passed but were not kept, until retried
	degradedReported bool                 // reported while still answering from backups
	silent           int                  // lookups in a row a backup answered while a primary timed out
	heard            time.Time            // when a primary last replied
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
	odohWake chan struct{} // a target has a new confirmation deadline

	mu        sync.Mutex
	closed    bool
	egress    model.Egress
	set       settings
	lists     map[string]signedList
	resolvers []*server
	relays    []*server
	withheld  []model.RouteStatus // curated entries whose identity changed
	tunnels   map[string]*tunnel
	serials   map[string]serialMark
	keys      map[string]*odohTrust      // by target authority
	lies      map[string][]time.Time     // validation failures, by route name
	bogus     map[string]bogusQuarantine // engine-wide bogus-data quarantine, by route name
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
	set.policy.lookupASN = o.LookupASN
	e := &Engine{
		opts: o, curated: cur, pinned: maps.Clone(lists), lists: lists, listKey: listPublicKey, listBase: o.ListBaseURL,
		egress: o.Egress, set: set, odohWake: make(chan struct{}, 1),
		tunnels: map[string]*tunnel{}, serials: map[string]serialMark{}, keys: map[string]*odohTrust{},
		lies: map[string][]time.Time{}, bogus: map[string]bogusQuarantine{},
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
	set.policy.lookupASN = e.opts.LookupASN
	set.validator, set.generation = e.set.validator, e.set.generation
	// Under a new limit primaries are whatever now meets it, so an earlier
	// failure no longer lets a tunnel without one answer from its backups.
	limitChanged := set.maxRTT != e.set.maxRTT
	e.set = set
	for _, t := range e.tunnels {
		clear(t.bad)
		clear(t.spare)
		if limitChanged {
			t.primaryLost = false
		}
	}
	e.rebuildLocked()
	now := time.Now()
	for _, t := range e.tunnels {
		e.syncBogusLocked(t, now)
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
		e.dropRoutesLocked(t, func(r *route) bool {
			return !current(e.relays, r.relay) || !current(e.resolvers, r.resolver) ||
				e.set.policy.allows(t.info, r, false) != nil || !e.set.qualifies(r)
		})
	}
}

// Close stops background work and waits for it.
func (e *Engine) Close() error {
	e.mu.Lock()
	e.closed = true
	for _, t := range e.tunnels {
		e.stopTunnelLocked(t)
	}
	clear(e.tunnels)
	e.mu.Unlock()
	e.cancel()
	e.wg.Wait()
	return nil
}

// ForgetTunnel drops all state for a closed tunnel and stops its work.
func (e *Engine) ForgetTunnel(id string) {
	e.mu.Lock()
	t := e.tunnels[id]
	if t != nil {
		delete(e.tunnels, id)
		e.stopTunnelLocked(t)
	}
	e.mu.Unlock()
	if t != nil {
		t.relayClosing.Wait()
	}
}

func (e *Engine) maintain() {
	defer e.wg.Done()
	tick := time.NewTicker(e.opts.MaintainInterval)
	defer tick.Stop()
	confirm := time.NewTimer(time.Hour)
	confirm.Stop()
	defer confirm.Stop()
	for {
		select {
		case <-e.ctx.Done():
			return
		case <-e.odohWake:
			// Recalculate the next deadline below.
		case <-confirm.C:
			e.mu.Lock()
			for _, t := range e.tunnels {
				if e.odohWorkLocked(t) {
					e.startFillLocked(t)
				}
			}
			e.mu.Unlock()
		case now := <-tick.C:
			e.mu.Lock()
			for k, q := range e.bogus {
				if !now.Before(q.until) {
					delete(e.bogus, k)
				}
			}
			for _, t := range e.tunnels {
				// Keys age out while a route sits in the pool.
				e.dropRoutesLocked(t, func(r *route) bool { return !e.keyedLocked(t.info, r) })
				for k, q := range t.bad {
					if now.After(q.until) {
						delete(t.bad, k)
					}
				}
				maps.DeleteFunc(t.spare, func(_ string, until time.Time) bool { return now.After(until) })
				e.syncBogusLocked(t, now)
				e.startFillLocked(t)
				e.startBackupProbeLocked(t, now)
			}
			e.mu.Unlock()
		}
		e.mu.Lock()
		confirm.Stop()
		if delay := e.nextODoHConfirmationLocked(); delay > 0 {
			confirm.Reset(delay)
		}
		e.mu.Unlock()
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
	codes := model.EDECodes(r)
	r.Extra = slices.DeleteFunc(r.Extra, func(rr dns.RR) bool { return rr.Header().Rrtype == dns.TypeOPT })
	if o := q.IsEdns0(); o != nil {
		r.SetEdns0(udpPayloadSize, o.Do())
		opt := r.IsEdns0()
		for _, code := range codes {
			opt.Option = append(opt.Option, &dns.EDNS0_EDE{InfoCode: code})
		}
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

// another picks the second route: one sharing no operator with the first if
// possible, otherwise any other route, otherwise the same one.
func another(routes []*route, first *route) *route {
	var disjoint, other []*route
	for _, r := range routes {
		if r == first {
			continue
		}
		other = append(other, r)
		if operatorDisjoint(r, first) {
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

// eligibleRoutesLocked applies current policy and key availability before a
// tunnel is considered for query traffic.
func (e *Engine) eligibleRoutesLocked(t *tunnel, info model.TunnelInfo) (routes []*route) {
	now := time.Now()
	for _, r := range t.routes {
		if _, bad := e.bogusQuarantinedLocked(r.key(), now); bad {
			continue
		}
		if e.set.policy.allows(info, r, false) == nil && e.keyedLocked(info, r) && r.currentAddresses(t, now) {
			routes = append(routes, r)
		}
	}
	return routes
}

// firstAttempts picks a lookup's first two routes among eligible ones. They are
// primaries with a route to retry on; backups only when the tunnel has no
// primary left.
func (s settings) firstAttempts(eligible []*route) (first, second *route) {
	primaries, pool := s.split(eligible)
	if len(primaries) > 0 {
		pool = slices.DeleteFunc(primaries, func(r *route) bool { return !partnered(eligible, r) })
	}
	if len(pool) == 0 {
		return nil, nil
	}
	first = pick(pool)
	return first, another(pool, first)
}

// retryAttempts picks among routes that may retry an avoided one, primaries
// before backups.
func (s settings) retryAttempts(routes []*route) (first, second *route) {
	primaries, backups := s.split(routes)
	if len(primaries) == 0 {
		primaries, backups = backups, nil
	}
	if len(primaries) == 0 {
		return nil, nil
	}
	first = pick(primaries)
	second = another(primaries, first)
	if second == first && len(backups) > 0 {
		second = pick(backups)
	}
	return first, second
}

func (e *Engine) acquireServingTunnel(ctx context.Context, egress model.Egress, trace *lookupTrace) (model.EgressLease, error) {
	selective, ok := egress.(model.SelectiveEgress)
	if !ok {
		return egress.Acquire(ctx)
	}
	e.mu.Lock()
	ready := make(map[string]bool, len(e.tunnels))
	last := map[string]bool{}
	for id, t := range e.tunnels {
		eligible := e.eligibleRoutesLocked(t, t.info)
		if e.set.serving(eligible) {
			ready[id] = true
			continue
		}
		if e.lastResortLocked(t, eligible) && !model.PrimaryRoutesOnly(ctx) {
			last[id] = true
		}
		if trace == nil {
			e.startFillLocked(t)
		}
	}
	e.mu.Unlock()
	if len(ready) == 0 {
		ready = last
	}
	return selective.AcquireWhere(ctx, func(info model.TunnelInfo) bool { return ready[info.ID] })
}

// acquireDisjointTunnel leases a tunnel with a route that shares no operator
// with avoid: a live tunnel with a different VPN operator if one qualifies,
// else avoid's own tunnel if it has a qualifying route, else any other live
// tunnel that does. Each still has to meet the serving minimum.
func (e *Engine) acquireDisjointTunnel(ctx context.Context, egress model.Egress, avoid model.RouteInfo) (model.EgressLease, error) {
	selective, ok := egress.(model.SelectiveEgress)
	if !ok {
		return egress.Acquire(ctx)
	}
	e.mu.Lock()
	able := make(map[string]bool, len(e.tunnels))
	diffVPN := make(map[string]bool, len(e.tunnels))
	avoidVPN := normOperator(avoid.VPNOperator)
	for id, t := range e.tunnels {
		eligible := e.eligibleRoutesLocked(t, t.info)
		if !e.usableLocked(t, eligible) || !slices.ContainsFunc(eligible, func(r *route) bool { return disjointFrom(t.info, r, avoid) }) {
			continue
		}
		able[id] = true
		if vpn := vpnOperator(t.info); avoidVPN != "" && vpn != "" && vpn != avoidVPN {
			diffVPN[id] = true
		}
	}
	e.mu.Unlock()
	var lease model.EgressLease
	err := model.ErrNoRoute
	if len(diffVPN) > 0 {
		lease, err = selective.AcquireWhere(ctx, func(info model.TunnelInfo) bool {
			return diffVPN[info.ID]
		})
	}
	if errors.Is(err, model.ErrNoRoute) && able[avoid.TunnelID] {
		lease, err = selective.AcquireWhere(ctx, func(info model.TunnelInfo) bool {
			return info.ID == avoid.TunnelID
		})
	}
	if errors.Is(err, model.ErrNoRoute) {
		lease, err = selective.AcquireWhere(ctx, func(info model.TunnelInfo) bool {
			return able[info.ID]
		})
	}
	if errors.Is(err, model.ErrNoRoute) {
		err = fmt.Errorf("%w: %w", model.ErrNoDisjointRoute, err)
	}
	return lease, err
}

func vpnOperator(info model.TunnelInfo) string {
	if info.Direct {
		return "direct"
	}
	return normOperator(info.Operator)
}

// disjointFrom reports whether r on info shares no operator in any role (VPN
// exit, relay, resolver) with avoid, except that the VPN exit operator may be
// shared when the retry stays on a tunnel with the same VPN operator (the exit
// sees only ciphertext to the relay).
func disjointFrom(info model.TunnelInfo, r *route, avoid model.RouteInfo) bool {
	relay, resolver := r.operators()
	avoidRelay := normOperator(avoid.RelayOperator)
	avoidResolver := normOperator(avoid.ResolverOperator)
	if !operatorsDisjoint(relay, resolver, avoidRelay, avoidResolver) {
		return false
	}
	if avoidVPN := normOperator(avoid.VPNOperator); avoidVPN != "" && (relay == avoidVPN || resolver == avoidVPN) {
		return false
	}
	if vpn := vpnOperator(info); vpn != "" && (vpn == avoidRelay || vpn == avoidResolver) {
		return false
	}
	return true
}

// Resolve sends q over an admitted route of the leased tunnel.
func (e *Engine) Resolve(ctx context.Context, q *dns.Msg) (*dns.Msg, model.RouteInfo, error) {
	return e.resolve(ctx, q, nil, nil)
}

func (e *Engine) resolve(ctx context.Context, q *dns.Msg, trace *lookupTrace, avoid *model.RouteInfo) (*dns.Msg, model.RouteInfo, error) {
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
	var lease model.EgressLease
	if avoid != nil {
		lease, err = e.acquireDisjointTunnel(ctx, egress, *avoid)
	} else {
		lease, err = e.acquireServingTunnel(ctx, egress, trace)
	}
	if err != nil {
		return nil, none, err
	}
	// Set once the attempts still out, and the leases they use, are handed to
	// settle.
	handed := false
	defer func() {
		if !handed {
			lease.Release()
		}
	}()
	info := lease.Info()

	primaryOnly := model.PrimaryRoutesOnly(ctx)
	e.mu.Lock()
	t := e.tunnels[info.ID]
	set := e.set
	var first, second *route
	// Recent lookups were answered by a backup while primaries timed out.
	suspect := false
	if t != nil {
		suspect = t.silent >= maxConsecutiveFailures
		if info.Direct {
			e.dropRoutesLocked(t, isODoH)
		}
		eligible := e.eligibleRoutesLocked(t, info)
		if !set.serving(eligible) && trace == nil {
			e.startFillLocked(t)
		}
		// A retry still needs the tunnel to meet the minimum, and then uses
		// only routes that share nothing with the one avoided.
		usable := e.usableLocked(t, eligible)
		if primaryOnly {
			usable = set.serving(eligible)
			eligible = set.primaries(eligible)
		}
		switch {
		case !usable:
		case avoid != nil:
			eligible = slices.DeleteFunc(eligible, func(r *route) bool { return !disjointFrom(info, r, *avoid) })
			first, second = set.retryAttempts(eligible)
		default:
			first, second = set.firstAttempts(eligible)
		}
	}
	e.mu.Unlock()
	if first == nil {
		if avoid != nil {
			return nil, none, fmt.Errorf("%w: %w", model.ErrNoDisjointRoute, model.ErrNoRoute)
		}
		return nil, none, model.ErrNoRoute
	}

	// Ends with ctx, unless the attempts are handed to settle.
	actx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	unlink := context.AfterFunc(ctx, cancel)
	unlinkEngine := context.AfterFunc(e.ctx, cancel)
	defer func() {
		if !handed {
			unlink()
			unlinkEngine()
			cancel()
		}
	}()
	if trace != nil {
		actx = context.WithValue(actx, traceContextKey{}, true)
	}

	results := make(chan attemptResult, maxAttempts)
	var wg sync.WaitGroup
	// Other tunnels leased for the last resort stay leased until every attempt
	// has ended.
	var leases []model.EgressLease
	defer func() {
		if handed {
			return
		}
		cancel()
		wg.Wait()
		for _, l := range leases {
			l.Release()
		}
	}()
	if trace != nil {
		defer func() {
			// Every started attempt has returned before we release the lease,
			// including the canceled loser of a hedge.
			wg.Wait()
			close(results)
			for res := range results {
				e.traceAttempt(trace, res.t, res.info, res.r, res.n, res.d, res.err)
			}
		}()
	}
	launched, pending := 0, 0
	tried := map[*route]bool{}
	lookupBegan := time.Now()
	start := func(a attempt, timeout time.Duration) {
		n := launched
		launched++
		pending++
		tried[a.r] = true
		a.timeout = timeout
		wg.Add(1)
		// Packing writes into the message, so each attempt needs its own.
		out := out.Copy()
		go func() {
			defer wg.Done()
			c, done := context.WithTimeout(actx, timeout)
			defer done()
			began := time.Now()
			e.mu.Lock()
			eligible := e.eligibleRoutesLocked(a.t, a.info)
			ready := e.tunnels[a.info.ID] == a.t && slices.Contains(eligible, a.r) && e.usableLocked(a.t, eligible)
			e.mu.Unlock()
			if !ready {
				results <- attemptResult{attempt: a, n: n, err: model.ErrNoRoute}
				return
			}
			m, err := e.send(c, a.t, set, a.lease, a.r, out)
			results <- attemptResult{a, n, m, time.Since(began), err}
		}()
	}
	own := func(r *route) attempt { return attempt{t: t, info: info, lease: lease, r: r} }
	start(own(first), 2*set.retryAfter)
	timer := time.NewTimer(set.retryAfter)
	defer timer.Stop()

	retried, slow := false, false
	retry := func() {
		if !retried {
			retried = true
			start(own(second), 2*set.retryAfter)
			timer.Reset(set.retryAfter)
		}
	}
	// A lookup with a backup to fall back on has one more hedge step: the
	// remaining primaries and the backups, together, retry_after after the
	// second route. Routes that fail sooner bring it forward, primaries first.
	var waves *lastResort
	if avoid == nil && !primaryOnly {
		waves = &lastResort{e: e, egress: egress, own: own, leases: &leases}
	}
	more := func(due bool) {
		if waves == nil {
			return
		}
		for _, a := range waves.next(actx, due, tried, maxAttempts-launched) {
			start(a, a.timeout)
		}
	}
	// While the primaries are suspected dead, a backup is asked at once, and
	// they are still asked so that a reply can clear them.
	if suspect && waves != nil {
		retry()
		for _, a := range waves.next(actx, true, tried, maxAttempts-launched) {
			if set.isBackup(a.r) {
				start(a, a.timeout)
			}
		}
	}
	// Whether a primary of this tunnel has let an exchange time out.
	silent := false
	var errs []error
	failedExchange := false
	for pending > 0 {
		select {
		case <-timer.C:
			if !retried {
				slow = true
				retry()
			} else {
				more(true)
			}
		case <-ctx.Done():
			cancel()
			wg.Wait()
			return nil, none, ctx.Err()
		case res := <-results:
			pending--
			if trace != nil {
				e.traceAttempt(trace, res.t, res.info, res.r, res.n, res.d, res.err)
			}
			if ctx.Err() != nil || e.ctx.Err() != nil {
				errs = append(errs, context.Canceled)
				continue
			}
			if res.err != nil {
				errs = append(errs, res.err)
				failedExchange = failedExchange || !errors.Is(res.err, model.ErrNoRoute)
				silent = silent || e.timedOutPrimary(t, set, res)
				if trace == nil && exchangeFailed(res.err) {
					e.record(res.t, res.r, 0, res.err)
				}
				retry()
				if pending == 0 {
					more(false)
				}
				continue
			}
			e.mu.Lock()
			ri := res.r.info(res.info)
			isBackup := set.isBackup(res.r)
			// Primaries that lost to a backup are left to finish: only their
			// own exchange says whether they work.
			if isBackup && avoid == nil && trace == nil && pending > 0 && !e.closed {
				handed = true
				e.wg.Add(1)
			}
			e.mu.Unlock()
			if !handed {
				cancel()
				wg.Wait()
			}
			// A first route that was too slow to beat the retry lost a query.
			if trace == nil {
				if !isBackup && res.n == 1 && slow && pending > 0 {
					e.record(t, first, 0, context.DeadlineExceeded)
				}
				if isBackup && avoid == nil && silent {
					e.primarySilent(t, lookupBegan)
				}
				e.recordReply(res.t, res.r, res.d, res.msg)
				if isBackup && e.opts.OnBackupAnswer != nil {
					reason := backupLastResort
					if avoid != nil {
						reason = backupRetry
					}
					e.opts.OnBackupAnswer(reason)
				}
			} else {
				trace.win(res.n)
			}
			if handed {
				unlink()
				counted := silent
				go func() {
					defer e.wg.Done()
					e.settle(results, pending, t, set, lookupBegan, counted)
					wg.Wait()
					unlinkEngine()
					cancel()
					for _, l := range leases {
						l.Release()
					}
					lease.Release()
				}()
			}
			restore(q, res.msg)
			return res.msg, ri, nil
		}
	}
	wg.Wait()
	if ctx.Err() != nil {
		return nil, none, ctx.Err()
	}
	// Failing on a subset of the routes says nothing about the tunnel.
	if trace == nil && avoid == nil && failedExchange && e.ctx.Err() == nil {
		e.queryFailed(t)
	}
	return nil, none, fmt.Errorf("%w: %w", model.ErrNoRoute, errors.Join(errs...))
}

// attempt is one route a lookup may be sent on, with the lease that covers it.
type attempt struct {
	t       *tunnel
	info    model.TunnelInfo
	lease   model.TunnelDialer
	r       *route
	timeout time.Duration // how long its own exchange gets
}

type attemptResult struct {
	attempt
	n   int // launch order
	msg *dns.Msg
	d   time.Duration
	err error
}

// timedOutPrimary reports that res is a primary of t whose exchange ran its own
// full timeout with no reply.
func (e *Engine) timedOutPrimary(t *tunnel, set settings, res attemptResult) bool {
	if res.err == nil || res.t != t || res.d < res.timeout || !exchangeFailed(res.err) {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return !set.isBackup(res.r)
}

// settle records how the attempts that a backup beat ended.
func (e *Engine) settle(results <-chan attemptResult, pending int, t *tunnel, set settings, began time.Time, counted bool) {
	silent := false
	for ; pending > 0; pending-- {
		res := <-results
		switch {
		case e.ctx.Err() != nil:
		case res.err == nil:
			e.recordReply(res.t, res.r, res.d, res.msg)
		case exchangeFailed(res.err):
			silent = silent || e.timedOutPrimary(t, set, res)
			e.record(res.t, res.r, 0, res.err)
		}
	}
	if silent && !counted {
		e.primarySilent(t, began)
	}
}

// lastResort yields what a lookup tries after its first two routes.
type lastResort struct {
	e      *Engine
	egress model.Egress
	own    func(*route) attempt
	leases *[]model.EgressLease
	others map[string]model.EgressLease // by tunnel ID, taken on first use
	asked  int                          // backups handed out
}

// next returns the next wave from the routes not yet tried, on this tunnel and
// on other serving ones: at most waveSize primaries, and, when the last hedge
// step is due or no primary is left, the backups. When the lookup has nothing
// outstanding sooner than that step, primaries come first. A wave is at most
// room long, keeping places for backups however many primaries there are. It is
// empty when no tunnel holds a backup, which leaves a lookup at its two
// attempts.
func (l *lastResort) next(ctx context.Context, due bool, tried map[*route]bool, room int) []attempt {
	e := l.e
	own := l.own(nil)
	e.mu.Lock()
	set := e.set
	_, b := set.split(e.eligibleRoutesLocked(own.t, own.info))
	held := len(b)
	var ids []string
	for id, t := range e.tunnels {
		if id == own.info.ID {
			continue
		}
		eligible := e.eligibleRoutesLocked(t, t.info)
		if !e.usableLocked(t, eligible) {
			continue
		}
		ids = append(ids, id)
		_, b := set.split(eligible)
		held += len(b)
	}
	e.mu.Unlock()
	if held == 0 {
		return nil
	}
	if l.others == nil {
		l.others = map[string]model.EgressLease{}
		for _, id := range ids {
			d, err := l.egress.AcquireTunnel(ctx, id)
			if err != nil {
				continue
			}
			*l.leases = append(*l.leases, d)
			l.others[id] = d
		}
	}

	var primaries []attempt
	var spare [][]attempt // untried backups, by tunnel
	e.mu.Lock()
	defer e.mu.Unlock()
	add := func(a attempt, routes []*route) {
		var backups []attempt
		for _, r := range routes {
			if tried[r] {
				continue
			}
			// Every attempt gets the same time: cutting one short would make
			// its timeout say nothing about the route.
			a.r, a.timeout = r, 2*set.retryAfter
			if set.isBackup(r) {
				backups = append(backups, a)
			} else {
				primaries = append(primaries, a)
			}
		}
		if len(backups) > 0 {
			spare = append(spare, backups)
		}
	}
	add(own, e.eligibleRoutesLocked(own.t, own.info))
	for _, id := range slices.Sorted(maps.Keys(l.others)) {
		if t := e.tunnels[id]; t != nil {
			info := l.others[id].Info()
			add(attempt{t: t, info: info, lease: l.others[id]}, e.eligibleRoutesLocked(t, info))
		}
	}
	backups := chooseBackups(spare, maxBackups-l.asked)
	primaries = primaries[:max(0, min(len(primaries), waveSize, room-len(backups)))]
	switch {
	case !due && len(primaries) > 0:
		return primaries
	case !due:
		primaries = nil
	}
	backups = backups[:max(0, min(len(backups), room-len(primaries)))]
	l.asked += len(backups)
	return append(primaries, backups...)
}

// chooseBackups picks up to n backup attempts, one per tunnel while there are
// several, preferring the healthier of two.
func chooseBackups(byTunnel [][]attempt, n int) (chosen []attempt) {
	for len(chosen) < n && len(byTunnel) > 0 {
		var rest [][]attempt
		for _, held := range byTunnel {
			if len(chosen) == n {
				break
			}
			routes := make([]*route, len(held))
			for i, a := range held {
				routes[i] = a.r
			}
			r := pick(routes)
			i := slices.Index(routes, r)
			chosen = append(chosen, held[i])
			if held = slices.Delete(held, i, i+1); len(held) > 0 {
				rest = append(rest, held)
			}
		}
		byTunnel = rest
	}
	return chosen
}

// primarySilent counts a lookup that a backup answered while a primary let its
// exchange time out. After a few in a row, with no primary heard from since,
// lookups ask a backup at once. It drops nothing: each route leaves the pool
// only on its own failures.
func (e *Engine) primarySilent(t *tunnel, began time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.tunnels[t.info.ID] == t && !t.heard.After(began) {
		t.silent++
	}
}

// send is the only way a query leaves: the anti-collusion rule runs here again.
func (e *Engine) send(ctx context.Context, t *tunnel, set settings, d model.TunnelDialer, r *route, q *dns.Msg) (*dns.Msg, error) {
	info := d.Info()
	if info.Direct && isODoH(r) {
		e.mu.Lock()
		e.dropRoutesLocked(t, isODoH)
		e.mu.Unlock()
		return nil, errDirectODoH
	}
	e.mu.Lock()
	err := set.policy.allows(info, r, false)
	if err == nil && !r.currentAddresses(t, time.Now()) {
		err = errors.New("route hostname addresses are no longer current")
	}
	// A route caught lying after it was chosen sends nothing more.
	if _, bad := e.bogusQuarantinedLocked(r.key(), time.Now()); err == nil && bad {
		err = errors.New("route is quarantined: " + bogusQuarantineReason)
	}
	hop, relay := r.hop, r.relayClient
	var key *odohConfig
	if isODoH(r) {
		key = e.usableKeyLocked(r.resolver.stamp.Host, info)
	}
	e.mu.Unlock()
	if err != nil {
		return nil, err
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
		if key == nil {
			return nil, errNoODoHKey
		}
		resp, err := exchangeODoH(ctx, relay, r.resolver.stamp, key, q)
		if isODoHKeyFailure(err) {
			e.checkKeyAfterRelayFailure(host, key, ctx.Value(traceContextKey{}) == nil)
		}
		return resp, err
	}
	return exchangeDoH(ctx, d, e.opts.RootCAs, hop, q)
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
// exchangeFailed reports that err is the route's doing: the query was sent, or
// should have been sendable.
func exchangeFailed(err error) bool {
	return !errors.Is(err, model.ErrNoRoute) && !errors.Is(err, errNoODoHKey) && !errors.Is(err, errDirectODoH)
}

// recordReply records a route that answered. SERVFAIL and REFUSED come back
// fast without resolving anything, so they say nothing in the route's favour;
// nor, being as often the zone's fault, against it.
func (e *Engine) recordReply(t *tunnel, r *route, d time.Duration, msg *dns.Msg) {
	e.mu.Lock()
	if !e.set.isBackup(r) {
		t.silent, t.heard = 0, time.Now()
	}
	e.mu.Unlock()
	if msg.Rcode != dns.RcodeServerFailure && msg.Rcode != dns.RcodeRefused {
		e.record(t, r, d, nil)
	}
}

func (e *Engine) record(t *tunnel, r *route, d time.Duration, err error) {
	e.mu.Lock()
	if e.tunnels[t.info.ID] == t {
		t.recordHistory(r, time.Now(), d, err != nil)
	}
	r.queries++
	if err == nil {
		// The admission burst can congest a route, so the first real query
		// may replace its estimate with a lower value.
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
		e.lostLocked(t, r)
		e.dropRoutesLocked(t, func(prior *route) bool { return prior == r })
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

// reportLocked makes sure a dead tunnel is reported once until it recovers. One
// reported while it still answered from backups is reported once more if it then
// has no route left at all.
func (e *Engine) reportLocked(t *tunnel) bool {
	if e.tunnels[t.info.ID] != t {
		return false
	}
	eligible := e.eligibleRoutesLocked(t, t.info)
	if t.degradedReported && len(eligible) == 0 {
		t.degradedReported = false
		return true
	}
	if t.reported || t.strandedReported {
		return false
	}
	t.reported = true
	if t.wasServing && !e.set.serving(eligible) {
		t.strandedReported = true
		t.degradedReported = e.lastResortLocked(t, eligible)
	}
	return true
}

func (e *Engine) tunnelFailed(t *tunnel) {
	if e.opts.OnTunnelFailure != nil {
		e.mu.Lock()
		id := t.info.ID
		known := e.tunnels[id] == t
		e.mu.Unlock()
		if known {
			e.opts.OnTunnelFailure(id)
		}
	}
}

func (e *Engine) quarantineLocked(t *tunnel, r *route, code rejection, reason string) {
	s := r.status(t.info, routeQuarantined)
	s.Reason = reason
	t.bad[r.key()] = quarantine{status: s, until: time.Now().Add(e.opts.QuarantineFor), reason: code}
	e.routeEvent(t, r, code, reason)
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
	now := time.Now()
	s := model.UpstreamStatus{Hops: e.set.hops, Routes: []model.RouteStatus{}}
	for _, t := range e.tunnels {
		e.syncBogusLocked(t, now)
		for _, r := range t.routes {
			status := r.status(t.info, routeActive)
			status.Backup = e.set.isBackup(r)
			s.Routes = append(s.Routes, status)
		}
		for _, q := range t.bad {
			s.Routes = append(s.Routes, q.status)
		}
		s.Routes = append(s.Routes, e.odohStatusLocked(t)...)
		eligible := e.eligibleRoutesLocked(t, t.info)
		if e.set.serving(eligible) && !hasDisjointPair(e.set.primaries(eligible)) {
			if s.BackupDisjoint == nil {
				s.BackupDisjoint = map[string]bool{}
			}
			s.BackupDisjoint[t.info.ID] = true
		}
		if !e.set.serving(eligible) {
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
