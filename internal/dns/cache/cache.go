// Package cache provides view-aware DNS caching and optimistic refresh.
package cache

import (
	"container/list"
	"context"
	"crypto/rand"
	"errors"
	"hash/maphash"
	"math/big"
	"sync"
	"sync/atomic"
	"time"

	"blind-compass/internal/model"
	"github.com/miekg/dns"
)

const (
	resolveTimeout = 5 * time.Second
	// bogusTTL is how long a rejected answer is remembered.
	bogusTTL       = 30 * time.Second
	refreshWorkers = 4
)

var ErrInvalidResponse = errors.New("invalid upstream DNS response")

// ErrBusy reports that too many lookups are already waiting on the upstream.
var ErrBusy = errors.New("too many lookups in flight")

var errFlightAbandoned = errors.New("cache lookup abandoned")

// maxFlights bounds the lookups that clients can have under way at once.
const maxFlights = 1024

type Resolver func(context.Context, *dns.Msg) (*dns.Msg, model.RouteInfo, error)

type State uint8

const (
	Miss State = iota
	Fresh
	Stale
)

type Stats struct {
	Hits, Stale, Misses uint64
	Entries             int
}

type key struct {
	name   string
	qtype  uint16
	class  uint16
	do, cd bool
}

type namespace struct {
	key
	view   string
	shared bool
}

type entry struct {
	key     namespace
	msg     *dns.Msg
	stored  time.Time
	expires time.Time

	validation model.Validation
}

type flight struct {
	done  chan struct{}
	msg   *dns.Msg
	route model.RouteInfo
	err   error

	validation model.Validation

	// waiters and cancel, guarded by the shard, stop a lookup that nobody is
	// waiting for. A background refresh has no cancel: it runs on its own.
	waiters int
	cancel  context.CancelFunc
}

type task struct {
	shard   *shard
	slot    namespace
	view    namespace
	flight  *flight
	query   *dns.Msg
	resolve Resolver
	queued  time.Time
	stale   *entry
	// ctx, if set, replaces the cache's own context for this lookup.
	ctx context.Context
}

type shard struct {
	mu      sync.Mutex
	max     int
	entries map[namespace]*list.Element
	lru     list.List
	flights map[namespace]*flight
}

type Cache struct {
	config  model.CacheConfig
	resolve Resolver
	shards  []shard
	seed    maphash.Seed
	queue   chan task

	life   sync.RWMutex
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	hits, stale, misses atomic.Uint64
	entries             atomic.Int64

	maxFlights int32
	inflight   atomic.Int32
}

// New starts a bounded pool for refreshes. Resolve can supply a resolver from
// the caller's current configuration snapshot in place of the default.
func New(cfg model.CacheConfig, refresh Resolver) *Cache {
	if cfg.MaxEntries <= 0 {
		cfg.MaxEntries = 100000
	}
	if cfg.StaleMaxAge <= 0 {
		cfg.StaleMaxAge = model.Duration(24 * time.Hour)
	}
	if cfg.StaleTTL == 0 {
		cfg.StaleTTL = 30
	}
	if cfg.MaxTTL == 0 {
		cfg.MaxTTL = 86400
	}
	cfg.MinTTL = min(cfg.MinTTL, cfg.MaxTTL)
	n := min(64, max(1, cfg.MaxEntries/32))
	c := &Cache{
		config: cfg, resolve: refresh, seed: maphash.MakeSeed(),
		shards: make([]shard, n), queue: make(chan task, 64),
		maxFlights: maxFlights,
	}
	c.ctx, c.cancel = context.WithCancel(context.Background())
	for i := range c.shards {
		s := &c.shards[i]
		s.max = cfg.MaxEntries / n
		if i < cfg.MaxEntries%n {
			s.max++
		}
		s.entries = make(map[namespace]*list.Element)
		s.flights = make(map[namespace]*flight)
	}
	if !cfg.Disabled && !cfg.DisableOptimistic {
		for range refreshWorkers {
			c.wg.Go(c.worker)
		}
	}
	return c
}

func (c *Cache) shard(name string) *shard {
	return &c.shards[maphash.String(c.seed, name)%uint64(len(c.shards))]
}

func shared(k namespace) namespace { return namespace{key: k.key, shared: true} }

func (c *Cache) remove(s *shard, element *list.Element) {
	delete(s.entries, element.Value.(*entry).key)
	s.lru.Remove(element)
	c.entries.Add(-1)
}

func (c *Cache) usable(e *entry, now time.Time) bool {
	// Verified data is never served past the expiry of its signatures.
	if until := e.validation.Expires; !until.IsZero() && !now.Before(until) {
		return false
	}
	return now.Before(e.expires) || (e.msg.Rcode != dns.RcodeServerFailure &&
		now.Sub(e.expires) <= time.Duration(c.config.StaleMaxAge))
}

func (c *Cache) lookup(s *shard, view namespace, now time.Time) (*entry, State) {
	var fallback *entry
	for _, k := range [...]namespace{shared(view), view} {
		el := s.entries[k]
		if el == nil {
			continue
		}
		e := el.Value.(*entry)
		if !c.usable(e, now) {
			c.remove(s, el)
			continue
		}
		s.lru.MoveToFront(el)
		if now.Before(e.expires) {
			return e, Fresh
		}
		if !c.config.DisableOptimistic {
			return e, Stale
		}
		if fallback == nil {
			fallback = e
		}
	}
	if fallback != nil {
		return fallback, Stale
	}
	return nil, Miss
}

// Resolve returns a cached response or coalesces identical misses in the view.
// The callback owns its query copy and must return when its context is done.
func (c *Cache) Resolve(ctx context.Context, view string, q *dns.Msg, override ...Resolver) (*dns.Msg, model.RouteInfo, State, error) {
	var validation model.Validation
	return c.resolveCached(ctx, view, q, &validation, override...)
}

// ResolveValidated is Resolve that also returns the response's validation.
func (c *Cache) ResolveValidated(ctx context.Context, view string, q *dns.Msg, override ...Resolver) (*dns.Msg, model.RouteInfo, model.Validation, State, error) {
	var validation model.Validation
	msg, route, state, err := c.resolveCached(ctx, view, q, &validation, override...)
	return msg, route, validation, state, err
}

func (c *Cache) resolveCached(ctx context.Context, view string, q *dns.Msg, validation *model.Validation, override ...Resolver) (*dns.Msg, model.RouteInfo, State, error) {
	msg, route, state, err := c.resolveOnce(ctx, view, q, validation, override...)
	if err == errFlightAbandoned {
		return c.resolveOnce(ctx, view, q, validation, override...)
	}
	return msg, route, state, err
}

func (c *Cache) resolveOnce(ctx context.Context, view string, q *dns.Msg, validation *model.Validation, override ...Resolver) (*dns.Msg, model.RouteInfo, State, error) {
	var route model.RouteInfo
	if q == nil || len(q.Question) != 1 {
		return nil, route, Miss, ErrInvalidResponse
	}
	resolve := c.resolve
	if len(override) != 0 {
		resolve = override[0]
	}
	question := q.Question[0]
	opt := q.IsEdns0()
	k := namespace{
		key:  key{dns.CanonicalName(question.Name), question.Qtype, question.Qclass, opt != nil && opt.Do(), q.CheckingDisabled},
		view: view,
	}
	s := c.shard(k.name)

	c.life.RLock()
	if c.ctx.Err() != nil {
		c.life.RUnlock()
		return nil, route, Miss, context.Canceled
	}
	s.mu.Lock()
	now := time.Now()
	e, state := c.lookup(s, k, now)
	if state == Fresh || (state == Stale && !c.config.DisableOptimistic) {
		if state == Stale {
			if resolve != nil && s.flights[e.key] == nil {
				f := &flight{done: make(chan struct{})}
				job := task{s, e.key, k, f, q.Copy(), resolve, now, e, nil}
				select {
				case c.queue <- job:
					s.flights[e.key] = f
				default:
				}
			}
		} else {
			c.hits.Add(1)
		}
		s.mu.Unlock()
		c.life.RUnlock()
		*validation = e.validation
		if state == Stale {
			return c.staleReply(e, q), route, Stale, nil
		}
		out := reply(e.msg, q)
		updateTTLs(out, func(ttl uint32) uint32 {
			return ttl - min(ttl, uint32(now.Sub(e.stored)/time.Second))
		})
		return out, route, Fresh, nil
	}

	c.misses.Add(1)
	f := s.flights[k]
	busy := false
	if f == nil && resolve != nil && ctx.Err() == nil {
		if busy = c.inflight.Load() >= c.maxFlights; !busy {
			c.inflight.Add(1)
			fctx, cancel := context.WithCancel(c.ctx)
			f = &flight{done: make(chan struct{}), cancel: cancel}
			s.flights[k] = f
			job := task{s, k, k, f, q.Copy(), resolve, time.Time{}, e, fctx}
			c.wg.Go(func() {
				defer c.inflight.Add(-1)
				defer cancel()
				c.run(job)
			})
		}
	}
	if f != nil {
		f.waiters++
	}
	s.mu.Unlock()
	c.life.RUnlock()

	if f == nil {
		if err := ctx.Err(); err != nil {
			if errors.Is(err, context.DeadlineExceeded) && e != nil && c.usable(e, time.Now()) {
				*validation = e.validation
				return c.staleReply(e, q), route, Stale, nil
			}
			return nil, route, Miss, err
		}
		if e != nil && c.usable(e, time.Now()) {
			*validation = e.validation
			return c.staleReply(e, q), route, Stale, nil
		}
		if busy {
			return nil, route, Miss, ErrBusy
		}
		return nil, route, Miss, model.ErrNoRoute
	}
	select {
	case <-ctx.Done():
		c.leave(s, k, f)
		if errors.Is(ctx.Err(), context.DeadlineExceeded) && e != nil && c.usable(e, time.Now()) {
			*validation = e.validation
			return c.staleReply(e, q), route, Stale, nil
		}
		return nil, route, Miss, ctx.Err()
	case <-f.done:
		if f.err == errFlightAbandoned {
			return nil, f.route, Miss, f.err
		}
		if e != nil && c.usable(e, time.Now()) && !rejected(f.validation) &&
			(f.err != nil || f.msg.Rcode == dns.RcodeServerFailure) {
			*validation = e.validation
			return c.staleReply(e, q), f.route, Stale, nil
		}
		if f.err != nil {
			return nil, f.route, Miss, f.err
		}
		*validation = f.validation
		return reply(f.msg, q), f.route, Miss, nil
	}
}

// leave records that a client stopped waiting for f, and abandons the lookup
// when it was the last.
func (c *Cache) leave(s *shard, k namespace, f *flight) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if f.waiters--; f.waiters > 0 || f.cancel == nil {
		return
	}
	if s.flights[k] == f {
		s.abandon(k, f)
	}
}

// abandon completes the current flight under the shard lock.
func (s *shard) abandon(k namespace, f *flight) {
	delete(s.flights, k)
	if f.cancel != nil {
		f.cancel()
	}
	f.err = errFlightAbandoned
	close(f.done)
}

func (s *shard) abandonFlights(name string) {
	for k, f := range s.flights {
		if name == "" || k.name == name {
			s.abandon(k, f)
		}
	}
}

func (c *Cache) staleReply(e *entry, q *dns.Msg) *dns.Msg {
	c.stale.Add(1)
	out := reply(e.msg, q)
	updateTTLs(out, func(uint32) uint32 { return c.config.StaleTTL })
	out.AuthenticatedData = false
	return out
}

func reply(msg, q *dns.Msg) *dns.Msg {
	out := msg.Copy()
	out.Id = q.Id
	out.Question[0] = q.Question[0]
	out.CheckingDisabled = q.CheckingDisabled
	out.RecursionDesired = q.RecursionDesired
	return out
}

// Matches checks that a response belongs to the query before it can be used.
func Matches(msg, q *dns.Msg) bool {
	if msg == nil || q == nil || !msg.Response || msg.Opcode != q.Opcode ||
		len(msg.Question) != 1 || len(q.Question) != 1 {
		return false
	}
	got, want := msg.Question[0], q.Question[0]
	return got.Qtype == want.Qtype && got.Qclass == want.Qclass &&
		dns.CanonicalName(got.Name) == dns.CanonicalName(want.Name)
}

func (c *Cache) run(job task) {
	// Keep the expected header and question even if the resolver mutates its copy.
	expected := *job.query
	expected.Question = append([]dns.Question(nil), job.query.Question...)
	parent := c.ctx
	if job.ctx != nil {
		parent = job.ctx
	}
	ctx, cancel := context.WithTimeout(parent, resolveTimeout)
	defer cancel()
	ctx, validation := WithValidation(ctx)
	msg, route, err := job.resolve(ctx, job.query)
	if err == nil {
		err = ctx.Err()
	}
	if err == nil && !Matches(msg, &expected) {
		err = ErrInvalidResponse
	}
	var saved *entry
	if err == nil && !c.config.Disabled {
		saved = c.prepare(job.view, msg, *validation, time.Now())
		if saved != nil {
			msg = saved.msg
		}
	}
	s, f := job.shard, job.flight
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.flights[job.slot] != f {
		return // The flight was already completed by abandonment.
	}
	delete(s.flights, job.slot)
	if err == nil && !msg.Truncated && (msg.Rcode == dns.RcodeSuccess || msg.Rcode == dns.RcodeNameError) &&
		job.stale != nil && (saved == nil || saved.key != job.stale.key) {
		// A definitive refresh supersedes the stale value even when it
		// cannot be cached. Leave any newer value installed by another flight.
		if el := s.entries[job.stale.key]; el != nil && el.Value == job.stale {
			c.remove(s, el)
		}
	}
	if saved != nil {
		c.store(s, job, saved)
	}
	f.msg, f.route, f.err = msg, route, err
	f.validation = *validation
	close(f.done)
}

func (c *Cache) worker() {
	for c.ctx.Err() == nil {
		select {
		case <-c.ctx.Done():
			return
		case job, ok := <-c.queue:
			if !ok {
				return
			}
			jitter, err := rand.Int(rand.Reader, big.NewInt(451))
			delay := 500 * time.Millisecond
			if err == nil {
				delay = (50 + time.Duration(jitter.Int64())) * time.Millisecond
			}
			timer := time.NewTimer(time.Until(job.queued.Add(delay)))
			select {
			case <-c.ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
			}
			job.shard.mu.Lock()
			current := job.shard.flights[job.slot] == job.flight
			job.shard.mu.Unlock()
			if current && c.ctx.Err() == nil {
				c.run(job)
			}
		}
	}
}

func (c *Cache) store(s *shard, job task, e *entry) {
	if rejected(e.validation) {
		// The failure replaces whatever would otherwise be served stale.
		for _, k := range [...]namespace{shared(job.view), job.view} {
			if el := s.entries[k]; el != nil {
				c.remove(s, el)
			}
		}
	} else if e.msg.Rcode == dns.RcodeServerFailure {
		if !job.queued.IsZero() {
			return
		}
		for _, k := range [...]namespace{shared(job.view), job.view} {
			if el := s.entries[k]; el != nil && c.usable(el.Value.(*entry), e.stored) {
				return
			}
		}
	}
	if old := s.entries[e.key]; old != nil {
		old.Value = e
		s.lru.MoveToFront(old)
		return
	}
	if s.lru.Len() == s.max {
		c.remove(s, s.lru.Back())
	}
	s.entries[e.key] = s.lru.PushFront(e)
	c.entries.Add(1)
}

func (c *Cache) prepare(view namespace, msg *dns.Msg, validation model.Validation, now time.Time) *entry {
	if msg.Truncated {
		return nil
	}
	switch msg.Rcode {
	case dns.RcodeServerFailure:
		out := msg.Copy()
		out.AuthenticatedData = false
		lifetime := 2 * time.Second
		if rejected(validation) {
			lifetime = bogusTTL
		}
		updateTTLs(out, func(ttl uint32) uint32 { return min(ttl, uint32(lifetime/time.Second)) })
		return &entry{view, out, now, now.Add(lifetime), validation}
	case dns.RcodeSuccess, dns.RcodeNameError:
	default:
		return nil
	}

	out := msg.Copy()
	negative := msg.Rcode == dns.RcodeNameError || len(out.Answer) == 0
	// A CNAME followed by NODATA may also carry the negative SOA.
	if !negative {
		negative = true
		for _, rr := range out.Answer {
			if rr.Header().Rrtype != dns.TypeCNAME && rr.Header().Rrtype != dns.TypeRRSIG {
				negative = false
				break
			}
		}
	}
	limit := c.config.MaxTTL
	if !validation.Expires.IsZero() {
		limit = min(limit, uint32(max(0, validation.Expires.Sub(now))/time.Second))
	}
	foundSOA := false
	for _, rr := range out.Ns {
		if soa, ok := rr.(*dns.SOA); ok && negative {
			foundSOA = true
			soa.Hdr.Ttl = min(soa.Hdr.Ttl, soa.Minttl)
			limit = min(limit, soa.Hdr.Ttl)
		}
	}
	if negative && !foundSOA && (msg.Rcode == dns.RcodeNameError || len(out.Answer) == 0) {
		return nil
	}
	// The floor would outlive what the zone signed (RRSIG original TTL).
	floor := c.config.MinTTL
	if validation.Verdict == model.VerdictSecure {
		floor = 0
	}
	lifetime := limit
	updateTTLs(out, func(ttl uint32) uint32 {
		ttl = min(max(ttl, floor), limit)
		lifetime = min(lifetime, ttl)
		return ttl
	})
	if lifetime == 0 {
		return nil
	}
	// Only locally validated secure answers are shared between views.
	if validation.Verdict == model.VerdictSecure {
		view = shared(view)
	}
	return &entry{view, out, now, now.Add(time.Duration(lifetime) * time.Second), validation}
}

func updateTTLs(msg *dns.Msg, apply func(uint32) uint32) {
	for _, section := range [...][]dns.RR{msg.Answer, msg.Ns, msg.Extra} {
		for _, rr := range section {
			h := rr.Header()
			if h.Rrtype != dns.TypeOPT && h.Rrtype != dns.TypeTSIG {
				h.Ttl = apply(h.Ttl)
			}
		}
	}
}

func (c *Cache) Flush() {
	for i := range c.shards {
		c.flush(&c.shards[i], "")
	}
}

func (c *Cache) FlushName(name string) {
	name = dns.CanonicalName(name)
	c.flush(c.shard(name), name)
}

func (c *Cache) flush(s *shard, name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, el := range s.entries {
		if name == "" || k.name == name {
			c.remove(s, el)
		}
	}
	s.abandonFlights(name)
}

func (c *Cache) Stats() Stats {
	return Stats{c.hits.Load(), c.stale.Load(), c.misses.Load(), int(c.entries.Load())}
}

func (c *Cache) Close() {
	c.life.Lock()
	if c.ctx.Err() == nil {
		c.cancel()
		for i := range c.shards {
			s := &c.shards[i]
			s.mu.Lock()
			s.abandonFlights("")
			s.mu.Unlock()
		}
		close(c.queue)
		for range c.queue {
			// Flights are already complete. Drop the queued tasks.
		}
	}
	c.life.Unlock()
	c.wg.Wait()
}
