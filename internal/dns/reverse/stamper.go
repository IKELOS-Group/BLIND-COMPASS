package reverse

import (
	"context"
	"net/netip"
	"slices"
	"sync"
	"time"

	"blind-compass/internal/model"
	"github.com/miekg/dns"
)

const (
	holdTime      = 50 * time.Millisecond
	minTTL        = time.Minute
	maxTTL        = time.Hour
	negativeTTL   = time.Minute
	maxEntries    = 4096
	maxConcurrent = 64
	maxHeld       = 256
	queryRate     = 50
	queryBurst    = 100
)

type cacheEntry struct {
	name    string
	saved   time.Time
	expires time.Time
}

type flight struct {
	cancel   context.CancelFunc
	done     chan struct{}
	name     string // published by closing done
	deadline time.Time
	timer    *time.Timer
	waiters  []model.QueryEvent
}

// Stamper decorates a QueryLog. A DNS reply can proceed while the log briefly
// holds its event for a background PTR query.
type Stamper struct {
	inner model.QueryLog

	mu      sync.Mutex
	config  *configuration
	cache   map[netip.Addr]cacheEntry
	flights map[netip.Addr]*flight
	held    int
	running int
	tokens  float64
	refill  time.Time
	closed  bool
	workers sync.WaitGroup
	close   sync.Once
}

var _ model.QueryLog = (*Stamper)(nil)

func NewStamper(inner model.QueryLog) *Stamper {
	return &Stamper{
		inner: inner, config: &configuration{},
		cache: make(map[netip.Addr]cacheEntry), flights: make(map[netip.Addr]*flight),
		tokens: queryBurst, refill: time.Now(),
	}
}

func (s *Stamper) Recent(limit int) []model.QueryEvent { return s.inner.Recent(limit) }

func (s *Stamper) Subscribe(buffer int) (<-chan model.QueryEvent, func()) {
	return s.inner.Subscribe(buffer)
}

func (s *Stamper) Record(ev model.QueryEvent) {
	if ev.View == "" || ev.ClientName != "" {
		s.inner.Record(ev)
		return
	}
	addr, err := netip.ParseAddr(ev.Client)
	if err != nil {
		s.inner.Record(ev)
		return
	}
	addr = normalize(addr)
	cfg := s.snapshot()
	if cfg == nil {
		s.inner.Record(ev)
		return
	}
	if name, handled := localPTR(cfg.zones, ev.View, addr); handled {
		ev.ClientName = name
		s.inner.Record(ev)
		return
	}

	endpoint := cfg.endpoint(addr)
	s.mu.Lock()
	if endpoint.IsValid() && s.config == cfg && !s.closed {
		now := time.Now()
		if entry, hit := s.cached(addr, endpoint, now); hit {
			ev.ClientName = entry.name
		} else if s.held < maxHeld {
			if f := s.lookup(addr, endpoint, now); f != nil && now.Before(f.deadline) {
				f.waiters = append(f.waiters, ev)
				s.held++
				s.mu.Unlock()
				return
			}
		}
	}
	s.mu.Unlock()
	s.inner.Record(ev)
}

// ResolveNow uses the same local data, cache and flights as Record, with a
// bounded wait for callers such as the Query Simulator.
func (s *Stamper) ResolveNow(ctx context.Context, view string, addr netip.Addr) string {
	if view == "" || !addr.IsValid() || ctx.Err() != nil {
		return ""
	}
	ctx, cancel := context.WithTimeout(ctx, holdTime)
	defer cancel()
	addr = normalize(addr)
	cfg := s.snapshot()
	if cfg == nil {
		return ""
	}
	if name, handled := localPTR(cfg.zones, view, addr); handled {
		return name
	}
	endpoint := cfg.endpoint(addr)
	s.mu.Lock()
	if !endpoint.IsValid() || s.config != cfg || s.closed || ctx.Err() != nil {
		s.mu.Unlock()
		return ""
	}
	now := time.Now()
	if entry, hit := s.cached(addr, endpoint, now); hit {
		s.mu.Unlock()
		return entry.name
	}
	f := s.lookup(addr, endpoint, now)
	s.mu.Unlock()
	if f != nil {
		select {
		case <-f.done:
			if ctx.Err() == nil {
				return f.name
			}
		case <-ctx.Done():
		}
	}
	return ""
}

func localPTR(zones model.ZoneViewEngine, view string, addr netip.Addr) (string, bool) {
	if zones == nil {
		return "", false
	}
	name, _ := dns.ReverseAddr(addr.String())
	res := zones.Lookup(view, dns.Question{Name: name, Qtype: dns.TypePTR, Qclass: dns.ClassINET})
	if res.Handled && res.Rcode == dns.RcodeSuccess {
		hostname, _ := ptrAnswer(name, res.Answer)
		return hostname, true
	}
	return "", res.Handled
}

func (s *Stamper) snapshot() *configuration {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	return s.config
}

// cached returns a live entry and starts a refresh for a positive entry
// approaching expiry. The caller holds mu.
func (s *Stamper) cached(addr netip.Addr, endpoint netip.AddrPort, now time.Time) (cacheEntry, bool) {
	entry, ok := s.cache[addr]
	if !ok || !now.Before(entry.expires) {
		delete(s.cache, addr)
		return cacheEntry{}, false
	}
	if entry.name != "" && entry.expires.Sub(now) < entry.expires.Sub(entry.saved)*15/100 {
		s.lookup(addr, endpoint, now)
	}
	return entry, true
}

// lookup joins or starts a bounded flight. The caller holds mu.
func (s *Stamper) lookup(addr netip.Addr, endpoint netip.AddrPort, now time.Time) *flight {
	if f := s.flights[addr]; f != nil {
		return f
	}
	if s.running >= maxConcurrent {
		return nil
	}
	s.tokens = min(queryBurst, s.tokens+now.Sub(s.refill).Seconds()*queryRate)
	s.refill = now
	if s.tokens < 1 {
		return nil
	}
	s.tokens--
	ctx, cancel := context.WithCancel(context.Background())
	f := &flight{cancel: cancel, done: make(chan struct{}), deadline: now.Add(holdTime)}
	s.flights[addr] = f
	s.running++
	s.workers.Add(1)
	f.timer = time.AfterFunc(time.Until(f.deadline), func() {
		defer s.workers.Done()
		s.mu.Lock()
		waiters := s.takeWaiters(f)
		s.mu.Unlock()
		s.emit(waiters, "")
	})
	s.workers.Go(func() { s.resolve(ctx, addr, endpoint, f) })
	return f
}

func (s *Stamper) resolve(ctx context.Context, addr netip.Addr, endpoint netip.AddrPort, f *flight) {
	name, ttl, negative, err := LookupPTR(ctx, endpoint, addr)
	now := time.Now()
	if err != nil || negative {
		name, ttl = "", negativeTTL
	} else {
		ttl = max(minTTL, min(ttl, maxTTL))
	}
	f.cancel()

	s.mu.Lock()
	s.running--
	if s.flights[addr] != f {
		s.mu.Unlock()
		return
	}
	delete(s.flights, addr)
	s.stopTimer(f)
	s.save(addr, cacheEntry{name: name, saved: now, expires: now.Add(ttl)})
	f.name = name
	close(f.done)
	waiters := s.takeWaiters(f)
	s.mu.Unlock()
	if !now.Before(f.deadline) {
		name = ""
	}
	s.emit(waiters, name)
}

// save evicts expired entries first, then the oldest negative entry, then the
// oldest positive entry. The caller holds mu.
func (s *Stamper) save(addr netip.Addr, entry cacheEntry) {
	if _, exists := s.cache[addr]; !exists && len(s.cache) >= maxEntries {
		var victim netip.Addr
		var oldest cacheEntry
		for ip, candidate := range s.cache {
			if !entry.saved.Before(candidate.expires) {
				delete(s.cache, ip)
				continue
			}
			if !victim.IsValid() || candidate.name == "" && oldest.name != "" ||
				(candidate.name == "") == (oldest.name == "") && candidate.saved.Before(oldest.saved) {
				victim, oldest = ip, candidate
			}
		}
		if len(s.cache) >= maxEntries {
			delete(s.cache, victim)
		}
	}
	s.cache[addr] = entry
}

func (s *Stamper) takeWaiters(f *flight) []model.QueryEvent {
	waiters := f.waiters
	f.waiters = nil
	s.held -= len(waiters)
	return waiters
}

func (s *Stamper) stopTimer(f *flight) {
	if f.timer.Stop() {
		s.workers.Done()
	}
}

func (s *Stamper) emit(events []model.QueryEvent, name string) {
	for _, ev := range events {
		ev.ClientName = name
		s.inner.Record(ev)
	}
}

// Reconfigure installs a new zone/rule snapshot and clears results from the
// previous configuration. Call it when the effective settings change.
func (s *Stamper) Reconfigure(zones model.ZoneViewEngine, rules []model.ReverseResolverConfig, listeners []model.ListenerConfig) (statuses []model.ReverseResolverStatus, newlySkipped []string) {
	next := configure(zones, rules, listeners)
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return []model.ReverseResolverStatus{}, nil
	}
	previous := s.config.statuses
	s.config = next
	waiters := s.flush()
	s.mu.Unlock()
	s.emit(waiters, "")

	for _, status := range next.statuses {
		if status.Skipped == SkippedSelfLoop && !slices.Contains(newlySkipped, status.Address) &&
			!slices.ContainsFunc(previous, func(old model.ReverseResolverStatus) bool {
				return old.Address == status.Address && old.Skipped == SkippedSelfLoop
			}) {
			newlySkipped = append(newlySkipped, status.Address)
		}
	}
	return cloneStatuses(next.statuses), newlySkipped
}

func cloneStatuses(statuses []model.ReverseResolverStatus) []model.ReverseResolverStatus {
	out := make([]model.ReverseResolverStatus, len(statuses))
	for i, status := range statuses {
		status.CIDRs = slices.Clone(status.CIDRs)
		out[i] = status
	}
	return out
}

// Statuses returns the current per-node resolver state.
func (s *Stamper) Statuses() []model.ReverseResolverStatus {
	s.mu.Lock()
	statuses := s.config.statuses
	s.mu.Unlock()
	return cloneStatuses(statuses)
}

// flush invalidates every flight under mu, so canceled lookups cannot repopulate
// the cache or publish an event after its waiters have been taken.
func (s *Stamper) flush() []model.QueryEvent {
	var waiters []model.QueryEvent
	for _, f := range s.flights {
		f.cancel()
		close(f.done)
		s.stopTimer(f)
		waiters = append(waiters, s.takeWaiters(f)...)
	}
	clear(s.flights)
	clear(s.cache)
	return waiters
}

// Flush clears cached results and releases events held for canceled lookups.
func (s *Stamper) Flush() {
	s.mu.Lock()
	waiters := s.flush()
	s.mu.Unlock()
	s.emit(waiters, "")
}

// Close releases held events and waits for lookup and timer callbacks to exit.
func (s *Stamper) Close() {
	s.close.Do(func() {
		s.mu.Lock()
		s.closed = true
		waiters := s.flush()
		s.mu.Unlock()
		s.emit(waiters, "")
		s.workers.Wait()
	})
}
