package cache

import (
	"context"
	"errors"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"blind-compass/internal/model"
	"github.com/miekg/dns"
)

func question(name string) *dns.Msg { return new(dns.Msg).SetQuestion(name, dns.TypeA) }

func answer(q *dns.Msg, ttl uint32, addr byte, ad bool) *dns.Msg {
	m := new(dns.Msg).SetReply(q)
	m.AuthenticatedData = ad
	m.Answer = []dns.RR{&dns.A{
		Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
		A:   net.IPv4(192, 0, 2, addr),
	}}
	return m
}

func age(c *Cache, name string, d time.Duration) {
	s := c.shard(dns.CanonicalName(name))
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, el := range s.entries {
		if k.name == dns.CanonicalName(name) {
			e := el.Value.(*entry)
			e.stored = e.stored.Add(-d)
			e.expires = e.expires.Add(-d)
		}
	}
}

func until(t *testing.T, predicate func() bool) {
	t.Helper()
	end := time.Now().Add(time.Second)
	for !predicate() {
		if time.Now().After(end) {
			t.Fatal("condition did not become true")
		}
		runtime.Gosched()
	}
}

func TestNamespacesAndTTLs(t *testing.T) {
	var calls atomic.Int32
	c := New(model.CacheConfig{MinTTL: 10, MaxTTL: 20}, func(ctx context.Context, q *dns.Msg) (*dns.Msg, model.RouteInfo, error) {
		n := calls.Add(1)
		public := dns.CanonicalName(q.Question[0].Name) == "public.example."
		ttl := uint32(5)
		if public {
			ttl = 180
			SetValidation(ctx, model.Validation{Verdict: model.VerdictSecure})
		}
		return answer(q, ttl, byte(n), public), model.RouteInfo{}, nil
	})
	t.Cleanup(c.Close)
	check := func(view string, q *dns.Msg, state State, ttl uint32, ip string) {
		t.Helper()
		m, _, got, err := c.Resolve(t.Context(), view, q)
		if err != nil || got != state || m.Answer[0].Header().Ttl != ttl ||
			m.Answer[0].(*dns.A).A.String() != ip || m.Id != q.Id || m.Question[0] != q.Question[0] {
			t.Fatalf("response %v state %v error %v", m, got, err)
		}
		m.Answer[0].Header().Ttl = 0
	}
	check("lan", question("private.example."), Miss, 10, "192.0.2.1")
	check("guest", question("private.example."), Miss, 10, "192.0.2.2")
	age(c, "private.example.", 3*time.Second)
	check("lan", question("Private.Example."), Fresh, 7, "192.0.2.1")
	check("guest", question("Private.Example."), Fresh, 7, "192.0.2.2")
	check("lan", question("public.example."), Miss, 20, "192.0.2.3")
	check("guest", question("PUBLIC.Example."), Fresh, 20, "192.0.2.3")
	do := question("public.example.").SetEdns0(1232, true)
	check("guest", do, Miss, 20, "192.0.2.4")
	cd := question("public.example.")
	cd.CheckingDisabled = true
	check("guest", cd, Miss, 20, "192.0.2.5")
	c.FlushName("PuBLiC.example")
	if got := c.Stats(); got.Entries != 2 || got.Hits != 3 || got.Misses != 5 {
		t.Fatalf("unexpected stats after name flush: %+v", got)
	}
	c.Flush()
	if c.Stats().Entries != 0 {
		t.Fatal("flush retained entries")
	}
}

func TestStaleRefreshAndClose(t *testing.T) {
	var calls atomic.Int32
	started := make(chan struct{})
	stopped := make(chan struct{})
	c := New(model.CacheConfig{}, func(ctx context.Context, q *dns.Msg) (*dns.Msg, model.RouteInfo, error) {
		switch calls.Add(1) {
		case 1:
			SetValidation(ctx, model.Validation{Verdict: model.VerdictSecure})
			return answer(q, 10, 1, true), model.RouteInfo{}, nil
		case 2:
			close(started)
			<-ctx.Done()
			close(stopped)
			return nil, model.RouteInfo{}, ctx.Err()
		default:
			return nil, model.RouteInfo{}, errors.New("unexpected duplicate refresh")
		}
	})
	t.Cleanup(c.Close)
	q := question("public.example.")
	if _, _, _, err := c.Resolve(t.Context(), "guest", q); err != nil {
		t.Fatal(err)
	}
	age(c, q.Question[0].Name, 11*time.Second)
	start := time.Now()
	stale, _, state, err := c.Resolve(t.Context(), "guest", q)
	if elapsed := time.Since(start); elapsed >= time.Millisecond {
		t.Fatalf("stale lookup took %v", elapsed)
	}
	if err != nil || state != Stale || stale.Answer[0].Header().Ttl != 30 || stale.AuthenticatedData {
		t.Fatalf("stale response: %v, %v, %v", stale, state, err)
	}
	select {
	case <-started:
		if elapsed := time.Since(start); elapsed < 50*time.Millisecond {
			t.Fatalf("refresh began before jitter window: %v", elapsed)
		}
	case <-time.After(time.Second):
		t.Fatal("refresh did not start")
	}
	var wg sync.WaitGroup
	for i := range 32 {
		wg.Go(func() {
			_, _, got, err := c.Resolve(t.Context(), string(rune('a'+i)), q)
			if err != nil || got != Stale {
				t.Errorf("stale response in another view: %v, %v", got, err)
			}
		})
	}
	wg.Wait()
	c.Close()
	select {
	case <-stopped:
	default:
		t.Fatal("close returned with a running refresh")
	}
	if calls.Load() != 2 || c.Stats().Entries != 1 {
		t.Fatalf("refreshes: %d, stats: %+v", calls.Load()-1, c.Stats())
	}
}

func TestConcurrentMissSurvivesClientCancellation(t *testing.T) {
	release := make(chan struct{})
	started := make(chan struct{})
	var calls atomic.Int32
	c := New(model.CacheConfig{}, func(ctx context.Context, q *dns.Msg) (*dns.Msg, model.RouteInfo, error) {
		if calls.Add(1) == 1 {
			close(started)
		}
		select {
		case <-release:
			return answer(q, 60, 1, false), model.RouteInfo{}, nil
		case <-ctx.Done():
			return nil, model.RouteInfo{}, ctx.Err()
		}
	})
	t.Cleanup(c.Close)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	q := question("shared.example.")
	first, second := make(chan error, 1), make(chan error, 1)
	go func() {
		_, _, _, err := c.Resolve(ctx, "lan", q)
		first <- err
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("resolve did not start")
	}
	go func() {
		m, _, _, err := c.Resolve(t.Context(), "lan", q)
		if err == nil && len(m.Answer) != 1 {
			err = errors.New("missing answer")
		}
		second <- err
	}()
	until(t, func() bool { return c.Stats().Misses == 2 })
	cancel()
	if err := <-first; !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	close(release)
	if err := <-second; err != nil || calls.Load() != 1 {
		t.Fatalf("calls %d, error %v", calls.Load(), err)
	}
}

func TestNegativeAndFailureCaching(t *testing.T) {
	var calls atomic.Int32
	c := New(model.CacheConfig{MinTTL: 15, StaleMaxAge: model.Duration(time.Minute)}, func(_ context.Context, q *dns.Msg) (*dns.Msg, model.RouteInfo, error) {
		calls.Add(1)
		m := new(dns.Msg).SetReply(q)
		switch q.Question[0].Name {
		case "neg.example.", "nodata.example.", "zero.example.":
			if q.Question[0].Name != "nodata.example." {
				m.Rcode = dns.RcodeNameError
			}
			m.Ns = []dns.RR{&dns.SOA{
				Hdr: dns.RR_Header{Name: "example.", Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 60},
				Ns:  "ns.example.", Mbox: "hostmaster.example.", Minttl: 10,
			}}
			if q.Question[0].Name == "zero.example." {
				m.Ns[0].(*dns.SOA).Minttl = 0
			}
		case "fail.example.":
			m.Rcode = dns.RcodeServerFailure
		case "truncated.example.":
			m.Truncated = true
		case "mismatch.example.":
			m.Question[0].Qtype = dns.TypeAAAA
		case "no-soa.example.":
			m.Rcode = dns.RcodeNameError
		}
		return m, model.RouteInfo{}, nil
	})
	t.Cleanup(c.Close)
	for _, name := range []string{"neg.example.", "nodata.example."} {
		q := question(name)
		if m, _, _, err := c.Resolve(t.Context(), "lan", q); err != nil || m.Ns[0].Header().Ttl != 10 {
			t.Fatalf("%s: %v, %v", name, m, err)
		}
		age(c, name, 4*time.Second)
		if m, _, state, err := c.Resolve(t.Context(), "lan", q); err != nil || state != Fresh || m.Ns[0].Header().Ttl != 6 {
			t.Fatalf("%s: %v, %v, %v", name, m, state, err)
		}
	}
	q := question("fail.example.")
	c.Resolve(t.Context(), "lan", q)
	if _, _, state, _ := c.Resolve(t.Context(), "lan", q); state != Fresh {
		t.Fatal("SERVFAIL was not briefly cached")
	}
	age(c, q.Question[0].Name, 2*time.Second)
	if _, _, state, _ := c.Resolve(t.Context(), "lan", q); state != Miss {
		t.Fatal("expired SERVFAIL was retained")
	}
	for _, name := range []string{"truncated.example.", "mismatch.example.", "no-soa.example.", "zero.example."} {
		before := calls.Load()
		for range 2 {
			_, _, state, err := c.Resolve(t.Context(), "lan", question(name))
			if state != Miss || (name == "mismatch.example.") != errors.Is(err, ErrInvalidResponse) {
				t.Fatalf("%s: state %v, error %v", name, state, err)
			}
		}
		if calls.Load()-before != 2 {
			t.Fatalf("cached %s", name)
		}
	}
}

func TestBoundAndRefreshFailure(t *testing.T) {
	var calls atomic.Int32
	c := New(model.CacheConfig{MaxEntries: 2}, func(_ context.Context, q *dns.Msg) (*dns.Msg, model.RouteInfo, error) {
		if q.Question[0].Name == "keep.example." && calls.Add(1) > 1 {
			return new(dns.Msg).SetRcode(q, dns.RcodeServerFailure), model.RouteInfo{}, nil
		}
		return answer(q, 4, 1, false), model.RouteInfo{}, nil
	})
	t.Cleanup(c.Close)
	q := question("keep.example.")
	c.Resolve(t.Context(), "lan", q)
	c.Resolve(t.Context(), "lan", question("evict.example."))
	c.Resolve(t.Context(), "lan", q)
	c.Resolve(t.Context(), "lan", question("new.example."))
	if c.Stats().Entries != 2 {
		t.Fatal(c.Stats())
	}
	age(c, q.Question[0].Name, 5*time.Second)
	if _, _, state, _ := c.Resolve(t.Context(), "lan", q); state != Stale {
		t.Fatal("least recently used entry was not selected for eviction")
	}
	s := c.shard(q.Question[0].Name)
	until(t, func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return len(s.flights) == 0
	})
	m, _, state, err := c.Resolve(t.Context(), "lan", q)
	if state != Stale || err != nil || m.Rcode != dns.RcodeSuccess {
		t.Fatalf("failed refresh replaced stale answer: %v, %v, %v", m, state, err)
	}
}

func TestNonOptimisticStaleFallback(t *testing.T) {
	var calls atomic.Int32
	c := New(model.CacheConfig{DisableOptimistic: true}, func(ctx context.Context, q *dns.Msg) (*dns.Msg, model.RouteInfo, error) {
		if calls.Add(1) == 1 {
			SetValidation(ctx, model.Validation{Verdict: model.VerdictSecure})
			return answer(q, 1, 1, true), model.RouteInfo{}, nil
		}
		return nil, model.RouteInfo{}, model.ErrNoEgress
	})
	t.Cleanup(c.Close)
	q := question("fallback.example.")
	c.Resolve(t.Context(), "one", q)
	age(c, q.Question[0].Name, 2*time.Second)
	m, _, state, err := c.Resolve(t.Context(), "two", q)
	if err != nil || state != Stale || m.Answer[0].Header().Ttl != 30 || calls.Load() != 2 {
		t.Fatalf("did not try upstream before serving stale: %v, %v, %v, %d calls", m, state, err, calls.Load())
	}
}

func TestUncacheableRefreshDiscardsStaleAnswer(t *testing.T) {
	for _, tc := range []struct {
		name       string
		optimistic bool
		rcode      int
	}{
		{"optimistic TTL zero", true, dns.RcodeSuccess},
		{"foreground TTL zero", false, dns.RcodeSuccess},
		{"optimistic NXDOMAIN without SOA", true, dns.RcodeNameError},
		{"foreground NXDOMAIN without SOA", false, dns.RcodeNameError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			c := New(model.CacheConfig{DisableOptimistic: !tc.optimistic}, func(ctx context.Context, q *dns.Msg) (*dns.Msg, model.RouteInfo, error) {
				if calls.Add(1) == 1 {
					SetValidation(ctx, model.Validation{Verdict: model.VerdictSecure})
					return answer(q, 1, 1, true), model.RouteInfo{}, nil
				}
				m := answer(q, 0, 2, false)
				if tc.rcode == dns.RcodeNameError {
					m.Rcode, m.Answer = tc.rcode, nil
				}
				return m, model.RouteInfo{}, nil
			})
			t.Cleanup(c.Close)
			q := question("refresh.example.")
			if _, _, _, err := c.Resolve(t.Context(), "lan", q); err != nil {
				t.Fatal(err)
			}
			age(c, q.Question[0].Name, 2*time.Second)
			m, _, state, err := c.Resolve(t.Context(), "guest", q)
			if err != nil || (tc.optimistic && state != Stale) || (!tc.optimistic && (state != Miss || m.Rcode != tc.rcode)) {
				t.Fatalf("refresh returned %v, state %v, error %v", m, state, err)
			}
			s := c.shard(q.Question[0].Name)
			until(t, func() bool {
				s.mu.Lock()
				defer s.mu.Unlock()
				return len(s.flights) == 0
			})
			if entries := c.Stats().Entries; entries != 0 {
				t.Errorf("definitive uncacheable refresh left %d stale entries", entries)
			}
			m, _, state, err = c.Resolve(t.Context(), "lan", q)
			if err != nil || state != Miss || m.Rcode != tc.rcode || (tc.rcode == dns.RcodeSuccess &&
				(m.Answer[0].Header().Ttl != 0 || m.Answer[0].(*dns.A).A.String() != "192.0.2.2")) {
				t.Fatalf("old view got obsolete response: %v, state %v, error %v", m, state, err)
			}
		})
	}
}
