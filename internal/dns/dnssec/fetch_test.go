package dnssec

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func validate(t *testing.T, v *Validator, tr *testTree, srv *server, name string) Result {
	t.Helper()
	m := tr.query(name, dns.TypeA)
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	return v.Validate(ctx, m.Question[0], m, srv.fetch)
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !ok(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for " + what)
		}
	}
}

var coldFetches = []string{". DNSKEY", "test. DNSKEY", "test. DS", "zone.test. DNSKEY", "zone.test. DS"}

func TestColdCacheIsOneRoundWarmCacheIsNone(t *testing.T) {
	tr := newTree(t, treeConfig{})
	srv := tr.server()
	srv.gate = make(chan struct{})
	v := New(tr.options())
	done := make(chan Result)
	go func() { done <- validate(t, v, tr, srv, "www.zone.test.") }()
	// No fetch returns until every one has been issued.
	waitFor(t, "parallel fetches", func() bool { return srv.count() == len(coldFetches) })
	close(srv.gate)
	got := <-done
	if got.Status != Secure {
		t.Fatal(got.Reason)
	}
	for _, key := range coldFetches {
		if srv.calls[key] != 1 {
			t.Errorf("%s fetched %d times", key, srv.calls[key])
		}
	}
	if want := []string{".", "test.", "zone.test."}; !slices.Equal(got.Zones, want) {
		t.Errorf("zones %v", got.Zones)
	}
	if want := testNow.Add(10 * 24 * time.Hour); !got.Expires.Equal(want) {
		t.Errorf("expires %v, want %v", got.Expires, want)
	}
	before := srv.count()
	again := validate(t, v, tr, srv, "www.zone.test.")
	if again.Status != Secure || srv.count() != before {
		t.Errorf("warm: %v, %d extra fetches", again.Status, srv.count()-before)
	}
	if !again.Expires.Equal(got.Expires) || !slices.Equal(again.Zones, got.Zones) {
		t.Errorf("warm result differs: %+v", again)
	}
}

// warm validates name again and returns what that asked for. It counts requests
// made by this validation, not arrivals at the server: a validation abandons the
// speculative fetches it turns out not to need, and those of an earlier one may
// reach the server after its verdict.
func warm(t *testing.T, v *Validator, m *dns.Msg) (Status, []cacheKey) {
	t.Helper()
	s := v.newSession(t.Context(), func(_ context.Context, name string, qtype uint16) (*dns.Msg, error) {
		return nil, fmt.Errorf("warm validation fetched %s %s", name, dns.TypeToString[qtype])
	})
	defer s.cancel()
	insecure, f := s.validate(m.Question[0], m)
	status := Secure
	if insecure {
		status = Insecure
	}
	return s.result(status, f).Status, slices.Collect(maps.Keys(s.futures))
}

func TestWarmCacheNeedsNoFetch(t *testing.T) {
	tr := newTree(t, treeConfig{tldNSEC3: &nsec3Config{}})
	v := New(tr.options())
	for _, name := range []string{"www.zone.test.", "nope.zone.test.", "www.plain.test.", "cross.zone.test.", "x.wild.zone.test."} {
		m := tr.query(name, dns.TypeA)
		first := v.Validate(t.Context(), m.Question[0], m, tr.server().fetch)
		second, asked := warm(t, v, m)
		if first.Status == Bogus || second != first.Status || len(asked) != 0 {
			t.Errorf("%s: %v then %v, asked for %v", name, first.Status, second, asked)
		}
	}
}

// Below an insecure delegation two fetches made ahead are never needed. They
// can arrive after the verdict, which is not the next lookup fetching them.
func TestAbandonedPrefetchIsNotAWarmFetch(t *testing.T) {
	tr := newTree(t, treeConfig{tldNSEC3: &nsec3Config{}})
	v := New(tr.options())
	validate(t, v, tr, tr.server(), "www.zone.test.")
	srv := tr.server()
	release := make(chan struct{})
	started, arrived := make(chan struct{}, 2), make(chan string, 2)
	m := tr.query("www.plain.test.", dns.TypeA)
	first := v.Validate(t.Context(), m.Question[0], m, func(ctx context.Context, name string, qtype uint16) (*dns.Msg, error) {
		key := name + " " + dns.TypeToString[qtype]
		if key == "plain.test. DS" {
			// Answer once the others are under way: a verdict reached before
			// one has started cancels it, and it would never arrive.
			<-started
			<-started
		} else {
			started <- struct{}{}
			<-release
			defer func() { arrived <- key }()
		}
		return srv.fetch(ctx, name, qtype)
	})
	// The verdict did not wait for them.
	if first.Status != Insecure || srv.count() != 1 {
		t.Fatalf("%v after %d fetches: %s", first.Status, srv.count(), first.Reason)
	}
	close(release)
	got := []string{<-arrived, <-arrived}
	slices.Sort(got)
	if want := []string{"plain.test. DNSKEY", "www.plain.test. DS"}; !slices.Equal(got, want) {
		t.Fatalf("late fetches %v", got)
	}
	if second, asked := warm(t, v, m); second != Insecure || len(asked) != 0 {
		t.Errorf("then %v, asked for %v", second, asked)
	}
}

func TestCNAMEAcrossZonesIsOneRound(t *testing.T) {
	tr := newTree(t, treeConfig{})
	srv := tr.server()
	srv.gate = make(chan struct{})
	done := make(chan Result)
	go func() { done <- validate(t, New(tr.options()), tr, srv, "cross.zone.test.") }()
	waitFor(t, "parallel fetches", func() bool { return srv.count() == len(coldFetches)+2 })
	close(srv.gate)
	if got := <-done; got.Status != Secure || srv.count() != len(coldFetches)+2 {
		t.Error(got.Reason, srv.count())
	}
}

func TestInsecurityProofIsOneRound(t *testing.T) {
	tr := newTree(t, treeConfig{})
	srv := tr.server()
	srv.gate = make(chan struct{})
	done := make(chan Result)
	go func() { done <- validate(t, New(tr.options()), tr, srv, "www.plain.test.") }()
	// DNSKEY and DS down to plain.test, plus DS for the owner itself.
	waitFor(t, "parallel fetches", func() bool { return srv.count() == 6 })
	close(srv.gate)
	if got := <-done; got.Status != Insecure || srv.count() != 6 {
		t.Error(got.Status, got.Reason, srv.calls)
	}
}

func TestConcurrentValidationsShareFetches(t *testing.T) {
	tr := newTree(t, treeConfig{})
	srv := tr.server()
	srv.gate = make(chan struct{})
	v := New(tr.options())
	const n = 20
	var wg sync.WaitGroup
	for range n {
		wg.Go(func() {
			if got := validate(t, v, tr, srv, "www.zone.test."); got.Status != Secure {
				t.Error(got.Reason)
			}
		})
	}
	waitFor(t, "all waiters", func() bool {
		v.flights.mu.Lock()
		defer v.flights.mu.Unlock()
		waiters := 0
		for _, f := range v.flights.m {
			waiters += f.waiters
		}
		return waiters == n*len(coldFetches)
	})
	close(srv.gate)
	wg.Wait()
	if srv.count() != len(coldFetches) {
		t.Errorf("%d fetches: %v", srv.count(), srv.calls)
	}
}

func TestCancelledCallerDoesNotFailOthers(t *testing.T) {
	tr := newTree(t, treeConfig{})
	srv := tr.server()
	srv.gate = make(chan struct{})
	v := New(tr.options())
	m := tr.query("www.zone.test.", dns.TypeA)
	ctx, cancel := context.WithCancel(t.Context())
	first, second := make(chan Result), make(chan Result)
	go func() { first <- v.Validate(ctx, m.Question[0], m, srv.fetch) }()
	waitFor(t, "first fetches", func() bool { return srv.count() == len(coldFetches) })
	go func() { second <- validate(t, v, tr, srv, "www.zone.test.") }()
	waitFor(t, "second caller", func() bool {
		v.flights.mu.Lock()
		defer v.flights.mu.Unlock()
		f := v.flights.m[flightKey{cacheKey: cacheKey{".", dns.TypeDNSKEY}}]
		return f != nil && f.waiters == 2
	})
	cancel()
	if got := <-first; got.Status != Bogus || !got.Transient {
		t.Errorf("cancelled: %+v", got)
	}
	close(srv.gate)
	if got := <-second; got.Status != Secure {
		t.Error(got.Reason)
	}
}

func TestCacheLifetime(t *testing.T) {
	tr := newTree(t, treeConfig{})
	now := testNow
	o := tr.options()
	o.Now = func() time.Time { return now }
	v := New(o)
	srv := tr.server()
	validate(t, v, tr, srv, "www.zone.test.")
	for _, step := range []struct {
		after time.Duration
		extra int
	}{
		{3599 * time.Second, 0},
		{time.Second, 5}, // every DNSKEY and DS TTL is 3600, and none outlives its parent's
	} {
		before := srv.count()
		now = now.Add(step.after)
		if got := validate(t, v, tr, srv, "www.zone.test."); got.Status != Secure || srv.count()-before != step.extra {
			t.Errorf("after %v: %v, %d fetches", step.after, got.Status, srv.count()-before)
		}
	}

	// A signature about to expire shortens the lifetime below the TTL.
	tr = newTree(t, treeConfig{})
	tr.zones["zone.test."].expiration = testNow.Add(time.Minute)
	now = testNow
	o = tr.options()
	o.Now = func() time.Time { return now }
	v, srv = New(o), tr.server()
	if got := validate(t, v, tr, srv, "www.zone.test."); !got.Expires.Equal(testNow.Add(time.Minute)) {
		t.Errorf("expires %v", got.Expires)
	}
	now = testNow.Add(2 * time.Minute)
	if got := validate(t, v, tr, srv, "www.zone.test."); got.EDE != 7 || srv.callsTo("zone.test. DNSKEY") != 2 {
		t.Errorf("%+v, %v", got, srv.calls)
	}
}

func TestCacheIsBounded(t *testing.T) {
	c := newCache(2)
	for i := range 5 {
		c.put(cacheKey{fmt.Sprint(i), dns.TypeDS}, &entry{expires: testNow.Add(time.Hour)}, testNow)
		c.get(cacheKey{"0", dns.TypeDS}, testNow)
	}
	if len(c.items) != 2 || c.get(cacheKey{"0", dns.TypeDS}, testNow) == nil || c.get(cacheKey{"4", dns.TypeDS}, testNow) == nil {
		t.Errorf("kept %d entries", len(c.items))
	}
}

func TestPrewarm(t *testing.T) {
	tr := newTree(t, treeConfig{})
	v := New(tr.options())
	srv := tr.server()
	if err := v.Prewarm(t.Context(), []string{"test"}, srv.fetch); err != nil {
		t.Fatal(err)
	}
	before := srv.count()
	if got := validate(t, v, tr, srv, "www.zone.test."); got.Status != Secure || srv.count()-before != 2 {
		t.Errorf("%v: %d fetches after prewarm: %v", got.Status, srv.count()-before, srv.calls)
	}
	srv.hook = func(name string, _ uint16, m *dns.Msg) {
		if name == "other.test." {
			m.Answer, m.Ns = nil, nil
		}
	}
	if err := v.Prewarm(t.Context(), []string{"other.test"}, srv.fetch); err == nil {
		t.Error("no error for a failed zone")
	}
}

func TestRefreshFetchesWhatExpiresSoon(t *testing.T) {
	tr := newTree(t, treeConfig{})
	srv := tr.server()
	v := New(tr.options())
	fetched := func(within time.Duration) int {
		t.Helper()
		before := srv.count()
		if err := v.Refresh(t.Context(), []string{"test"}, within, srv.fetch); err != nil {
			t.Fatal(err)
		}
		return srv.count() - before
	}
	// Root and zone run concurrently and may each ask for the root keys.
	if n := fetched(0); n < 3 {
		t.Fatalf("cold: %d fetches", n)
	}
	if n := fetched(time.Second); n != 0 {
		t.Fatalf("warm: %d fetches", n)
	}
	if n := fetched(1000 * time.Hour); n < 3 {
		t.Fatalf("expiring: %d fetches", n)
	}
}

func TestFlightsAreSharedPerSource(t *testing.T) {
	var g flights
	release := make(chan struct{})
	var started atomic.Int32
	fetch := func(context.Context, string, uint16) (*dns.Msg, error) {
		started.Add(1)
		<-release
		return new(dns.Msg), nil
	}
	var wg sync.WaitGroup
	for _, source := range []string{"a", "a", "b"} {
		wg.Go(func() { g.do(WithSource(t.Context(), source), cacheKey{".", dns.TypeDNSKEY}, fetch) })
	}
	waiting := func() (n int) {
		g.mu.Lock()
		defer g.mu.Unlock()
		for _, f := range g.m {
			n += f.waiters
		}
		return n
	}
	for waiting() != 3 {
		time.Sleep(time.Millisecond)
	}
	close(release)
	wg.Wait()
	if n := started.Load(); n != 2 {
		t.Fatalf("%d fetches for two sources", n)
	}
}
