package cache

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/miekg/dns"

	"blind-compass/internal/model"
)

// hanging resolves nothing until its context ends, reporting both ends.
func hanging(started, cancelled chan string) Resolver {
	return func(ctx context.Context, q *dns.Msg) (*dns.Msg, model.RouteInfo, error) {
		started <- q.Question[0].Name
		<-ctx.Done()
		cancelled <- q.Question[0].Name
		return nil, model.RouteInfo{}, ctx.Err()
	}
}

func TestResolutionIsCancelledWithItsLastWaiter(t *testing.T) {
	c := New(model.CacheConfig{}, nil)
	defer c.Close()
	started, cancelled := make(chan string, 4), make(chan string, 4)
	resolve := hanging(started, cancelled)
	q := new(dns.Msg).SetQuestion("gone.test.", dns.TypeA)
	left := make(chan error)
	var cancels []context.CancelFunc
	for range 2 {
		ctx, cancel := context.WithCancel(t.Context())
		cancels = append(cancels, cancel)
		go func() {
			_, _, _, err := c.Resolve(ctx, "lan", q, resolve)
			left <- err
		}()
	}
	<-started
	eventually(t, "both waiters", func() bool { return c.misses.Load() == 2 })
	cancels[0]()
	<-left
	select {
	case <-cancelled:
		t.Fatal("cancelled while a client still waited")
	case <-time.After(100 * time.Millisecond):
	}
	cancels[1]()
	<-left
	select {
	case <-cancelled:
	case <-time.After(time.Second):
		t.Fatal("the resolution outlived its last waiter")
	}
}

func TestLookupsInFlightAreBounded(t *testing.T) {
	c := New(model.CacheConfig{}, nil)
	defer c.Close()
	c.maxFlights = 2
	started, cancelled := make(chan string, 4), make(chan string, 4)
	resolve := hanging(started, cancelled)
	ctx, cancel := context.WithCancel(t.Context())
	left := make(chan error)
	ask := func(name string) {
		go func() {
			_, _, _, err := c.Resolve(ctx, "lan", new(dns.Msg).SetQuestion(name, dns.TypeA), resolve)
			left <- err
		}()
	}
	ask("a.test.")
	ask("b.test.")
	<-started
	<-started
	ask("c.test.")
	select {
	case err := <-left:
		if !errors.Is(err, ErrBusy) {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("a third lookup was started")
	}
	cancel()
	<-left
	<-left
	<-cancelled
	<-cancelled
	// Their places are free again.
	ctx, cancel = context.WithCancel(t.Context())
	defer cancel()
	eventually(t, "a free place", func() bool { return c.inflight.Load() == 0 })
	ask("d.test.")
	if name := <-started; name != "d.test." {
		t.Fatal(name)
	}
	cancel()
	<-left
}

func TestAbandonedRefreshReleasesWaiters(t *testing.T) {
	const name = "refresh.test."
	for _, tc := range []struct {
		name    string
		discard func(*Cache)
		closed  bool
	}{
		{"flush", (*Cache).Flush, false},
		{"flush name", func(c *Cache) { c.FlushName(name) }, false},
		{"close", (*Cache).Close, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := New(model.CacheConfig{StaleMaxAge: model.Duration(time.Minute)}, nil)
			t.Cleanup(c.Close)
			started := make(chan string, refreshWorkers)
			blockRefresh := hanging(started, make(chan string, refreshWorkers))
			seed := func(_ context.Context, q *dns.Msg) (*dns.Msg, model.RouteInfo, error) {
				return answer(q, 60, 1, false), model.RouteInfo{}, nil
			}
			makeStale := func(q *dns.Msg) {
				t.Helper()
				if _, _, _, err := c.Resolve(t.Context(), "lan", q, seed); err != nil {
					t.Fatal(err)
				}
				age(c, q.Question[0].Name, 90*time.Second)
				if _, _, state, err := c.Resolve(t.Context(), "lan", q, blockRefresh); state != Stale || err != nil {
					t.Fatalf("optimistic refresh: state = %v, err = %v", state, err)
				}
			}
			for i := range refreshWorkers {
				makeStale(question(string(rune('a'+i)) + ".test."))
			}
			// Keep the target refresh queued while the stale entry becomes unusable.
			eventually(t, "all refresh workers busy", func() bool { return len(started) == refreshWorkers })
			q := question(name)
			makeStale(q)
			age(c, name, time.Minute)
			misses := c.Stats().Misses

			done := make(chan error, 1)
			go func() {
				resolve := func(ctx context.Context, q *dns.Msg) (*dns.Msg, model.RouteInfo, error) {
					SetValidation(ctx, model.Validation{Verdict: model.VerdictInsecure})
					return answer(q, 60, 2, false), model.RouteInfo{}, nil
				}
				msg, _, verdict, _, err := c.ResolveValidated(t.Context(), "lan", q, resolve)
				if err == nil && (verdict.Verdict != model.VerdictInsecure || msg.Answer[0].(*dns.A).A.To4()[3] != 2) {
					err = errors.New("waiter did not receive its freshly validated answer")
				}
				done <- err
			}()
			eventually(t, "waiter joined the refresh", func() bool { return c.Stats().Misses > misses })
			tc.discard(c)
			select {
			case err := <-done:
				if tc.closed && !errors.Is(err, context.Canceled) || !tc.closed && err != nil {
					t.Fatalf("waiter: %v", err)
				}
			case <-time.After(time.Second):
				t.Fatal("waiter stayed blocked on the abandoned refresh")
			}
			if tc.closed && len(c.queue) != 0 {
				t.Fatal("Close left queued refresh jobs")
			}
		})
	}
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !ok(); time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}
