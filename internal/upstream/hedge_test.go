package upstream

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"blind-compass/internal/model"
	"blind-compass/internal/upstream/upstreamtest"
)

// twoTunnels scatters over two loop tunnels.
type twoTunnels [2]*loopDialer

func (s twoTunnels) Acquire(context.Context) (model.EgressLease, error) { return s[0], nil }
func (s twoTunnels) AcquireTunnel(ctx context.Context, id string) (model.EgressLease, error) {
	for _, d := range s {
		if d.info.ID == id {
			return fakeEgress{d}.AcquireTunnel(ctx, id)
		}
	}
	return nil, model.ErrNoEgress
}
func (s twoTunnels) AcquireWhere(_ context.Context, allow func(model.TunnelInfo) bool) (model.EgressLease, error) {
	for _, d := range s {
		if allow == nil || allow(d.info) {
			return d, nil
		}
	}
	return nil, model.ErrNoRoute
}
func (twoTunnels) Status() model.EgressStatus      { return model.EgressStatus{} }
func (twoTunnels) RotateNow(context.Context) error { return nil }

// largePools is two tunnels with 36 primaries each, more between them than any
// lookup may try, and a slow resolver that only backups reach.
func largePools(t *testing.T) (*Engine, twoTunnels, []mockResolver) {
	t.Helper()
	var relays []mockRelay
	var fast []mockResolver
	for i := range 6 {
		relays = append(relays, startRelay(t, fmt.Sprintf("relay-%d", i)))
		fast = append(fast, startResolver(t, fmt.Sprintf("res-%d", i), 2, nil))
	}
	far := startResolver(t, "far-res", 2, nil)
	far.SetFaults(upstreamtest.Faults{Delay: 2 * farDelay})
	c := config(relays, append(append([]mockResolver{}, fast...), far))
	c.PoolSize = 64
	c.MaxRTTMillis, c.BackupMaxRTTMillis = 200, fixtureBackupRTT
	c.RetryAfter = model.Duration(300 * time.Millisecond)
	d := twoTunnels{newDialer("t1", "mullvad"), newDialer("t2", "mullvad")}
	e := newEngine(t, d[0], Options{MaintainInterval: time.Hour}, c)
	e.SetEgress(d)
	verify(t, e, d[0])
	verify(t, e, d[1])
	eventually(t, "both pools to settle", func() bool {
		return idle(e) && len(primaryRoutes(e)) == 72 && len(backupRoutes(e)) == 4
	})
	return e, d, fast
}

func silence(resolvers []mockResolver) {
	for _, r := range resolvers {
		r.SetFaults(upstreamtest.Faults{DropEvery: 1})
	}
}

// However many primaries there are to try first, a backup is still asked.
func TestManyPrimariesDoNotStarveTheBackup(t *testing.T) {
	e, _, fast := largePools(t)
	silence(fast)
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	_, via, err := e.Resolve(ctx, query("starved.lookup", dns.TypeA))
	if err != nil || via.ResolverOperator != "far-res" {
		t.Fatalf("via %+v, %v", via, err)
	}
}

// A primary that loses a race to the backup has not failed. Only its own
// exchange says whether it works.
func TestSlowPrimaryBeatenByTheBackupIsKept(t *testing.T) {
	f := newBackupFixture(t, nil)
	f.cfg.RetryAfter = model.Duration(600 * time.Millisecond)
	var reported atomic.Int64
	e, d := f.start(t, Options{MaintainInterval: time.Hour, OnTunnelFailure: func(string) { reported.Add(1) }})
	// famRes[0] is dead. famRes[1], asked 600 ms in, answers at 1650 ms: after
	// the backup, asked at 1200 ms, has answered, and inside its own 1200 ms.
	f.famRes[0].SetFaults(upstreamtest.Faults{DropEvery: 1})
	f.famRes[1].SetFaults(upstreamtest.Faults{Delay: 1050 * time.Millisecond})
	routeTo := func(operator string) *route {
		for _, r := range e.tunnels[d.info.ID].routes {
			if _, res := r.operators(); res == operator {
				return r
			}
		}
		return nil
	}
	e.mu.Lock()
	slow := routeTo("fam-b")
	e.mu.Unlock()

	for i := range 2 * maxConsecutiveFailures {
		// The dead route is asked first for as long as it is held.
		e.mu.Lock()
		if dead := routeTo("fam-a"); dead != nil {
			dead.ewma, dead.loss = 1, 0
		}
		e.mu.Unlock()
		resolve(t, e, query(fmt.Sprintf("race%d.lookup", i), dns.TypeA))
		time.Sleep(600 * time.Millisecond) // the losers have ended
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if routeTo("fam-b") != slow || slow.failures != 0 {
		t.Fatalf("the slow primary was held to have failed: %d failures, held %v", slow.failures, routeTo("fam-b") == slow)
	}
	if routeTo("fam-a") != nil {
		t.Error("the dead primary is still held")
	}
	if n := reported.Load(); n != 0 {
		t.Errorf("%d failure reports", n)
	}
}

// Suspicion of the primaries lasts only until one replies.
func TestPrimaryReplyEndsBackupFirst(t *testing.T) {
	f := newBackupFixture(t, nil)
	e, d := f.start(t, Options{MaintainInterval: time.Hour})
	e.mu.Lock()
	tun := e.tunnels[d.info.ID]
	tun.silent = maxConsecutiveFailures
	e.mu.Unlock()

	// The primaries are well and quicker, so one of them answers; not so quick
	// that the query to the backup is cancelled before it is sent.
	for _, r := range f.famRes {
		r.SetFaults(upstreamtest.Faults{Delay: 100 * time.Millisecond})
	}
	before := f.backupQ.Load()
	if _, via := resolve(t, e, query("suspect.lookup", dns.TypeA)); isFar(via) {
		t.Fatalf("via %+v", via)
	}
	eventually(t, "the backup to be asked at once", func() bool { return f.backupQ.Load() == before+1 })
	for i := range 5 {
		resolve(t, e, query(fmt.Sprintf("cleared%d.lookup", i), dns.TypeA))
	}
	if n := f.backupQ.Load() - before; n != 1 {
		t.Fatalf("%d lookups on the backup", n)
	}
}

// One stalled lookup costs a handful of exchanges, not one for every route held.
func TestStalledLookupSendsBoundedExchanges(t *testing.T) {
	e, d, fast := largePools(t)
	sent := func() int { return len(d[0].dialled()) + len(d[1].dialled()) }
	_, via := resolve(t, e, query("warm.lookup", dns.TypeA))
	silence(fast)
	cost := func(what string, most int, ask func(context.Context) error) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
		defer cancel()
		before := sent()
		err := ask(ctx)
		time.Sleep(time.Second) // whatever was left running has ended
		n := sent() - before
		t.Logf("%s: %d exchanges, %v", what, n, err == nil)
		if n > most {
			t.Errorf("%s: %d exchanges, want at most %d", what, n, most)
		}
	}
	// Two attempts, then one step with two primaries and two backups.
	cost("lookup", 6, func(ctx context.Context) error {
		_, answered, err := e.Resolve(ctx, query("stalled.lookup", dns.TypeA))
		if err == nil && answered.ResolverOperator != "far-res" {
			t.Errorf("answered by %+v", answered)
		}
		if err != nil {
			t.Error(err)
		}
		return err
	})
	// What the validator adds: the retry elsewhere, and each chain fetch.
	cost("disjoint retry", 2, func(ctx context.Context) error {
		_, _, err := e.ResolveExcluding(ctx, query("retry.lookup", dns.TypeA), via)
		return err
	})
	cost("chain fetch", 2, func(ctx context.Context) error {
		_, err := e.ResolveOn(ctx, query("chain.lookup", dns.TypeDS), via)
		return err
	})
}
