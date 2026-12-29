package upstream

import (
	"context"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"blind-compass/internal/model"
)

func odohExitDialer(id string, octet byte) *loopDialer {
	d := newDialer(id, "mullvad")
	d.info.EndpointAddr = netip.AddrFrom4([4]byte{198, 18, octet, 1})
	return d
}

func odohTestClock(o *Options) func(time.Duration) {
	start := time.Now()
	var elapsed atomic.Int64
	o.ODoHNow = func() time.Time { return start.Add(time.Duration(elapsed.Load())) }
	o.ODoHConfirmMin, o.ODoHConfirmMax = 2*time.Minute, 2*time.Minute
	o.MaintainInterval = 10 * time.Millisecond
	return func(d time.Duration) { elapsed.Add(int64(d)) }
}

// Seed a confirmed key for tests concerned with relay behavior, not key fetching.
func newTrustedEngine(t *testing.T, d *loopDialer, o Options, cfg model.UpstreamConfig) *Engine {
	t.Helper()
	e := newEngine(t, d, o, cfg)
	if o.ODoHConfigs == nil || cfg.ODoHSharePercent() == 0 {
		return e
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, target := range e.targetsLocked() {
		data, err := o.ODoHConfigs(t.Context(), target.stamp.Host)
		if err != nil {
			continue
		}
		key, err := parseODoHConfigs(data)
		if err != nil {
			t.Fatal(err)
		}
		now := e.opts.ODoHNow()
		e.keys[odohAuthority(target.stamp.Host)] = &odohTrust{trusted: [2]odohVote{
			{exitIdentity(odohExitDialer("first", 51).info), key, now},
			{exitIdentity(odohExitDialer("second", 52).info), key, now},
		}}
	}
	return e
}

func TestODoHExitIdentityAndFetchTiming(t *testing.T) {
	o := Options{}
	advance := odohTestClock(&o)
	o.ODoHConfirmMax = 3 * time.Minute
	e := newEngine(t, nil, o, model.UpstreamConfig{})
	a, b := odohExitDialer("a", 1), odohExitDialer("b", 2)
	reconnect := odohExitDialer("new-instance", 3)
	reconnect.info.Name = a.info.Name
	alias := odohExitDialer("alias", 1)
	now := o.ODoHNow()
	host := "target.test"
	k := &odohTrust{lastAttempt: now}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.keys[odohAuthority(host)] = k
	e.observeKeyLocked(k, odohVote{exitIdentity(a.info), &odohConfig{}, now})
	if delay := k.confirmAfter.Sub(now); delay < 2*time.Minute || delay > 3*time.Minute {
		t.Fatalf("confirmation delay %s outside configured range", delay)
	}
	tun := func(d *loopDialer) *tunnel { return &tunnel{info: d.info} }
	advance(k.confirmAfter.Sub(now) - time.Nanosecond)
	if e.shouldFetchLocked(tun(b), host) {
		t.Fatal("confirmation eligible before its due time")
	}
	advance(time.Nanosecond)
	if !e.shouldFetchLocked(tun(b), host) || e.shouldFetchLocked(tun(reconnect), host) || e.shouldFetchLocked(tun(alias), host) {
		t.Fatal("confirmation eligibility did not require a different name and endpoint")
	}

	k.confirmAfter = time.Time{} // a shrunken jitter cannot bypass target spacing
	k.lastAttempt = o.ODoHNow()
	advance(time.Minute - time.Nanosecond)
	if e.shouldFetchLocked(tun(b), "TARGET.TEST.:443") {
		t.Fatal("two exits could fetch the same target inside a minute")
	}
	advance(time.Nanosecond)
	if !e.shouldFetchLocked(tun(b), host) {
		t.Fatal("the target should now be eligible on a separate exit")
	}
}

func TestODoHDisagreement(t *testing.T) {
	for _, tc := range []struct {
		name     string
		agree    bool
		twoExits bool
	}{
		{"third exit confirms a key", true, false},
		{"three different keys cool off", false, false},
		{"two exits continually disagree", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newODoHWorld(t)
			var replies [3][]byte
			for i := range replies {
				if tc.agree && i == 2 {
					replies[i] = replies[i-1]
					break
				}
				if err := w.target.Rotate(); err != nil {
					t.Fatal(err)
				}
				replies[i] = w.target.Configs()
			}
			var fetches atomic.Int32
			events := make(chan model.Event, 20)
			o := Options{RootCAs: w.ca.Pool(), ODoHConfigs: func(context.Context, string) ([]byte, error) {
				n := fetches.Add(1)
				return replies[min(n-1, 2)], nil
			}, Event: func(event model.Event) {
				if event.Code == "odoh_key_disagreement" {
					events <- event
				}
			}}
			advance := odohTestClock(&o)
			a, b, c := odohExitDialer("a", 1), odohExitDialer("b", 2), odohExitDialer("c", 3)
			e := newEngine(t, a, o, w.cfg)
			verify(t, e, a)
			eventually(t, "first exit fetched", func() bool { return fetches.Load() == 1 && idle(e) })
			verify(t, e, b)
			advance(2 * time.Minute)
			eventually(t, "second exit fetched", func() bool { return fetches.Load() == 2 && idle(e) })
			if activeODoH(e, "a") || activeODoH(e, "b") {
				t.Fatal("different keys admitted a route")
			}
			if !tc.twoExits {
				verify(t, e, c)
			}
			advance(2 * time.Minute)
			eventually(t, "third fetch completed", func() bool { return fetches.Load() == 3 && idle(e) })
			if tc.agree {
				eventually(t, "confirmed key serves all three exits", func() bool {
					return activeODoH(e, "a") && activeODoH(e, "b") && activeODoH(e, "c")
				})
				return
			}
			if !strings.Contains(odohStatus(e, "a"), "untrusted") || activeODoH(e, "c") {
				t.Fatal("target did not enter cooling off")
			}
			select {
			case event := <-events:
				if event.Kind != "route" || event.Level != model.EventWarn {
					t.Errorf("unexpected disagreement event: %+v", event)
				}
			default:
				t.Fatal("missing disagreement event")
			}
			advance(time.Hour - time.Second)
			host, _ := ParseStamp(w.cfg.Resolvers[1].Stamp)
			e.mu.Lock()
			before := e.shouldFetchLocked(e.tunnels["a"], host.Host)
			advance(time.Second)
			after := e.shouldFetchLocked(e.tunnels["a"], host.Host)
			e.mu.Unlock()
			if before || !after {
				t.Fatalf("cooldown must last an hour: before=%v after=%v", before, after)
			}
		})
	}
}

func TestODoHRefreshKeepsTrustedKeyUntilAgreement(t *testing.T) {
	o := Options{}
	advance := odohTestClock(&o)
	e := newEngine(t, nil, o, model.UpstreamConfig{})
	config := func() *odohConfig {
		t.Helper()
		b, _ := odohTestConfig(t, 1, odohKEMX25519, odohKDF, odohAES128)
		k, err := parseODoHConfigs(appendField(nil, b))
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	original, next := config(), config()
	a, b := exitIdentity(odohExitDialer("a", 1).info), exitIdentity(odohExitDialer("b", 2).info)
	e.mu.Lock()
	defer e.mu.Unlock()
	k := &odohTrust{trusted: [2]odohVote{{a, original, o.ODoHNow()}, {b, original, o.ODoHNow()}}}
	advance(odohRefreshAfter)
	if changed, _ := e.observeKeyLocked(k, odohVote{a, next, o.ODoHNow()}); changed || k.usable(o.ODoHNow()) != original {
		t.Fatal("a single refresh vote revoked a still-valid key")
	}
	advance(2 * time.Minute)
	if changed, _ := e.observeKeyLocked(k, odohVote{b, next, o.ODoHNow()}); !changed || k.usable(o.ODoHNow()) != next {
		t.Fatal("agreement should replace the trusted key")
	}
}

func TestODoHShortNonceIsMalformed(t *testing.T) {
	b, _ := odohTestConfig(t, 1, odohKEMX25519, odohKDF, odohAES256)
	cfg, err := parseODoHConfigs(appendField(nil, b))
	if err != nil {
		t.Fatal(err)
	}
	_, open, err := cfg.seal([]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	response := appendField(appendField([]byte{odohResponse}, make([]byte, 31)), make([]byte, 16))
	if _, err := open(response); err == nil || isODoHKeyFailure(err) || !strings.Contains(err.Error(), "malformed") {
		t.Fatalf("short nonce should be malformed, got %v", err)
	}
}

func TestODoHStatusReportsTrustedKeyLifetime(t *testing.T) {
	now := time.Now()
	oldest := now.Add(-2 * time.Minute)
	target := &server{name: "target", operator: "resolver", stamp: Stamp{Proto: StampODoHTarget, Host: "target.test"}}
	key := &odohConfig{}
	e := &Engine{
		set:       settings{protocols: []string{protoDNSCrypt, protoODoH}, poolSize: 2, odohShare: 50, policy: policy{threeHop: true}},
		opts:      Options{ODoHNow: func() time.Time { return now }},
		resolvers: []*server{target},
		keys: map[string]*odohTrust{odohAuthority(target.stamp.Host): {trusted: [2]odohVote{
			{config: key, fetched: oldest}, {config: key, fetched: now},
		}}},
	}
	exit := &tunnel{info: model.TunnelInfo{ID: "exit"}}
	rows := e.odohStatusLocked(exit)
	if len(rows) != 1 || rows[0].State != "trusted" || rows[0].Resolver != target.name {
		t.Fatalf("want a trusted target, got %+v", rows)
	}
	if confirmed, refresh, expires := rows[0].KeyConfirmedAt, rows[0].KeyRefreshAt, rows[0].KeyExpiresAt; !confirmed.Equal(now) ||
		!refresh.Equal(oldest.Add(odohRefreshAfter)) || !expires.Equal(oldest.Add(odohMaxAge)) {
		t.Fatalf("unexpected key timestamps: %v, %v, %v", confirmed, refresh, expires)
	}
	now = oldest.Add(odohMaxAge)
	rows = e.odohStatusLocked(exit)
	if len(rows) != 1 || rows[0].State != routeQuarantined || !rows[0].KeyConfirmedAt.IsZero() {
		t.Fatalf("expired key still reported trusted: %+v", rows)
	}
}
