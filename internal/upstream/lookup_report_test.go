package upstream

import (
	"testing"
	"time"

	"github.com/miekg/dns"

	"blind-compass/internal/upstream/upstreamtest"
)

// A route that forges one of the engine's own lookups is caught out as one that
// forges a client's: once another route's answer checks out, three times over.
func TestForgedHostLookupCountsAgainstTheRoute(t *testing.T) {
	tree := materialTree(t)
	tree.Add("relay-host.signed. 300 IN A 192.0.2.30")
	honest := tree.Handler(upstreamtest.StaticHandler)
	forging := func(network string, q *dns.Msg) *dns.Msg {
		m := honest(network, q)
		if q.Question[0].Name == "relay-host.signed." {
			for _, rr := range m.Answer {
				if a, ok := rr.(*dns.A); ok {
					a.A[len(a.A)-1]++
				}
			}
		}
		return m
	}
	for name, tc := range map[string]struct {
		second upstreamtest.Handler
		caught bool
	}{
		"one liar": {honest, true},
		// With no honest answer to compare, neither is singled out, as for a client.
		"both forge": {forging, false},
	} {
		t.Run(name, func(t *testing.T) {
			liar, other := startResolver(t, "liar", 2, forging), startResolver(t, "other", 2, tc.second)
			d := newDialer("t1", "vpnop")
			e := newEngine(t, d, Options{SignedName: materialSigned, MaintainInterval: time.Hour},
				pairedFixture(config([]mockRelay{startRelay(t, "relay")}, []mockResolver{liar, other})))
			e.SetValidator(anchored(t, tree))
			verify(t, e, d)
			eventually(t, "the pool to fill", func() bool { return idle(e) })
			e.mu.Lock()
			tun := e.tunnels[d.info.ID]
			e.mu.Unlock()
			quarantined := func() (names []string) {
				for _, r := range routesIn(e, routeQuarantined) {
					names = append(names, r.Resolver)
				}
				return names
			}
			// The first route is picked at random, so ask until it has had time.
			for range 60 {
				e.mu.Lock()
				clear(tun.hosts)
				e.mu.Unlock()
				_, _ = e.lookup(t.Context(), tun, d, "relay-host.signed")
				if len(quarantined()) != 0 {
					break
				}
			}
			got := quarantined()
			if (len(got) != 0) != tc.caught {
				t.Fatalf("quarantined %v", got)
			}
			for _, name := range got {
				if name != liar.hop.Name {
					t.Fatalf("an honest route was quarantined: %v", got)
				}
			}
		})
	}
}
