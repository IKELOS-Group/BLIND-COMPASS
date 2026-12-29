package upstream

import (
	"strings"
	"testing"

	"github.com/miekg/dns"

	"blind-compass/internal/upstream/upstreamtest"
)

// The engine's own lookups cannot go through the pipeline, which needs the
// routes they help to build, so they are validated over the route that answered.
func TestRouteHostLookupRefusesBogusAddresses(t *testing.T) {
	tree := materialTree(t)
	tree.Add("honest.signed. 300 IN A 192.0.2.20")
	tree.Add("forged.signed. 300 IN A 192.0.2.21")
	honest := tree.Handler(upstreamtest.StaticHandler)
	e, d := materialEngine(t, anchored(t, tree), func(network string, q *dns.Msg) *dns.Msg {
		m := honest(network, q)
		if strings.HasPrefix(q.Question[0].Name, "forged.") && q.Question[0].Qtype == dns.TypeA {
			for _, rr := range m.Answer {
				if a, ok := rr.(*dns.A); ok {
					a.A[len(a.A)-1]++
				}
			}
		}
		return m
	})
	verify(t, e, d)
	e.mu.Lock()
	tun := e.tunnels[d.info.ID]
	e.mu.Unlock()
	for host, want := range map[string]string{
		"honest.signed": "192.0.2.20",
		"relay.example": "192.0.2.1", // unsigned, accepted as before
		"forged.signed": "",
	} {
		addrs, err := e.lookup(t.Context(), tun, d, host)
		switch {
		case want == "" && (err == nil || !strings.Contains(err.Error(), "DNSSEC")):
			t.Errorf("%s: forged address %v accepted (%v)", host, addrs, err)
		case want != "" && (err != nil || len(addrs) != 1 || addrs[0].String() != want):
			t.Errorf("%s: %v, %v", host, addrs, err)
		}
	}
}
