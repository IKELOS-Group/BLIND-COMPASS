package upstream

import (
	"context"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/miekg/dns"

	"blind-compass/internal/model"
	"blind-compass/internal/upstream/upstreamtest"
)

// This file keeps to what the engine offered before there were backup routes,
// so that it can be run against that code to show the outage it reproduces.

// topologyHop is one operator's relays or resolvers: how many the list holds
// and how long each takes. A route costs its relay's time plus its resolver's.
type topologyHop struct {
	operator string
	listed   int
	delay    time.Duration
	// unsigned fails the DNSSEC test.
	unsigned bool
}

// The relays and resolvers a production node saw from its exits in Texas under
// max_rtt_ms 90: one family of two operators holds almost the whole list and
// every route under the limit that passes the DNSSEC test.
var (
	topologyRelays = []topologyHop{
		{operator: "dnscry.pt", listed: 101, delay: 25 * time.Millisecond},
		{operator: "cryptostorm", listed: 37, delay: 25 * time.Millisecond},
		{operator: "frank-denis", listed: 1, delay: 95 * time.Millisecond},
		{operator: "tiarap", listed: 1, delay: 200 * time.Millisecond},
		{operator: "junkurihara", listed: 1, delay: 250 * time.Millisecond},
		{operator: "jlongua", listed: 2, delay: 300 * time.Millisecond},
		{operator: "dnscrypt.ca", listed: 2, delay: 300 * time.Millisecond},
	}
	topologyResolvers = []topologyHop{
		{operator: "dnscry.pt", listed: 185, delay: 40 * time.Millisecond},
		{operator: "cryptostorm", listed: 37, delay: 30 * time.Millisecond},
		{operator: "jlongua", listed: 1, delay: 30 * time.Millisecond, unsigned: true},
		{operator: "dnscrypt.ca", listed: 2, delay: 30 * time.Millisecond, unsigned: true},
		{operator: "nwps.fi", listed: 2, delay: 95 * time.Millisecond},
		{operator: "ibksturm", listed: 2, delay: 145 * time.Millisecond},
		{operator: "junkurihara", listed: 1, delay: 140 * time.Millisecond},
		{operator: "ksol.io", listed: 1, delay: 180 * time.Millisecond},
		{operator: "far-a", listed: 2, delay: 700 * time.Millisecond},
		{operator: "far-b", listed: 2, delay: 700 * time.Millisecond},
		{operator: "far-c", listed: 2, delay: 700 * time.Millisecond},
	}
)

func topologyFamily(operator string) bool {
	return operator == "dnscry.pt" || operator == "cryptostorm"
}

func unsignedHandler(network string, q *dns.Msg) *dns.Msg {
	r := upstreamtest.StaticHandler(network, q)
	r.AuthenticatedData = false
	return r
}

// productionTopology runs one mock per operator and lists it as many times as
// the operator has servers.
func productionTopology(t *testing.T) (model.UpstreamConfig, map[string]mockResolver) {
	t.Helper()
	c := model.UpstreamConfig{Exclusive: true, PoolSize: 6, MaxRTTMillis: 90,
		RetryAfter: model.Duration(1200 * time.Millisecond), Protocols: []string{"dnscrypt"}}
	list := func(out []model.HopStamp, h model.HopStamp, operator string, n int) []model.HopStamp {
		for i := range n {
			h.Name, h.Operator = fmt.Sprintf("%s-%03d", operator, i), operator
			out = append(out, h)
		}
		return out
	}
	for _, o := range topologyRelays {
		r := startRelay(t, o.operator)
		r.SetFaults(upstreamtest.Faults{Delay: o.delay})
		c.Relays = list(c.Relays, r.hop, o.operator, o.listed)
	}
	for i := range c.Relays {
		c.Relays[i].Name = "relay-" + c.Relays[i].Name
	}
	resolvers := map[string]mockResolver{}
	for _, o := range topologyResolvers {
		var h upstreamtest.Handler
		if o.unsigned {
			h = unsignedHandler
		}
		r := startResolver(t, o.operator, 2, h)
		r.SetFaults(upstreamtest.Faults{Delay: o.delay})
		c.Resolvers = list(c.Resolvers, r.hop, o.operator, o.listed)
		resolvers[o.operator] = r
	}
	return c, resolvers
}

func TestProductionTopologyServes(t *testing.T) {
	c, _ := productionTopology(t)
	d := newDialer("t1", "mullvad")
	e := newEngine(t, d, Options{}, c)

	// What the VPN pool allows a new exit.
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	began := time.Now()
	err := e.VerifyTunnel(ctx, d)
	took := time.Since(began)
	report, _ := e.RouteReport("t1")
	if err != nil || ctx.Err() != nil || report.Fault != "" {
		t.Fatalf("not serving after %v: err=%v report=%+v", took, err, report)
	}
	t.Logf("cold start to first serve: %v", took.Round(time.Millisecond))
	if took > 15*time.Second {
		t.Errorf("took %v to serve", took)
	}

	for i := range 20 {
		_, via := resolve(t, e, query(fmt.Sprintf("n%d.test", i), dns.TypeA))
		if !topologyFamily(via.RelayOperator) || !topologyFamily(via.ResolverOperator) {
			t.Fatalf("lookup left on a slow route: %+v", via)
		}
	}
	// And some route offers other operators to retry on.
	routes := routesIn(e, routeActive)
	if !slices.ContainsFunc(routes, func(r model.RouteStatus) bool {
		return !topologyFamily(r.RelayOperator) && !topologyFamily(r.ResolverOperator)
	}) {
		t.Fatalf("no route outside the family: %+v", routes)
	}
}
