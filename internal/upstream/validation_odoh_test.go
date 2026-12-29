package upstream

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	dnsserver "blind-compass/internal/dns"
	"blind-compass/internal/dns/dnssec"
	"blind-compass/internal/dns/dnssec/dnssectest"
	"blind-compass/internal/model"
	"blind-compass/internal/upstream/upstreamtest"
)

type oneView struct{}

func (oneView) Classify(string, netip.Addr) (model.ViewConfig, bool) {
	return model.ViewConfig{Name: "lan"}, true
}

// The validator and main's routing rules meet here: a lying ODoH route is
// checked with fetches over that route and its pooled relay connection, then
// asked again somewhere with other operators.
func TestBogusODoHAnswerIsRetriedOnADisjointRoute(t *testing.T) {
	tree := dnssectest.New()
	tree.Add("www.signed. 300 IN A 192.0.2.10")
	anchor, err := model.ParseTrustAnchor(tree.Anchor())
	if err != nil {
		t.Fatal(err)
	}
	var forged, chain, connections atomic.Int64
	lying := tree.Handler(upstreamtest.StaticHandler)
	w := newODoHWorldServing(t, func(network string, q *dns.Msg) *dns.Msg {
		m := lying(network, q)
		switch q.Question[0].Qtype {
		case dns.TypeDS, dns.TypeDNSKEY:
			chain.Add(1)
		case dns.TypeA:
			if q.Question[0].Name == "www.signed." {
				forged.Add(1)
				m.Answer[0].(*dns.A).A = net.IPv4(203, 0, 113, 66)
			}
		}
		return m
	}, func(s *http.Server) {
		s.ConnState = func(_ net.Conn, state http.ConnState) {
			if state == http.StateNew {
				connections.Add(1)
			}
		}
	}, func(r *dns.Msg) {
		q := new(dns.Msg).SetQuestion(r.Question[0].Name, r.Question[0].Qtype)
		q.SetEdns0(1232, true)
		if m := tree.Answer(q); m != nil {
			m.Id = r.Id
			*r = *m
		}
	})
	d := newDialer("t1", "mullvad")
	e := newTrustedEngine(t, d, Options{RootCAs: w.ca.Pool(), MaintainInterval: time.Hour,
		ODoHConfigs: func(context.Context, string) ([]byte, error) { return w.target.Configs(), nil }}, w.cfg)
	verify(t, e, d)
	eventually(t, "an ODoH route", func() bool { return activeODoH(e, "t1") && idle(e) })

	// Leave the ODoH route, preferred, and one DNSCrypt route disjoint from it.
	tun, odoh, _ := odohRoute(e, "t1")
	e.mu.Lock()
	var other *route
	for _, r := range tun.routes {
		if !isODoH(r) && operatorDisjoint(r, odoh) {
			other = r
		}
	}
	if other == nil {
		e.mu.Unlock()
		t.Fatal("no disjoint DNSCrypt route")
	}
	e.dropRoutesLocked(tun, func(r *route) bool { return r != odoh && r != other })
	odoh.ewma, other.ewma = time.Nanosecond, time.Hour
	via, want := odoh.info(d.info), other.info(d.info)
	e.mu.Unlock()

	// The balancer now and then tries the slower route first.
	for range 32 {
		p := dnsserver.NewPipeline(dnsserver.Components{
			Classifier: oneView{}, Upstream: e,
			Validator: dnssec.New(dnssec.Options{TrustAnchors: []*dns.DS{anchor}}),
		})
		msg := new(dns.Msg).SetQuestion("www.signed.", dns.TypeA)
		msg.AuthenticatedData = true
		fetched := chain.Load()
		out, event := p.Handle(t.Context(), model.QueryRequest{
			Msg: msg, Listener: "lan-dns", Client: netip.MustParseAddr("192.0.2.42"), Transport: "udp",
		})
		if event.Verdict != model.VerdictSecure || !out.AuthenticatedData || len(out.Answer) != 1 ||
			out.Answer[0].(*dns.A).A.String() != "192.0.2.10" {
			t.Fatalf("%v %+v", out, event)
		}
		if forged.Load() == 0 {
			continue
		}
		if event.Route.Resolver != want.Resolver || event.Route.RelayOperator == via.RelayOperator {
			t.Fatalf("retried on %+v after %+v", event.Route, via)
		}
		if chain.Load() == fetched {
			t.Fatal("the bogus answer's chain was not fetched over its ODoH route")
		}
		e.mu.Lock()
		lies := len(e.lies[via.Relay+"|"+via.Resolver])
		e.mu.Unlock()
		if lies != 1 {
			t.Fatalf("%d reports against the ODoH route", lies)
		}
		q := new(dns.Msg).SetQuestion("signed.", dns.TypeDNSKEY)
		q.SetEdns0(1232, true)
		if m, err := e.ResolveOn(t.Context(), q, via); err != nil || len(m.Answer) == 0 {
			t.Fatal(m, err)
		}
		if n := connections.Load(); n != 1 {
			t.Fatalf("%d relay connections, want the one shared by probes, lookups and fetches", n)
		}
		return
	}
	t.Fatal("the ODoH route was never asked")
}
