package dnsserver

import (
	"context"
	"net"
	"testing"
	"time"

	"blind-compass/internal/dns/cache"
	"blind-compass/internal/dns/filter"
	"blind-compass/internal/model"
	"github.com/miekg/dns"
)

func TestAnswerChecksAndAttribution(t *testing.T) {
	engine := filter.New(filter.Options{})
	t.Cleanup(func() { _ = engine.Close() })
	err := engine.Configure(nil, []model.RuleConfig{
		{Rule: "@@||allowed.example^"},
		{Rule: "|rewritten.example^$dnsrewrite=private.example"},
	}, model.BlockingConfig{Mode: "zero-ip"}, model.ProtectionsConfig{Enabled: []string{"local-addresses", "idn-homographs"}})
	if err != nil {
		t.Fatal(err)
	}
	const homograph = "xn--pypal-4ve.example." // "pаypal" with a Cyrillic а
	answers := map[string]string{
		"private.example.": "192.168.1.1", "allowed.example.": "10.0.0.1", "overlay.example.": "100.64.0.1",
		"mapped.example.": "::ffff:10.1.2.3", "public.example.": "203.0.113.1", "local6.example.": "fd00::1",
		"zero.example.": "0.0.0.0", "cloaked.example.": "203.0.113.1", homograph: "203.0.113.1",
	}
	upstream := upstreamFake{resolve: func(_ context.Context, q *dns.Msg) (*dns.Msg, model.RouteInfo, error) {
		out := new(dns.Msg).SetReply(q)
		name := q.Question[0].Name
		if name == "cloaked.example." {
			out.Answer = append(out.Answer, alias(name, homograph))
			name = homograph
		}
		ip := net.ParseIP(answers[name])
		h := dns.RR_Header{Name: name, Class: dns.ClassINET, Ttl: 60, Rrtype: q.Question[0].Qtype}
		if h.Rrtype == dns.TypeAAAA {
			out.Answer = append(out.Answer, &dns.AAAA{Hdr: h, AAAA: ip.To16()})
		} else {
			out.Answer = append(out.Answer, &dns.A{Hdr: h, A: ip.To4()})
		}
		return out, model.RouteInfo{}, nil
	}}
	zones := zonesFunc(func(_ string, q dns.Question) model.AuthResult {
		switch q.Name {
		case "nas.example.":
			a := address(q.Name, 60)
			a.A = net.IPv4(192, 168, 1, 2)
			return model.AuthResult{Handled: true, Answer: []dns.RR{a}}
		case "www.example.":
			return model.AuthResult{Handled: true, Answer: []dns.RR{alias(q.Name, "private.example.")}, Chase: "private.example."}
		}
		return model.AuthResult{}
	})
	components := Components{Classifier: view(model.ViewConfig{Name: "lan"}), Zones: zones, Filter: engine, Upstream: upstream}
	p := NewPipeline(components)

	ask := func(t *testing.T, name string, qtype uint16) (*dns.Msg, model.QueryEvent) {
		t.Helper()
		req := request(name)
		req.Msg.Question[0].Qtype = qtype
		return p.Handle(t.Context(), req)
	}
	for _, tc := range []struct {
		name       string
		qtype      uint16
		protection string
	}{
		{"private.example.", dns.TypeA, "local-addresses"},
		{"mapped.example.", dns.TypeAAAA, "local-addresses"},
		{"local6.example.", dns.TypeAAAA, "local-addresses"},
		{"zero.example.", dns.TypeA, "local-addresses"},
		{"overlay.example.", dns.TypeA, ""},
		{"public.example.", dns.TypeA, ""},
		{"allowed.example.", dns.TypeA, ""},
		{"nas.example.", dns.TypeA, ""},
		{"www.example.", dns.TypeA, ""},
		{"rewritten.example.", dns.TypeA, ""},
		{homograph, dns.TypeA, "idn-homographs"},
		{"cloaked.example.", dns.TypeA, "idn-homographs"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, event := ask(t, tc.name, tc.qtype)
			if event.Protection != tc.protection || (event.Source == model.SourceBlocked) != (tc.protection != "") {
				t.Fatalf("event: %+v", event)
			}
			if tc.protection == "" {
				return
			}
			if len(out.Answer) != 1 {
				t.Fatalf("answer: %v", out.Answer)
			}
			switch rr := out.Answer[0].(type) {
			case *dns.A:
				if !rr.A.Equal(net.IPv4zero) {
					t.Fatalf("answer: %v", rr)
				}
			case *dns.AAAA:
				if !rr.AAAA.Equal(net.IPv6zero) {
					t.Fatalf("answer: %v", rr)
				}
			default:
				t.Fatalf("answer: %v", rr)
			}
		})
	}

	scope := model.PauseScope{View: "lan"}
	engine.Pause(scope, time.Minute)
	for _, name := range []string{"private.example.", homograph} {
		if _, event := ask(t, name, dns.TypeA); event.Source == model.SourceBlocked {
			t.Errorf("paused %s: %+v", name, event)
		}
	}
	engine.Resume(scope)
	components.Classifier = view(model.ViewConfig{Name: "lan", NoBlocking: true})
	p.SetComponents(components)
	for _, name := range []string{"private.example.", homograph} {
		if _, event := ask(t, name, dns.TypeA); event.Source == model.SourceBlocked {
			t.Errorf("no_blocking %s: %+v", name, event)
		}
	}
}

func TestAnswerCheckCoversErrorRcodes(t *testing.T) {
	engine := filter.New(filter.Options{})
	t.Cleanup(func() { _ = engine.Close() })
	if err := engine.Configure(nil, nil, model.BlockingConfig{}, model.ProtectionsConfig{Enabled: []string{"local-addresses"}}); err != nil {
		t.Fatal(err)
	}
	for _, rcode := range []int{dns.RcodeServerFailure, dns.RcodeRefused, dns.RcodeNotImplemented} {
		answers := cache.New(model.CacheConfig{MaxEntries: 8, MaxTTL: 60}, nil)
		t.Cleanup(answers.Close)
		p := NewPipeline(Components{
			Classifier: view(model.ViewConfig{Name: "lan"}), Filter: engine, Cache: answers,
			Upstream: upstreamFake{resolve: func(_ context.Context, q *dns.Msg) (*dns.Msg, model.RouteInfo, error) {
				out := new(dns.Msg).SetRcode(q, rcode)
				a := address(q.Question[0].Name, 60)
				a.A = net.IPv4(192, 168, 1, 1)
				out.Answer = []dns.RR{a}
				return out, model.RouteInfo{}, nil
			}},
		})
		for range 2 { // the second may come from the cache
			out, event := p.Handle(t.Context(), request("bad.example."))
			if event.Protection != "local-addresses" || event.Source != model.SourceBlocked || event.Error != "" ||
				out.Rcode != dns.RcodeSuccess || len(out.Answer) != 1 || !out.Answer[0].(*dns.A).A.Equal(net.IPv4zero) {
				t.Fatalf("%s: %+v %v", dns.RcodeToString[rcode], event, out)
			}
		}
	}
}
