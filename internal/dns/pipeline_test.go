package dnsserver

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"blind-compass/internal/dns/cache"
	"blind-compass/internal/model"
	"blind-compass/internal/telemetry"
	"github.com/miekg/dns"
)

type classifyFunc func(string, netip.Addr) (model.ViewConfig, bool)

func (f classifyFunc) Classify(name string, client netip.Addr) (model.ViewConfig, bool) {
	return f(name, client)
}

type zonesFunc func(string, dns.Question) model.AuthResult

func (f zonesFunc) Lookup(view string, q dns.Question) model.AuthResult { return f(view, q) }

type filterFake struct {
	model.FilterEngine
	match func(model.FilterRequest) model.FilterVerdict
}

func (f filterFake) Match(q model.FilterRequest) model.FilterVerdict { return f.match(q) }

func (f filterFake) CheckAnswer(model.FilterRequest, []dns.RR) model.FilterVerdict {
	return model.FilterVerdict{}
}

type upstreamFake struct {
	model.UpstreamResolver
	resolve cache.Resolver
}

func (f upstreamFake) Resolve(ctx context.Context, q *dns.Msg) (*dns.Msg, model.RouteInfo, error) {
	return f.resolve(ctx, q)
}

func view(config model.ViewConfig) classifyFunc {
	return func(string, netip.Addr) (model.ViewConfig, bool) { return config, true }
}

func request(name string) model.QueryRequest {
	return model.QueryRequest{
		Msg: new(dns.Msg).SetQuestion(name, dns.TypeA), Listener: "lan-dns",
		Client: netip.MustParseAddr("192.0.2.42"), Transport: "udp",
	}
}

func address(name string, ttl uint32) *dns.A {
	return &dns.A{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl}, A: net.IPv4(192, 0, 2, 1)}
}

func alias(name, target string) *dns.CNAME {
	return &dns.CNAME{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60}, Target: target}
}

func TestPipelineUpstreamADWithoutValidation(t *testing.T) {
	c := cache.New(model.CacheConfig{}, nil)
	t.Cleanup(c.Close)
	p := NewPipeline(Components{
		Cache: c,
		Classifier: classifyFunc(func(listener string, _ netip.Addr) (model.ViewConfig, bool) {
			return model.ViewConfig{Name: listener}, true
		}),
		Upstream: upstreamFake{resolve: func(_ context.Context, q *dns.Msg) (*dns.Msg, model.RouteInfo, error) {
			out := new(dns.Msg).SetReply(q)
			out.Answer = []dns.RR{address(q.Question[0].Name, 60)}
			out.AuthenticatedData = true
			return out, model.RouteInfo{}, nil
		}},
	})
	for _, tc := range []struct {
		name, view           string
		ad, do, bypass, want bool
		source               string
	}{
		{"unsignaled miss", "lan", false, false, false, false, model.SourceUpstream},
		{"AD cache hit", "lan", true, false, false, true, model.SourceCache},
		{"unsignaled cache hit", "lan", false, false, false, false, model.SourceCache},
		{"AD in other view", "guest", true, false, false, true, model.SourceUpstream},
		{"DO miss", "lan", false, true, false, true, model.SourceUpstream},
		{"DO cache hit", "lan", false, true, false, true, model.SourceCache},
		{"DO in other view", "guest", false, true, false, true, model.SourceUpstream},
		{"unsignaled cache bypass", "lan", false, false, true, false, model.SourceUpstream},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := request("public.example.")
			req.Listener, req.BypassCache = tc.view, tc.bypass
			req.Msg.AuthenticatedData = tc.ad
			if tc.do {
				req.Msg.SetEdns0(1232, true)
			}
			out, ev := p.Handle(t.Context(), req)
			if out.Rcode != dns.RcodeSuccess || out.AuthenticatedData != tc.want || ev.AD != tc.want || ev.Source != tc.source {
				t.Fatalf("rcode=%s AD=%v event AD=%v source=%s, want NOERROR AD=%v source=%s",
					dns.RcodeToString[out.Rcode], out.AuthenticatedData, ev.AD, ev.Source, tc.want, tc.source)
			}
		})
	}
}

func TestPipelineValidationAndEDNS(t *testing.T) {
	log, err := telemetry.NewQueryLog(model.TelemetryConfig{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { log.Close() })
	var calls int
	config := Components{Log: log, Classifier: classifyFunc(func(listener string, client netip.Addr) (model.ViewConfig, bool) {
		if listener != "lan-dns" || client.String() != "192.0.2.42" {
			t.Errorf("classifier arguments: %s %s", listener, client)
		}
		return model.ViewConfig{Name: "lan"}, true
	})}
	config.Upstream = upstreamFake{resolve: func(_ context.Context, q *dns.Msg) (*dns.Msg, model.RouteInfo, error) {
		calls++
		opt := q.IsEdns0()
		if q.Question[0].Name != "public.example." || len(q.Answer) != 0 ||
			len(q.Ns) != 0 || len(q.Extra) != 1 || len(opt.Option) != 0 ||
			opt.UDPSize() != maxUDPSize || !opt.Do() || !q.CheckingDisabled || !q.RecursionDesired {
			t.Errorf("upstream received client data: %v", q)
		}
		m := new(dns.Msg).SetReply(q).SetEdns0(4096, true)
		m.Answer = []dns.RR{address(q.Question[0].Name, 60)}
		m.Authoritative, m.AuthenticatedData = true, true
		m.IsEdns0().Option = []dns.EDNS0{
			&dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.IPv4(192, 0, 2, 0)},
			&dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeOther},
		}
		return m, model.RouteInfo{Resolver: "relay-resolver"}, nil
	}}
	p := NewPipeline(config)
	for _, tc := range []struct {
		mutate func(*dns.Msg)
		rcode  int
	}{
		{func(m *dns.Msg) { m.Question = nil }, dns.RcodeFormatError},
		{func(m *dns.Msg) { m.Question = append(m.Question, m.Question[0]) }, dns.RcodeFormatError},
		{func(m *dns.Msg) { m.Response = true }, dns.RcodeFormatError},
		{func(m *dns.Msg) { m.Opcode = dns.OpcodeUpdate }, dns.RcodeNotImplemented},
		{func(m *dns.Msg) { m.Question[0].Qclass = dns.ClassCHAOS }, dns.RcodeRefused},
		{func(m *dns.Msg) { m.SetEdns0(1232, false).SetEdns0(1232, false) }, dns.RcodeFormatError},
		{func(m *dns.Msg) { m.SetEdns0(1232, false).IsEdns0().SetVersion(1) }, dns.RcodeBadVers},
	} {
		req := request("public.example.")
		tc.mutate(req.Msg)
		out, _ := p.Handle(t.Context(), req)
		if out == nil || out.Rcode != tc.rcode || !out.RecursionAvailable || out.Authoritative {
			t.Errorf("rcode %d: %v", tc.rcode, out)
		}
	}
	if calls != 0 {
		t.Fatal("invalid requests reached upstream")
	}

	req := request("PuBLIC.Example.")
	req.Msg.RecursionDesired = false
	req.Msg.CheckingDisabled = true
	req.Msg.SetEdns0(512, true)
	req.Msg.IsEdns0().Option = []dns.EDNS0{&dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: "123456789abcdef0"}}
	out, event := p.Handle(t.Context(), req)
	if out.Id != req.Msg.Id || out.Question[0] != req.Msg.Question[0] || out.Authoritative ||
		!out.RecursionAvailable || out.RecursionDesired || !out.CheckingDisabled || !out.IsEdns0().Do() ||
		len(out.IsEdns0().Option) != 1 || out.IsEdns0().Option[0].Option() != dns.EDNS0EDE {
		t.Fatalf("upstream reply flags, question, or EDNS: %v", out)
	}
	if event.Source != model.SourceUpstream || event.Route == nil || event.Route.Resolver != "relay-resolver" ||
		event.Client != "192.0.2.42" || event.View != "lan" || event.Transport != "udp" ||
		event.Type != "A" || event.Rcode != "NOERROR" || event.Millis <= 0 || len(event.Answers) != 1 ||
		event.Name != req.Msg.Question[0].Name || event.Listener != req.Listener ||
		!event.DO || !event.CD || !event.AD || len(event.EDE) != 1 || event.EDE[0] != dns.ExtendedErrorCodeOther {
		t.Fatalf("event: %+v", event)
	}
	before := len(log.Recent(0))
	req.Transport = "simulate"
	if out, event := p.Handle(t.Context(), req); out.Rcode != dns.RcodeSuccess || event.Source != model.SourceUpstream {
		t.Fatalf("simulate: %v %+v", out, event)
	}
	if calls != 2 || len(log.Recent(0)) != before {
		t.Fatal("simulation failed to resolve or was logged")
	}
	config.Classifier = view(model.ViewConfig{Name: "guest", Action: model.ViewDrop})
	p.SetComponents(config)
	if out, event := p.Handle(t.Context(), request("public.example.")); out != nil ||
		event.Source != model.SourceRefused || event.Rcode != "DROP" || log.Recent(1)[0].View != "guest" {
		t.Fatalf("drop: %v %+v", out, event)
	}
}

func TestPipelineRequestsDNSSECValidation(t *testing.T) {
	for _, tc := range []struct {
		name string
		cd   bool
		ad   bool
	}{
		{name: "plain query"},
		{name: "checking disabled", cd: true, ad: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := NewPipeline(Components{
				Classifier: view(model.ViewConfig{Name: "lan"}),
				Upstream: upstreamFake{resolve: func(_ context.Context, q *dns.Msg) (*dns.Msg, model.RouteInfo, error) {
					if q.AuthenticatedData != !tc.cd || q.CheckingDisabled != tc.cd || q.IsEdns0().Do() {
						t.Errorf("unexpected upstream flags: %v", q)
					}
					return new(dns.Msg).SetReply(q), model.RouteInfo{}, nil
				}},
			})
			req := request("public.example.")
			req.Msg.CheckingDisabled, req.Msg.AuthenticatedData = tc.cd, tc.ad
			if out, event := p.Handle(t.Context(), req); out.Rcode != dns.RcodeSuccess || event.Source != model.SourceUpstream {
				t.Fatalf("expected upstream reply, got %v %+v", out, event)
			}
		})
	}
}

func TestLocalNamesNeverForwarded(t *testing.T) {
	var calls int
	p := NewPipeline(Components{
		Classifier: view(model.ViewConfig{Name: "lan"}),
		Zones: zonesFunc(func(_ string, q dns.Question) model.AuthResult {
			if q.Name == "defined.internal." {
				return model.AuthResult{Handled: true, Answer: []dns.RR{address(q.Name, 60)}}
			}
			return model.AuthResult{}
		}),
		Upstream: upstreamFake{resolve: func(_ context.Context, q *dns.Msg) (*dns.Msg, model.RouteInfo, error) {
			calls++
			t.Errorf("private name forwarded: %s", q.Question[0].Name)
			return nil, model.RouteInfo{}, model.ErrNoEgress
		}},
	})
	for _, name := range []string{
		"printer", "foo.internal.", "x.LOCAL.", "x.home.arpa.", dns.Fqdn("name.\\108ocal"),
		"invalid.", "x.invalid.", "example.test.", "use-application-dns.net.",
		"1.0.0.127.in-addr.arpa.", "99.10.in-addr.arpa.", "2.31.172.in-addr.arpa.",
		"254.169.in-addr.arpa.", "168.192.in-addr.arpa.", "0.in-addr.arpa.",
		"2.0.192.in-addr.arpa.", "100.51.198.in-addr.arpa.", "113.0.203.in-addr.arpa.",
		"255.255.255.255.in-addr.arpa.", "a.64.100.in-addr.arpa.", "2.d.f.ip6.arpa.",
		"8.e.f.ip6.arpa.", "b.e.f.ip6.arpa.", "8.b.d.0.1.0.0.2.ip6.arpa.",
	} {
		out, event := p.Handle(t.Context(), request(name))
		if out.Rcode != dns.RcodeNameError || event.Source != model.SourceAuth {
			t.Errorf("%s: %v %+v", name, out, event)
		}
	}
	for _, ip := range []string{"::", "::1"} {
		name, _ := dns.ReverseAddr(ip)
		out, _ := p.Handle(t.Context(), request(name))
		if out.Rcode != dns.RcodeNameError {
			t.Errorf("%s: %v", ip, out)
		}
	}
	out, _ := p.Handle(t.Context(), request("defined.internal."))
	if out.Rcode != dns.RcodeSuccess || !out.Authoritative || len(out.Answer) != 1 {
		t.Fatalf("local zone override: %v", out)
	}
	for _, typ := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeTXT} {
		req := request("a.localhost.")
		req.Msg.Question[0].Qtype = typ
		out, _ := p.Handle(t.Context(), req)
		if out.Rcode != dns.RcodeSuccess || (len(out.Answer) == 0) != (typ == dns.TypeTXT) {
			t.Fatalf("localhost (%s): %v", dns.Type(typ), out)
		}
	}
	if calls != 0 {
		t.Fatalf("private upstream calls: %d", calls)
	}
}

func TestCNAMEChaseAndCloaking(t *testing.T) {
	c := cache.New(model.CacheConfig{}, nil)
	t.Cleanup(c.Close)
	var calls atomic.Int32
	var exceptions atomic.Bool
	config := Components{
		Classifier: view(model.ViewConfig{Name: "lan"}), Cache: c,
		Zones: zonesFunc(func(_ string, q dns.Question) model.AuthResult {
			if q.Name != "zone.internal." {
				return model.AuthResult{}
			}
			return model.AuthResult{Handled: true, Answer: []dns.RR{alias(q.Name, "public.example.")}, Chase: "public.example."}
		}),
		Filter: filterFake{match: func(q model.FilterRequest) model.FilterVerdict {
			switch q.Name {
			case "tracked.example.":
				return model.FilterVerdict{Action: model.FilterBlock, Rule: "tracker", List: "custom", Rcode: dns.RcodeNameError}
			case "rewrite.example.":
				return model.FilterVerdict{Action: model.FilterRewrite, Rule: "alias", RewriteCNAME: "public.example."}
			case "public.example.":
				if exceptions.Load() {
					return model.FilterVerdict{Action: model.FilterAllow}
				}
			}
			return model.FilterVerdict{}
		}},
		Upstream: upstreamFake{resolve: func(_ context.Context, q *dns.Msg) (*dns.Msg, model.RouteInfo, error) {
			calls.Add(1)
			m := new(dns.Msg).SetReply(q)
			m.AuthenticatedData = true
			name := q.Question[0].Name
			switch name {
			case "loop.example.":
				m.Answer = []dns.RR{alias(name, "other.example."), alias("other.example.", name)}
			default:
				m.Answer = []dns.RR{alias(name, "tracked.example."), address("tracked.example.", 60)}
			}
			return m, model.RouteInfo{Relay: "relay"}, nil
		}},
	}
	p := NewPipeline(config)
	public := request("public.example.")
	public.Msg.AuthenticatedData = true
	out, event := p.Handle(t.Context(), public)
	if out.Rcode != dns.RcodeNameError || len(out.Answer) != 0 || out.AuthenticatedData ||
		event.Source != model.SourceBlocked || event.Rule != "tracker" || event.List != "custom" || event.Route == nil {
		t.Fatalf("cloaking: %v %+v", out, event)
	}
	out, event = p.Handle(t.Context(), request("zone.internal."))
	if out.Rcode != dns.RcodeNameError || !out.Authoritative ||
		len(out.Answer) != 1 || event.Source != model.SourceBlocked || calls.Load() != 1 {
		t.Fatalf("authoritative chase: %v %+v, %d upstream calls", out, event, calls.Load())
	}
	exceptions.Store(true)
	out, event = p.Handle(t.Context(), public)
	if out.Rcode != dns.RcodeSuccess || !out.AuthenticatedData || event.Source != model.SourceCache {
		t.Fatalf("explicit allow: %v %+v", out, event)
	}
	rewrite := request("rewrite.example.")
	rewrite.Msg.AuthenticatedData = true
	out, event = p.Handle(t.Context(), rewrite)
	if out.Rcode != dns.RcodeSuccess || out.Authoritative || out.AuthenticatedData ||
		len(out.Answer) != 3 || event.Source != model.SourceRewrite || event.Rule != "alias" {
		t.Fatalf("rewritten chase: %v %+v", out, event)
	}
	exceptions.Store(false)
	config.Classifier = view(model.ViewConfig{Name: "guest", NoBlocking: true})
	p.SetComponents(config)
	out, event = p.Handle(t.Context(), request("public.example."))
	if out.Rcode != dns.RcodeSuccess || event.Source != model.SourceUpstream || calls.Load() != 2 {
		t.Fatalf("NoBlocking: %v %+v, %d upstream calls", out, event, calls.Load())
	}
	out, event = p.Handle(t.Context(), request("loop.example."))
	if out.Rcode != dns.RcodeServerFailure || event.Source != model.SourceFailed {
		t.Fatalf("upstream loop: %v %+v", out, event)
	}
	config.Classifier = view(model.ViewConfig{Name: "guest", NoUpstream: true})
	p.SetComponents(config)
	out, event = p.Handle(t.Context(), request("public.example."))
	if out.Rcode != dns.RcodeRefused || event.Source != model.SourceRefused || calls.Load() != 3 {
		t.Fatalf("NoUpstream: %v %+v, %d upstream calls", out, event, calls.Load())
	}
}

func TestKillSwitchAndTimeout(t *testing.T) {
	c := cache.New(model.CacheConfig{}, nil)
	t.Cleanup(c.Close)
	var down atomic.Bool
	p := NewPipeline(Components{
		Classifier: view(model.ViewConfig{Name: "lan"}), Cache: c,
		Zones: zonesFunc(func(_ string, q dns.Question) model.AuthResult {
			if q.Name == "office.internal." {
				return model.AuthResult{Handled: true, Answer: []dns.RR{address(q.Name, 60)}}
			}
			return model.AuthResult{}
		}),
		Upstream: upstreamFake{resolve: func(ctx context.Context, q *dns.Msg) (*dns.Msg, model.RouteInfo, error) {
			switch q.Question[0].Name {
			case "timeout.example.":
				<-ctx.Done()
				return nil, model.RouteInfo{}, ctx.Err()
			case "noroute.example.":
				return nil, model.RouteInfo{}, model.ErrNoRoute
			}
			if down.Load() {
				return nil, model.RouteInfo{}, errors.Join(errors.New("tunnel unavailable"), model.ErrNoEgress)
			}
			m := new(dns.Msg).SetReply(q)
			m.Answer = []dns.RR{address(q.Question[0].Name, 1)}
			return m, model.RouteInfo{Resolver: "resolver"}, nil
		}},
	})
	warm := request("warm.example.")
	warm.Msg.SetEdns0(1232, false)
	out, _ := p.Handle(t.Context(), warm)
	if out.Rcode != dns.RcodeSuccess {
		t.Fatalf("warmup: %v", out)
	}
	down.Store(true)
	timer := time.NewTimer(time.Second)
	defer timer.Stop()
	select {
	case <-t.Context().Done():
		t.Fatal("test context canceled")
	case <-timer.C:
	}
	for _, tc := range []struct {
		name   string
		source string
		rcode  int
		ede    uint16
	}{
		{"office.internal.", model.SourceAuth, dns.RcodeSuccess, 0},
		{"warm.example.", model.SourceStale, dns.RcodeSuccess, dns.ExtendedErrorCodeStaleAnswer},
		{"cold.example.", model.SourceFailed, dns.RcodeServerFailure, dns.ExtendedErrorCodeNoReachableAuthority},
		{"noroute.example.", model.SourceFailed, dns.RcodeServerFailure, dns.ExtendedErrorCodeNoReachableAuthority},
		{"timeout.example.", model.SourceFailed, dns.RcodeServerFailure, dns.ExtendedErrorCodeNetworkError},
	} {
		req := request(tc.name)
		req.Msg.SetEdns0(1232, false)
		ctx, cancel := context.WithTimeout(t.Context(), 80*time.Millisecond)
		start := time.Now()
		out, event := p.Handle(ctx, req)
		cancel()
		if out.Rcode != tc.rcode || event.Source != tc.source {
			t.Errorf("%s: %v %+v", tc.name, out, event)
		}
		if tc.ede != 0 {
			opts := out.IsEdns0().Option
			if len(opts) != 1 || opts[0].(*dns.EDNS0_EDE).InfoCode != tc.ede {
				t.Errorf("%s: EDNS options %+v", tc.name, opts)
			}
		}
		if tc.source == model.SourceStale && (time.Since(start) >= time.Millisecond ||
			out.Answer[0].Header().Ttl != 30 || event.Route != nil) {
			t.Errorf("stale answer took %v: %v %+v", time.Since(start), out, event)
		}
	}
}

// A rewrite to an internal name must be answered from local zones: forwarding
// it would leak the name.
func TestRewriteToInternalNameStaysLocal(t *testing.T) {
	const internal = "portal.int.corp.example."
	p := NewPipeline(Components{
		Classifier: view(model.ViewConfig{Name: "lan"}),
		Zones: zonesFunc(func(_ string, q dns.Question) model.AuthResult {
			if q.Name != internal {
				return model.AuthResult{}
			}
			return model.AuthResult{Handled: true, Answer: []dns.RR{address(internal, 60)}}
		}),
		Filter: filterFake{match: func(q model.FilterRequest) model.FilterVerdict {
			if q.Name == "public.example." {
				return model.FilterVerdict{Action: model.FilterRewrite, RewriteCNAME: internal}
			}
			return model.FilterVerdict{}
		}},
		Upstream: upstreamFake{resolve: func(_ context.Context, q *dns.Msg) (*dns.Msg, model.RouteInfo, error) {
			t.Errorf("forwarded %s", q.Question[0].Name)
			return nil, model.RouteInfo{}, model.ErrNoRoute
		}},
	})
	out, _ := p.Handle(t.Context(), request("public.example."))
	if out.Rcode != dns.RcodeSuccess || len(out.Answer) != 2 {
		t.Fatalf("answer = %v", out)
	}
}
