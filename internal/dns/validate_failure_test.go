package dnsserver

import (
	"slices"
	"testing"
	"time"

	"github.com/miekg/dns"

	"blind-compass/internal/model"
)

// validatingResolver behaves like a resolver that checks DNSSEC itself: with CD
// clear it answers SERVFAIL for bogus data instead of handing it over.
func validatingResolver(m *dns.Msg) (*dns.Msg, error) {
	if m.Question[0].Qtype != dns.TypeA {
		return m, nil
	}
	if !m.CheckingDisabled {
		return new(dns.Msg).SetRcode(m, dns.RcodeServerFailure), nil
	}
	return forge(m)
}

func TestValidatingUpstreamCannotHideABogusAnswer(t *testing.T) {
	f := newFixture(t, model.CacheConfig{DisableOptimistic: true})
	f.ask(t, "www.signed.", dns.TypeA, flags{})
	time.Sleep(1100 * time.Millisecond)
	f.up.set(routeA, validatingResolver)
	f.up.set(routeB, validatingResolver)
	out, event := f.ask(t, "www.signed.", dns.TypeA, flags{})
	if out.Rcode != dns.RcodeServerFailure || event.Verdict != model.VerdictBogus {
		t.Fatalf("stale data stood in for a bogus answer: %v %+v", out, event)
	}
	for _, call := range f.up.seen() {
		if !call.cd || !call.do {
			t.Fatalf("upstream flags: %+v", call)
		}
	}
}

func TestNegativeTrustAnchorWorksWithAValidatingUpstream(t *testing.T) {
	f := newFixture(t, model.CacheConfig{}, "signed")
	f.up.set(routeA, validatingResolver)
	out, event := f.ask(t, "long.signed.", dns.TypeA, flags{})
	if out.Rcode != dns.RcodeSuccess || event.Verdict != model.VerdictInsecure {
		t.Fatalf("%v %+v", out, event)
	}
}

func failWith(rcode int) func(*dns.Msg) (*dns.Msg, error) {
	return func(m *dns.Msg) (*dns.Msg, error) {
		m.Rcode, m.Answer, m.Ns = rcode, nil, nil
		return m, nil
	}
}

func TestUpstreamFailureIsRetriedOnADisjointRoute(t *testing.T) {
	for _, rcode := range []int{dns.RcodeServerFailure, dns.RcodeRefused} {
		t.Run(dns.RcodeToString[rcode], func(t *testing.T) {
			f := newFixture(t, model.CacheConfig{})
			f.up.set(routeA, failWith(rcode))
			out, event := f.ask(t, "long.signed.", dns.TypeA, flags{ad: true})
			if addresses(out) != "192.0.2.11" || !out.AuthenticatedData || event.Route.Resolver != routeB {
				t.Fatalf("%v %+v", out, event)
			}
			if len(f.up.reported) != 0 {
				t.Fatalf("reported %v", f.up.reported)
			}
			// When both fail, the first reply is what the client gets.
			f.up.set(routeB, failWith(rcode))
			out, _ = f.ask(t, "other.signed.", dns.TypeA, flags{})
			if out.Rcode != rcode {
				t.Fatal(out)
			}
		})
	}
}

func TestCheckOfAResponseWithoutAQuestion(t *testing.T) {
	f := newFixture(t, model.CacheConfig{})
	msg := &dns.Msg{MsgHdr: dns.MsgHdr{Response: true}}
	result, out, _, _, _ := CheckTraced(t.Context(), f.components.Load().Validator, f.up, f.up.ResolveExcluding, msg, msg, model.RouteInfo{Resolver: routeA})
	if result.Verdict != model.VerdictBogus || out != nil {
		t.Fatalf("%+v %v", result, out)
	}
	if calls := f.up.seen(); !slices.Equal(calls, nil) {
		t.Fatal(calls)
	}
}

func TestSingleLabelLookupsLeaveOnlyWhenNeeded(t *testing.T) {
	for _, validating := range []bool{true, false} {
		f := newFixture(t, model.CacheConfig{})
		if !validating {
			c := *f.components.Load()
			c.Validator = nil
			f.SetComponents(c)
		}
		for _, tc := range []struct {
			name  string
			qtype uint16
			flags flags
			sent  bool
		}{
			{"com.", dns.TypeDS, flags{}, true},
			{"com.", dns.TypeDNSKEY, flags{}, true},
			{"com.", dns.TypeNS, flags{}, false},
			{"com.", dns.TypeSOA, flags{ad: true}, false},
			{"com.", dns.TypeNS, flags{do: true}, true},
			{"com.", dns.TypeSOA, flags{cd: true}, true},
			{"com.", dns.TypeA, flags{do: true, cd: true}, false},
			{"test.", dns.TypeDS, flags{do: true}, false},
		} {
			_, event := f.ask(t, tc.name, tc.qtype, tc.flags)
			if local := event.Source == model.SourceAuth; local == tc.sent {
				t.Errorf("validating %v, %s %s %+v: source %s", validating, tc.name, dns.TypeToString[tc.qtype], tc.flags, event.Source)
			}
			question := dns.Question{Name: tc.name, Qtype: tc.qtype, Qclass: dns.ClassINET}
			if got := IsLocalName(question, tc.flags.do, tc.flags.cd, nil); got == tc.sent {
				t.Errorf("IsLocalName(%s %s %+v) = %v", tc.name, dns.TypeToString[tc.qtype], tc.flags, got)
			}
		}
	}
}
