package dnsserver

import (
	"context"
	"testing"

	"github.com/miekg/dns"

	"blind-compass/internal/dns/dnssec"
	"blind-compass/internal/model"
)

// A traced lookup is judged as a client's would be, and says what the retry did.
func TestCheckTracedReportsTheRetry(t *testing.T) {
	refuse := func(m *dns.Msg) (*dns.Msg, error) {
		if m.Question[0].Qtype == dns.TypeA {
			m.Rcode, m.Answer, m.Ns = dns.RcodeServerFailure, nil, nil
		}
		return m, nil
	}
	for name, tc := range map[string]struct {
		first, second func(*dns.Msg) (*dns.Msg, error)
		single        bool
		verdict       string
		retry         *model.TraceRetry // nil: none expected
	}{
		"honest": {verdict: model.VerdictSecure},
		"bogus, then secure": {first: forge, verdict: model.VerdictSecure,
			retry: &model.TraceRetry{FirstVerdict: model.VerdictBogus, Route: &model.RouteInfo{Resolver: routeB}, Verdict: model.VerdictSecure}},
		"bogus twice": {first: forge, second: forge, verdict: model.VerdictBogus,
			retry: &model.TraceRetry{FirstVerdict: model.VerdictBogus, Route: &model.RouteInfo{Resolver: routeB}, Verdict: model.VerdictBogus}},
		"bogus, no other route": {first: forge, single: true, verdict: model.VerdictBogus,
			retry: &model.TraceRetry{FirstVerdict: model.VerdictBogus}},
		"refused, then secure": {first: refuse, verdict: model.VerdictSecure,
			retry: &model.TraceRetry{Route: &model.RouteInfo{Resolver: routeB}, Verdict: model.VerdictSecure}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, model.CacheConfig{})
			anchor, err := model.ParseTrustAnchor(f.up.tree.Anchor())
			if err != nil {
				t.Fatal(err)
			}
			v := dnssec.New(dnssec.Options{TrustAnchors: []*dns.DS{anchor}})
			f.up.single = tc.single
			f.up.set(routeA, tc.first)
			f.up.set(routeB, tc.second)
			q := new(dns.Msg).SetQuestion("long.signed.", dns.TypeA)
			q.CheckingDisabled = true
			q.SetEdns0(1232, true)
			msg, via, err := f.up.Resolve(context.Background(), q)
			if err != nil {
				t.Fatal(err)
			}
			result, out, used, retry, chain := CheckTraced(t.Context(), v, f.up, f.up.ResolveExcluding, q, msg, via)
			if result.Verdict != tc.verdict || (out == nil) != (tc.verdict == model.VerdictBogus) {
				t.Fatalf("verdict %q, answer %v", result.Verdict, out)
			}
			// The account is the one behind the final verdict.
			if chain == nil || (chain.End == nil) != (tc.verdict == model.VerdictSecure) ||
				len(chain.Links) == 0 || chain.Links[0].Zone != "." || chain.Links[0].Algorithm != "ECDSAP256SHA256" {
				t.Errorf("chain %+v", chain)
			}
			if len(f.up.reported) != 0 {
				t.Errorf("a trace must not count against a route: %v", f.up.reported)
			}
			if tc.retry == nil {
				if retry != nil {
					t.Fatalf("retry %+v", retry)
				}
				return
			}
			if retry == nil || retry.First.Resolver != routeA || retry.Reason == "" ||
				retry.FirstVerdict != tc.retry.FirstVerdict || retry.Verdict != tc.retry.Verdict ||
				(retry.Route == nil) != (tc.retry.Route == nil) || (retry.Route == nil) != (retry.Error != "") {
				t.Fatalf("retry %+v", retry)
			}
			if tc.verdict == model.VerdictSecure && used.Resolver != routeB {
				t.Fatalf("answered by %+v", used)
			}
		})
	}
}
