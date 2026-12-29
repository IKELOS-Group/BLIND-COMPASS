package dnsserver

import (
	"slices"
	"testing"

	"github.com/miekg/dns"

	"blind-compass/internal/dns/dnssec"
	"blind-compass/internal/model"
)

// The daemon's HTTP clients ask with a bare query. The signatures needed to
// judge the answer still have to be requested, and then kept from the caller.
func TestSelfResolverResolvesASignedName(t *testing.T) {
	f := newFixture(t, model.CacheConfig{})
	self := SelfResolver{Upstream: f.up, Validator: func() *dnssec.Validator { return f.components.Load().Validator }}
	q := new(dns.Msg).SetQuestion("long.signed.", dns.TypeA)
	out, _, err := self.Resolve(t.Context(), q)
	if err != nil {
		t.Fatal(err)
	}
	if out.Rcode != dns.RcodeSuccess || addresses(out) != "192.0.2.11" {
		t.Fatalf("signed name refused: %v", out)
	}
	if len(out.Answer) != 1 || out.IsEdns0() != nil || out.AuthenticatedData || out.CheckingDisabled {
		t.Errorf("reply carries what was not asked for: %v", out)
	}
	if first := f.up.seen()[0]; !first.do || !first.cd {
		t.Errorf("asked upstream with %+v", first)
	}
	if q.IsEdns0() != nil || q.CheckingDisabled {
		t.Errorf("the caller's query was changed: %v", q)
	}
}

// A forged answer to the daemon's own lookup is reported like a client's.
func TestSelfResolverReportsAForgingRoute(t *testing.T) {
	f := newFixture(t, model.CacheConfig{})
	f.up.set(routeA, forge)
	self := SelfResolver{Upstream: f.up, Validator: func() *dnssec.Validator { return f.components.Load().Validator }}
	out, _, err := self.Resolve(t.Context(), new(dns.Msg).SetQuestion("long.signed.", dns.TypeA))
	if err != nil || addresses(out) != "192.0.2.11" || !slices.Equal(f.up.reported, []string{routeA}) {
		t.Fatalf("%v, %v, reported %v", out, err, f.up.reported)
	}
}
