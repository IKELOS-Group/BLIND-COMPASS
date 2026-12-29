package dnsserver

import (
	"slices"
	"testing"
	"time"

	"github.com/miekg/dns"

	"blind-compass/internal/model"
)

// unknownKey forges the address, attributes the signature to a key the zone
// does not have, and refuses to give out the keys.
func unknownKey(m *dns.Msg) (*dns.Msg, error) {
	switch m.Question[0].Qtype {
	case dns.TypeDNSKEY:
		m.Rcode, m.Answer, m.Ns = dns.RcodeRefused, nil, nil
	case dns.TypeA:
		for _, r := range m.Answer {
			switch r := r.(type) {
			case *dns.A:
				r.A = []byte{203, 0, 113, 99}
			case *dns.RRSIG:
				r.KeyTag++
			}
		}
	}
	return m, nil
}

func TestUnknownKeyWithRefusedKeysIsReported(t *testing.T) {
	f := newFixture(t, model.CacheConfig{})
	f.ask(t, "www.signed.", dns.TypeA, flags{})
	f.up.set(routeA, unknownKey)
	out, event := f.ask(t, "long.signed.", dns.TypeA, flags{ad: true})
	if addresses(out) != "192.0.2.11" || event.Route.Resolver != routeB {
		t.Fatalf("%v via %+v", out, event.Route)
	}
	if !slices.Equal(f.up.reported, []string{routeA}) {
		t.Fatalf("reported %v", f.up.reported)
	}
}

func TestUnknownKeyWithRefusedKeysIsBogus(t *testing.T) {
	f := newFixture(t, model.CacheConfig{DisableOptimistic: true})
	f.ask(t, "www.signed.", dns.TypeA, flags{})
	time.Sleep(1100 * time.Millisecond)
	f.up.set(routeA, unknownKey)
	f.up.set(routeB, unknownKey)
	for _, name := range []string{"www.signed.", "long.signed."} {
		out, event := f.ask(t, name, dns.TypeA, flags{ad: true})
		codes := model.EDECodes(out)
		if out.Rcode != dns.RcodeServerFailure || addresses(out) != "" || event.Source == model.SourceStale ||
			len(codes) != 1 || codes[0] != dns.ExtendedErrorCodeDNSKEYMissing || event.Verdict != model.VerdictBogus {
			t.Errorf("%s: %v codes %v event %+v", name, out, codes, event)
		}
	}
}
