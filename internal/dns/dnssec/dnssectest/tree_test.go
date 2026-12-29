package dnssectest_test

import (
	"context"
	"testing"

	"github.com/miekg/dns"

	"blind-compass/internal/dns/dnssec"
	"blind-compass/internal/dns/dnssec/dnssectest"
	"blind-compass/internal/model"
)

// The helper is only useful if the validator agrees with it.
func TestTreeValidates(t *testing.T) {
	tree := dnssectest.New()
	tree.Add("www.signed. 300 IN A 192.0.2.10", "zzz.signed. 300 IN A 192.0.2.11")
	anchor, err := model.ParseTrustAnchor(tree.Anchor())
	if err != nil {
		t.Fatal(err)
	}
	v := dnssec.New(dnssec.Options{TrustAnchors: []*dns.DS{anchor}})
	unsigned := func(_ string, q *dns.Msg) *dns.Msg {
		m := new(dns.Msg).SetReply(q)
		rr, _ := dns.NewRR(q.Question[0].Name + " 300 IN A 192.0.2.1")
		m.Answer = []dns.RR{rr}
		return m
	}
	handler := tree.Handler(unsigned)
	ask := func(name string, qtype uint16) *dns.Msg {
		q := new(dns.Msg).SetQuestion(name, qtype)
		q.SetEdns0(1232, true)
		return handler("udp", q)
	}
	fetch := func(_ context.Context, name string, qtype uint16) (*dns.Msg, error) { return ask(name, qtype), nil }
	for _, c := range []struct {
		name  string
		qtype uint16
		want  dnssec.Status
	}{
		{"www.signed.", dns.TypeA, dnssec.Secure},
		{"www.signed.", dns.TypeAAAA, dnssec.Secure},
		{"absent.signed.", dns.TypeA, dnssec.Secure},
		{"signed.", dns.TypeDS, dnssec.Secure},
		{".", dns.TypeDNSKEY, dnssec.Secure},
		{"com.", dns.TypeDS, dnssec.Secure},
		{"example.org.", dns.TypeA, dnssec.Insecure},
		{"a.b.example.com.", dns.TypeA, dnssec.Insecure},
	} {
		m := ask(c.name, c.qtype)
		if got := v.Validate(t.Context(), m.Question[0], m, fetch); got.Status != c.want {
			t.Errorf("%s %s: %v (%s), want %v", c.name, dns.TypeToString[c.qtype], got.Status, got.Reason, c.want)
		}
	}
}
