package dnssec

import (
	"strings"
	"testing"

	"github.com/miekg/dns"
)

func TestValidateExplainedNamesTheChain(t *testing.T) {
	for _, denial := range []string{"NSEC3", "NSEC"} {
		t.Run(denial, func(t *testing.T) {
			cfg := treeConfig{}
			if denial == "NSEC3" {
				cfg.tldNSEC3 = &nsec3Config{}
			}
			tr := newTree(t, cfg)
			v := New(tr.options())
			explain := func(name string, hook func(string, uint16, *dns.Msg), tamper func(*dns.Msg)) (Result, *Chain) {
				srv := tr.server()
				srv.hook = hook
				m := tr.query(name, dns.TypeA)
				if tamper != nil {
					tamper(m)
				}
				return v.ValidateExplained(t.Context(), m.Question[0], m, srv.fetch)
			}
			zones := func(c *Chain) (names []string) {
				for _, l := range c.Links {
					if l.KeyTag != tr.zones[l.Zone].key.KeyTag() || l.Algorithm != dns.ECDSAP256SHA256 {
						t.Errorf("link %+v", l)
					}
					names = append(names, l.Zone)
				}
				return names
			}
			// Cold, then from the cache: the same account both times.
			for range 2 {
				got, c := explain("www.zone.test.", nil, nil)
				if got.Status != Secure || c.End != nil || strings.Join(zones(c), " ") != ". test. zone.test." {
					t.Fatalf("secure: %v %+v", got.Status, c)
				}
				if len(c.Signatures) != 1 || c.Signatures[0].Name != "www.zone.test." || c.Signatures[0].Signer != "zone.test." ||
					c.Signatures[0].Type != dns.TypeA || c.Signatures[0].KeyTag == 0 {
					t.Fatalf("signatures: %+v", c.Signatures)
				}
				got, c = explain("www.plain.test.", nil, nil)
				want := End{Zone: "plain.test.", Step: StepDS, Reason: "no DS for plain.test., proven by " + denial}
				if got.Status != Insecure || c.End == nil || *c.End != want || strings.Join(zones(c), " ") != ". test." {
					t.Fatalf("insecure: %v %+v %+v", got.Status, c.End, c)
				}
			}
			got, c := explain("www.zone.test.", nil, func(m *dns.Msg) { m.Answer[0].(*dns.A).A[15]++ })
			if got.Status != Bogus || c.End == nil || c.End.Zone != "zone.test." || c.End.Step != StepSignature || c.End.Reason != got.Reason {
				t.Fatalf("forged answer: %v %+v", got, c.End)
			}
			// A fresh validator, so that the damaged keys are actually fetched.
			v = New(tr.options())
			got, c = explain("www.zone.test.", func(name string, qtype uint16, m *dns.Msg) {
				if name == "zone.test." && qtype == dns.TypeDNSKEY {
					m.Answer = nil
				}
			}, nil)
			if got.Status != Bogus || c.End == nil || c.End.Zone != "zone.test." || c.End.Step != StepDNSKEY {
				t.Fatalf("missing keys: %v %+v", got, c.End)
			}
		})
	}
	t.Run("negative trust anchor", func(t *testing.T) {
		tr := newTree(t, treeConfig{})
		o := tr.options()
		o.NegativeTrustAnchors = []string{"zone.test"}
		m := tr.query("www.zone.test.", dns.TypeA)
		got, c := New(o).ValidateExplained(t.Context(), m.Question[0], m, tr.server().fetch)
		if got.Status != Insecure || c.End == nil || !strings.Contains(c.End.Reason, "negative trust anchor") {
			t.Fatalf("%v %+v", got.Status, c.End)
		}
	})
}
