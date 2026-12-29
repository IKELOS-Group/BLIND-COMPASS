package dnssec

import (
	"testing"

	"github.com/miekg/dns"
)

// With a zone's keys cached, its signature settles any name in it: a name not
// seen before costs no upstream query.
func TestNewNamesInAWarmSignedZoneNeedNoFetch(t *testing.T) {
	for denial, c := range map[string]treeConfig{"NSEC": {}, "NSEC3": {zoneNSEC3: &nsec3Config{}}} {
		t.Run(denial, func(t *testing.T) {
			tr := newTree(t, c)
			tr.zones["zone.test."].add("second.zone.test. 300 IN A 192.0.2.77")
			v := New(tr.options())
			srv := tr.server()
			if got := validate(t, v, tr, srv, "www.zone.test."); got.Status != Secure {
				t.Fatal(got.Reason)
			}
			warm := srv.count()
			for _, name := range []string{"second.zone.test.", "nope.zone.test.", "deep.er.nope.zone.test.", "x.wild.zone.test."} {
				if got := validate(t, v, tr, srv, name); got.Status != Secure || srv.count() != warm {
					t.Errorf("%s: %v %q, %d extra fetches %v", name, got.Status, got.Reason, srv.count()-warm, srv.calls)
				}
				warm = srv.count()
			}
		})
	}
}

// A parent's wildcard or delegation records, replayed for a name below the cut,
// carry good signatures from a secure ancestor and must still be refused.
func TestParentRecordsDoNotReachBelowADelegation(t *testing.T) {
	for denial, c := range map[string]treeConfig{"NSEC": {}, "NSEC3": {tldNSEC3: &nsec3Config{}}} {
		t.Run(denial, func(t *testing.T) {
			tr := newTree(t, c)
			parent := tr.zones["test."]
			parent.add("*.test. 300 IN A 203.0.113.66")
			forged := map[string]*dns.Msg{}
			// The wildcard expansion, offered with every record the parent has
			// around the cut.
			wild := tr.query("www.zone.test.", dns.TypeA)
			wild.Answer = parent.signedSet(parent.data["*.test."][dns.TypeA], "*.test.")
			for _, rr := range wild.Answer {
				rr.Header().Name = "www.zone.test."
			}
			wild.Ns = nil
			parent.prove(wild, "zone.test.", "zona.test.", "zonf.test.", "www.zone.test.")
			forged["wildcard"] = wild
			// The parent's denial at the cut, offered for a name inside the child.
			for _, rcode := range []int{dns.RcodeSuccess, dns.RcodeNameError} {
				m := tr.query("www.zone.test.", dns.TypeA)
				m.Rcode, m.Answer, m.Ns = rcode, nil, nil
				parent.soa(m)
				parent.prove(m, "zone.test.", "*.test.", "www.zone.test.", "*.zone.test.")
				forged["denial "+dns.RcodeToString[rcode]] = m
			}
			for name, m := range forged {
				v, srv := New(tr.options()), tr.server()
				if got := v.Validate(t.Context(), m.Question[0], m, srv.fetch); got.Status != Bogus {
					t.Errorf("%s: %v", name, got.Status)
				} else {
					t.Log(name, got.Reason)
				}
			}
		})
	}
}
