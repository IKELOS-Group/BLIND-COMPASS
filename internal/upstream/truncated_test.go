package upstream

import (
	"strings"
	"testing"

	"github.com/miekg/dns"

	"blind-compass/internal/upstream/upstreamtest"
)

// largeHandler answers big.example with more than a padded UDP query holds.
func largeHandler(change func(network string, m *dns.Msg)) upstreamtest.Handler {
	return func(network string, q *dns.Msg) *dns.Msg {
		m := upstreamtest.StaticHandler(network, q)
		if q.Question[0].Name != "big.example." {
			return m
		}
		m.Answer = nil
		for range 8 {
			m.Answer = append(m.Answer, &dns.TXT{
				Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET, Ttl: 60},
				Txt: []string{strings.Repeat("x", 250)},
			})
		}
		if change != nil {
			change(network, m)
		}
		return m
	}
}

func TestTruncatedReplyWithZeroedIDIsRetriedOverTCP(t *testing.T) {
	resolver := startResolver(t, "alpha", 2, largeHandler(nil))
	resolver.SetFaults(upstreamtest.Faults{ZeroTruncatedID: true})
	d := newDialer("t1", "vpnop")
	e := newEngine(t, d, Options{}, pairedFixture(config([]mockRelay{startRelay(t, "relay")}, []mockResolver{resolver})))
	verify(t, e, d)
	reply, _ := resolve(t, e, query("big.example", dns.TypeTXT))
	if len(reply.Answer) != 8 || resolver.TCP.Load() == 0 {
		t.Fatalf("%d records, %d TCP queries", len(reply.Answer), resolver.TCP.Load())
	}
}

func TestWrongIDIsStillAnError(t *testing.T) {
	for name, change := range map[string]func(string, *dns.Msg){
		"a reply that is not truncated": func(network string, m *dns.Msg) {
			if network == "udp" {
				m.Id, m.Answer = m.Id+1, m.Answer[:1]
			}
		},
		"the TCP reply": func(network string, m *dns.Msg) {
			if network == "tcp" {
				m.Id++
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			resolver := startResolver(t, "alpha", 2, largeHandler(change))
			d := newDialer("t1", "vpnop")
			e := newEngine(t, d, Options{}, pairedFixture(config([]mockRelay{startRelay(t, "relay")}, []mockResolver{resolver})))
			verify(t, e, d)
			_, _, err := e.Resolve(t.Context(), query("big.example", dns.TypeTXT))
			if err == nil || !strings.Contains(err.Error(), "response ID mismatch") {
				t.Fatalf("error = %v", err)
			}
		})
	}
}
