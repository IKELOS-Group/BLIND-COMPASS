package upstream

import (
	"strconv"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"blind-compass/internal/upstream/upstreamtest"
)

// sized answers "<n>.size.test." with a message of exactly n bytes.
func sized(network string, q *dns.Msg) *dns.Msg {
	label, rest, _ := strings.Cut(q.Question[0].Name, ".")
	n, err := strconv.Atoi(label)
	if err != nil || rest != "size.test." {
		return upstreamtest.StaticHandler(network, q)
	}
	r := new(dns.Msg).SetReply(q)
	for r.Len() < n {
		txt := &dns.TXT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeTXT, Class: dns.ClassINET}, Txt: []string{""}}
		r.Answer = append(r.Answer, txt)
		txt.Txt[0] = strings.Repeat("x", max(0, min(200, n-r.Len())))
	}
	return r
}

// The relay and resolver both drop or truncate a reply larger than the query,
// so queries are padded to the answers we want back.
func TestRelayedQueriesLeaveRoomForSignedAnswers(t *testing.T) {
	for name, es := range map[string]uint16{"classic": esXChaCha20, "post-quantum": esXWing} {
		t.Run(name, func(t *testing.T) {
			relay, resolver := startRelay(t, "alpha"), startResolver(t, "beta", es, sized)
			d := newDialer("t1", "mullvad")
			e := newEngine(t, d, Options{}, pairedFixture(config([]mockRelay{relay}, []mockResolver{resolver})))
			verify(t, e, d)
			for _, size := range []int{1232, 1400, 3500, 4000} {
				udp, tcp, oversize := resolver.UDP.Load(), resolver.TCP.Load(), relay.Oversize.Load()
				q := query(strconv.Itoa(size)+".size.test", dns.TypeTXT)
				q.SetEdns0(1232, true)
				out, _, err := e.Resolve(t.Context(), q)
				udp, tcp, oversize = resolver.UDP.Load()-udp, resolver.TCP.Load()-tcp, relay.Oversize.Load()-oversize
				t.Logf("%d bytes: %d UDP, %d TCP, %d dropped by the relay, err %v", size, udp, tcp, oversize, err)
				if err != nil || len(out.Answer) == 0 {
					t.Errorf("%d bytes: no answer: %v", size, err)
				}
				// Up to the advertised size, one datagram must do.
				if size <= 1232 && tcp != 0 {
					t.Errorf("%d bytes needed TCP", size)
				}
			}
		})
	}
}
