//go:build interop

package dnssec

// Live validation of real answers from public recursive resolvers. Never part
// of a normal run:
//
//	go test -tags interop -run Interop -v ./internal/dns/dnssec/
//
// It sends a few hundred queries from this host's own address, without a VPN,
// for public test names only. BC_DNSSEC_RESOLVER=ip:port replaces the default
// resolver; BC_DNSSEC_ALL=1 also runs against 1.1.1.1 and 8.8.8.8.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"maps"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func liveResolvers() []string {
	first := os.Getenv("BC_DNSSEC_RESOLVER")
	if first == "" {
		first = "9.9.9.9:53"
	}
	out := []string{first}
	if os.Getenv("BC_DNSSEC_ALL") != "" {
		for _, r := range []string{"1.1.1.1:53", "8.8.8.8:53"} {
			if !slices.Contains(out, r) {
				out = append(out, r)
			}
		}
	}
	return out
}

// liveFetch is test-only: DO=1 CD=1 over the host network, UDP then TCP.
func liveFetch(addr string) FetchFunc {
	return func(ctx context.Context, name string, qtype uint16) (*dns.Msg, error) {
		m := new(dns.Msg)
		m.SetQuestion(name, qtype)
		m.SetEdns0(1232, true)
		m.CheckingDisabled = true
		udp := &dns.Client{Net: "udp", Timeout: 1500 * time.Millisecond}
		var (
			r   *dns.Msg
			err error
		)
		for range 3 {
			if r, _, err = udp.ExchangeContext(ctx, m, addr); err == nil || ctx.Err() != nil {
				break
			}
		}
		if err == nil && r.Truncated {
			r, _, err = (&dns.Client{Net: "tcp", Timeout: 4 * time.Second}).ExchangeContext(ctx, m, addr)
		}
		if err == nil && r == nil {
			err = errors.New("no response")
		}
		return r, err
	}
}

// recorder notes every fetch and, if hold is set, delays each reply by it so
// that overlapping lookups can be told from sequential ones.
type recorder struct {
	next FetchFunc
	hold time.Duration
	mu   sync.Mutex
	keys []string
	// lastIssued and firstReturned bound a parallel round.
	lastIssued, firstReturned time.Time
	// lapses, when set, records when each reply's shortest TTL runs out.
	lapses map[string]time.Time
}

func (r *recorder) fetch(ctx context.Context, name string, qtype uint16) (*dns.Msg, error) {
	key := name + " " + dns.TypeToString[qtype]
	r.mu.Lock()
	r.keys = append(r.keys, key)
	r.lastIssued = time.Now()
	r.mu.Unlock()
	m, err := r.next(ctx, name, qtype)
	time.Sleep(r.hold)
	r.mu.Lock()
	if r.firstReturned.IsZero() {
		r.firstReturned = time.Now()
	}
	if r.lapses != nil && err == nil {
		ttl := uint32(1<<31 - 1)
		for _, rr := range slices.Concat(m.Answer, m.Ns) {
			ttl = min(ttl, rr.Header().Ttl)
		}
		r.lapses[key] = time.Now().Add(time.Duration(ttl) * time.Second)
	}
	r.mu.Unlock()
	return m, err
}

type liveCase struct {
	name  string
	qtype uint16
	// random prefixes a label that does not exist.
	random bool
	want   Status
	// code, when set, is the required extended error.
	code uint16
}

var liveCases = []liveCase{
	{name: "internetsociety.org.", want: Secure},
	{name: "ietf.org.", want: Secure},
	{name: "cloudflare.com.", want: Secure},
	{name: "nic.cz.", want: Secure},
	{name: "sigok.ippacket.stream.", want: Secure},
	{name: "isc.org.", qtype: dns.TypeAAAA, want: Secure},
	{name: "rsasha256.dnssec.works.", want: Secure},
	{name: "ecdsap256sha256.dnssec.works.", want: Secure},
	{name: "ecdsap384sha384.dnssec.works.", want: Secure},
	{name: ".", qtype: dns.TypeDNSKEY, want: Secure},
	{name: "com.", qtype: dns.TypeDNSKEY, want: Secure},
	{name: "com.", qtype: dns.TypeDS, want: Secure},
	{name: "org.", qtype: dns.TypeDNSKEY, want: Secure},
	{name: "org.", qtype: dns.TypeDS, want: Secure},

	{name: "ietf.org.", random: true, want: Secure},
	{name: "cloudflare.com.", random: true, want: Secure},
	{name: "nic.cz.", random: true, want: Secure},
	// RFC 5155 section 9.2: an opt-out span over the next closer name proves
	// no more than "possibly an unsigned delegation", so no AD.
	{name: "com.", random: true, want: Insecure},
	{name: ".", random: true, want: Secure},
	{name: "ietf.org.", qtype: dns.TypeSRV, want: Secure},
	{name: "cloudflare.com.", qtype: dns.TypeSRV, want: Secure},

	{name: "google.com.", want: Insecure},
	{name: "github.com.", want: Insecure},
	{name: "amazon.com.", want: Insecure},
	{name: "ed448.extended-dns-errors.com.", want: Insecure},

	{name: "dnssec-failed.org.", want: Bogus},
	{name: "sigfail.ippacket.stream.", want: Bogus},
	{name: "sigfail.verteiltesysteme.net.", want: Bogus},
	{name: "fail01.dnssec.works.", want: Bogus},
	{name: "rrsig-exp-all.extended-dns-errors.com.", want: Bogus, code: dns.ExtendedErrorCodeSignatureExpired},
	{name: "bad-nsec3-rrsig.extended-dns-errors.com.", random: true, want: Bogus},
}

func (c liveCase) question() dns.Question {
	name := c.name
	if c.random {
		b := make([]byte, 8)
		rand.Read(b)
		name = "nx-" + hex.EncodeToString(b) + "." + strings.TrimPrefix(name, ".")
	}
	qtype := c.qtype
	if qtype == 0 {
		qtype = dns.TypeA
	}
	return dns.Question{Name: name, Qtype: qtype, Qclass: dns.ClassINET}
}

// answerFor asks the resolver the client's question, as the pipeline would.
func answerFor(t *testing.T, fetch FetchFunc, q dns.Question) *dns.Msg {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	m, err := fetch(ctx, q.Name, q.Qtype)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func liveValidate(t *testing.T, v *Validator, rec *recorder, q dns.Question, m *dns.Msg) (Result, time.Duration) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	start := time.Now()
	got := v.Validate(ctx, q, m, rec.fetch)
	return got, time.Since(start)
}

func TestInteropTable(t *testing.T) {
	for _, addr := range liveResolvers() {
		t.Run(addr, func(t *testing.T) {
			v, fetch := New(Options{}), liveFetch(addr)
			lapses := map[string]time.Time{}
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			rec := &recorder{next: fetch, lapses: lapses}
			start := time.Now()
			if err := v.Prewarm(ctx, []string{"com", "org", "net", "cz"}, rec.fetch); err != nil {
				t.Fatal("prewarm: ", err)
			}
			t.Logf("prewarm: %d fetches, %v", len(rec.keys), time.Since(start).Round(time.Millisecond))

			type asked struct {
				q dns.Question
				m *dns.Msg
			}
			var replies []asked
			t.Logf("%-58s %-6s %-9s %4s %7s %8s  %s", "name", "type", "verdict", "EDE", "fetches", "time", "rcode / reason")
			for _, c := range liveCases {
				q := c.question()
				m := answerFor(t, fetch, q)
				replies = append(replies, asked{q, m})
				rec := &recorder{next: fetch, lapses: lapses}
				got, took := liveValidate(t, v, rec, q, m)
				code := "-"
				if got.Status == Bogus {
					code = strconv.Itoa(int(got.EDE))
				}
				t.Logf("%-58s %-6s %-9v %4s %7d %8v  %s %s", q.Name, dns.TypeToString[q.Qtype], got.Status, code,
					len(rec.keys), took.Round(100*time.Microsecond), dns.RcodeToString[m.Rcode], got.Reason)
				if got.Status != c.want || (c.code != 0 && got.EDE != c.code) || got.Transient {
					t.Errorf("%s %s: got %v %d (%s), want %v %d\n%s", q.Name, dns.TypeToString[q.Qtype], got.Status, got.EDE, got.Reason, c.want, c.code, m)
				}
				// Clamping a real secure answer must not lose any of its data.
				if got.Status == Secure {
					data := func(rrs []dns.RR) (n int) {
						for _, rr := range rrs {
							if rr.Header().Rrtype != dns.TypeRRSIG {
								n++
							}
						}
						return n
					}
					if out := v.Clamp(m, got); out == nil || data(out.Answer) != data(m.Answer) || (len(m.Answer) == 0 && len(out.Ns) == 0) {
						t.Errorf("%s: clamp lost records:\n%s\nfrom\n%s", q.Name, out, m)
					}
				}
			}

			// Warm pass over the same replies. A fact may be fetched again only
			// if the resolver's own TTL for it has run out. Failures are not
			// cached, so bogus cases are not counted.
			total, lapsed := 0, 0
			for i, c := range liveCases {
				known := maps.Clone(lapses)
				rec := &recorder{next: fetch, lapses: lapses}
				began := time.Now()
				got, _ := liveValidate(t, v, rec, replies[i].q, replies[i].m)
				if got.Status != c.want {
					t.Errorf("warm %s: %v (%s)", replies[i].q.Name, got.Status, got.Reason)
				}
				if c.want == Bogus {
					continue
				}
				for _, key := range rec.keys {
					total++
					if until, ok := known[key]; ok && !began.Before(until.Add(-time.Second)) {
						lapsed++
						t.Logf("warm %s: %s re-fetched, its TTL had run out", replies[i].q.Name, key)
					} else {
						t.Errorf("warm %s %s fetched %s again, TTL good until %v", replies[i].q.Name, dns.TypeToString[replies[i].q.Qtype], key, until)
					}
				}
			}
			t.Logf("warm pass: %d fetches for secure and insecure cases, %d of them after a TTL lapse", total, lapsed)
		})
	}
}

// A cold validation takes one parallel round, and a second name under the same
// TLD needs nothing from the root or the TLD.
func TestInteropRounds(t *testing.T) {
	for _, addr := range liveResolvers() {
		t.Run(addr, func(t *testing.T) {
			v, fetch := New(Options{}), liveFetch(addr)
			for i, step := range []struct {
				name    string
				fetches int
			}{{"internetsociety.org.", 5}, {"ietf.org.", 2}} {
				q := liveCase{name: step.name}.question()
				m := answerFor(t, fetch, q)
				rec := &recorder{next: fetch, hold: 100 * time.Millisecond}
				start := time.Now()
				got := v.Validate(t.Context(), q, m, rec.fetch)
				overlapped := rec.lastIssued.Before(rec.firstReturned)
				t.Logf("%s: %v, %d fetches %v, one round %v, %v (100ms of it added)",
					q.Name, got.Status, len(rec.keys), rec.keys, overlapped, time.Since(start).Round(time.Millisecond))
				if got.Status != Secure || len(rec.keys) != step.fetches || !overlapped {
					t.Errorf("%s: %v (%s), %d fetches, want %d in one round", q.Name, got.Status, got.Reason, len(rec.keys), step.fetches)
				}
				if i > 0 && slices.ContainsFunc(rec.keys, func(k string) bool { return strings.HasPrefix(k, ". ") || strings.HasPrefix(k, "org. ") }) {
					t.Errorf("%s fetched from the root or TLD again: %v", q.Name, rec.keys)
				}
			}
		})
	}
}
