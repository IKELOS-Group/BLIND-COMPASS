//go:build interop

package upstream

// Live interoperability against a handful of public relay and resolver pairs
// from the embedded lists. Never part of a normal run:
//
//	go test -tags interop -run Interop -v ./internal/upstream
//
// It sends a few dozen packets from this host's own address, with generic names
// only. BC_INTEROP_PAIRS="relay|resolver,..." chooses other pairs.

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"blind-compass/internal/model"
)

const maxInteropPairs = 6

// hostDialer is test-only: it goes out over the host network, with no tunnel.
type hostDialer struct{}

func (hostDialer) Info() model.TunnelInfo { return model.TunnelInfo{ID: "host", Direct: true} }
func (hostDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, network, address)
}

func interopPairs(t *testing.T, e *Engine) (out [][2]*server) {
	byName := func(set []*server, name string) *server {
		i := slices.IndexFunc(set, func(s *server) bool { return s.name == name })
		if i < 0 {
			t.Fatalf("unknown server %q", name)
		}
		return set[i]
	}
	if env := os.Getenv("BC_INTEROP_PAIRS"); env != "" {
		for _, p := range strings.Split(env, ",") {
			relay, resolver, _ := strings.Cut(p, "|")
			out = append(out, [2]*server{byName(e.relays, relay), byName(e.resolvers, resolver)})
		}
		return out[:min(len(out), maxInteropPairs)]
	}
	// Operators, not names: one server each, so the pairs are unlike.
	for _, p := range [][2]string{
		{"cryptostorm", "quad9"},
		{"tiarap", "nwps.fi"}, // publishes a post-quantum certificate
		{"frank-denis", "cryptostorm"},
		{"dnscry.pt", "frank-denis"},
		{"tidepeers", "dnscry.pt"},
		{"sh2o", "dnscrypt.ca"},
	} {
		relay := slices.IndexFunc(e.relays, func(s *server) bool { return s.operator == p[0] })
		resolver := slices.IndexFunc(e.resolvers, func(s *server) bool { return s.operator == p[1] })
		if relay >= 0 && resolver >= 0 {
			out = append(out, [2]*server{e.relays[relay], e.resolvers[resolver]})
		}
	}
	return out
}

// offered describes the certificates in a response: es-version and size.
func offered(r *dns.Msg) string {
	var s []string
	for _, rr := range r.Answer {
		if txt, ok := rr.(*dns.TXT); ok {
			if b := txtBytes(txt.Txt); len(b) > 6 {
				s = append(s, fmt.Sprintf("es%d/%dB", binary.BigEndian.Uint16(b[4:]), len(b)))
			}
		}
	}
	slices.Sort(s)
	return strings.Join(s, " ")
}

func TestInterop(t *testing.T) {
	e, err := New(Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer e.Close()
	d := hostDialer{}
	p := policy{threeHop: true}
	ok := 0
	for _, pair := range interopPairs(t, e) {
		relay, resolver := pair[0], pair[1]
		t.Logf("== %s (%s) -> %s (%s)", relay.name, relay.operator, resolver.name, resolver.operator)
		if !p.allows(d.Info(), relay, resolver) {
			t.Logf("   refused by policy")
			continue
		}
		route, err := newPath(relay, resolver)
		if err != nil {
			t.Logf("   %v", err)
			continue
		}
		var c *cert
		for _, network := range []string{"udp", "tcp"} {
			ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
			began := time.Now()
			r, err := certResponse(ctx, d, route, resolver.stamp, network)
			cancel()
			if err != nil {
				t.Logf("   cert %s: FAIL %v", network, err)
				continue
			}
			got, err := selectCert(r, resolver.stamp.PublicKey)
			if err != nil {
				t.Logf("   cert %s: FAIL %v (offered %s)", network, err, offered(r))
				continue
			}
			t.Logf("   cert %s: ok %d ms, offered %s, using es%d", network, time.Since(began).Milliseconds(), offered(r), got.es)
			c = got
		}
		if c == nil {
			continue
		}
		good := true
		for _, network := range []string{"udp", "tcp"} {
			for _, name := range []string{"example.com", "internetsociety.org"} {
				q := new(dns.Msg)
				q.SetQuestion(dns.Fqdn(name), dns.TypeA)
				q.AuthenticatedData = true
				out, err := prepare(q)
				if err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
				began := time.Now()
				r, err := exchangeDNSCrypt(ctx, d, route, c, out, network)
				cancel()
				if err != nil {
					good = false
					t.Logf("   es%d %s %-19s FAIL %v", c.es, network, name, err)
					continue
				}
				t.Logf("   es%d %s %-19s %s answers=%d AD=%v %d ms", c.es, network, name,
					dns.RcodeToString[r.Rcode], len(r.Answer), r.AuthenticatedData, time.Since(began).Milliseconds())
			}
		}
		if good {
			ok++
		}
	}
	if ok == 0 {
		t.Error("no pair interoperated")
	}
}
