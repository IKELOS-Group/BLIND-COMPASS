package upstream

import (
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"blind-compass/internal/dns/dnssec"
	"blind-compass/internal/upstream/upstreamtest"
)

// held stops the queries it picks out, while armed, until released.
type held struct {
	armed            atomic.Bool
	entered, release chan struct{}
	once             sync.Once
}

func holding(h upstreamtest.Handler, pick func(*dns.Msg) bool) (*held, upstreamtest.Handler) {
	g := &held{entered: make(chan struct{}), release: make(chan struct{})}
	return g, func(network string, q *dns.Msg) *dns.Msg {
		if pick(q) && g.armed.Load() {
			g.once.Do(func() { close(g.entered) })
			<-g.release
		}
		return h(network, q)
	}
}

// An address lookup under way when the validator changes was judged by the old
// one, or by none, and must not become current under the new one.
func TestHostLookupOutlivingItsValidatorIsDiscarded(t *testing.T) {
	tree := materialTree(t)
	for name, before := range map[string]bool{"switched on": false, "anchors changed": true} {
		t.Run(name, func(t *testing.T) {
			g, handler := holding(tree.Handler(upstreamtest.StaticHandler), func(q *dns.Msg) bool {
				return q.Question[0].Name == "relay.example."
			})
			old := anchored(t, tree)
			if !before {
				old = nil
			}
			e, d := materialEngine(t, old, handler)
			verify(t, e, d)
			eventually(t, "the pool to fill", func() bool { return idle(e) })
			e.mu.Lock()
			tun := e.tunnels[d.info.ID]
			e.mu.Unlock()

			g.armed.Store(true)
			done := make(chan error, 1)
			go func() {
				_, err := e.lookup(t.Context(), tun, d, "relay.example")
				done <- err
			}()
			<-g.entered
			e.SetValidator(anchored(t, tree))
			g.armed.Store(false)
			close(g.release)
			err := <-done
			e.mu.Lock()
			cached := tun.cachedHost("relay.example", time.Now())
			e.mu.Unlock()
			if err == nil || cached != nil {
				t.Fatalf("kept an address the old policy checked: %v (%v)", cached, err)
			}
		})
	}
}

// Nor may an admission verdict reached under the old validator stand, whether
// it would admit the route or quarantine it.
func TestAdmissionOutlivingItsValidatorIsDiscarded(t *testing.T) {
	tree := materialTree(t)
	stranger := materialTree(t) // another root key: everything fails under it
	for name, tc := range map[string]struct{ oldRight, newRight bool }{
		"would quarantine": {false, true},
		"would admit":      {true, false},
	} {
		t.Run(name, func(t *testing.T) {
			g, handler := holding(tree.Handler(upstreamtest.StaticHandler), func(q *dns.Msg) bool {
				return strings.EqualFold(q.Question[0].Name, materialSigned)
			})
			judge := func(right bool) *dnssec.Validator {
				if right {
					return anchored(t, tree)
				}
				return anchored(t, stranger)
			}
			g.armed.Store(true)
			e, d := materialEngine(t, judge(tc.oldRight), handler)
			verified := make(chan struct{})
			go func() {
				defer close(verified)
				_ = e.VerifyTunnel(t.Context(), d)
			}()
			<-g.entered
			e.SetValidator(judge(tc.newRight))
			g.armed.Store(false)
			close(g.release)
			<-verified
			eventually(t, "admission to settle", func() bool { return idle(e) })
			active, codes := len(routesIn(e, routeActive)), quarantineCodes(e)
			if tc.newRight && (active == 0 || len(codes) != 0) {
				t.Fatalf("%d routes, rejected %v: %s", active, codes, reasons(e))
			}
			if !tc.newRight && active != 0 {
				t.Fatalf("%d routes admitted on the old anchors' word", active)
			}
		})
	}
}
