package upstream

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"blind-compass/internal/dns/dnssec"
	"blind-compass/internal/dns/dnssec/dnssectest"
	"blind-compass/internal/model"
	"blind-compass/internal/upstream/upstreamtest"
)

const (
	materialSigned = dnssectest.SignedName
)

// materialTree is a signed tree holding everything admission asks for.
func materialTree(t *testing.T) *dnssectest.Tree {
	t.Helper()
	tree := dnssectest.New()
	tree.AddAdmissionRecords()
	return tree
}

// anchored returns a fresh validator for tree.
func anchored(t *testing.T, tree *dnssectest.Tree) *dnssec.Validator {
	t.Helper()
	ds, err := model.ParseTrustAnchor(tree.Anchor())
	if err != nil {
		t.Fatal(err)
	}
	return dnssec.New(dnssec.Options{TrustAnchors: []*dns.DS{ds}})
}

// materialEngine is an engine with one relay under two operators and one
// resolver under two, answering with handler.
func materialEngine(t *testing.T, v *dnssec.Validator, handler upstreamtest.Handler) (*Engine, *loopDialer) {
	t.Helper()
	resolver := startResolver(t, "alpha", 2, handler)
	relay := startRelay(t, "relay")
	d := newDialer("t1", "vpnop")
	o := Options{Egress: fakeEgress{d}, LookupASN: upstreamtest.FixtureASN,
		SignedName: materialSigned, MaintainInterval: time.Hour}
	e, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.Close() })
	e.SetValidator(v)
	c := pairedFixture(config([]mockRelay{relay}, []mockResolver{resolver}))
	c.RequireDNSSEC = false // deprecated, and ignored
	if err := e.Configure(c); err != nil {
		t.Fatal(err)
	}
	return e, d
}

func quarantineCodes(e *Engine) (codes []rejection) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, t := range e.tunnels {
		for _, q := range t.bad {
			if !slices.Contains(codes, q.reason) {
				codes = append(codes, q.reason)
			}
		}
	}
	return codes
}

func TestAdmissionRequiresIntactDNSSECMaterial(t *testing.T) {
	tree := materialTree(t)
	honest := tree.Handler(upstreamtest.StaticHandler)
	// damage rewrites the honest reply to the queries it picks out.
	damage := func(pick func(q dns.Question) bool, change func(m *dns.Msg)) upstreamtest.Handler {
		return func(network string, q *dns.Msg) *dns.Msg {
			m := honest(network, q)
			if pick(q.Question[0]) {
				change(m)
			}
			return m
		}
	}
	unsigned := func(rrs []dns.RR) []dns.RR {
		return slices.DeleteFunc(rrs, func(rr dns.RR) bool { return rr.Header().Rrtype == dns.TypeRRSIG })
	}
	for name, handler := range map[string]upstreamtest.Handler{
		"signatures stripped": damage(
			func(q dns.Question) bool { return q.Name == materialSigned },
			func(m *dns.Msg) { m.Answer = unsigned(m.Answer) }),
		"keys stripped": damage(
			func(q dns.Question) bool { return q.Qtype == dns.TypeDNSKEY && q.Name == "." },
			func(m *dns.Msg) { m.Answer = unsigned(m.Answer) }),
		"DS stripped": damage(
			func(q dns.Question) bool { return q.Qtype == dns.TypeDS && q.Name == materialSigned },
			func(m *dns.Msg) { m.Ns = nil }),
		"key set truncated even over TCP": damage(
			func(q dns.Question) bool { return q.Qtype == dns.TypeDNSKEY },
			func(m *dns.Msg) { m.Truncated, m.Answer = true, nil }),
		"key set refused": damage(
			func(q dns.Question) bool { return q.Qtype == dns.TypeDNSKEY },
			func(m *dns.Msg) { m.Rcode, m.Answer = dns.RcodeServerFailure, nil }),
		"denial proof stripped": damage(
			func(q dns.Question) bool { return strings.HasPrefix(q.Name, "bc-") },
			func(m *dns.Msg) { m.Ns = nil }),
	} {
		t.Run(name, func(t *testing.T) {
			v := anchored(t, tree)
			e, d := materialEngine(t, v, handler)
			if err := e.VerifyTunnel(t.Context(), d); err == nil {
				t.Fatal("a route that loses DNSSEC material was admitted")
			}
			if got := quarantineCodes(e); !slices.Equal(got, []rejection{rejectedMaterial}) {
				t.Fatalf("rejected as %v: %s", got, reasons(e))
			}
			// An operator has to be able to tell this limit from tampering.
			if oversize := strings.HasPrefix(name, "key set"); strings.Contains(reasons(e), "larger than 1232 bytes") != oversize {
				t.Fatalf("reason: %s", reasons(e))
			}
		})
	}
	t.Run("intact", func(t *testing.T) {
		v := anchored(t, tree)
		// A route need not validate for us: CD=0 is never asked.
		e, d := materialEngine(t, v, func(network string, q *dns.Msg) *dns.Msg {
			if !q.CheckingDisabled {
				t.Errorf("probe without CD: %s", q.Question[0].Name)
			}
			m := honest(network, q)
			m.AuthenticatedData = false
			return m
		})
		if err := e.VerifyTunnel(t.Context(), d); err != nil {
			t.Fatal(err, reasons(e))
		}
		routes := routesIn(e, routeActive)
		if len(routes) == 0 || !routes[0].DNSSEC {
			t.Fatalf("routes: %+v (%s)", routes, reasons(e))
		}
	})
}

// Without our own validator the upstream is the only one, so it must validate.
func TestAdmissionWithoutValidatorStillWantsAValidatingResolver(t *testing.T) {
	e, d := materialEngine(t, nil, func(network string, q *dns.Msg) *dns.Msg {
		m := upstreamtest.StaticHandler(network, q)
		m.AuthenticatedData = false
		return m
	})
	if err := e.VerifyTunnel(t.Context(), d); err == nil {
		t.Fatal("a resolver that does not validate was admitted")
	}
	if got := quarantineCodes(e); !slices.Equal(got, []rejection{rejectedDNSSEC}) {
		t.Fatalf("rejected as %v", got)
	}
}
