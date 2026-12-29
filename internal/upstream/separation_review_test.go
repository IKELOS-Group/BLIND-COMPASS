package upstream

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"blind-compass/internal/model"
	"blind-compass/internal/netasn"
	"blind-compass/internal/upstream/upstreamtest"
)

func TestODoHKeyFetchRequiresIndependentTarget(t *testing.T) {
	for _, reason := range []string{"operator", "ASN", "prefix", "unknown additional address"} {
		t.Run(reason, func(t *testing.T) {
			extra := netip.MustParseAddr("203.0.113.200")
			w := newODoHWorld(t, func(reply *dns.Msg) {
				if reason == "unknown additional address" && reply.Question[0].Name == "target.test." && reply.Question[0].Qtype == dns.TypeA {
					reply.Answer = append(reply.Answer, &dns.A{Hdr: *reply.Answer[0].Header(), A: extra.AsSlice()})
				}
			})
			d := newDialer("exit", "vpn")
			if reason == "operator" {
				w.cfg.Resolvers[1].Operator = d.info.Operator
			}
			if reason == "prefix" {
				d.info.EndpointAddr = netip.MustParseAddr("203.0.113.254")
			}
			e := newEngine(t, d, Options{RootCAs: w.ca.Pool(), LookupASN: func(addr netip.Addr) (uint32, bool) {
				if reason == "unknown additional address" && addr == extra {
					return 0, false
				}
				if reason == "ASN" && addr == fixtureODoHTarget {
					return upstreamtest.FixtureASN(d.info.EndpointAddr)
				}
				return upstreamtest.FixtureASN(addr)
			}}, w.cfg)
			verify(t, e, d)
			eventually(t, "admission completes", func() bool { return idle(e) })
			if got := w.target.Fetches.Load(); got != 0 {
				t.Fatalf("target received %d key fetches for an ineligible VPN exit", got)
			}
		})
	}
}

func TestODoHRouteDropsAfterDNSNetworkChanges(t *testing.T) {
	var changed atomic.Bool
	colliding := netip.MustParseAddr("192.0.2.200")
	w := newODoHWorld(t, func(reply *dns.Msg) {
		if changed.Load() && reply.Question[0].Name == "target.test." && reply.Question[0].Qtype == dns.TypeA {
			reply.Answer[0].(*dns.A).A = colliding.AsSlice()
		}
	})
	d := newDialer("exit", "vpn")
	e := newTrustedEngine(t, d, Options{RootCAs: w.ca.Pool(), MaintainInterval: time.Hour,
		ODoHConfigs: func(context.Context, string) ([]byte, error) { return w.target.Configs(), nil }}, w.cfg)
	verify(t, e, d)
	eventually(t, "ODoH route admitted", func() bool { return activeODoH(e, d.info.ID) && idle(e) })
	tun, _, _ := odohRoute(e, d.info.ID)

	changed.Store(true)
	e.mu.Lock()
	entry := tun.hosts["target.test."]
	entry.expires = time.Now().Add(-time.Second)
	tun.hosts["target.test."] = entry
	e.mu.Unlock()

	addrs, err := e.lookup(t.Context(), tun, d, "target.test")
	if err != nil || !slices.Equal(addrs, []netip.Addr{colliding}) {
		t.Fatalf("refresh returned %v, %v", addrs, err)
	}
	if activeODoH(e, d.info.ID) {
		t.Fatal("the route survived a DNS refresh into the exit network")
	}
}

func TestODoHMaintenanceReplacesRelayConnectionAfterDNSChange(t *testing.T) {
	var changed atomic.Bool
	next := netip.MustParseAddr("198.51.100.2")
	w := newODoHWorld(t, func(reply *dns.Msg) {
		if changed.Load() && reply.Question[0].Name == "relay.test." && reply.Question[0].Qtype == dns.TypeA {
			reply.Answer[0].(*dns.A).A = next.AsSlice()
		}
	})
	d := newDialer("exit", "vpn")
	e := newTrustedEngine(t, d, Options{RootCAs: w.ca.Pool(), MaintainInterval: 20 * time.Millisecond,
		ODoHConfigs: func(context.Context, string) ([]byte, error) { return w.target.Configs(), nil }}, w.cfg)
	verify(t, e, d)
	eventually(t, "ODoH route admitted", func() bool { return activeODoH(e, d.info.ID) && idle(e) })
	tun, r, _ := odohRoute(e, d.info.ID)
	e.mu.Lock()
	old := r.relayClient
	changed.Store(true)
	entry := tun.hosts["relay.test."]
	entry.expires = time.Now().Add(-time.Second)
	tun.hosts["relay.test."] = entry
	e.mu.Unlock()

	eventually(t, "maintenance retires the previous relay connection", func() bool { return old.ctx.Err() != nil })
	e.mu.Lock()
	defer e.mu.Unlock()
	if !slices.Contains(tun.routes, r) || !slices.Equal(r.hop.addrs, []netip.Addr{next}) || r.relayClient == old {
		t.Fatal("maintenance did not keep the route on the newly resolved relay address")
	}
}

func TestConfiguredASNCannotAuthorizeUnknownAddress(t *testing.T) {
	cfg, err := parseSettings(model.UpstreamConfig{Hops: model.TwoHop, Resolvers: []model.HopStamp{{
		Name: "resolver", Operator: "resolver", ASN: 64512,
		Stamp: upstreamtest.DoHStamp("192.0.2.1:443", "resolver.test", "/dns-query"),
	}}})
	if err != nil {
		t.Fatal(err)
	}
	cfg.policy.lookupASN = netasn.Lookup
	info := model.TunnelInfo{Operator: "vpn", EndpointAddr: netip.MustParseAddr("1.0.0.1")}
	if err := cfg.policy.allows(info, &route{resolver: cfg.extraResolver[0]}, false); err == nil {
		t.Fatal("a configured ASN authorized an address missing from the table")
	}
}

func TestDNSResolutionDiscardsInternalAddresses(t *testing.T) {
	w := newODoHWorld(t, func(reply *dns.Msg) {
		if reply.Question[0].Name != "internal-addresses.test." {
			return
		}
		reply.Answer = nil
		for _, ip := range []string{"10.1.2.3", "127.0.0.1", "169.254.1.2", "100.64.0.1", "0.0.0.0", "224.0.0.1", "203.0.113.9"} {
			if reply.Question[0].Qtype == dns.TypeA {
				reply.Answer = append(reply.Answer, &dns.A{Hdr: dns.RR_Header{Name: reply.Question[0].Name,
					Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300}, A: net.ParseIP(ip)})
			}
		}
	})
	c := w.cfg
	c.ODoHShare = new(0)
	d := newDialer("exit", "vpn")
	e := newEngine(t, d, Options{}, c)
	verify(t, e, d)
	e.mu.Lock()
	tun := e.tunnels[d.info.ID]
	e.mu.Unlock()
	addrs, err := e.lookup(t.Context(), tun, d, "internal-addresses.test")
	if err != nil || !slices.Equal(addrs, []netip.Addr{netip.MustParseAddr("203.0.113.9")}) {
		t.Fatalf("lookup returned %v, %v", addrs, err)
	}
}

func TestSameNetworkExitsCannotConfirmKey(t *testing.T) {
	for _, addresses := range [][2]string{{"198.51.100.1", "198.51.100.2"}, {"2001:db8:1:1::1", "2001:db8:1:2::2"}} {
		t.Run(addresses[0], func(t *testing.T) {
			o := Options{}
			advance := odohTestClock(&o)
			e := newEngine(t, nil, o, model.UpstreamConfig{})
			raw, _ := odohTestConfig(t, 1, odohKEMX25519, odohKDF, odohAES128)
			cfg, err := parseODoHConfigs(appendField(nil, raw))
			if err != nil {
				t.Fatal(err)
			}
			k := &odohTrust{}
			e.mu.Lock()
			defer e.mu.Unlock()
			e.observeKeyLocked(k, odohVote{odohExit{"a", netip.MustParseAddr(addresses[0])}, cfg, o.ODoHNow()})
			advance(2 * time.Minute)
			e.observeKeyLocked(k, odohVote{odohExit{"b", netip.MustParseAddr(addresses[1])}, cfg, o.ODoHNow()})
			if k.usable(o.ODoHNow()) != nil {
				t.Fatal("two exits in the same network confirmed the key")
			}
		})
	}
}

func TestRouteReportIdentifiesVPNNetworkFailure(t *testing.T) {
	for _, tc := range []struct {
		name, address string
		fault         model.FaultCode
	}{
		{"unknown", "192.0.2.254", "vpn_network_unknown"},
		{"overlap", "127.1.0.2", "vpn_network_overlap"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, s := startRelay(t, "relay"), startResolver(t, "resolver", 2, nil)
			d := newDialer("exit", "vpn")
			d.info.EndpointAddr = netip.MustParseAddr(tc.address)
			var seen atomic.Bool
			e := newEngine(t, d, Options{LookupASN: func(addr netip.Addr) (uint32, bool) {
				if tc.name == "unknown" && addr == d.info.EndpointAddr {
					return 0, false
				}
				return upstreamtest.FixtureASN(addr)
			}, Event: func(ev model.Event) {
				if ev.Code == string(tc.fault) && strings.Contains(ev.Message, "VPN") {
					seen.Store(true)
				}
			}}, config([]mockRelay{r}, []mockResolver{s}))
			if err := e.VerifyTunnel(t.Context(), d); err == nil {
				t.Fatal("expected verification to fail")
			}
			report, _ := e.RouteReport(d.info.ID)
			if report.Fault != tc.fault || !seen.Load() {
				t.Fatalf("fault %q, event %t; want fault %q and its event", report.Fault, seen.Load(), tc.fault)
			}
		})
	}
}
