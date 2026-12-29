package upstream

import (
	"net/netip"
	"testing"

	"blind-compass/internal/model"
	"blind-compass/internal/upstream/upstreamtest"
)

func TestPolicy(t *testing.T) {
	s := func(op, juris string, proto byte) *server {
		if op == "-" {
			return nil
		}
		return &server{operator: normOperator(op), jurisdiction: juris, stamp: Stamp{Proto: proto}}
	}
	cases := []struct {
		name                 string
		vpn, relay, resolver string
		vj, rj, sj           string
		direct, twoHop, dist bool
		exclude              string
		odohRelay            bool
		want                 bool
	}{
		{name: "distinct", vpn: "mullvad", relay: "a", resolver: "b", want: true},
		{name: "mullvad relay on mullvad", vpn: "Mullvad", relay: "mullvad", resolver: "b"},
		{name: "mullvad resolver on mullvad", vpn: "mullvad", relay: "a", resolver: " MULLVAD "},
		{name: "dnscry.pt pair", vpn: "mullvad", relay: "dnscry.pt", resolver: "DNScry.PT"},
		{name: "unknown vpn", vpn: "", relay: "a", resolver: "b"},
		{name: "unknown relay", vpn: "v", relay: "unknown", resolver: "b"},
		{name: "unknown resolver", vpn: "v", relay: "a", resolver: ""},
		{name: "excluded relay", vpn: "v", relay: "a", resolver: "b", exclude: "a"},
		{name: "excluded resolver", vpn: "v", relay: "a", resolver: "b", exclude: "b"},
		{name: "direct", direct: true, relay: "a", resolver: "b", want: true},
		{name: "direct collides", direct: true, relay: "direct", resolver: "b"},
		{name: "no relay in 3-hop", vpn: "v", relay: "-", resolver: "b"},
		{name: "2-hop", vpn: "v", relay: "-", resolver: "b", twoHop: true, want: true},
		{name: "2-hop collides", vpn: "b", relay: "-", resolver: "b", twoHop: true},
		{name: "relay in 2-hop", vpn: "v", relay: "a", resolver: "b", twoHop: true},
		{name: "odoh relay, dnscrypt resolver", vpn: "v", relay: "a", resolver: "b", odohRelay: true},
		{name: "one jurisdiction", vpn: "v", relay: "a", resolver: "b", vj: "SE", rj: "SE", dist: true},
		{name: "jurisdictions unknown", vpn: "v", relay: "a", resolver: "b", vj: "SE", dist: true},
		{name: "two jurisdictions", vpn: "v", relay: "a", resolver: "b", vj: "SE", sj: "CH", dist: true, want: true},
	}
	for _, c := range cases {
		p := policy{threeHop: !c.twoHop, distinctJuris: c.dist, exclude: []string{c.exclude}}
		relayProto := byte(StampDNSCryptRelay)
		if c.odohRelay {
			relayProto = StampODoHRelay
		}
		got := p.allowsOperators(model.TunnelInfo{Operator: c.vpn, Jurisdiction: c.vj, Direct: c.direct},
			s(c.relay, c.rj, relayProto), s(c.resolver, c.sj, StampDNSCrypt))
		if got != c.want {
			t.Errorf("%s: allows = %v", c.name, got)
		}
	}
}

func TestConfigureErrors(t *testing.T) {
	relay := model.HopStamp{Name: "r", Operator: "a", Stamp: upstreamtest.RelayStamp("127.0.0.1:1")}
	for name, c := range map[string]model.UpstreamConfig{
		"doh in 3-hop":      {Protocols: []string{"doh"}},
		"bad hops":          {Hops: "1-hop"},
		"bad stamp":         {Resolvers: []model.HopStamp{{Name: "x", Stamp: "sdns://!"}}},
		"relay as resolver": {Resolvers: []model.HopStamp{relay}},
	} {
		if _, err := parseSettings(c); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestNetworkPolicy(t *testing.T) {
	for _, tc := range []struct {
		name               string
		relay, resolver    string
		vpnASN, aASN, bASN uint32
		direct, twoHop     bool
		want               rejection
	}{
		{name: "distinct", vpnASN: 1, aASN: 2, bASN: 3},
		{name: "relay and resolver ASN", vpnASN: 1, aASN: 2, bASN: 2, want: rejectedNetworkOverlap},
		{name: "VPN and relay ASN", vpnASN: 2, aASN: 2, bASN: 3, want: rejection(model.FaultVPNNetworkOverlap)},
		{name: "IPv4 /24", relay: "198.51.100.254", vpnASN: 1, aASN: 2, bASN: 3, want: rejectedNetworkOverlap},
		{name: "IPv6 /48", relay: "2001:db8:1::42", resolver: "2001:db8:1:ffff::1", vpnASN: 1, aASN: 2, bASN: 3, want: rejectedNetworkOverlap},
		{name: "unknown ASN", vpnASN: 1, aASN: 2, want: rejectedNetworkUnknown},
		{name: "direct", direct: true, aASN: 2, bASN: 3},
		{name: "direct still checks DNS hops", direct: true, aASN: 2, bASN: 2, want: rejectedNetworkOverlap},
		{name: "2-hop", twoHop: true, vpnASN: 1, bASN: 2},
		{name: "2-hop overlap", twoHop: true, vpnASN: 1, bASN: 1, want: rejection(model.FaultVPNNetworkOverlap)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			vpn := model.TunnelInfo{Operator: "vpn", Direct: tc.direct}
			if !tc.direct {
				vpn.EndpointAddr = netip.MustParseAddr("203.0.113.1")
			}
			stamp := func(addr string, proto byte) Stamp {
				return Stamp{Proto: proto, Addr: netip.AddrPortFrom(netip.MustParseAddr(addr), 443).String()}
			}
			if tc.resolver == "" {
				tc.resolver = "198.51.100.3"
			}
			r := route{resolver: &server{operator: "resolver", stamp: stamp(tc.resolver, StampDNSCrypt)}}
			asns := map[netip.Addr]uint32{vpn.EndpointAddr: tc.vpnASN, stampAddress(r.resolver.stamp): tc.bASN}
			if !tc.twoHop {
				if tc.relay == "" {
					tc.relay = "192.0.2.2"
				}
				r.relay = &server{operator: "relay", stamp: stamp(tc.relay, StampDNSCryptRelay)}
				asns[stampAddress(r.relay.stamp)] = tc.aASN
			}
			p := policy{threeHop: !tc.twoHop, lookupASN: func(addr netip.Addr) (uint32, bool) {
				asn := asns[addr]
				return asn, asn != 0
			}}
			if err := p.allows(vpn, &r, false); (tc.want == "" && err != nil) ||
				(tc.want != "" && (err == nil || rejectionOf(err) != tc.want)) {
				t.Fatalf("allows returned %v, want %q", err, tc.want)
			}
		})
	}
}
