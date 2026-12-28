package upstream

import (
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
		got := p.allows(model.TunnelInfo{Operator: c.vpn, Jurisdiction: c.vj, Direct: c.direct},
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
