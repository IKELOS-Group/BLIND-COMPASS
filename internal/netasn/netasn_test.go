package netasn

import (
	"net/netip"
	"testing"
)

func TestLookup(t *testing.T) {
	for _, tc := range []struct {
		addr string
		asn  uint32
	}{
		{"1.0.0.0", 13335},
		{"1.0.0.1", 13335},
		{"1.0.0.255", 13335},
		{"1.0.1.0", 0},
		{"192.0.2.1", 0},
		{"9.9.9.9", 19281},
		{"::ffff:1.0.0.1", 13335},
		{"2606:4700:4700::1111", 13335},
		{"2001:db8::1", 0},
	} {
		t.Run(tc.addr, func(t *testing.T) {
			t.Parallel()
			if asn, ok := Lookup(netip.MustParseAddr(tc.addr)); asn != tc.asn || ok != (tc.asn != 0) {
				t.Fatalf("got (%d, %v), want ASN %d", asn, ok, tc.asn)
			}
		})
	}
}
