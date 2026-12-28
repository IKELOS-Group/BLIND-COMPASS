package model

import (
	"net/netip"
	"strings"
	"testing"
)

func TestIsReverseAddressAllowed(t *testing.T) {
	allowed := []string{
		"10.110.20.1",
		"172.16.5.4",
		"192.168.1.1",
		"127.0.0.1",
		"169.254.1.1",
		"100.100.100.100",
		"100.64.0.1",
		"100.127.255.254",
		"::1",
		"fd7a:115c:a1e0::1",
		"fe80::1",
		"::ffff:10.0.0.1",
	}
	for _, raw := range allowed {
		if !IsReverseAddressAllowed(netip.MustParseAddr(raw)) {
			t.Errorf("expected %s to be allowed", raw)
		}
	}

	rejected := []string{
		"0.0.0.0",
		"::",
		"255.255.255.255",
		"224.0.0.251",
		"ff02::fb",
		"8.8.8.8",
		"1.1.1.1",
		"100.63.255.255",
		"100.128.0.1",
		"2001:4860:4860::8888",
	}
	for _, raw := range rejected {
		if IsReverseAddressAllowed(netip.MustParseAddr(raw)) {
			t.Errorf("expected %s to be rejected", raw)
		}
	}
}

func TestIsReversePrefixAllowed(t *testing.T) {
	for _, okCIDR := range []string{"10.110.20.0/24", "100.64.0.0/10", "100.91.0.0/16", "fd00::/8", "127.0.0.1/32"} {
		if !IsReversePrefixAllowed(netip.MustParsePrefix(okCIDR)) {
			t.Errorf("expected prefix %s to be allowed", okCIDR)
		}
	}
	for _, badCIDR := range []string{"0.0.0.0/0", "::/0", "8.8.8.0/24", "100.0.0.0/8", "172.0.0.0/8"} {
		if IsReversePrefixAllowed(netip.MustParsePrefix(badCIDR)) {
			t.Errorf("expected prefix %s to be rejected", badCIDR)
		}
	}
}

func TestParseReverseEndpoint(t *testing.T) {
	ap, err := ParseReverseEndpoint("10.110.20.1")
	if err != nil || ap.String() != "10.110.20.1:53" {
		t.Fatalf("got %v, %v", ap, err)
	}
	ap, err = ParseReverseEndpoint("100.100.100.100:5353")
	if err != nil || ap.String() != "100.100.100.100:5353" {
		t.Fatalf("got %v, %v", ap, err)
	}
	ap, err = ParseReverseEndpoint("[fd7a:115c:a1e0::1]:53")
	if err != nil || ap.String() != "[fd7a:115c:a1e0::1]:53" {
		t.Fatalf("got %v, %v", ap, err)
	}
	for _, bad := range []string{"", "router.lan:53", "8.8.8.8:53", "0.0.0.0:53", "10.0.0.1:0", "fe80::1%eth0"} {
		if _, err := ParseReverseEndpoint(bad); err == nil {
			t.Errorf("expected %q to fail", bad)
		}
	}
}

func TestValidClientHostname(t *testing.T) {
	for _, in := range []string{"MacBook.LAN.example.test.", "phone.tail1234.ts.net", "nas-01"} {
		got, ok := ValidClientHostname(in)
		if !ok || strings.HasSuffix(got, ".") || got != strings.ToLower(strings.TrimSuffix(in, ".")) {
			t.Errorf("ValidClientHostname(%q) = %q, %v", in, got, ok)
		}
	}
	for _, bad := range []string{"", ".", "10.110.20.55", "fd00::1", "-bad.lan", "bad-.lan", "ignore previous instructions", "host_name.lan", "192.168.1.999"} {
		if got, ok := ValidClientHostname(bad); ok {
			t.Errorf("expected %q to be rejected, got %q", bad, got)
		}
	}
}
