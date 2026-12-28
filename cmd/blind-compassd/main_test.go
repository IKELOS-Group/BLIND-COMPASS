package main

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"

	"blind-compass/internal/homelan"
)

func TestDaemonVersionAndFlags(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"--version"}, &out, &errBuf); code != 0 {
		t.Fatalf("--version exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "blind-compassd") || !strings.Contains(out.String(), "IKELOS Blind Compass") {
		t.Fatalf("unexpected --version output: %q", out.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"serve", "--version"}, &out, &errBuf); code != 0 {
		t.Fatalf("serve --version exit=%d stderr=%s", code, errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--help"}, &out, &errBuf); code != 0 {
		t.Fatalf("--help exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "home-lan") || !strings.Contains(errBuf.String(), "IKELOS Blind Compass") {
		t.Fatalf("--help missing --home-lan or IKELOS attribution: %q", errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"--log-level", "bogus"}, &out, &errBuf); code != 2 {
		t.Fatalf("invalid --log-level expected exit 2, got %d", code)
	}
}

func TestHomeLANFlagContract(t *testing.T) {
	orig := detectInterfaces
	t.Cleanup(func() { detectInterfaces = orig })

	// 1. Ambiguous --home-lan=auto requires explicit selection.
	detectInterfaces = func() ([]homelan.InterfaceCandidate, error) {
		return []homelan.InterfaceCandidate{
			{Name: "eth0", Up: true, Prefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.50/24")}},
			{Name: "wlan0", Up: true, Prefixes: []netip.Prefix{netip.MustParsePrefix("10.0.0.25/24")}},
		}, nil
	}
	var out, errBuf bytes.Buffer
	if code := run([]string{"--data-dir", t.TempDir(), "--home-lan=auto"}, &out, &errBuf); code != 1 {
		t.Fatalf("ambiguous --home-lan=auto expected exit 1, got %d (stderr=%s)", code, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "192.168.1.50 (eth0)") || !strings.Contains(errBuf.String(), "10.0.0.25 (wlan0)") {
		t.Fatalf("expected candidate addresses in ambiguous error, got %q", errBuf.String())
	}

	// 2. No private LAN interface fails cleanly.
	detectInterfaces = func() ([]homelan.InterfaceCandidate, error) {
		return []homelan.InterfaceCandidate{
			{Name: "lo", Up: true, Loopback: true, Prefixes: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/8")}},
			{Name: "docker0", Up: true, Prefixes: []netip.Prefix{netip.MustParsePrefix("172.17.0.1/16")}},
		}, nil
	}
	errBuf.Reset()
	if code := run([]string{"--data-dir", t.TempDir(), "--home-lan=auto"}, &out, &errBuf); code != 1 {
		t.Fatalf("no-LAN --home-lan=auto expected exit 1, got %d", code)
	}

	// 3. Reject non-private / loopback explicit --home-lan values.
	for _, bad := range []string{"127.0.0.1", "8.8.8.8", "0.0.0.0", "::1"} {
		errBuf.Reset()
		if code := run([]string{"--data-dir", t.TempDir(), "--home-lan=" + bad}, &out, &errBuf); code != 1 {
			t.Fatalf("--home-lan=%s expected exit 1, got %d", bad, code)
		}
	}

	// 4. Reject conflicting --control-addr when --home-lan is set.
	detectInterfaces = func() ([]homelan.InterfaceCandidate, error) {
		return []homelan.InterfaceCandidate{
			{Name: "eth0", Up: true, Prefixes: []netip.Prefix{netip.MustParsePrefix("192.168.1.50/24")}},
		}, nil
	}
	errBuf.Reset()
	if code := run([]string{"--data-dir", t.TempDir(), "--home-lan=192.168.1.50", "--control-addr=127.0.0.1:8053"}, &out, &errBuf); code != 2 {
		t.Fatalf("conflicting --control-addr expected exit 2, got %d (stderr=%s)", code, errBuf.String())
	}
}
