package homelan

import (
	"bytes"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestResolve(t *testing.T) {
	candidate := func(name, prefix string) InterfaceCandidate {
		return InterfaceCandidate{Name: name, Up: true, Prefixes: []netip.Prefix{netip.MustParsePrefix(prefix)}}
	}
	candidates := []InterfaceCandidate{
		candidate("docker0", "172.17.0.1/16"),
		candidate("eth0", "192.168.40.5/20"),
		candidate("wlan0", "192.168.40.5/32"),
		candidate("tailscale0", "100.101.102.103/10"),
		candidate("v6", "fd00::1/64"),
		{Name: "down", Prefixes: []netip.Prefix{netip.MustParsePrefix("10.1.2.3/16")}},
		{Name: "p2p", Up: true, PointToPoint: true, Prefixes: []netip.Prefix{netip.MustParsePrefix("10.1.2.4/16")}},
	}
	for _, tc := range []struct{ spec, subnet, iface string }{
		{" AUTO ", "192.168.32.0/20", "eth0"},
		{"172.17.0.1", "172.17.0.0/16", "docker0"},
		{"100.101.102.103", "100.64.0.0/10", "tailscale0"},
		{"10.20.30.40", "10.20.30.0/24", ""},
	} {
		got, err := Resolve(tc.spec, candidates)
		if err != nil || got.Subnet.String() != tc.subnet || got.Interface != tc.iface || !got.Subnet.Contains(got.IP) {
			t.Errorf("%q: selection %+v, error %v", tc.spec, got, err)
		}
	}
	got, err := Resolve("auto", candidates[2:3])
	if err != nil || got.Subnet.String() != "192.168.40.0/24" {
		t.Fatalf("host route fallback: %+v, %v", got, err)
	}
	for _, spec := range []string{"", "127.0.0.1", "0.0.0.0", "169.254.1.1", "224.0.0.1", "8.8.8.8", "fd00::1", "::ffff:192.168.1.5"} {
		if _, err := Resolve(spec, candidates); err == nil {
			t.Errorf("accepted %q", spec)
		}
	}
	if _, err := Resolve("auto", candidates[:1]); err == nil || !strings.Contains(err.Error(), "--home-lan=<LAN IPv4>") {
		t.Errorf("expected explicit address guidance, got %v", err)
	}
	candidates = append(candidates, candidate("eth1", "10.2.3.4/24"))
	if _, err := Resolve("auto", candidates); err == nil || !strings.Contains(err.Error(), "10.2.3.4 (eth1), 192.168.40.5 (eth0)") {
		t.Errorf("expected sorted ambiguous candidates, got %v", err)
	}
}

func TestEnsureCertificate(t *testing.T) {
	dir := t.TempDir()
	ip := netip.MustParseAddr("192.168.1.50")
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	first, err := EnsureCertificate(dir, ip, now)
	if err != nil {
		t.Fatal(err)
	}
	if !first.Regenerated || first.TLSCert.Leaf != first.Leaf || first.Leaf.VerifyHostname(ip.String()) != nil ||
		!first.Leaf.NotAfter.Equal(now.Add(825*24*time.Hour)) || len(first.FingerprintSHA256) != 95 {
		t.Fatalf("invalid issued certificate: %+v", first.Leaf)
	}
	for path, mode := range map[string]os.FileMode{first.CertPath: 0644, first.KeyPath: 0600} {
		st, err := os.Stat(path)
		if err != nil || st.Mode().Perm() != mode {
			t.Fatalf("invalid permissions for %s: %v %v", path, st, err)
		}
	}
	reused, err := EnsureCertificate(dir, ip, now.Add(795*24*time.Hour))
	if err != nil || reused.Regenerated || !bytes.Equal(first.CertPEM, reused.CertPEM) {
		t.Fatalf("certificate wasn't reused at the renewal boundary: %v", err)
	}
	renewal, err := EnsureCertificate(dir, ip, now.Add(796*24*time.Hour))
	if err != nil || !renewal.Regenerated || renewal.FingerprintSHA256 == first.FingerprintSHA256 {
		t.Fatalf("certificate wasn't renewed: %v", err)
	}
	newIP := netip.MustParseAddr("192.168.1.51")
	updated, err := EnsureCertificate(dir, newIP, now.Add(796*24*time.Hour))
	if err != nil || !updated.Regenerated || updated.Leaf.VerifyHostname(newIP.String()) != nil {
		t.Fatalf("certificate wasn't replaced after IP change: %v", err)
	}
	if got := FormatFingerprintSHA256(nil); got != "E3:B0:C4:42:98:FC:1C:14:9A:FB:F4:C8:99:6F:B9:24:27:AE:41:E4:64:9B:93:4C:A4:95:99:1B:78:52:B8:55" {
		t.Errorf("unexpected fingerprint %q", got)
	}
}

func TestUnsafeConsoleKeyIsReplaced(t *testing.T) {
	dir := t.TempDir()
	ip := netip.MustParseAddr("10.0.0.2")
	now := time.Now()
	first, err := EnsureCertificate(dir, ip, now)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(first.KeyPath, 0644); err != nil {
		t.Fatal(err)
	}
	second, err := EnsureCertificate(dir, ip, now)
	if err != nil || !second.Regenerated {
		t.Fatalf("insecure key was reused: %v", err)
	}
	target := filepath.Join(dir, "target.pem")
	if err := os.Rename(second.KeyPath, target); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, second.KeyPath); err != nil {
		t.Fatal(err)
	}
	third, err := EnsureCertificate(dir, ip, now)
	if err != nil || !third.Regenerated {
		t.Fatalf("symlinked key was reused: %v", err)
	}
	if info, err := os.Lstat(third.KeyPath); err != nil || !info.Mode().IsRegular() {
		t.Fatalf("symlink wasn't replaced: %v", err)
	}
	if _, err := os.Stat(target); err != nil {
		t.Fatalf("symlink target was altered: %v", err)
	}
}
