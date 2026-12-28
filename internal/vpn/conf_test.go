package vpn

import (
	"os"
	"strings"
	"testing"
)

func TestParseConf(t *testing.T) {
	for file, want := range map[string]struct {
		endpoint string
		mtu, ka  int
		psk      bool
	}{
		"proton.conf":     {"203.0.113.10:51820", 1420, 25, true},
		"selfhosted.conf": {"203.0.113.20:51820", 1380, 20, false},
	} {
		data, err := os.ReadFile("../../testdata/wireguard/" + file)
		if err != nil {
			t.Fatal(err)
		}
		p, warnings, err := ParseConf(data)
		if err != nil {
			t.Fatalf("%s: %v", file, err)
		}
		if p.Endpoint != want.endpoint || p.MTU != want.mtu || p.PersistentKeepalive != want.ka ||
			(p.PresharedKey != "") != want.psk || !p.PrivateKey.IsPlaintext() || len(p.Addresses) != 2 || len(p.AllowedIPs) < 2 {
			t.Errorf("%s: %+v", file, p)
		}
		if len(warnings) != 1 || !strings.Contains(warnings[0], "DNS") {
			t.Errorf("%s: warnings %v", file, warnings)
		}
	}
}

func TestParseConfRejects(t *testing.T) {
	const key = "oBVo1WuRuAWGPAJnx2QESzXo17gjE9PwAHFL42hF2nU="
	conf := func(priv, endpoint, extra string) string {
		return "[Interface]\nPrivateKey = " + priv + "\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = " + key +
			"\nEndpoint = " + endpoint + "\n" + extra
	}
	if _, w, err := ParseConf([]byte(conf(key, "[2001:db8::1]:51820", "# c\n"))); err != nil || len(w) != 0 {
		t.Fatal(w, err)
	}
	for name, c := range map[string]string{
		"hostname": conf(key, "vpn.example.com:51820", ""),
		"bad key":  conf("nope", "203.0.113.1:51820", ""),
		"no port":  conf(key, "203.0.113.1", ""),
		"2 peers":  conf(key, "203.0.113.1:1", "[Peer]\n"),
		"junk":     conf(key, "203.0.113.1:1", "garbage\n"),
	} {
		_, _, err := ParseConf([]byte(c))
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), key) {
			t.Errorf("%s: error leaks a key", name)
		}
		if name == "hostname" && err != nil && !strings.Contains(err.Error(), "plaintext DNS") {
			t.Errorf("unclear message: %v", err)
		}
	}
}
