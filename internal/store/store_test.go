package store

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"blind-compass/internal/model"
	"blind-compass/internal/upstream/upstreamtest"
	"blind-compass/internal/vault"
)

func testStore(t *testing.T) (*Store, *vault.Vault, string) {
	t.Helper()
	v, err := vault.NewFromKey(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "config #?.db")
	s, err := Open(path, v)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s, v, path
}

func TestUpstreamLatencyDefaultAndSavedLimit(t *testing.T) {
	s, _, _ := testStore(t)
	cfg, _, err := s.Load(t.Context())
	if err != nil || cfg.Upstream.MaxRTTMillis != 90 {
		t.Fatalf("expected a 90 ms limit on a new node: %v", err)
	}
	cfg.Upstream.MaxRTTMillis = 120
	if _, err := s.Apply(t.Context(), cfg, model.ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	saved, _, err := s.Load(t.Context())
	if err != nil || saved.Upstream.MaxRTTMillis != 120 {
		t.Fatalf("saved 120 ms limit was not preserved: %v", err)
	}
}

// A configuration stored before there were backup routes has no limit for them.
func TestUpstreamBackupLimitDefault(t *testing.T) {
	s, _, _ := testStore(t)
	for _, tc := range []struct{ limit, want int }{{90, 600}, {900, 900}} {
		cfg, _, err := s.Load(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		cfg.Upstream.MaxRTTMillis, cfg.Upstream.BackupMaxRTTMillis = tc.limit, 0
		if _, err := s.Apply(t.Context(), cfg, model.ApplyOptions{}); err != nil {
			t.Fatal(err)
		}
		saved, _, err := s.Load(t.Context())
		if err != nil || saved.Upstream.BackupMaxRTTMillis != tc.want {
			t.Fatalf("max_rtt_ms %d: backup limit %d, want %d (%v)", tc.limit, saved.Upstream.BackupMaxRTTMillis, tc.want, err)
		}
	}
}

func TestApplyRejectsInvalidUpstreamHops(t *testing.T) {
	relay := upstreamtest.RelayStamp("192.0.2.1:443")
	resolver := upstreamtest.DoHStamp("192.0.2.2:443", "resolver.example", "/dns-query")
	for _, tc := range []struct {
		name, stamp, operator, field string
		relay                        bool
	}{
		{"malformed resolver", "sdns://!", "resolver", "stamp", false},
		{"malformed relay", "sdns://!", "relay", "stamp", true},
		{"relay in resolver list", relay, "relay", "stamp", false},
		{"resolver in relay list", resolver, "resolver", "stamp", true},
		{"unknown resolver operator", resolver, " UnKnOwN ", "operator", false},
		{"unknown relay operator", relay, " UnKnOwN ", "operator", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _, _ := testStore(t)
			cfg, rev, err := s.Load(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			hops := []model.HopStamp{{Name: "custom", Stamp: tc.stamp, Operator: tc.operator}}
			path := "upstream.resolvers"
			if tc.relay {
				cfg.Upstream.Relays, path = hops, "upstream.relays"
			} else {
				cfg.Upstream.Resolvers = hops
			}
			res, err := s.Apply(t.Context(), cfg, model.ApplyOptions{})
			if err == nil || !strings.Contains(err.Error(), path+"[0]."+tc.field) || res.Revision != rev || res.Changed {
				t.Fatalf("Apply = %+v, %v, want field error and unchanged revision %d", res, err, rev)
			}
		})
	}
}

func TestReverseResolversRoundTrip(t *testing.T) {
	s, v, path := testStore(t)
	ctx := t.Context()
	if _, err := s.db.ExecContext(ctx, "DELETE FROM settings WHERE key = 'reverse_resolvers'"); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := s.Load(ctx)
	if err != nil || len(cfg.ReverseResolvers) != 0 {
		t.Fatalf("load config without reverse_resolvers setting: %v", err)
	}
	cfg.ReverseResolvers = []model.ReverseResolverConfig{
		{Address: " 10.110.20.1 ", CIDRs: []string{" 10.110.20.99/24 ", "100.91.0.1/10"}},
		{Address: "[fd00::1]", CIDRs: []string{"fd00::f/64"}},
		{Address: "127.0.0.1:5353", CIDRs: []string{}}, // Matches the Node's default listener.
	}
	want := []model.ReverseResolverConfig{
		{Address: "10.110.20.1:53", CIDRs: []string{"10.110.20.0/24", "100.64.0.0/10"}},
		{Address: "[fd00::1]:53", CIDRs: []string{"fd00::/64"}},
		{Address: "127.0.0.1:5353"},
	}
	normalized := Normalize(cfg)
	if !reflect.DeepEqual(normalized.ReverseResolvers, want) {
		t.Fatalf("normalized resolvers = %+v, want %+v", normalized.ReverseResolvers, want)
	}
	if cfg.ReverseResolvers[0].Address != " 10.110.20.1 " || cfg.ReverseResolvers[0].CIDRs[0] != " 10.110.20.99/24 " {
		t.Fatal("Normalize mutated input reverse resolvers")
	}
	result, err := s.Apply(ctx, cfg, model.ApplyOptions{})
	if err != nil || !result.Changed || !slices.Equal(result.Changes, []string{"reverse_resolvers: updated"}) {
		t.Fatalf("apply reverse resolvers = %+v, %v", result, err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(path, v)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	stored, rev, err := reopened.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if rev != result.Revision || !reflect.DeepEqual(stored.ReverseResolvers, want) {
		t.Fatalf("reopened revision %d, resolvers %+v", rev, stored.ReverseResolvers)
	}
	exported, err := ExportYAML(stored, Redacted)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseYAML(exported)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(parsed.ReverseResolvers, want) {
		t.Fatalf("YAML round trip = %+v, want %+v", parsed.ReverseResolvers, want)
	}
	result, err = reopened.Apply(ctx, parsed, model.ApplyOptions{})
	if err != nil || result.Changed || result.Revision != rev {
		t.Fatalf("apply exported YAML = %+v, %v", result, err)
	}
}

func TestReverseResolverValidation(t *testing.T) {
	for _, tc := range []struct{ address, cidr, want string }{
		{address: "resolver.example:53", want: "reverse_resolvers[0].address:"},
		{address: "8.8.8.8", want: "reverse_resolvers[0].address:"},
		{address: "8.8.8.8:53", want: "reverse_resolvers[0].address:"},
		{address: "10.0.0.1:0", want: "reverse_resolvers[0].address:"},
		{address: "10.0.0.1:65536", want: "reverse_resolvers[0].address:"},
		{address: "[fe80::1%eth0]:53", want: "reverse_resolvers[0].address:"},
		{cidr: "0.0.0.0/0", want: "reverse_resolvers[0].cidrs[0]:"},
		{cidr: "::/0", want: "reverse_resolvers[0].cidrs[0]:"},
		{cidr: "8.8.8.0/24", want: "reverse_resolvers[0].cidrs[0]:"},
		{cidr: "fe80::1%eth0/64", want: "reverse_resolvers[0].cidrs[0]:"},
		{cidr: "::ffff:10.0.0.0/104", want: "reverse_resolvers[0].cidrs[0]:"},
		{cidr: "not-a-cidr", want: "reverse_resolvers[0].cidrs[0]:"},
	} {
		t.Run(tc.address+tc.cidr, func(t *testing.T) {
			cfg := DefaultConfig()
			rule := model.ReverseResolverConfig{Address: tc.address}
			if tc.cidr != "" {
				rule.Address = "10.0.0.1"
				rule.CIDRs = []string{tc.cidr}
			}
			cfg.ReverseResolvers = []model.ReverseResolverConfig{rule}
			if err := Validate(cfg); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("validation = %v, want field %s", err, tc.want)
			}
		})
	}
	cfg := DefaultConfig()
	cfg.ReverseResolvers = []model.ReverseResolverConfig{
		{Address: "100.64.0.1", CIDRs: []string{"10.0.0.0/8", "fd00::/64"}},
		{Address: "100.64.0.1:53", CIDRs: []string{"fd00::1/64", " 10.1.0.0/8 ", "fd00::/64"}},
	}
	if err := Validate(cfg); err == nil || !strings.Contains(err.Error(), "reverse_resolvers[1]: duplicate") {
		t.Fatalf("duplicate normalized rule validation = %v", err)
	}
	cfg.ReverseResolvers[1].CIDRs = nil
	if err := Validate(cfg); err != nil {
		t.Fatalf("distinct rules with the same endpoint: %v", err)
	}
	cfg.ReverseResolvers[1].CIDRs = slices.Repeat([]string{"10.0.0.0/8"}, 65)
	if err := Validate(cfg); err == nil || !strings.Contains(err.Error(), "reverse_resolvers[1].cidrs: at most 64 CIDRs") {
		t.Fatalf("CIDR cap validation = %v", err)
	}
	cfg.ReverseResolvers = make([]model.ReverseResolverConfig, 65)
	if err := Validate(cfg); err == nil || !strings.Contains(err.Error(), "reverse_resolvers: at most 64 Reverse Resolvers") {
		t.Fatalf("rule cap validation = %v", err)
	}
}

func TestDefaultSchemaAndKV(t *testing.T) {
	s, _, path := testStore(t)
	ctx := t.Context()
	cfg, revision, err := s.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if revision < 1 || !reflect.DeepEqual(cfg, normalize(DefaultConfig())) {
		t.Fatalf("unexpected default config revision %d: %+v", revision, cfg)
	}
	if len(cfg.VPN.Profiles) != 0 || cfg.Upstream.Hops != model.ThreeHop ||
		cfg.VPN.MinInterval.D() != 15*time.Minute || cfg.VPN.MaxInterval.D() != 45*time.Minute ||
		cfg.HA.Mode != model.HAStandalone || cfg.Telemetry.PersistQueries ||
		cfg.Listeners[0].Address != "127.0.0.1:5353" ||
		!slices.Equal(cfg.Views[0].ClientCIDRs, []string{"127.0.0.0/8", "::1/128"}) {
		t.Fatal("unsafe first boot defaults")
	}
	stat, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if stat.Mode().Perm() != 0600 {
		t.Fatalf("got database mode %o", stat.Mode().Perm())
	}
	for pragma, expected := range map[string]string{"journal_mode": "wal", "user_version": strconv.Itoa(len(migrations)), "foreign_keys": "1", "busy_timeout": "5000"} {
		var got string
		if err := s.db.QueryRowContext(ctx, "PRAGMA "+pragma).Scan(&got); err != nil || got != expected {
			t.Fatalf("PRAGMA %s = %q, expected %q (%v)", pragma, got, expected, err)
		}
	}
	rows, err := s.db.QueryContext(ctx, "SELECT name FROM sqlite_schema WHERE type = 'table'")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var tables []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		tables = append(tables, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	slices.Sort(tables)
	expected := []string{"blocklists", "config_revision", "kv", "listeners", "records", "rules", "settings", "upstream_stamps", "users", "views", "vpn_profiles", "zones"}
	if !slices.Equal(tables, expected) {
		t.Fatal("unexpected tables", tables)
	}

	if value, err := s.KVGet(ctx, "local", "missing"); err != nil || value != nil {
		t.Fatal("expected missing value", err)
	}
	if err := s.KVPut(ctx, "local", "a", []byte{1, 2, 3}); err != nil {
		t.Fatal(err)
	}
	if err := s.KVPut(ctx, "local", "a", []byte{7, 9}); err != nil {
		t.Fatal(err)
	}
	if err := s.KVPut(ctx, "other", "a", []byte{255}); err != nil {
		t.Fatal(err)
	}
	if err := s.KVPut(ctx, "local", "empty", nil); err != nil {
		t.Fatal(err)
	}
	if got, err := s.KVGet(ctx, "local", "a"); err != nil || !bytes.Equal(got, []byte{7, 9}) {
		t.Fatal("KV update was lost", err)
	}
	if err := s.KVDelete(ctx, "local", "empty"); err != nil {
		t.Fatal(err)
	}
	if got, err := s.KVList(ctx, "local"); err != nil || len(got) != 1 || !bytes.Equal(got["a"], []byte{7, 9}) {
		t.Fatal("KV list has unexpected values", err)
	}
	_, afterKV, err := s.Load(ctx)
	if err != nil || afterKV != revision {
		t.Fatal("KV changed config revision", err)
	}
}

func testConfig() *model.Config {
	c := DefaultConfig()
	c.Site = model.SiteConfig{Name: "fixture", BaseDomain: "example.com"}
	c.Listeners = append(c.Listeners, model.ListenerConfig{Name: "tail", Address: "[::1]:8853", Protocol: model.ProtoDoT})
	c.Views = append(c.Views, model.ViewConfig{Name: "tailnet", Listeners: []string{"tail"}, ClientCIDRs: []string{"100.64.0.0/10"}})
	c.Zones = []model.ZoneConfig{
		{Name: "EXAMPLE.COM.", Views: []string{"tailnet"}, Records: []model.RecordConfig{
			{Name: "host", Type: "a", Value: "100.70.80.90"},
			{Name: "host", Type: "AAAA", Value: "2001:db8::5", TTL: 60},
		}},
		{Name: "example.com", Views: []string{"local"}, Records: []model.RecordConfig{
			{Name: "host", Type: "A", Value: "192.0.2.10", Views: []string{"local"}},
		}},
	}
	c.Blocklists = []model.BlocklistConfig{{Name: "b", URL: "https://example.com/list"}, {Name: "a", URL: "file:///data/hosts", Format: "hosts"}}
	c.Rules = []model.RuleConfig{{Rule: "||a.example.com^"}, {Rule: "@@||b.example.com^", Views: []string{"local"}}}
	c.VPN.Profiles = []model.WireGuardProfile{{
		Name: "wg-1", Operator: "provider1", PrivateKey: model.Secret(wgTestKey(2)),
		PresharedKey: model.Secret(wgTestKey(3)), PublicKey: wgTestKey(4), Endpoint: "192.0.2.50:51820",
		Addresses: []string{"10.64.0.2/32"}, AllowedIPs: []string{"0.0.0.0/0", "::/0"},
	}}
	c.VPN.Mullvad = &model.MullvadConfig{PrivateKey: model.Secret(wgTestKey(5)), Addresses: []string{"10.64.0.3/32"}}
	c.Upstream.Relays = []model.HopStamp{
		{Name: "relay-two", Stamp: upstreamtest.RelayStamp("192.0.2.2:443"), Operator: "relay-op"},
		{Name: "relay-one", Stamp: upstreamtest.RelayStamp("192.0.2.1:443"), Operator: "relay-op2"},
	}
	c.Upstream.Resolvers = []model.HopStamp{
		{Name: "resolver", Stamp: upstreamtest.DNSCryptStamp("192.0.2.3:443", make([]byte, 32), "2.dnscrypt-cert.resolver.example"), Operator: "resolver-op"},
	}
	c.TLS.KeyPEM = "private-tls-key-fixture-0987654321"
	c.TLS.ACME = &model.ACMEConfig{Provider: "cloudflare", Credentials: map[string]model.Secret{
		"Z": "private-acme-token-Z-0987654321", "A": "private-acme-token-A-0987654321",
	}}
	c.HA.Token = "private-ha-token-fixture-0987654321"
	c.Auth.Users = []model.UserConfig{
		{Username: "operator", PasswordHash: "$2b$04$abcdefghijklmnopqrstuuK1hrGuk0tstbWrcbsN40dtPMqkbTB66"},
		{Username: "root", PasswordHash: "$argon2id$v=19$m=65536,t=2,p=1$c2FsdC1mb3ItdGVzdA$aGFzaC1ieXRlcy1mb3ItdGVzdA"},
	}
	return c
}

func wgTestKey(b byte) string {
	return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32))
}

func TestApplyYAMLRoundTripAndNoPlaintextOnDisk(t *testing.T) {
	s, v, path := testStore(t)
	ctx := t.Context()
	_, rev, err := s.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	c := testConfig()
	secrets := make(map[string]model.Secret)
	_ = c.EachSecret(func(path, _ string, value model.Secret) (model.Secret, error) {
		secrets[path] = value
		return value, nil
	})
	result, err := s.Apply(ctx, c, model.ApplyOptions{ExpectedRevision: rev})
	if err != nil || !result.Changed || result.Revision != rev+1 {
		t.Fatal("initial apply failed", result, err)
	}
	if !slices.Contains(result.Changes, "zones[example.com]: added") {
		t.Fatal("missing zone change", result.Changes)
	}
	for _, value := range secrets {
		if value != "" && strings.Contains(strings.Join(result.Changes, "\n"), string(value)) {
			t.Fatal("changes disclosed a secret")
		}
	}
	if !c.VPN.Profiles[0].PrivateKey.IsPlaintext() {
		t.Fatal("apply mutated caller config")
	}
	snapshot, revision, err := s.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := snapshot.EachSecret(func(path, aad string, value model.Secret) (model.Secret, error) {
		if secrets[path] == "" {
			return value, nil
		}
		got, err := v.Open(value, aad)
		if err != nil || !bytes.Equal(got, []byte(secrets[path])) {
			return "", fmt.Errorf("invalid stored value at %s", path)
		}
		return value, nil
	}); err != nil {
		t.Fatal(err)
	}
	if snapshot.Zones[0].Records[0].TTL != 300 || snapshot.Zones[0].Records[0].Type != "A" ||
		snapshot.Zones[0].Views[0] != "tailnet" || snapshot.Blocklists[0].Name != "b" ||
		snapshot.Upstream.Relays[0].Name != "relay-two" || snapshot.Auth.Users[0].Username != "operator" {
		t.Fatal("normalization or ordering was lost")
	}

	for _, tc := range []struct {
		name string
		cfg  *model.Config
	}{{"same plaintext", c}, {"same encrypted", snapshot}} {
		if result, err := s.Apply(ctx, tc.cfg, model.ApplyOptions{}); err != nil || result.Changed || result.Revision != revision {
			t.Fatalf("%s applied a change: %+v (%v)", tc.name, result, err)
		}
	}
	for _, mode := range []ExportMode{Redacted, Sealed} {
		data, err := ExportYAML(snapshot, mode)
		if err != nil {
			t.Fatal(err)
		}
		again, err := ExportYAML(snapshot, mode)
		if err != nil || !bytes.Equal(data, again) {
			t.Fatal("YAML export was nondeterministic", err)
		}
		for _, value := range secrets {
			if value != "" && bytes.Contains(data, []byte(value)) {
				t.Fatal("export disclosed a secret")
			}
		}
		if mode == Redacted && (bytes.Contains(data, []byte(model.SealedPrefix)) || !bytes.Contains(data, []byte(model.RedactedMarker))) {
			t.Fatal("redacted export contained ciphertext or omitted markers")
		}
		parsed, err := ParseYAML(data)
		if err != nil {
			t.Fatal(err)
		}
		if result, err := s.Apply(ctx, parsed, model.ApplyOptions{}); err != nil || result.Changed || result.Revision != revision {
			t.Fatal("YAML round trip changed config", result, err)
		}
	}
	samePlaintext := c.Clone()
	alternate, err := v.Seal([]byte(c.HA.Token), model.AADHAToken)
	if err != nil {
		t.Fatal(err)
	}
	samePlaintext.HA.Token = alternate
	if result, err := s.Apply(ctx, samePlaintext, model.ApplyOptions{}); err != nil || result.Changed {
		t.Fatal("alternate envelope for identical plaintext changed config", result, err)
	}

	for _, file := range []string{path, path + "-wal"} {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for secretPath, value := range secrets {
			if value != "" && bytes.Contains(data, []byte(value)) {
				t.Fatalf("%s contains plaintext for %s", filepath.Base(file), secretPath)
			}
		}
	}
	if _, err := s.db.ExecContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)"); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for secretPath, value := range secrets {
		if value != "" && bytes.Contains(raw, []byte(value)) {
			t.Fatalf("checkpoint contains plaintext for %s", secretPath)
		}
	}
	if !bytes.Contains(raw, []byte(snapshot.HA.Token)) {
		t.Fatal("checkpoint did not contain the sealed data")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(path, v)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	loaded, r, err := reopened.Load(ctx)
	if err != nil || r != revision || !reflect.DeepEqual(snapshot, loaded) {
		t.Fatal("reopen changed the config", err)
	}
}

func TestValidationAggregatesAndLeavesRevision(t *testing.T) {
	s, v, _ := testStore(t)
	ctx := t.Context()
	_, revision, err := s.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	c := testConfig()
	c.Listeners = append(c.Listeners, model.ListenerConfig{Name: "dns", Protocol: "invalid", Address: "dns.example.com:53"})
	c.Views = append(c.Views, model.ViewConfig{Name: "bad", Listeners: []string{"absent"}, ClientCIDRs: []string{"invalid"}, Action: "maybe"})
	c.Zones[0].Records[0].Value = "invalid"
	c.Zones[0].Records[1].Type = "NOSUCH"
	c.Zones[1].Views = []string{"tailnet"}
	c.VPN.MinInterval = model.Duration(2 * time.Hour)
	c.VPN.Profiles[0].Endpoint = "vpn.example.com:51820"
	c.VPN.Profiles[0].PublicKey = "short"
	c.VPN.Profiles[0].PrivateKey = "invalid-private-material"
	c.VPN.Profiles[0].PresharedKey = model.RedactedMarker
	c.Upstream.Relays[0].Operator = ""
	c.Upstream.Relays[0].Stamp = ""
	c.HA.Mode = model.HASecondary
	c.HA.PrimaryURL = "https://host.example.com:443"
	c.TLS.KeyPEM, err = v.Seal([]byte("valid encryption, wrong label"), model.AADHAToken)
	if err != nil {
		t.Fatal(err)
	}
	c.Auth.Users[0].PasswordHash, err = v.Seal([]byte("invalid-hash-material"), model.AADPasswordHash)
	if err != nil {
		t.Fatal(err)
	}
	c.Auth.Users[1].PasswordHash = "$argon2id$v=19$m=zero,t=2,p=1$bad$bad"

	result, err := s.Apply(ctx, c, model.ApplyOptions{})
	if err == nil || result.Changed || result.Revision != revision {
		t.Fatal("invalid config applied", result, err)
	}
	for _, path := range []string{
		"listeners[2].name", "listeners[2].protocol", "listeners[2].address",
		"views[2].listeners[0]", "views[2].client_cidrs[0]", "views[2].action",
		"zones[0].records[0].value", "zones[0].records[1].type", "zones[1].views",
		"vpn.max_interval", "vpn.profiles[0].endpoint", "vpn.profiles[0].public_key",
		"vpn.profiles[wg-1].private_key", "vpn.profiles[wg-1].preshared_key",
		"upstream.relays[0].operator", "upstream.relays[0].stamp", "ha.primary_url",
		"tls.key_pem", "auth.users[operator].password_hash", "auth.users[root].password_hash",
	} {
		if !strings.Contains(err.Error(), path) {
			t.Errorf("missing validation path %s, got %v", path, err)
		}
	}
	for _, value := range []string{"invalid-private-material", "invalid-hash-material", string(c.TLS.KeyPEM)} {
		if strings.Contains(err.Error(), value) {
			t.Fatal("validation disclosed a secret")
		}
	}
	_, got, err := s.Load(ctx)
	if err != nil || got != revision {
		t.Fatal("failed apply changed revision", err)
	}
}

func TestConcurrentApplyDryRunAndWatch(t *testing.T) {
	s, v, path := testStore(t)
	ctx := t.Context()
	_, revision, err := s.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ch, unsubscribe := s.Watch()
	defer unsubscribe()
	c := DefaultConfig()
	c.Site.Name = "dry run"
	dry, err := s.Apply(ctx, c, model.ApplyOptions{DryRun: true, ExpectedRevision: revision})
	if err != nil || !dry.Changed || dry.Revision != revision {
		t.Fatal("dry run did not report preview", dry, err)
	}
	select {
	case <-ch:
		t.Fatal("unexpected dry-run notification")
	default:
	}
	other, err := Open(path, v)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()

	const count = 20
	results := make(chan error, count)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range count {
		wg.Go(func() {
			<-start
			c := DefaultConfig()
			c.Site.Name = fmt.Sprintf("writer %d", i)
			dst := s
			if i%2 == 1 {
				dst = other
			}
			_, err := dst.Apply(ctx, c, model.ApplyOptions{ExpectedRevision: revision})
			results <- err
		})
	}
	close(start)
	wg.Wait()
	close(results)
	var commits int
	for err := range results {
		if err == nil {
			commits++
		} else if !errors.Is(err, model.ErrRevisionConflict) {
			t.Fatal(err)
		}
	}
	if commits != 1 {
		t.Fatalf("%d concurrent writers committed with the same expected revision", commits)
	}

	for i := range count {
		c.Site.Name = fmt.Sprintf("update %d", i)
		if _, err := s.Apply(ctx, c, model.ApplyOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	_, latest, err := s.Load(ctx)
	if err != nil || latest != revision+1+count {
		t.Fatal("wrong final revision", latest, err)
	}
	select {
	case r := <-ch:
		if latest != r {
			t.Fatal("watch did not retain newest revision", r)
		}
	default:
		t.Fatal("watch failed to signal")
	}
	select {
	case <-ch:
		t.Fatal("watch failed to coalesce")
	default:
	}
	unsubscribe()
	unsubscribe()
	if _, ok := <-ch; ok {
		t.Fatal("unsubscribed channel still open")
	}
	onClose, _ := s.Watch()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, ok := <-onClose; ok {
		t.Fatal("watch channel remained open after close")
	}
}

func TestStrictYAMLAndExplicitEmptyCollections(t *testing.T) {
	s, _, _ := testStore(t)
	ctx := t.Context()
	failures := []string{
		"version: 1\nsite: {wrong_field: test}\n", "zones: [{name: example.com, records: [{unknown: 1}]}]\n",
		"vpn: {min_interval: tomorrow}\n", "site: {}\n---\nsite: {}\n", "null\n",
	}
	for _, input := range failures {
		if _, err := ParseYAML([]byte(input)); err == nil {
			t.Fatal("accepted invalid configuration YAML")
		}
	}
	if _, err := ExportYAML(testConfig(), Sealed); err == nil {
		t.Fatal("sealed export accepted unencrypted secrets")
	}
	cfg, err := ParseYAML([]byte("listeners: []\nviews: []\n"))
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.Apply(ctx, cfg, model.ApplyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	got, rev, err := s.Load(ctx)
	if err != nil || len(got.Listeners) != 0 || len(got.Views) != 0 {
		t.Fatal("explicit empty collections gained defaults", err)
	}
	data, err := ExportYAML(got, Sealed)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseYAML(data)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := s.Apply(ctx, parsed, model.ApplyOptions{}); err != nil || result.Changed || result.Revision != rev {
		t.Fatal("explicit empty collections did not round-trip", result, err)
	}
}

func TestRedactedSecretsTrackNamesAcrossOrderChanges(t *testing.T) {
	s, v, _ := testStore(t)
	ctx := t.Context()
	c := testConfig()
	first, err := s.Apply(ctx, c, model.ApplyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	next := c.Redacted()
	slices.Reverse(next.Auth.Users)
	upd, err := s.Apply(ctx, next, model.ApplyOptions{})
	if err != nil || !upd.Changed || upd.Revision != first.Revision+1 || !slices.Contains(upd.Changes, "auth.users: reordered") {
		t.Fatal("reorder did not apply", upd, err)
	}
	got, rev, err := s.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for i, u := range got.Auth.Users {
		plain, err := v.Open(u.PasswordHash, model.AADPasswordHash)
		if err != nil || u.Username != c.Auth.Users[1-i].Username ||
			!bytes.Equal(plain, []byte(c.Auth.Users[1-i].PasswordHash)) {
			t.Fatal("redaction resolved by index instead of username", err)
		}
	}

	other, err := vault.NewFromKey(bytes.Repeat([]byte{99}, 32))
	if err != nil {
		t.Fatal(err)
	}
	next.HA.Token, err = other.Seal([]byte("foreign vault secret"), model.AADHAToken)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := s.Apply(ctx, next, model.ApplyOptions{}); err == nil || result.Revision != rev || !strings.Contains(err.Error(), "ha.token") {
		t.Fatal("foreign envelope accepted", result, err)
	}
	next.HA.Token = model.Secret("enc:v2:AA==")
	if _, err := s.Apply(ctx, next, model.ApplyOptions{}); err == nil {
		t.Fatal("unknown envelope version accepted")
	}
}

func TestSQLWriteFailureRollsBackConfigAndRevision(t *testing.T) {
	s, _, _ := testStore(t)
	ctx := t.Context()
	before, revision, err := s.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, `CREATE TRIGGER fail_user_write BEFORE INSERT ON users
		BEGIN SELECT RAISE(ABORT, 'test failure'); END`); err != nil {
		t.Fatal(err)
	}
	result, err := s.Apply(ctx, testConfig(), model.ApplyOptions{})
	if err == nil || result.Changed || result.Revision != revision {
		t.Fatal("SQL failure did not fail apply", result, err)
	}
	after, gotRev, err := s.Load(ctx)
	if err != nil || gotRev != revision || !reflect.DeepEqual(before, after) {
		t.Fatal("partially written config survived rollback", err)
	}
}

func TestPersistPathMustBeFilename(t *testing.T) {
	for _, name := range []string{"", "queries.jsonl", ".", "..", "../vault.key", "/var/lib/blind-compass/vault.key", "logs/queries", `logs\queries`} {
		cfg := DefaultConfig()
		cfg.Telemetry.PersistQueries = true
		cfg.Telemetry.PersistPath = name
		err := Validate(cfg)
		wantOK := name == "" || name == "queries.jsonl"
		if (err == nil) != wantOK {
			t.Errorf("persist_path %q: %v", name, err)
		}
	}
}

func TestZoneFileValidationIsConfinedAndBounded(t *testing.T) {
	s, _, db := testStore(t)
	dir := filepath.Join(filepath.Dir(db), "zones")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(filepath.Dir(db), "outside.zone")
	for _, path := range []string{outside, filepath.Join(dir, "good.zone")} {
		if err := os.WriteFile(path, []byte("@ IN A 192.0.2.1\n"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(outside, filepath.Join(dir, "escape.zone")); err != nil {
		t.Fatal(err)
	}
	large := filepath.Join(dir, "large.zone")
	if err := os.WriteFile(large, bytes.Repeat([]byte("; padding\n"), (4<<20)/10+1), 0600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		path string
		ok   bool
	}{
		{"good.zone", true},
		{filepath.Join(dir, "good.zone"), true},
		{outside, false},
		{"../outside.zone", false},
		{"escape.zone", false},
		{large, false},
	} {
		cfg := DefaultConfig()
		cfg.Zones = []model.ZoneConfig{{Name: "example.com", File: tc.path}}
		_, err := s.Apply(t.Context(), cfg, model.ApplyOptions{DryRun: true})
		if (err == nil) != tc.ok {
			t.Errorf("zone file %q: %v", tc.path, err)
		}
	}
	cfg := DefaultConfig()
	cfg.Zones = []model.ZoneConfig{{Name: "example.com", File: "missing.zone"}}
	if err := Validate(cfg); err != nil {
		t.Errorf("offline validation requires zone files: %v", err)
	}
	cfg.Zones[0].File = "../outside.zone"
	if err := Validate(cfg); err == nil {
		t.Error("offline validation accepted traversal")
	}
}

func TestODoHRequiresDNSCrypt(t *testing.T) {
	cfg := DefaultConfig()
	cfg.Upstream.Protocols = []string{"odoh"}
	if err := Validate(cfg); err == nil || !strings.Contains(err.Error(), "dnscrypt") || !strings.Contains(err.Error(), "hostnames") {
		t.Errorf("expected DNSCrypt hostname resolution requirement, got %v", err)
	}
	cfg.Upstream.Protocols = []string{"odoh", "dnscrypt"}
	if err := Validate(cfg); err != nil {
		t.Fatal(err)
	}
}

func TestODoHShareYAMLRoundTrip(t *testing.T) {
	s, _, _ := testStore(t)
	for _, tc := range []struct {
		yaml string
		want int
	}{
		{"", 50},
		{"  odoh_share: 0\n", 0},
		{"  odoh_share: 50\n", 50},
		{"  odoh_share: 100\n", 100},
	} {
		cfg, err := ParseYAML([]byte("upstream:\n  protocols: [dnscrypt, odoh]\n" + tc.yaml))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.Apply(t.Context(), cfg, model.ApplyOptions{}); err != nil {
			t.Fatal(err)
		}
		saved, _, err := s.Load(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		exported, err := ExportYAML(saved, Redacted)
		if err != nil {
			t.Fatal(err)
		}
		roundTrip, err := ParseYAML(exported)
		if err != nil || roundTrip.Upstream.ODoHShare == nil || *roundTrip.Upstream.ODoHShare != tc.want {
			t.Fatalf("odoh_share %d was not preserved: %v", tc.want, err)
		}
	}
}

func TestUpstreamMinimumPoolSizeOnApplyAndLoad(t *testing.T) {
	s, _, _ := testStore(t)
	ctx := t.Context()
	cfg := DefaultConfig()
	cfg.Upstream.PoolSize = 1
	if _, err := s.Apply(ctx, cfg, model.ApplyOptions{}); err == nil || !strings.Contains(err.Error(), "upstream.pool_size") {
		t.Fatalf("applying a one-route pool = %v", err)
	}

	// Simulate settings written by an older daemon, before the new validation.
	raw, err := json.Marshal(cfg.Upstream)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, "UPDATE settings SET value = ? WHERE key = 'upstream'", raw); err != nil {
		t.Fatal(err)
	}
	got, _, err := s.Load(ctx)
	if err != nil || got.Upstream.PoolSize != 2 {
		t.Fatalf("legacy pool size was not clamped: %+v, %v", got, err)
	}
	if err := Validate(got); err != nil {
		t.Fatalf("clamped configuration is invalid: %v", err)
	}
}

func TestConfigResourceLimits(t *testing.T) {
	for _, tc := range []struct {
		path string
		set  func(*model.Config)
	}{
		{"telemetry.ring_size", func(c *model.Config) { c.Telemetry.RingSize = 1_000_001 }},
		{"cache.max_entries", func(c *model.Config) { c.Cache.MaxEntries = 1 << 30 }},
		{"cache.stale_max_age", func(c *model.Config) { c.Cache.StaleMaxAge = model.Duration(365 * 24 * time.Hour) }},
		{"cache.stale_ttl", func(c *model.Config) { c.Cache.StaleTTL = 1 << 31 }},
		{"cache.max_ttl", func(c *model.Config) { c.Cache.MaxTTL = 1 << 31 }},
		{"blocking.ttl", func(c *model.Config) { c.Blocking.TTL = 1 << 31 }},
		{"blocking.refresh_interval", func(c *model.Config) { c.Blocking.RefreshInterval = model.Duration(365 * 24 * time.Hour) }},
		{"vpn.scatter_tunnels", func(c *model.Config) { c.VPN.ScatterTunnels = 1 << 30 }},
		{"vpn.max_interval", func(c *model.Config) { c.VPN.MaxInterval = model.Duration(365 * 24 * time.Hour) }},
		{"vpn.drain_grace", func(c *model.Config) { c.VPN.DrainGrace = model.Duration(24 * time.Hour) }},
		{"upstream.pool_size", func(c *model.Config) { c.Upstream.PoolSize = 1 << 30 }},
		{"upstream.odoh_share", func(c *model.Config) { c.Upstream.ODoHShare = new(-1) }},
		{"upstream.odoh_share", func(c *model.Config) { c.Upstream.ODoHShare = new(101) }},
		{"upstream.pool_size", func(c *model.Config) { c.Upstream.PoolSize, c.Upstream.Protocols = 1, []string{"dnscrypt", "odoh"} }},
		{"without a fixed suffix", func(c *model.Config) {
			for i := range 1001 {
				c.Rules = append(c.Rules, model.RuleConfig{Rule: fmt.Sprintf("||r%d.*^", i)})
			}
		}},
		{"upstream.max_rtt_ms", func(c *model.Config) { c.Upstream.MaxRTTMillis = 1 << 30 }},
		{"upstream.backup_max_rtt_ms", func(c *model.Config) { c.Upstream.BackupMaxRTTMillis = c.Upstream.MaxRTTMillis - 1 }},
		{"upstream.backup_max_rtt_ms", func(c *model.Config) { c.Upstream.BackupMaxRTTMillis = 30_001 }},
		{"upstream.retry_after", func(c *model.Config) { c.Upstream.RetryAfter = model.Duration(24 * time.Hour) }},
	} {
		cfg := DefaultConfig()
		tc.set(cfg)
		if err := Validate(cfg); err == nil || !strings.Contains(err.Error(), tc.path) {
			t.Errorf("%s: expected a resource limit error, got %v", tc.path, err)
		}
	}
}

func TestValidationCompilesEffectiveZone(t *testing.T) {
	s, _, db := testStore(t)
	dir := filepath.Join(filepath.Dir(db), "zones")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	conflict := "host IN A 192.0.2.1\nhost IN CNAME other\n"
	if err := os.WriteFile(filepath.Join(dir, "conflict.zone"), []byte(conflict), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.Zones = []model.ZoneConfig{{Name: "example.test", Raw: conflict}}
	if err := Validate(cfg); err == nil {
		t.Error("offline check accepted incompatible RRsets")
	}
	if _, err := s.Apply(t.Context(), cfg, model.ApplyOptions{}); err == nil {
		t.Error("Apply accepted an invalid inline zone")
	}
	cfg.Zones[0].File, cfg.Zones[0].Raw = "conflict.zone", ""
	if _, err := s.Apply(t.Context(), cfg, model.ApplyOptions{}); err == nil {
		t.Error("Apply accepted an invalid file-backed zone")
	}
}

func TestQueryHistoryValidation(t *testing.T) {
	for _, tc := range []struct {
		disabled, persistent bool
		days                 int
		want                 string
	}{
		{disabled: true},
		{persistent: true},
		{persistent: true, days: 3650},
		{disabled: true, persistent: true, want: "telemetry.persist_queries: cannot persist queries when telemetry.disable_history is enabled"},
		{days: -1, want: "telemetry.retention_days: must be between 0 and 3650"},
		{days: 3651, want: "telemetry.retention_days: must be between 0 and 3650"},
	} {
		cfg := DefaultConfig()
		cfg.Telemetry.DisableHistory = tc.disabled
		cfg.Telemetry.PersistQueries = tc.persistent
		cfg.Telemetry.RetentionDays = tc.days
		err := Validate(cfg)
		if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
			t.Errorf("%+v: %v", tc, err)
		}
	}
}
