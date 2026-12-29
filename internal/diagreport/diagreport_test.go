package diagreport

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"blind-compass/internal/catalog"
	"blind-compass/internal/model"
)

func TestProtectionProfiles(t *testing.T) {
	cfg := &model.Config{Blocklists: []model.BlocklistConfig{
		{Name: "exceptions", Allow: true},
		{Name: "user list", URL: "file:///custom.txt", Disabled: true},
		{Name: "old", Catalog: "adguard-dns"},
	}}
	for _, id := range []string{model.ProfileEssential, model.ProfileBalanced, model.ProfileStrict} {
		if err := ApplyProtectionProfile(cfg, id); err != nil {
			t.Fatal(err)
		}
		for _, p := range cfg.Protections.Enabled {
			if _, ok := catalog.ProtectionByID(p); !ok {
				t.Errorf("unknown protection %q", p)
			}
		}
		if cfg.Blocklists[0].Name != "exceptions" || cfg.Blocklists[1].Name != "user list" {
			t.Fatalf("profile %s clobbered a custom list", id)
		}
		for _, l := range cfg.Blocklists[2:] {
			entry, ok := catalog.Lookup(l.Catalog)
			if !ok || l.URL != entry.URL || l.Name != entry.Name || l.Format != entry.Format || l.Catalog == "adguard-dns" {
				t.Errorf("profile %s has wrong Catalog subscription: %+v", id, l)
			}
		}
		slices.Reverse(cfg.Protections.Enabled)
		slices.Reverse(cfg.Blocklists[2:])
		if got := DetectProtectionProfile(cfg); got != id {
			t.Errorf("detected %s, want %s", got, id)
		}
	}
	cfg.Blocklists[1].Disabled = false
	if DetectProtectionProfile(cfg) != model.ProfileCustom {
		t.Error("active custom blocklist did not produce a custom profile")
	}
	if err := ApplyProtectionProfile(cfg, model.ProfileDisabled); err != nil || DetectProtectionProfile(cfg) != model.ProfileDisabled {
		t.Fatalf("failed to disable filtering: %v", err)
	}
	if err := ApplyProtectionProfile(cfg, model.ProfileCustom); err != nil || cfg.Blocking.Disabled || len(cfg.Blocklists) != 3 {
		t.Fatalf("failed to re-enable filtering without changing lists: %v", err)
	}
	if err := ApplyProtectionProfile(cfg, "unknown"); err == nil {
		t.Error("accepted an unknown profile")
	}
}

func TestQueryHistoryModes(t *testing.T) {
	cfg := &model.Config{}
	for _, tc := range []struct {
		mode       string
		days, want int
	}{
		{model.HistoryMaxPrivacy, 0, 0},
		{model.HistoryStandard, 0, 0},
		{model.HistoryPersistent, 0, 7},
		{model.HistoryPersistent, 30, 30},
		{model.HistoryStandard, 0, 0},
	} {
		if err := ApplyQueryHistoryMode(cfg, tc.mode, tc.days); err != nil {
			t.Fatal(err)
		}
		if mode, days := DetectQueryHistoryMode(cfg.Telemetry); mode != tc.mode || days != tc.want {
			t.Errorf("mode %s resulted in %s/%d, want %s/%d", tc.mode, mode, days, tc.mode, tc.want)
		}
	}
	before := cfg.Telemetry
	for _, days := range []int{-1, 3651} {
		if err := ApplyQueryHistoryMode(cfg, model.HistoryPersistent, days); err == nil || cfg.Telemetry != before {
			t.Errorf("invalid retention %d changed telemetry: %v", days, err)
		}
	}
	if cfg.Telemetry.RingSize != 2000 {
		t.Errorf("unexpected default ring size %d", cfg.Telemetry.RingSize)
	}
}

func TestListReadiness(t *testing.T) {
	cfg := &model.Config{
		Protections: model.ProtectionsConfig{Enabled: []string{"threat-intel", "idn-homographs", "dynamic-dns"}},
		Blocklists:  []model.BlocklistConfig{{Name: "waiting"}, {Name: "cached"}, {Name: "disabled", Disabled: true}},
	}
	protections := model.ProtectionsStatus{Protections: []model.ProtectionStatus{
		{ID: "threat-intel", State: model.ProtectionFailed},
		{ID: "dynamic-dns", State: model.ProtectionActive, Rules: 3},
	}}
	lists := []model.ListStatus{{Name: "cached", Rules: 20, LastError: "refresh failed"}}
	got := SummarizeListReadiness(cfg, protections, lists)
	if got.Ready || got.Total != 4 || got.Active != 2 || got.Waiting != 1 || got.Failed != 1 {
		t.Fatalf("incorrect readiness: %+v", got)
	}
	cfg.Blocking.Disabled = true
	if got := SummarizeListReadiness(cfg, protections, lists); !got.Ready || got.Total != 0 {
		t.Fatalf("disabled filtering is waiting on lists: %+v", got)
	}
}

func TestEvaluateAndPreflight(t *testing.T) {
	in := Input{
		DataDir: filepath.Join(t.TempDir(), "absent"),
		Config:  &model.Config{VPN: model.VPNConfig{Mullvad: &model.MullvadConfig{}}},
		Daemon: model.DaemonStatus{Listeners: []model.ListenerStatus{{
			ListenerConfig: model.ListenerConfig{Address: "192.168.1.1:53", Protocol: model.ProtoDNS}, Running: true,
		}}},
		Egress: model.EgressStatus{Healthy: true, Tunnels: []model.TunnelStatus{{State: model.TunnelActive}}},
		Upstream: model.UpstreamStatus{Hops: model.ThreeHop, Routes: []model.RouteStatus{{
			State: "active", RouteInfo: model.RouteInfo{
				Protocol: "odoh", VPNOperator: "a", RelayOperator: "b", ResolverOperator: "c",
			},
		}}},
		HomeLAN: &model.HomeLANInfo{Enabled: true, IP: "192.168.1.1", Port: 8053},
	}
	report := Evaluate(in)
	var ids, states []string
	for _, check := range report.Checks {
		ids = append(ids, check.ID)
		states = append(states, check.Status)
	}
	if !slices.Equal(ids, []string{
		model.CheckConnectivity, model.CheckTunnelHealth, model.CheckPrivateResolution, model.CheckOperatorSeparation,
		model.CheckListReadiness, model.CheckDNSListeners, model.CheckStorage, model.CheckDNSSEC,
	}) || !slices.Equal(states, []string{"ok", "ok", "ok", "ok", "ok", "ok", "bad", "warn"}) || report.Overall != "bad" {
		t.Fatalf("unexpected order or health: %+v", report)
	}
	in.Daemon.DirectEgress = true
	checks := BuildPreflight(in)
	if len(checks) != 6 || checks[3].ID != "port53" || checks[3].Status != "ok" ||
		!strings.Contains(checks[3].Summary, "already") || checks[4].Status != "ok" || checks[5].Status != "warn" {
		t.Fatalf("unexpected preflight: %+v", checks)
	}
	probe := model.PreflightCheck{ID: "port53", Status: "warn", Summary: "Probe result"}
	in.Port53Check = &probe
	if got := BuildPreflight(in)[3]; got != probe {
		t.Errorf("explicit preflight result was discarded: %+v", got)
	}
	in.Upstream.Routes[0].RelayOperator = "a"
	if got := Evaluate(in).Checks[3]; got.Status != "bad" {
		t.Errorf("common operators accepted: %+v", got)
	}
}

func TestOperatorSeparationReportsMissingRoutePair(t *testing.T) {
	in := Input{
		Upstream: model.UpstreamStatus{
			Hops: model.TwoHop,
			Routes: []model.RouteStatus{{
				State: "active", RouteInfo: model.RouteInfo{TunnelID: "wg-1", Protocol: "dnscrypt",
					VPNOperator: "vpn", ResolverOperator: "resolver"},
			}},
			Stranded: map[string]model.RouteReport{
				"wg-1": {Admitted: 1, Fault: model.FaultInsufficientDisjointRoutes},
			},
		},
		Events: []model.Event{{Kind: "route", Code: string(model.FaultInsufficientDisjointRoutes)}},
	}
	check := operatorSeparation(in.Upstream)
	if check.Status != "warn" || !strings.Contains(check.Summary, "two operator-disjoint") {
		t.Fatalf("route minimum warning = %+v", check)
	}
	if got := privateResolution(in); got.Status != "bad" {
		t.Fatalf("a stranded tunnel counted as serving private resolution: %+v", got)
	}
	var events strings.Builder
	writeEvents(&events, in)
	if !strings.Contains(events.String(), string(model.FaultInsufficientDisjointRoutes)) {
		t.Fatalf("missing degraded code from sanitized events: %s", events.String())
	}
}

func TestSupportReportExplainsSeparationEvents(t *testing.T) {
	for code, explanation := range map[string]string{
		"network_unknown":              "A relay or resolver address was not found in the built-in network table.",
		"network_overlap":              "The relay and resolver share a network.",
		"vpn_network_unknown":          "The VPN endpoint address was not found in the built-in network table.",
		"vpn_network_overlap":          "The VPN endpoint shares a network with another hop.",
		"insufficient_disjoint_routes": "The tunnel needs two routes, and no operator may appear in both of them in any role.",
		"odoh_key_disagreement":        "VPN exits returned different ODoH keys. New confirmations are paused for one hour.",
	} {
		var out strings.Builder
		writeEvents(&out, Input{Events: []model.Event{{Kind: "route", Code: code, Message: "private message"}}})
		if !strings.Contains(out.String(), " / "+code+" ") || !strings.Contains(out.String(), explanation) || strings.Contains(out.String(), "private message") {
			t.Errorf("separation event %q was not safely explained: %s", code, out.String())
		}
	}
}

func TestSupportReportSanitization(t *testing.T) {
	now := time.Date(2026, 12, 28, 12, 30, 45, 0, time.UTC)
	cfg := &model.Config{Blocklists: []model.BlocklistConfig{
		{Catalog: "hagezi-normal"},
		{Name: "custom", URL: "https://username:password@custom.example/list"},
		{Name: "local", URL: "file:///hidden/local.txt"},
	}}
	in := Input{
		Now: now, Config: cfg,
		Daemon: model.DaemonStatus{Version: "0.1.0-alpha.1", ConfigError: "vault-key-secret on 127.0.0.1:8053",
			Listeners: []model.ListenerStatus{{ListenerConfig: model.ListenerConfig{Protocol: model.ProtoDNS, Address: "[::1]:53"}}}},
		Egress: model.EgressStatus{Tunnels: []model.TunnelStatus{{
			TunnelInfo: model.TunnelInfo{Operator: "mullvad"}, Endpoint: "100.64.1.2:51820",
		}}},
		Lists: []model.ListStatus{{Catalog: "hagezi-normal", Rules: 25}},
		Events: []model.Event{{
			Last: now, Level: model.EventWarn, Kind: "tunnel", Code: "no_reply",
			Subject: "client.home.arpa",
			Message: "Bearer token-secret and query.example at [2001:db8::2]:443 from 10.0.0.3:53",
		}, {
			Last: now, Kind: "sensitive-kind", Code: "sensitive-code",
		}, {
			Last: now, Level: model.EventWarn, Kind: "route", Code: "dnssec",
		}},
		BackupSchedule: &model.BackupScheduleStatus{Enabled: true, LastFile: "sensitive-filename", LastError: "sensitive-error"},
	}
	got := BuildSupportReport(in)
	if got.Product != model.FullProductName || got.Filename != "blind-compass-support-20261228T123045Z.txt" ||
		got.Version != "0.1.0-alpha.1" || len(got.Diagnostics.Checks) != 8 || len(got.Included) == 0 || len(got.Redacted) == 0 {
		t.Fatalf("unexpected report metadata: %+v", got)
	}
	for _, secret := range []string{"client.home.arpa", "127.0.0.1", "::1", "2001:db8::2", "10.0.0.3", "100.64.1.2", "username", "password@",
		"custom.example", "/hidden", "token-secret", "vault-key-secret", "query.example", "sensitive-kind", "sensitive-code", "sensitive-filename", "sensitive-error"} {
		if strings.Contains(got.Text, secret) {
			t.Errorf("report exposed %q", secret)
		}
		for _, check := range got.Diagnostics.Checks {
			if strings.Contains(check.Summary+check.Detail+check.Remediation, secret) {
				t.Errorf("structured diagnostics exposed %q", secret)
			}
		}
	}
	for _, want := range []string{"<loopback>:53", "<loopback>:8053", "<redacted-ip>:443", "<cgnat-ip>:51820", "<private-ip>:53",
		"<custom-https-url>", "<local-file-url>", "hagezi-normal: 25 rules", "mullvad", "no_reply", "route / dnssec"} {
		if !strings.Contains(got.Text, want) {
			t.Errorf("report missing %q", want)
		}
	}
}

func TestMaskAddress(t *testing.T) {
	for _, addr := range []string{"::ffff:127.0.0.1", "127.0.0.1", "::1"} {
		if maskAddress(addr) != "<loopback>" {
			t.Errorf("not masked as loopback: %s", addr)
		}
	}
	if got := maskedAddresses("IP:10.0.0.1:53"); !slices.Equal(got, []string{"<private-ip>:53"}) {
		t.Errorf("labeled IPv4 address wasn't masked: %v", got)
	}
}
