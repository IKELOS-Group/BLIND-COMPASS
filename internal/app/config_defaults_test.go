package app

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"blind-compass/internal/model"
	"blind-compass/internal/store"
)

// A config stored before a setting existed reads back with the value in effect,
// without being rewritten and without counting as a change when sent back.
func TestConfigGetFillsSettingsAddedLater(t *testing.T) {
	dir := t.TempDir()
	var token bytes.Buffer
	a, err := New(Options{DataDir: dir, ControlAddr: "127.0.0.1:0", SetupTokenWriter: &token})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	cfg := testConfig("127.0.0.1:0")
	cfg.Upstream.MaxRTTMillis, cfg.Upstream.BackupMaxRTTMillis = 700, 800
	apply(t, a, cfg)
	if err := a.Start(context.Background()); err != nil {
		t.Fatal(err)
	}

	// Setting up the account writes the config, so it comes first.
	cli := newAPIClient(t, a, "")
	for line := range strings.Lines(token.String()) {
		if _, path, ok := strings.Cut(line, "first-run setup token file (one-time use): "); ok {
			setup, err := readFileTrim(strings.TrimSpace(path))
			if err != nil {
				t.Fatal(err)
			}
			cli.setupAndLogin(setup, "admin", "super-secret-password-1")
		}
	}
	db, err := sql.Open("sqlite", filepath.Join(dir, "blind-compass.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	stored := func() (s string) {
		t.Helper()
		if err := db.QueryRow("SELECT CAST(value AS TEXT) FROM settings WHERE key='upstream'").Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	if _, err := db.Exec(`UPDATE settings SET value=CAST(json_remove(CAST(value AS TEXT), '$.backup_max_rtt_ms', '$.odoh_share') AS BLOB) WHERE key='upstream'`); err != nil {
		t.Fatal(err)
	}
	old := stored()
	if strings.Contains(old, "backup_max_rtt_ms") || strings.Contains(old, "odoh_share") {
		t.Fatalf("stored upstream = %s", old)
	}

	resp := cli.do(http.MethodGet, "/api/v1/config", nil, nil)
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	var reply struct {
		Config model.Config `json:"config"`
	}
	if err := json.Unmarshal(body, &reply); err != nil {
		t.Fatalf("%d: %s", resp.StatusCode, body)
	}
	u := reply.Config.Upstream
	// The backup limit is never below the latency limit.
	if u.BackupMaxRTTMillis != 700 || u.ODoHShare == nil || *u.ODoHShare != model.DefaultODoHShare {
		t.Fatalf("upstream = %+v", u)
	}

	loaded, _, err := a.store.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	result, err := a.store.Apply(t.Context(), loaded, model.ApplyOptions{DryRun: true})
	if err != nil || result.Changed {
		t.Fatalf("sending it back: %+v, %v", result, err)
	}
	exported, err := store.ExportYAML(loaded, store.Redacted)
	if err != nil || !strings.Contains(string(exported), "backup_max_rtt_ms: 700") || !strings.Contains(string(exported), "odoh_share: 50") {
		t.Fatalf("export: %v\n%s", err, exported)
	}
	if got := stored(); got != old {
		t.Fatalf("reading rewrote the config: %s", got)
	}
}
