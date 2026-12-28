package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"blind-compass/internal/backup"
	"blind-compass/internal/model"
	"blind-compass/internal/store"
	"blind-compass/internal/vault"
)

const cliBackupPassword = "backup-cli-password"

func TestBackupCLI(t *testing.T) {
	t.Setenv("BLIND_COMPASS_TOKEN", "")
	t.Setenv("BLIND_COMPASS_BACKUP_PASSWORD", "")
	source := t.TempDir()
	t.Setenv("BLIND_COMPASS_DATA_DIR", source)
	v, err := vault.Open(filepath.Join(source, "vault.key"))
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(source, "blind-compass.db"), v)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	cfg := store.DefaultConfig()
	cfg.Site.Name = "CLI source"
	if _, err := st.Apply(t.Context(), cfg, model.ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	mgr, err := backup.NewManager(backup.Options{DataDir: source, Store: st, Vault: v})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.UpdateSchedule(t.Context(), model.BackupScheduleUpdate{
		Enabled: true, Password: cliBackupPassword,
	}); err != nil {
		t.Fatal(err)
	}

	runBackup := func(input string, args ...string) string {
		t.Helper()
		var stdout, stderr bytes.Buffer
		if code := run(append([]string{"backup"}, args...), strings.NewReader(input), &stdout, &stderr); code != 0 {
			t.Fatalf("%v returned %d: %s", args, code, stderr.String())
		}
		if strings.Contains(stdout.String()+stderr.String(), cliBackupPassword) {
			t.Fatal("CLI exposed the backup password")
		}
		return strings.TrimSpace(stdout.String())
	}
	pre := runBackup("", "create", "--pre-upgrade")
	if !strings.HasPrefix(pre, filepath.Join(source, "backups", "blind-compass-pre-upgrade-")) {
		t.Fatalf("unexpected pre-upgrade backup path: %s", pre)
	}
	if listing := runBackup("", "list", "--data-dir", source); !strings.Contains(listing, filepath.Base(pre)) {
		t.Fatalf("list did not show the stored backup: %s", listing)
	}

	target := t.TempDir()
	out := filepath.Join(target, "manual.bcbak")
	if got := runBackup("  "+cliBackupPassword+"\r\nignored line\n", "create", "-o", out, "--password-stdin"); got != out {
		t.Fatalf("unexpected export path: %s", got)
	}
	if info, err := os.Stat(out); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("export must be private: %v", err)
	}
	passwordFile := filepath.Join(target, "password")
	if err := os.WriteFile(passwordFile, []byte(cliBackupPassword+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if got := runBackup("", "verify", "-f", out, "--password-file", passwordFile); !strings.Contains(got, "Verified manual backup") ||
		!strings.Contains(got, "CLI source") {
		t.Fatalf("unexpected verify output: %s", got)
	}

	dest := filepath.Join(target, "fresh-node")
	var stderr bytes.Buffer
	if code := cmdBackup([]string{"restore", "-f", out, "--data-dir", dest, "--password-stdin"},
		strings.NewReader("a wrong password\n"), io.Discard, &stderr); code == 0 {
		t.Fatal("restore accepted the wrong password")
	}
	if _, err := os.Stat(dest); !os.IsNotExist(err) {
		t.Fatalf("invalid restore created destination state: %v", err)
	}
	t.Setenv("BLIND_COMPASS_BACKUP_PASSWORD", cliBackupPassword)
	if got := runBackup("", "restore", "-f", out, "--data-dir", dest); !strings.Contains(got, "Restored manual backup") {
		t.Fatalf("unexpected restore output: %s", got)
	}
	dstVault, err := vault.Open(filepath.Join(dest, "vault.key"))
	if err != nil {
		t.Fatal(err)
	}
	dst, err := store.Open(filepath.Join(dest, "blind-compass.db"), dstVault)
	if err != nil {
		t.Fatal(err)
	}
	defer dst.Close()
	restored, _, err := dst.Load(t.Context())
	if err != nil || restored.Site.Name != cfg.Site.Name {
		t.Fatalf("unexpected restored site: %v", err)
	}
	for _, args := range [][]string{
		{"verify", "-f", out, "--password=" + cliBackupPassword},
		{"verify", "-f", out, "--password-stdin", "--password-file", passwordFile},
	} {
		stderr.Reset()
		if code := cmdBackup(args, strings.NewReader(cliBackupPassword), io.Discard, &stderr); code != 2 {
			t.Fatalf("invalid password arguments returned %d", code)
		}
		if strings.Contains(stderr.String(), cliBackupPassword) {
			t.Fatal("flag error exposed the backup password")
		}
	}
}

type backupRoundTripper func(*http.Request) (*http.Response, error)

func (f backupRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestBackupCLIRemoteRequests(t *testing.T) {
	const filename = "blind-compass-pre-upgrade-20261228T110000Z.bcbak"
	const encrypted = "{\"format\":\"ikelos-blind-compass-backup\"}"
	for _, tc := range []struct {
		name, method, path, kind, reply, want string
	}{
		{"list", "GET", backupsAPI, "", fmt.Sprintf(`{"files":[{"filename":%q}]}`, filename), filename},
		{"create", "POST", backupsAPI + "/create-local", model.BackupKindPreUpgrade, fmt.Sprintf(`{"file":{"filename":%q}}`, filename), filename},
		{"export", "POST", backupsAPI + "/export", model.BackupKindManual, fmt.Sprintf(`{"backup":%q}`, encrypted), "export.bcbak"},
		{"restore", "POST", backupsAPI + "/restore", "", `{"revision":7,"summary":{"kind":"manual"}}`, "revision 7"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cmd := backupCommand{name: tc.name, data: []byte(encrypted), options: model.BackupCreateOptions{Kind: tc.kind}}
			if tc.name == "export" {
				cmd.name = "create"
				cmd.output = filepath.Join(t.TempDir(), "export.bcbak")
				cmd.options.IncludeQueryHistory = true
			}
			if tc.name == "export" || tc.name == "restore" {
				cmd.password = cliBackupPassword
			}
			t.Setenv("BLIND_COMPASS_TOKEN", "test-token")
			client, err := (&apiFlags{baseURL: "https://compass.example.test"}).client(0)
			if err != nil {
				t.Fatal(err)
			}
			client.http.Transport = backupRoundTripper(func(req *http.Request) (*http.Response, error) {
				if req.Method != tc.method || req.URL.Path != tc.path || req.Header.Get("Authorization") != "Bearer test-token" {
					t.Fatalf("unexpected request: %s %s", req.Method, req.URL.Path)
				}
				if tc.method == "POST" {
					var body struct {
						Password string `json:"password"`
						Kind     string `json:"kind"`
						History  bool   `json:"include_query_history"`
						Backup   string `json:"backup"`
					}
					if err := json.NewDecoder(req.Body).Decode(&body); err != nil {
						t.Fatal(err)
					}
					if body.Password != cmd.password || body.Kind != tc.kind || body.History != (tc.name == "export") ||
						(tc.name == "restore" && body.Backup != encrypted) {
						t.Fatal("unexpected backup request body")
					}
				}
				return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(tc.reply))}, nil
			})
			var stdout bytes.Buffer
			if err := cmd.remote(t.Context(), client, &stdout, io.Discard); err != nil || !strings.Contains(stdout.String(), tc.want) {
				t.Fatalf("remote output = %q, %v", stdout.String(), err)
			}
			if tc.name == "export" {
				if data, err := os.ReadFile(cmd.output); err != nil || string(data) != encrypted {
					t.Fatalf("remote export failed: %v", err)
				}
			}
		})
	}
}
