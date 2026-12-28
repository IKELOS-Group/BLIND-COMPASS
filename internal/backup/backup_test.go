package backup

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sync/atomic"
	"testing"
	"time"

	"blind-compass/internal/model"
	"blind-compass/internal/store"
	"blind-compass/internal/vault"
	"golang.org/x/crypto/bcrypt"
)

const testPassword = "correct horse for backups"

func openTestNode(t *testing.T) (string, *store.Store, *vault.Vault) {
	t.Helper()
	dir := t.TempDir()
	v, err := vault.Open(filepath.Join(dir, "vault.key"))
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(filepath.Join(dir, "blind-compass.db"), v)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return dir, st, v
}

func TestPortableBackup(t *testing.T) {
	ctx := t.Context()
	dir, st, v := openTestNode(t)
	dest, dst, destVault := openTestNode(t)
	sourceKey, err := os.ReadFile(filepath.Join(dir, "vault.key"))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(sourceKey)
	destKey, err := os.ReadFile(filepath.Join(dest, "vault.key"))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(destKey)
	if bytes.Equal(sourceKey, destKey) {
		t.Fatal("test nodes must have distinct vaults")
	}

	zone := []byte("server IN A 192.0.2.7\n")
	list := []byte("tracking.example\n")
	queries := []byte("{\"qname\":\"private.example\"}\n")
	if err := writeFile(dir, "zones", "lan/local.zone", zone); err != nil {
		t.Fatal(err)
	}
	if err := writeFile(dir, "lists", "custom/domains.txt", list); err != nil {
		t.Fatal(err)
	}
	if err := writeFile(dir, "logs", "lookups.jsonl", queries); err != nil {
		t.Fatal(err)
	}

	cfg := store.DefaultConfig()
	cfg.Site.Name = "Workshop"
	cfg.Zones = []model.ZoneConfig{{Name: "example.test", File: filepath.Join(dir, "zones", "lan", "local.zone")}}
	cfg.Blocklists = []model.BlocklistConfig{{Name: "custom", URL: "file://" + filepath.Join(dir, "lists", "custom", "domains.txt"), Format: "domains"}}
	cfg.Rules = []model.RuleConfig{{Rule: "||custom.example^"}}
	cfg.Telemetry.PersistQueries = true
	cfg.Telemetry.PersistPath = "lookups.jsonl"
	wg := func(b byte) string { return base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{b}, 32)) }
	cfg.VPN.Profiles = []model.WireGuardProfile{{
		Name: "egress", Operator: "example", PrivateKey: model.Secret(wg(1)), PresharedKey: model.Secret(wg(2)),
		PublicKey: wg(3), Endpoint: "192.0.2.10:51820", Addresses: []string{"10.2.0.2/32"},
	}}
	cfg.VPN.Mullvad = &model.MullvadConfig{PrivateKey: model.Secret(wg(4)), Addresses: []string{"10.3.0.2/32"}}
	hash, err := bcrypt.GenerateFromPassword([]byte("admin password"), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Auth = model.AuthConfig{
		LocalDisabled: true,
		Users:         []model.UserConfig{{Username: "admin", PasswordHash: model.Secret(hash)}},
		Realms: []model.RealmConfig{{
			ID: "example", Enabled: true, Issuer: "https://id.example.test", ClientID: "compass",
			ClientSecret: "oidc-private-value", AllowedGroups: []string{"admins"},
			SCIMEnabled: true, SCIMToken: "scim-private-token-value",
		}},
	}
	if _, err := st.Apply(ctx, cfg, model.ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	user, _, err := st.SaveSCIMUser(ctx, model.SCIMUser{Realm: "example", UserName: "someone", ExternalID: "person", Active: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := st.SaveSCIMGroup(ctx, model.SCIMGroup{Realm: "example", DisplayName: "admins", Members: []string{user.ID}}); err != nil {
		t.Fatal(err)
	}
	if err := st.KVPut(ctx, apiTokens, "keep", []byte("token hash")); err != nil {
		t.Fatal(err)
	}
	if err := dst.KVPut(ctx, apiTokens, "old", []byte("obsolete")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dest, "setup-token"), []byte("setup"), 0600); err != nil {
		t.Fatal(err)
	}

	opts := model.BackupCreateOptions{AppVersion: "0.1.0-alpha.1"}
	data, created, err := Create(ctx, dir, st, v, testPassword, opts)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte(testPassword)) || bytes.Contains(data, []byte("oidc-private-value")) {
		t.Fatal("backup contains cleartext credentials")
	}
	var p payload
	defer p.clear()
	if _, err := decrypt(data, []byte(testPassword), &p); err != nil {
		t.Fatal(err)
	}
	if p.IncludesQueryHistory || len(p.QueryHistory) != 0 {
		t.Fatal("default backup included query history")
	}
	verified, err := Verify(data, testPassword)
	if err != nil || verified != created || verified.Kind != model.BackupKindManual || verified.SiteName != cfg.Site.Name ||
		verified.UsersCount != 1 || verified.RealmsCount != 1 || verified.VPNProfilesCount != 1 ||
		!verified.MullvadEnabled || verified.ZoneFilesCount != 1 || verified.BlocklistsCount != 1 || verified.RulesCount != 1 {
		t.Fatalf("verify = %+v, %v", verified, err)
	}
	t.Run("failed list write preserves destination zones", func(t *testing.T) {
		for _, existing := range []bool{true, false} {
			target, db, vault := openTestNode(t)
			original := []byte("original IN A 192.0.2.80\n")
			if existing {
				if err := writeFile(target, "zones", "lan/local.zone", original); err != nil {
					t.Fatal(err)
				}
			}
			if err := os.WriteFile(filepath.Join(target, "lists"), nil, 0600); err != nil {
				t.Fatal(err)
			}
			if _, err := Restore(ctx, target, db, vault, data, testPassword); err == nil {
				t.Fatal("restore succeeded despite unusable list directory")
			}
			got, err := os.ReadFile(filepath.Join(target, "zones", "lan", "local.zone"))
			if existing && (err != nil || !bytes.Equal(got, original)) {
				t.Error("original zone was not preserved")
			}
			if !existing && !errors.Is(err, os.ErrNotExist) {
				t.Error("new zone remained after restore failed")
			}
		}
	})
	result, err := Restore(ctx, dest, dst, destVault, data, testPassword)
	if err != nil || result.Summary != verified {
		t.Fatalf("restore = %+v, %v", result, err)
	}
	restored, revision, err := dst.Load(ctx)
	if err != nil || revision != result.Revision {
		t.Fatalf("load restored revision = %d, %v", revision, err)
	}
	wantSecrets := make(map[string]model.Secret)
	_ = cfg.EachSecret(func(path, _ string, s model.Secret) (model.Secret, error) {
		wantSecrets[path] = s
		return s, nil
	})
	if err := restored.EachSecret(func(path, aad string, s model.Secret) (model.Secret, error) {
		want := wantSecrets[path]
		delete(wantSecrets, path)
		if s != "" || want != "" {
			got, err := destVault.Open(s, aad)
			defer clear(got)
			if !s.IsSealed() || err != nil || !bytes.Equal(got, []byte(want)) {
				t.Errorf("destination cannot open restored secret %s", path)
			}
		}
		return s, nil
	}); err != nil || len(wantSecrets) != 0 {
		t.Fatalf("missing restored secret fields: %d, %v", len(wantSecrets), err)
	}
	if !restored.Auth.LocalDisabled || !reflect.DeepEqual(restored.Rules, cfg.Rules) ||
		restored.Zones[0].File != "lan/local.zone" ||
		restored.Blocklists[0].URL != "file://"+filepath.Join(dest, "lists", "custom", "domains.txt") {
		t.Fatal("restored auth, rules, zone path or list URL differ")
	}
	for path, want := range map[string][]byte{"zones/lan/local.zone": zone, "lists/custom/domains.txt": list} {
		got, err := os.ReadFile(filepath.Join(dest, path))
		if err != nil || !bytes.Equal(got, want) {
			t.Errorf("restored file %s differs: %v", path, err)
		}
	}
	gotTokens, err := dst.KVList(ctx, apiTokens)
	if err != nil || len(gotTokens) != 1 || string(gotTokens["keep"]) != "token hash" {
		t.Fatalf("API token replacement failed: %v", err)
	}
	if !reflect.DeepEqual(dst.SCIMSnapshot(), st.SCIMSnapshot()) || !dst.HasSCIMAccess(restored.Auth.Realms[0]) {
		t.Fatal("restored SCIM directory differs")
	}
	onboarding, err := dst.KVGet(ctx, model.KVOnboardingBucket, model.KVOnboardingKey)
	var state model.OnboardingState
	if err != nil || json.Unmarshal(onboarding, &state) != nil || !state.Completed {
		t.Fatalf("completed onboarding state missing: %v", err)
	}
	for _, path := range []string{"setup-token", "logs/lookups.jsonl"} {
		if _, err := os.Lstat(filepath.Join(dest, path)); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("unexpected %s on destination: %v", path, err)
		}
	}

	savedState := []byte(`{"started":true,"current_step":"router"}`)
	if err := st.KVPut(ctx, model.KVOnboardingBucket, model.KVOnboardingKey, savedState); err != nil {
		t.Fatal(err)
	}
	opts.IncludeQueryHistory = true
	data, _, err = Create(ctx, dir, st, v, testPassword, opts)
	if err != nil {
		t.Fatal(err)
	}
	result, err = Restore(ctx, dest, dst, destVault, data, testPassword)
	if err != nil || !result.Summary.IncludesQueryHistory {
		t.Fatalf("restore with query history: %+v, %v", result, err)
	}
	logPath := filepath.Join(dest, "logs", "lookups.jsonl")
	log, err := os.ReadFile(logPath)
	if err != nil || !bytes.Equal(log, queries) {
		t.Fatalf("restored query history differs: %v", err)
	}
	if info, err := os.Stat(logPath); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("restored query log must be private: %v", err)
	}
	onboarding, err = dst.KVGet(ctx, model.KVOnboardingBucket, model.KVOnboardingKey)
	if err != nil || !bytes.Equal(onboarding, savedState) {
		t.Fatalf("restored onboarding data differs: %v", err)
	}
}

func TestRestoreRejectsInvalidBackupBeforeWriting(t *testing.T) {
	dir, st, v := openTestNode(t)
	dest, dst, destVault := openTestNode(t)
	zonePath := "test.zone"
	if err := writeFile(dir, "zones", zonePath, []byte("host IN A 192.0.2.1\n")); err != nil {
		t.Fatal(err)
	}
	cfg := store.DefaultConfig()
	cfg.Zones = []model.ZoneConfig{{Name: "example.test", File: zonePath}}
	if _, err := st.Apply(t.Context(), cfg, model.ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	data, _, err := Create(t.Context(), dir, st, v, testPassword, model.BackupCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var p payload
	defer p.clear()
	if _, err := decrypt(data, []byte(testPassword), &p); err != nil {
		t.Fatal(err)
	}
	p.ZoneFiles["nested/../outside"] = []byte("invalid path")
	invalidPath, err := encrypt(makeHeader(model.BackupKindManual, "", time.Now()), &p, []byte(testPassword))
	if err != nil {
		t.Fatal(err)
	}
	delete(p.ZoneFiles, "nested/../outside")
	p.SHA256 = "invalid checksum"
	invalidHash, err := encrypt(makeHeader(model.BackupKindManual, "", time.Now()), &p, []byte(testPassword))
	if err != nil {
		t.Fatal(err)
	}
	_, before, err := dst.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name     string
		password string
		backup   []byte
		tamper   func(*envelope)
	}{
		{name: "wrong password", password: "long wrong password"},
		{name: "kind tampering", tamper: func(e *envelope) { e.Kind = model.BackupKindPreUpgrade }},
		{name: "app version tampering", tamper: func(e *envelope) { e.AppVersion = "tampered" }},
		{name: "timestamp tampering", tamper: func(e *envelope) { e.CreatedAt = "2025-01-01T10:00:00Z" }},
		{name: "ciphertext tampering", tamper: func(e *envelope) { e.Ciphertext[0] ^= 1 }},
		{name: "excessive KDF work", tamper: func(e *envelope) { e.KDF.MemoryKiB = 262145 }},
		{name: "unsafe path in authenticated payload", backup: invalidPath},
		{name: "wrong checksum in authenticated payload", backup: invalidHash},
	} {
		t.Run(tc.name, func(t *testing.T) {
			attempt := data
			if tc.backup != nil {
				attempt = tc.backup
			}
			if tc.tamper != nil {
				var e envelope
				if err := json.Unmarshal(data, &e); err != nil {
					t.Fatal(err)
				}
				tc.tamper(&e)
				var err error
				attempt, err = json.Marshal(e)
				if err != nil {
					t.Fatal(err)
				}
			}
			pw := testPassword
			if tc.password != "" {
				pw = tc.password
			}
			if _, err := Restore(t.Context(), dest, dst, destVault, attempt, pw); err == nil {
				t.Fatal("restore accepted an invalid backup")
			}
			if _, rev, err := dst.Load(t.Context()); err != nil || rev != before {
				t.Fatalf("restore modified the destination revision: %d, %v", rev, err)
			}
			if _, err := os.Stat(filepath.Join(dest, "zones")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("restore modified the destination zone directory: %v", err)
			}
		})
	}
}

func TestScheduleRunsAndPrunesOnlyScheduledBackups(t *testing.T) {
	dir, st, v := openTestNode(t)
	ctx := t.Context()
	start := time.Date(2026, 12, 28, 11, 0, 0, 0, time.UTC)
	var elapsed atomic.Int64
	manager, err := NewManager(Options{DataDir: dir, Store: st, Vault: v, AppVersion: "test", Now: func() time.Time {
		return start.Add(time.Duration(elapsed.Load()))
	}})
	if err != nil {
		t.Fatal(err)
	}
	defer manager.Close()
	overview, err := manager.Overview(ctx)
	if err != nil || overview.Files == nil || len(overview.Files) != 0 ||
		overview.Schedule.Interval != "24h" || overview.Schedule.RetentionCount != 7 {
		t.Fatalf("invalid schedule defaults: %+v, %v", overview, err)
	}
	for _, req := range []model.BackupScheduleUpdate{
		{Enabled: true},
		{Interval: "59m"},
		{Interval: "721h"},
		{RetentionCount: 101},
		{Password: "short"},
	} {
		if _, err := manager.UpdateSchedule(ctx, req); err == nil {
			t.Fatal("accepted invalid schedule update")
		}
	}
	status, err := manager.UpdateSchedule(ctx, model.BackupScheduleUpdate{
		Enabled: true, Interval: "1h", RetentionCount: 1, Password: testPassword,
	})
	if err != nil || !status.HasPassword || !status.NextRunAt.Equal(start.Add(time.Hour)) {
		t.Fatalf("schedule update: %+v, %v", status, err)
	}
	raw, err := st.KVGet(ctx, model.KVBackupsBucket, model.KVBackupScheduleKey)
	var stored schedule
	if err != nil || json.Unmarshal(raw, &stored) != nil || !stored.SealedPassword.IsSealed() || bytes.Contains(raw, []byte(testPassword)) {
		t.Fatal("schedule did not persist a sealed password")
	}
	for _, kind := range []string{model.BackupKindManual, model.BackupKindPreUpgrade} {
		if _, err := manager.CreateLocal(ctx, "", model.BackupCreateOptions{Kind: kind}); err != nil {
			t.Fatal(err)
		}
	}

	run := func(after time.Duration) model.BackupsOverview {
		t.Helper()
		elapsed.Store(int64(after))
		manager.Start(ctx)
		t.Cleanup(func() { manager.Close() })
		deadline := time.Now().Add(10 * time.Second)
		for time.Now().Before(deadline) {
			got, err := manager.Overview(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if got.Schedule.LastRunAt.Equal(start.Add(after)) {
				if err := manager.Close(); err != nil {
					t.Fatal(err)
				}
				if got.Schedule.LastError != "" || got.Schedule.LastFile == "" {
					t.Fatalf("scheduled backup failed: %+v", got.Schedule)
				}
				return got
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("scheduled backup did not run")
		return model.BackupsOverview{}
	}
	first := run(time.Hour)
	second := run(2 * time.Hour)
	if len(second.Files) != 3 || second.Files[0].Filename != second.Schedule.LastFile {
		t.Fatalf("unexpected local files: %+v", second.Files)
	}
	if _, err := manager.ReadFile(first.Schedule.LastFile); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("old scheduled backup was not pruned: %v", err)
	}
	for _, entry := range second.Files {
		data, err := manager.ReadFile(entry.Filename)
		if err != nil {
			t.Fatal(err)
		}
		summary, err := Verify(data, testPassword)
		if err != nil || summary.Kind != entry.Kind {
			t.Fatalf("local backup %s could not be verified: %v", entry.Filename, err)
		}
	}
}

func TestBackupFileAccessRejectsSymlinksAndTraversal(t *testing.T) {
	dir, st, v := openTestNode(t)
	manager, err := NewManager(Options{DataDir: dir, Store: st, Vault: v})
	if err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "unrelated")
	if err := os.WriteFile(target, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	name := "blind-compass-manual-20261228T110000Z.bcbak"
	if err := os.Symlink(target, filepath.Join(dir, "backups", name)); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{name, "../" + name, "/tmp/" + name} {
		if _, err := manager.ReadFile(bad); err == nil {
			t.Errorf("read accepted unsafe file %q", bad)
		}
		if err := manager.DeleteFile(bad); err == nil {
			t.Errorf("delete accepted unsafe file %q", bad)
		}
	}
	if err := writeFile(dir, "backups", name, []byte("changed")); err == nil {
		t.Fatal("write accepted a symlink target")
	}
	if err := os.Symlink(filepath.Join(dir, "backups"), filepath.Join(dir, "zones")); err != nil {
		t.Fatal(err)
	}
	if _, err := readFile(dir, "zones", name, zoneLimit); err == nil {
		t.Fatal("read accepted a symlink directory")
	}
	if err := writeFile(dir, "zones", "nested/file", []byte("changed")); err == nil {
		t.Fatal("write accepted a symlink directory")
	}
	if got, err := os.ReadFile(target); err != nil || string(got) != "keep" {
		t.Fatalf("symlink target changed: %v", err)
	}
}
