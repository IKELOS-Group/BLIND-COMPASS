package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"blind-compass/internal/model"
)

const authHash = "$2a$04$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234"

func TestAuthSettingsOnVersionFour(t *testing.T) {
	s, v, path := testStore(t)
	ctx := t.Context()
	if _, err := s.db.ExecContext(ctx, "DELETE FROM settings WHERE key='auth'"); err != nil {
		t.Fatal(err)
	}
	cfg, _, err := s.Load(ctx)
	if err != nil || !cfg.Auth.SetupRequired() {
		t.Fatalf("old database: %v, %v", cfg, err)
	}

	cfg.Auth = model.AuthConfig{LocalDisabled: true,
		Users: []model.UserConfig{{Username: "recovery", PasswordHash: authHash}},
		Realms: []model.RealmConfig{{ID: " pocket ", Enabled: true, Issuer: " https://id.example.test/ ",
			ClientID: " compass ", ClientSecret: "private-client-secret", SCIMEnabled: true,
			SCIMToken: "provisioning-token-long", AllowedGroups: []string{" admins "}}},
	}
	res, err := s.Apply(ctx, cfg, model.ApplyOptions{})
	if err != nil || !slices.Equal(res.Changes, []string{
		"auth.local_disabled: updated", "auth.realms[pocket]: added", "auth.users[recovery]: added",
	}) {
		t.Fatalf("apply: %+v, %v", res, err)
	}
	var raw []byte
	if err := s.db.QueryRowContext(ctx, "SELECT value FROM settings WHERE key='auth'").Scan(&raw); err != nil {
		t.Fatal(err)
	}
	var blob map[string]json.RawMessage
	if json.Unmarshal(raw, &blob) != nil || blob["users"] != nil ||
		bytes.Contains(raw, []byte("private-client-secret")) || bytes.Contains(raw, []byte("provisioning-token-long")) {
		t.Fatalf("auth settings contain unexpected data: %s", raw)
	}
	assertSCIMSchemaVersion(t, s)
	_ = s.Close()
	reopened, err := Open(path, v)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	stored, rev, err := reopened.Load(ctx)
	if err != nil || rev != res.Revision || !stored.Auth.LocalDisabled || len(stored.Auth.Users) != 1 || stored.Auth.SetupRequired() {
		t.Fatalf("reopened auth: %+v, %d, %v", stored.Auth, rev, err)
	}
	realm := stored.Auth.Realms[0]
	if !realm.ClientSecret.IsSealed() || !realm.SCIMToken.IsSealed() || realm.Issuer != "https://id.example.test/" ||
		realm.UsernameClaim != "preferred_username" || realm.GroupsClaim != "groups" ||
		!slices.Equal(realm.Scopes, []string{"openid", "profile", "email", "groups"}) || realm.AllowedGroups[0] != "admins" {
		t.Fatalf("stored realm: %+v", realm)
	}
	cloned := stored.Clone()
	cloned.Auth.Realms[0].Scopes[0] = "changed"
	cloned.Auth.Realms[0].AllowedGroups[0] = "changed"
	if stored.Auth.Realms[0].Scopes[0] != "openid" || stored.Auth.Realms[0].AllowedGroups[0] != "admins" {
		t.Fatal("Clone shares realm slices")
	}
	exported, err := ExportYAML(stored, Redacted)
	if err != nil || strings.Count(string(exported), "<redacted>") != 3 || bytes.Contains(exported, []byte(model.SealedPrefix)) {
		t.Fatalf("redacted export: %v", err)
	}
}

func assertSCIMSchemaVersion(t *testing.T, s *Store) {
	t.Helper()
	var schema int
	if err := s.db.QueryRowContext(t.Context(), "PRAGMA user_version").Scan(&schema); err != nil || schema != 4 {
		t.Fatalf("schema version = %d, %v", schema, err)
	}
}

func TestSCIMStoreRevisionAndSnapshot(t *testing.T) {
	s, v, path := testStore(t)
	ctx := t.Context()
	_, configRevision, _ := s.Load(ctx)
	events, stop := s.WatchSCIM()
	defer stop()
	u, created, err := s.SaveSCIMUser(ctx, model.SCIMUser{Realm: "pocket", ExternalID: "subject", UserName: "alice", Active: true})
	if err != nil || !created || u.ID == "" {
		t.Fatalf("create user = %+v, %t, %v", u, created, err)
	}
	g, _, err := s.SaveSCIMGroup(ctx, model.SCIMGroup{Realm: "pocket", ExternalID: "admins-id", DisplayName: "admins", Members: []string{u.ID}})
	if err != nil {
		t.Fatal(err)
	}
	if name, ok := s.CheckSCIMAccess("pocket", "subject", []string{"admins-id"}); !ok || name != "alice" {
		t.Fatalf("provisioned access = %q, %t", name, ok)
	}
	if revision := <-events; revision != 2 {
		t.Fatalf("observed revision = %d", revision)
	}
	u.ID = ""
	again, created, err := s.SaveSCIMUser(ctx, u)
	if err != nil || created || again.ID == "" || s.SCIMRevision() != 2 {
		t.Fatalf("retry changed directory: %+v, %t, %v, rev %d", again, created, err, s.SCIMRevision())
	}
	g.Members = append(g.Members, again.ID)
	if _, _, err := s.SaveSCIMGroup(ctx, g); err != nil || s.SCIMRevision() != 2 {
		t.Fatalf("identical membership changed directory: %v, rev %d", err, s.SCIMRevision())
	}
	now := time.Now().UTC()
	revoke := model.OIDCRevocation{Realm: "pocket", Sub: "subject", SID: "session", RevokedAt: now, ExpiresAt: now.Add(model.OIDCRevocationTTL)}
	if accepted, err := s.RecordOIDCLogout(ctx, "hashed-replay-id", revoke); !accepted || err != nil {
		t.Fatalf("logout: %t, %v", accepted, err)
	}
	if !s.IsOIDCRevoked("pocket", "subject", "session", now) || !s.IsOIDCRevoked("pocket", "subject", "", now) ||
		s.IsOIDCRevoked("pocket", "subject", "other", now) || s.IsOIDCRevoked("pocket", "subject", "session", now.Add(time.Nanosecond)) {
		t.Fatal("revocation should match session and token owner at the original cutoff")
	}

	snap := s.SCIMSnapshot()
	replica, _, _ := testStore(t)
	if err := replica.ApplySCIMSnapshot(ctx, snap); err != nil {
		t.Fatal(err)
	}
	snap.Groups[0].Members[0] = "mutated"
	delete(snap.LogoutIDs, "hashed-replay-id")
	if _, ok := replica.CheckSCIMAccess("pocket", "subject", []string{"admins"}); !ok || !replica.OIDCLogoutSeen("hashed-replay-id") {
		t.Fatal("replica access or replay index changed through snapshot alias")
	}
	if err := s.DeleteSCIMResource(ctx, "pocket", "Users", again.ID); err != nil {
		t.Fatal(err)
	}
	if len(s.SCIMSnapshot().Groups[0].Members) != 0 {
		t.Fatal("deleting the user left a dangling group member")
	}
	if _, rev, _ := s.Load(ctx); rev != configRevision {
		t.Fatalf("SCIM advanced config revision from %d to %d", configRevision, rev)
	}
	assertSCIMSchemaVersion(t, s)
	_ = s.Close()
	reopened, err := Open(path, v)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if reopened.SCIMRevision() != 4 || !reopened.OIDCLogoutSeen("hashed-replay-id") ||
		!reopened.IsOIDCRevoked("pocket", "subject", "session", now) {
		t.Fatal("SCIM state did not survive reopen")
	}
}

func TestAuthYAMLPresence(t *testing.T) {
	cur := model.AuthConfig{LocalDisabled: true, Users: []model.UserConfig{{Username: "existing"}},
		Realms: []model.RealmConfig{{ID: "existing"}}}
	for _, tc := range []struct {
		yaml          string
		local         bool
		users, realms int
	}{
		{"auth:\n  users: []\n", true, 0, 1},
		{"auth:\n  realms: []\n", true, 1, 0},
		{"auth:\n  local_disabled: false\n", false, 1, 1},
		{"auth: {}\n", true, 1, 1},
	} {
		got, err := ParseYAML([]byte(tc.yaml))
		if err != nil {
			t.Fatal(err)
		}
		got.Auth.PreserveOmitted(cur)
		if got.Auth.LocalDisabled != tc.local || len(got.Auth.Users) != tc.users || len(got.Auth.Realms) != tc.realms {
			t.Errorf("presence for %q: %+v", tc.yaml, got.Auth)
		}
	}
}

func TestAuthYAMLRestore(t *testing.T) {
	s, _, _ := testStore(t)
	ctx := t.Context()
	backup := DefaultConfig()
	backup.Auth.Users = []model.UserConfig{{Username: "admin", PasswordHash: authHash}}
	if _, err := s.Apply(ctx, backup, model.ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	sealed, _, err := s.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	current := backup.Clone()
	current.Auth.LocalDisabled = true
	current.Auth.Realms = []model.RealmConfig{{ID: "ikelos", Enabled: true, Issuer: "https://id.example.test",
		ClientID: "compass", AllowedGroups: []string{"admins"}}}
	for _, tc := range []struct {
		name   string
		export func() ([]byte, error)
	}{
		{"sealed", func() ([]byte, error) { return ExportYAML(sealed, Sealed) }},
		{"redacted", func() ([]byte, error) { return ExportYAML(sealed, Redacted) }},
		{"plaintext", func() ([]byte, error) { return ExportPlaintextYAML(backup) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := s.Apply(ctx, current, model.ApplyOptions{}); err != nil {
				t.Fatal(err)
			}
			data, err := tc.export()
			if err != nil {
				t.Fatal(err)
			}
			next, err := ParseYAML(data)
			if err != nil {
				t.Fatal(err)
			}
			next.Auth.PreserveOmitted(current.Auth)
			if _, err := s.Apply(ctx, next, model.ApplyOptions{}); err != nil {
				t.Fatal(err)
			}
			got, _, err := s.Load(ctx)
			if err != nil || got.Auth.LocalDisabled || len(got.Auth.Realms) != 0 ||
				len(got.Auth.Users) != 1 || got.Auth.Users[0].Username != "admin" {
				t.Fatalf("restored auth = %+v, error = %v", got, err)
			}
		})
	}
	for _, explicit := range []bool{false, true} {
		empty := DefaultConfig()
		empty.Auth.ExportExplicit = explicit
		data, err := ExportPlaintextYAML(empty)
		if err != nil {
			t.Fatal(err)
		}
		if explicit && !strings.Contains(string(data), "auth:\n  local_disabled: false\n  users: []\n  realms: []") ||
			!explicit && strings.Contains(string(data), "\nauth:") {
			t.Fatalf("explicit=%t produced unexpected auth YAML:\n%s", explicit, data)
		}
	}
}

func TestApplySCIMSnapshotAuthoritative(t *testing.T) {
	s, v, path := testStore(t)
	ctx := t.Context()
	events, stop := s.WatchSCIM()
	defer stop()
	for _, tc := range []struct {
		revision int64
		user     string
	}{{100, "standalone"}, {5, "primary"}, {5, "other-primary"}, {0, ""}} {
		snap := model.SCIMSnapshot{Revision: tc.revision}
		if tc.user != "" {
			snap.Users = []model.SCIMUser{{ID: tc.user, UserName: tc.user, Realm: "pocket"}}
		}
		if err := s.ApplySCIMSnapshot(ctx, snap); err != nil {
			t.Fatal(err)
		}
		got := s.SCIMSnapshot()
		if got.Revision != snap.Revision || !slices.Equal(got.Users, snap.Users) {
			t.Fatalf("snapshot = %+v, want %+v", got, snap)
		}
		select {
		case rev := <-events:
			if rev != snap.Revision {
				t.Fatalf("watch revision = %d, want %d", rev, snap.Revision)
			}
		default:
			t.Fatal("missing snapshot notification")
		}
		if err := s.ApplySCIMSnapshot(ctx, snap); err != nil {
			t.Fatal(err)
		}
		select {
		case rev := <-events:
			t.Fatalf("unchanged snapshot published %d", rev)
		default:
		}
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := Open(path, v)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	if got := reopened.SCIMSnapshot(); got.Revision != 0 || len(got.Users) != 0 {
		t.Fatalf("persisted snapshot = %+v", got)
	}
}

func TestSCIMCapacity(t *testing.T) {
	s, _, _ := testStore(t)
	ctx := t.Context()
	snap := model.SCIMSnapshot{Revision: 5}
	for _, realm := range []string{"first", "second"} {
		for i := range MaxSCIMUsersPerRealm {
			id := fmt.Sprintf("%s-%04d", realm, i)
			snap.Users = append(snap.Users, model.SCIMUser{ID: id, Realm: realm, UserName: id, ExternalID: id})
		}
		for i := range MaxSCIMGroupsPerRealm {
			id := fmt.Sprintf("%s-%03d", realm, i)
			snap.Groups = append(snap.Groups, model.SCIMGroup{ID: id, Realm: realm, DisplayName: id, ExternalID: id})
		}
		if realm == "first" {
			if err := s.ApplySCIMSnapshot(ctx, snap); err != nil {
				t.Fatal(err)
			}
			assertSCIMCapacity(t, s, realm)
		}
	}
	if err := s.ApplySCIMSnapshot(ctx, snap); err != nil {
		t.Fatal(err)
	}
	assertSCIMCapacity(t, s, "third")
	user := snap.Users[0]
	user.ID, user.DisplayName = "", "Updated user"
	if updated, created, err := s.SaveSCIMUser(ctx, user); err != nil || created || updated.DisplayName != user.DisplayName {
		t.Fatalf("user upsert at capacity = %+v, created %t, error %v", updated, created, err)
	}
	group := snap.Groups[0]
	group.DisplayName = "Updated group"
	if updated, created, err := s.SaveSCIMGroup(ctx, group); err != nil || created || updated.DisplayName != group.DisplayName {
		t.Fatalf("group update at capacity = %+v, created %t, error %v", updated, created, err)
	}
	got := s.SCIMSnapshot()
	if len(got.Users) != MaxSCIMUsersTotal || len(got.Groups) != MaxSCIMGroupsTotal || got.Revision != 7 {
		t.Fatalf("directory has %d users, %d groups, revision %d", len(got.Users), len(got.Groups), got.Revision)
	}
}

func assertSCIMCapacity(t *testing.T, s *Store, realm string) {
	t.Helper()
	if _, _, err := s.SaveSCIMUser(t.Context(), model.SCIMUser{Realm: realm, UserName: "overflow"}); !errors.Is(err, model.ErrSCIMLimit) {
		t.Errorf("user overflow in %s: %v", realm, err)
	}
	if _, _, err := s.SaveSCIMGroup(t.Context(), model.SCIMGroup{Realm: realm, DisplayName: "overflow"}); !errors.Is(err, model.ErrSCIMLimit) {
		t.Errorf("group overflow in %s: %v", realm, err)
	}
}

func TestSCIMSnapshotSizeLimit(t *testing.T) {
	s, _, _ := testStore(t)
	snap := model.SCIMSnapshot{Revision: 5}
	for i := range 23 {
		id := fmt.Sprint(i)
		snap.Users = append(snap.Users, model.SCIMUser{ID: id, UserName: id, Realm: "pocket", DisplayName: strings.Repeat("x", 1<<20)})
	}
	if err := s.ApplySCIMSnapshot(t.Context(), snap); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.SaveSCIMUser(t.Context(), model.SCIMUser{Realm: "pocket", UserName: "overflow",
		DisplayName: snap.Users[0].DisplayName}); !errors.Is(err, model.ErrSCIMLimit) {
		t.Fatalf("snapshot size overflow = %v", err)
	}
	if got := s.SCIMSnapshot(); got.Revision != 5 || len(got.Users) != len(snap.Users) {
		t.Fatalf("rejected size update left revision %d and %d users", got.Revision, len(got.Users))
	}
}

func TestPocketIDSCIMGroupFriendlyNameMatch(t *testing.T) {
	s, _, _ := testStore(t)
	ctx := t.Context()
	u, _, err := s.SaveSCIMUser(ctx, model.SCIMUser{
		Realm:       "ikelos",
		ExternalID:  "3f1e58a5-f38a-4e00-964e-eb3ccba3f292",
		UserName:    "djones",
		DisplayName: "Derek Jones",
		Active:      true,
	})
	if err != nil {
		t.Fatal(err)
	}
	g, _, err := s.SaveSCIMGroup(ctx, model.SCIMGroup{
		Realm:       "ikelos",
		ExternalID:  "bc91a57e-12ab-4676-84a8-4d7b11dc7a4d",
		DisplayName: "home-admins",
		Members:     []string{u.ID},
	})
	if err != nil {
		t.Fatal(err)
	}
	realm := model.RealmConfig{
		ID:            "ikelos",
		Enabled:       true,
		AllowedGroups: []string{"home_admins"},
		SCIMEnabled:   true,
	}
	if !realm.AllowsGroup(g) {
		t.Fatalf("AllowsGroup(%q) = false for allowed_groups %v", g.DisplayName, realm.AllowedGroups)
	}
	if !s.HasSCIMAccess(realm) {
		t.Fatal("HasSCIMAccess = false, want true")
	}
	if user, ok := s.CheckSCIMAccess("ikelos", u.ExternalID, realm.AllowedGroups); !ok || user != "djones" {
		t.Fatalf("CheckSCIMAccess = (%q, %v), want (\"djones\", true)", user, ok)
	}
	if user, ok := s.CheckSCIMAccess("ikelos", u.ExternalID, []string{"home Admins"}); !ok || user != "djones" {
		t.Fatalf("CheckSCIMAccess friendly title = (%q, %v), want (\"djones\", true)", user, ok)
	}
	if user, ok := s.CheckSCIMAccess("ikelos", u.ExternalID, []string{g.ExternalID}); !ok || user != "djones" {
		t.Fatalf("CheckSCIMAccess externalId = (%q, %v), want (\"djones\", true)", user, ok)
	}
	for _, denied := range []string{"super_admins", "users", "_home_admins", "home_admins_"} {
		if _, ok := s.CheckSCIMAccess("ikelos", u.ExternalID, []string{denied}); ok {
			t.Fatalf("CheckSCIMAccess unexpectedly matched %q", denied)
		}
	}
}
