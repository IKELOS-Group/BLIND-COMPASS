package ha

import (
	"bytes"
	"encoding/json"
	"testing"

	"blind-compass/internal/model"
)

func TestArchiveReplica(t *testing.T) {
	primary, v1 := newStore(t, 1)
	secondary, v2 := newStore(t, 2)
	cfg, _ := load(t, primary)
	cfg.Archive = model.ArchiveConfig{
		Enabled: true, URL: "http://192.0.2.1:8123", RetentionDays: 12,
		WriteUser: "writer-test", WritePassword: "write-password-test",
		ReadUser: "reader-test", ReadPassword: "read-password-test",
	}
	apply(t, primary, cfg)
	token := []byte(testToken)
	s, err := makeSnapshot(t.Context(), primary, v1, token, "")
	if err != nil {
		t.Fatal(err)
	}
	stored, _ := load(t, primary)
	wire, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	_ = (&model.Config{Archive: stored.Archive}).EachSecret(func(path, _ string, sealed model.Secret) (model.Secret, error) {
		if sealed != "" && (!sealed.IsSealed() || bytes.Contains(wire, []byte(sealed))) {
			t.Fatalf("%s sent as the Primary's local envelope", path)
		}
		return sealed, nil
	})
	_ = (&model.Config{Archive: cfg.Archive}).EachSecret(func(path, _ string, plain model.Secret) (model.Secret, error) {
		if plain != "" && bytes.Contains(wire, []byte(plain)) {
			t.Fatalf("%s sent in plaintext", path)
		}
		return plain, nil
	})
	var received snapshot
	if err := json.Unmarshal(wire, &received); err != nil {
		t.Fatal(err)
	}
	if err := received.Config.unwrap(token); err != nil {
		t.Fatal(err)
	}
	if _, err := received.Config.apply(t.Context(), secondary); err != nil {
		t.Fatal(err)
	}
	got, _ := load(t, secondary)
	secrets := make(map[string]model.Secret)
	_ = (&model.Config{Archive: cfg.Archive}).EachSecret(func(path, _ string, secret model.Secret) (model.Secret, error) {
		secrets[path] = secret
		return secret, nil
	})
	_ = (&model.Config{Archive: got.Archive}).EachSecret(func(path, aad string, secret model.Secret) (model.Secret, error) {
		if expected := secrets[path]; expected != "" {
			assertSecret(t, v2, secret, aad, expected)
		}
		return secret, nil
	})
	if got.Redacted().Archive != stored.Redacted().Archive {
		t.Fatal("archive settings changed during replication")
	}
}
