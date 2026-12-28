package server_test

import (
	"encoding/json"
	"strings"
	"testing"

	"blind-compass/internal/model"
)

func TestArchiveConfigSecrets(t *testing.T) {
	e := newEnv(t, nil)
	e.setup()
	e.want(200, e.do("PUT", "/api/v1/config/archive", `{
		"enabled":true,"url":"http://192.0.2.1:8123",
		"write_user":"secret-writer","write_password":"secret-write-key",
		"read_user":"secret-reader","read_password":"secret-read-key"
	}`, "If-Match", e.revision()))
	load := func() model.ArchiveConfig {
		t.Helper()
		cfg, _, err := e.fake.Store().Load(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return cfg.Archive
	}
	before := load()
	got := e.want(200, e.do("GET", "/api/v1/config", nil)).body
	var reply struct {
		Config model.Config `json:"config"`
	}
	if err := json.Unmarshal([]byte(got), &reply); err != nil {
		t.Fatal(err)
	}
	for _, secret := range []model.Secret{reply.Config.Archive.WriteUser, reply.Config.Archive.WritePassword, reply.Config.Archive.ReadUser, reply.Config.Archive.ReadPassword} {
		if !secret.IsRedacted() {
			t.Fatal("archive credential was not redacted")
		}
	}
	e.want(200, e.do("PATCH", "/api/v1/config/archive", `{"retention_days":30}`, "If-Match", e.revision()))
	before.RetentionDays = 30
	if load() != before {
		t.Fatal("edit changed stored credentials")
	}
	for _, suffix := range []string{"", "?secrets=sealed"} {
		exported := e.want(200, e.do("GET", "/api/v1/config/export"+suffix, nil)).body
		if strings.Contains(exported, "secret-") || !strings.Contains(exported, "retention_days: 30") {
			t.Fatal("invalid archive export")
		}
		e.want(200, e.do("POST", "/api/v1/config/apply", exported, "Content-Type", "application/yaml"))
		if load() != before {
			t.Fatal("YAML round trip changed archive")
		}
	}
}
