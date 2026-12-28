package server_test

import (
	"encoding/json"
	"strings"
	"testing"

	"blind-compass/internal/catalog"
	"blind-compass/internal/model"
)

func TestCatalogAndProtectionsAPI(t *testing.T) {
	e := newEnv(t, nil)
	e.setup()

	var got catalog.Catalog
	if err := json.Unmarshal([]byte(e.want(200, e.do("GET", "/api/v1/catalog", nil)).body), &got); err != nil || len(got.Groups) != 4 || len(got.Lists) == 0 {
		t.Fatalf("catalog: %+v %v", got, err)
	}
	body := e.want(200, e.do("GET", "/api/v1/protections", nil)).body
	var status model.ProtectionsStatus
	if err := json.Unmarshal([]byte(body), &status); err != nil || len(status.Protections) != len(catalog.Protections()) ||
		status.Budget.Limit != 5_000_000 || strings.Contains(body, `"sources":null`) {
		t.Fatalf("protections: %v %s", err, body)
	}
	if r := e.want(200, e.do("GET", "/api/v1/protections/tunneling/entries", nil)); !strings.Contains(r.body, "||") ||
		!strings.HasPrefix(r.header.Get("Content-Type"), "text/plain") {
		t.Fatalf("entries: %v", r.header)
	}
	e.want(404, e.do("GET", "/api/v1/protections/threat-intel/entries", nil))
	e.want(404, e.do("GET", "/api/v1/protections/nope/entries", nil))

	r := e.want(422, e.do("PUT", "/api/v1/config/protections", `{"enabled":["tunneling","nope"]}`, "If-Match", e.revision()))
	if !strings.Contains(r.body, "protections.enabled[1]") {
		t.Fatal(r.body)
	}
	e.want(200, e.do("PUT", "/api/v1/config/protections", `{"enabled":["tunneling"]}`, "If-Match", e.revision()))

	// An unknown ID that arrived by apply survives a later section write.
	exported := e.want(200, e.do("GET", "/api/v1/config/export", nil)).body
	exported = strings.Replace(exported, "- tunneling", "- tunneling\n    - from-a-newer-peer", 1)
	e.want(200, e.do("POST", "/api/v1/config/apply", exported, "Content-Type", "application/yaml"))
	e.want(200, e.do("PUT", "/api/v1/config/protections", `{"enabled":["data-drop","from-a-newer-peer"]}`, "If-Match", e.revision()))
	e.want(200, e.do("PATCH", "/api/v1/config/protections", `{"enabled":["from-a-newer-peer","tunneling"]}`, "If-Match", e.revision()))
	e.want(422, e.do("PATCH", "/api/v1/config/protections", `{"enabled":["from-a-newer-peer","nope"]}`, "If-Match", e.revision()))
	if r := e.want(200, e.do("GET", "/api/v1/config", nil)); !strings.Contains(r.body, `"enabled":["from-a-newer-peer","tunneling"]`) {
		t.Fatal(r.body)
	}
	e.want(200, e.do("PUT", "/api/v1/config/protections", `{}`, "If-Match", e.revision()))
	if r := e.want(200, e.do("GET", "/api/v1/config", nil)); !strings.Contains(r.body, `"protections":{"enabled":null}`) {
		t.Fatal(r.body)
	}
}
