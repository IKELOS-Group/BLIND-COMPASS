package server_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"blind-compass/internal/archive"
	"blind-compass/internal/model"
)

func TestArchiveReadEndpoints(t *testing.T) {
	var online, legacy atomic.Bool
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !online.Load() {
			http.Error(w, "sensitive remote diagnostic", http.StatusServiceUnavailable)
			return
		}
		query := r.URL.Query().Get("query")
		if legacy.Load() && strings.Contains(query, "verdict") {
			http.Error(w, "Code: 47. DB::Exception: Unknown expression identifier `verdict` (UNKNOWN_IDENTIFIER)", http.StatusBadRequest)
			return
		}
		if r.URL.Query().Get("param_verdict") == "bogus" && r.URL.Query().Get("param_ede") == "6" {
			fmt.Fprint(w, `{"data":[{"event_id":1,"verdict":"bogus","do":true,"cd":true,"ad":true,"ede":[6]}]}`)
			return
		}

		if strings.Contains(r.URL.Query().Get("query"), " AS oldest") {
			fmt.Fprint(w, `{"data":[{"rows":0,"oldest":null,"newest":null}]}`)
		} else {
			fmt.Fprint(w, `{"data":[]}`)
		}
	}))
	defer backend.Close()
	a := archive.New(t.TempDir(), nil)
	defer a.Close()
	e := newEnvWithArchive(t, nil, a)
	e.want(401, e.do("GET", "/api/v1/archive/status", nil))
	e.want(401, e.do("POST", "/api/v1/archive/overview", `{}`))
	e.setup()
	e.want(409, e.do("POST", "/api/v1/archive/overview", `{}`))
	requests := []struct {
		method, endpoint string
		body             any
	}{
		{"GET", "status", nil},
		{"POST", "search", `{}`},
		{"POST", "top", `{"by":"name"}`},
		{"POST", "new", `{"by":"name","since":"2026-12-27T00:00:00Z"}`},
		{"POST", "series", `{"step_seconds":60}`},
	}
	for _, req := range requests {
		e.want(409, e.do(req.method, "/api/v1/archive/"+req.endpoint, req.body))
	}
	a.Configure(model.ArchiveConfig{Enabled: true, URL: backend.URL, Database: "blind_compass", Table: "lookups", RetentionDays: 90}, model.HASecondary, "node")
	for _, req := range requests {
		r := e.want(503, e.do(req.method, "/api/v1/archive/"+req.endpoint, req.body))
		if strings.Contains(r.body, "sensitive remote diagnostic") {
			t.Fatal("archive exposed remote error text")
		}
	}
	online.Store(true)
	e.want(400, e.do("POST", "/api/v1/archive/overview", `{"unknown":true}`))
	if r := e.want(200, e.do("POST", "/api/v1/archive/overview", `{}`, "Authorization", "Bearer "+e.token("read"))); !strings.Contains(r.body, `"totals":`) {
		t.Fatalf("Overview response missing totals: %s", r.body)
	}
	for _, req := range requests {
		r := e.want(200, e.do(req.method, "/api/v1/archive/"+req.endpoint, req.body))
		switch req.endpoint {
		case "status":
			for _, field := range []string{`"enabled":true`, `"reachable":true`, `"rows":0`, `"oldest":null`, `"newest":null`} {
				if !strings.Contains(r.body, field) {
					t.Fatalf("status missing %s: %s", field, r.body)
				}
			}
		case "search":
			if !strings.Contains(r.body, `"rows":[],"next":null`) || !strings.Contains(r.body, `"dnssec_available":true`) {
				t.Fatal(r.body)
			}
		case "top", "new":
			if !strings.Contains(r.body, `"rows":[]`) {
				t.Fatal(r.body)
			}
		case "series":
			if !strings.Contains(r.body, `"points":[]`) {
				t.Fatal(r.body)
			}
		}
	}
	r := e.want(200, e.do("POST", "/api/v1/archive/search",
		`{"filter":{"from":"2026-12-28T00:00:00Z","to":"2026-12-28T01:00:00Z","verdict":"bogus","ede":6}}`))
	for _, field := range []string{`"verdict":"bogus"`, `"do":true`, `"cd":true`, `"ad":true`, `"ede":[6]`} {
		if !strings.Contains(r.body, field) {
			t.Fatalf("archive search response missing %s: %s", field, r.body)
		}
	}

	e.want(400, e.do("POST", "/api/v1/archive/search", `{"limit":1001}`))
	e.want(400, e.do("POST", "/api/v1/archive/search", `{"query":"SELECT 1"}`))
	e.want(200, e.do("POST", "/api/v1/archive/new", `{"by":"name","since":"2026-12-27T00:00:00Z","limit":250}`))
	e.want(400, e.do("POST", "/api/v1/archive/new", `{"by":"name","since":"2026-12-27T00:00:00Z","limit":1001}`))
	e.want(400, e.do("POST", "/api/v1/archive/new", `{"by":"name","since":"2026-12-27T00:00:00Z","limit":-1}`))
	legacy.Store(true)
	for _, endpoint := range []string{"search", "overview"} {
		r := e.want(200, e.do("POST", "/api/v1/archive/"+endpoint, `{}`))
		if !strings.Contains(r.body, `"dnssec_available":false`) {
			t.Fatalf("%s did not report missing columns: %s", endpoint, r.body)
		}
	}
	backend.Close()
	e.want(503, e.do("GET", "/api/v1/archive/status", nil))
}
