package server_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"blind-compass/internal/model"
	"blind-compass/internal/server"
	"blind-compass/internal/server/servertest"
)

type diagController struct {
	*servertest.Fake
	events  []model.Event
	history []model.RouteHistory
}

func (d *diagController) Events(limit int) []model.Event {
	return d.events[:min(limit, len(d.events))]
}
func (d *diagController) Servers() []model.ServerStatus      { return nil }
func (d *diagController) RouteHistory() []model.RouteHistory { return d.history }
func (d *diagController) PreviewServers(model.VPNConfig) (model.ServerPreview, error) {
	return model.ServerPreview{}, nil
}
func (d *diagController) TestServer(_ context.Context, name string) (model.ServerTest, error) {
	switch name {
	case "busy":
		return model.ServerTest{}, fmt.Errorf("test: %w", model.ErrBusy)
	case "active":
		return model.ServerTest{}, fmt.Errorf("test: %w", model.ErrServerInUse)
	case "unknown":
		return model.ServerTest{}, fmt.Errorf("test: %w", model.ErrUnknownServer)
	}
	return model.ServerTest{}, nil
}
func (d *diagController) Trace(_ context.Context, in model.TraceRequest) (model.TraceResult, error) {
	if in.Name == "nas.home.arpa" {
		return model.TraceResult{}, fmt.Errorf("trace: %w", model.ErrLocalName)
	}
	return model.TraceResult{}, nil
}

func TestDiagnosticEndpoints(t *testing.T) {
	fake, err := servertest.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { fake.Close() })
	d := &diagController{Fake: fake}
	s, err := server.New(server.Options{Controller: d, Vault: d.Vault, SetupToken: setupToken})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })

	request := func(method, path, body, token string, headers ...string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, "http://127.0.0.1/api/v1"+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		for i := 0; i < len(headers); i += 2 {
			req.Header.Set(headers[i], headers[i+1])
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, req)
		return w
	}
	want := func(w *httptest.ResponseRecorder, code int) string {
		t.Helper()
		if w.Code != code {
			t.Fatalf("status = %d, want %d: %s", w.Code, code, w.Body)
		}
		return strings.TrimSpace(w.Body.String())
	}
	login := request("POST", "/auth/setup", fmt.Sprintf(`{"token":%q,"username":"admin","password":%q}`, setupToken, password), "")
	var sess struct{ CSRF string }
	if err := json.Unmarshal([]byte(want(login, 200)), &sess); err != nil || sess.CSRF == "" {
		t.Fatalf("missing setup CSRF: %v", err)
	}
	cookie := login.Result().Cookies()[0]
	token := func(scope string) string {
		t.Helper()
		w := request("POST", "/tokens", fmt.Sprintf(`{"name":%q,"scope":%q}`, scope, scope), "",
			"Cookie", cookie.Name+"="+cookie.Value, "X-CSRF-Token", sess.CSRF)
		var got struct{ Token string }
		if err := json.Unmarshal([]byte(want(w, 201)), &got); err != nil || got.Token == "" {
			t.Fatalf("missing %s token: %v", scope, err)
		}
		return got.Token
	}
	read, apply := token("read"), token("apply")

	for _, tc := range []struct {
		method, path string
		needsApply   bool
		arrays       []string
	}{
		{"GET", "/events", false, []string{""}},
		{"GET", "/servers", false, []string{""}},
		{"POST", "/servers/preview", false, []string{"locations", "without", "unknown"}},
		{"POST", "/servers/test", true, nil},
		{"POST", "/trace", true, []string{"answer", "hops", "attempts"}},
		{"POST", "/diagnostics/dnssec", true, []string{"attempts"}},
		{"GET", "/upstream/history", false, []string{""}},
	} {
		t.Run(tc.path, func(t *testing.T) {
			want(request(tc.method, tc.path, "{}", ""), 401)
			authorized := read
			if tc.needsApply {
				want(request(tc.method, tc.path, "{}", read), 403)
				authorized = apply
			}
			body := want(request(tc.method, tc.path, "{}", authorized), 200)
			for _, field := range tc.arrays {
				if field == "" {
					if body != "[]" {
						t.Fatalf("expected empty array: %s", body)
					}
				} else if !strings.Contains(body, `"`+field+`":[]`) {
					t.Fatalf("expected empty %s array: %s", field, body)
				}
			}
		})
	}

	for _, tc := range []struct {
		path, name string
		status     int
	}{
		{"/servers/test", "busy", 409},
		{"/servers/test", "active", 409},
		{"/servers/test", "unknown", 404},
		{"/trace", "nas.home.arpa", 422},
	} {
		want(request("POST", tc.path, fmt.Sprintf(`{"name":%q}`, tc.name), apply), tc.status)
	}

	d.history = []model.RouteHistory{{TunnelID: "t1"}}
	if body := want(request("GET", "/upstream/history", "", read), 200); !strings.Contains(body, `"points":[]`) {
		t.Fatalf("expected empty points array: %s", body)
	}
	d.events = make([]model.Event, 500)
	for _, tc := range []struct {
		query string
		count int
	}{{"", 100}, {"?limit=1", 1}, {"?limit=500", 500}} {
		body := want(request("GET", "/events"+tc.query, "", read), 200)
		var got []model.Event
		if err := json.Unmarshal([]byte(body), &got); err != nil || len(got) != tc.count {
			t.Fatalf("limit %q: got %d events, want %d (%v)", tc.query, len(got), tc.count, err)
		}
	}
	for _, limit := range []string{"0", "-1", "501", "abc"} {
		want(request("GET", "/events?limit="+limit, "", read), 400)
	}
}
