package server_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"blind-compass/internal/model"
	"blind-compass/internal/server"
	"blind-compass/internal/server/servertest"
	"blind-compass/internal/store"
)

func TestAssistantConfigSecretsAndValidation(t *testing.T) {
	e := newEnv(t, nil)
	e.setup()
	e.want(200, e.do("PUT", "/api/v1/config/assistant", `{
		"enabled":true,
		"url":"https://llm.internal.example/v1",
		"address":"192.0.2.10:8443",
		"model":"llama-3.3",
		"api_key":"sk-assistant-secret-key",
		"max_answer_tokens":2000
	}`, "If-Match", e.revision()))

	load := func() model.AssistantConfig {
		t.Helper()
		cfg, _, err := e.fake.Store().Load(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return cfg.Assistant
	}
	before := load()
	if !before.APIKey.IsSealed() {
		t.Fatal("assistant api_key was not sealed at rest")
	}
	got := e.want(200, e.do("GET", "/api/v1/config", nil)).body
	if strings.Contains(got, "sk-assistant-secret-key") {
		t.Fatal("assistant api_key leaked in GET /config")
	}
	var reply struct {
		Config model.Config `json:"config"`
	}
	if err := json.Unmarshal([]byte(got), &reply); err != nil {
		t.Fatal(err)
	}
	if !reply.Config.Assistant.APIKey.IsRedacted() {
		t.Fatal("assistant api_key was not redacted")
	}
	if reply.Config.Assistant.MaxAnswerTokens != 2000 {
		t.Fatalf("max_answer_tokens = %d, want 2000", reply.Config.Assistant.MaxAnswerTokens)
	}

	// PATCH preserves sealed API key.
	e.want(200, e.do("PATCH", "/api/v1/config/assistant", `{"max_answer_tokens":1800}`, "If-Match", e.revision()))
	before.MaxAnswerTokens = 1800
	if load() != before {
		t.Fatal("PATCH changed stored assistant api_key")
	}

	// YAML export + apply roundtrip never exposes plaintext and preserves sealed key.
	for _, suffix := range []string{"", "?secrets=sealed"} {
		exported := e.want(200, e.do("GET", "/api/v1/config/export"+suffix, nil)).body
		if strings.Contains(exported, "sk-assistant-secret-key") || !strings.Contains(exported, "max_answer_tokens: 1800") {
			t.Fatal("invalid assistant YAML export")
		}
		e.want(200, e.do("POST", "/api/v1/config/apply", exported, "Content-Type", "application/yaml"))
		if load() != before {
			t.Fatal("YAML round trip changed assistant config")
		}
	}

	// Validation checks.
	invalidCases := []struct {
		name string
		body string
	}{
		{"http non-loopback", `{"enabled":true,"url":"http://192.0.2.10:8080/v1","model":"m"}`},
		{"http loopback with non-loopback address", `{"enabled":true,"url":"http://127.0.0.1:8080/v1","address":"192.0.2.10:8080","model":"m"}`},
		{"url with userinfo", `{"enabled":true,"url":"https://user:pass@llm.example/v1","model":"m"}`},
		{"url with query", `{"enabled":true,"url":"https://llm.example/v1?a=1","model":"m"}`},
		{"missing model when enabled", `{"enabled":true,"url":"https://llm.example/v1","model":""}`},
		{"missing url when enabled", `{"enabled":true,"url":"","model":"m"}`},
		{"invalid address hostname", `{"enabled":true,"url":"https://llm.example/v1","address":"other.example:443","model":"m"}`},
		{"max_answer_tokens too low", `{"enabled":true,"url":"https://llm.example/v1","model":"m","max_answer_tokens":99}`},
		{"max_answer_tokens too high", `{"enabled":true,"url":"https://llm.example/v1","model":"m","max_answer_tokens":8001}`},
		{"private key in ca_pem", `{"enabled":true,"url":"https://llm.example/v1","model":"m","ca_pem":"-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----"}`},
	}
	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			e.want(422, e.do("PUT", "/api/v1/config/assistant", tc.body, "If-Match", e.revision()))
		})
	}

	// Loopback HTTP is accepted.
	e.want(200, e.do("PUT", "/api/v1/config/assistant", `{
		"enabled":true,"url":"http://127.0.0.1:11434/v1","model":"qwen2.5","max_answer_tokens":1500
	}`, "If-Match", e.revision()))
}

func TestAssistantSecondaryForwarding(t *testing.T) {
	base, err := servertest.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = base.Close() })
	if err := base.Seed(servertest.Demo()); err != nil {
		t.Fatal(err)
	}

	var forwardedReq model.PeerRequest
	var forwardedCount int
	var waitedRev int64

	ctl := &secondaryForwardFake{
		Fake: base,
		haStatus: model.HAStatus{
			Mode:            model.HASecondary,
			Connected:       true,
			PrimaryRevision: 10,
		},
		pairStatus: model.PairStatus{
			Mode: model.HASecondary,
			Peer: &model.PairPeer{
				Node:      "primary",
				Role:      model.HAPrimary,
				Reachable: true,
				LastSeen:  time.Now(),
				Summary:   model.NodeSummary{Node: "primary", Role: model.HAPrimary, Revision: 10},
			},
			SharedSettings: model.SharedSettingsStatus{Writable: true},
		},
		callPeer: func(_ context.Context, req model.PeerRequest) (model.PeerResponse, error) {
			forwardedCount++
			forwardedReq = req
			body, _ := json.Marshal(model.ApplyResult{Revision: 11, Changed: true, Changes: []string{"assistant: updated"}})
			return model.PeerResponse{Status: http.StatusOK, ContentType: "application/json", Body: body}, nil
		},
		waitRev: func(_ context.Context, rev int64) error {
			waitedRev = rev
			return nil
		},
	}

	srv, err := server.New(server.Options{
		Controller:      ctl,
		Vault:           base.Vault,
		SetupToken:      "setup-token-assistant-fwd",
		ReplicationWait: time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)

	setupReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/auth/setup",
		strings.NewReader(`{"token":"setup-token-assistant-fwd","username":"admin","password":"super-secret-password-1"}`))
	setupReq.Header.Set("Content-Type", "application/json")
	setupResp, err := http.DefaultClient.Do(setupReq)
	if err != nil || setupResp.StatusCode != http.StatusOK {
		t.Fatalf("setup failed: %v", err)
	}
	var sess struct{ CSRF string }
	_ = json.NewDecoder(setupResp.Body).Decode(&sess)
	cookies := setupResp.Cookies()
	setupResp.Body.Close()

	_, localRev, _ := base.Store().Load(t.Context())
	payload := `{"enabled":true,"url":"https://llm.internal.example/v1","model":"qwen2.5","api_key":"sk-fwd-key","max_answer_tokens":1500}`
	req, _ := http.NewRequest(http.MethodPut, ts.URL+"/api/v1/config/assistant", strings.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("If-Match", `"`+jsonInt(localRev)+`"`)
	req.Header.Set("X-CSRF-Token", sess.CSRF)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("forwarded PUT /config/assistant status = %d, want 200", resp.StatusCode)
	}
	if forwardedCount != 1 {
		t.Fatalf("forwardedCount = %d, want 1", forwardedCount)
	}
	if forwardedReq.Method != http.MethodPut || forwardedReq.Path != "/config/assistant" || forwardedReq.IfMatch != `"10"` {
		t.Fatalf("unexpected forwarded request: %+v", forwardedReq)
	}
	if waitedRev != 11 {
		t.Fatalf("waitedRev = %d, want 11", waitedRev)
	}

	// Also verify full YAML config apply on Secondary forwards assistant edits via ForwardSharedApply.
	var sharedApplyYAML string
	ctl.callPeer = func(_ context.Context, req model.PeerRequest) (model.PeerResponse, error) {
		if req.Method == http.MethodGet && req.Path == "/config" {
			cfg, _, _ := base.Store().Load(t.Context())
			b, _ := json.Marshal(struct {
				Revision int64         `json:"revision"`
				Config   *model.Config `json:"config"`
			}{Revision: 10, Config: cfg.Redacted()})
			return model.PeerResponse{Status: http.StatusOK, ContentType: "application/json", Body: b}, nil
		}
		return model.PeerResponse{Status: http.StatusNotFound}, nil
	}
	ctl.forwardSharedApply = func(_ context.Context, req model.SharedApplyRequest) (model.ApplyResult, error) {
		sharedApplyYAML = string(req.YAML)
		return model.ApplyResult{Revision: 12, Changed: true, Changes: []string{"assistant: updated"}}, nil
	}

	exportReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/config/export", nil)
	for _, c := range cookies {
		exportReq.AddCookie(c)
	}
	exportResp, err := http.DefaultClient.Do(exportReq)
	if err != nil {
		t.Fatal(err)
	}
	var exported strings.Builder
	buf := make([]byte, 4096)
	for {
		n, rerr := exportResp.Body.Read(buf)
		if n > 0 {
			exported.Write(buf[:n])
		}
		if rerr != nil {
			break
		}
	}
	exportResp.Body.Close()

	parsed, err := store.ParseYAML([]byte(exported.String()))
	if err != nil {
		t.Fatal(err)
	}
	parsed.Assistant = model.AssistantConfig{
		Enabled:         true,
		URL:             "https://llm.yaml.example/v1",
		Model:           "llama-3",
		APIKey:          "sk-yaml-forwarded",
		MaxAnswerTokens: 2200,
	}
	updatedYAML, err := store.ExportPlaintextYAML(parsed)
	if err != nil {
		t.Fatal(err)
	}
	applyReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/config/apply", strings.NewReader(string(updatedYAML)))
	applyReq.Header.Set("Content-Type", "application/yaml")
	applyReq.Header.Set("X-CSRF-Token", sess.CSRF)
	for _, c := range cookies {
		applyReq.AddCookie(c)
	}
	applyResp, err := http.DefaultClient.Do(applyReq)
	if err != nil {
		t.Fatal(err)
	}
	applyResp.Body.Close()
	if applyResp.StatusCode != http.StatusOK {
		t.Fatalf("forwarded YAML apply status = %d, want 200", applyResp.StatusCode)
	}
	if !strings.Contains(sharedApplyYAML, "https://llm.yaml.example/v1") || !strings.Contains(sharedApplyYAML, "sk-yaml-forwarded") {
		t.Fatalf("ForwardSharedApply YAML missing updated assistant fields: %s", sharedApplyYAML)
	}
}
