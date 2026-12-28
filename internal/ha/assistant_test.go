package ha

import (
	"bytes"
	"encoding/json"
	"testing"

	"blind-compass/internal/model"
)

func TestAssistantReplica(t *testing.T) {
	primary, v1 := newStore(t, 1)
	secondary, v2 := newStore(t, 2)
	cfg, _ := load(t, primary)
	cfg.Assistant = model.AssistantConfig{
		Enabled:         true,
		URL:             "https://llm.internal.example/v1",
		Address:         "192.0.2.10:8443",
		Model:           "qwen2.5-32b",
		APIKey:          "assistant-secret-token-value",
		MaxAnswerTokens: 2048,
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
	if sealed := stored.Assistant.APIKey; !sealed.IsSealed() || bytes.Contains(wire, []byte(sealed)) {
		t.Fatal("assistant.api_key sent as the Primary's local envelope")
	}
	if bytes.Contains(wire, []byte(cfg.Assistant.APIKey)) {
		t.Fatal("assistant.api_key sent in plaintext")
	}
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
	assertSecret(t, v2, got.Assistant.APIKey, model.AADAssistantAPIKey, cfg.Assistant.APIKey)
	if got.Redacted().Assistant != stored.Redacted().Assistant {
		t.Fatal("assistant settings changed during replication")
	}
}
