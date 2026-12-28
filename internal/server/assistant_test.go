package server_test

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"blind-compass/internal/archive"
	"blind-compass/internal/assistant"
	"blind-compass/internal/model"
	"blind-compass/internal/server"
	"blind-compass/internal/server/servertest"
)

func newEnvWithAssistant(t *testing.T, a *archive.Archive, asst *assistant.Assistant) (*env, *server.Server) {
	t.Helper()
	fake, err := servertest.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { fake.Close() })
	srv, err := server.New(server.Options{
		Controller: fake,
		Vault:      fake.Vault,
		SetupToken: setupToken,
		Archive:    a,
		Assistant:  asst,
	})
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- srv.Serve(l) }()
	jar, _ := cookiejar.New(nil)
	tr := &http.Transport{}
	t.Cleanup(func() {
		tr.CloseIdleConnections()
		srv.Close()
		if err := <-done; err != nil {
			t.Error(err)
		}
	})
	return &env{
		t:    t,
		fake: fake,
		url:  "http://" + l.Addr().String(),
		c:    &http.Client{Jar: jar, Transport: tr, Timeout: 10 * time.Second},
	}, srv
}

func TestAssistantEndpointsAndStreaming(t *testing.T) {
	var archiveOnline atomic.Bool
	ch := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !archiveOnline.Load() {
			http.Error(w, "raw clickhouse failure", http.StatusServiceUnavailable)
			return
		}
		q := r.URL.Query().Get("query")
		switch {
		case strings.Contains(q, " AS oldest"):
			fmt.Fprint(w, `{"data":[{"rows":10,"oldest":"2026-12-27T00:00:00Z","newest":"2026-12-28T00:00:00Z"}]}`)
		case strings.Contains(q, "GROUP BY key"):
			fmt.Fprint(w, `{"data":[{"key":"ads.example","count":10,"first":"2026-12-27T00:00:00Z","last":"2026-12-28T00:00:00Z"}]}`)
		default:
			fmt.Fprint(w, `{"data":[]}`)
		}
	}))
	defer ch.Close()

	var llmRound atomic.Int32
	round2Release := make(chan struct{})
	llm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
			Tools []any `json:"tools"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if len(body.Tools) == 0 {
			// Test request
			fmt.Fprint(w, `{"choices":[{"message":{"role":"assistant","content":"OK"}}]}`)
			return
		}
		n := llmRound.Add(1)
		if n == 1 {
			fmt.Fprint(w, `{"choices":[{"message":{"role":"assistant","content":null,"tool_calls":[{"id":"c1","type":"function","function":{"name":"top","arguments":"{\"by\":\"name\"}"}}]}}]}`)
			return
		}
		<-round2Release
		fmt.Fprint(w, `{"choices":[{"message":{"role":"assistant","content":"ads.example had 10 lookups."}}]}`)
	}))
	defer llm.Close()

	arc := archive.New(t.TempDir(), nil)
	defer arc.Close()
	asst := assistant.New(assistant.Options{Archive: arc})
	defer asst.Close()

	e, srv := newEnvWithAssistant(t, arc, asst)

	// 1. Unauthenticated -> 401.
	e.want(401, e.do("GET", "/api/v1/assistant/status", nil))
	e.want(401, e.do("POST", "/api/v1/assistant/ask", `{"question":"hi"}`))
	e.want(401, e.do("POST", "/api/v1/assistant/test", nil))

	e.setup()

	// 2. Peer allow-list must NOT include Assistant endpoints.
	for _, tc := range []struct{ method, path string }{
		{"GET", "/assistant/status"},
		{"POST", "/assistant/ask"},
		{"POST", "/assistant/test"},
	} {
		resp, err := srv.HandlePeerCall(t.Context(), model.PeerRequest{
			Method: tc.method, Path: tc.path, Scope: "admin",
		})
		if err != nil {
			t.Fatal(err)
		}
		if resp.Status != http.StatusNotFound {
			t.Fatalf("Peer %s %s status = %d, want 404", tc.method, tc.path, resp.Status)
		}
	}

	// 3. Scope check: read token cannot call /assistant/test (403), apply token can.
	readTok := e.token("read")
	applyTok := e.token("apply")
	req, _ := http.NewRequest("POST", e.url+"/api/v1/assistant/test", nil)
	req.Header.Set("Authorization", "Bearer "+readTok)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusForbidden {
		t.Fatalf("read token /assistant/test status = %d, want 403", res.StatusCode)
	}

	// 4. Disabled state: status returns 200 with exact JSON fields; ask returns 409.
	stResp := e.want(200, e.do("GET", "/api/v1/assistant/status", nil)).body
	for _, want := range []string{`"enabled":false`, `"model":""`, `"busy":false`, `"last_ok":null`, `"last_error":""`} {
		if !strings.Contains(stResp, want) {
			t.Fatalf("disabled status missing %s: %s", want, stResp)
		}
	}
	e.want(409, e.do("POST", "/api/v1/assistant/ask", `{"question":"hi"}`))

	// Enable assistant while archive is still disabled -> ask returns 409.
	asst.Configure(model.AssistantConfig{Enabled: true, URL: llm.URL + "/v1", Model: "qwen2.5", MaxAnswerTokens: 1500})
	e.want(409, e.do("POST", "/api/v1/assistant/ask", `{"question":"hi"}`))

	// Test endpoint with apply token succeeds and updates status.last_ok.
	req2, _ := http.NewRequest("POST", e.url+"/api/v1/assistant/test", nil)
	req2.Header.Set("Authorization", "Bearer "+applyTok)
	res2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	testBody, _ := io.ReadAll(res2.Body)
	res2.Body.Close()
	if res2.StatusCode != 200 || !strings.Contains(string(testBody), `"ok":true,"error":""`) {
		t.Fatalf("apply token /assistant/test = %d %s", res2.StatusCode, testBody)
	}

	// Enable archive while ClickHouse is offline -> ask returns 503 before streaming!
	arc.Configure(model.ArchiveConfig{Enabled: true, URL: ch.URL, Database: "blind_compass", Table: "lookups", RetentionDays: 90}, model.HAStandalone, "node-a")
	r503 := e.want(503, e.do("POST", "/api/v1/assistant/ask", `{"question":"hi"}`))
	if strings.Contains(r503.body, "raw clickhouse failure") {
		t.Fatal("503 response leaked raw ClickHouse text")
	}

	// Bring ClickHouse online and verify 400 validation cases.
	archiveOnline.Store(true)
	invalidAsks := []string{
		`{}`,
		`{"question":"   "}`,
		fmt.Sprintf(`{"question":%q}`, strings.Repeat("a", 2001)),
		`{"question":"ok","unknown":1}`,
		`{"question":"ok","history":[{"role":"system","content":"nope"}]}`,
		fmt.Sprintf(`{"question":"ok","history":[{"role":"user","content":%q}]}`, strings.Repeat("b", 8001)),
		`{"question":"ok","filter":{"client_cidr":"not-a-cidr"}}`,
		`{"question":"ok","filter":{"from":"2026-12-28T00:00:00Z","to":"2026-12-27T00:00:00Z"}}`,
	}
	for _, body := range invalidAsks {
		e.want(400, e.do("POST", "/api/v1/assistant/ask", body))
	}

	// Verify incremental NDJSON streaming AND 429 busy while in-flight!
	askReq, _ := http.NewRequest("POST", e.url+"/api/v1/assistant/ask", strings.NewReader(`{"question":"What are the top names?"}`))
	askReq.Header.Set("Content-Type", "application/json")
	askReq.Header.Set("Authorization", "Bearer "+readTok)
	streamResp, err := http.DefaultClient.Do(askReq)
	if err != nil {
		t.Fatal(err)
	}
	defer streamResp.Body.Close()
	if streamResp.StatusCode != 200 {
		t.Fatalf("ask status = %d, want 200", streamResp.StatusCode)
	}
	if ct := streamResp.Header.Get("Content-Type"); ct != "application/x-ndjson" {
		t.Fatalf("Content-Type = %q, want application/x-ndjson", ct)
	}

	scanner := bufio.NewScanner(streamResp.Body)
	// Line 1 (query) must arrive and flush BEFORE round 2 is released!
	if !scanner.Scan() {
		t.Fatalf("expected first NDJSON line: %v", scanner.Err())
	}
	line1 := scanner.Text()
	if !strings.Contains(line1, `"type":"query"`) || !strings.Contains(line1, `"tool":"top"`) || !strings.Contains(line1, `"rows":1`) {
		t.Fatalf("unexpected line 1: %s", line1)
	}

	// While ask #1 is blocked waiting for round 2, ask #2 must get 429!
	e.want(429, e.do("POST", "/api/v1/assistant/ask", `{"question":"concurrent"}`))
	if st := e.want(200, e.do("GET", "/api/v1/assistant/status", nil)).body; !strings.Contains(st, `"busy":true`) {
		t.Fatalf("expected busy:true while ask in flight: %s", st)
	}

	// Unblock round 2 and verify final answer line.
	close(round2Release)
	if !scanner.Scan() {
		t.Fatalf("expected answer NDJSON line: %v", scanner.Err())
	}
	line2 := scanner.Text()
	if !strings.Contains(line2, `"type":"answer"`) || !strings.Contains(line2, `"rounds":2`) || !strings.Contains(line2, `"queries":1`) {
		t.Fatalf("unexpected line 2: %s", line2)
	}
	if scanner.Scan() {
		t.Fatalf("unexpected extra NDJSON line: %s", scanner.Text())
	}
}

func TestAssistantClientDisconnectStopsHTTPAsk(t *testing.T) {
	ch := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"data":[{"rows":0,"oldest":null,"newest":null}]}`)
	}))
	defer ch.Close()

	started := make(chan struct{})
	canceled := make(chan struct{})
	llm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		close(started)
		<-r.Context().Done()
		close(canceled)
	}))
	defer llm.Close()

	arc := archive.New(t.TempDir(), nil)
	defer arc.Close()
	arc.Configure(model.ArchiveConfig{Enabled: true, URL: ch.URL, Database: "blind_compass", Table: "lookups", RetentionDays: 90}, model.HAStandalone, "node-a")
	asst := assistant.New(assistant.Options{Archive: arc})
	defer asst.Close()
	asst.Configure(model.AssistantConfig{Enabled: true, URL: llm.URL + "/v1", Model: "m"})

	e, _ := newEnvWithAssistant(t, arc, asst)
	e.setup()
	readTok := e.token("read")

	ctx, cancel := context.WithCancel(t.Context())
	req, _ := http.NewRequestWithContext(ctx, "POST", e.url+"/api/v1/assistant/ask", strings.NewReader(`{"question":"cancel me"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+readTok)

	go func() {
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
	}()

	<-started
	cancel()
	select {
	case <-canceled:
	case <-time.After(2 * time.Second):
		t.Fatal("model call was not canceled when HTTP client disconnected")
	}
}

// Finding 2 (HTTP layer): a single absolute deadline must cover preflight + streaming writes,
// never resetting SetWriteDeadline per emitted line.
func TestAssistantAskDeadlineBoundsPreflightAndSlowReader(t *testing.T) {
	ch := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query().Get("query")
		if strings.Contains(q, " AS oldest") {
			fmt.Fprint(w, `{"data":[{"rows":1,"oldest":"2026-12-27T00:00:00Z","newest":"2026-12-28T00:00:00Z"}]}`)
			return
		}
		fmt.Fprint(w, `{"data":[]}`)
	}))
	defer ch.Close()

	// Emit many tool calls sequentially, each taking 60ms, with AskDeadline = 200ms.
	// If write deadlines kept extending or if Run didn't honor the single deadline,
	// we also verify with a ResponseWriter wrapper that SetWriteDeadline never moves forward.
	var round atomic.Int32
	llm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := round.Add(1)
		if n <= 3 {
			fmt.Fprintf(w, `{"choices":[{"message":{"role":"assistant","content":null,"tool_calls":[{"id":"c%d","type":"function","function":{"name":"top","arguments":"{\"by\":\"name\"}"}}]}}]}`, n)
			return
		}
		fmt.Fprint(w, `{"choices":[{"message":{"role":"assistant","content":"done"}}]}`)
	}))
	defer llm.Close()

	arc := archive.New(t.TempDir(), nil)
	defer arc.Close()
	arc.Configure(model.ArchiveConfig{Enabled: true, URL: ch.URL, Database: "blind_compass", Table: "lookups", RetentionDays: 90}, model.HAStandalone, "node-a")
	asst := assistant.New(assistant.Options{Archive: arc, AskDeadline: 300 * time.Millisecond})
	defer asst.Close()
	asst.Configure(model.AssistantConfig{Enabled: true, URL: llm.URL + "/v1", Model: "m"})

	fake, err := servertest.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer fake.Close()
	srv, err := server.New(server.Options{
		Controller: fake,
		Vault:      fake.Vault,
		SetupToken: setupToken,
		Archive:    arc,
		Assistant:  asst,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	// Setup admin user & mint read token directly via httptest recorder.
	setupRec := httptest.NewRecorder()
	setupReq := httptest.NewRequest("POST", "http://localhost/api/v1/auth/setup",
		strings.NewReader(fmt.Sprintf(`{"token":%q,"username":"admin","password":%q}`, setupToken, password)))
	setupReq.Header.Set("Content-Type", "application/json")
	srv.ServeHTTP(setupRec, setupReq)
	if setupRec.Code != 200 {
		t.Fatalf("setup failed: %d %s", setupRec.Code, setupRec.Body.String())
	}
	var sess struct{ CSRF string }
	_ = json.Unmarshal(setupRec.Body.Bytes(), &sess)
	cookies := setupRec.Result().Cookies()

	tokRec := httptest.NewRecorder()
	tokReq := httptest.NewRequest("POST", "http://localhost/api/v1/tokens", strings.NewReader(`{"name":"r","scope":"read"}`))
	tokReq.Header.Set("Content-Type", "application/json")
	tokReq.Header.Set("X-CSRF-Token", sess.CSRF)
	for _, c := range cookies {
		tokReq.AddCookie(c)
	}
	srv.ServeHTTP(tokRec, tokReq)
	if tokRec.Code != 201 {
		t.Fatalf("token failed: %d %s", tokRec.Code, tokRec.Body.String())
	}
	var tokOut struct{ Token string }
	_ = json.Unmarshal(tokRec.Body.Bytes(), &tokOut)

	rec := &deadlineTrackingWriter{ResponseRecorder: httptest.NewRecorder()}
	start := time.Now()
	askReq := httptest.NewRequest("POST", "http://localhost/api/v1/assistant/ask", strings.NewReader(`{"question":"deadlines"}`))
	askReq.Header.Set("Content-Type", "application/json")
	askReq.Header.Set("Authorization", "Bearer "+tokOut.Token)
	srv.ServeHTTP(rec, askReq)

	if rec.Code != 200 {
		t.Fatalf("ask status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	if len(rec.deadlines) == 0 {
		t.Fatal("handler never called SetWriteDeadline")
	}
	maxAllowed := start.Add(asst.AskDeadline() + 50*time.Millisecond)
	first := rec.deadlines[0]
	for i, dl := range rec.deadlines {
		if dl.After(maxAllowed) {
			t.Fatalf("write deadline[%d] = %v exceeds single ask deadline bound %v (delta +%v)", i, dl, maxAllowed, dl.Sub(maxAllowed))
		}
		if dl.After(first) {
			t.Fatalf("write deadline[%d] extended past initial deadline (%v -> %v)", i, first, dl)
		}
	}
}

type deadlineTrackingWriter struct {
	*httptest.ResponseRecorder
	deadlines []time.Time
}

func (w *deadlineTrackingWriter) SetWriteDeadline(t time.Time) error {
	w.deadlines = append(w.deadlines, t)
	return nil
}
