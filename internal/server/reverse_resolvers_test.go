package server_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"blind-compass/internal/model"
	"blind-compass/internal/server"
	"blind-compass/internal/server/servertest"
	"blind-compass/internal/store"
)

func TestReverseResolverConfigAndStatus(t *testing.T) {
	e := newEnv(t, nil)
	e.setup()
	const section = "/api/v1/config/reverse_resolvers"
	const status = "/api/v1/reverse-resolvers"
	for _, path := range []string{section, status} {
		if r := e.want(200, e.do("GET", path, nil)); strings.TrimSpace(r.body) != "[]" {
			t.Fatalf("GET %s = %s, want []", path, r.body)
		}
	}
	if r := e.want(200, e.do("GET", "/api/v1/config", nil)); !strings.Contains(r.body, `"reverse_resolvers":[]`) {
		t.Fatalf("GET /config missing empty Reverse Resolvers: %s", r.body)
	}
	e.want(403, e.do("PUT", section, `[]`, "Authorization", "Bearer "+e.token("read"), "If-Match", e.revision()))
	e.want(428, e.do("PUT", section, `[]`))
	r := e.want(422, e.do("PUT", section, `[{"address":"8.8.8.8"}]`, "If-Match", e.revision()))
	if !strings.Contains(r.body, `"path":"reverse_resolvers[0].address"`) {
		t.Fatalf("missing validation field: %s", r.body)
	}
	e.want(200, e.do("PUT", section, `[{"address":"[::ffff:127.0.0.1]:5353"},{"address":"10.110.20.1","cidrs":["10.110.20.99/24"]}]`, "If-Match", e.revision()))
	r = e.want(200, e.do("GET", section, nil))
	var rules []model.ReverseResolverConfig
	want := []model.ReverseResolverConfig{
		{Address: "127.0.0.1:5353"}, {Address: "10.110.20.1:53", CIDRs: []string{"10.110.20.0/24"}},
	}
	if err := json.Unmarshal([]byte(r.body), &rules); err != nil || !reflect.DeepEqual(rules, want) || r.header.Get("ETag") != e.revision() {
		t.Fatalf("GET section = %s, ETag %q, error %v", r.body, r.header.Get("ETag"), err)
	}
	checkReverseResolverStatus(t, e.want(200, e.do("GET", status, nil)).body)
	e.want(200, e.do("PATCH", section, `[{"address":"[fd00::1]"}]`, "If-Match", e.revision(), "Content-Type", "application/merge-patch+json"))
	if got := e.stored().ReverseResolvers; !reflect.DeepEqual(got, []model.ReverseResolverConfig{{Address: "[fd00::1]:53"}}) {
		t.Fatalf("PATCH stored %+v", got)
	}
	e.want(200, e.do("PATCH", section, `[]`, "If-Match", e.revision(), "Content-Type", "application/merge-patch+json"))
	if r := e.want(200, e.do("GET", section, nil)); strings.TrimSpace(r.body) != "[]" {
		t.Fatalf("GET section after clearing = %s, want []", r.body)
	}
	if r := e.want(200, e.do("GET", "/api/v1/queries", nil)); !strings.Contains(r.body, `"client_name":`) {
		t.Fatalf("sample queries missing client_name: %s", r.body)
	}
}

func checkReverseResolverStatus(t *testing.T, body string) {
	t.Helper()
	want := []model.ReverseResolverStatus{
		{Address: "127.0.0.1:5353", Skipped: "matches a listener on this Node"},
		{Address: "10.110.20.1:53", CIDRs: []string{"10.110.20.0/24"}, Active: true},
	}
	var got []model.ReverseResolverStatus
	if err := json.Unmarshal([]byte(body), &got); err != nil || !reflect.DeepEqual(got, want) {
		t.Fatalf("Reverse Resolver status = %s, error %v", body, err)
	}
}

func TestSecondaryReverseResolverForwarding(t *testing.T) {
	base, err := servertest.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = base.Close() })
	cfg := store.DefaultConfig()
	cfg.ReverseResolvers = []model.ReverseResolverConfig{
		{Address: "127.0.0.1:5353"}, {Address: "10.110.20.1", CIDRs: []string{"10.110.20.0/24"}},
	}
	if err := base.Seed(cfg); err != nil {
		t.Fatal(err)
	}
	peer, err := server.New(server.Options{Controller: base, Vault: base.Vault})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = peer.Close() })
	var configReads, sectionWrites, sharedWrites atomic.Int32
	var waited atomic.Int64
	var diverged atomic.Bool
	ctl := &secondaryForwardFake{
		Fake:     base,
		haStatus: model.HAStatus{Mode: model.HASecondary, Connected: true, PrimaryRevision: 10},
		pairStatus: model.PairStatus{
			Peer:           &model.PairPeer{Reachable: true, Summary: model.NodeSummary{Revision: 10}},
			SharedSettings: model.SharedSettingsStatus{Writable: true},
		},
		callPeer: func(ctx context.Context, req model.PeerRequest) (model.PeerResponse, error) {
			switch {
			case req.Method == "GET" && req.Path == "/reverse-resolvers":
				return peer.HandlePeerCall(ctx, req)
			case req.Method == "GET" && req.Path == "/config":
				configReads.Add(1)
				primary := store.Normalize(cfg)
				if diverged.Load() {
					primary.ReverseResolvers = nil
				}
				body, err := json.Marshal(map[string]any{"revision": 10, "config": primary})
				return model.PeerResponse{Status: 200, Body: body}, err
			case req.Method == "PUT" && req.Path == "/config/reverse_resolvers":
				sectionWrites.Add(1)
				if req.IfMatch != `"10"` || string(req.Body) != `[{"address":"[fd00::1]"}]` {
					t.Errorf("unexpected forwarded PUT: %+v", req)
				}
				body, err := json.Marshal(model.ApplyResult{Revision: 11, Changed: true, Changes: []string{"reverse_resolvers: updated"}})
				return model.PeerResponse{Status: 200, ContentType: "application/json", Body: body}, err
			default:
				t.Errorf("unexpected peer request: %+v", req)
				return model.PeerResponse{Status: 404}, nil
			}
		},
		forwardSharedApply: func(_ context.Context, req model.SharedApplyRequest) (model.ApplyResult, error) {
			sharedWrites.Add(1)
			got, err := store.ParseYAML(req.YAML)
			if err != nil {
				return model.ApplyResult{}, err
			}
			if req.ExpectedRevision != 10 || !reflect.DeepEqual(got.ReverseResolvers, []model.ReverseResolverConfig{{Address: "[fd00::2]:53"}}) {
				t.Errorf("unexpected forwarded apply at revision %d with Reverse Resolvers %+v", req.ExpectedRevision, got.ReverseResolvers)
			}
			return model.ApplyResult{Revision: 12, Changed: true, Changes: []string{"reverse_resolvers: updated"}}, nil
		},
		waitRev: func(_ context.Context, rev int64) error {
			waited.Store(rev)
			return nil
		},
	}
	srv, err := server.New(server.Options{Controller: ctl, Vault: base.Vault, SetupToken: setupToken, ReplicationWait: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	client := ts.Client()
	client.Jar, _ = cookiejar.New(nil)
	e := &env{t: t, fake: base, url: ts.URL, c: client}
	e.setup()
	checkReverseResolverStatus(t, e.want(200, e.do(http.MethodGet, "/api/v1/peer/reverse-resolvers", nil)).body)
	for _, path := range []string{"/archive/search", "/archive/top", "/archive/series", "/archive/overview"} {
		e.want(404, e.do("POST", "/api/v1/peer"+path, `{}`))
		res, err := peer.HandlePeerCall(t.Context(), model.PeerRequest{Method: "POST", Path: path, Scope: "read", Body: []byte(`{}`)})
		if err != nil || res.Status != 404 {
			t.Fatalf("HandlePeerCall %s = %d, %v", path, res.Status, err)
		}
	}
	const section = "/api/v1/config/reverse_resolvers"
	e.want(200, e.do("PUT", section, `[{"address":"127.0.0.1:5353","cidrs":[]},{"address":"10.110.20.1","cidrs":["10.110.20.1/24"]}]`, "If-Match", e.revision()))
	if sectionWrites.Load() != 0 {
		t.Fatal("equivalent PUT was forwarded")
	}
	e.want(200, e.do("PUT", section, `[{"address":"[fd00::1]"}]`, "If-Match", e.revision()))
	if sectionWrites.Load() != 1 || waited.Load() != 11 {
		t.Fatalf("PUT forwarding writes = %d, waited for revision %d", sectionWrites.Load(), waited.Load())
	}

	const apply = "/api/v1/config/apply"
	yaml := e.want(200, e.do("GET", "/api/v1/config/export", nil)).body
	r := e.want(200, e.do("POST", apply, yaml, "Content-Type", "application/yaml"))
	if !strings.Contains(r.body, `"changed":false`) || configReads.Load() != 0 || sharedWrites.Load() != 0 {
		t.Fatalf("unchanged YAML apply contacted Primary or reported changes: %s", r.body)
	}
	next, err := store.ParseYAML([]byte(yaml))
	if err != nil {
		t.Fatal(err)
	}
	next.ReverseResolvers = []model.ReverseResolverConfig{{Address: "fd00::2"}}
	updated, err := store.ExportYAML(next, store.Redacted)
	if err != nil {
		t.Fatal(err)
	}
	e.want(200, e.do("POST", apply, string(updated), "Content-Type", "application/yaml"))
	if configReads.Load() != 1 || sharedWrites.Load() != 1 || waited.Load() != 12 {
		t.Fatalf("YAML apply forwarding reads = %d, writes = %d, waited for revision %d", configReads.Load(), sharedWrites.Load(), waited.Load())
	}
	diverged.Store(true)
	r = e.want(409, e.do("POST", apply, string(updated), "Content-Type", "application/yaml"))
	if !strings.Contains(r.body, "reverse_resolvers changed on the Primary") || sharedWrites.Load() != 1 {
		t.Fatalf("diverged YAML apply = %s, writes = %d", r.body, sharedWrites.Load())
	}
}
