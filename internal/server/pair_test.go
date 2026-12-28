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
)

type secondaryForwardFake struct {
	*servertest.Fake
	haStatus           model.HAStatus
	pairStatus         model.PairStatus
	onPairStatus       func()
	callPeer           func(ctx context.Context, req model.PeerRequest) (model.PeerResponse, error)
	forwardSharedApply func(ctx context.Context, req model.SharedApplyRequest) (model.ApplyResult, error)
	waitRev            func(ctx context.Context, rev int64) error
}

func (f *secondaryForwardFake) ForwardSharedApply(ctx context.Context, req model.SharedApplyRequest) (model.ApplyResult, error) {
	if f.forwardSharedApply != nil {
		return f.forwardSharedApply(ctx, req)
	}
	return model.ApplyResult{Revision: req.ExpectedRevision + 1, Changed: true, Changes: []string{"site: updated"}}, nil
}

func (f *secondaryForwardFake) HAStatus() model.HAStatus { return f.haStatus }
func (f *secondaryForwardFake) SyncedConfig(ctx context.Context) (*model.Config, int64, int64, error) {
	cfg, rev, err := f.Store().Load(ctx)
	if err != nil {
		return nil, 0, 0, err
	}
	return cfg, rev, f.haStatus.PrimaryRevision, nil
}
func (f *secondaryForwardFake) PairStatus() model.PairStatus {
	if f.onPairStatus != nil {
		f.onPairStatus()
	}
	return f.pairStatus
}
func (f *secondaryForwardFake) CallPeer(ctx context.Context, req model.PeerRequest) (model.PeerResponse, error) {
	return f.callPeer(ctx, req)
}
func (f *secondaryForwardFake) WaitForPrimaryRevision(ctx context.Context, rev int64) error {
	return f.waitRev(ctx, rev)
}

func TestSecondaryForwardingTimeoutAndRevisionLag(t *testing.T) {
	base, err := servertest.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = base.Close() })
	if err := base.Seed(servertest.Demo()); err != nil {
		t.Fatal(err)
	}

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
			if req.IfMatch != `"10"` {
				t.Errorf("forwarded If-Match = %q, want %q", req.IfMatch, `"10"`)
			}
			body, _ := json.Marshal(model.ApplyResult{Revision: 11, Changed: true, Changes: []string{"site: updated"}})
			return model.PeerResponse{Status: http.StatusOK, ContentType: "application/json", Body: body}, nil
		},
		waitRev: func(ctx context.Context, _ int64) error {
			<-ctx.Done()
			return ctx.Err()
		},
	}

	srv, err := server.New(server.Options{
		Controller:      ctl,
		Vault:           base.Vault,
		SetupToken:      "setup-token-for-timeout-test",
		ReplicationWait: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)

	// Setup admin user and mint an admin token.
	setupReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/auth/setup",
		strings.NewReader(`{"token":"setup-token-for-timeout-test","username":"admin","password":"super-secret-password-1"}`))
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

	// 1. Replication wait timeout must answer 504 Gateway Timeout (never 202).
	req, _ := http.NewRequest(http.MethodPut, ts.URL+"/api/v1/config/site",
		strings.NewReader(`{"name":"timeout-test","base_domain":"int.example.com"}`))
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
	if resp.StatusCode != http.StatusGatewayTimeout {
		t.Fatalf("replication timeout status = %d, want 504", resp.StatusCode)
	}

	// 2. When Secondary has not yet applied Primary's current revision, answer 409 Conflict.
	ctl.pairStatus.Peer.Summary.Revision = 12
	req2, _ := http.NewRequest(http.MethodPut, ts.URL+"/api/v1/config/site",
		strings.NewReader(`{"name":"lag-test","base_domain":"int.example.com"}`))
	req2.Header.Set("Content-Type", "application/json")
	req2.Header.Set("If-Match", `"`+jsonInt(localRev)+`"`)
	req2.Header.Set("X-CSRF-Token", sess.CSRF)
	for _, c := range cookies {
		req2.AddCookie(c)
	}
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusConflict {
		t.Fatalf("unapplied primary revision status = %d, want 409", resp2.StatusCode)
	}
}

func jsonInt(n int64) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func TestPauseResumePeerDeadline(t *testing.T) {
	base, err := servertest.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = base.Close() })
	if err := base.Seed(servertest.Demo()); err != nil {
		t.Fatal(err)
	}

	var gotDeadline time.Time
	var hadDeadline bool
	ctl := &secondaryForwardFake{
		Fake:     base,
		haStatus: model.HAStatus{Mode: model.HAPrimary, Connected: true},
		callPeer: func(ctx context.Context, _ model.PeerRequest) (model.PeerResponse, error) {
			gotDeadline, hadDeadline = ctx.Deadline()
			return model.PeerResponse{}, context.DeadlineExceeded
		},
	}
	srv, err := server.New(server.Options{
		Controller: ctl,
		Vault:      base.Vault,
		SetupToken: "setup-token-pause-deadline",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)

	setupReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/auth/setup",
		strings.NewReader(`{"token":"setup-token-pause-deadline","username":"admin","password":"super-secret-password-1"}`))
	setupReq.Header.Set("Content-Type", "application/json")
	setupResp, err := http.DefaultClient.Do(setupReq)
	if err != nil || setupResp.StatusCode != http.StatusOK {
		t.Fatalf("setup failed: %v", err)
	}
	var sess struct{ CSRF string }
	_ = json.NewDecoder(setupResp.Body).Decode(&sess)
	cookies := setupResp.Cookies()
	setupResp.Body.Close()

	for _, tc := range []struct {
		method string
		body   string
	}{
		{http.MethodPost, `{"seconds":60,"nodes":"both"}`},
		{http.MethodDelete, `{"nodes":"both"}`},
	} {
		hadDeadline = false
		gotDeadline = time.Time{}
		req, _ := http.NewRequest(tc.method, ts.URL+"/api/v1/pauses", strings.NewReader(tc.body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-CSRF-Token", sess.CSRF)
		for _, c := range cookies {
			req.AddCookie(c)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var out struct {
			This struct {
				OK bool `json:"ok"`
			} `json:"this"`
			Peer *struct {
				OK    bool   `json:"ok"`
				Error string `json:"error"`
			} `json:"peer"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&out)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s /pauses status = %d, want 200", tc.method, resp.StatusCode)
		}
		if !hadDeadline {
			t.Fatalf("%s /pauses: CallPeer context had no dedicated deadline", tc.method)
		}
		rem := time.Until(gotDeadline)
		if rem <= 5*time.Second || rem > 12*time.Second {
			t.Fatalf("%s /pauses: CallPeer deadline remaining = %v, want ~10s", tc.method, rem)
		}
		if !out.This.OK || out.Peer == nil || out.Peer.OK || out.Peer.Error == "" {
			t.Fatalf("%s /pauses: unexpected result %+v", tc.method, out)
		}
	}

	// Verify a stalled Peer call actually times out at PausePeerTimeout and still
	// returns the local result cleanly.
	ctl.callPeer = func(ctx context.Context, _ model.PeerRequest) (model.PeerResponse, error) {
		<-ctx.Done()
		return model.PeerResponse{}, ctx.Err()
	}
	srv2, err := server.New(server.Options{
		Controller:       ctl,
		Vault:            base.Vault,
		PausePeerTimeout: 50 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv2.Close() })
	ts2 := httptest.NewServer(srv2)
	t.Cleanup(ts2.Close)

	loginReq, _ := http.NewRequest(http.MethodPost, ts2.URL+"/api/v1/auth/login",
		strings.NewReader(`{"username":"admin","password":"super-secret-password-1"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	loginResp, err := http.DefaultClient.Do(loginReq)
	if err != nil || loginResp.StatusCode != http.StatusOK {
		t.Fatalf("login failed: %v", err)
	}
	var sess2 struct{ CSRF string }
	_ = json.NewDecoder(loginResp.Body).Decode(&sess2)
	cookies2 := loginResp.Cookies()
	loginResp.Body.Close()

	start := time.Now()
	req, _ := http.NewRequest(http.MethodPost, ts2.URL+"/api/v1/pauses", strings.NewReader(`{"seconds":60,"nodes":"both"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-CSRF-Token", sess2.CSRF)
	for _, c := range cookies2 {
		req.AddCookie(c)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var stalledOut struct {
		This struct{ OK bool } `json:"this"`
		Peer *struct {
			OK    bool   `json:"ok"`
			Error string `json:"error"`
		} `json:"peer"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&stalledOut)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("stalled peer pause status = %d, want 200", resp.StatusCode)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("stalled peer pause took %v, expected ~50ms", time.Since(start))
	}
	if !stalledOut.This.OK || stalledOut.Peer == nil || stalledOut.Peer.OK || stalledOut.Peer.Error != "Peer call timed out" {
		t.Fatalf("unexpected stalled peer pause result: %+v", stalledOut)
	}
}

func TestForwardingRejectsReplicationRaceDuringPreparation(t *testing.T) {
	base, err := servertest.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = base.Close() })
	if err := base.Seed(servertest.Demo()); err != nil {
		t.Fatal(err)
	}

	var forwarded bool
	var forwardedIfMatch string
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
			forwarded = true
			forwardedIfMatch = req.IfMatch
			body, _ := json.Marshal(model.ApplyResult{Revision: 12, Changed: true, Changes: []string{"site: updated"}})
			return model.PeerResponse{Status: http.StatusOK, ContentType: "application/json", Body: body}, nil
		},
		waitRev: func(context.Context, int64) error { return nil },
	}

	srv, err := server.New(server.Options{
		Controller: ctl,
		Vault:      base.Vault,
		SetupToken: "setup-token-rev-race",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)

	setupReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/auth/setup",
		strings.NewReader(`{"token":"setup-token-rev-race","username":"admin","password":"super-secret-password-1"}`))
	setupReq.Header.Set("Content-Type", "application/json")
	setupResp, err := http.DefaultClient.Do(setupReq)
	if err != nil || setupResp.StatusCode != http.StatusOK {
		t.Fatalf("setup failed: %v", err)
	}
	var sess struct{ CSRF string }
	_ = json.NewDecoder(setupResp.Body).Decode(&sess)
	cookies := setupResp.Cookies()
	setupResp.Body.Close()

	_, staleLocalRev, _ := base.Store().Load(t.Context())

	// Simulate replication advancing Primary from 10 -> 11 right after the
	// handler reads the local revision, during preparation.
	advanced := false
	ctl.onPairStatus = func() {
		if advanced {
			return
		}
		advanced = true
		cfg, rev, err := base.Store().Load(context.Background())
		if err != nil {
			return
		}
		next := cfg.Clone()
		next.Site.Name = "newer-primary-edit"
		_, _ = base.Store().Apply(context.Background(), next, model.ApplyOptions{ExpectedRevision: rev})
		ctl.haStatus.PrimaryRevision = 11
		ctl.pairStatus.Peer.Summary.Revision = 11
	}

	req, _ := http.NewRequest(http.MethodPut, ts.URL+"/api/v1/config/site",
		strings.NewReader(`{"name":"stale-secondary-edit","base_domain":"int.example.com"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("If-Match", `"`+jsonInt(staleLocalRev)+`"`)
	req.Header.Set("X-CSRF-Token", sess.CSRF)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("stale write raced with replication: status = %d, want 409 (forwarded=%v ifMatch=%q)",
			resp.StatusCode, forwarded, forwardedIfMatch)
	}
	if forwarded {
		t.Fatalf("stale write was forwarded to Primary with If-Match=%q", forwardedIfMatch)
	}
}

func TestSecondaryRecordsEditReturns409WhenZoneUnmatched(t *testing.T) {
	base, err := servertest.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = base.Close() })
	if err := base.Seed(servertest.Demo()); err != nil {
		t.Fatal(err)
	}

	putForwarded := false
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
			if req.Method == http.MethodGet && req.Path == "/config" {
				// Primary config has a completely different zone, so Secondary's zone 0 cannot match.
				priCfg := servertest.Demo()
				priCfg.Zones = []model.ZoneConfig{{Name: "other.example.test", Views: []string{"lan"}}}
				body, _ := json.Marshal(struct {
					Revision int64         `json:"revision"`
					Config   *model.Config `json:"config"`
				}{Revision: 10, Config: priCfg.Redacted()})
				return model.PeerResponse{Status: http.StatusOK, ContentType: "application/json", Body: body}, nil
			}
			putForwarded = true
			return model.PeerResponse{Status: http.StatusOK, ContentType: "application/json", Body: []byte(`{"revision":11,"changed":true,"changes":[]}`)}, nil
		},
		waitRev: func(context.Context, int64) error { return nil },
	}

	srv, err := server.New(server.Options{
		Controller: ctl,
		Vault:      base.Vault,
		SetupToken: "setup-token-zone-unmatched",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)

	setupReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/auth/setup",
		strings.NewReader(`{"token":"setup-token-zone-unmatched","username":"admin","password":"super-secret-password-1"}`))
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
	req, _ := http.NewRequest(http.MethodPut, ts.URL+"/api/v1/config/zones/0/records",
		strings.NewReader(`[{"name":"id","type":"A","value":"10.110.20.99"}]`))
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

	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("unmatched zone records edit status = %d, want 409", resp.StatusCode)
	}
	if putForwarded {
		t.Fatal("records edit was forwarded to Primary despite unmatched zone")
	}
}

func TestSplitApplyConcurrentPerNodeEdits(t *testing.T) {
	base, err := servertest.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = base.Close() })
	if err := base.Seed(servertest.Demo()); err != nil {
		t.Fatal(err)
	}

	var onWait func()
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
			if req.Method == http.MethodGet && req.Path == "/config" {
				cfg, _, _ := base.Store().Load(context.Background())
				body, _ := json.Marshal(struct {
					Revision int64         `json:"revision"`
					Config   *model.Config `json:"config"`
				}{Revision: 10, Config: cfg.Redacted()})
				return model.PeerResponse{Status: http.StatusOK, ContentType: "application/json", Body: body}, nil
			}
			body, _ := json.Marshal(model.ApplyResult{Revision: 11, Changed: true, Changes: []string{"site: updated"}})
			return model.PeerResponse{Status: http.StatusOK, ContentType: "application/json", Body: body}, nil
		},
		waitRev: func(context.Context, int64) error {
			if onWait != nil {
				onWait()
			}
			return nil
		},
	}

	srv, err := server.New(server.Options{
		Controller: ctl,
		Vault:      base.Vault,
		SetupToken: "setup-token-split-apply",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)

	setupReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/auth/setup",
		strings.NewReader(`{"token":"setup-token-split-apply","username":"admin","password":"super-secret-password-1"}`))
	setupReq.Header.Set("Content-Type", "application/json")
	setupResp, err := http.DefaultClient.Do(setupReq)
	if err != nil || setupResp.StatusCode != http.StatusOK {
		t.Fatalf("setup failed: %v", err)
	}
	var sess struct{ CSRF string }
	_ = json.NewDecoder(setupResp.Body).Decode(&sess)
	cookies := setupResp.Cookies()
	setupResp.Body.Close()

	exportYAML := func() (string, int64) {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/config/export", nil)
		for _, c := range cookies {
			req.AddCookie(c)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("export failed: %v", err)
		}
		var buf strings.Builder
		b := make([]byte, 4096)
		for {
			n, err := resp.Body.Read(b)
			if n > 0 {
				buf.Write(b[:n])
			}
			if err != nil {
				break
			}
		}
		resp.Body.Close()
		_, rev, _ := base.Store().Load(t.Context())
		return buf.String(), rev
	}

	// Subtest A: Request A changes site (shared) + telemetry.ring_size (per-Node).
	// While Request A waits for Primary replication, another admin updates ha.node_name locally.
	// Request A must succeed WITHOUT overwriting ha.node_name.
	yml1, rev1 := exportYAML()
	yml1 = strings.Replace(yml1, "name: home", "name: split-site-1", 1)
	yml1 = strings.Replace(yml1, "ring_size: 2000", "ring_size: 4000", 1)
	onWait = func() {
		cur, r, _ := base.Store().Load(context.Background())
		next := cur.Clone()
		next.HA.NodeName = "concurrent-node"
		_, _ = base.Store().Apply(context.Background(), next, model.ApplyOptions{ExpectedRevision: r})
	}
	req1, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/config/apply", strings.NewReader(yml1))
	req1.Header.Set("Content-Type", "application/yaml")
	req1.Header.Set("If-Match", `"`+jsonInt(rev1)+`"`)
	req1.Header.Set("X-CSRF-Token", sess.CSRF)
	for _, c := range cookies {
		req1.AddCookie(c)
	}
	resp1, err := http.DefaultClient.Do(req1)
	if err != nil {
		t.Fatal(err)
	}
	resp1.Body.Close()
	if resp1.StatusCode != http.StatusOK {
		t.Fatalf("non-conflicting split apply status = %d, want 200", resp1.StatusCode)
	}
	cfgAfter1, _, _ := base.Store().Load(t.Context())
	if cfgAfter1.Telemetry.RingSize != 4000 {
		t.Fatalf("telemetry.ring_size = %d, want 4000", cfgAfter1.Telemetry.RingSize)
	}
	if cfgAfter1.HA.NodeName != "concurrent-node" {
		t.Fatalf("concurrent ha.node_name was overwritten: got %q, want %q", cfgAfter1.HA.NodeName, "concurrent-node")
	}

	// Subtest B: Request B changes site (shared) + telemetry.ring_size=5000 (per-Node).
	// While Request B waits for Primary replication, another admin changes telemetry.ring_size=7777 locally.
	// Request B must answer 409 Conflict, NOT overwrite 7777, AND report that shared settings were saved.
	yml2, rev2 := exportYAML()
	yml2 = strings.Replace(yml2, "name: home", "name: split-site-2", 1)
	yml2 = strings.Replace(yml2, "ring_size: 4000", "ring_size: 5000", 1)
	onWait = func() {
		cur, r, _ := base.Store().Load(context.Background())
		next := cur.Clone()
		next.Telemetry.RingSize = 7777
		_, _ = base.Store().Apply(context.Background(), next, model.ApplyOptions{ExpectedRevision: r})
	}
	req2, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/config/apply", strings.NewReader(yml2))
	req2.Header.Set("Content-Type", "application/yaml")
	req2.Header.Set("If-Match", `"`+jsonInt(rev2)+`"`)
	req2.Header.Set("X-CSRF-Token", sess.CSRF)
	for _, c := range cookies {
		req2.AddCookie(c)
	}
	resp2, err := http.DefaultClient.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	var eb struct {
		Error string `json:"error"`
	}
	_ = json.NewDecoder(resp2.Body).Decode(&eb)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusConflict {
		t.Fatalf("conflicting split apply status = %d, want 409; err=%q", resp2.StatusCode, eb.Error)
	}
	cfgAfter2, _, _ := base.Store().Load(t.Context())
	if cfgAfter2.Telemetry.RingSize != 7777 {
		t.Fatalf("concurrent telemetry.ring_size was overwritten: got %d, want 7777", cfgAfter2.Telemetry.RingSize)
	}
	if !strings.Contains(eb.Error, "saved on the Primary") || !strings.Contains(eb.Error, "not saved") {
		t.Fatalf("partial-commit error %q must name both what was saved on Primary and what was not saved", eb.Error)
	}
}

func TestPeerExportBlocksSecretsForAllMethods(t *testing.T) {
	base, err := servertest.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = base.Close() })
	if err := base.Seed(servertest.Demo()); err != nil {
		t.Fatal(err)
	}

	var srv *server.Server
	calledPeer := false
	ctl := &secondaryForwardFake{
		Fake:     base,
		haStatus: model.HAStatus{Mode: model.HAPrimary, Connected: true},
		callPeer: func(ctx context.Context, req model.PeerRequest) (model.PeerResponse, error) {
			calledPeer = true
			return srv.HandlePeerCall(ctx, req)
		},
	}
	srv, err = server.New(server.Options{
		Controller: ctl,
		Vault:      base.Vault,
		SetupToken: "setup-token-peer-export",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)

	setupReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/auth/setup",
		strings.NewReader(`{"token":"setup-token-peer-export","username":"admin","password":"super-secret-password-1"}`))
	setupReq.Header.Set("Content-Type", "application/json")
	setupResp, err := http.DefaultClient.Do(setupReq)
	if err != nil || setupResp.StatusCode != http.StatusOK {
		t.Fatalf("setup failed: %v", err)
	}
	cookies := setupResp.Cookies()
	setupResp.Body.Close()

	blocked := []struct {
		method string
		query  string
	}{
		{http.MethodHead, "secrets=sealed"},
		{http.MethodGet, "secrets=sealed"},
		{http.MethodGet, "secrets=&secrets=sealed"},
		{http.MethodHead, "secrets=&secrets=sealed"},
		{http.MethodGet, "secrets=anything"},
	}
	for _, tc := range blocked {
		calledPeer = false
		req, _ := http.NewRequest(tc.method, ts.URL+"/api/v1/peer/config/export?"+tc.query, nil)
		for _, c := range cookies {
			req.AddCookie(c)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s /api/v1/peer/config/export?%s status = %d, want 403", tc.method, tc.query, resp.StatusCode)
		}
		if calledPeer {
			t.Fatalf("%s /api/v1/peer/config/export?%s reached CallPeer", tc.method, tc.query)
		}

		// Receiving Node must also refuse directly via HandlePeerCall.
		peerResp, err := srv.HandlePeerCall(t.Context(), model.PeerRequest{
			Method: tc.method,
			Path:   "/config/export",
			Query:  tc.query,
			Scope:  "admin",
		})
		if err != nil {
			t.Fatal(err)
		}
		if peerResp.Status != http.StatusForbidden {
			t.Fatalf("HandlePeerCall %s /config/export?%s status = %d, want 403", tc.method, tc.query, peerResp.Status)
		}
		if strings.Contains(string(peerResp.Body), model.SealedPrefix) {
			t.Fatalf("HandlePeerCall %s /config/export?%s leaked sealed secret", tc.method, tc.query)
		}
	}

	// Plain default export (no secrets param, or empty default) remains allowed.
	for _, tc := range []struct {
		method string
		query  string
	}{
		{http.MethodGet, ""},
		{http.MethodHead, ""},
		{http.MethodGet, "secrets="},
	} {
		peerResp, err := srv.HandlePeerCall(t.Context(), model.PeerRequest{
			Method: tc.method,
			Path:   "/config/export",
			Query:  tc.query,
			Scope:  "read",
		})
		if err != nil {
			t.Fatal(err)
		}
		if peerResp.Status != http.StatusOK {
			t.Fatalf("HandlePeerCall %s /config/export?%s status = %d, want 200", tc.method, tc.query, peerResp.Status)
		}
		if strings.Contains(string(peerResp.Body), model.SealedPrefix) {
			t.Fatalf("plain export leaked sealed secret")
		}
	}
}

func TestHandlePeerCallEnforcesScope(t *testing.T) {
	base, err := servertest.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = base.Close() })
	if err := base.Seed(servertest.Demo()); err != nil {
		t.Fatal(err)
	}
	srv, err := server.New(server.Options{
		Controller: base,
		Vault:      base.Vault,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })

	// 1. Empty scope must be rejected (403), never treated as admin.
	for _, sc := range []string{"", "unknown"} {
		resp, err := srv.HandlePeerCall(t.Context(), model.PeerRequest{
			Method: http.MethodGet,
			Path:   "/status",
			Scope:  sc,
		})
		if err != nil {
			t.Fatal(err)
		}
		if resp.Status != http.StatusForbidden {
			t.Fatalf("HandlePeerCall GET /status with scope %q status = %d, want 403", sc, resp.Status)
		}
	}

	// 2. read scope cannot call apply-scoped routes directly on peerMux.
	respFlush, err := srv.HandlePeerCall(t.Context(), model.PeerRequest{
		Method:      http.MethodPost,
		Path:        "/cache/flush",
		ContentType: "application/json",
		Scope:       "read",
		Body:        []byte(`{"name":""}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if respFlush.Status != http.StatusForbidden {
		t.Fatalf("HandlePeerCall POST /cache/flush with read scope status = %d, want 403", respFlush.Status)
	}

	_, rev, _ := base.Store().Load(t.Context())
	respSite, err := srv.HandlePeerCall(t.Context(), model.PeerRequest{
		Method:      http.MethodPatch,
		Path:        "/config/site",
		ContentType: "application/json",
		IfMatch:     `"` + jsonInt(rev) + `"`,
		Scope:       "read",
		Body:        []byte(`{"name":"read-must-not-write"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if respSite.Status != http.StatusForbidden {
		t.Fatalf("HandlePeerCall PATCH /config/site with read scope status = %d, want 403", respSite.Status)
	}

	// 3. Matching scopes succeed.
	respReadOK, err := srv.HandlePeerCall(t.Context(), model.PeerRequest{
		Method: http.MethodGet,
		Path:   "/status",
		Scope:  "read",
	})
	if err != nil {
		t.Fatal(err)
	}
	if respReadOK.Status != http.StatusOK {
		t.Fatalf("HandlePeerCall GET /status with read scope status = %d, want 200", respReadOK.Status)
	}

	respApplyOK, err := srv.HandlePeerCall(t.Context(), model.PeerRequest{
		Method:      http.MethodPost,
		Path:        "/cache/flush",
		ContentType: "application/json",
		Scope:       "apply",
		Body:        []byte(`{"name":""}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	if respApplyOK.Status != http.StatusOK {
		t.Fatalf("HandlePeerCall POST /cache/flush with apply scope status = %d, want 200", respApplyOK.Status)
	}
}
