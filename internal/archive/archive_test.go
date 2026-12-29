package archive

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"blind-compass/internal/model"
	"blind-compass/internal/telemetry"
	"blind-compass/internal/vault"
)

type chRequest struct {
	sql, user, key string
	params         url.Values
	body           []byte
}

type fakeClickHouse struct {
	server   *httptest.Server
	requests chan chRequest
	respond  func(http.ResponseWriter, *http.Request, chRequest)
}

func newFake(t *testing.T, respond func(http.ResponseWriter, *http.Request, chRequest)) *fakeClickHouse {
	t.Helper()
	f := &fakeClickHouse{requests: make(chan chRequest, 64), respond: respond}
	f.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		params := r.URL.Query()
		body, _ := io.ReadAll(r.Body)
		in := chRequest{params.Get("query"), r.Header.Get("X-ClickHouse-User"), r.Header.Get("X-ClickHouse-Key"), params, body}
		f.requests <- in
		if r.Method != http.MethodPost || r.URL.Path != "/" {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		if f.respond != nil {
			f.respond(w, r, in)
			return
		}
		switch {
		case strings.HasPrefix(in.sql, "INSERT INTO "):
			var row wireEvent
			if json.NewDecoder(bytes.NewReader(in.body)).Decode(&row) != nil || row.EventID == 0 {
				http.Error(w, "invalid row", http.StatusBadRequest)
			}
		case strings.HasPrefix(in.sql, "CREATE TABLE "), strings.HasPrefix(in.sql, "ALTER TABLE "):
		case strings.HasPrefix(in.sql, "SELECT "):
			fmt.Fprint(w, `{"data":[]}`)
		default:
			http.Error(w, "unexpected SQL", http.StatusBadRequest)
		}
	}))
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeClickHouse) next(t *testing.T) chRequest {
	t.Helper()
	select {
	case req := <-f.requests:
		return req
	case <-time.After(3 * time.Second):
		t.Fatal("no ClickHouse request received")
		return chRequest{}
	}
}

func testArchive(t *testing.T, f *fakeClickHouse) (*Archive, model.ArchiveConfig) {
	t.Helper()
	v, err := vault.NewFromKey(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	cfg := model.ArchiveConfig{Enabled: true, URL: f.server.URL, Database: "test_db", Table: "lookups", RetentionDays: 90}
	for _, cred := range []struct {
		dest       *model.Secret
		value, aad string
	}{
		{&cfg.WriteUser, "writer", model.AADArchiveWriteUser},
		{&cfg.WritePassword, "write-key", model.AADArchiveWritePassword},
		{&cfg.ReadUser, "reader", model.AADArchiveReadUser},
		{&cfg.ReadPassword, "read-key", model.AADArchiveReadPassword},
	} {
		*cred.dest, err = v.Seal([]byte(cred.value), cred.aad)
		if err != nil {
			t.Fatal(err)
		}
	}
	a := New(t.TempDir(), v)
	a.limits.batchSize = 2
	a.limits.queueSize = 4
	a.limits.batchWait = 40 * time.Millisecond
	a.limits.retryMin = 20 * time.Millisecond
	a.limits.retryMax = 80 * time.Millisecond
	t.Cleanup(a.Close)
	return a, cfg
}

func record(a *Archive, id uint64) {
	a.Record(model.QueryEvent{
		ID: id, Time: time.Now(), Name: "Example.TEST.", Client: "192.0.2.5",
		Route: &model.RouteInfo{Resolver: "test-resolver"}, Millis: 0.5,
	})
}

func batchIDs(t *testing.T, req chRequest) []uint64 {
	t.Helper()
	if !strings.HasPrefix(req.sql, "INSERT INTO `test_db`.`lookups` FORMAT JSONEachRow") || req.user != "writer" || req.key != "write-key" ||
		req.params.Get("insert_deduplication_token") == "" || req.params.Get("insert_deduplicate") != "1" ||
		req.params.Get("input_format_skip_unknown_fields") != "1" {
		t.Fatalf("unexpected insert request: %s", req.sql)
	}
	var ids []uint64
	d := json.NewDecoder(bytes.NewReader(req.body))
	for {
		var row wireEvent
		err := d.Decode(&row)
		if err == io.EOF {
			break
		}
		if err != nil || row.Name != "example.test" || row.Node != "test-node" || row.Answers == nil ||
			!strings.Contains(row.Route, "test-resolver") || bytes.Contains(req.body, []byte(`"id":`)) {
			t.Fatalf("invalid archive row: %v %s", err, req.body)
		}
		ids = append(ids, row.EventID)
	}
	return ids
}

func waitFor(t *testing.T, ready func() bool) {
	t.Helper()
	deadline := time.After(3 * time.Second)
	ticker := time.NewTicker(2 * time.Millisecond)
	defer ticker.Stop()
	for !ready() {
		select {
		case <-deadline:
			t.Fatal("condition did not become true")
		case <-ticker.C:
		}
	}
}

func TestArchiveBatchesBySizeAndTime(t *testing.T) {
	f := newFake(t, nil)
	a, cfg := testArchive(t, f)
	a.limits.batchWait = time.Second
	a.Configure(cfg, model.HASecondary, "test-node")
	record(a, 1)
	record(a, 2)
	select {
	case req := <-f.requests:
		if got := batchIDs(t, req); !slices.Equal(got, []uint64{1, 2}) {
			t.Fatalf("size batch: %v", got)
		}
	case <-time.After(a.limits.batchWait / 2):
		t.Fatal("full batch waited for timer")
	}
	record(a, 3)
	if got := batchIDs(t, f.next(t)); !slices.Equal(got, []uint64{3}) {
		t.Fatalf("timed batch: %v", got)
	}
	waitFor(t, func() bool { return a.sent.Load() == 3 })
}

func TestArchiveSpoolRetriesInOrder(t *testing.T) {
	var up atomic.Bool
	f := newFake(t, func(w http.ResponseWriter, _ *http.Request, _ chRequest) {
		if !up.Load() {
			http.Error(w, "Lookup Archive unavailable", http.StatusServiceUnavailable)
		}
	})
	a, cfg := testArchive(t, f)
	a.limits.batchSize = 1
	// Keep the first shipper from launching a background retry that races with
	// stopping it; the replacement shipper replays spooled batches immediately.
	a.limits.retryMin = time.Hour
	a.limits.retryMax = time.Hour
	a.Configure(cfg, model.HASecondary, "test-node")
	record(a, 1)
	first := f.next(t)
	record(a, 2)
	dir := filepath.Join(a.dataDir, "archive-spool")
	waitFor(t, func() bool {
		files, _ := os.ReadDir(dir)
		return len(files) == 2 && strings.HasSuffix(files[1].Name(), ".batch")
	})
	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		info, err := file.Info()
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatalf("invalid spool permissions: %v %v", info, err)
		}
	}
	// Start a fresh shipper from disk before the server returns.
	a.Configure(model.ArchiveConfig{}, model.HASecondary, "test-node")
	up.Store(true)
	a.Configure(cfg, model.HASecondary, "test-node")
	retried, second := f.next(t), f.next(t)
	if !slices.Equal(batchIDs(t, retried), []uint64{1}) || !slices.Equal(batchIDs(t, second), []uint64{2}) {
		t.Fatalf("spool did not drain in order: got %v then %v", batchIDs(t, retried), batchIDs(t, second))
	}
	if got := retried.params.Get("insert_deduplication_token"); got != first.params.Get("insert_deduplication_token") ||
		!bytes.Equal(first.body, retried.body) || got == second.params.Get("insert_deduplication_token") {
		t.Fatal("retry changed batch identity or content")
	}
	waitFor(t, func() bool {
		files, _ := os.ReadDir(dir)
		return a.sent.Load() == 2 && len(files) == 0
	})
}

func TestArchiveQueueDoesNotBlockTelemetry(t *testing.T) {
	release := make(chan struct{})
	f := newFake(t, func(_ http.ResponseWriter, r *http.Request, _ chRequest) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	})
	defer close(release)
	a, cfg := testArchive(t, f)
	a.limits.batchSize = 1
	a.Configure(cfg, model.HASecondary, "test-node")
	log, err := telemetry.NewQueryLog(model.TelemetryConfig{})
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	log.SetSink(a.Record)
	log.Record(model.QueryEvent{Time: time.Now()})
	_ = f.next(t)
	recorded := make(chan struct{})
	go func() {
		for range a.limits.queueSize + 10 {
			log.Record(model.QueryEvent{Time: time.Now()})
		}
		close(recorded)
	}()
	select {
	case <-recorded:
	case <-time.After(time.Second):
		t.Fatal("full archive queue blocked recording")
	}
	if got := a.dropped.Load(); got != 10 {
		t.Fatalf("dropped %d, want 10", got)
	}
	if events := log.Recent(1); len(events) != 1 || events[0].ID != uint64(a.limits.queueSize+11) {
		t.Fatal("full queue interrupted local telemetry")
	}
}

func TestArchiveSpoolBounds(t *testing.T) {
	f := newFake(t, func(w http.ResponseWriter, _ *http.Request, _ chRequest) {
		http.Error(w, "down", http.StatusServiceUnavailable)
	})
	a, cfg := testArchive(t, f)
	a.limits.batchSize = 1
	a.limits.spoolAge = time.Hour
	_, row, err := encodeBatch("test-node", []model.QueryEvent{{ID: 1, Time: time.Now(), Name: "example.test", Client: "192.0.2.5", Route: &model.RouteInfo{Resolver: "test-resolver"}, Millis: 0.5}})
	if err != nil {
		t.Fatal(err)
	}
	a.limits.spoolBytes = int64(len(row))*2 + 5
	a.Configure(cfg, model.HASecondary, "test-node")
	record(a, 1)
	record(a, 2)
	record(a, 3)
	waitFor(t, func() bool { return a.dropped.Load() == 1 })
	a.Configure(model.ArchiveConfig{}, model.HASecondary, "test-node")
	dir := filepath.Join(a.dataDir, "archive-spool")
	files, err := os.ReadDir(dir)
	if err != nil || len(files) != 2 {
		t.Fatalf("bounded spool: %v, %v", files, err)
	}
	data, err := os.ReadFile(filepath.Join(dir, files[0].Name()))
	if err != nil || !bytes.Contains(data, []byte(`"event_id":2`)) {
		t.Fatalf("size bound did not drop oldest: %s %v", data, err)
	}
	expired := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(filepath.Join(dir, files[0].Name()), expired, expired); err != nil {
		t.Fatal(err)
	}
	a.Configure(cfg, model.HASecondary, "test-node")
	waitFor(t, func() bool { return a.dropped.Load() == 2 })
	if _, err := os.Stat(filepath.Join(dir, files[0].Name())); !os.IsNotExist(err) {
		t.Fatalf("expired spool entry still present: %v", err)
	}
}

func TestArchiveDDLAndRetention(t *testing.T) {
	for _, mode := range []string{model.HAPrimary, model.HAStandalone, model.HASecondary} {
		t.Run(mode, func(t *testing.T) {
			f := newFake(t, nil)
			a, cfg := testArchive(t, f)
			a.limits.batchSize = 1
			a.Configure(cfg, mode, "test-node")
			record(a, 1)
			if mode != model.HASecondary {
				create, addColumn, addDNSSEC, alterTTL := f.next(t), f.next(t), f.next(t), f.next(t)
				if !strings.HasPrefix(create.sql, "CREATE TABLE IF NOT EXISTS `test_db`.`lookups`") ||
					!strings.Contains(create.sql, "client String,\n    client_name String DEFAULT '',") ||
					!strings.Contains(create.sql, "TTL time + INTERVAL 90 DAY") || !strings.Contains(create.sql, "non_replicated_deduplication_window") ||
					create.user != "writer" || addColumn.user != "writer" || addDNSSEC.user != "writer" || alterTTL.user != "writer" ||
					addColumn.sql != "ALTER TABLE `test_db`.`lookups` ADD COLUMN IF NOT EXISTS client_name String DEFAULT '' AFTER client" ||
					alterTTL.sql != "ALTER TABLE `test_db`.`lookups` MODIFY TTL time + INTERVAL 90 DAY" {
					t.Fatalf("unexpected DDL: %s / %s / %s / %s", create.sql, addColumn.sql, addDNSSEC.sql, alterTTL.sql)
				}
				for _, column := range []string{"verdict LowCardinality(String) DEFAULT ''", "do Bool DEFAULT false", "cd Bool DEFAULT false", "ad Bool DEFAULT false", "ede Array(UInt16) DEFAULT []"} {
					requireSQL(t, create, column)
					requireSQL(t, addDNSSEC, "ADD COLUMN IF NOT EXISTS "+column)
				}
			}
			batchIDs(t, f.next(t))
			cfg.RetentionDays = 7
			a.Configure(cfg, mode, "test-node")
			record(a, 2)
			if mode != model.HASecondary {
				_ = f.next(t)
				_ = f.next(t)
				_ = f.next(t)
				if alter := f.next(t); alter.sql != "ALTER TABLE `test_db`.`lookups` MODIFY TTL time + INTERVAL 7 DAY" {
					t.Fatal(alter.sql)
				}
			}
			batchIDs(t, f.next(t))
		})
	}
}

func TestArchiveShipsWhenClientNameDDLIsDenied(t *testing.T) {
	f := newFake(t, func(w http.ResponseWriter, _ *http.Request, in chRequest) {
		switch {
		case strings.Contains(in.sql, "ADD COLUMN"):
			http.Error(w, "not enough privileges for ALTER ADD COLUMN", http.StatusForbidden)
		case strings.HasPrefix(in.sql, "INSERT INTO"):
			if in.params.Get("input_format_skip_unknown_fields") != "1" {
				http.Error(w, "unknown column client_name", http.StatusBadRequest)
			}
		case strings.Contains(in.sql, statusColumns):
			fmt.Fprint(w, `{"data":[{"rows":1}]}`)
		}
	})
	a, cfg := testArchive(t, f)
	a.limits.batchSize = 1
	a.Configure(cfg, model.HAPrimary, "test-node")
	a.Record(model.QueryEvent{ID: 1, Time: time.Now(), Client: "192.0.2.5", ClientName: " Laptop.LAN. "})
	for _, prefix := range []string{"CREATE TABLE", "ALTER TABLE `test_db`.`lookups` ADD COLUMN", "ALTER TABLE `test_db`.`lookups` ADD COLUMN", "ALTER TABLE `test_db`.`lookups` MODIFY TTL", "INSERT INTO"} {
		if in := f.next(t); !strings.HasPrefix(in.sql, prefix) {
			t.Fatalf("expected %q, got %s", prefix, in.sql)
		} else if prefix == "INSERT INTO" && !bytes.Contains(in.body, []byte(`"client_name":"laptop.lan"`)) {
			t.Fatalf("client hostname missing from insert: %s", in.body)
		}
	}
	waitFor(t, func() bool { return a.sent.Load() == 1 })
	status, err := a.Status(t.Context())
	if err != nil || !status.Reachable || !strings.Contains(status.LastError, "client_name column") || !strings.Contains(status.LastError, "403") {
		t.Fatalf("expected reachable archive with migration warning: %+v %v", status, err)
	}
}

func TestArchiveShipsDNSSECOutcome(t *testing.T) {
	f := newFake(t, nil)
	a, cfg := testArchive(t, f)
	a.Configure(cfg, model.HASecondary, "test-node")
	at := time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)
	a.Record(model.QueryEvent{ID: 1, Time: at, Name: "example.test", Route: &model.RouteInfo{Resolver: "test-resolver"}, DNSSECOutcome: model.DNSSECOutcome{
		Verdict: model.VerdictSecure, DO: true, AD: true,
	}})
	a.Record(model.QueryEvent{ID: 2, Time: at, Name: "example.test", Route: &model.RouteInfo{Resolver: "test-resolver"}, DNSSECOutcome: model.DNSSECOutcome{
		Verdict: model.VerdictBogus, CD: true, EDE: []uint16{6, 65535},
	}})
	in := f.next(t)
	batchIDs(t, in)
	for _, field := range []string{`"verdict":"secure"`, `"do":true`, `"ad":true`, `"verdict":"bogus"`, `"cd":true`, `"ede":[6,65535]`} {
		if !bytes.Contains(in.body, []byte(field)) {
			t.Fatalf("insert missing %s: %s", field, in.body)
		}
	}
	waitFor(t, func() bool { return a.sent.Load() == 2 })
}

func TestArchiveClientNameWireRoundTrip(t *testing.T) {
	_, payload, err := encodeBatch("test-node", []model.QueryEvent{
		{ID: 1, Time: time.Now(), ClientName: " Laptop.LAN. "},
		{ID: 2, Time: time.Now(), ClientName: "192.0.2.5"},
		{ID: 3, Time: time.Now()},
	})
	if err != nil {
		t.Fatal(err)
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	for _, want := range []string{"laptop.lan", "", ""} {
		var row wireEvent
		if err := decoder.Decode(&row); err != nil || row.ClientName != want {
			t.Fatalf("client_name = %q, want %q: %v", row.ClientName, want, err)
		}
	}
}

func TestArchiveRefusesRedirects(t *testing.T) {
	target := newFake(t, nil)
	redirect := newFake(t, func(w http.ResponseWriter, r *http.Request, _ chRequest) {
		http.Redirect(w, r, target.server.URL, http.StatusTemporaryRedirect)
	})
	a, cfg := testArchive(t, redirect)
	a.Configure(cfg, model.HASecondary, "test-node")
	if _, err := a.Search(t.Context(), SearchRequest{}); err == nil || !strings.Contains(err.Error(), "307") {
		t.Fatalf("redirect error: %v", err)
	}
	_ = redirect.next(t)
	select {
	case req := <-target.requests:
		t.Fatalf("followed redirect: %s", req.sql)
	default:
	}
}
