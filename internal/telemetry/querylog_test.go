package telemetry

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"blind-compass/internal/model"
)

func TestMemoryOnlyRingResizeAndDrops(t *testing.T) {
	path := filepath.Join(t.TempDir(), "queries.log")
	log, err := NewQueryLog(model.TelemetryConfig{PersistPath: path})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { log.Close() })
	ch, unsubscribe := log.Subscribe(1)
	t.Cleanup(unsubscribe)
	for range 2005 {
		log.Record(model.QueryEvent{Answers: []string{"answer"}, Route: &model.RouteInfo{Relay: "relay"}})
	}
	if e := <-ch; e.ID != 1 {
		t.Fatalf("oldest buffered event ID: %d", e.ID)
	}
	if len(ch) != 0 {
		t.Fatal("slow subscribe buffer grew")
	}
	recent := log.Recent(0)
	if len(recent) != 2000 || recent[0].ID != 2005 || recent[len(recent)-1].ID != 6 {
		t.Fatalf("default retention: %d events, newest %d", len(recent), recent[0].ID)
	}
	log.Resize(3)
	log.Record(model.QueryEvent{Answers: []string{"answer"}, Route: &model.RouteInfo{Relay: "relay"}})
	e := <-ch
	if e.ID != 2006 {
		t.Fatalf("event ID after resize: %d", e.ID)
	}
	e.Answers[0], e.Route.Relay = "modified", "modified"
	recent = log.Recent(5)
	if len(recent) != 3 || recent[2].ID != 2004 || recent[0].Answers[0] != "answer" || recent[0].Route.Relay != "relay" {
		t.Fatalf("resize or shared event memory: %+v", recent)
	}
	log.Resize(37)
	if len(log.Recent(0)) != 3 {
		t.Fatal("growing the ring brought back overwritten events")
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	if _, open := <-ch; open {
		t.Fatal("close left subscription open")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("default logging opened the persistence path: %v", err)
	}
}

func TestConcurrentLoggingAndOptInPersistence(t *testing.T) {
	dir := t.TempDir()
	logs := filepath.Join(dir, "logs")
	if err := os.Mkdir(logs, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(logs, "queries.log")
	if err := os.WriteFile(path, nil, 0644); err != nil {
		t.Fatal(err)
	}
	log, err := NewQueryLogInDir(model.TelemetryConfig{RingSize: 63, PersistQueries: true, PersistPath: "queries.log"}, dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { log.Close() })
	ch, unsubscribe := log.Subscribe(128)
	t.Cleanup(unsubscribe)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for range 25 {
				log.Record(model.QueryEvent{Name: "recorded.example.", Client: "192.0.2.42"})
			}
		})
	}
	wg.Wait()
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	i := uint64(0)
	for e := range ch {
		i++
		if e.ID != i {
			t.Fatalf("expected subscription ID %d, got %d", i, e.ID)
		}
	}
	if i != 100 {
		t.Fatalf("received %d events", i)
	}
	got := log.Recent(0)
	if len(got) != 63 || got[0].ID != 100 || got[62].ID != 38 {
		t.Fatalf("incorrect retention for uneven shards: %d events", len(got))
	}
	st, err := os.Stat(path)
	if err != nil || st.Mode().Perm() != 0600 {
		t.Fatalf("invalid log permissions: %v %v", st, err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	decoder := json.NewDecoder(f)
	for i := uint64(1); i <= 100; i++ {
		var event model.QueryEvent
		if err := decoder.Decode(&event); err != nil || event.ID != i || event.Name != "recorded.example." {
			t.Fatalf("persisted entry %d: %+v, %v", i, event, err)
		}
	}
}

func TestQueryLogPersistenceConfinement(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	logs := filepath.Join(dir, "logs")
	ql, err := NewQueryLog(model.TelemetryConfig{})
	if err != nil {
		t.Fatal(err)
	}
	ql.Close()
	if _, err := os.Stat(logs); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("logs directory exists with persistence disabled: %v", err)
	}

	cfg := model.TelemetryConfig{PersistQueries: true}
	ql, err = NewQueryLog(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ql.Record(model.QueryEvent{Name: "recorded.example."})
	if err := ql.Close(); err != nil {
		t.Fatal(err)
	}
	for path, mode := range map[string]os.FileMode{logs: 0700, filepath.Join(logs, "queries.jsonl"): 0600} {
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != mode {
			t.Fatalf("invalid permissions on %q: %v %v", path, info, err)
		}
	}
	if err := os.Symlink("queries.jsonl", filepath.Join(logs, "alias")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(logs, "subdir"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"alias", "subdir", "../vault.key", filepath.Join(dir, "vault.key")} {
		cfg.PersistPath = name
		if ql, err := NewQueryLog(cfg); err == nil {
			ql.Close()
			t.Errorf("opened unsafe query log %q", name)
		}
	}

	otherDir := t.TempDir()
	t.Chdir(otherDir)
	if err := os.Symlink(logs, filepath.Join(otherDir, "logs")); err != nil {
		t.Fatal(err)
	}
	cfg.PersistPath = "escaped.jsonl"
	if ql, err := NewQueryLog(cfg); err == nil {
		ql.Close()
		t.Error("opened a query log through a symlinked logs directory")
	}
}

func TestResizeRejectsOverflow(t *testing.T) {
	l, err := NewQueryLog(model.TelemetryConfig{RingSize: 2})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	l.Record(model.QueryEvent{Name: "kept.example."})
	l.Resize(int(^uint(0) >> 1))
	if l.ring.size > 1_000_000 || len(l.Recent(1)) != 1 {
		t.Fatal("invalid resize damaged the ring")
	}
}

func TestDisabledQueryHistory(t *testing.T) {
	dir := t.TempDir()
	log, err := NewQueryLogInDir(model.TelemetryConfig{DisableHistory: true, PersistQueries: true}, dir)
	if err != nil {
		t.Fatal(err)
	}
	defer log.Close()
	ch, unsubscribe := log.Subscribe(1)
	defer unsubscribe()
	var archived []model.QueryEvent
	log.SetSink(func(event model.QueryEvent) { archived = append(archived, event) })
	log.Resize(20)
	log.Record(model.QueryEvent{Name: "secret.example."})
	if recent := log.Recent(10); recent == nil || len(recent) != 0 {
		t.Fatalf("expected empty non-nil query history, got %v", recent)
	}
	if _, open := <-ch; open {
		t.Fatal("disabled history subscription received an event")
	}
	if len(archived) != 1 {
		t.Fatalf("configured external sink received %d events", len(archived))
	}
	if _, err := os.Stat(filepath.Join(dir, "logs")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("persistence was opened with history disabled: %v", err)
	}
}

func TestQueryRetentionAtStartupAndWhileIdle(t *testing.T) {
	for _, days := range []int{0, 2} {
		t.Run(fmt.Sprintf("retention_days_%d", days), func(t *testing.T) {
			dir := t.TempDir()
			logs := filepath.Join(dir, "logs")
			path := filepath.Join(logs, "queries.jsonl")
			if err := os.Mkdir(logs, 0700); err != nil {
				t.Fatal(err)
			}
			synctest.Test(t, func(t *testing.T) {
				retention := time.Duration(days) * 24 * time.Hour
				if days == 0 {
					retention = 7 * 24 * time.Hour
				}
				cutoff := time.Now().Add(-retention)
				file, err := os.Create(path)
				if err != nil {
					t.Fatal(err)
				}
				encoder := json.NewEncoder(file)
				for _, event := range []model.QueryEvent{
					{Name: "edge.example", Time: cutoff},
					{Name: "expired.example", Time: cutoff.Add(-time.Second)},
					{Name: "retained.example", Time: cutoff.Add(2 * time.Hour)},
				} {
					if err := encoder.Encode(event); err != nil {
						t.Fatal(err)
					}
				}
				if err := file.Close(); err != nil {
					t.Fatal(err)
				}
				log, err := NewQueryLogInDir(model.TelemetryConfig{PersistQueries: true, RetentionDays: days}, dir)
				if err != nil {
					t.Fatal(err)
				}
				defer log.Close()
				assertNames := func(want ...string) {
					t.Helper()
					f, err := os.Open(path)
					if err != nil {
						t.Fatal(err)
					}
					defer f.Close()
					decoder := json.NewDecoder(f)
					for _, name := range want {
						var event model.QueryEvent
						if err := decoder.Decode(&event); err != nil || event.Name != name {
							t.Fatalf("wanted %s, got %s (%v)", name, event.Name, err)
						}
					}
					if err := decoder.Decode(new(model.QueryEvent)); err != io.EOF {
						t.Fatalf("expected end of log, got %v", err)
					}
				}
				assertNames("edge.example", "retained.example")
				synctest.Wait()
				time.Sleep(time.Hour)
				synctest.Wait()
				assertNames("retained.example")
				log.Record(model.QueryEvent{Name: "new.example"})
				if err := log.Close(); err != nil {
					t.Fatal(err)
				}
				assertNames("retained.example", "new.example")
				if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0600 {
					t.Fatalf("pruned log has wrong permissions: %v %v", st, err)
				}
			})
		})
	}
}
