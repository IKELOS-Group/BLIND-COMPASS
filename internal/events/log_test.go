package events

import (
	"strconv"
	"sync"
	"testing"
	"time"

	"blind-compass/internal/model"
)

func TestLogFoldsRecentEvents(t *testing.T) {
	var log Log
	now := time.Now()
	e := model.Event{Kind: "route", Code: "lost", Subject: "relay → resolver", Message: "The route failed.", Level: model.EventWarn}
	log.record(e, now)
	other := e
	other.Code = "admitted"
	log.record(other, now.Add(time.Minute))
	e.Message, e.Level = "The route failed again.", model.EventError
	log.record(e, now.Add(45*time.Minute))
	got := log.Recent(2)
	if len(got) != 2 || got[0].ID != 3 || got[0].Count != 2 || got[0].First != now ||
		got[0].Last != now.Add(45*time.Minute) || got[0].Message != e.Message || got[0].Level != e.Level || got[1].ID != 2 {
		t.Fatalf("folded events = %+v", got)
	}
	got[0].Message = "edited"
	if log.Recent(1)[0].Message != e.Message {
		t.Fatal("editing a result changed the log")
	}
	log.record(e, now.Add(106*time.Minute))
	got = log.Recent(0)
	if len(got) != 3 || got[0].Count != 1 || got[0].First != now.Add(106*time.Minute) || got[1].Count != 2 {
		t.Fatalf("expired fold = %+v", got)
	}
}

func TestLogLimit(t *testing.T) {
	var log Log
	for i := range capacity + 1 {
		log.Record(model.Event{Kind: "route", Subject: strconv.Itoa(i)})
	}
	got := log.Recent(capacity + 10)
	if len(got) != capacity || got[0].ID != capacity+1 || got[capacity-1].ID != 2 {
		t.Fatalf("ring kept %d events, newest %v", len(got), got[0])
	}
	log.Record(model.Event{Kind: "route", Subject: "0"})
	if got := log.Recent(1)[0]; got.Count != 1 || got.ID != capacity+2 {
		t.Fatalf("evicted event folded: %+v", got)
	}
}

func TestLogConcurrent(t *testing.T) {
	var log Log
	e := model.Event{Kind: "daemon", Code: "started"}
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			for range 100 {
				log.Record(e)
				if got := log.Recent(1); len(got) != 1 || got[0].Count != int(got[0].ID) {
					t.Errorf("inconsistent snapshot: %+v", got)
				}
			}
		})
	}
	wg.Wait()
	if got := log.Recent(1)[0]; got.Count != 1000 {
		t.Fatalf("count = %d, want 1000", got.Count)
	}
}

func TestRouteEventsDoNotEvictOthers(t *testing.T) {
	var log Log
	log.Record(model.Event{Kind: "config", Code: "applied"})
	for i := range 2 * capacity {
		log.Record(model.Event{Kind: "route", Subject: strconv.Itoa(i)})
	}
	got := log.Recent(0)
	if last := got[len(got)-1]; len(got) != capacity || last.Kind != "config" {
		t.Fatalf("kept %d events, oldest %+v", len(got), last)
	}
}
