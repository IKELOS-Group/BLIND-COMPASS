// Package events keeps the daemon's diagnostic events in memory.
package events

import (
	"container/list"
	"sync"
	"time"

	"blind-compass/internal/model"
)

const capacity = 500

type key struct{ kind, code, subject string }

func eventKey(e model.Event) key { return key{e.Kind, e.Code, e.Subject} }

// Log retains up to 500 events. Its zero value is ready to use.
type Log struct {
	mu     sync.Mutex
	nextID uint64
	order  list.List
	byKey  map[key]*list.Element
}

var _ model.EventFunc = (*Log)(nil).Record

func (l *Log) Record(e model.Event) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.record(e, time.Now().UTC())
}

func (l *Log) record(e model.Event, now time.Time) {
	l.nextID++
	e.ID, e.First, e.Last, e.Count = l.nextID, now, now, 1
	k := eventKey(e)
	slot := l.byKey[k]
	if slot != nil {
		prev := slot.Value.(model.Event)
		if now.Sub(prev.Last) < time.Hour {
			e.First, e.Count = prev.First, prev.Count+1
			slot.Value = e
			l.order.MoveToFront(slot)
			return
		}
	}

	if l.byKey == nil {
		l.byKey = make(map[key]*list.Element)
	}
	if l.order.Len() == capacity {
		oldest := l.oldestLocked()
		oldKey := eventKey(oldest.Value.(model.Event))
		if l.byKey[oldKey] == oldest {
			delete(l.byKey, oldKey)
		}
		oldest.Value = e
		l.order.MoveToFront(oldest)
		l.byKey[k] = oldest
		return
	}
	l.byKey[k] = l.order.PushFront(e)
}

// oldestLocked picks the event to drop. Route tests are frequent and must not
// push out the rare events about settings and tunnels.
func (l *Log) oldestLocked() *list.Element {
	for slot := l.order.Back(); slot != nil; slot = slot.Prev() {
		if slot.Value.(model.Event).Kind == "route" {
			return slot
		}
	}
	return l.order.Back()
}

// Recent returns independent copies, newest first. A nonpositive limit returns
// every retained event.
func (l *Log) Recent(limit int) []model.Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	if limit <= 0 {
		limit = capacity
	}
	out := make([]model.Event, 0, min(limit, l.order.Len()))
	for slot := l.order.Front(); slot != nil && len(out) < limit; slot = slot.Next() {
		out = append(out, slot.Value.(model.Event))
	}
	return out
}
