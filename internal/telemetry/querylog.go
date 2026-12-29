// Package telemetry records DNS queries and exposes operational metrics.
package telemetry

import (
	"bufio"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"blind-compass/internal/model"
	"golang.org/x/sys/unix"
)

const (
	ringShards = 16
	// MaxRingSize bounds the number of retained queries.
	MaxRingSize = 1_000_000
)

type ringShard struct {
	mu     sync.RWMutex
	events []model.QueryEvent
}

type ring struct {
	size   int
	shards [ringShards]ringShard
}

func newRing(size int) *ring {
	r := &ring{size: size}
	for i := range r.shards {
		r.shards[i].events = make([]model.QueryEvent, (size+ringShards-1-i)/ringShards)
	}
	return r
}

func (r *ring) put(event model.QueryEvent) {
	slot := (event.ID - 1) % uint64(r.size)
	s := &r.shards[slot%ringShards]
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := &s.events[slot/ringShards]
	if prev.ID < event.ID {
		*prev = event
	}
}

func (r *ring) recent(last uint64, limit int) []model.QueryEvent {
	out := make([]model.QueryEvent, 0, min(limit, r.size))
	for id := last; id > 0 && last-id < uint64(r.size) && len(out) < limit; id-- {
		slot := (id - 1) % uint64(r.size)
		s := &r.shards[slot%ringShards]
		s.mu.RLock()
		event := s.events[slot/ringShards]
		s.mu.RUnlock()
		if event.ID == id {
			out = append(out, event)
		}
	}
	return out
}

// QueryLog keeps a bounded window and fans out copies to live subscribers.
type QueryLog struct {
	mu      sync.RWMutex
	publish sync.Mutex
	ring    *ring
	nextID  atomic.Uint64
	subs    map[chan model.QueryEvent]struct{}
	sink    func(model.QueryEvent)
	queue   chan model.QueryEvent
	done    chan error
	closed  bool

	closeOnce sync.Once
	closeErr  error
}

var _ model.QueryLog = (*QueryLog)(nil)

// ValidPersistPath accepts a plain filename or the empty value for the default.
func ValidPersistPath(name string) bool {
	return name != "." && name != ".." && !strings.ContainsAny(name, "/\\\x00")
}

// NewQueryLog creates a query log using the working directory as the data directory.
func NewQueryLog(cfg model.TelemetryConfig) (*QueryLog, error) {
	return NewQueryLogInDir(cfg, ".")
}

// NewQueryLogInDir stores persistent logs under the given data directory.
func NewQueryLogInDir(cfg model.TelemetryConfig, dataDir string) (*QueryLog, error) {
	if cfg.DisableHistory {
		return &QueryLog{}, nil
	}
	if cfg.RingSize <= 0 {
		cfg.RingSize = 2000
	}
	if cfg.RingSize > MaxRingSize {
		return nil, fmt.Errorf("ring_size must not exceed %d", MaxRingSize)
	}
	l := &QueryLog{
		ring: newRing(cfg.RingSize),
		subs: make(map[chan model.QueryEvent]struct{}),
	}
	if cfg.PersistQueries {
		days := cfg.RetentionDays
		if days <= 0 {
			days = model.DefaultPersistentRetentionDays
		}
		if days > 3650 {
			return nil, errors.New("retention_days must not exceed 3650")
		}
		retention := time.Duration(days) * 24 * time.Hour
		logs, f, err := openQueryLog(dataDir, cfg.PersistPath, time.Now().Add(-retention))
		if err != nil {
			return nil, fmt.Errorf("open query log: %w", err)
		}
		l.queue = make(chan model.QueryEvent, 256)
		l.done = make(chan error, 1)
		go l.persist(logs, f, retention)
	}
	return l, nil
}

func openQueryLog(dataDir, name string, cutoff time.Time) (int, *os.File, error) {
	if !ValidPersistPath(name) {
		return -1, nil, errors.New("persist_path must be a plain filename")
	}
	if name == "" {
		name = "queries.jsonl"
	}
	root, err := os.OpenRoot(dataDir)
	if err != nil {
		return -1, nil, err
	}
	defer root.Close()
	if err := root.Mkdir("logs", 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return -1, nil, err
	}
	dir, err := root.Open(".")
	if err != nil {
		return -1, nil, err
	}
	defer dir.Close()
	// os.Root follows symlinks within its boundary. Neither the logs directory
	// nor the file may be a symlink, even when its target is inside DataDir.
	logs, err := unix.Openat(int(dir.Fd()), "logs", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, nil, err
	}
	if err := unix.Fchmod(logs, 0700); err != nil {
		unix.Close(logs)
		return -1, nil, err
	}
	fd, err := unix.Openat(logs, name, unix.O_RDWR|unix.O_APPEND|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0600)
	if err != nil {
		unix.Close(logs)
		return -1, nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	info, err := f.Stat()
	if err == nil && !info.Mode().IsRegular() {
		err = errors.New("query log must be a regular file")
	}
	if err == nil {
		err = f.Chmod(0600)
	}
	if err == nil {
		var replacement *os.File
		replacement, err = pruneQueryLog(logs, f, cutoff)
		if replacement != nil {
			f.Close()
			f = replacement
		}
	}
	if err != nil {
		unix.Close(logs)
		f.Close()
		return -1, nil, err
	}
	return logs, f, nil
}

// pruneQueryLog streams recent JSONL records into a sibling opened relative to
// the pinned logs directory. The append writer switches handles after rename.
func pruneQueryLog(logs int, file *os.File, cutoff time.Time) (*os.File, error) {
	info, err := file.Stat()
	if err != nil || info.Size() == 0 {
		return nil, err
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	name := ".query-retention-" + rand.Text()
	fd, err := unix.Openat(logs, name, unix.O_RDWR|unix.O_APPEND|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return nil, err
	}
	tmp := os.NewFile(uintptr(fd), file.Name())
	keep := false
	defer func() {
		if !keep {
			tmp.Close()
			unix.Unlinkat(logs, name, 0)
		}
	}()

	reader := bufio.NewReader(file)
	writer := bufio.NewWriter(tmp)
	changed := false
	for {
		line, err := reader.ReadBytes('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, err
		}
		if len(line) > 0 {
			var entry struct{ Time time.Time }
			if json.Unmarshal(line, &entry) != nil || entry.Time.Before(cutoff) {
				changed = true
			} else {
				if _, err := writer.Write(line); err != nil {
					return nil, err
				}
				if line[len(line)-1] != '\n' {
					changed = true
					if err := writer.WriteByte('\n'); err != nil {
						return nil, err
					}
				}
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
	}
	if !changed {
		return nil, nil
	}
	if err := writer.Flush(); err != nil {
		return nil, err
	}
	if err := tmp.Chmod(0600); err != nil {
		return nil, err
	}
	if err := tmp.Sync(); err != nil {
		return nil, err
	}
	if err := unix.Renameat(logs, name, logs, file.Name()); err != nil {
		return nil, err
	}
	keep = true
	return tmp, nil
}

func cloneEvent(event model.QueryEvent) model.QueryEvent {
	event.Answers = slices.Clone(event.Answers)
	event.EDE = slices.Clone(event.EDE)
	if event.Route != nil {
		route := *event.Route
		event.Route = &route
	}
	return event
}

// SetSink installs a nonblocking consumer of recorded events. It receives
// the event with its assigned ID and treats the event as immutable.
func (l *QueryLog) SetSink(sink func(model.QueryEvent)) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.sink = sink
}

func (l *QueryLog) Record(event model.QueryEvent) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	if l.closed {
		return
	}
	if l.ring == nil && l.sink == nil {
		return
	}
	event = cloneEvent(event)
	if event.Time.IsZero() {
		event.Time = time.Now()
	}
	if len(l.subs) != 0 || l.queue != nil {
		// Streams and JSONL preserve ID order when producers run concurrently.
		l.publish.Lock()
		defer l.publish.Unlock()
	}
	event.ID = l.nextID.Add(1)
	if l.ring != nil {
		l.ring.put(event)
	}
	if l.sink != nil {
		l.sink(event)
	}
	for ch := range l.subs {
		select {
		case ch <- cloneEvent(event):
		default:
		}
	}
	select {
	case l.queue <- event:
	default:
	}
}

func (l *QueryLog) Recent(limit int) []model.QueryEvent {
	l.mu.RLock()
	r, last := l.ring, l.nextID.Load()
	l.mu.RUnlock()
	if r == nil {
		return []model.QueryEvent{}
	}
	if limit <= 0 {
		limit = r.size
	}
	out := r.recent(last, limit)
	for i := range out {
		out[i] = cloneEvent(out[i])
	}
	return out
}

// Resize retains the newest events that fit in the new ring.
func (l *QueryLog) Resize(size int) {
	if size <= 0 {
		size = 2000
	}
	if size > MaxRingSize {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.ring == nil {
		return
	}
	next := newRing(size)
	for _, event := range l.ring.recent(l.nextID.Load(), size) {
		next.put(event)
	}
	l.ring = next
}

func (l *QueryLog) Subscribe(buffer int) (<-chan model.QueryEvent, func()) {
	ch := make(chan model.QueryEvent, max(0, buffer))
	l.mu.Lock()
	if l.closed || l.ring == nil {
		close(ch)
	} else {
		l.subs[ch] = struct{}{}
	}
	l.mu.Unlock()
	return ch, func() {
		l.mu.Lock()
		defer l.mu.Unlock()
		if _, ok := l.subs[ch]; ok {
			delete(l.subs, ch)
			close(ch)
		}
	}
}

func (l *QueryLog) persist(logs int, file *os.File, retention time.Duration) {
	defer unix.Close(logs)
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	encoder := json.NewEncoder(file)
	var firstErr error
	for {
		select {
		case event, ok := <-l.queue:
			if !ok {
				if err := file.Close(); firstErr == nil {
					firstErr = err
				}
				if firstErr != nil {
					firstErr = fmt.Errorf("write query log: %w", firstErr)
				}
				l.done <- firstErr
				return
			}
			if firstErr == nil && !event.Time.Before(time.Now().Add(-retention)) {
				firstErr = encoder.Encode(event)
			}
		case now := <-ticker.C:
			if firstErr == nil {
				var replacement *os.File
				replacement, firstErr = pruneQueryLog(logs, file, now.Add(-retention))
				if replacement != nil {
					file.Close()
					file = replacement
					encoder = json.NewEncoder(file)
				}
			}
		}
	}
}

func (l *QueryLog) Close() error {
	l.closeOnce.Do(func() {
		l.mu.Lock()
		l.closed = true
		for ch := range l.subs {
			delete(l.subs, ch)
			close(ch)
		}
		if l.queue != nil {
			close(l.queue)
		}
		l.mu.Unlock()
		if l.done != nil {
			l.closeErr = <-l.done
		}
	})
	return l.closeErr
}
