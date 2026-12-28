// Package archive ships recorded lookups to ClickHouse and serves archive reads.
package archive

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"blind-compass/internal/model"
)

var (
	ErrDisabled    = errors.New("Lookup Archive is disabled")
	errUnavailable = errors.New("Lookup Archive is unavailable")
)

type InputError string

func (e InputError) Error() string { return string(e) }

func invalid(message string) error { return InputError(message) }

// Archive owns the current shipper and provides a nonblocking telemetry sink.
type Archive struct {
	dataDir string
	vault   model.SecretVault
	limits  limits

	configMu sync.Mutex
	closed   bool
	mu       sync.RWMutex
	current  *shipper

	sent    atomic.Uint64
	dropped atomic.Uint64
}

type limits struct {
	batchSize, queueSize int
	batchWait, retryMin  time.Duration
	retryMax, spoolAge   time.Duration
	spoolBytes           int64
}

func New(dataDir string, vault model.SecretVault) *Archive {
	return &Archive{dataDir: dataDir, vault: vault, limits: limits{
		batchSize: 5000, queueSize: 20000, batchWait: 5 * time.Second,
		retryMin: time.Second, retryMax: time.Minute,
		spoolAge: 24 * time.Hour, spoolBytes: 500_000_000,
	}}
}

// Configure replaces the shipper. Outstanding batches are spooled against
// their original destination before the replacement starts.
func (a *Archive) Configure(cfg model.ArchiveConfig, mode, node string) {
	a.configMu.Lock()
	defer a.configMu.Unlock()
	if a.closed {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &shipper{
		a: a, cfg: cfg, mode: mode, node: node, table: tableName(cfg),
		ctx: ctx, cancel: cancel, done: make(chan struct{}),
	}
	if cfg.Enabled {
		s.queue = make(chan model.QueryEvent, a.limits.queueSize)
		if s.table == "" || cfg.RetentionDays < 1 || cfg.RetentionDays > 3650 {
			s.setupErr = errUnavailable
		} else {
			s.client, s.setupErr = newClickHouse(cfg, a.vault)
		}
		// An address or table change must never send old lookups to the new destination.
		if s.client != nil {
			s.destination = fmt.Sprintf("%x", sha256.Sum256([]byte(s.client.url.String()+" "+s.table)))
		}
	}
	a.mu.Lock()
	old := a.current
	a.current = s
	a.mu.Unlock()
	if old != nil {
		old.stop()
	}
	go s.run()
}

// Record only tries the queue. The shipper owns disk and network operations.
func (a *Archive) Record(event model.QueryEvent) {
	if !a.mu.TryRLock() {
		a.dropped.Add(1)
		return
	}
	defer a.mu.RUnlock()
	s := a.current
	if s == nil || !s.cfg.Enabled {
		return
	}
	select {
	case s.queue <- event:
	default:
		a.dropped.Add(1)
	}
}

func (a *Archive) Close() {
	a.configMu.Lock()
	defer a.configMu.Unlock()
	a.closed = true
	a.mu.Lock()
	s := a.current
	a.current = nil
	a.mu.Unlock()
	if s != nil {
		s.stop()
	}
}

func (a *Archive) active() (*shipper, error) {
	a.mu.RLock()
	s := a.current
	a.mu.RUnlock()
	if s == nil || !s.cfg.Enabled {
		return nil, ErrDisabled
	}
	return s, nil
}

// RetentionDays returns the configured archive retention in days (default 90).
func (a *Archive) RetentionDays() int {
	a.mu.RLock()
	s := a.current
	a.mu.RUnlock()
	if s == nil || s.cfg.RetentionDays <= 0 {
		return 90
	}
	return s.cfg.RetentionDays
}
