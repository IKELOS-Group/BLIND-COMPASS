package archive

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"blind-compass/internal/model"
)

type shipper struct {
	a             *Archive
	cfg           model.ArchiveConfig
	mode, node    string
	table         string
	destination   string
	client        *clickHouse
	setupErr      error
	schemaWarning string

	queue  chan model.QueryEvent
	ctx    context.Context
	cancel context.CancelFunc
	done   chan struct{}

	mu    sync.Mutex
	local shippingStatus
}

type shippingStatus struct {
	lastOK, oldestPending, oldestSpooled time.Time
	lastError                            string
	buffered, spooledBatches             int
	spooledBytes                         int64
}

func (s *shipper) stop() {
	s.cancel()
	<-s.done
}

func (s *shipper) note(err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err == nil {
		s.local.lastOK = time.Now().UTC()
		s.local.lastError = s.schemaWarning
	} else if s.ctx.Err() == nil {
		s.local.lastError = err.Error()
	}
}

func (s *shipper) pending(batch []model.QueryEvent) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.local.buffered = len(batch)
	s.local.oldestPending = time.Time{}
	if len(batch) != 0 {
		s.local.oldestPending = batch[0].Time
	}
}

func (s *shipper) spoolStatus(disk *spool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.local.spooledBatches = len(disk.entries)
	s.local.spooledBytes = disk.bytes
	s.local.oldestSpooled = time.Time{}
	if i := disk.first(s.destination); i >= 0 {
		s.local.oldestSpooled = disk.entries[i].created
	}
}

func (s *shipper) run() {
	defer close(s.done)
	if s.client != nil {
		defer s.client.http.CloseIdleConnections()
	}
	if s.setupErr != nil {
		s.note(s.setupErr)
	}

	l := s.a.limits
	tick := time.NewTicker(min(time.Minute, l.spoolAge))
	defer tick.Stop()
	batchTimer, retryTimer := time.NewTimer(time.Hour), time.NewTimer(time.Hour)
	defer batchTimer.Stop()
	defer retryTimer.Stop()
	batchTimer.Stop()
	retryTimer.Stop()
	var batchReady, retryReady <-chan time.Time
	var disk *spool
	defer func() {
		if disk != nil {
			disk.root.Close()
		}
	}()
	prune := func(budget int64) bool {
		if disk == nil {
			var err error
			disk, err = openSpool(s.a.dataDir, s.cfg.Enabled)
			if err != nil {
				if s.cfg.Enabled || !errors.Is(err, os.ErrNotExist) {
					s.note(errors.New("cannot open Lookup Archive spool"))
				}
				return false
			}
		}
		dropped, err := disk.prune(time.Now(), l.spoolAge, budget)
		s.a.dropped.Add(uint64(dropped))
		s.spoolStatus(disk)
		if err != nil {
			s.note(errors.New("cannot prune Lookup Archive spool"))
		}
		return err == nil
	}
	prune(l.spoolBytes)

	schedule := func(delay time.Duration) {
		retryTimer.Reset(delay)
		retryReady = retryTimer.C
	}
	backoff := l.retryMin
	fail := func(err error) {
		s.note(err)
		schedule(backoff)
		backoff = min(l.retryMax, 2*backoff)
	}
	schemaReady := s.mode == model.HASecondary
	if s.client != nil && (!schemaReady || disk != nil && disk.first(s.destination) >= 0) {
		schedule(0)
	}
	var batch []model.QueryEvent
	flush := func() {
		if len(batch) == 0 {
			return
		}
		defer func() {
			clear(batch)
			batch = batch[:0]
			s.pending(batch)
			batchTimer.Stop()
			batchReady = nil
		}()
		count := len(batch)
		token, payload, err := encodeBatch(s.node, batch)
		if err != nil || s.destination == "" {
			s.a.dropped.Add(uint64(count))
			return
		}
		if s.ctx.Err() == nil && schemaReady && retryReady == nil &&
			(disk == nil || disk.first(s.destination) < 0) {
			if err := s.insert(token, payload); err == nil {
				s.a.sent.Add(uint64(count))
				s.note(nil)
				return
			} else {
				fail(err)
			}
		}
		if int64(len(payload)) > l.spoolBytes || !prune(l.spoolBytes-int64(len(payload))) {
			s.a.dropped.Add(uint64(count))
			return
		}
		if err := disk.put(s.destination, token, count, payload); err != nil {
			s.note(errors.New("cannot write Lookup Archive spool"))
			s.a.dropped.Add(uint64(count))
			return
		}
		s.spoolStatus(disk)
		if retryReady == nil && s.ctx.Err() == nil {
			schedule(0)
		}
	}
	for {
		if s.ctx.Err() != nil {
			// The queue is detached before stop, so no more events can arrive.
			for len(s.queue) > 0 {
				batch = append(batch, <-s.queue)
				if len(batch) == l.batchSize {
					flush()
				}
			}
			flush()
			return
		}
		select {
		case <-s.ctx.Done():
		case e := <-s.queue:
			if len(batch) == 0 {
				batchTimer.Reset(l.batchWait)
				batchReady = batchTimer.C
			}
			batch = append(batch, e)
			s.pending(batch)
			if len(batch) == l.batchSize {
				flush()
			}
		case <-batchReady:
			flush()
		case <-tick.C:
			if s.client != nil && s.schemaWarning != "" && s.mode != model.HASecondary {
				warning := s.migrateColumns()
				s.mu.Lock()
				if s.local.lastError == s.schemaWarning {
					s.local.lastError = warning
				}
				s.schemaWarning = warning
				s.mu.Unlock()
			}
			if prune(l.spoolBytes) && s.client != nil && retryReady == nil && disk.first(s.destination) >= 0 {
				schedule(0)
			}
		case <-retryReady:
			retryReady = nil
			if !schemaReady {
				if err := s.ensureSchema(); err != nil {
					fail(err)
					continue
				}
				schemaReady = true
			}
			if !prune(l.spoolBytes) && disk != nil {
				fail(errors.New("cannot access Lookup Archive spool"))
				continue
			}
			if disk == nil {
				backoff = l.retryMin
				continue
			}
			if i := disk.first(s.destination); i >= 0 {
				if err := s.replay(disk, i); err != nil {
					fail(err)
					continue
				}
				s.spoolStatus(disk)
				if disk.first(s.destination) >= 0 {
					schedule(0)
				}
			}
			backoff = l.retryMin
		}
	}
}

func (s *shipper) ensureSchema() error {
	if _, err := s.client.do(s.ctx, createTable(s.table, s.cfg.RetentionDays), url.Values{}, nil, false); err != nil {
		return err
	}
	warning := s.migrateColumns()
	// IF NOT EXISTS does not update an existing table. Reconcile its TTL on
	// startup as well, since the setting may have changed while we were down.
	params := url.Values{"materialize_ttl_after_modify": {"1"}}
	if _, err := s.client.do(s.ctx, modifyTTL(s.table, s.cfg.RetentionDays), params, nil, false); err != nil {
		return err
	}
	// A writer with narrower ALTER grants can still ship to the old schema.
	if warning != "" {
		s.mu.Lock()
		s.schemaWarning = warning
		s.mu.Unlock()
		s.note(errors.New(warning))
	}
	return nil
}

func (s *shipper) migrateColumns() string {
	var warnings []string
	for _, migration := range []struct{ name, sql string }{
		{"client_name column", addClientNameColumn(s.table)},
		{"DNSSEC columns", addDNSSECColumns(s.table)},
	} {
		if _, err := s.client.do(s.ctx, migration.sql, url.Values{}, nil, false); err != nil {
			warnings = append(warnings, fmt.Sprintf("cannot add Lookup Archive %s: %v", migration.name, err))
		}
	}
	return strings.Join(warnings, "; ")
}

func (s *shipper) insert(token string, payload []byte) error {
	params := url.Values{
		"insert_deduplication_token":       {token},
		"insert_deduplicate":               {"1"},
		"async_insert":                     {"0"},
		"date_time_input_format":           {"best_effort"},
		"input_format_skip_unknown_fields": {"1"},
	}
	_, err := s.client.do(s.ctx, insertRows(s.table), params, payload, false)
	return err
}

func (s *shipper) replay(disk *spool, i int) error {
	e := disk.entries[i]
	payload, err := disk.root.ReadFile(e.name)
	if err != nil {
		return errors.New("cannot read Lookup Archive spool")
	}
	if err := s.insert(e.token, payload); err != nil {
		return err
	}
	if err := disk.remove(i); err != nil {
		return errors.New("cannot remove sent Lookup Archive batch")
	}
	s.a.sent.Add(uint64(e.count))
	s.note(nil)
	return nil
}

// wireEvent keeps the full RouteInfo as JSON inside ClickHouse's String column.
type wireEvent struct {
	model.QueryEvent
	Node    string   `json:"node"`
	EventID uint64   `json:"event_id"`
	ID      struct{} `json:"id,omitzero"` // EventID is the ClickHouse column.
	Route   string   `json:"route"`
	Answers []string `json:"answers"`
}

func encodeBatch(node string, events []model.QueryEvent) (string, []byte, error) {
	first, last := events[0], events[len(events)-1]
	// Event IDs can restart when the telemetry ring is reopened.
	identity := fmt.Sprintf("%q/%d/%d/%d/%d", node, first.ID, last.ID, len(events), first.Time.UnixNano())
	token := fmt.Sprintf("%x", sha256.Sum256([]byte(identity)))
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	for _, event := range events {
		var route string
		if event.Route != nil {
			raw, err := json.Marshal(event.Route)
			if err != nil {
				return "", nil, err
			}
			route = string(raw)
		}
		answers := event.Answers
		if answers == nil {
			answers = []string{}
		}
		event.Name = strings.ToLower(strings.TrimSuffix(event.Name, "."))
		if event.ClientName != "" {
			event.ClientName, _ = model.ValidClientHostname(event.ClientName)
		}
		event.Time = event.Time.UTC().Truncate(time.Millisecond)
		if err := enc.Encode(wireEvent{QueryEvent: event, Node: node, EventID: event.ID, Route: route, Answers: answers}); err != nil {
			return "", nil, err
		}
	}
	return token, out.Bytes(), nil
}
