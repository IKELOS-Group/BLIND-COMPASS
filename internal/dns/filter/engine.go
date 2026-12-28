// Package filter compiles DNS filtering rules and refreshes subscription lists
// through an injected tunnel HTTP client.
package filter

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"math/rand/v2"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"blind-compass/internal/catalog"
	"blind-compass/internal/model"
	"blind-compass/internal/tunnelhttp"
)

type Options struct {
	Client   *http.Client // HTTPS lists require an explicit tunnel transport.
	CacheDir string
	BaseDir  string // defaults to the working directory
	Logger   *slog.Logger
	Clock    func() time.Time // defaults to time.Now, including its monotonic reading
	// OnRefresh receives only the names of lists whose refresh completed.
	// It runs outside the engine lock.
	OnRefresh func(RefreshResult)
}

type RefreshResult struct {
	Refreshed []string
	Failed    []string
}

type listState struct {
	config   model.BlocklistConfig
	location url.URL
	status   model.ListStatus
	body     string
	due      time.Time
	backoff  time.Duration

	protection string // Protection ID, or empty for a subscribed list
	embedded   bool   // the body ships in the binary and is never fetched
	over       bool   // left out of the snapshot: it exceeds the rule budget
}

// reported is the list status, including why a fetched list is not in force.
func (l *listState) reported(limit int) model.ListStatus {
	status := l.status
	if l.over {
		status.LastError = budgetError(limit).Error()
	}
	return status
}

func budgetError(limit int) error {
	return fmt.Errorf("not loaded: it would exceed the budget of %d compiled rules", limit)
}

type Engine struct {
	opts      Options
	ruleLimit int
	current   atomic.Pointer[snapshot]
	pauses    atomic.Pointer[[]pauseEntry]

	mu            sync.Mutex
	lists         []listState // Protection lists first, then subscribed lists
	protections   []string
	checks        checks
	rules         []model.RuleConfig
	blocking      model.BlockingConfig
	refreshCancel context.CancelFunc
	wake          chan struct{}
	fetching      chan struct{}

	lifetime context.Context
	cancel   context.CancelFunc
	done     chan struct{}
}

var _ model.FilterEngine = (*Engine)(nil)

func New(o Options) *Engine {
	if o.Clock == nil {
		o.Clock = time.Now
	}
	if o.BaseDir == "" {
		o.BaseDir = "."
	}
	if tunnelhttp.CheckClient(o.Client) == nil {
		client := *o.Client
		client.CheckRedirect = httpsRedirect(o.Client.CheckRedirect)
		o.Client = &client
	} else {
		o.Client = nil
	}
	lifetime, cancel := context.WithCancel(context.Background())
	return &Engine{
		opts: o, ruleLimit: maxCompiledRules, wake: make(chan struct{}, 1), fetching: make(chan struct{}, 1),
		lifetime: lifetime, cancel: cancel,
	}
}

// Configure publishes rules from available bodies immediately and schedules
// fresh fetches for new URLs. Invalid configuration leaves the snapshot intact.
func (e *Engine) Configure(configs []model.BlocklistConfig, rules []model.RuleConfig, blocking model.BlockingConfig,
	protections model.ProtectionsConfig) error {
	lists, checks, err := protectionLists(protections.Enabled)
	if err != nil {
		return err
	}
	names := make(map[string]bool)
	for _, cfg := range configs {
		if cfg.Disabled {
			continue
		}
		if cfg.Name == "" || names[cfg.Name] {
			return fmt.Errorf("invalid or duplicate filter list name %q", cfg.Name)
		}
		names[cfg.Name] = true
		switch cfg.Format {
		case "", "auto", "hosts", "domains", "adblock":
		default:
			return fmt.Errorf("list %q: unsupported format %q", cfg.Name, cfg.Format)
		}
		location, err := listURL(cfg.URL)
		if err != nil {
			return fmt.Errorf("list %q: %w", cfg.Name, err)
		}
		cfg.Views = slices.Clone(cfg.Views)
		_, known := catalog.Lookup(cfg.Catalog)
		lists = append(lists, listState{
			config: cfg, location: *location, status: model.ListStatus{
				Name: cfg.Name, URL: cfg.URL, Catalog: cfg.Catalog, Orphaned: cfg.Catalog != "" && !known,
			},
		})
	}
	rules = slices.Clone(rules)
	for i := range rules {
		rules[i].Views = slices.Clone(rules[i].Views)
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	if e.lifetime.Err() != nil {
		return e.lifetime.Err()
	}
	old := make(map[[2]string]listState, len(e.lists))
	for _, l := range e.lists {
		old[[2]string{l.protection, l.config.Name}] = l
	}
	for i := range lists {
		l := &lists[i]
		if l.embedded {
			continue
		}
		if prev, ok := old[[2]string{l.protection, l.config.Name}]; ok && prev.config.URL == l.config.URL {
			status := l.status
			l.body, l.status, l.due, l.backoff = prev.body, prev.status, prev.due, prev.backoff
			l.status.Catalog, l.status.Orphaned = status.Catalog, status.Orphaned
			if l.body == "" || e.blocking.RefreshInterval != blocking.RefreshInterval {
				l.due = time.Time{}
			}
		}
		if l.body == "" {
			e.loadInitial(l)
		}
	}
	snapshot, err := compile(blocking, rules, lists, e.ruleLimit)
	if err != nil {
		return err
	}
	snapshot.checks = checks
	e.lists, e.rules, e.blocking = lists, rules, blocking
	e.protections, e.checks = slices.Clone(protections.Enabled), checks
	if e.refreshCancel != nil {
		e.refreshCancel()
	}
	e.current.Store(snapshot)
	e.notify()
	return nil
}

func (e *Engine) notify() {
	select {
	case e.wake <- struct{}{}:
	default:
	}
}

// Start runs one background refresh loop until ctx is canceled or Close is called.
func (e *Engine) Start(ctx context.Context) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.done != nil || e.lifetime.Err() != nil {
		return
	}
	e.done = make(chan struct{})
	go func() {
		defer close(e.done)
		e.run(ctx)
	}()
}

func (e *Engine) Close() error {
	e.cancel()
	e.mu.Lock()
	done := e.done
	e.mu.Unlock()
	if done != nil {
		<-done
	}
	return nil
}

func (e *Engine) run(ctx context.Context) {
	for {
		if ctx.Err() != nil || e.lifetime.Err() != nil {
			return
		}
		e.mu.Lock()
		var wait time.Duration
		var hasLists bool
		now := e.opts.Clock()
		for _, l := range e.lists {
			if l.embedded {
				continue
			}
			if due := l.due.Sub(now); !hasLists || due < wait {
				wait, hasLists = due, true
			}
		}
		e.mu.Unlock()
		if hasLists && wait <= 0 {
			if err := e.refresh(ctx, false); err != nil && e.opts.Logger != nil &&
				!errors.Is(err, context.Canceled) && ctx.Err() == nil && e.lifetime.Err() == nil {
				e.opts.Logger.Warn("filter list refresh failed")
			}
			continue
		}
		var deadline <-chan time.Time
		var timer *time.Timer
		if hasLists {
			timer = time.NewTimer(wait)
			deadline = timer.C
		}
		select {
		case <-ctx.Done():
		case <-e.lifetime.Done():
		case <-e.wake:
		case <-deadline:
		}
		if timer != nil {
			timer.Stop()
		}
	}
}

// Lists reports the subscribed lists; Protection sources are under Protections.
func (e *Engine) Lists() []model.ListStatus {
	e.mu.Lock()
	defer e.mu.Unlock()
	var status []model.ListStatus
	for i := range e.lists {
		if e.lists[i].protection == "" {
			status = append(status, e.lists[i].reported(e.ruleLimit))
		}
	}
	return status
}

// Refresh attempts every enabled list and publishes successes together.
// Each failed list retains its previous body and compiled rules.
func (e *Engine) Refresh(ctx context.Context) error {
	return e.refresh(ctx, true)
}

func (e *Engine) refresh(ctx context.Context, force bool) error {
	var outcome *RefreshResult
	if fn := e.opts.OnRefresh; fn != nil {
		defer func() {
			if outcome != nil {
				fn(*outcome)
			}
		}()
	}
	if err := e.lifetime.Err(); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(e.lifetime, cancel)
	defer stop()
	defer cancel()
	select {
	case e.fetching <- struct{}{}:
		defer func() { <-e.fetching }()
	case <-ctx.Done():
		return ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	e.mu.Lock()
	lists := slices.Clone(e.lists)
	e.refreshCancel = cancel
	e.mu.Unlock()
	defer func() {
		e.mu.Lock()
		e.refreshCancel = nil
		e.mu.Unlock()
	}()
	type result struct {
		index int
		body  string
		err   error
	}
	var results []result
	now := e.opts.Clock()
	for i, l := range lists {
		if l.embedded || !force && l.due.After(now) {
			continue
		}
		body, err := e.fetch(ctx, l)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		results = append(results, result{i, body, err})
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := e.lifetime.Err(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	interval := e.blocking.RefreshInterval.D()
	if e.opts.OnRefresh != nil {
		outcome = &RefreshResult{}
	}
	if interval <= 0 {
		interval = 24 * time.Hour
	}
	now = e.opts.Clock()
	changed := false
	var errs []error
	// Stage refreshed bodies and status until the combined snapshot is built.
	for _, r := range results {
		if l := &lists[r.index]; r.err == nil && l.body != r.body {
			l.body = r.body
			changed = true
		}
	}
	var snapshot *snapshot
	if changed {
		var err error
		snapshot, err = compile(e.blocking, e.rules, lists, e.ruleLimit)
		if err == nil {
			// A list that has outgrown the budget keeps its last good body.
			reverted := false
			for i := range results {
				r := &results[i]
				l, prev := &lists[r.index], &e.lists[r.index]
				if r.err == nil && l.over && !prev.over && prev.body != "" && prev.body != l.body {
					r.err, l.body, reverted = budgetError(e.ruleLimit), prev.body, true
				}
			}
			if reverted {
				snapshot, err = compile(e.blocking, e.rules, lists, e.ruleLimit)
			}
		}
		if err != nil {
			for _, r := range results {
				failure := r.err
				if failure == nil {
					failure = err
				}
				e.lists[r.index].failedRefresh(now, interval, failure)
				if outcome != nil {
					outcome.Failed = append(outcome.Failed, lists[r.index].config.Name)
				}
				errs = append(errs, fmt.Errorf("refresh list %q: %w", lists[r.index].config.Name, failure))
			}
			e.notify()
			return errors.Join(errs...)
		}
		snapshot.checks = e.checks
		e.current.Store(snapshot)
	}
	for _, r := range results {
		l := &lists[r.index]
		if r.err != nil {
			l.failedRefresh(now, interval, r.err)
			errs = append(errs, fmt.Errorf("refresh list %q: %w", l.config.Name, r.err))
			continue
		}
		l.backoff = 0
		l.due = now.Add(jitter(interval))
		l.status.UpdatedAt, l.status.LastError = now, ""
	}
	for _, r := range results {
		l := &lists[r.index]
		refreshErr := r.err
		if refreshErr == nil && l.location.Scheme == "https" && e.opts.CacheDir != "" {
			if err := e.saveCache(l.config.URL, r.body); err != nil {
				l.status.LastError = "could not save list cache"
				errs = append(errs, fmt.Errorf("cache list %q: %w", l.config.Name, err))
				refreshErr = err
			}
		}
		if refreshErr == nil && l.over {
			refreshErr = budgetError(e.ruleLimit)
			errs = append(errs, fmt.Errorf("list %q: %w", l.config.Name, refreshErr))
		}
		if outcome != nil {
			if refreshErr != nil {
				outcome.Failed = append(outcome.Failed, l.config.Name)
			} else {
				outcome.Refreshed = append(outcome.Refreshed, l.config.Name)
			}
		}
	}
	e.lists = lists
	e.notify()
	return errors.Join(errs...)
}

func (l *listState) failedRefresh(now time.Time, interval time.Duration, err error) {
	l.backoff = min(max(2*l.backoff, time.Second), interval, 15*time.Minute)
	l.due = now.Add(l.backoff)
	l.status.LastError = err.Error()
}

func jitter(d time.Duration) time.Duration {
	spread := d / 10
	upper := min(spread, time.Duration(math.MaxInt64)-d)
	return d - spread + time.Duration(rand.Int64N(int64(spread+upper+1)))
}
