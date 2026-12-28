// Package assistant runs read-only Lookup Archive investigations through an
// operator-hosted OpenAI-compatible language model.
package assistant

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"blind-compass/internal/archive"
	"blind-compass/internal/model"
)

const (
	DefaultMaxRounds          = 8
	DefaultMaxToolCalls       = 12
	DefaultMaxToolResultChars = 60_000
	DefaultAskDeadline         = 180 * time.Second
	DefaultTestTimeout         = 30 * time.Second
	DefaultDialTimeout         = 10 * time.Second
	DefaultTLSHandshakeTimeout = 10 * time.Second
	DefaultMaxResponseBytes    = 2 << 20 // 2 MiB

	MaxQuestionChars = 2000
	MaxHistoryTurns  = 10
	MaxTurnChars     = 8000
)

var (
	ErrDisabled      = errors.New("Assistant is disabled")
	ErrBusy          = errors.New("another ask is already running")
	ErrNotConfigured = errors.New("Assistant URL and model are required")
)

// InputError marks a client validation error (HTTP 400).
type InputError string

func (e InputError) Error() string { return string(e) }

// ArchiveReader is the read-only Lookup Archive interface used by the Assistant.
type ArchiveReader interface {
	Enabled() bool
	Status(ctx context.Context) (archive.Status, error)
	Search(ctx context.Context, req archive.SearchRequest) (archive.SearchResult, error)
	Top(ctx context.Context, req archive.TopRequest) (archive.Groups, error)
	NewKeys(ctx context.Context, req archive.NewRequest) (archive.Groups, error)
	Series(ctx context.Context, req archive.SeriesRequest) (archive.SeriesResult, error)
	RetentionDays() int
}

// LocalResolver resolves a hostname solely from the Node's in-process
// authoritative zones. It must never call the host resolver or upstream DNS.
type LocalResolver func(host string) []netip.Addr

// Options configures an Assistant instance. Zero values use production defaults.
type Options struct {
	Vault              model.SecretVault
	Archive            ArchiveReader
	ResolveLocal       LocalResolver
	Now                func() time.Time
	MaxRounds          int
	MaxToolCalls       int
	MaxToolResultChars int
	AskDeadline           time.Duration
	TestTimeout           time.Duration
	DialTimeout           time.Duration
	TLSHandshakeTimeout   time.Duration
	ResponseHeaderTimeout time.Duration
	MaxResponseBytes      int64
}

// Status is returned by GET /api/v1/assistant/status.
type Status struct {
	Enabled   bool       `json:"enabled"`
	Model     string     `json:"model"`
	Busy      bool       `json:"busy"`
	LastOK    *time.Time `json:"last_ok"`
	LastError string     `json:"last_error"`
}

// TestResult is returned by POST /api/v1/assistant/test.
type TestResult struct {
	OK    bool   `json:"ok"`
	Error string `json:"error"`
}

// Turn is one prior message in an ask conversation.
type Turn struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

// AskRequest is the JSON body of POST /api/v1/assistant/ask.
type AskRequest struct {
	Question string          `json:"question"`
	Filter   *archive.Filter `json:"filter,omitempty"`
	History  []Turn          `json:"history,omitempty"`
}

// QueryEvent is emitted as an NDJSON line for each archive tool call.
type QueryEvent struct {
	Type    string `json:"type"`
	N       int    `json:"n"`
	Tool    string `json:"tool"`
	Request any    `json:"request"`
	Rows    *int   `json:"rows,omitempty"`
	Error   string `json:"error,omitempty"`
}

// AnswerEvent is emitted as the final NDJSON line on success.
type AnswerEvent struct {
	Type    string `json:"type"`
	Text    string `json:"text"`
	Rounds  int    `json:"rounds"`
	Queries int    `json:"queries"`
}

// ErrorEvent is emitted as the final NDJSON line on failure after streaming starts.
type ErrorEvent struct {
	Type  string `json:"type"`
	Error string `json:"error"`
}

// Stats exposes privacy-safe counters only (never questions, answers or names).
type Stats struct {
	AsksTotal      uint64
	AsksSucceeded  uint64
	AsksFailed     uint64
	RoundsTotal    uint64
	ToolCallsTotal uint64
}

// Assistant manages configuration, status, concurrency gating, and ask execution.
type Assistant struct {
	opts Options

	mu        sync.RWMutex
	cfg       model.AssistantConfig
	client    *modelClient
	clientErr string
	lastOK    time.Time
	lastError string

	busy atomic.Bool

	asksTotal      atomic.Uint64
	asksSucceeded  atomic.Uint64
	asksFailed     atomic.Uint64
	roundsTotal    atomic.Uint64
	toolCallsTotal atomic.Uint64
}

func New(opts Options) *Assistant {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.MaxRounds <= 0 {
		opts.MaxRounds = DefaultMaxRounds
	}
	if opts.MaxToolCalls <= 0 {
		opts.MaxToolCalls = DefaultMaxToolCalls
	}
	if opts.MaxToolResultChars <= 0 {
		opts.MaxToolResultChars = DefaultMaxToolResultChars
	}
	if opts.AskDeadline <= 0 {
		opts.AskDeadline = DefaultAskDeadline
	}
	if opts.TestTimeout <= 0 {
		opts.TestTimeout = DefaultTestTimeout
	}
	if opts.DialTimeout <= 0 {
		opts.DialTimeout = DefaultDialTimeout
	}
	if opts.TLSHandshakeTimeout <= 0 {
		opts.TLSHandshakeTimeout = DefaultTLSHandshakeTimeout
	}
	if opts.ResponseHeaderTimeout <= 0 || opts.ResponseHeaderTimeout > opts.AskDeadline {
		opts.ResponseHeaderTimeout = opts.AskDeadline
	}
	if opts.MaxResponseBytes <= 0 {
		opts.MaxResponseBytes = DefaultMaxResponseBytes
	}
	return &Assistant{opts: opts}
}

// Configure applies updated Assistant settings.
func (a *Assistant) Configure(cfg model.AssistantConfig) {
	if cfg.MaxAnswerTokens <= 0 {
		cfg.MaxAnswerTokens = 1500
	}
	var client *modelClient
	var clientErr string
	if cfg.URL != "" {
		c, err := newModelClient(
			cfg,
			a.opts.Vault,
			a.opts.ResolveLocal,
			a.opts.DialTimeout,
			a.opts.TLSHandshakeTimeout,
			a.opts.ResponseHeaderTimeout,
			a.opts.MaxResponseBytes,
		)
		if err != nil {
			clientErr = StatusErrUnreachable
		} else {
			client = c
		}
	}

	a.mu.Lock()
	old := a.client
	changed := a.cfg != cfg
	a.cfg = cfg
	a.client = client
	a.clientErr = clientErr
	if changed {
		a.lastError = ""
	}
	a.mu.Unlock()

	if old != nil {
		old.close()
	}
}

// Close releases idle HTTP connections held by the current model client.
func (a *Assistant) Close() {
	a.mu.Lock()
	old := a.client
	a.client = nil
	a.mu.Unlock()
	if old != nil {
		old.close()
	}
}

// CloseIdleConnections drops pooled idle connections so subsequent requests
// re-resolve the model host after local zone or view changes.
func (a *Assistant) CloseIdleConnections() {
	a.mu.RLock()
	c := a.client
	a.mu.RUnlock()
	if c != nil {
		c.close()
	}
}

// AskDeadline returns the overall deadline configured for one ask.
func (a *Assistant) AskDeadline() time.Duration {
	return a.opts.AskDeadline
}

// TestTimeout returns the timeout configured for a connectivity test.
func (a *Assistant) TestTimeout() time.Duration {
	return a.opts.TestTimeout
}

// Status returns the current Assistant state with fixed-vocabulary errors only.
func (a *Assistant) Status() Status {
	a.mu.RLock()
	cfg := a.cfg
	lastOK := a.lastOK
	lastErr := a.lastError
	a.mu.RUnlock()

	st := Status{
		Enabled:   cfg.Enabled,
		Model:     cfg.Model,
		Busy:      a.busy.Load(),
		LastError: lastErr,
	}
	if !lastOK.IsZero() {
		t := lastOK.UTC()
		st.LastOK = &t
	}
	return st
}

// Stats returns privacy-safe counters.
func (a *Assistant) Stats() Stats {
	return Stats{
		AsksTotal:      a.asksTotal.Load(),
		AsksSucceeded:  a.asksSucceeded.Load(),
		AsksFailed:     a.asksFailed.Load(),
		RoundsTotal:    a.roundsTotal.Load(),
		ToolCallsTotal: a.toolCallsTotal.Load(),
	}
}

func (a *Assistant) recordOK() {
	now := a.opts.Now().UTC()
	a.mu.Lock()
	a.lastOK = now
	a.lastError = ""
	a.mu.Unlock()
}

func (a *Assistant) recordError(statusErr string) {
	if statusErr == "" {
		return
	}
	a.mu.Lock()
	a.lastError = statusErr
	a.mu.Unlock()
}

// ValidateAsk checks request limits and delegates Filter validation to internal/archive.
func (a *Assistant) ValidateAsk(req AskRequest) error {
	if strings.TrimSpace(req.Question) == "" {
		return InputError("question is required")
	}
	if utf8.RuneCountInString(req.Question) > MaxQuestionChars {
		return InputError("question must be at most 2000 characters")
	}
	if len(req.History) > MaxHistoryTurns {
		return InputError("history must contain at most 10 turns")
	}
	for _, turn := range req.History {
		if turn.Role != "user" && turn.Role != "assistant" {
			return InputError("history role must be user or assistant")
		}
		if strings.TrimSpace(turn.Content) == "" {
			return InputError("history content must not be empty")
		}
		if utf8.RuneCountInString(turn.Content) > MaxTurnChars {
			return InputError("each history turn must be at most 8000 characters")
		}
	}
	if req.Filter != nil {
		if err := req.Filter.Validate(a.opts.Now()); err != nil {
			return InputError(err.Error())
		}
	}
	return nil
}
