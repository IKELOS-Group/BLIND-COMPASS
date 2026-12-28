package assistant

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"blind-compass/internal/archive"
)

// AskSession holds the reserved concurrency slot and snapshotted client for one
// in-flight ask. Callers must always call Close().
type AskSession struct {
	a         *Assistant
	client    *modelClient
	req       AskRequest
	retention int
	deadline  time.Time
	closeOnce sync.Once
}

// Deadline returns the single absolute deadline bounding this ask.
func (s *AskSession) Deadline() time.Time {
	return s.deadline
}

// Close releases the Node's single-ask slot. Safe to call more than once.
func (s *AskSession) Close() {
	s.closeOnce.Do(func() {
		s.a.busy.Store(false)
	})
}

// PrepareAsk validates pre-stream preconditions (enabled, valid input, not busy,
// archive reachable) and returns a session holding the busy slot.
func (a *Assistant) PrepareAsk(ctx context.Context, req AskRequest) (*AskSession, error) {
	a.mu.RLock()
	cfg := a.cfg
	client := a.client
	a.mu.RUnlock()

	if !cfg.Enabled {
		return nil, ErrDisabled
	}
	if a.opts.Archive == nil || !a.opts.Archive.Enabled() {
		return nil, archive.ErrDisabled
	}
	if err := a.ValidateAsk(req); err != nil {
		return nil, err
	}
	if !a.busy.CompareAndSwap(false, true) {
		return nil, ErrBusy
	}

	release := true
	defer func() {
		if release {
			a.busy.Store(false)
		}
	}()

	deadline := time.Now().Add(a.opts.AskDeadline)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}

	preflightCtx, preflightCancel := context.WithDeadline(ctx, deadline)
	defer preflightCancel()

	if _, err := a.opts.Archive.Status(preflightCtx); err != nil {
		return nil, err
	}
	if client == nil {
		return nil, ErrNotConfigured
	}

	session := &AskSession{
		a:         a,
		client:    client,
		req:       req,
		retention: a.opts.Archive.RetentionDays(),
		deadline:  deadline,
	}
	release = false
	return session, nil
}

// Run executes the multi-round model/tool loop and invokes emit for each NDJSON
// event (QueryEvent, AnswerEvent, or ErrorEvent).
func (s *AskSession) Run(ctx context.Context, emit func(event any) error) {
	s.a.asksTotal.Add(1)

	askCtx, cancel := context.WithDeadline(ctx, s.deadline)
	defer cancel()

	emitErr := func(statusCode, msg string) {
		s.a.asksFailed.Add(1)
		if statusCode != "" {
			s.a.recordError(statusCode)
		}
		_ = emit(ErrorEvent{Type: "error", Error: msg})
	}

	now := s.a.opts.Now().UTC()
	sysText := buildSystemPrompt(now, s.retention, s.req.Filter)
	messages := make([]chatMessage, 0, 2+len(s.req.History))
	messages = append(messages, chatMessage{Role: "system", Content: &sysText})
	for _, h := range s.req.History {
		content := h.Content
		messages = append(messages, chatMessage{Role: h.Role, Content: &content})
	}
	q := s.req.Question
	messages = append(messages, chatMessage{Role: "user", Content: &q})

	temp := 0.1
	totalToolCalls := 0
	queriesEmitted := 0
	usedToolChars := 0
	usedCallIDs := make(map[string]bool)
	nextCallSeq := 0
	assignUniqueCallID := func(raw string) string {
		id := strings.TrimSpace(raw)
		if id != "" && !usedCallIDs[id] {
			usedCallIDs[id] = true
			return id
		}
		for {
			nextCallSeq++
			candidate := fmt.Sprintf("call_%d", nextCallSeq)
			if !usedCallIDs[candidate] {
				usedCallIDs[candidate] = true
				return candidate
			}
		}
	}

	for round := 1; round <= s.a.opts.MaxRounds; round++ {
		if err := askCtx.Err(); err != nil {
			if errors.Is(ctx.Err(), context.Canceled) {
				s.a.asksFailed.Add(1)
				return
			}
			emitErr(StatusErrTimedOut, "request timed out")
			return
		}

		s.a.roundsTotal.Add(1)
		msg, err := s.client.complete(askCtx, chatRequest{
			Model:       s.client.model,
			Messages:    messages,
			Tools:       archiveTools,
			ToolChoice:  "auto",
			Temperature: &temp,
			MaxTokens:   s.client.maxAnswerTokens,
			Stream:      false,
		})
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
				s.a.asksFailed.Add(1)
				return
			}
			var ce *clientError
			if errors.As(err, &ce) {
				emitErr(ce.status, ce.message)
			} else {
				emitErr(StatusErrUnreachable, "model server is unreachable")
			}
			return
		}

		if len(msg.ToolCalls) == 0 {
			if msg.Content == nil || strings.TrimSpace(*msg.Content) == "" {
				emitErr(StatusErrBadResponse, "model server returned a bad response")
				return
			}
			s.a.asksSucceeded.Add(1)
			s.a.recordOK()
			_ = emit(AnswerEvent{
				Type:    "answer",
				Text:    *msg.Content,
				Rounds:  round,
				Queries: queriesEmitted,
			})
			return
		}

		if round == s.a.opts.MaxRounds {
			emitErr("", "reached the maximum number of model rounds")
			return
		}

		// Give every tool call in the conversation a unique ID and keep
		// the assistant message and matching tool replies consistent.
		calls := make([]toolCall, len(msg.ToolCalls))
		copy(calls, msg.ToolCalls)
		for i := range calls {
			calls[i].ID = assignUniqueCallID(calls[i].ID)
			if calls[i].Type == "" {
				calls[i].Type = "function"
			}
		}
		assistantMsg := chatMessage{
			Role:      "assistant",
			Content:   msg.Content,
			ToolCalls: calls,
		}
		messages = append(messages, assistantMsg)

		for _, tc := range calls {
			if err := askCtx.Err(); err != nil {
				if errors.Is(ctx.Err(), context.Canceled) {
					s.a.asksFailed.Add(1)
					return
				}
				emitErr(StatusErrTimedOut, "request timed out")
				return
			}

			totalToolCalls++
			if totalToolCalls > s.a.opts.MaxToolCalls {
				emitErr("", "reached the maximum number of tool calls")
				return
			}
			s.a.toolCallsTotal.Add(1)

			var toolResult string
			if !isKnownTool(tc.Function.Name) {
				toolResult = `{"error":"unknown tool; available tools are search, top, new, series"}`
			} else {
				queriesEmitted++
				outcome := executeArchiveTool(askCtx, s.a.opts.Archive, s.a.opts.Now().UTC(), tc.Function.Name, tc.Function.Arguments)
				if errors.Is(ctx.Err(), context.Canceled) {
					s.a.asksFailed.Add(1)
					return
				}
				if errors.Is(askCtx.Err(), context.DeadlineExceeded) {
					emitErr(StatusErrTimedOut, "request timed out")
					return
				}

				ev := QueryEvent{
					Type:    "query",
					N:       queriesEmitted,
					Tool:    tc.Function.Name,
					Request: outcome.request,
				}
				if outcome.errMsg != "" {
					ev.Error = outcome.errMsg
					errJSON, _ := json.Marshal(map[string]string{"error": outcome.errMsg})
					toolResult = string(errJSON)
				} else {
					rows := outcome.rows
					ev.Rows = &rows
					toolResult = outcome.resultJSON
				}
				if err := emit(ev); err != nil {
					s.a.asksFailed.Add(1)
					return
				}
			}

			bounded := capToolResultText(toolResult, &usedToolChars, s.a.opts.MaxToolResultChars)
			messages = append(messages, chatMessage{
				Role:       "tool",
				ToolCallID: tc.ID,
				Name:       tc.Function.Name,
				Content:    &bounded,
			})
		}
	}

	emitErr("", "reached the maximum number of model rounds")
}

const (
	toolTruncNotice      = "\n[truncated: tool output budget reached]"
	toolTruncShortNotice = "[truncated]"
)

// capToolResultText enforces one shared rune budget across every tool result,
// including errors and truncation notices themselves.
func capToolResultText(text string, used *int, limit int) string {
	remaining := limit - *used
	if remaining <= 0 {
		return ""
	}
	count := utf8.RuneCountInString(text)
	if count <= remaining {
		*used += count
		return text
	}
	noticeLen := utf8.RuneCountInString(toolTruncNotice)
	if remaining >= noticeLen {
		prefix := truncateRunes(text, remaining-noticeLen)
		out := prefix + toolTruncNotice
		*used += utf8.RuneCountInString(out)
		return out
	}
	out := truncateRunes(toolTruncShortNotice, remaining)
	*used += utf8.RuneCountInString(out)
	return out
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}
	n := 0
	for i := range s {
		if n == maxRunes {
			return s[:i]
		}
		n++
	}
	return s
}

// Test sends one minimal request to the configured model server using saved settings.
func (a *Assistant) Test(ctx context.Context) TestResult {
	a.mu.RLock()
	cfg := a.cfg
	client := a.client
	a.mu.RUnlock()

	if cfg.URL == "" || strings.TrimSpace(cfg.Model) == "" {
		return TestResult{OK: false, Error: ErrNotConfigured.Error()}
	}
	if client == nil {
		a.recordError(StatusErrUnreachable)
		return TestResult{OK: false, Error: "model server configuration is invalid"}
	}

	testCtx, cancel := context.WithTimeout(ctx, a.opts.TestTimeout)
	defer cancel()

	temp := 0.0
	prompt := "Reply with OK."
	msg, err := client.complete(testCtx, chatRequest{
		Model:       client.model,
		Messages:    []chatMessage{{Role: "user", Content: &prompt}},
		Temperature: &temp,
		MaxTokens:   16,
		Stream:      false,
	})
	if err != nil {
		if errors.Is(err, context.Canceled) && errors.Is(ctx.Err(), context.Canceled) {
			return TestResult{OK: false, Error: "request canceled"}
		}
		var ce *clientError
		if errors.As(err, &ce) {
			a.recordError(ce.status)
			return TestResult{OK: false, Error: ce.message}
		}
		a.recordError(StatusErrUnreachable)
		return TestResult{OK: false, Error: "model server is unreachable"}
	}
	if msg.Content == nil && len(msg.ToolCalls) == 0 {
		a.recordError(StatusErrBadResponse)
		return TestResult{OK: false, Error: "model server returned a bad response"}
	}
	a.recordOK()
	return TestResult{OK: true, Error: ""}
}
