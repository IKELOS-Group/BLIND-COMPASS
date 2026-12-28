package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"blind-compass/internal/archive"
	"blind-compass/internal/assistant"
)

func (s *Server) handleAssistantStatus(w http.ResponseWriter, _ *http.Request) {
	if s.opts.Assistant == nil {
		ok(w, assistant.Status{})
		return
	}
	ok(w, s.opts.Assistant.Status())
}

func (s *Server) handleAssistantTest(w http.ResponseWriter, r *http.Request) {
	if s.opts.Assistant == nil {
		ok(w, assistant.TestResult{OK: false, Error: assistant.ErrDisabled.Error()})
		return
	}
	extend(w, s.opts.Assistant.TestTimeout()+10*time.Second)
	ok(w, s.opts.Assistant.Test(r.Context()))
}

func (s *Server) handleAssistantAsk(w http.ResponseWriter, r *http.Request) {
	asst := s.opts.Assistant
	if asst == nil || !asst.Status().Enabled {
		fail(w, http.StatusConflict, assistant.ErrDisabled.Error())
		return
	}
	if s.opts.Archive == nil || !s.opts.Archive.Enabled() {
		fail(w, http.StatusConflict, archive.ErrDisabled.Error())
		return
	}

	var in assistant.AskRequest
	if !decode(w, r, &in) {
		return
	}

	// Establish one absolute deadline covering preflight, model/tool rounds, and every write.
	deadline := time.Now().Add(asst.AskDeadline())
	ctx, cancel := context.WithDeadline(r.Context(), deadline)
	defer cancel()
	stop := context.AfterFunc(s.ctx, cancel)
	defer stop()

	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(deadline)

	sess, err := asst.PrepareAsk(ctx, in)
	if err != nil {
		var input assistant.InputError
		switch {
		case errors.Is(err, assistant.ErrDisabled), errors.Is(err, archive.ErrDisabled):
			fail(w, http.StatusConflict, err.Error())
		case errors.As(err, &input):
			fail(w, http.StatusBadRequest, input.Error())
		case errors.Is(err, assistant.ErrBusy):
			fail(w, http.StatusTooManyRequests, err.Error())
		default:
			fail(w, http.StatusServiceUnavailable, err.Error())
		}
		return
	}
	defer sess.Close()

	w.Header().Set("Content-Type", "application/x-ndjson")
	w.WriteHeader(http.StatusOK)
	_ = rc.Flush()

	sess.Run(ctx, func(ev any) error {
		data, err := json.Marshal(ev)
		if err != nil {
			return err
		}
		data = append(data, '\n')
		if _, err := w.Write(data); err != nil {
			return err
		}
		return rc.Flush()
	})
}
