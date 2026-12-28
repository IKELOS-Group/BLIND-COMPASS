package server

import (
	"context"
	"errors"
	"net/http"

	"blind-compass/internal/archive"
)

func archiveRead[Request, Result any](s *Server, read func(*archive.Archive, context.Context, Request) (Result, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		a := s.opts.Archive
		if a == nil || !a.Enabled() {
			fail(w, http.StatusConflict, archive.ErrDisabled.Error())
			return
		}
		var in Request
		if !decode(w, r, &in) {
			return
		}
		result, err := read(a, r.Context(), in)
		if err == nil {
			ok(w, result)
			return
		}
		var input archive.InputError
		switch {
		case errors.Is(err, archive.ErrDisabled):
			fail(w, http.StatusConflict, err.Error())
		case errors.As(err, &input):
			fail(w, http.StatusBadRequest, input.Error())
		default:
			fail(w, http.StatusServiceUnavailable, err.Error())
		}
	}
}

func (s *Server) handleArchiveStatus(w http.ResponseWriter, r *http.Request) {
	a := s.opts.Archive
	if a == nil {
		fail(w, http.StatusConflict, archive.ErrDisabled.Error())
		return
	}
	status, err := a.Status(r.Context())
	switch {
	case err == nil:
		ok(w, status)
	case errors.Is(err, archive.ErrDisabled):
		fail(w, http.StatusConflict, err.Error())
	default:
		reply(w, http.StatusServiceUnavailable, struct {
			archive.Status
			Error string `json:"error"`
		}{status, err.Error()})
	}
}
