package server

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"time"

	"blind-compass/internal/model"
)

const (
	maxEvents = 500
	testLimit = time.Minute
)

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	limit := 100
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > maxEvents {
			fail(w, http.StatusBadRequest, "limit must be between 1 and "+strconv.Itoa(maxEvents))
			return
		}
		limit = n
	}
	ok(w, list(s.ctl.Events(limit)))
}

func (s *Server) handlePreview(w http.ResponseWriter, r *http.Request) {
	var c model.VPNConfig
	if !decode(w, r, &c) {
		return
	}
	p, err := s.ctl.PreviewServers(c)
	if err != nil {
		fail(w, http.StatusUnprocessableEntity, scrub(err.Error()))
		return
	}
	p.Locations, p.Without, p.Unknown = list(p.Locations), list(p.Without), list(p.Unknown)
	ok(w, p)
}

func (s *Server) handleServerTest(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name string `json:"name"`
	}
	if !decode(w, r, &body) {
		return
	}
	extend(w, testLimit+5*time.Second)
	ctx, cancel := context.WithTimeout(r.Context(), testLimit)
	defer cancel()
	res, err := s.ctl.TestServer(ctx, body.Name)
	if err != nil {
		diagError(w, err)
		return
	}
	if res.Fault != nil {
		f := *res.Fault
		f.Detail = scrub(f.Detail)
		res.Fault = &f
	}
	ok(w, res)
}

func (s *Server) handleTrace(w http.ResponseWriter, r *http.Request) {
	var body model.TraceRequest
	if !decode(w, r, &body) {
		return
	}
	extend(w, testLimit)
	ctx, cancel := context.WithTimeout(r.Context(), testLimit-5*time.Second)
	defer cancel()
	res, err := s.ctl.Trace(ctx, body)
	if err != nil {
		diagError(w, err)
		return
	}
	res.Answer, res.Hops, res.Attempts = list(res.Answer), list(res.Hops), list(res.Attempts)
	ok(w, res)
}

func (s *Server) handleDNSSECTest(w http.ResponseWriter, r *http.Request) {
	res, err := s.ctl.TestDNSSEC(r.Context())
	if err != nil {
		diagError(w, err)
		return
	}
	res.Attempts = list(res.Attempts)
	ok(w, res)
}

func (s *Server) handleHistory(w http.ResponseWriter, _ *http.Request) {
	h := list(slices.Clone(s.ctl.RouteHistory()))
	for i := range h {
		h[i].Points = list(h[i].Points)
	}
	ok(w, h)
}

func diagError(w http.ResponseWriter, err error) {
	status := http.StatusUnprocessableEntity
	switch {
	case errors.Is(err, model.ErrBusy), errors.Is(err, model.ErrServerInUse):
		status = http.StatusConflict
	case errors.Is(err, model.ErrUnknownServer):
		status = http.StatusNotFound
	}
	fail(w, status, scrub(err.Error()))
}
