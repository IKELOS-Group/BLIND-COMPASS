package server

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"

	"blind-compass/internal/model"
)

const (
	peerBodyLimit    = 8 << 20
	peerCallWaitTime = 80 * time.Second
)

type peerCallKey struct{}

func isPeerCall(r *http.Request) bool {
	v, _ := r.Context().Value(peerCallKey{}).(bool)
	return v
}

type peerUnreachableBody struct {
	Error           string `json:"error"`
	PeerUnreachable bool   `json:"peer_unreachable"`
}

func failPeerUnreachable(w http.ResponseWriter, msg string) {
	if msg == "" {
		msg = "Peer is unreachable"
	}
	reply(w, http.StatusServiceUnavailable, peerUnreachableBody{
		Error:           msg,
		PeerUnreachable: true,
	})
}

func scopeString(sc scope) string {
	switch sc {
	case scopeAdmin:
		return "admin"
	case scopeApply:
		return "apply"
	default:
		return "read"
	}
}

func parsePeerScope(raw string) (scope, bool) {
	sc, ok := scopeNames[raw]
	return sc, ok
}

// peerRouteForbidden checks dynamic disallow rules on otherwise allow-listed
// Peer paths (disallowed config sections and sealed config export).
func peerRouteForbidden(method, cleanPath, rawQuery string) string {
	if strings.HasPrefix(cleanPath, "/peer") || strings.HasPrefix(cleanPath, "/auth") || strings.HasPrefix(cleanPath, "/tokens") || strings.HasPrefix(cleanPath, "/scim") || cleanPath == "/queries/stream" {
		return "route is not allowed on Peer"
	}
	if (method == http.MethodPut || method == http.MethodPatch) && (cleanPath == "/config/ha" || cleanPath == "/config/auth") {
		return "this config section cannot be changed on the Peer"
	}
	if cleanPath == "/config/export" {
		q, err := url.ParseQuery(rawQuery)
		if err != nil {
			return "sealed config export is not allowed on the Peer"
		}
		if q.Has("secrets") && slices.ContainsFunc(q["secrets"], func(v string) bool { return v != "" }) {
			return "sealed config export is not allowed on the Peer"
		}
	}
	return ""
}

func validatePeerPath(raw string) (string, bool) {
	if raw == "" || !strings.HasPrefix(raw, "/") {
		return "", false
	}
	if strings.ContainsAny(raw, "\\\r\n\x00") || strings.Contains(raw, "//") {
		return "", false
	}
	for _, seg := range strings.Split(raw, "/") {
		if seg == ".." || seg == "." {
			return "", false
		}
	}
	clean := path.Clean(raw)
	if clean != raw {
		return "", false
	}
	return clean, true
}

// registerPeerRoutes builds the in-process Peer dispatcher mux and registers
// the local /api/v1/peer/... entry points using the same allow-list.
func (s *Server) registerPeerRoutes(allowed map[string]routeSpec) {
	s.peerMux = http.NewServeMux()
	s.peerMux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) {
		fail(w, http.StatusNotFound, "route is not allowed on Peer")
	})

	// Fallback for any /api/v1/peer/... route outside the allow-list (or in standalone mode).
	s.mux.HandleFunc("/api/v1/peer/", s.guard(scopeRead, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(strings.TrimPrefix(r.URL.Path, "/api/v1/peer"), "/scim") {
			fail(w, http.StatusForbidden, "route is not allowed on Peer")
			return
		}
		if s.ctl.HAStatus().Mode == "" || s.ctl.HAStatus().Mode == model.HAStandalone {
			fail(w, http.StatusNotFound, "Peer endpoints are not available in standalone mode")
			return
		}
		fail(w, http.StatusNotFound, "route is not available on Peer")
	}))

	for pattern, route := range allowed {
		method, subPath, _ := strings.Cut(pattern, " ")
		need, h := route.need, route.h
		s.peerMux.HandleFunc(method+" /api/v1"+subPath, func(w http.ResponseWriter, r *http.Request) {
			if who(r).scope < need {
				fail(w, http.StatusForbidden, "token scope does not allow this")
				return
			}
			h(w, r)
		})
		s.mux.HandleFunc(method+" /api/v1/peer"+subPath, s.guard(route.need, s.handlePeerProxy))
	}
}

func (s *Server) handlePeerProxy(w http.ResponseWriter, r *http.Request) {
	mode := s.ctl.HAStatus().Mode
	if mode == "" || mode == model.HAStandalone {
		fail(w, http.StatusNotFound, "Peer endpoints are not available in standalone mode")
		return
	}
	subPath := strings.TrimPrefix(r.URL.Path, "/api/v1/peer")
	cleanPath, okPath := validatePeerPath(subPath)
	if !okPath {
		fail(w, http.StatusNotFound, "route is not available on Peer")
		return
	}
	if reason := peerRouteForbidden(r.Method, cleanPath, r.URL.RawQuery); reason != "" {
		fail(w, http.StatusForbidden, reason)
		return
	}

	var body []byte
	if r.Body != nil {
		var err error
		body, err = io.ReadAll(http.MaxBytesReader(w, r.Body, peerBodyLimit))
		if err != nil {
			var tooBig *http.MaxBytesError
			if errors.As(err, &tooBig) {
				fail(w, http.StatusRequestEntityTooLarge, "request body too large")
			} else {
				fail(w, http.StatusBadRequest, "cannot read request body")
			}
			return
		}
	}

	extend(w, peerCallWaitTime)
	resp, err := s.ctl.CallPeer(r.Context(), model.PeerRequest{
		Method:      r.Method,
		Path:        cleanPath,
		Query:       r.URL.RawQuery,
		ContentType: r.Header.Get("Content-Type"),
		IfMatch:     r.Header.Get("If-Match"),
		Scope:       scopeString(who(r).scope),
		Body:        body,
	})
	if err != nil {
		s.writePeerCallError(w, err)
		return
	}
	if resp.ContentType != "" {
		w.Header().Set("Content-Type", resp.ContentType)
	}
	if resp.ETag != "" {
		w.Header().Set("ETag", resp.ETag)
	}
	status := resp.Status
	if status == 0 {
		status = http.StatusOK
	}
	w.WriteHeader(status)
	_, _ = w.Write(resp.Body)
}

func (s *Server) writePeerCallError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, model.ErrNotPaired):
		fail(w, http.StatusNotFound, "Peer endpoints are not available in standalone mode")
	case errors.Is(err, model.ErrPeerUnreachable):
		failPeerUnreachable(w, "Peer is unreachable")
	case errors.Is(err, model.ErrPeerBusy):
		fail(w, http.StatusTooManyRequests, "too many Peer calls in flight")
	case errors.Is(err, context.DeadlineExceeded):
		fail(w, http.StatusGatewayTimeout, "Peer call timed out")
	default:
		fail(w, http.StatusBadGateway, "Peer call failed")
	}
}

// HandlePeerCall executes an authenticated Peer request in-process against the
// allow-listed control API handlers. It never logs paths, queries, or bodies.
func (s *Server) HandlePeerCall(ctx context.Context, req model.PeerRequest) (model.PeerResponse, error) {
	if len(req.Body) > peerBodyLimit {
		return model.PeerResponse{
			Status:      http.StatusRequestEntityTooLarge,
			ContentType: "application/json",
			Body:        []byte(`{"error":"request body too large"}`),
		}, nil
	}
	cleanPath, okPath := validatePeerPath(req.Path)
	if !okPath {
		return model.PeerResponse{
			Status:      http.StatusNotFound,
			ContentType: "application/json",
			Body:        []byte(`{"error":"route is not allowed on Peer"}`),
		}, nil
	}
	if reason := peerRouteForbidden(req.Method, cleanPath, req.Query); reason != "" {
		return model.PeerResponse{
			Status:      http.StatusForbidden,
			ContentType: "application/json",
			Body:        []byte(`{"error":"` + reason + `"}`),
		}, nil
	}
	sc, okScope := parsePeerScope(req.Scope)
	if !okScope {
		return model.PeerResponse{
			Status:      http.StatusForbidden,
			ContentType: "application/json",
			Body:        []byte(`{"error":"invalid caller scope"}`),
		}, nil
	}

	target := "/api/v1" + cleanPath
	if req.Query != "" {
		target += "?" + req.Query
	}
	httpReq, err := http.NewRequestWithContext(ctx, req.Method, "http://localhost"+target, bytes.NewReader(req.Body))
	if err != nil {
		return model.PeerResponse{
			Status:      http.StatusBadRequest,
			ContentType: "application/json",
			Body:        []byte(`{"error":"invalid Peer request"}`),
		}, nil
	}
	if req.ContentType != "" {
		httpReq.Header.Set("Content-Type", req.ContentType)
	}
	if req.IfMatch != "" {
		httpReq.Header.Set("If-Match", req.IfMatch)
	}
	ctx = context.WithValue(httpReq.Context(), principalKey{}, principal{user: "peer", scope: sc})
	ctx = context.WithValue(ctx, peerCallKey{}, true)
	httpReq = httpReq.WithContext(ctx)

	rec := newPeerResponseWriter(peerBodyLimit)
	s.peerMux.ServeHTTP(rec, httpReq)
	if rec.overflow {
		return model.PeerResponse{}, errors.New("Peer response exceeds 8 MiB limit")
	}
	status := rec.status
	if status == 0 {
		status = http.StatusOK
	}
	return model.PeerResponse{
		Status:      status,
		ContentType: rec.header.Get("Content-Type"),
		ETag:        rec.header.Get("ETag"),
		Body:        rec.buf.Bytes(),
	}, nil
}

type peerResponseWriter struct {
	header   http.Header
	buf      bytes.Buffer
	status   int
	limit    int
	overflow bool
}

func newPeerResponseWriter(limit int) *peerResponseWriter {
	return &peerResponseWriter{header: make(http.Header), limit: limit}
}

func (w *peerResponseWriter) Header() http.Header { return w.header }

func (w *peerResponseWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
}

func (w *peerResponseWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	if w.buf.Len()+len(p) > w.limit {
		w.overflow = true
		return 0, errors.New("response too large")
	}
	return w.buf.Write(p)
}
