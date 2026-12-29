package ha

import (
	"context"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"blind-compass/internal/model"
	"blind-compass/internal/store"
)

const (
	callPath   = "/api/v1/ha/call"
	resultPath = "/api/v1/ha/result"
	authPath   = "/api/v1/ha/auth"
	applyPath  = "/api/v1/ha/apply"
	scimPath   = "/api/v1/ha/scim"

	peerBodyLimit       = 8 << 20
	peerFrameLimit      = 12 << 20
	authLimit           = 2 << 20
	scimLimit           = 2 << 20
	defaultCallDeadline = 75 * time.Second
	maxInFlightCalls    = 8
	eventFrameCall      = byte(1)
	eventFrameSCIM      = byte(2)
	maxEventLine        = 17 << 20
)

type callEnvelope struct {
	ID      string            `json:"id"`
	Request model.PeerRequest `json:"request"`
}

type callResultEnvelope struct {
	ID       string             `json:"id"`
	Response model.PeerResponse `json:"response"`
	Error    string             `json:"error,omitempty"`
	Busy     bool               `json:"busy,omitempty"`
}

type eventStream struct {
	calls  chan callEnvelope
	closed chan struct{}
}

func newCallID() string {
	var buf [16]byte
	_, _ = rand.Read(buf[:])
	return hex.EncodeToString(buf[:])
}

// CallPeer executes req on the Peer's control API through the HA channel.
func (m *Manager) CallPeer(ctx context.Context, req model.PeerRequest) (model.PeerResponse, error) {
	if len(req.Body) > peerBodyLimit {
		return model.PeerResponse{}, errors.New("Peer request body exceeds 8 MiB limit")
	}
	m.statusMu.RLock()
	mode := m.status.Mode
	w := m.activeW
	m.statusMu.RUnlock()
	if mode == "" || mode == model.HAStandalone {
		return model.PeerResponse{}, model.ErrNotPaired
	}
	if w == nil {
		return model.PeerResponse{}, model.ErrPeerUnreachable
	}
	if w.pri != nil {
		return w.pri.callSecondary(ctx, req)
	}
	if w.sec != nil {
		return w.sec.callPrimary(ctx, req)
	}
	return model.PeerResponse{}, model.ErrPeerUnreachable
}

type authForwardResponse struct {
	Status   int      `json:"status"`
	Revision int64    `json:"revision"`
	Changed  bool     `json:"changed"`
	Changes  []string `json:"changes,omitempty"`
	Error    string   `json:"error,omitempty"`
	Fields   []string `json:"fields,omitempty"`
}

// ForwardAuth forwards an authenticated account/password change from a
// Secondary to the Primary over the dedicated /api/v1/ha/auth endpoint.
func (m *Manager) ForwardAuth(ctx context.Context, update model.AuthUpdate) (model.ApplyResult, error) {
	m.statusMu.RLock()
	mode := m.status.Mode
	w := m.activeW
	m.statusMu.RUnlock()
	if mode != model.HASecondary {
		return model.ApplyResult{}, model.ErrNotPaired
	}
	if w == nil || w.sec == nil {
		return model.ApplyResult{}, model.ErrPeerUnreachable
	}
	return w.sec.forwardAuth(ctx, update)
}

// ForwardSharedApply forwards a merged shared-settings + auth.users config
// apply from a Secondary to the Primary so both commit in one atomic step.
func (m *Manager) ForwardSharedApply(ctx context.Context, req model.SharedApplyRequest) (model.ApplyResult, error) {
	if len(req.YAML) > peerBodyLimit {
		return model.ApplyResult{}, errors.New("config payload exceeds 8 MiB limit")
	}
	m.statusMu.RLock()
	mode := m.status.Mode
	w := m.activeW
	m.statusMu.RUnlock()
	if mode != model.HASecondary {
		return model.ApplyResult{}, model.ErrNotPaired
	}
	if w == nil || w.sec == nil {
		return model.ApplyResult{}, model.ErrPeerUnreachable
	}
	return w.sec.forwardSharedApply(ctx, req)
}

// ---- Primary side ----

func (p *primary) registerStream() *eventStream {
	es := &eventStream{
		calls:  make(chan callEnvelope, maxInFlightCalls),
		closed: make(chan struct{}),
	}
	p.streamMu.Lock()
	p.streams = append(p.streams, es)
	p.streamMu.Unlock()
	return es
}

func (p *primary) unregisterStream(es *eventStream) {
	close(es.closed)
	p.streamMu.Lock()
	for i, s := range p.streams {
		if s == es {
			p.streams = append(p.streams[:i], p.streams[i+1:]...)
			break
		}
	}
	p.streamMu.Unlock()
}

func (p *primary) pickStream() *eventStream {
	p.streamMu.Lock()
	defer p.streamMu.Unlock()
	if len(p.streams) == 0 {
		return nil
	}
	es := p.streams[p.nextStream%len(p.streams)]
	p.nextStream++
	return es
}

func (p *primary) callSecondary(parent context.Context, req model.PeerRequest) (model.PeerResponse, error) {
	select {
	case p.outSem <- struct{}{}:
		defer func() { <-p.outSem }()
	default:
		return model.PeerResponse{}, model.ErrPeerBusy
	}

	es := p.pickStream()
	if es == nil {
		return model.PeerResponse{}, model.ErrPeerUnreachable
	}

	ctx, cancel := context.WithTimeout(parent, p.m.callDeadline)
	defer cancel()

	id := newCallID()
	resCh := make(chan callResultEnvelope, 1)
	p.pendingMu.Lock()
	p.pending[id] = resCh
	p.pendingMu.Unlock()
	defer func() {
		p.pendingMu.Lock()
		delete(p.pending, id)
		p.pendingMu.Unlock()
	}()

	env := callEnvelope{ID: id, Request: req}
	select {
	case es.calls <- env:
	case <-es.closed:
		return model.PeerResponse{}, model.ErrPeerUnreachable
	case <-ctx.Done():
		return model.PeerResponse{}, ctx.Err()
	default:
		return model.PeerResponse{}, model.ErrPeerBusy
	}

	select {
	case res := <-resCh:
		if res.Busy {
			return model.PeerResponse{}, model.ErrPeerBusy
		}
		if res.Error != "" {
			return model.PeerResponse{}, errors.New(res.Error)
		}
		return res.Response, nil
	case <-es.closed:
		select {
		case res := <-resCh:
			if res.Busy {
				return model.PeerResponse{}, model.ErrPeerBusy
			}
			if res.Error != "" {
				return model.PeerResponse{}, errors.New(res.Error)
			}
			return res.Response, nil
		default:
			return model.PeerResponse{}, model.ErrPeerUnreachable
		}
	case <-ctx.Done():
		return model.PeerResponse{}, ctx.Err()
	}
}

func (p *primary) serveCall(w http.ResponseWriter, r *http.Request, reqAEAD, respAEAD cipher.AEAD) {
	select {
	case p.inSem <- struct{}{}:
		defer func() { <-p.inSem }()
	default:
		http.Error(w, "too many Peer calls in flight", http.StatusTooManyRequests)
		return
	}

	plain, err := openSealed(r.Body, peerFrameLimit, reqAEAD, requestAAD(callPath))
	if err != nil {
		http.Error(w, "invalid HA call", http.StatusBadRequest)
		return
	}
	var req model.PeerRequest
	if err := json.Unmarshal(plain, &req); err != nil {
		http.Error(w, "invalid HA call", http.StatusBadRequest)
		return
	}
	if len(req.Body) > peerBodyLimit {
		http.Error(w, "Peer request body too large", http.StatusRequestEntityTooLarge)
		return
	}
	if p.m.opts.HandleCall == nil {
		http.Error(w, "Peer calls are not configured", http.StatusServiceUnavailable)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), p.m.callDeadline)
	defer cancel()
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(p.m.callDeadline + 5*time.Second))

	resp, err := p.m.opts.HandleCall(ctx, req)
	if err != nil {
		http.Error(w, "Peer call failed", http.StatusBadGateway)
		return
	}
	if len(resp.Body) > peerBodyLimit {
		http.Error(w, "Peer response body too large", http.StatusBadGateway)
		return
	}
	data, err := json.Marshal(resp)
	if err != nil {
		http.Error(w, "Peer call failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = w.Write(respAEAD.Seal(nil, nil, data, responseAAD(callPath, 0)))
}

func (p *primary) serveResult(w http.ResponseWriter, r *http.Request, reqAEAD, respAEAD cipher.AEAD) {
	plain, err := openSealed(r.Body, peerFrameLimit, reqAEAD, requestAAD(resultPath))
	if err != nil {
		http.Error(w, "invalid HA result", http.StatusBadRequest)
		return
	}
	var env callResultEnvelope
	if err := json.Unmarshal(plain, &env); err != nil || env.ID == "" {
		http.Error(w, "invalid HA result", http.StatusBadRequest)
		return
	}
	p.pendingMu.Lock()
	ch := p.pending[env.ID]
	p.pendingMu.Unlock()
	if ch != nil {
		select {
		case ch <- env:
		default:
		}
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(requestLimit))
	_, _ = w.Write(respAEAD.Seal(nil, nil, []byte("{}"), responseAAD(resultPath, 0)))
}

func (p *primary) serveAuth(w http.ResponseWriter, r *http.Request, reqAEAD, respAEAD cipher.AEAD) {
	ctx, cancel := context.WithTimeout(r.Context(), requestLimit)
	defer cancel()
	plain, err := openSealed(r.Body, authLimit, reqAEAD, requestAAD(authPath))
	if err != nil {
		http.Error(w, "invalid HA auth request", http.StatusBadRequest)
		return
	}
	defer clear(plain)
	var req model.AuthUpdate
	if err := json.Unmarshal(plain, &req); err != nil {
		http.Error(w, "invalid HA auth request", http.StatusBadRequest)
		return
	}
	defer p.store.LockAuthWrite()()
	cfg, rev, err := p.store.Load(ctx)
	if err != nil {
		http.Error(w, "HA config unavailable", http.StatusServiceUnavailable)
		return
	}
	var reply authForwardResponse
	if req.ExpectedRevision > 0 && rev != req.ExpectedRevision {
		reply = authForwardResponse{Status: http.StatusConflict, Error: model.ErrRevisionConflict.Error()}
	} else {
		next := cfg.Clone()
		switch {
		case req.Username != "":
			i := slices.IndexFunc(next.Auth.Users, func(u model.UserConfig) bool { return u.Username == req.Username })
			if i < 0 {
				reply = authForwardResponse{Status: http.StatusNotFound, Error: "no such user"}
			} else {
				next.Auth.Users[i].PasswordHash = model.Secret(req.PasswordHash)
			}
		case req.Users == nil && req.Realms == nil && req.LocalDisabled == nil:
			reply = authForwardResponse{Status: http.StatusBadRequest, Error: "empty auth update"}
		}
		if req.Users != nil {
			next.Auth.Users = make([]model.UserConfig, 0, len(req.Users))
			for _, u := range req.Users {
				next.Auth.Users = append(next.Auth.Users, model.UserConfig{
					Username: u.Username, PasswordHash: model.Secret(u.PasswordHash),
				})
			}
		}
		if req.Realms != nil {
			next.Auth.Realms = *req.Realms
			for i := range next.Auth.Realms {
				realm := &next.Auth.Realms[i]
				if secrets, found := req.RealmSecrets[realm.ID]; found {
					realm.ClientSecret = model.Secret(secrets.ClientSecret)
					realm.SCIMToken = model.Secret(secrets.SCIMToken)
				}
			}
		}
		if req.LocalDisabled != nil {
			next.Auth.LocalDisabled = *req.LocalDisabled
		}
		if reply.Status == 0 {
			reply = p.applyAuthChecked(ctx, cfg, next, rev, "admin", req.AuthKind, req.AuthRealm, false)
		}
	}
	data, err := json.Marshal(reply)
	if err != nil {
		http.Error(w, "HA auth error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(requestLimit))
	_, _ = w.Write(respAEAD.Seal(nil, nil, data, responseAAD(authPath, 0)))
}

func (p *primary) serveApply(w http.ResponseWriter, r *http.Request, reqAEAD, respAEAD cipher.AEAD) {
	ctx, cancel := context.WithTimeout(r.Context(), p.m.callDeadline)
	defer cancel()
	plain, err := openSealed(r.Body, peerFrameLimit, reqAEAD, requestAAD(applyPath))
	if err != nil {
		http.Error(w, "invalid HA apply request", http.StatusBadRequest)
		return
	}
	defer clear(plain)
	var req model.SharedApplyRequest
	if err := json.Unmarshal(plain, &req); err != nil {
		http.Error(w, "invalid HA apply request", http.StatusBadRequest)
		return
	}
	defer clear(req.YAML)
	if len(req.YAML) > peerBodyLimit {
		http.Error(w, "HA apply payload too large", http.StatusRequestEntityTooLarge)
		return
	}
	next, err := store.ParseYAML(req.YAML)
	if err != nil {
		reply := authForwardResponse{Status: http.StatusBadRequest, Error: "invalid config YAML"}
		data, _ := json.Marshal(reply)
		w.Header().Set("Content-Type", "application/octet-stream")
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(requestLimit))
		_, _ = w.Write(respAEAD.Seal(nil, nil, data, responseAAD(applyPath, 0)))
		return
	}
	defer p.store.LockAuthWrite()()
	cfg, rev, err := p.store.Load(ctx)
	if err != nil {
		http.Error(w, "HA config unavailable", http.StatusServiceUnavailable)
		return
	}
	var reply authForwardResponse
	if req.ExpectedRevision > 0 && rev != req.ExpectedRevision {
		reply = authForwardResponse{Status: http.StatusConflict, Error: model.ErrRevisionConflict.Error()}
	} else {
		// Defense-in-depth: never let a Secondary alter Primary's per-Node sections.
		next.Listeners = cfg.Listeners
		next.Telemetry = cfg.Telemetry
		next.TLS = cfg.TLS
		next.HA = cfg.HA
		if req.AuthPresent {
			next.Auth.Presence = model.AuthPresence{LocalDisabled: true, Users: true, Realms: true}
		}
		next.Auth.PreserveOmitted(cfg.Auth)
		reply = p.applyAuthChecked(ctx, cfg, next, rev, req.Scope, req.AuthKind, req.AuthRealm, req.DryRun)
	}
	data, err := json.Marshal(reply)
	if err != nil {
		http.Error(w, "HA apply error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(requestLimit))
	_, _ = w.Write(respAEAD.Seal(nil, nil, data, responseAAD(applyPath, 0)))
}

func (p *primary) applyAuthChecked(ctx context.Context, cfg, next *model.Config, rev int64, scope, kind, realm string, dryRun bool) authForwardResponse {
	dry, err := p.store.Apply(ctx, next, model.ApplyOptions{ExpectedRevision: rev, DryRun: true})
	if err != nil {
		return authApplyReply(dry, err)
	}
	if scope != "admin" && slices.Contains(dry.Changes, "dnssec: updated") {
		return authForwardResponse{Status: http.StatusForbidden, Error: "changing DNSSEC settings needs admin scope"}
	}
	if slices.ContainsFunc(dry.Changes, model.IsAuthChange) {
		if scope != "admin" {
			return authForwardResponse{Status: http.StatusForbidden, Error: "changing authentication needs admin scope"}
		}
		normalized := store.Normalize(next)
		if err := model.CheckAuthAdmission(cfg.Auth, normalized.Auth, kind, realm, true, p.m.PairPeer(), p.store.HasSCIMAccess); err != nil {
			return authForwardResponse{Status: http.StatusForbidden, Error: err.Error()}
		}
	}
	if dryRun || !dry.Changed {
		return authApplyReply(dry, nil)
	}
	res, err := p.store.Apply(ctx, next, model.ApplyOptions{ExpectedRevision: rev})
	return authApplyReply(res, err)
}

func authApplyReply(res model.ApplyResult, err error) authForwardResponse {
	switch {
	case err == nil:
		return authForwardResponse{Status: http.StatusOK, Revision: res.Revision, Changed: res.Changed, Changes: res.Changes}
	case errors.Is(err, model.ErrRevisionConflict):
		return authForwardResponse{Status: http.StatusConflict, Error: model.ErrRevisionConflict.Error()}
	default:
		if joined, ok := err.(interface{ Unwrap() []error }); ok {
			var fields []string
			for _, e := range joined.Unwrap() {
				fields = append(fields, e.Error())
			}
			return authForwardResponse{Status: http.StatusUnprocessableEntity, Error: "validation failed", Fields: fields}
		}
		return authForwardResponse{Status: http.StatusInternalServerError, Error: "configuration store error"}
	}
}

// ---- Secondary side ----

func (s *secondary) callPrimary(parent context.Context, req model.PeerRequest) (model.PeerResponse, error) {
	s.handlers.RLock()
	defer s.handlers.RUnlock()
	if s.ctx.Err() != nil {
		return model.PeerResponse{}, model.ErrPeerUnreachable
	}
	select {
	case s.outSem <- struct{}{}:
		defer func() { <-s.outSem }()
	default:
		return model.PeerResponse{}, model.ErrPeerBusy
	}

	ctx, cancel := context.WithTimeout(parent, s.m.callDeadline)
	defer cancel()
	stopCancel := context.AfterFunc(s.ctx, cancel)
	defer stopCancel()

	plain, err := json.Marshal(req)
	if err != nil {
		return model.PeerResponse{}, err
	}
	data, status, err := s.postSealedWithStatus(s.callClient, ctx, callPath, plain, peerFrameLimit)
	if err != nil {
		if ctx.Err() != nil && parent.Err() != nil {
			return model.PeerResponse{}, parent.Err()
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return model.PeerResponse{}, context.DeadlineExceeded
		}
		return model.PeerResponse{}, model.ErrPeerUnreachable
	}
	if status == http.StatusTooManyRequests {
		return model.PeerResponse{}, model.ErrPeerBusy
	}
	if status != http.StatusOK {
		return model.PeerResponse{}, fmt.Errorf("Peer call failed (HTTP %d)", status)
	}
	var resp model.PeerResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return model.PeerResponse{}, errors.New("invalid Peer response")
	}
	return resp, nil
}

func (s *secondary) forwardAuth(parent context.Context, update model.AuthUpdate) (model.ApplyResult, error) {
	s.handlers.RLock()
	defer s.handlers.RUnlock()
	if s.ctx.Err() != nil {
		return model.ApplyResult{}, model.ErrPeerUnreachable
	}
	ctx, cancel := context.WithTimeout(parent, requestLimit)
	defer cancel()
	stopCancel := context.AfterFunc(s.ctx, cancel)
	defer stopCancel()

	plain, err := json.Marshal(update)
	if err != nil {
		return model.ApplyResult{}, err
	}
	defer clear(plain)

	data, status, err := s.postSealedWithStatus(s.client, ctx, authPath, plain, authLimit)
	if err != nil {
		if ctx.Err() != nil && parent.Err() != nil {
			return model.ApplyResult{}, parent.Err()
		}
		return model.ApplyResult{}, model.ErrPeerUnreachable
	}
	if status != http.StatusOK {
		return model.ApplyResult{}, fmt.Errorf("HA auth forward failed (HTTP %d)", status)
	}
	var resp authForwardResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return model.ApplyResult{}, errors.New("invalid HA auth response")
	}
	switch resp.Status {
	case http.StatusOK:
		return model.ApplyResult{Revision: resp.Revision, Changed: resp.Changed, Changes: resp.Changes}, nil
	case http.StatusConflict:
		return model.ApplyResult{}, model.ErrRevisionConflict
	case http.StatusForbidden:
		return model.ApplyResult{}, fmt.Errorf("%w: %s", model.ErrAuthAdmission, strings.TrimPrefix(resp.Error, model.ErrAuthAdmission.Error()+": "))
	case http.StatusUnprocessableEntity:
		var errs []error
		for _, f := range resp.Fields {
			errs = append(errs, errors.New(f))
		}
		if len(errs) == 0 {
			errs = append(errs, errors.New("auth.users: validation failed"))
		}
		return model.ApplyResult{}, errors.Join(errs...)
	default:
		if resp.Error != "" {
			return model.ApplyResult{}, errors.New(resp.Error)
		}
		return model.ApplyResult{}, fmt.Errorf("Primary rejected auth update (HTTP %d)", resp.Status)
	}
}

func (s *secondary) forwardSharedApply(parent context.Context, req model.SharedApplyRequest) (model.ApplyResult, error) {
	s.handlers.RLock()
	defer s.handlers.RUnlock()
	if s.ctx.Err() != nil {
		return model.ApplyResult{}, model.ErrPeerUnreachable
	}
	ctx, cancel := context.WithTimeout(parent, s.m.callDeadline)
	defer cancel()
	stopCancel := context.AfterFunc(s.ctx, cancel)
	defer stopCancel()

	plain, err := json.Marshal(req)
	if err != nil {
		return model.ApplyResult{}, err
	}
	defer clear(plain)

	data, status, err := s.postSealedWithStatus(s.callClient, ctx, applyPath, plain, peerFrameLimit)
	if err != nil {
		if ctx.Err() != nil && parent.Err() != nil {
			return model.ApplyResult{}, parent.Err()
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return model.ApplyResult{}, context.DeadlineExceeded
		}
		return model.ApplyResult{}, model.ErrPeerUnreachable
	}
	if status != http.StatusOK {
		return model.ApplyResult{}, fmt.Errorf("HA shared apply failed (HTTP %d)", status)
	}
	var resp authForwardResponse
	if err := json.Unmarshal(data, &resp); err != nil {
		return model.ApplyResult{}, errors.New("invalid HA apply response")
	}
	switch resp.Status {
	case http.StatusOK:
		return model.ApplyResult{Revision: resp.Revision, Changed: resp.Changed, Changes: resp.Changes}, nil
	case http.StatusConflict:
		return model.ApplyResult{}, model.ErrRevisionConflict
	case http.StatusForbidden:
		return model.ApplyResult{}, fmt.Errorf("%w: %s", model.ErrAuthAdmission, strings.TrimPrefix(resp.Error, model.ErrAuthAdmission.Error()+": "))
	case http.StatusUnprocessableEntity:
		var errs []error
		for _, f := range resp.Fields {
			errs = append(errs, errors.New(f))
		}
		if len(errs) == 0 {
			errs = append(errs, errors.New("config: validation failed"))
		}
		return model.ApplyResult{}, errors.Join(errs...)
	default:
		if resp.Error != "" {
			return model.ApplyResult{}, errors.New(resp.Error)
		}
		return model.ApplyResult{}, fmt.Errorf("Primary rejected config apply (HTTP %d)", resp.Status)
	}
}

func (s *secondary) handleIncomingCall(parent context.Context, env callEnvelope) {
	select {
	case s.inSem <- struct{}{}:
		s.callWG.Add(1)
		go func() {
			defer s.callWG.Done()
			defer func() { <-s.inSem }()
			s.runAndReplyCall(parent, env)
		}()
	default:
		s.callWG.Add(1)
		go func() {
			defer s.callWG.Done()
			s.sendCallResult(parent, callResultEnvelope{
				ID:    env.ID,
				Busy:  true,
				Error: model.ErrPeerBusy.Error(),
			})
		}()
	}
}

func (s *secondary) runAndReplyCall(parent context.Context, env callEnvelope) {
	var out callResultEnvelope
	out.ID = env.ID
	if s.m.opts.HandleCall == nil {
		out.Error = "Peer calls are not configured"
	} else if len(env.Request.Body) > peerBodyLimit {
		out.Error = "Peer request body exceeds 8 MiB limit"
	} else {
		ctx, cancel := context.WithTimeout(parent, s.m.callDeadline)
		resp, err := s.m.opts.HandleCall(ctx, env.Request)
		cancel()
		if err != nil {
			out.Error = err.Error()
		} else if len(resp.Body) > peerBodyLimit {
			out.Error = "Peer response body exceeds 8 MiB limit"
		} else {
			out.Response = resp
		}
	}
	s.sendCallResult(parent, out)
}

func (s *secondary) sendCallResult(parent context.Context, env callResultEnvelope) {
	s.handlers.RLock()
	defer s.handlers.RUnlock()
	if s.ctx.Err() != nil {
		return
	}
	ctx, cancel := context.WithTimeout(parent, max(requestLimit, 15*time.Second))
	defer cancel()
	plain, err := json.Marshal(env)
	if err != nil {
		return
	}
	_, _, _ = s.postSealedWithStatus(s.callClient, ctx, resultPath, plain, statusLimit)
}

// ForwardSCIM forwards directory operations and verified logout events to the Primary.
func (m *Manager) ForwardSCIM(ctx context.Context, req model.SCIMRequest) (model.SCIMResponse, error) {
	m.statusMu.RLock()
	mode, w := m.status.Mode, m.activeW
	synced := m.status.PrimaryRevision > 0
	m.statusMu.RUnlock()
	if mode != model.HASecondary {
		return model.SCIMResponse{}, model.ErrNotPaired
	}
	var res model.SCIMResponse
	err := model.ErrPeerUnreachable
	// The local revision is only comparable to the Primary's after the first sync.
	if synced && w != nil && w.sec != nil {
		res, err = w.sec.forwardSCIM(ctx, req)
	}
	if req.LogoutToken != "" && (err != nil || res.Status >= 500) {
		m.outboxMu.Lock()
		items := m.logoutOutbox
		now := m.now()
		items = slices.DeleteFunc(items, func(v model.SCIMRequest) bool {
			return !v.RevokedAt.Add(model.OIDCRevocationTTL).After(now)
		})
		if !slices.ContainsFunc(items, func(v model.SCIMRequest) bool {
			return v.Realm == req.Realm && v.LogoutID == req.LogoutID
		}) {
			if len(items) == model.SCIMOutboxLimit {
				items = slices.Delete(items, 0, 1)
			}
			items = append(items, req)
		}
		m.logoutOutbox = items
		m.outboxMu.Unlock()
	}
	return res, err
}

func (s *secondary) flushLogoutOutbox(ctx context.Context) {
	s.m.outboxMu.Lock()
	items := slices.Clone(s.m.logoutOutbox)
	s.m.outboxMu.Unlock()
	for _, req := range items {
		if req.RevokedAt.Add(model.OIDCRevocationTTL).After(s.m.now()) {
			res, err := s.forwardSCIM(ctx, req)
			if err != nil || res.Status >= 500 {
				return
			}
		}
		s.m.outboxMu.Lock()
		s.m.logoutOutbox = slices.DeleteFunc(s.m.logoutOutbox, func(v model.SCIMRequest) bool {
			return v.Realm == req.Realm && v.LogoutID == req.LogoutID && v.RevokedAt.Equal(req.RevokedAt)
		})
		s.m.outboxMu.Unlock()
	}
}

func (s *secondary) forwardSCIM(parent context.Context, req model.SCIMRequest) (model.SCIMResponse, error) {
	s.handlers.RLock()
	defer s.handlers.RUnlock()
	if s.ctx.Err() != nil {
		return model.SCIMResponse{}, model.ErrPeerUnreachable
	}
	select {
	case s.outSem <- struct{}{}:
		defer func() { <-s.outSem }()
	default:
		return model.SCIMResponse{}, model.ErrPeerBusy
	}
	ctx, cancel := context.WithTimeout(parent, requestLimit)
	defer cancel()
	stopCancel := context.AfterFunc(s.ctx, cancel)
	defer stopCancel()
	plain, err := json.Marshal(req)
	if err != nil {
		return model.SCIMResponse{}, err
	}
	defer clear(plain)
	data, status, err := s.postSealedWithStatus(s.callClient, ctx, scimPath, plain, peerFrameLimit)
	if err != nil || status != http.StatusOK {
		return model.SCIMResponse{}, model.ErrPeerUnreachable
	}
	var res model.SCIMResponse
	if json.Unmarshal(data, &res) != nil {
		return model.SCIMResponse{}, errors.New("invalid HA directory response")
	}
	if res.Revision > s.m.opts.Store.SCIMRevision() {
		s.triggerStatus()
	}
	return res, nil
}

func (p *primary) serveSCIM(w http.ResponseWriter, r *http.Request, reqAEAD, respAEAD cipher.AEAD) {
	ctx, cancel := context.WithTimeout(r.Context(), requestLimit)
	defer cancel()
	plain, err := openSealed(r.Body, scimLimit, reqAEAD, requestAAD(scimPath))
	if err != nil {
		http.Error(w, "invalid HA directory request", http.StatusBadRequest)
		return
	}
	defer clear(plain)
	var req model.SCIMRequest
	if err := json.Unmarshal(plain, &req); err != nil {
		http.Error(w, "invalid HA directory request", http.StatusBadRequest)
		return
	}
	if p.m.opts.HandleSCIM == nil {
		http.Error(w, "HA directory unavailable", http.StatusServiceUnavailable)
		return
	}
	res, err := p.m.opts.HandleSCIM(ctx, req)
	if err != nil {
		http.Error(w, "HA directory unavailable", http.StatusServiceUnavailable)
		return
	}
	data, err := json.Marshal(res)
	if err != nil || len(data)+respAEAD.Overhead() > peerFrameLimit {
		http.Error(w, "HA directory response unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(requestLimit))
	_, _ = w.Write(respAEAD.Seal(nil, nil, data, responseAAD(scimPath, 0)))
}
