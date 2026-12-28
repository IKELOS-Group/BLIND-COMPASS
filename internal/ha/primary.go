package ha

import (
	"context"
	"crypto/cipher"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"sync"
	"time"

	"blind-compass/internal/model"
)

const (
	heartbeat     = 10 * time.Second
	requestLimit  = 5 * time.Second
	snapshotLimit = 32 << 20
)

type primary struct {
	m *Manager
	authenticator
	handlers sync.RWMutex

	streamMu   sync.Mutex
	streams    []*eventStream
	nextStream int

	pendingMu sync.Mutex
	pending   map[string]chan callResultEnvelope

	outSem chan struct{}
	inSem  chan struct{}
}

func (m *Manager) primary(ctx context.Context, w *worker, cfg model.HAConfig, token []byte) (func(), error) {
	setup, cancel := context.WithTimeout(ctx, requestLimit)
	defer cancel()
	tlsConfig, caPEM, err := m.serverTLS(setup, cfg)
	if err != nil {
		return nil, err
	}
	stored, err := m.opts.Store.KVList(setup, replayBucket)
	if err != nil {
		return nil, fmt.Errorf("load HA replay state: %w", err)
	}
	nonces, err := replayNonces(stored)
	if err != nil {
		return nil, err
	}
	listener, err := (&net.ListenConfig{}).Listen(setup, "tcp", cfg.ListenAddress)
	if err != nil {
		return nil, fmt.Errorf("listen for HA: %w", err)
	}
	w.addr, w.caPEM = listener.Addr(), caPEM

	p := &primary{
		m: m,
		authenticator: authenticator{
			protocol: newProtocol(token), store: m.opts.Store, nonces: nonces, failures: make(map[string]int),
		},
		pending: make(map[string]chan callResultEnvelope),
		outSem:  make(chan struct{}, maxInFlightCalls),
		inSem:   make(chan struct{}, maxInFlightCalls),
	}
	w.pri = p
	serveCtx, cancelServe := context.WithCancel(ctx)
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	server := &http.Server{
		Handler: p, TLSConfig: tlsConfig, Protocols: protocols,
		ReadHeaderTimeout: requestLimit, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8 << 10,
		BaseContext: func(net.Listener) context.Context { return serveCtx },
		ErrorLog:    log.New(io.Discard, "", 0),
	}
	return func() {
		stopped := make(chan struct{})
		stop := context.AfterFunc(ctx, func() {
			_ = server.Close()
			close(stopped)
		})
		err := server.ServeTLS(listener, "", "")
		cancelServe()
		if !stop() {
			<-stopped
		}
		_ = server.Close()

		// All handlers which could have used the token finish before it is erased.
		p.handlers.Lock()
		clear(p.requestKey)
		p.handlers.Unlock()
		if !errors.Is(err, http.ErrServerClosed) {
			m.updateStatus(func(s *model.HAStatus) { s.LastError = "HA HTTPS listener stopped" })
			if m.opts.Logger != nil {
				m.opts.Logger.Error("HA HTTPS listener stopped")
			}
		}
	}, nil
}

func (p *primary) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	p.handlers.RLock()
	defer p.handlers.RUnlock()
	if r.Context().Err() != nil || r.TLS == nil {
		return
	}
	path := r.URL.EscapedPath()
	switch path {
	case snapshotPath, eventsPath:
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
	case statusPath, callPath, resultPath, authPath, applyPath, scimPath:
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
	default:
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	reqAEAD, respAEAD, code := p.authenticate(r)
	if code != http.StatusOK {
		if code == http.StatusTooManyRequests {
			w.Header().Set("Retry-After", "1")
		}
		http.Error(w, http.StatusText(code), code)
		return
	}
	switch path {
	case snapshotPath:
		p.serveSnapshot(w, r, respAEAD)
	case eventsPath:
		p.serveEvents(w, r, respAEAD)
	case statusPath:
		p.serveStatus(w, r, reqAEAD, respAEAD)
	case callPath:
		p.serveCall(w, r, reqAEAD, respAEAD)
	case resultPath:
		p.serveResult(w, r, reqAEAD, respAEAD)
	case authPath:
		p.serveAuth(w, r, reqAEAD, respAEAD)
	case applyPath:
		p.serveApply(w, r, reqAEAD, respAEAD)
	case scimPath:
		p.serveSCIM(w, r, reqAEAD, respAEAD)
	}
}

func (p *primary) serveStatus(w http.ResponseWriter, r *http.Request, reqAEAD, respAEAD cipher.AEAD) {
	ctx, cancel := context.WithTimeout(r.Context(), requestLimit)
	defer cancel()
	plain, err := openSealed(r.Body, statusLimit, reqAEAD, requestAAD(statusPath))
	if err != nil {
		http.Error(w, "invalid HA status", http.StatusBadRequest)
		return
	}
	var peerSummary model.NodeSummary
	if err := json.Unmarshal(plain, &peerSummary); err != nil {
		http.Error(w, "invalid HA status", http.StatusBadRequest)
		return
	}
	p.m.recordPeerSummary(r.RemoteAddr, peerSummary)

	self := p.m.localSummary(ctx)
	data, err := json.Marshal(self)
	if err != nil {
		http.Error(w, "HA status unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(requestLimit))
	_, _ = w.Write(respAEAD.Seal(nil, nil, data, responseAAD(statusPath, 0)))
}

func (p *primary) serveSnapshot(w http.ResponseWriter, r *http.Request, aead cipher.AEAD) {
	ctx, cancel := context.WithTimeout(r.Context(), requestLimit)
	defer cancel()
	frame, err := makeSnapshot(ctx, p.store, p.m.opts.Vault, p.token, p.m.opts.ZonesDir)
	var data []byte
	if err == nil {
		data, err = json.Marshal(frame)
		if err == nil && len(data)+aead.Overhead() > snapshotLimit {
			err = errors.New("snapshot exceeds the HA size limit")
		}
	}
	p.m.updateStatus(func(s *model.HAStatus) {
		s.LastError = ""
		if err != nil {
			s.LastError = err.Error()
		}
	})
	if err != nil {
		data, _ = json.Marshal(snapshot{Error: err.Error()})
	}
	defer clear(data)
	w.Header().Set("Content-Type", "application/octet-stream")
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(requestLimit))
	_, _ = w.Write(aead.Seal(nil, nil, data, responseAAD(snapshotPath, 0)))
}

func (p *primary) serveEvents(w http.ResponseWriter, r *http.Request, aead cipher.AEAD) {
	changes, stop := p.store.Watch()
	defer stop()
	scimChanges, stopSCIM := p.store.WatchSCIM()
	defer stopSCIM()
	ctx, cancel := context.WithTimeout(r.Context(), requestLimit)
	_, revision, err := p.store.Load(ctx)
	cancel()
	if err != nil {
		http.Error(w, "HA config unavailable", http.StatusServiceUnavailable)
		return
	}
	peer := &model.HAPeer{Address: r.RemoteAddr}
	p.m.statusMu.Lock()
	if p.m.peer != nil {
		peer.Revision, peer.LastSeen = p.m.peer.summary.PrimaryRevision, p.m.peer.lastSeen
	}
	p.m.peers[peer] = struct{}{}
	p.m.statusMu.Unlock()
	defer func() {
		p.m.statusMu.Lock()
		delete(p.m.peers, peer)
		p.m.statusMu.Unlock()
	}()

	es := p.registerStream()
	defer p.unregisterStream(es)

	w.Header().Set("Content-Type", "text/event-stream")
	ctrl := http.NewResponseController(w)
	ticker := time.NewTicker(heartbeat)
	defer ticker.Stop()
	var sequence uint64
	sendFrame := func(data []byte, deadline time.Duration) bool {
		sealed := aead.Seal(nil, nil, data, responseAAD(eventsPath, sequence))
		if ctrl.SetWriteDeadline(time.Now().Add(deadline)) != nil {
			return false
		}
		if _, err := io.WriteString(w, "data: "+encoding.EncodeToString(sealed)+"\n\n"); err != nil || ctrl.Flush() != nil {
			return false
		}
		sequence++
		return true
	}

	if !sendFrame(binary.BigEndian.AppendUint64(nil, uint64(revision)), requestLimit) {
		return
	}
	for {
		select {
		case <-r.Context().Done():
			return
		case next, ok := <-changes:
			if !ok {
				return
			}
			revision = max(revision, next)
			if !sendFrame(binary.BigEndian.AppendUint64(nil, uint64(revision)), requestLimit) {
				return
			}
		case next, ok := <-scimChanges:
			if !ok {
				return
			}
			peer := p.m.PairPeer()
			if r.Header.Get("X-BC-HA-Auth") == "1" && peer != nil && peer.Reachable && peer.Summary.AuthVersion >= model.AuthVersion {
				if !sendFrame(binary.BigEndian.AppendUint64([]byte{eventFrameSCIM}, uint64(next)), requestLimit) {
					return
				}
			}
		case env := <-es.calls:
			raw, err := json.Marshal(env)
			if err != nil {
				continue
			}
			frame := make([]byte, 1+len(raw))
			frame[0] = eventFrameCall
			copy(frame[1:], raw)
			if !sendFrame(frame, max(requestLimit, 15*time.Second)) {
				return
			}
		case <-ticker.C:
			if !sendFrame(binary.BigEndian.AppendUint64(nil, uint64(revision)), requestLimit) {
				return
			}
		}
	}
}
