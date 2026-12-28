package ha

import (
	"bufio"
	"context"
	"crypto/cipher"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"blind-compass/internal/model"
)

func primaryURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err == nil && u.Scheme == "https" && u.User == nil && (u.Path == "" || u.EscapedPath() == "/") &&
		!u.ForceQuery && u.RawQuery == "" && u.Fragment == "" && !strings.HasSuffix(u.Host, ":") {
		if _, err := netip.ParseAddr(u.Hostname()); err == nil {
			if u.Port() == "" {
				return u, nil
			}
			if port, err := strconv.ParseUint(u.Port(), 10, 16); err == nil && port != 0 {
				return u, nil
			}
		}
	}
	return nil, errors.New("HA primary_url must be an HTTPS origin with an IP literal")
}

type secondary struct {
	m *Manager
	protocol
	ctx        context.Context
	base       *url.URL
	client     *http.Client
	callClient *http.Client
	statusNow  chan struct{}
	outSem     chan struct{}
	inSem      chan struct{}
	handlers   sync.RWMutex
	resyncMu   sync.Mutex
	callWG     sync.WaitGroup
}

func (m *Manager) secondary(ctx context.Context, w *worker, cfg model.HAConfig, token []byte) (func(), error) {
	base, err := primaryURL(cfg.PrimaryURL)
	if err != nil {
		return nil, err
	}
	tlsConfig, err := clientTLS(cfg)
	if err != nil {
		return nil, err
	}
	port := base.Port()
	if port == "" {
		port = "443"
	}
	target := net.JoinHostPort(base.Hostname(), port)
	dialer := &net.Dialer{Timeout: requestLimit}
	dialCtx := func(ctx context.Context, network, address string) (net.Conn, error) {
		if address != target {
			return nil, errors.New("unexpected HA dial address")
		}
		// HA is the IP-only management link. The URL and socket target
		// are checked independently of the name used to verify TLS.
		return dialer.DialContext(ctx, network, target)
	}
	transport := &http.Transport{
		TLSClientConfig: tlsConfig, TLSHandshakeTimeout: requestLimit,
		ResponseHeaderTimeout: requestLimit, IdleConnTimeout: 30 * time.Second,
		DialContext:        dialCtx,
		DisableCompression: true,
	}
	callTransport := &http.Transport{
		TLSClientConfig: tlsConfig.Clone(), TLSHandshakeTimeout: requestLimit,
		ResponseHeaderTimeout: m.callDeadline + 5*time.Second, IdleConnTimeout: 30 * time.Second,
		DialContext:        dialCtx,
		DisableCompression: true,
	}
	noRedirect := func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	s := &secondary{
		m: m, protocol: newProtocol(token), ctx: ctx, base: base,
		client:     &http.Client{Transport: transport, CheckRedirect: noRedirect},
		callClient: &http.Client{Transport: callTransport, CheckRedirect: noRedirect},
		statusNow:  make(chan struct{}, 1),
		outSem:     make(chan struct{}, maxInFlightCalls),
		inSem:      make(chan struct{}, maxInFlightCalls),
	}
	w.sec = s
	return func() {
		defer func() {
			s.callWG.Wait()
			transport.CloseIdleConnections()
			callTransport.CloseIdleConnections()
			s.handlers.Lock()
			clear(s.requestKey)
			s.handlers.Unlock()
		}()
		var wg sync.WaitGroup
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.statusLoop(ctx)
		}()
		s.run(ctx)
		wg.Wait()
	}, nil
}

func (s *secondary) run(ctx context.Context) {
	const minBackoff = 100 * time.Millisecond
	delay := minBackoff
	for ctx.Err() == nil {
		synced, err := s.follow(ctx)
		if ctx.Err() != nil {
			return
		}
		s.m.syncError(err)
		if synced {
			delay = minBackoff
		}
		retry := time.NewTimer(delay + rand.N(delay))
		select {
		case <-ctx.Done():
			retry.Stop()
			return
		case <-retry.C:
			delay = min(2*delay, 5*time.Second)
		}
	}
}

func (s *secondary) get(ctx context.Context, path, contentType string) (*http.Response, cipher.AEAD, error) {
	u := *s.base
	u.Path = path
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, nil, err
	}
	if path == eventsPath {
		r.Header.Set("X-BC-HA-Auth", "1")
	}
	aead := s.sign(r)
	resp, err := s.client.Do(r)
	if err != nil {
		return nil, nil, err
	}
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != contentType {
		resp.Body.Close()
		return nil, nil, fmt.Errorf("unexpected HA %s response (HTTP %d)", path, resp.StatusCode)
	}
	return resp, aead, nil
}

func (s *secondary) postSealed(ctx context.Context, path string, plain []byte, maxResp int64) ([]byte, error) {
	data, status, err := s.postSealedWithStatus(s.client, ctx, path, plain, maxResp)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("unexpected HA %s response (HTTP %d)", path, status)
	}
	return data, nil
}

func (s *secondary) postSealedWithStatus(client *http.Client, ctx context.Context, path string, plain []byte, maxResp int64) ([]byte, int, error) {
	u := *s.base
	u.Path = path
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), nil)
	if err != nil {
		return nil, 0, err
	}
	respAEAD := s.sealRequest(r, path, plain)
	resp, err := client.Do(r)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, resp.StatusCode, nil
	}
	if resp.Header.Get("Content-Type") != "application/octet-stream" {
		return nil, resp.StatusCode, fmt.Errorf("unexpected HA %s content type", path)
	}
	data, err := openSealed(resp.Body, maxResp, respAEAD, responseAAD(path, 0))
	return data, resp.StatusCode, err
}

func (s *secondary) triggerStatus() {
	select {
	case s.statusNow <- struct{}{}:
	default:
	}
}

func (s *secondary) statusLoop(ctx context.Context) {
	s.exchangeStatus(ctx)
	ticker := time.NewTicker(s.m.statusInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.exchangeStatus(ctx)
		case <-s.statusNow:
			s.exchangeStatus(ctx)
		}
	}
}

func (s *secondary) exchangeStatus(parent context.Context) {
	ctx, cancel := context.WithTimeout(parent, requestLimit)
	defer cancel()
	self := s.m.localSummary(ctx)
	plain, err := json.Marshal(self)
	if err != nil {
		return
	}
	data, err := s.postSealed(ctx, statusPath, plain, statusLimit)
	if err != nil {
		return
	}
	var peer model.NodeSummary
	if err := json.Unmarshal(data, &peer); err != nil {
		return
	}
	s.m.recordPeerSummary(s.base.Host, peer)
	if peer.AuthVersion >= model.AuthVersion {
		if s.m.Status().Connected && peer.SCIMRevision != s.m.opts.Store.SCIMRevision() {
			_, _, _ = s.resync(parent, 0)
		}
		s.flushLogoutOutbox(parent)
	}
}

func (s *secondary) follow(parent context.Context) (bool, error) {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	expire := time.AfterFunc(3*heartbeat, cancel)
	defer expire.Stop()
	resp, aead, err := s.get(ctx, eventsPath, "text/event-stream")
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()

	scan := bufio.NewScanner(resp.Body)
	scan.Buffer(make([]byte, 4096), maxEventLine)
	var sequence uint64
	var applied, appliedSCIM int64
	synced := false
	for scan.Scan() {
		line := scan.Text()
		if line == "" {
			continue
		}
		raw, ok := strings.CutPrefix(line, "data: ")
		frame, err := encoding.DecodeString(raw)
		if !ok || err != nil {
			return synced, errors.New("invalid HA event")
		}
		data, err := aead.Open(nil, nil, frame, responseAAD(eventsPath, sequence))
		if err != nil {
			return synced, errors.New("could not authenticate HA event")
		}
		sequence++
		expire.Reset(3 * heartbeat)
		if len(data) > 8 && data[0] == eventFrameCall {
			var env callEnvelope
			if err := json.Unmarshal(data[1:], &env); err != nil || env.ID == "" {
				return synced, errors.New("invalid HA call frame")
			}
			s.handleIncomingCall(parent, env)
			continue
		}
		if len(data) == 9 && data[0] == eventFrameSCIM {
			revision := int64(binary.BigEndian.Uint64(data[1:]))
			if !synced || revision > appliedSCIM || revision != s.m.opts.Store.SCIMRevision() {
				applied, appliedSCIM, err = s.resync(ctx, 0)
				if err != nil {
					return synced, err
				}
				synced = true
			}
			continue
		}
		if len(data) != 8 {
			return synced, errors.New("could not authenticate HA event")
		}
		revision := int64(binary.BigEndian.Uint64(data))
		if revision <= 0 {
			return synced, errors.New("invalid HA event revision")
		}
		if synced && applied >= revision {
			continue
		}
		applied, appliedSCIM, err = s.resync(ctx, revision)
		if err != nil {
			return synced, err
		}
		synced = true
	}
	if err := scan.Err(); err != nil {
		return synced, fmt.Errorf("read HA events: %w", err)
	}
	return synced, errors.New("HA event stream ended")
}

func (s *secondary) resync(parent context.Context, revision int64) (int64, int64, error) {
	s.resyncMu.Lock()
	defer s.resyncMu.Unlock()
	ctx, cancel := context.WithTimeout(parent, requestLimit)
	defer cancel()
	resp, aead, err := s.get(ctx, snapshotPath, "application/octet-stream")
	if err != nil {
		return 0, 0, err
	}
	defer resp.Body.Close()
	sealed, err := io.ReadAll(io.LimitReader(resp.Body, snapshotLimit+1))
	if err != nil {
		return 0, 0, err
	}
	if len(sealed) > snapshotLimit {
		return 0, 0, errors.New("snapshot exceeds the HA size limit")
	}
	data, err := aead.Open(nil, nil, sealed, responseAAD(snapshotPath, 0))
	if err != nil {
		return 0, 0, errors.New("could not authenticate HA snapshot")
	}
	defer clear(data)
	var frame snapshot
	if err := json.Unmarshal(data, &frame); err != nil {
		return 0, 0, errors.New("invalid HA snapshot")
	}
	if frame.Error != "" {
		return 0, 0, fmt.Errorf("primary: %s", frame.Error)
	}
	if frame.Config == nil || frame.Config.Version != model.ConfigVersion || frame.Revision < revision {
		return 0, 0, errors.New("invalid HA snapshot version or revision")
	}
	if err := frame.Config.unwrap(s.token); err != nil {
		return 0, 0, err
	}
	s.m.syncMu.Lock()
	defer s.m.syncMu.Unlock()
	if frame.SCIM != nil {
		if err := s.m.opts.Store.ApplySCIMSnapshot(ctx, *frame.SCIM); err != nil {
			return 0, 0, fmt.Errorf("apply HA directory: %w", err)
		}
	}
	appliedSCIM := s.m.opts.Store.SCIMRevision()
	if status := s.m.Status(); revision == 0 && status.Connected && frame.Revision <= status.PrimaryRevision {
		return frame.Revision, appliedSCIM, nil
	}
	warnings, err := frame.Config.apply(ctx, s.m.opts.Store)
	if err != nil {
		return 0, 0, fmt.Errorf("apply HA snapshot: %w", err)
	}
	s.m.updateStatus(func(status *model.HAStatus) {
		status.Connected = true
		status.PrimaryRevision = frame.Revision
		status.LastSync = time.Now()
		status.LastError = warnings
	})
	s.triggerStatus()
	return frame.Revision, appliedSCIM, nil
}
