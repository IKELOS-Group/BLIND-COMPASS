// Package ha replicates declarative config over a dedicated management link.
package ha

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"blind-compass/internal/model"
)

const (
	defaultStatusInterval = 5 * time.Second
	defaultPeerTimeout    = 20 * time.Second
)

type Options struct {
	Store          model.ConfigStore
	Vault          model.SecretVault
	ZonesDir       string
	TLSConfig      func() *tls.Config
	Summary        func() model.NodeSummary
	HandleSCIM     func(ctx context.Context, req model.SCIMRequest) (model.SCIMResponse, error)
	HandleCall     func(ctx context.Context, req model.PeerRequest) (model.PeerResponse, error)
	StatusInterval time.Duration
	PeerTimeout    time.Duration
	CallDeadline   time.Duration
	Now            func() time.Time
	Logger         *slog.Logger
}

type peerState struct {
	summary    model.NodeSummary
	lastSeen   time.Time
	remoteAddr string
}

type Manager struct {
	opts           Options
	statusInterval time.Duration
	peerTimeout    time.Duration
	callDeadline   time.Duration
	now            func() time.Time

	mu      sync.Mutex
	cfg     model.HAConfig
	started bool
	closed  bool
	active  *worker

	// syncMu pairs Secondary snapshot writes with PrimaryRevision updates so
	// SyncedConfig reads (cfg, localRev, primaryRev) as one consistent snapshot.
	syncMu sync.RWMutex

	statusMu   sync.RWMutex
	status     model.HAStatus
	nodeName   string
	activeW    *worker
	peers      map[*model.HAPeer]struct{}
	peer       *peerState
	revChanged chan struct{}

	outboxMu     sync.Mutex
	logoutOutbox []model.SCIMRequest
}

type worker struct {
	cancel context.CancelFunc
	done   chan struct{}
	addr   net.Addr
	caPEM  string
	pri    *primary
	sec    *secondary
}

func New(opts Options) *Manager {
	statusInterval := opts.StatusInterval
	if statusInterval <= 0 {
		statusInterval = defaultStatusInterval
	}
	peerTimeout := opts.PeerTimeout
	if peerTimeout <= 0 {
		peerTimeout = defaultPeerTimeout
	}
	callDeadline := opts.CallDeadline
	if callDeadline <= 0 {
		callDeadline = defaultCallDeadline
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	return &Manager{
		opts:           opts,
		statusInterval: statusInterval,
		peerTimeout:    peerTimeout,
		callDeadline:   callDeadline,
		now:            now,
		cfg:            model.HAConfig{Mode: model.HAStandalone},
		status:         model.HAStatus{Mode: model.HAStandalone},
		peers:          make(map[*model.HAPeer]struct{}),
		revChanged:     make(chan struct{}),
	}
}

func sameLinkConfig(a, b model.HAConfig) bool {
	a.NodeName, b.NodeName = "", ""
	return a == b
}

func (m *Manager) Configure(cfg model.HAConfig) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return errors.New("HA manager is closed")
	}
	if cfg.Mode == "" {
		cfg.Mode = model.HAStandalone
	}
	if sameLinkConfig(cfg, m.cfg) && (!m.started || m.running()) {
		m.cfg = cfg
		m.statusMu.Lock()
		m.nodeName = cfg.NodeName
		m.statusMu.Unlock()
		return nil
	}
	token, err := m.checkConfig(cfg)
	if err != nil {
		return err
	}
	if m.started {
		wasRunning := m.running()
		m.stop()
		if err := m.start(cfg, token); err != nil {
			if !wasRunning {
				return err
			}
			priorToken, restoreErr := m.checkConfig(m.cfg)
			if restoreErr == nil {
				restoreErr = m.start(m.cfg, priorToken)
			}
			return errors.Join(err, restoreErr)
		}
	} else {
		clear(token)
		m.resetStatus(cfg.Mode, cfg.NodeName)
	}
	m.cfg = cfg
	return nil
}

func (m *Manager) Start() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return errors.New("HA manager is closed")
	}
	if m.started && m.running() {
		return nil
	}
	// Keep the start request even if the current configuration cannot bind.
	m.started = true
	token, err := m.checkConfig(m.cfg)
	if err != nil {
		return err
	}
	return m.start(m.cfg, token)
}

func (m *Manager) running() bool {
	return m.active != nil || m.cfg.Mode == model.HAStandalone
}

func (m *Manager) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	m.stop()
	m.updateStatus(func(s *model.HAStatus) { s.Connected = false })
	return nil
}

func (m *Manager) Status() model.HAStatus {
	m.statusMu.RLock()
	defer m.statusMu.RUnlock()
	status := m.status
	if status.Mode == model.HAPrimary {
		status.Connected = m.peerReachableLocked(m.now())
	}
	status.Peers = make([]model.HAPeer, 0, len(m.peers))
	for peer := range m.peers {
		status.Peers = append(status.Peers, *peer)
	}
	slices.SortFunc(status.Peers, func(a, b model.HAPeer) int {
		return strings.Compare(a.Address, b.Address)
	})
	return status
}

// PairPeer returns the Peer's last reported summary and reachability, or nil in
// standalone mode or before a Peer has been seen.
func (m *Manager) PairPeer() *model.PairPeer {
	m.statusMu.RLock()
	defer m.statusMu.RUnlock()
	if m.status.Mode == model.HAStandalone || m.peer == nil {
		return nil
	}
	sum := m.peer.summary
	if sum.ActiveTunnels == nil {
		sum.ActiveTunnels = []string{}
	} else {
		sum.ActiveTunnels = slices.Clone(sum.ActiveTunnels)
	}
	return &model.PairPeer{
		Node:      sum.Node,
		Role:      sum.Role,
		Reachable: m.peerReachableLocked(m.now()),
		LastSeen:  m.peer.lastSeen,
		Summary:   sum,
	}
}

func (m *Manager) peerReachableLocked(now time.Time) bool {
	return m.peer != nil && !m.peer.lastSeen.IsZero() && now.Sub(m.peer.lastSeen) <= m.peerTimeout
}

func (m *Manager) recordPeerSummary(remoteAddr string, summary model.NodeSummary) {
	if summary.ActiveTunnels == nil {
		summary.ActiveTunnels = []string{}
	} else {
		summary.ActiveTunnels = slices.Clone(summary.ActiveTunnels)
	}
	now := m.now().UTC()
	m.statusMu.Lock()
	defer m.statusMu.Unlock()
	m.peer = &peerState{summary: summary, lastSeen: now, remoteAddr: remoteAddr}
	if m.status.Mode == model.HAPrimary {
		for peer := range m.peers {
			peer.Revision = summary.PrimaryRevision
			peer.LastSeen = now
		}
	}
}

func (m *Manager) localSummary(ctx context.Context) model.NodeSummary {
	if m.opts.Summary != nil {
		sum := m.opts.Summary()
		sum.AuthVersion = model.AuthVersion
		if m.opts.Store != nil {
			sum.SCIMRevision = m.opts.Store.SCIMRevision()
		}
		if sum.ActiveTunnels == nil {
			sum.ActiveTunnels = []string{}
		}
		return sum
	}
	m.statusMu.RLock()
	role := m.status.Mode
	nodeName := m.nodeName
	priRev := m.status.PrimaryRevision
	m.statusMu.RUnlock()
	var rev, scimRev int64
	if m.opts.Store != nil {
		_, rev, _ = m.opts.Store.Load(ctx)
		scimRev = m.opts.Store.SCIMRevision()
	}
	if role == "" {
		role = model.HAStandalone
	}
	return model.NodeSummary{
		AuthVersion:     model.AuthVersion,
		SCIMRevision:    scimRev,
		Node:            model.EffectiveNodeName(nodeName),
		Role:            role,
		Revision:        rev,
		PrimaryRevision: priRev,
		ActiveTunnels:   []string{},
	}
}

// Addr returns the bound management address in primary mode.
func (m *Manager) Addr() net.Addr {
	m.statusMu.RLock()
	w := m.activeW
	m.statusMu.RUnlock()
	if w == nil {
		return nil
	}
	return w.addr
}

// CAPEM returns the generated primary certificate for the secondary's ca_pem.
func (m *Manager) CAPEM() string {
	m.statusMu.RLock()
	w := m.activeW
	m.statusMu.RUnlock()
	if w == nil {
		return ""
	}
	return w.caPEM
}

func (m *Manager) checkConfig(cfg model.HAConfig) ([]byte, error) {
	switch cfg.Mode {
	case model.HAStandalone:
		return nil, nil
	case model.HAPrimary:
		if _, err := netip.ParseAddrPort(cfg.ListenAddress); err != nil {
			return nil, errors.New("HA listen address must be an IP literal and port")
		}
	case model.HASecondary:
		if _, err := primaryURL(cfg.PrimaryURL); err != nil {
			return nil, err
		}
		if _, err := clientTLS(cfg); err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("invalid HA mode")
	}
	if m.opts.Store == nil || m.opts.Vault == nil {
		return nil, errors.New("HA requires a store and vault")
	}
	if cfg.Token.IsPlaintext() && !strings.HasPrefix(string(cfg.Token), "enc:") {
		return []byte(cfg.Token), nil
	}
	if cfg.Token.IsSealed() {
		token, err := m.opts.Vault.Open(cfg.Token, model.AADHAToken)
		if err == nil && len(token) > 0 {
			return token, nil
		}
		clear(token)
	}
	return nil, errors.New("HA requires a usable cluster token")
}

// start and stop are serialized by mu. The worker owns token after start.
func (m *Manager) start(cfg model.HAConfig, token []byte) error {
	m.resetStatus(cfg.Mode, cfg.NodeName)
	if cfg.Mode == model.HAStandalone {
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	w := &worker{cancel: cancel, done: make(chan struct{})}
	var run func()
	var err error
	if cfg.Mode == model.HAPrimary {
		run, err = m.primary(ctx, w, cfg, token)
	} else {
		run, err = m.secondary(ctx, w, cfg, token)
	}
	if err != nil {
		cancel()
		clear(token)
		m.updateStatus(func(s *model.HAStatus) { s.LastError = err.Error() })
		return err
	}
	m.active = w
	m.statusMu.Lock()
	m.activeW = w
	m.statusMu.Unlock()
	go func() {
		defer close(w.done)
		defer clear(token)
		defer cancel()
		run()
	}()
	return nil
}

func (m *Manager) stop() {
	if w := m.active; w != nil {
		m.active = nil
		m.statusMu.Lock()
		m.activeW = nil
		m.statusMu.Unlock()
		w.cancel()
		<-w.done
	}
}

func (m *Manager) resetStatus(mode, nodeName string) {
	m.statusMu.Lock()
	defer m.statusMu.Unlock()
	m.status = model.HAStatus{Mode: mode}
	m.nodeName = nodeName
	m.peer = nil
}

func (m *Manager) updateStatus(update func(*model.HAStatus)) {
	m.statusMu.Lock()
	defer m.statusMu.Unlock()
	prev := m.status.PrimaryRevision
	update(&m.status)
	if m.status.PrimaryRevision != prev {
		close(m.revChanged)
		m.revChanged = make(chan struct{})
	}
}

// SyncedConfig reads the local config, its local store revision, and the
// applied Primary revision it corresponds to as one consistent snapshot.
func (m *Manager) SyncedConfig(ctx context.Context) (*model.Config, int64, int64, error) {
	m.syncMu.RLock()
	defer m.syncMu.RUnlock()
	cfg, localRev, err := m.opts.Store.Load(ctx)
	if err != nil {
		return nil, 0, 0, err
	}
	m.statusMu.RLock()
	primaryRev := m.status.PrimaryRevision
	m.statusMu.RUnlock()
	return cfg, localRev, primaryRev, nil
}

// WaitForPrimaryRevision blocks until this Secondary has applied at least
// Primary revision target, or ctx ends.
func (m *Manager) WaitForPrimaryRevision(ctx context.Context, target int64) error {
	if target <= 0 {
		return nil
	}
	for {
		m.statusMu.RLock()
		cur := m.status.PrimaryRevision
		ch := m.revChanged
		m.statusMu.RUnlock()
		if cur >= target {
			return nil
		}
		select {
		case <-ch:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (m *Manager) syncError(err error) {
	m.updateStatus(func(s *model.HAStatus) {
		s.Connected = false
		s.LastError = fmt.Sprintf("HA sync: %v", err)
	})
}
