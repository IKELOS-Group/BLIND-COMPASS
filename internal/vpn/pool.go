package vpn

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/big"
	"net"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"

	"blind-compass/internal/model"
)

const (
	defaultMinInterval = 15 * time.Minute
	defaultMaxInterval = 45 * time.Minute
	defaultDrainGrace  = 5 * time.Second
	defaultScatter     = 2
)

var errPoolClosed = errors.New("vpn pool is closed")

// Options configure a Pool. Vault and Verifier are required; zero durations
// take the defaults.
type Options struct {
	Vault    model.SecretVault
	Verifier model.TunnelVerifier
	Startup  model.StartupOptions
	Logger   *slog.Logger
	Event    model.EventFunc // nil discards
	// Bind makes the UDP socket layer for each device.
	Bind func() conn.Bind

	HandshakeTimeout time.Duration // default 10s
	VerifyTimeout    time.Duration // default 30s, one route admission run
	HealthInterval   time.Duration // default 2s
	// StallAfter fails a tunnel whose sent data gets nothing back. A healthy
	// peer answers within 10s even if the destination does not.
	StallAfter time.Duration // default 15s
	StaleAfter time.Duration // handshake age; default 180s
	RetryMin   time.Duration // default 500ms
	RetryMax   time.Duration // default 30s
}

// Pool implements model.Egress.
type Pool struct {
	opts    Options
	catalog *catalog
	direct  model.TunnelDialer // nil unless allowed at startup

	ctx    context.Context
	cancel context.CancelFunc
	wake   chan struct{}
	op     chan struct{} // held while building or swapping a tunnel
	loops  sync.WaitGroup
	closes sync.WaitGroup

	buildMu    sync.Mutex // serializes Mullvad device startup with HA mode changes
	mu         sync.Mutex
	started    bool
	closed     bool
	cfg        model.VPNConfig
	haMode     string
	cands      []candidate
	live       []*member // verified, handed out by Acquire
	draining   map[*member]struct{}
	pending    *buildAttempt
	testing    *serverTest
	generation uint64
	lastFail   *model.TunnelStatus
	failed     map[string]model.Fault // candidate fingerprint -> last failure and streak
	rotations  uint64
	seq        uint64
	backoff    time.Duration
	retryAt    time.Time
	directOK   bool
	directAt   time.Time // next direct verification
}

// member is a verified tunnel and its bookkeeping, guarded by Pool.mu.
type member struct {
	t          *tunnel
	cand       candidate
	state      model.TunnelState
	since      time.Time
	nextRotate time.Time
	stale      bool // its config changed; replace as soon as possible
	rtt        time.Duration
	leases     int
	closing    bool
	drainTimer *time.Timer
	health     healthState
	fault      *model.Fault
}

var _ model.SelectiveEgress = (*Pool)(nil)

// New builds an idle pool. Call Configure and Start.
func New(o Options) (*Pool, error) {
	if o.Vault == nil || o.Verifier == nil {
		return nil, errors.New("vpn: Vault and Verifier are required")
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	if o.Bind == nil {
		o.Bind = conn.NewDefaultBind
	}
	def := func(d *time.Duration, v time.Duration) {
		if *d <= 0 {
			*d = v
		}
	}
	def(&o.HandshakeTimeout, 10*time.Second)
	def(&o.VerifyTimeout, 30*time.Second)
	def(&o.HealthInterval, 2*time.Second)
	def(&o.StallAfter, 15*time.Second)
	def(&o.StaleAfter, 180*time.Second)
	def(&o.RetryMin, 500*time.Millisecond)
	def(&o.RetryMax, 30*time.Second)

	cat, err := newCatalog()
	if err != nil {
		return nil, fmt.Errorf("vpn: %w", err)
	}
	p := &Pool{
		opts:     o,
		catalog:  cat,
		wake:     make(chan struct{}, 1),
		op:       make(chan struct{}, 1),
		draining: map[*member]struct{}{},
		failed:   map[string]model.Fault{},
	}
	if o.Startup.AllowDirectEgress {
		p.direct = directDialer{}
	}
	p.cfg, _ = normalize(model.VPNConfig{})
	p.ctx, p.cancel = context.WithCancel(context.Background())
	return p, nil
}

// Start runs rotation and health checks until ctx ends or Close.
func (p *Pool) Start(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return errPoolClosed
	}
	if p.started {
		return errors.New("vpn pool already started")
	}
	p.started = true
	context.AfterFunc(ctx, func() { _ = p.Close() })
	p.loops.Add(2)
	go p.manage()
	go p.monitor()
	return nil
}

// Close closes every tunnel, leased or not, and stops all goroutines.
func (p *Pool) Close() error {
	p.mu.Lock()
	p.closed = true
	test := p.testing
	if test != nil {
		test.cancel(errPoolClosed)
	}
	p.mu.Unlock()
	p.cancel()
	if test != nil {
		<-test.done
	}
	p.loops.Wait()
	p.op <- struct{}{} // wait out a RotateNow in progress
	defer func() { <-p.op }()

	p.mu.Lock()
	for _, m := range p.live {
		p.draining[m] = struct{}{}
	}
	p.live = nil
	for m := range p.draining {
		p.closeLocked(m)
	}
	forgetDirect := p.directOK
	p.directOK = false
	p.mu.Unlock()
	p.closes.Wait()
	if forgetDirect {
		p.opts.Verifier.ForgetTunnel(directID)
	}
	return nil
}

func normalize(c model.VPNConfig) (model.VPNConfig, error) {
	if c.Mode == "" {
		c.Mode = model.EgressRotate
	}
	if c.Mode != model.EgressRotate && c.Mode != model.EgressScatter {
		return c, fmt.Errorf("unknown mode %q", c.Mode)
	}
	if c.MinInterval == 0 {
		c.MinInterval = model.Duration(defaultMinInterval)
		if c.MaxInterval > 0 {
			c.MinInterval = min(c.MinInterval, c.MaxInterval)
		}
	}
	if c.MaxInterval == 0 {
		c.MaxInterval = max(model.Duration(defaultMaxInterval), c.MinInterval)
	}
	if c.MinInterval < 0 || c.MaxInterval < c.MinInterval {
		return c, errors.New("need 0 < min_interval <= max_interval")
	}
	if c.DrainGrace == 0 {
		c.DrainGrace = model.Duration(defaultDrainGrace)
	}
	if c.DrainGrace < 0 || c.ScatterTunnels < 0 {
		return c, errors.New("drain_grace and scatter_tunnels must not be negative")
	}
	if c.ScatterTunnels == 0 {
		c.ScatterTunnels = defaultScatter
	}
	return c, nil
}

func (p *Pool) buildCandidates(c model.VPNConfig, haMode string) ([]candidate, error) {
	var out []candidate
	names := map[string]bool{}
	for _, pr := range c.Profiles {
		if pr.Name == "" || names[pr.Name] {
			return nil, fmt.Errorf("profile names must be unique and non-empty (%q)", pr.Name)
		}
		names[pr.Name] = true
		if pr.Disabled {
			continue
		}
		if pr.Operator == "" {
			return nil, fmt.Errorf("profile %q: operator is required", pr.Name)
		}
		if pr.PrivateKey == "" {
			return nil, fmt.Errorf("profile %q: private_key is required", pr.Name)
		}
		if err := checkPeer(pr); err != nil {
			return nil, fmt.Errorf("profile %q: %w", pr.Name, err)
		}
		out = append(out, newCandidate(pr, "", "", false))
	}
	if m := c.Mullvad; m != nil && !m.Disabled {
		servers, err := p.catalog.candidates(*m, haMode)
		if err != nil {
			return nil, err
		}
		out = append(out, servers...)
	}
	return out, nil
}

// Configure applies a new configuration for a standalone node.
func (p *Pool) Configure(c model.VPNConfig) error {
	return p.ConfigureForHA(c, model.HAStandalone)
}

// ConfigureForHA applies a new configuration. The old tunnel keeps serving until a
// replacement verifies, unless its profile was removed or disabled or nothing
// is configured any more. An invalid config changes nothing.
func (p *Pool) ConfigureForHA(c model.VPNConfig, haMode string) error {
	c, err := normalize(c)
	if err != nil {
		return fmt.Errorf("vpn config: %w", err)
	}
	p.buildMu.Lock()
	defer p.buildMu.Unlock()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return errPoolClosed
	}
	cands, err := p.buildCandidates(c, haMode)
	if err != nil {
		return fmt.Errorf("vpn config: %w", err)
	}
	p.applyLocked(c, haMode, cands)
	return nil
}

func (p *Pool) applyLocked(c model.VPNConfig, haMode string, cands []candidate) {
	intervals := c.MinInterval != p.cfg.MinInterval || c.MaxInterval != p.cfg.MaxInterval
	p.cfg, p.haMode, p.cands = c, haMode, cands
	p.generation++
	if a := p.pending; a != nil && a.cand.mullvad && !allowsMullvadServer(a.cand.profile.Name, haMode) {
		a.cancel()
	}
	if p.testing != nil {
		p.testing.cancel(errTestConfigChanged)
	}
	for _, m := range slices.Clone(p.live) {
		i := slices.IndexFunc(cands, func(n candidate) bool {
			return n.mullvad == m.cand.mullvad && n.profile.Name == m.cand.profile.Name
		})
		removed := i < 0 && (!m.cand.mullvad || c.Mullvad == nil || c.Mullvad.Disabled)
		if removed || len(cands) == 0 {
			p.retireLocked(m, model.TunnelDraining)
			continue
		}
		m.stale = i < 0 || cands[i].print != m.cand.print
		if intervals {
			m.nextRotate = time.Now().Add(jitter(c.MinInterval.D(), c.MaxInterval.D()))
		}
	}
	for len(p.live) > p.wantLocked() {
		p.retireLocked(p.live[len(p.live)-1], model.TunnelDraining)
	}
	clear(p.failed)
	p.lastFail = nil
	p.resetBackoffLocked()
}

// Locations returns the active Mullvad locations in the current catalog.
func (p *Pool) Locations() []model.MullvadLocation {
	return p.catalog.locations()
}

// RefreshCatalog fetches the Mullvad relay list with hc, which must dial
// through a tunnel. On failure the last good list stays.
func (p *Pool) RefreshCatalog(ctx context.Context, hc *http.Client) error {
	if err := p.catalog.refresh(ctx, hc); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.cfg.Mullvad == nil {
		return nil
	}
	cands, err := p.buildCandidates(p.cfg, p.haMode)
	if err != nil {
		return fmt.Errorf("apply relay list: %w", err)
	}
	p.applyLocked(p.cfg, p.haMode, cands)
	return nil
}

// Acquire leases a verified tunnel; in scatter mode one is drawn at random,
// weighted by inverse RTT. It never waits and never falls back to the host
// network unless that was allowed at startup.
func (p *Pool) Acquire(ctx context.Context) (model.EgressLease, error) {
	return p.AcquireWhere(ctx, nil)
}

// AcquireWhere selects among ready tunnels the caller can use. Without a
// matching VPN it retains the usual VPN-first behaviour.
func (p *Pool) AcquireWhere(ctx context.Context, allow func(model.TunnelInfo) bool) (model.EgressLease, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, model.ErrNoEgress
	}
	if len(p.live) == 0 {
		if p.direct != nil && p.directOK {
			if allow != nil && !allow(p.direct.Info()) {
				return nil, model.ErrNoRoute
			}
			return &lease{p: p, d: p.direct}, nil
		}
		return nil, model.ErrNoEgress
	}
	members := p.live
	if allow != nil {
		members = nil
		for _, m := range p.live {
			if allow(m.t.info) {
				members = append(members, m)
			}
		}
	}
	if len(members) == 0 {
		return nil, model.ErrNoRoute
	}
	m := members[0]
	if len(members) > 1 {
		m = weighted(members)
	}
	m.leases++
	return &lease{p: p, m: m, d: m.t}, nil
}

// AcquireTunnel leases one particular tunnel, live or still draining.
func (p *Pool) AcquireTunnel(ctx context.Context, id string) (model.EgressLease, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return nil, model.ErrNoEgress
	}
	if p.direct != nil && p.directOK && p.direct.Info().ID == id {
		return &lease{p: p, d: p.direct}, nil
	}
	members := slices.AppendSeq(slices.Clone(p.live), maps.Keys(p.draining))
	for _, m := range members {
		if !m.closing && m.t.Info().ID == id {
			m.leases++
			return &lease{p: p, m: m, d: m.t}, nil
		}
	}
	return nil, model.ErrNoEgress
}

type lease struct {
	p        *Pool
	m        *member // nil for direct egress
	d        model.TunnelDialer
	mu       sync.Mutex
	released bool
}

func (l *lease) Info() model.TunnelInfo { return l.d.Info() }

func (l *lease) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	l.mu.Lock()
	released := l.released
	l.mu.Unlock()
	if released {
		return nil, errors.New("egress lease already released")
	}
	return l.d.DialContext(ctx, network, address)
}

func (l *lease) Release() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.released {
		return
	}
	l.released = true
	if l.m == nil {
		return
	}
	l.p.mu.Lock()
	defer l.p.mu.Unlock()
	l.m.leases--
	if _, ok := l.p.draining[l.m]; ok && l.m.leases == 0 {
		l.p.closeLocked(l.m)
	}
}

// retireLocked stops handing m out and closes it once unused or after the
// drain grace.
func (p *Pool) retireLocked(m *member, state model.TunnelState) {
	i := slices.Index(p.live, m)
	if i < 0 {
		return
	}
	p.live = slices.Delete(p.live, i, i+1)
	m.state, m.since = state, time.Now()
	p.draining[m] = struct{}{}
	if m.leases == 0 {
		p.closeLocked(m)
		return
	}
	m.drainTimer = time.AfterFunc(p.cfg.DrainGrace.D(), func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.closeLocked(m)
	})
}

func (p *Pool) closeLocked(m *member) {
	if m.closing {
		return
	}
	m.closing = true
	if m.drainTimer != nil {
		m.drainTimer.Stop()
	}
	p.closes.Add(1)
	go func() {
		defer p.closes.Done()
		m.t.Close()
		p.opts.Verifier.ForgetTunnel(m.t.info.ID)
		p.mu.Lock()
		delete(p.draining, m)
		p.mu.Unlock()
		p.kick() // a rotation may be waiting for this endpoint
	}()
}

// Status reports the pool; counters are read from the devices.
func (p *Pool) Status() model.EgressStatus {
	p.mu.Lock()
	st := model.EgressStatus{
		Mode:                p.cfg.Mode,
		Healthy:             len(p.live) > 0 || p.directOK,
		DirectEgressAllowed: p.direct != nil,
		Rotations:           p.rotations,
	}
	now := time.Now()
	if p.retryAt.After(now) {
		st.RetryAt = p.retryAt
	}
	if len(p.live) == 0 && !p.directOK && p.directAt.After(now) && (st.RetryAt.IsZero() || p.directAt.Before(st.RetryAt)) {
		st.RetryAt = p.directAt
	}
	members := slices.Clone(p.live)
	for m := range p.draining {
		members = append(members, m)
	}
	var tunnels []*tunnel
	lastFail := p.lastFail
	for _, m := range members {
		status := model.TunnelStatus{
			TunnelInfo: m.t.info, State: m.state, Endpoint: m.cand.profile.Endpoint, Since: m.since,
			RTTMillis: float64(m.rtt) / float64(time.Millisecond), InFlight: m.leases, Replacing: m.stale && m.state == model.TunnelActive,
		}
		if m.fault != nil {
			status.Fault = copyFault(m.fault)
			status.LastError = m.fault.Detail
		}
		if lastFail != nil && lastFail.ID == m.t.info.ID {
			lastFail = nil // already represented by the retiring member
		}
		st.Tunnels = append(st.Tunnels, status)
		tunnels = append(tunnels, m.t)
	}
	for _, m := range p.live {
		if st.NextRotation.IsZero() || m.nextRotate.Before(st.NextRotation) {
			st.NextRotation = m.nextRotate
		}
	}
	if p.pending != nil {
		st.Tunnels = append(st.Tunnels, p.pending.status)
	}
	if lastFail != nil {
		status := *lastFail
		status.Fault = copyFault(status.Fault)
		st.Tunnels = append(st.Tunnels, status)
	}
	if p.directOK && len(p.live) == 0 {
		st.Tunnels = append(st.Tunnels, model.TunnelStatus{TunnelInfo: p.direct.Info(), State: model.TunnelActive})
	}
	p.mu.Unlock()

	for i, t := range tunnels {
		// A closed device reports an error or zeroes, both fine here.
		if s, err := t.stats(); err == nil {
			st.Tunnels[i].LastHandshake, st.Tunnels[i].RxBytes, st.Tunnels[i].TxBytes = s.handshake, s.rx, s.tx
		}
	}
	return st
}

// ReportFailure marks a tunnel dead. Callers use it after repeated upstream
// failures on the tunnel; it is replaced at once. A tunnel whose route report
// says it still answers from backup routes is replaced make-before-break: it
// stays in use until another has been verified.
func (p *Pool) ReportFailure(tunnelID string) {
	report, ok := p.opts.Verifier.RouteReport(tunnelID)
	backupOnly := ok && report.BackupOnly
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	if tunnelID == directID && p.directOK && backupOnly {
		p.mu.Unlock() // there is nothing to move to
		return
	}
	if tunnelID == directID && p.directOK {
		p.directOK = false
		p.directAt = time.Now().Add(p.opts.RetryMin)
		p.kick()
		p.mu.Unlock()
		return
	}
	for _, m := range p.live {
		if m.t.info.ID == tunnelID && backupOnly {
			p.replaceLocked(m, &report)
			p.mu.Unlock()
			p.emit(model.EventWarn, "tunnel", string(model.FaultBackupOnly), m.t.info.Name,
				fmt.Sprintf("%s is serving from a backup route only. Connecting a replacement.", m.t.info.Name))
			return
		}
		if m.t.info.ID == tunnelID {
			const reason = "upstream routes can no longer serve lookups"
			p.failLocked(m, connectionFault{Code: model.FaultRoutesLost, Detail: reason})
			p.mu.Unlock()
			p.emitTunnelFailure(m.t.info.Name, model.FaultRoutesLost, reason)
			return
		}
	}
	p.mu.Unlock()
}

func (p *Pool) failLocked(m *member, failure connectionFault) {
	p.opts.Logger.Warn("tunnel failed", "tunnel", m.t.info.Name, "id", m.t.info.ID, "reason", failure.Detail)
	m.fault = p.recordFaultLocked(m.cand, failure)
	p.lastFail = &model.TunnelStatus{
		TunnelInfo: m.t.info, State: model.TunnelFailed, Endpoint: m.cand.profile.Endpoint,
		Since: m.fault.At, LastError: failure.Detail, Fault: m.fault,
	}
	p.retireLocked(m, model.TunnelFailed)
	p.resetBackoffLocked()
}

// replaceLocked makes a degraded tunnel due for rotation now. A replacement
// that does not verify is rejected like any candidate and m stays.
func (p *Pool) replaceLocked(m *member, report *model.RouteReport) {
	m.fault = p.recordFaultLocked(m.cand, connectionFault{Code: model.FaultBackupOnly,
		Detail: "serving from backup route only", Routes: report})
	m.nextRotate = time.Now()
	p.resetBackoffLocked()
}

func (p *Pool) resetBackoffLocked() {
	p.backoff, p.retryAt, p.directAt = 0, time.Time{}, time.Time{}
	p.kick()
}

func (p *Pool) kick() {
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

func (p *Pool) wantLocked() int {
	if p.cfg.Mode == model.EgressScatter {
		return p.cfg.ScatterTunnels
	}
	return 1
}

func (p *Pool) nextIDLocked() string {
	p.seq++
	return "wg-" + strconv.FormatUint(p.seq, 10)
}

// randN returns a uniform value in [0,n).
func randN(n int64) int64 {
	v, err := rand.Int(rand.Reader, big.NewInt(n))
	if err != nil {
		panic(err) // crypto/rand does not fail on supported systems
	}
	return v.Int64()
}

// jitter is uniform in [lo,hi].
func jitter(lo, hi time.Duration) time.Duration {
	return lo + time.Duration(randN(int64(hi-lo)+1))
}

func weighted(ms []*member) *member {
	w := make([]float64, len(ms))
	var total float64
	for i, m := range ms {
		// The floor stops one very close exit from taking nearly everything.
		w[i] = 1 / float64(max(m.rtt, 5*time.Millisecond))
		total += w[i]
	}
	var b [8]byte
	_, _ = rand.Read(b[:])
	x := float64(binary.LittleEndian.Uint64(b[:])>>11) / (1 << 53) * total
	for i, m := range ms {
		if x -= w[i]; x < 0 {
			return m
		}
	}
	return ms[len(ms)-1]
}
