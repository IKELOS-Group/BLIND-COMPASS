package vpn

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"blind-compass/internal/model"
)

// candidate is an endpoint that could be turned into a tunnel.
type candidate struct {
	profile  model.WireGuardProfile // secrets stay sealed
	endpoint netip.AddrPort         // canonical endpoint for server-test exclusion
	city     string
	cityCode string
	country  string
	mullvad  bool
	owned    bool
	print    string // changes whenever the tunnel would differ
}

func newCandidate(p model.WireGuardProfile, city, country string, mullvad bool) candidate {
	print := strings.Join([]string{
		p.Name, p.Operator, p.Jurisdiction, p.Endpoint, p.PublicKey, string(p.PrivateKey), string(p.PresharedKey),
		strings.Join(p.Addresses, ","), strings.Join(p.AllowedIPs, ","), fmt.Sprint(p.MTU, p.PersistentKeepalive),
	}, "\x00")
	ep, _ := parseEndpoint(p.Endpoint) // candidates have validated endpoints
	ep = netip.AddrPortFrom(ep.Addr().Unmap(), ep.Port())
	return candidate{profile: p, endpoint: ep, city: city, country: country, mullvad: mullvad, print: print}
}

// pickLocked chooses the endpoint for a new tunnel, replacing old when it is
// non-nil. Two tunnels with one key on one server steal each other's session,
// so the endpoint under test is excluded in every rank. busy means a
// draining endpoint or server test could be available once it finishes.
func (p *Pool) pickLocked(old *member, skip map[string]bool) (c candidate, ok, busy bool) {
	used, cities, draining := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, m := range p.live {
		// A reconfigured tunnel may be rebuilt on its own endpoint.
		if m == old && m.stale {
			continue
		}
		used[m.cand.profile.Endpoint] = true
		if m != old {
			cities[m.cand.city] = true
		}
	}
	for m := range p.draining {
		draining[m.cand.profile.Endpoint] = true
	}
	// Lower is better: recent failures first, then draining, then same city.
	var best []candidate
	var bestRank int
	var bestFail time.Time
	forget := time.Now().Add(-10 * p.opts.RetryMax)
	for _, n := range p.cands {
		ep := n.profile.Endpoint
		if used[ep] || skip[n.print] {
			continue
		}
		if p.testing != nil && p.testing.cand.endpoint == n.endpoint {
			busy = true
			continue
		}
		if old != nil && !old.stale && draining[ep] {
			busy = true
			continue
		}
		failed := p.failed[n.print].At
		if failed.Before(forget) {
			failed = time.Time{}
		}
		rank := 0
		if !failed.IsZero() {
			rank += 4
		}
		if draining[ep] {
			rank += 2
		}
		if n.city != "" && cities[n.city] {
			rank++
		}
		switch {
		case len(best) == 0 || rank < bestRank || rank == bestRank && failed.Before(bestFail):
			best, bestRank, bestFail = []candidate{n}, rank, failed
		case rank == bestRank && failed.Equal(bestFail):
			best = append(best, n)
		}
	}
	if len(best) == 0 {
		return candidate{}, false, busy
	}
	return best[randN(int64(len(best)))], true, false
}

type buildAttempt struct {
	cand       candidate
	status     model.TunnelStatus
	generation uint64
	ctx        context.Context
	cancel     context.CancelFunc
}

func (p *Pool) tunnelInfoLocked(c candidate) model.TunnelInfo {
	return model.TunnelInfo{
		ID: p.nextIDLocked(), Name: c.profile.Name, Operator: c.profile.Operator,
		Jurisdiction: c.profile.Jurisdiction, City: c.city, Country: c.country, EndpointAddr: c.endpoint.Addr(),
	}
}

// reserveBuildLocked claims the endpoint under the same lock as selection.
// Keep the claim until install or until the failed build has closed.
func (p *Pool) reserveBuildLocked(ctx context.Context, c candidate) *buildAttempt {
	ctx, cancel := context.WithCancel(ctx)
	a := &buildAttempt{
		cand: c, generation: p.generation, ctx: ctx, cancel: cancel,
		status: model.TunnelStatus{
			TunnelInfo: p.tunnelInfoLocked(c), State: model.TunnelConnecting,
			Endpoint: c.profile.Endpoint, Since: time.Now(),
		},
	}
	p.pending = a
	return a
}

// build turns a reserved endpoint into a verified tunnel. The caller holds p.op.
func (p *Pool) build(a *buildAttempt, retry bool) (*member, error) {
	defer a.cancel()
	m, _, failure := p.connect(a.ctx, a.status.TunnelInfo, a.cand, false, func(state model.TunnelState) {
		p.mu.Lock()
		a.status.State = state
		p.mu.Unlock()
	})
	if failure == nil {
		return m, nil
	}

	p.mu.Lock()
	p.pending = nil
	record := !p.closed && a.ctx.Err() == nil && a.generation == p.generation
	if record {
		fault := p.recordFaultLocked(a.cand, *failure)
		failed := a.status
		failed.State, failed.LastError, failed.Fault = model.TunnelFailed, fault.Detail, fault
		p.lastFail = &failed
		if retry {
			p.backoff = min(max(2*p.backoff, p.opts.RetryMin), p.opts.RetryMax)
			p.retryAt = time.Now().Add(p.backoff)
		}
	}
	p.mu.Unlock()
	if record {
		p.opts.Logger.Warn("tunnel candidate rejected", "tunnel", a.cand.profile.Name, "error", failure)
		p.emit(model.EventWarn, "server", string(failure.Code), a.cand.profile.Name,
			fmt.Sprintf("Could not connect to %s: %s.", a.cand.profile.Name, failure.Detail))
	}
	return nil, failure
}

// connect owns the tunnel until verification succeeds. On verification
// failure it returns the handshake measurement with the already closed tunnel.
func (p *Pool) connect(ctx context.Context, info model.TunnelInfo, c candidate, test bool, progress func(model.TunnelState)) (*member, *model.RouteReport, *connectionFault) {
	key, err := p.openKey(c.profile.PrivateKey, model.AADWireGuardPrivateKey)
	if err != nil {
		return nil, nil, &connectionFault{Code: model.FaultKey, Detail: "private key " + err.Error()}
	}
	defer clear(key)
	var psk []byte
	if c.profile.PresharedKey != "" {
		if psk, err = p.openKey(c.profile.PresharedKey, model.AADWireGuardPSK); err != nil {
			return nil, nil, &connectionFault{Code: model.FaultKey, Detail: "preshared key " + err.Error()}
		}
		defer clear(psk)
	}
	start := time.Now()
	t, err := p.openTunnel(ctx, info, c, key, psk)
	if err != nil {
		return nil, nil, &connectionFault{Code: model.FaultConfig, Detail: "the WireGuard device rejected the profile or could not start"}
	}
	progress(model.TunnelConnecting)
	hctx, cancel := context.WithTimeout(ctx, p.opts.HandshakeTimeout)
	err = t.awaitHandshake(hctx)
	cancel()
	if err != nil {
		t.Close()
		if test {
			p.opts.Verifier.ForgetTunnel(info.ID)
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return nil, nil, &connectionFault{Code: model.FaultNoReply, Detail: "the server did not reply to the WireGuard handshake"}
		}
		return nil, nil, &connectionFault{Code: model.FaultConfig, Detail: "could not read the WireGuard handshake state"}
	}
	m := &member{t: t, cand: c, rtt: time.Since(start)}

	progress(model.TunnelVerifying)
	vctx, vcancel := context.WithTimeout(ctx, p.opts.VerifyTimeout)
	err = p.opts.Verifier.VerifyTunnel(vctx, t)
	if err == nil {
		err = vctx.Err()
	}
	vcancel()
	var report *model.RouteReport
	// Verification can establish connectivity with a single route. Installing
	// a live exit requires a disjoint pair so a rotation can keep serving.
	r, reported := p.opts.Verifier.RouteReport(info.ID)
	if reported && (test || err != nil || r.Fault == model.FaultInsufficientDisjointRoutes) {
		report = &r
	}
	if err != nil || reported && r.Fault == model.FaultInsufficientDisjointRoutes {
		t.Close()
		p.opts.Verifier.ForgetTunnel(info.ID)
		return m, report, routeFault(report)
	}
	return m, report, nil
}

func (p *Pool) openTunnel(ctx context.Context, info model.TunnelInfo, c candidate, key, psk []byte) (*tunnel, error) {
	bind := p.opts.Bind()
	if c.mullvad {
		p.buildMu.Lock()
		defer p.buildMu.Unlock()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return newTunnel(info, c.profile, key, psk, bind)
}

// openKey unseals and decodes a base64 WireGuard key; the caller wipes it.
func (p *Pool) openKey(s model.Secret, aad string) ([]byte, error) {
	enc, err := p.opts.Vault.Open(s, aad)
	if err != nil {
		return nil, errors.New("could not be opened")
	}
	defer clear(enc)
	key := make([]byte, base64.StdEncoding.DecodedLen(len(enc)))
	n, err := base64.StdEncoding.Decode(key, enc)
	if err != nil || n != 32 {
		clear(key)
		return nil, errors.New("must encode 32 bytes in base64")
	}
	return key[:n], nil
}

// install swaps m in for old. It discards m if the configuration moved on
// while m was being built.
func (p *Pool) install(m *member, old *member) bool {
	p.mu.Lock()
	replacing := old != nil && slices.Contains(p.live, old)
	wanted := !p.closed && slices.ContainsFunc(p.cands, func(c candidate) bool {
		return c.sameServer(m.cand) && c.print == m.cand.print
	})
	if wanted {
		if !replacing && len(p.live) >= p.wantLocked() {
			wanted = false
		} else {
			now := time.Now()
			m.state, m.since = model.TunnelActive, now
			m.nextRotate = now.Add(jitter(p.cfg.MinInterval.D(), p.cfg.MaxInterval.D()))
			m.health = healthState{}
			// Added before the old one goes, under one lock: Acquire never
			// sees a gap.
			p.live = append(p.live, m)
			if replacing {
				p.retireLocked(old, model.TunnelDraining)
				p.rotations++
			}
			p.pending = nil
			delete(p.failed, m.cand.print)
			p.lastFail = nil
			p.backoff, p.retryAt = 0, time.Time{}
			p.opts.Logger.Info("tunnel active", "tunnel", m.t.info.Name, "id", m.t.info.ID)
		}
	}
	p.mu.Unlock()
	if !wanted {
		m.t.Close()
		p.opts.Verifier.ForgetTunnel(m.t.info.ID)
		p.mu.Lock()
		p.pending = nil
		p.mu.Unlock()
	} else if replacing {
		p.emit(model.EventInfo, "tunnel", "rotated", m.t.info.Name, fmt.Sprintf("Moved from %s to %s.", old.t.info.Name, m.t.info.Name))
	} else {
		p.emit(model.EventInfo, "tunnel", "active", m.t.info.Name, fmt.Sprintf("Connected to %s.", m.t.info.Name))
	}
	return wanted
}

// planLocked returns the next tunnel to build, if one is needed now.
func (p *Pool) planLocked(now time.Time) (c candidate, old *member, ok bool) {
	if len(p.live) < p.wantLocked() {
		if c, ok, _ := p.pickLocked(nil, nil); ok {
			return c, nil, true
		}
	}
	for _, m := range p.live {
		if !m.stale && now.Before(m.nextRotate) {
			continue
		}
		c, ok, busy := p.pickLocked(m, nil)
		if ok {
			return c, m, true
		}
		if !busy {
			// Nowhere else to go: keep the tunnel rather than rebuild it.
			m.nextRotate = now.Add(jitter(p.cfg.MinInterval.D(), p.cfg.MaxInterval.D()))
		}
	}
	return candidate{}, nil, false
}

// manage keeps the wanted number of verified tunnels and rotates them.
func (p *Pool) manage() {
	defer p.loops.Done()
	timer := time.NewTimer(0)
	defer timer.Stop()
	for p.ctx.Err() == nil {
		if p.step() {
			continue
		}
		timer.Reset(p.idleFor())
		select {
		case <-p.ctx.Done():
		case <-p.wake:
		case <-timer.C:
		}
	}
}

// step makes at most one build attempt and reports whether it made progress.
func (p *Pool) step() bool {
	select {
	case p.op <- struct{}{}:
	case <-p.ctx.Done():
		return false
	}
	defer func() { <-p.op }()

	p.mu.Lock()
	now := time.Now()
	var attempt *buildAttempt
	var old *member
	if !now.Before(p.retryAt) {
		p.retryAt = time.Time{}
		if c, replacing, ok := p.planLocked(now); ok {
			attempt, old = p.reserveBuildLocked(p.ctx, c), replacing
		}
	}
	p.mu.Unlock()

	progressed := false
	if attempt != nil {
		m, err := p.build(attempt, true)
		if err == nil {
			progressed = p.install(m, old)
		}
	}
	p.verifyDirect()
	return progressed
}

// verifyDirect admits host egress, when allowed at startup and no tunnel is up.
func (p *Pool) verifyDirect() {
	p.mu.Lock()
	due := p.direct != nil && !p.directOK && len(p.live) == 0 && !time.Now().Before(p.directAt)
	p.mu.Unlock()
	if !due {
		return
	}
	ctx, cancel := context.WithTimeout(p.ctx, p.opts.VerifyTimeout)
	defer cancel()
	err := p.opts.Verifier.VerifyTunnel(ctx, p.direct)
	if report, ok := p.opts.Verifier.RouteReport(directID); err == nil && ok && report.Fault != "" {
		err = routeFault(&report)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if err != nil {
		p.directAt = time.Now().Add(p.opts.RetryMax)
		p.opts.Logger.Warn("direct egress failed verification", "error", err)
		return
	}
	p.directOK = true
	p.opts.Logger.Warn("no VPN tunnel is up: using direct egress (--allow-direct-egress)")
}

func (p *Pool) idleFor() time.Duration {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := time.Now()
	next := now.Add(time.Hour)
	earlier := func(t time.Time) {
		if t.After(now) && t.Before(next) {
			next = t
		}
	}
	earlier(p.retryAt)
	earlier(p.directAt)
	for _, m := range p.live {
		earlier(m.nextRotate)
	}
	return next.Sub(now)
}

// RotateNow replaces one tunnel (the one due soonest), make-before-break. On
// error the current tunnels stay.
func (p *Pool) RotateNow(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer context.AfterFunc(p.ctx, cancel)()

	select {
	case p.op <- struct{}{}:
	case <-ctx.Done():
		return fmt.Errorf("rotate: %w", ctx.Err())
	}
	defer func() { <-p.op }()

	tried := map[string]bool{}
	var last error
	for {
		p.mu.Lock()
		if p.closed || !p.started {
			p.mu.Unlock()
			return errors.New("rotate: vpn pool is not running")
		}
		var old *member
		for _, m := range p.live {
			if old == nil || m.nextRotate.Before(old.nextRotate) {
				old = m
			}
		}
		c, ok, busy := p.pickLocked(old, tried)
		var attempt *buildAttempt
		if ok {
			attempt = p.reserveBuildLocked(ctx, c)
		}
		p.mu.Unlock()

		switch {
		case ok:
			m, err := p.build(attempt, false)
			if err == nil && p.install(m, old) {
				return nil
			}
			if err == nil {
				err = errors.New("configuration changed during rotation")
			}
			tried[c.print], last = true, err
			if ctx.Err() != nil {
				return fmt.Errorf("rotate: %w", ctx.Err())
			}
		case busy:
			select {
			case <-ctx.Done():
				return fmt.Errorf("rotate: waiting for an endpoint: %w", ctx.Err())
			case <-time.After(10 * time.Millisecond):
			}
		case last != nil:
			return fmt.Errorf("rotate: no candidate verified: %w", last)
		default:
			return errors.New("rotate: no other endpoint is configured")
		}
	}
}

// healthState tracks unanswered traffic between checks.
type healthState struct {
	started bool
	rx, tx  uint64
	txAtRx  uint64    // tx when rx last moved
	since   time.Time // first unanswered data
}

// check returns why the tunnel is dead, or "".
func (h *healthState) check(s wgStats, now time.Time, keepalive, interval, stall, stale time.Duration) string {
	if !h.started || s.rx != h.rx {
		*h = healthState{started: true, rx: s.rx, tx: s.tx, txAtRx: s.tx}
		return ""
	}
	// Empty keepalives (32 bytes) are never answered, so only more than that
	// counts as data awaiting a reply.
	if h.since.IsZero() && s.tx-h.tx > 32*uint64(1+interval/keepalive) {
		h.since = now
	}
	h.tx = s.tx
	if !h.since.IsZero() && now.Sub(h.since) >= stall {
		return "sent data received no reply"
	}
	if s.tx > h.txAtRx && now.Sub(s.handshake) > stale {
		return "handshake is stale"
	}
	return ""
}

// monitor fails tunnels that stopped passing traffic.
func (p *Pool) monitor() {
	defer p.loops.Done()
	tick := time.NewTicker(p.opts.HealthInterval)
	defer tick.Stop()
	for {
		select {
		case <-p.ctx.Done():
			return
		case <-tick.C:
		}
		p.mu.Lock()
		members := slices.Clone(p.live)
		p.mu.Unlock()
		for _, m := range members {
			s, err := m.t.stats()
			p.mu.Lock()
			reason := ""
			// A tunnel retired meanwhile may report anything.
			if !p.closed && slices.Contains(p.live, m) {
				if err != nil {
					reason = "could not read the WireGuard device state"
				} else {
					reason = m.health.check(s, time.Now(), m.t.keepalive, p.opts.HealthInterval, p.opts.StallAfter, p.opts.StaleAfter)
				}
				if reason != "" {
					p.failLocked(m, connectionFault{Code: model.FaultStalled, Detail: reason})
				}
			}
			p.mu.Unlock()
			if reason != "" {
				p.emitTunnelFailure(m.t.info.Name, model.FaultStalled, reason)
			}
		}
	}
}
