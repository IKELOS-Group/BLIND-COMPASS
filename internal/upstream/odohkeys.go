package upstream

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"blind-compass/internal/model"
)

const (
	odohWellKnown = "/.well-known/odohconfigs"

	odohRefreshAfter = 12 * time.Hour // fetch a successor from here on
	odohMaxAge       = 24 * time.Hour // never use a key older than this
	odohFetchRetry   = time.Minute    // between fetches of a target on one tunnel
	odohFetchTimeout = 5 * time.Second
	odohConfirmMin   = 2 * time.Minute
	odohConfirmMax   = 10 * time.Minute
	odohCoolingOff   = time.Hour
)

var (
	errNoODoHKey  = errors.New("no ODoH target key is usable on this tunnel")
	errDirectODoH = errors.New("ODoH requires a VPN tunnel")
)

func isODoHKeyFailure(err error) bool {
	var status httpStatus
	return errors.Is(err, errODoHDecrypt) || (errors.As(err, &status) && status == http.StatusUnauthorized)
}

// An exit's instance ID can change on reconnect. Either a matching server
// name or a shared endpoint network is enough to rule out independence.
type odohExit struct {
	name string
	addr netip.Addr
}

func exitIdentity(info model.TunnelInfo) odohExit {
	return odohExit{strings.ToLower(strings.TrimSpace(info.Name)), info.EndpointAddr.Unmap().WithZone("")}
}

func (x odohExit) valid() bool { return x.name != "" && x.addr.IsValid() && !x.addr.IsUnspecified() }

func (x odohExit) same(y odohExit) bool {
	return x.name == y.name || x.addr == y.addr || x.sameNetwork(y)
}

func (x odohExit) sameNetwork(y odohExit) bool {
	return x.valid() && y.valid() && networkPrefix(x.addr) == networkPrefix(y.addr)
}

type odohVote struct {
	exit    odohExit
	config  *odohConfig
	fetched time.Time
}

// Each target holds at most two votes in a pending round and the two votes
// supporting its trusted key. After two exits disagree, one further vote
// either confirms a key or ends the round.
type odohTrust struct {
	trusted       [2]odohVote // oldest confirming fetch first
	pending       []odohVote
	lastAttempt   time.Time
	confirmAfter  time.Time
	cooldownUntil time.Time
	fetching      bool
	suspect       *odohConfig // needs an independent check after a relay failure
}

func odohAuthority(host string) string {
	name, port := hostPort(host)
	return fmt.Sprintf("%s:%d", strings.ToLower(strings.TrimSuffix(name, ".")), port)
}

func sameODoHKey(a, b *odohConfig) bool {
	kemA, kdfA, aeadA := a.suite.Params()
	kemB, kdfB, aeadB := b.suite.Params()
	return kemA == kemB && kdfA == kdfB && aeadA == aeadB &&
		bytes.Equal(a.keyID, b.keyID) && bytes.Equal(a.key, b.key)
}

func (k *odohTrust) usable(now time.Time) *odohConfig {
	if k == nil || now.Sub(k.trusted[0].fetched) >= odohMaxAge {
		return nil
	}
	return k.trusted[0].config
}

func (e *Engine) usableKeyLocked(host string, info model.TunnelInfo) *odohConfig {
	if info.Direct {
		return nil
	}
	return e.keys[odohAuthority(host)].usable(e.opts.ODoHNow())
}

func (k *odohTrust) expirePending(now time.Time) {
	k.pending = slices.DeleteFunc(k.pending, func(v odohVote) bool {
		return now.Sub(v.fetched) >= odohMaxAge
	})
}

func (k *odohTrust) observed(exit odohExit) bool {
	return slices.ContainsFunc(k.pending, func(v odohVote) bool { return exit.same(v.exit) })
}

func (e *Engine) shouldFetchLocked(t *tunnel, host string) bool {
	now, exit := e.opts.ODoHNow(), exitIdentity(t.info)
	if t.info.Direct || !exit.valid() || now.Sub(t.keyTried[odohAuthority(host)].at) < odohFetchRetry {
		return false
	}
	k := e.keys[odohAuthority(host)]
	if k == nil {
		return true
	}
	if k.fetching || now.Sub(k.lastAttempt) < odohFetchRetry || now.Before(k.cooldownUntil) || now.Before(k.confirmAfter) {
		return false
	}
	if k.suspect != nil {
		return true
	}
	if k.usable(now) != nil && now.Sub(k.trusted[0].fetched) < odohRefreshAfter {
		return false
	}
	k.expirePending(now)
	if !k.observed(exit) {
		return true
	}
	// A lone vote needs an independent exit. Once exits disagree, favour a
	// third exit, but let the original exits recheck a possible rotation if
	// those are the only exits available.
	if len(k.pending) < 2 {
		return false
	}
	for _, other := range e.tunnels {
		x := exitIdentity(other.info)
		if e.set.odohReserve(other.info) != 0 && x.valid() && !k.observed(x) &&
			slices.ContainsFunc(other.routes, isDNSCrypt) {
			return false
		}
	}
	return true
}

func (e *Engine) confirmationDelay() time.Duration {
	lo, hi := e.opts.ODoHConfirmMin, e.opts.ODoHConfirmMax
	n, err := rand.Int(rand.Reader, big.NewInt(int64(hi-lo)+1))
	if err != nil {
		panic(err) // crypto/rand does not fail on supported systems
	}
	return lo + time.Duration(n.Int64())
}

// observeKeyLocked returns whether agreement changed the usable key and
// whether a further mismatch after two exits disagreed triggered cooling off.
func (e *Engine) observeKeyLocked(k *odohTrust, vote odohVote) (changed, cooldown bool) {
	now := vote.fetched
	before := k.usable(now)
	k.expirePending(now)
	disputed := len(k.pending) == 2
	k.pending = slices.DeleteFunc(k.pending, func(v odohVote) bool { return vote.exit.same(v.exit) })
	for _, v := range k.pending {
		if sameODoHKey(v.config, vote.config) {
			k.trusted = [2]odohVote{v, vote}
			if k.suspect != nil && !sameODoHKey(k.suspect, vote.config) {
				k.suspect = nil
			}
			k.pending = nil
			k.confirmAfter = time.Time{}
			return before == nil || !sameODoHKey(before, vote.config), false
		}
	}
	if disputed {
		k.pending = nil
		k.confirmAfter = time.Time{}
		k.cooldownUntil = now.Add(odohCoolingOff)
		return false, true
	}
	k.pending = append(k.pending, vote)
	k.confirmAfter = now.Add(e.confirmationDelay())
	select {
	case e.odohWake <- struct{}{}:
	default:
	}
	return false, false
}

// A missed deadline is retried by maintenance or when a new tunnel appears.
func (e *Engine) nextODoHConfirmationLocked() time.Duration {
	now := e.opts.ODoHNow()
	var next time.Duration
	for _, k := range e.keys {
		if k.confirmAfter.IsZero() {
			continue
		}
		deadline := k.confirmAfter
		if spacing := k.lastAttempt.Add(odohFetchRetry); deadline.Before(spacing) {
			deadline = spacing
		}
		d := deadline.Sub(now)
		if d > 0 && (next == 0 || d < next) {
			next = d
		}
	}
	return next
}

// checkKeyAfterRelayFailure schedules a fresh fetch from the target itself.
func (e *Engine) checkKeyAfterRelayFailure(host string, c *odohConfig, refill bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	k := e.keys[odohAuthority(host)]
	if k == nil || k.trusted[0].config == nil || !sameODoHKey(k.trusted[0].config, c) {
		return
	}
	if k.suspect == nil {
		k.suspect = c
		if refill {
			for _, t := range e.tunnels {
				if e.odohWorkLocked(t) {
					e.startFillLocked(t)
				}
			}
		}
	}
}

func (e *Engine) keysChangedLocked(refill bool, except *tunnel) {
	for _, t := range e.tunnels {
		e.dropRoutesLocked(t, func(r *route) bool { return !e.keyedLocked(t.info, r) })
		if refill && t != except {
			e.startFillLocked(t)
		}
	}
}

// keyedLocked reports whether r has what it needs to send on tunnelID.
func (e *Engine) keyedLocked(info model.TunnelInfo, r *route) bool {
	return !isODoH(r) || e.usableKeyLocked(r.resolver.stamp.Host, info) != nil
}

// odohReserve reserves one slot for DNSCrypt hostname lookups at every share.
func (s settings) odohReserve(info model.TunnelInfo) int {
	if info.Direct || s.odohShare == 0 || s.poolSize < 2 || !s.policy.threeHop ||
		!slices.Contains(s.protocols, protoODoH) {
		return 0
	}
	return min(s.poolSize-1, max(1, s.poolSize*s.odohShare/100))
}

// targetsLocked lists the ODoH targets whose keys are wanted.
func (e *Engine) targetsLocked() (out []*server) {
	for _, s := range e.resolvers {
		if s.protocol() == protoODoH && s.operator != "" && !slices.Contains(e.set.policy.exclude, s.operator) {
			out = append(out, s)
		}
	}
	return out
}

// odohWorkLocked reports whether a full pool still has ODoH business on t.
func (e *Engine) odohWorkLocked(t *tunnel) bool {
	reserve := e.set.odohReserve(t.info)
	if reserve == 0 || !slices.ContainsFunc(t.routes, isDNSCrypt) {
		return false
	}
	short := countODoH(e.set.primaries(t.routes)) < reserve || !e.hasServingPairLocked(t)
	return slices.ContainsFunc(e.targetsLocked(), func(s *server) bool {
		return e.shouldFetchLocked(t, s.stamp.Host) || (short && e.usableKeyLocked(s.stamp.Host, t.info) != nil)
	})
}

func isODoH(r *route) bool { return r.resolver.protocol() == protoODoH }

func isDNSCrypt(r *route) bool { return r.resolver.protocol() == protoDNSCrypt }

func countODoH(routes []*route) (n int) {
	for _, r := range routes {
		if isODoH(r) {
			n++
		}
	}
	return n
}

type keyAttempt struct {
	at  time.Time
	err error
}

// fetchKeys reserves a target globally before I/O. All exits share its
// one-minute spacing, even on failure, rebenchmark, or key rejection.
func (e *Engine) fetchKeys(ctx context.Context, t *tunnel, d model.TunnelDialer) {
	type fetch struct {
		target   *server
		state    *odohTrust
		checking *odohConfig
		exit     odohExit
	}
	e.mu.Lock()
	if d.Info().Direct || e.set.odohReserve(t.info) == 0 || !slices.ContainsFunc(t.routes, isDNSCrypt) {
		e.mu.Unlock()
		return
	}
	var due []fetch
	for _, s := range e.targetsLocked() {
		if !e.shouldFetchLocked(t, s.stamp.Host) {
			continue
		}
		authority, now := odohAuthority(s.stamp.Host), e.opts.ODoHNow()
		k := e.keys[authority]
		if k == nil {
			k = &odohTrust{}
			e.keys[authority] = k
		}
		k.fetching, k.lastAttempt = true, now
		t.keyTried[authority] = keyAttempt{at: now}
		due = append(due, fetch{s, k, k.suspect, exitIdentity(d.Info())})
	}
	e.mu.Unlock()
	var wg sync.WaitGroup
	for _, f := range due {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, cancel := context.WithTimeout(ctx, odohFetchTimeout)
			defer cancel()
			cfg, err := e.fetchKey(c, t, d, f.target)
			e.mu.Lock()
			defer e.mu.Unlock()
			now := e.opts.ODoHNow()
			// Space the next fetch from completion, including time spent
			// resolving the target or waiting for an unsuccessful request.
			f.state.fetching, f.state.lastAttempt = false, now
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				authority := odohAuthority(f.target.stamp.Host)
				attempt := t.keyTried[authority]
				attempt.err = err
				t.keyTried[authority] = attempt
				return
			}
			rotated := false
			if f.checking != nil && f.checking == f.state.suspect {
				f.state.suspect = nil
				if sameODoHKey(f.checking, cfg) {
					return
				}
				// A direct fetch confirmed a change. Start a new round with
				// this vote, and require an independent exit to confirm it.
				rotated = true
				f.state.trusted = [2]odohVote{}
				f.state.pending = nil
			}
			changed, cooldown := e.observeKeyLocked(f.state, odohVote{f.exit, cfg, now})
			if cooldown {
				e.odohDisagreement(f.target)
			}
			if changed || rotated {
				e.keysChangedLocked(true, t)
			}
		}()
	}
	wg.Wait()
}

// fetchKey resolves the target over admitted DNSCrypt routes and verifies TLS.
func (e *Engine) fetchKey(ctx context.Context, t *tunnel, d model.TunnelDialer, target *server) (*odohConfig, error) {
	info := d.Info()
	if info.Direct {
		return nil, errDirectODoH
	}
	operator := normOperator(info.Operator)
	if operator == "" || target.operator == "" || operator == target.operator {
		return nil, errors.New("VPN and target operators must differ for a key fetch")
	}
	stamp := Stamp{Host: target.stamp.Host, Path: odohWellKnown}
	hop, err := e.hop(ctx, t, d, stamp)
	if err != nil {
		return nil, networkResolutionError("resolver", err)
	}
	e.mu.Lock()
	p := e.set.policy
	e.mu.Unlock()
	if err := p.allowsNetworks([]networkHop{vpnNetwork(info), hopNetwork("resolver", target, hop.addrs)}, false); err != nil {
		return nil, err
	}
	var raw []byte
	if e.opts.ODoHConfigs != nil {
		raw, err = e.opts.ODoHConfigs(ctx, stamp.Host)
	} else {
		raw, err = hop.get(ctx, d, e.opts.RootCAs)
	}
	if err != nil {
		return nil, fmt.Errorf("fetch target key: %w", err)
	}
	cfg, err := parseODoHConfigs(raw)
	if err != nil {
		return nil, fmt.Errorf("target key: %w", err)
	}
	return cfg, nil
}

// odohStatusLocked reports the key state of each ODoH target wanted on the tunnel.
func (e *Engine) odohStatusLocked(t *tunnel) (out []model.RouteStatus) {
	if e.set.odohReserve(t.info) == 0 {
		return nil
	}
	status := func(name, operator string) model.RouteStatus {
		return model.RouteStatus{
			RouteInfo: model.RouteInfo{TunnelID: t.info.ID, TunnelName: t.info.Name, VPNOperator: t.info.Operator,
				Resolver: name, ResolverOperator: operator, Protocol: protoODoH},
			State: routeQuarantined,
		}
	}
	if e.opts.ODoHConfigs == nil && !slices.Contains(e.set.protocols, protoDNSCrypt) {
		row := status("", "")
		row.Reason = `ODoH needs "dnscrypt" in protocols as well: without it no hostname can be resolved`
		return append(out, row)
	}
	now := e.opts.ODoHNow()
	for _, s := range e.targetsLocked() {
		authority := odohAuthority(s.stamp.Host)
		k := e.keys[authority]
		row := status(s.name, s.operator)
		if k.usable(now) != nil {
			row.State = "trusted"
			row.KeyConfirmedAt = k.trusted[1].fetched
			row.KeyRefreshAt = k.trusted[0].fetched.Add(odohRefreshAfter)
			row.KeyExpiresAt = k.trusted[0].fetched.Add(odohMaxAge)
			out = append(out, row)
			continue
		}
		reason := "waiting: target key not fetched yet (needs an admitted DNSCrypt route)"
		switch {
		case k != nil && now.Before(k.cooldownUntil):
			reason = "ODoH target key is untrusted after repeated disagreement between exits"
		case t.keyTried[authority].err != nil:
			reason = "waiting: " + t.keyTried[authority].err.Error()
		case k != nil && len(k.pending) > 0:
			reason = "waiting: target key needs a matching fetch from a distinct VPN exit"
			if e.onlySameNetworkExitsLocked(k) {
				reason += " (other exits are in the same network)"
			}
		case k != nil:
			reason = "waiting: no current target key has agreement from two distinct VPN exits"
		}
		row.Reason = reason
		out = append(out, row)
	}
	return out
}

func (e *Engine) onlySameNetworkExitsLocked(k *odohTrust) bool {
	sameNetwork := false
	for _, t := range e.tunnels {
		x := exitIdentity(t.info)
		if e.set.odohReserve(t.info) == 0 || !x.valid() {
			continue
		}
		if !k.observed(x) {
			return false
		}
		sameNetwork = sameNetwork || slices.ContainsFunc(k.pending, func(v odohVote) bool {
			return x.name != v.exit.name && x.addr != v.exit.addr && x.sameNetwork(v.exit)
		})
	}
	return sameNetwork
}
