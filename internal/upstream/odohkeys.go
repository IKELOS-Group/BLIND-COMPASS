package upstream

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"blind-compass/internal/model"
)

// Why keys are tied to tunnels:
//
// ODoH queries reach a target through a relay, so the target never sees our VPN
// exit. Fetching its key does show it one. A target can hand every fetcher a
// different key, so queries sealed with a key fetched over exit X would tell it
// that they come from X. A key is therefore never used on the tunnel that
// fetched it: it waits for the next rotation, or for another scatter tunnel.
// The rule is applied when a route is paired and again on every send.

const (
	odohWellKnown = "/.well-known/odohconfigs"

	odohRefreshAfter = 12 * time.Hour // fetch a successor from here on
	odohMaxAge       = 24 * time.Hour // never use a key older than this
	odohFetchRetry   = time.Minute    // between fetches of a target on one tunnel
	odohFetchTimeout = 5 * time.Second
	odohKeysKept     = 4
)

var errNoODoHKey = errors.New("no ODoH target key is usable on this tunnel")

// odohKey is one fetched target key. fetchedBy is "" when the key came from
// Options.ODoHConfigs, which involves no tunnel.
type odohKey struct {
	config    *odohConfig
	fetchedBy string
	fetched   time.Time
	rejected  bool // the target answered 401
}

// usableKeyLocked returns the newest key for host that tunnelID may use.
func (e *Engine) usableKeyLocked(host, tunnelID string) *odohConfig {
	for _, k := range e.keys[host] {
		if !k.rejected && k.fetchedBy != tunnelID && time.Since(k.fetched) < odohMaxAge {
			return k.config
		}
	}
	return nil
}

// shouldFetchLocked reports whether t should fetch host's key now. Two tunnels
// must have fetched for every tunnel to have a key it may use, so fetching goes
// on until there are two recent ones.
func (e *Engine) shouldFetchLocked(t *tunnel, host string) bool {
	if time.Since(t.keyTried[host].at) < odohFetchRetry {
		return false
	}
	recent := 0
	for _, k := range e.keys[host] {
		if k.rejected || time.Since(k.fetched) >= odohRefreshAfter {
			continue
		}
		if k.fetchedBy == t.info.ID || e.opts.ODoHConfigs != nil {
			return false
		}
		recent++
	}
	return recent < 2
}

// storeKeyLocked keeps the newest key of each fetching tunnel, newest first.
func (e *Engine) storeKeyLocked(host, fetchedBy string, c *odohConfig) {
	keys := slices.DeleteFunc(e.keys[host], func(k *odohKey) bool { return k.fetchedBy == fetchedBy })
	keys = slices.Insert(keys, 0, &odohKey{config: c, fetchedBy: fetchedBy, fetched: time.Now()})
	e.keys[host] = keys[:min(len(keys), odohKeysKept)]
}

// keyRejected handles a 401: the key is no longer used anywhere, and routes left
// without one are dropped (not quarantined) until a successor is usable. Keys
// are only marked, so a relay faking a 401 cannot erase the cache.
func (e *Engine) keyRejected(host string, c *odohConfig, refill bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, k := range e.keys[host] {
		if bytes.Equal(k.config.keyID, c.keyID) {
			k.rejected = true
		}
	}
	// A 401 is worth an immediate refresh everywhere, but only once per retry
	// interval however many arrive.
	refresh := time.Since(e.rejectedAt[host]) >= odohFetchRetry
	if refresh {
		e.rejectedAt[host] = time.Now()
	}
	for _, x := range e.tunnels {
		if refresh {
			delete(x.keyTried, host)
		}
		x.routes = slices.DeleteFunc(x.routes, func(r *route) bool { return !e.keyedLocked(x.info.ID, r) })
		// A trace invalidates the rejected key too. Normal maintenance can
		// refill the pool without starting route probes from the trace.
		if refill {
			e.startFillLocked(x)
		}
	}
}

// keyedLocked reports whether r has what it needs to send on tunnelID.
func (e *Engine) keyedLocked(tunnelID string, r *route) bool {
	return r.resolver.protocol() != protoODoH || e.usableKeyLocked(r.resolver.stamp.Host, tunnelID) != nil
}

// odohReserveLocked is how many pool slots are meant for ODoH; 0 when off or
// when the only slot is needed for DNSCrypt.
func (e *Engine) odohReserveLocked() int {
	s := e.set
	if s.poolSize < 2 || !s.policy.threeHop || !slices.Contains(s.protocols, protoODoH) {
		return 0
	}
	if !slices.Contains(s.protocols, protoDNSCrypt) {
		return s.poolSize
	}
	return max(1, s.poolSize/3)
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
	reserve := e.odohReserveLocked()
	if reserve == 0 || !slices.ContainsFunc(t.routes, isDNSCrypt) {
		return false
	}
	short := countODoH(t.routes) < reserve
	return slices.ContainsFunc(e.targetsLocked(), func(s *server) bool {
		return e.shouldFetchLocked(t, s.stamp.Host) || (short && e.usableKeyLocked(s.stamp.Host, t.info.ID) != nil)
	})
}

func isDNSCrypt(r *route) bool { return r.resolver.protocol() == protoDNSCrypt }

func countODoH(routes []*route) (n int) {
	for _, r := range routes {
		if r.resolver.protocol() == protoODoH {
			n++
		}
	}
	return n
}

type keyAttempt struct {
	at  time.Time
	err error
}

// fetchKeys fetches, over t, the target keys that are due.
func (e *Engine) fetchKeys(ctx context.Context, t *tunnel, d model.TunnelDialer) {
	e.mu.Lock()
	var due []*server
	for _, s := range e.targetsLocked() {
		if e.shouldFetchLocked(t, s.stamp.Host) {
			t.keyTried[s.stamp.Host] = keyAttempt{at: time.Now()}
			due = append(due, s)
		}
	}
	e.mu.Unlock()
	var wg sync.WaitGroup
	for _, s := range due {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, cancel := context.WithTimeout(ctx, odohFetchTimeout)
			defer cancel()
			cfg, fetchedBy, err := e.fetchKey(c, t, d, s.stamp)
			e.mu.Lock()
			defer e.mu.Unlock()
			if err != nil {
				t.keyTried[s.stamp.Host] = keyAttempt{at: time.Now(), err: err}
				return
			}
			e.storeKeyLocked(s.stamp.Host, fetchedBy, cfg)
			// Other tunnels may use it at once.
			for _, x := range e.tunnels {
				if x != t {
					e.startFillLocked(x)
				}
			}
		}()
	}
	wg.Wait()
}

// fetchKey gets a target's config and names the tunnel that saw the target. The
// host is looked up over admitted DNSCrypt routes only, and TLS is verified in
// full.
func (e *Engine) fetchKey(ctx context.Context, t *tunnel, d model.TunnelDialer, target Stamp) (*odohConfig, string, error) {
	var raw []byte
	var fetchedBy string
	var err error
	if e.opts.ODoHConfigs != nil {
		raw, err = e.opts.ODoHConfigs(ctx, target.Host)
	} else {
		var hop httpsHop
		// The stamp's path is the query path; keys live at a fixed one.
		if hop, err = e.hop(ctx, t, d, Stamp{Host: target.Host, Path: odohWellKnown}); err == nil {
			fetchedBy = d.Info().ID
			raw, err = hop.get(ctx, d, e.opts.RootCAs)
		}
	}
	if err != nil {
		return nil, "", fmt.Errorf("fetch target key: %w", err)
	}
	cfg, err := parseODoHConfigs(raw)
	if err != nil {
		return nil, "", fmt.Errorf("target key: %w", err)
	}
	return cfg, fetchedBy, nil
}

// odohStatusLocked explains, per tunnel, every ODoH target that cannot be used.
func (e *Engine) odohStatusLocked(t *tunnel) (out []model.RouteStatus) {
	if e.odohReserveLocked() == 0 {
		return nil
	}
	add := func(name, operator, reason string) {
		out = append(out, model.RouteStatus{
			RouteInfo: model.RouteInfo{TunnelID: t.info.ID, TunnelName: t.info.Name, VPNOperator: t.info.Operator,
				Resolver: name, ResolverOperator: operator, Protocol: protoODoH},
			State:  routeQuarantined,
			Reason: reason,
		})
	}
	if e.opts.ODoHConfigs == nil && !slices.Contains(e.set.protocols, protoDNSCrypt) {
		add("", "", `ODoH needs "dnscrypt" in protocols as well: without it no hostname can be resolved`)
		return out
	}
	for _, s := range e.targetsLocked() {
		host := s.stamp.Host
		if e.usableKeyLocked(host, t.info.ID) != nil {
			continue
		}
		reason := "waiting: target key not fetched yet (needs an admitted DNSCrypt route)"
		switch {
		case t.keyTried[host].err != nil:
			reason = "waiting: " + t.keyTried[host].err.Error()
		case slices.ContainsFunc(e.keys[host], func(k *odohKey) bool { return k.fetchedBy == t.info.ID && !k.rejected }):
			reason = "waiting: the key was fetched on this tunnel, so another must use it first: " +
				"available after the next rotation, or with a second scatter tunnel"
		case len(e.keys[host]) > 0:
			reason = "waiting: no current key from another tunnel (rejected by the target or too old)"
		}
		add(s.name, s.operator, reason)
	}
	return out
}
