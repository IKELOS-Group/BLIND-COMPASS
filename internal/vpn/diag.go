package vpn

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"blind-compass/internal/model"
)

type connectionFault model.Fault

func (f *connectionFault) Error() string { return f.Detail }

func routeFault(r *model.RouteReport) *connectionFault {
	f := &connectionFault{Code: model.FaultNoRoutes, Detail: "route verification did not admit any routes", Routes: r}
	if r == nil {
		return f
	}
	rejected := r.Tested - r.Admitted
	switch {
	case r.Fault == model.FaultVPNNetworkUnknown:
		f.Code, f.Detail = r.Fault, "the VPN endpoint ASN is unknown"
	case r.Fault == model.FaultVPNNetworkOverlap:
		f.Code, f.Detail = r.Fault, "the VPN endpoint shares a network with every otherwise eligible route"
	case r.Eligible == 0:
		f.Code, f.Detail = model.FaultFewOperators, "the hop rules leave no eligible relay and resolver pairs"
	case r.Admitted > 0 && r.Fault == model.FaultInsufficientDisjointRoutes:
		f.Code, f.Detail = r.Fault, "route verification did not admit an operator-disjoint pair"
	case r.TooSlow > 0 && r.TooSlow >= rejected-r.TooSlow:
		f.Code, f.Detail = model.FaultSlowRoutes, "too many routes exceeded the latency limit"
	}
	return f
}

func (p *Pool) recordFaultLocked(c candidate, failure connectionFault) *model.Fault {
	f := model.Fault(failure)
	f.At = time.Now()
	f.Count = p.failed[c.print].Count + 1
	p.failed[c.print] = f
	return &f
}

func copyFault(f *model.Fault) *model.Fault {
	out := *f
	if f.Routes != nil {
		report := *f.Routes
		out.Routes = &report
	}
	return &out
}

func (p *Pool) emit(level model.EventLevel, kind, code, server, message string) {
	if p.opts.Event != nil {
		p.opts.Event(model.Event{Level: level, Kind: kind, Code: code, Subject: server, Message: message})
	}
}

func (p *Pool) emitTunnelFailure(server string, code model.FaultCode, reason string) {
	p.emit(model.EventWarn, "tunnel", string(code), server, fmt.Sprintf("%s stopped serving lookups: %s.", server, reason))
}

// Servers shows one state per configured server, in candidate order.
func (p *Pool) Servers() []model.ServerStatus {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]model.ServerStatus, 0, len(p.cands))
	for _, c := range p.cands {
		s := model.ServerStatus{
			Name: c.profile.Name, Operator: c.profile.Operator, Mullvad: c.mullvad,
			Country: c.country, City: c.cityCode, CityName: c.city, Owned: c.owned,
			Endpoint: c.profile.Endpoint, State: model.ServerIdle,
		}
		if f, ok := p.failed[c.print]; ok {
			s.State, s.Fault = model.ServerFailed, copyFault(&f)
		}
		var retired *member
		for m := range p.draining {
			if c.sameServer(m.cand) && (retired == nil || m.since.After(retired.since)) {
				retired = m
			}
		}
		if retired != nil {
			s.TunnelID = retired.t.info.ID
			s.State = string(retired.state)
		}
		if a := p.pending; a != nil && c.sameServer(a.cand) {
			s.State, s.TunnelID = string(a.status.State), a.status.ID
		}
		if test := p.testing; test != nil && c.print == test.cand.print {
			s.State, s.TunnelID = model.ServerTesting, test.tunnelID
		}
		for _, m := range p.live {
			if c.sameServer(m.cand) {
				s.State, s.TunnelID = model.ServerExit, m.t.info.ID
				break
			}
		}
		out = append(out, s)
	}
	return out
}

func (c candidate) sameServer(other candidate) bool {
	return c.mullvad == other.mullvad && c.profile.Name == other.profile.Name
}

// PreviewServers evaluates draft filters using a single catalog snapshot.
func (p *Pool) PreviewServers(c model.VPNConfig) (model.ServerPreview, error) {
	var out model.ServerPreview
	for _, pr := range c.Profiles {
		if !pr.Disabled {
			out.Profiles++
		}
	}
	out.Servers = out.Profiles
	if c.Mullvad == nil || c.Mullvad.Disabled {
		return out, nil
	}
	m := *c.Mullvad
	if err := validateMullvadFilters(m); err != nil {
		return model.ServerPreview{}, err
	}
	p.mu.Lock()
	haMode, l := p.haMode, p.catalog.list.Load()
	p.mu.Unlock()
	matches := l.matching(m)
	if haMode == model.HAPrimary || haMode == model.HASecondary {
		total := len(matches)
		out.MullvadTotal = &total
		matches = mullvadShare(matches, haMode)
		if total > 0 && len(matches) == 0 {
			out.MullvadNoMatch = "The HA pair shares matching Mullvad servers between its two nodes, and this node's share is empty."
		}
	}
	out.Servers += len(matches)
	out.Locations = l.locations(matches)
	count := func(m model.MullvadConfig) int { return len(mullvadShare(l.matching(m), haMode)) }
	if len(m.Countries) > 0 || len(m.Cities) > 0 {
		without := m
		without.Countries, without.Cities = nil, nil
		out.Without = append(out.Without, model.FilterEffect{Filter: "places", Servers: count(without)})
	}
	if m.OwnedOnly {
		without := m
		without.OwnedOnly = false
		out.Without = append(out.Without, model.FilterEffect{Filter: "owned_only", Servers: count(without)})
	}
	if m.MaxDistanceKM > 0 {
		without := m
		without.MaxDistanceKM = 0
		out.Without = append(out.Without, model.FilterEffect{Filter: "distance", Servers: count(without)})
	}
	countries, cities := map[string]bool{}, map[string]bool{}
	for code := range l.Locations {
		country, city, _ := strings.Cut(code, "-")
		countries[country] = true
		cities[city], cities[code] = true, true
	}
	for _, country := range m.Countries {
		if !countries[strings.ToLower(country)] {
			out.Unknown = append(out.Unknown, country)
		}
	}
	for _, city := range m.Cities {
		if !cities[strings.ToLower(city)] {
			out.Unknown = append(out.Unknown, city)
		}
	}
	return out, nil
}

var errTestConfigChanged = errors.New("VPN configuration changed during the server test")

type serverTest struct {
	cand     candidate
	tunnelID string
	cancel   context.CancelCauseFunc
	done     chan struct{}
}

// TestServer verifies one tunnel outside the set that Acquire can lease.
func (p *Pool) TestServer(ctx context.Context, name string) (model.ServerTest, error) {
	p.mu.Lock()
	test, info, ctx, err := p.beginTestLocked(ctx, name)
	p.mu.Unlock()
	if err != nil {
		return model.ServerTest{}, err
	}
	start := time.Now()
	m, report, failure := p.connect(ctx, info, test.cand, true, func(model.TunnelState) {
		p.mu.Lock()
		test.tunnelID = info.ID
		p.mu.Unlock()
	})
	if failure == nil {
		m.t.Close()
		p.opts.Verifier.ForgetTunnel(info.ID)
	}

	p.mu.Lock()
	result := model.ServerTest{Name: name, OK: failure == nil, Routes: report, TotalMillis: millis(time.Since(start))}
	if m != nil {
		result.HandshakeMillis = millis(m.rtt)
	}
	err = context.Cause(ctx)
	test.cancel(nil)
	if err == nil {
		if failure == nil {
			delete(p.failed, test.cand.print)
			if p.lastFail != nil && p.lastFail.Name == name && p.lastFail.Endpoint == test.cand.profile.Endpoint {
				p.lastFail = nil
			}
		} else {
			result.Fault = copyFault(p.recordFaultLocked(test.cand, *failure))
			result.Routes = result.Fault.Routes
		}
	}
	p.testing = nil
	close(test.done)
	p.mu.Unlock()
	p.kick()
	if err != nil {
		return model.ServerTest{}, err
	}
	if failure == nil {
		p.emit(model.EventInfo, "server", "test_ok", name, fmt.Sprintf("%s passed the tunnel and route tests.", name))
	} else {
		p.emit(model.EventWarn, "server", "test_failed", name, fmt.Sprintf("Test of %s failed: %s.", name, failure.Detail))
	}
	return result, nil
}

func (p *Pool) beginTestLocked(ctx context.Context, name string) (*serverTest, model.TunnelInfo, context.Context, error) {
	var info model.TunnelInfo
	if p.closed {
		return nil, info, ctx, errPoolClosed
	}
	if p.testing != nil {
		return nil, info, ctx, model.ErrBusy
	}
	if err := ctx.Err(); err != nil {
		return nil, info, ctx, err
	}
	i := slices.IndexFunc(p.cands, func(c candidate) bool { return c.profile.Name == name })
	if i < 0 {
		return nil, info, ctx, model.ErrUnknownServer
	}
	c := p.cands[i]
	inUse := func(other candidate) bool { return c.sameServer(other) || c.endpoint == other.endpoint }
	if p.pending != nil && inUse(p.pending.cand) {
		return nil, info, ctx, model.ErrServerInUse
	}
	for _, m := range p.live {
		if inUse(m.cand) {
			return nil, info, ctx, model.ErrServerInUse
		}
	}
	for m := range p.draining {
		if inUse(m.cand) {
			return nil, info, ctx, model.ErrServerInUse
		}
	}
	ctx, cancel := context.WithCancelCause(ctx)
	test := &serverTest{cand: c, cancel: cancel, done: make(chan struct{})}
	p.testing = test
	return test, p.tunnelInfoLocked(c), ctx, nil
}

func millis(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }
