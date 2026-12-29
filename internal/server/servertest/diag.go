package servertest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"

	"blind-compass/internal/model"
)

// Scenarios are the states the devserver can show. Saving settings that really
// fix one moves the fake to healthy after connectDelay.
var Scenarios = []string{"ok", "nokey", "nomatch", "noreply", "slow", "fewoperators", "connecting", "manyservers"}

const (
	connectDelay = 1500 * time.Millisecond
	testDelay    = 900 * time.Millisecond
	slowBestMS   = 109
	mullvadKey   = "BAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQ="
)

// ScenarioConfig is the configuration a scenario starts from.
func ScenarioConfig(name string) (*model.Config, error) {
	if !slices.Contains(Scenarios, name) {
		return nil, fmt.Errorf("unknown scenario %q (want %s)", name, strings.Join(Scenarios, ", "))
	}
	c := Demo()
	c.VPN.Profiles = nil
	c.VPN.Mullvad = &model.MullvadConfig{PrivateKey: mullvadKey, Addresses: []string{"10.64.0.2/32"},
		Cities: []string{"dal", "txc", "hou"}, Port: 51820}
	switch name {
	case "nokey":
		c.VPN.Mullvad = nil
	case "nomatch":
		c.VPN.Mullvad.OwnedOnly = true
	case "fewoperators":
		c.Upstream.ExcludeOperators = []string{"cryptostorm", "scaleway", "tiarap", "inconnu", "meganerd"}
		c.Upstream.Protocols = []string{"dnscrypt"}
	case "manyservers":
		c.VPN.Mullvad.Cities = nil
	}
	return c, nil
}

// SetScenario selects how the fake behaves. Call it before Seed.
func (f *Fake) SetScenario(name string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.scenario = name
	f.events = nil
	now := time.Now()
	old := func(ago time.Duration, level model.EventLevel, kind, code, subject, msg string, count int) {
		f.eventID++
		f.events = append(f.events, model.Event{ID: f.eventID, First: now.Add(-ago - time.Duration(count-1)*40*time.Second),
			Last: now.Add(-ago), Count: count, Level: level, Kind: kind, Code: code, Subject: subject, Message: msg})
	}
	old(9*time.Minute, model.EventInfo, "daemon", "started", "", "Daemon started", 1)
	old(8*time.Minute, model.EventInfo, "config", "applied", "", "Settings applied", 1)
	switch name {
	case "nokey":
		old(7*time.Minute, model.EventError, "config", "no_source", "", "No VPN source is set", 1)
	case "nomatch":
		old(6*time.Minute, model.EventError, "server", "none", "", "No server matches these settings", 1)
	case "noreply":
		old(3*time.Minute, model.EventWarn, "server", "no_reply", "us-dal-wg-003", "us-dal-wg-003 did not answer the handshake in 5 s", 1)
		old(40*time.Second, model.EventError, "server", "no_reply", "us-dal-wg-001", "us-dal-wg-001 did not answer the handshake in 5 s", 4)
	case "slow":
		old(50*time.Second, model.EventInfo, "tunnel", "verifying", "us-dal-wg-001", "Tunnel up: us-dal-wg-001, handshake 14 ms", 2)
		old(21*time.Second, model.EventWarn, "route", "slow", "anon-kama → libredns", "anon-kama → libredns took 109 ms (median), over the 90 ms limit.", 1)
		old(20*time.Second, model.EventError, "tunnel", "slow_routes", "us-dal-wg-001", "Every route through us-dal-wg-001 is over the 90 ms limit", 3)
	case "fewoperators":
		old(20*time.Second, model.EventError, "tunnel", "few_operators", "us-dal-wg-001", "The hop rules leave no relay and resolver pair to test", 5)
	case "connecting":
		old(9*time.Second, model.EventWarn, "server", "no_reply", "us-hou-wg-003", "us-hou-wg-003 did not answer the handshake in 5 s", 1)
		old(2*time.Second, model.EventInfo, "tunnel", "connecting", "us-dal-wg-001", "Connecting to us-dal-wg-001", 1)
	default:
		old(5*time.Minute, model.EventWarn, "server", "no_reply", "us-hou-wg-003", "us-hou-wg-003 did not answer the handshake in 5 s", 1)
		old(4*time.Minute, model.EventInfo, "tunnel", "active", "us-dal-wg-001", "Tunnel up: us-dal-wg-001, handshake 14 ms", 1)
		old(2*time.Minute, model.EventWarn, "route", "quarantined", "anon-kama → libredns", "anon-kama → libredns quarantined: 142 ms, limit 90 ms", 12)
		old(time.Minute, model.EventInfo, "route", "tested", "us-dal-wg-001", "Routes tested: 5 of 6 usable", 1)
	}
}

// record adds an event, folding repeats. f.mu is held.
func (f *Fake) record(level model.EventLevel, kind, code, subject, msg string) {
	now := time.Now()
	for i := range f.events {
		e := &f.events[i]
		if e.Kind == kind && e.Code == code && e.Subject == subject {
			e.Count, e.Last, e.Message, e.Level = e.Count+1, now, msg, level
			return
		}
	}
	f.eventID++
	f.events = append(f.events, model.Event{ID: f.eventID, First: now, Last: now, Count: 1,
		Level: level, Kind: kind, Code: code, Subject: subject, Message: msg})
}

func (f *Fake) cat() []city {
	if f.scenario == "manyservers" {
		return manyCatalog
	}
	return catalog
}

// state is what the fake's data plane is doing. f.mu is held while it is built.
type state struct {
	servers []model.ServerStatus
	exit    int // index into servers, -1 if there is none
	phase   string
	fault   *model.Fault
}

const (
	phaseNone       = "none"
	phaseConnecting = "connecting"
	phaseUp         = "up"
	phaseFailed     = "failed"
)

func dataPlane(c *model.Config) string {
	b, _ := json.Marshal([]any{c.VPN, c.Upstream})
	return string(b)
}

func (f *Fake) state(c *model.Config) state {
	// Only the data plane's own sections restart it.
	if key := dataPlane(c); key != f.plane {
		if f.plane != "" {
			f.applied, f.saved = time.Now(), true
			f.record(model.EventInfo, "config", "applied", "", "Settings applied")
		}
		f.plane = key
	}
	st := state{exit: -1, phase: phaseNone}
	if mullvadOn(c.VPN) && c.VPN.Mullvad.PrivateKey != "" {
		st.servers = matching(f.cat(), *c.VPN.Mullvad)
	}
	st.servers = append(st.servers, profileServers(c.VPN)...)
	if len(st.servers) == 0 {
		return st
	}
	st.exit = f.exit % len(st.servers)
	st.phase = phaseUp
	st.fault = f.fault(c)
	switch {
	case time.Since(f.applied) < connectDelay, f.scenario == "connecting" && !f.saved:
		st.phase, st.fault = phaseConnecting, nil
	case st.fault != nil:
		st.phase = phaseFailed
	}
	if st.fault == nil && f.scenario == "connecting" && !f.saved {
		st.servers[min(1, len(st.servers)-1)].State = model.ServerFailed
		st.servers[min(1, len(st.servers)-1)].Fault = noReply(1)
	}
	return st
}

func noReply(count int) *model.Fault {
	return &model.Fault{Code: model.FaultNoReply, Detail: "no handshake within 5s", At: time.Now().Add(-40 * time.Second), Count: count}
}

// fault is why the scenario cannot work under c, or nil when c fixes it.
func (f *Fake) fault(c *model.Config) *model.Fault {
	u := c.Upstream
	at := f.applied
	if at.IsZero() {
		at = f.started
	}
	switch f.scenario {
	case "noreply":
		if mullvadOn(c.VPN) && c.VPN.Mullvad.Port == 51820 {
			x := noReply(4)
			x.At = at
			return x
		}
	case "slow":
		if u.MaxRTTMillis < slowBestMS {
			return &model.Fault{Code: model.FaultSlowRoutes, Detail: "no route within the latency limit", At: at, Count: 3,
				Routes: &model.RouteReport{Eligible: 24, Tested: 6, TooSlow: 6, BestMillis: slowBestMS, LimitMillis: float64(u.MaxRTTMillis)}}
		}
	case "fewoperators":
		if len(u.ExcludeOperators) > 1 && !slices.Contains(u.Protocols, "odoh") {
			return &model.Fault{Code: model.FaultFewOperators, Detail: "no eligible relay and resolver pair", At: at, Count: 5,
				Routes: &model.RouteReport{LimitMillis: float64(u.MaxRTTMillis)}}
		}
	}
	return nil
}

func (f *Fake) snapshot() (*model.Config, state) {
	c := f.cfg()
	f.mu.Lock()
	defer f.mu.Unlock()
	st := f.state(c)
	for i := range st.servers {
		s := &st.servers[i]
		switch {
		case i == st.exit && st.phase == phaseUp:
			s.State, s.TunnelID, s.Fault = model.ServerExit, f.tunnelID(s.Name), nil
		case i == st.exit && st.phase == phaseConnecting:
			s.State, s.Fault = model.ServerConnecting, nil
		case i == st.exit && st.phase == phaseFailed:
			s.State, s.Fault = model.ServerFailed, st.fault
		case s.Name == "us-hou-wg-003" && s.Fault == nil:
			s.State, s.Fault = model.ServerFailed, noReply(1)
		}
		if s.Name == f.testing {
			s.State = model.ServerTesting
		}
	}
	return c, st
}

func (f *Fake) tunnelID(name string) string { return fmt.Sprintf("%s-%d", name, f.rot) }

func (e egress) Status() model.EgressStatus {
	c, st := e.f.snapshot()
	e.f.mu.Lock()
	defer e.f.mu.Unlock()
	now := time.Now()
	out := model.EgressStatus{Mode: c.VPN.Mode, Rotations: e.f.rot}
	if st.exit < 0 {
		return out
	}
	s := st.servers[st.exit]
	t := model.TunnelStatus{TunnelInfo: model.TunnelInfo{ID: e.f.tunnelID(s.Name), Name: s.Name, Operator: s.Operator, Jurisdiction: s.Country},
		Endpoint: s.Endpoint, Since: now.Add(-4 * time.Minute)}
	switch st.phase {
	case phaseUp:
		t.State, t.RTTMillis, t.LastHandshake = model.TunnelActive, 14, now.Add(-20*time.Second)
		t.RxBytes, t.TxBytes, t.InFlight = 4_812_000, 1_204_000, 2
		out.Healthy, out.NextRotation = true, e.f.next
	case phaseConnecting:
		t.State = model.TunnelConnecting
	case phaseFailed:
		t.State, t.Fault, t.LastError = model.TunnelFailed, st.fault, st.fault.Detail
		out.RetryAt = e.f.started.Add(now.Sub(e.f.started).Truncate(20*time.Second) + 20*time.Second)
	}
	out.Tunnels = []model.TunnelStatus{t}
	return out
}

func (e egress) RotateNow(context.Context) error {
	e.f.mu.Lock()
	defer e.f.mu.Unlock()
	e.f.rot++
	e.f.exit++
	e.f.next = time.Now().Add(30 * time.Minute)
	e.f.record(model.EventInfo, "tunnel", "rotated", "", "Rotated to a new exit")
	return nil
}

var demoRoutes = []struct {
	relay, relayOp, resolver, resolverOp, proto string
	ms, loss                                    float64
	queries                                     uint64
}{
	{"anon-cs-dal", "cryptostorm", "quad9-dnscrypt", "quad9", "dnscrypt", 31, 0, 412},
	{"anon-tiarap", "tiarap", "cs-tx", "cryptostorm", "dnscrypt", 38, 0, 288},
	{"anon-scaleway", "scaleway", "nwps.fi", "nwps", "dnscrypt", 52, 0.4, 96},
	{"anon-inconnu", "inconnu", "dnscry.pt-dallas", "dnscry.pt", "dnscrypt", 57, 0, 71},
	{"anon-meganerd", "meganerd", "quad9-dnscrypt", "quad9", "dnscrypt", 74, 1.2, 22},
	{"anon-kama", "kama", "libredns", "libredns", "dnscrypt", 142, 12, 0},
}

func routeStatus(i int, tunnelID, tunnel string) model.RouteStatus {
	r := demoRoutes[i]
	return model.RouteStatus{RouteInfo: model.RouteInfo{TunnelID: tunnelID, TunnelName: tunnel, VPNOperator: "mullvad",
		Relay: r.relay, RelayOperator: r.relayOp, Resolver: r.resolver, ResolverOperator: r.resolverOp, Protocol: r.proto, RTTMillis: r.ms},
		State: "active", EWMAMillis: r.ms, LossPercent: r.loss, Queries: r.queries, Failures: uint64(float64(r.queries) * r.loss / 100),
		DNSSEC: true, LastProbe: time.Now().Add(-20 * time.Second)}
}

func (f *Fake) routes() []model.RouteStatus {
	c, st := f.snapshot()
	if st.exit < 0 || (st.phase != phaseUp && f.scenarioName() != "slow") || st.phase == phaseConnecting {
		return nil
	}
	f.mu.Lock()
	id := f.tunnelID(st.servers[st.exit].Name)
	f.mu.Unlock()
	var out []model.RouteStatus
	for i := range demoRoutes {
		r := routeStatus(i, id, st.servers[st.exit].Name)
		if st.phase == phaseFailed {
			r.EWMAMillis += slowBestMS - demoRoutes[0].ms
			r.RTTMillis, r.Queries, r.Failures = r.EWMAMillis, 0, 0
		}
		if limit := float64(c.Upstream.MaxRTTMillis); r.EWMAMillis > limit {
			r.State, r.Queries = "quarantined", 0
			r.Reason = fmt.Sprintf("%.0f ms is over the %.0f ms limit", r.EWMAMillis, limit)
		}
		out = append(out, r)
	}
	return out
}

func (f *Fake) scenarioName() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.scenario
}

// ---- diagnostics API ----

func (f *Fake) Events(limit int) []model.Event {
	f.snapshot() // a save that nobody has looked at yet still logs its event
	f.mu.Lock()
	defer f.mu.Unlock()
	out := slices.Clone(f.events)
	slices.SortStableFunc(out, func(a, b model.Event) int { return b.Last.Compare(a.Last) })
	return out[:min(max(limit, 0), len(out))]
}

func (f *Fake) Servers() []model.ServerStatus {
	_, st := f.snapshot()
	return st.servers
}

func (f *Fake) PreviewServers(c model.VPNConfig) (model.ServerPreview, error) {
	f.mu.Lock()
	cat := f.cat()
	f.mu.Unlock()
	return preview(cat, c), nil
}

func (f *Fake) MullvadLocations() []model.MullvadLocation {
	f.mu.Lock()
	defer f.mu.Unlock()
	return locations(f.cat())
}

func (f *Fake) TestServer(ctx context.Context, name string) (model.ServerTest, error) {
	c, st := f.snapshot()
	i := slices.IndexFunc(st.servers, func(s model.ServerStatus) bool { return s.Name == name })
	if i < 0 {
		return model.ServerTest{}, model.ErrUnknownServer
	}
	if i == st.exit && st.phase != phaseFailed {
		return model.ServerTest{}, model.ErrServerInUse
	}
	f.mu.Lock()
	if f.testing != "" {
		f.mu.Unlock()
		return model.ServerTest{}, model.ErrBusy
	}
	f.testing = name
	scenario, fault := f.scenario, f.fault(c)
	f.mu.Unlock()
	defer func() {
		f.mu.Lock()
		f.testing = ""
		f.mu.Unlock()
	}()
	select {
	case <-time.After(testDelay):
	case <-ctx.Done():
		return model.ServerTest{}, ctx.Err()
	}
	res := model.ServerTest{Name: name, OK: true, HandshakeMillis: 14 + float64(i%9), TotalMillis: 1180,
		Routes: &model.RouteReport{Eligible: 24, Tested: 6, Admitted: 5, TooSlow: 1, BestMillis: 31, LimitMillis: float64(c.Upstream.MaxRTTMillis)}}
	switch {
	case fault != nil:
		res.OK, res.Fault, res.Routes = false, fault, fault.Routes
		if fault.Code == model.FaultNoReply {
			res.HandshakeMillis, res.TotalMillis = 0, 5000
		}
	case name == "us-hou-wg-003" && scenario != "noreply":
		res.OK, res.HandshakeMillis, res.TotalMillis, res.Routes, res.Fault = false, 0, 5000, nil, noReply(2)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if res.OK {
		f.record(model.EventInfo, "server", "test_ok", name, fmt.Sprintf("Test of %s passed, handshake %.0f ms", name, res.HandshakeMillis))
	} else {
		f.record(model.EventWarn, "server", "test_failed", name, "Test of "+name+" failed")
	}
	return res, nil
}

func (f *Fake) local(name string) bool {
	under := func(zone string) bool { return name == zone || strings.HasSuffix(name, "."+zone) }
	for _, z := range f.cfg().Zones {
		if under(strings.TrimSuffix(strings.ToLower(z.Name), ".")) {
			return true
		}
	}
	return !strings.Contains(name, ".") || slices.ContainsFunc([]string{"local", "home.arpa", "internal", "localhost", "test", "invalid"}, under)
}

func (f *Fake) TestDNSSEC(context.Context) (model.DNSSECTestResult, error) {
	return model.DNSSECTestResult{Status: "could_not_run", Summary: "DNSSEC check could not run."}, nil
}

func (f *Fake) Trace(ctx context.Context, r model.TraceRequest) (model.TraceResult, error) {
	name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.Name), "."))
	if name == "" {
		name = "example.com"
	}
	typ := r.Type
	if typ == "" {
		typ = "A"
	}
	if strings.ContainsAny(name, " /:") || len(name) > 253 {
		return model.TraceResult{}, errors.New("not a valid name")
	}
	if f.local(name) {
		return model.TraceResult{}, model.ErrLocalName
	}
	routes := f.routes()
	select {
	case <-time.After(300 * time.Millisecond):
	case <-ctx.Done():
		return model.TraceResult{}, ctx.Err()
	}
	res := model.TraceResult{Name: name, Type: typ}
	i := slices.IndexFunc(routes, func(x model.RouteStatus) bool { return x.State == "active" })
	if i < 0 {
		res.Error = "no usable route"
		return res, nil
	}
	w := routes[i]
	res.Rcode, res.Answer, res.TotalMillis = "NOERROR", []string{name + ".\t300\tIN\t" + typ + "\t203.0.113.5"}, math.Round(w.EWMAMillis*10)/10+0.4
	res.Hops = []model.TraceHop{
		{Kind: "vpn", Name: w.TunnelName, Operator: "mullvad", Millis: 14, Estimated: true},
		{Kind: "relay", Name: w.Relay, Operator: w.RelayOperator, Millis: 8, Estimated: true},
		{Kind: "resolver", Name: w.Resolver, Operator: w.ResolverOperator, Millis: w.EWMAMillis - 22, Estimated: true},
	}
	res.Attempts = []model.TraceAttempt{{Route: w.RouteInfo, Millis: res.TotalMillis, Won: true}}
	return res, nil
}

func (f *Fake) RouteHistory() []model.RouteHistory {
	routes := f.routes()
	end := time.Now().Truncate(model.RouteHistoryStep)
	steps := int(model.RouteHistoryWindow / model.RouteHistoryStep)
	out := []model.RouteHistory{}
	for i, r := range routes {
		h := model.RouteHistory{TunnelID: r.TunnelID, Relay: r.Relay, Resolver: r.Resolver}
		for n := steps - 1; n >= 0; n-- {
			at := end.Add(-time.Duration(n) * model.RouteHistoryStep)
			x := float64(at.Unix() / 15)
			wave := math.Sin(x*1.7+float64(i))*0.08 + math.Cos(x*0.6*float64(i+1))*0.06
			p := model.RoutePoint{At: at, Millis: r.EWMAMillis * (1 + wave), Queries: 3}
			if i == len(demoRoutes)-1 && int(x)%5 == 0 {
				p.Millis, p.Failures = 0, p.Queries
			}
			h.Points = append(h.Points, p)
		}
		out = append(out, h)
	}
	return out
}
