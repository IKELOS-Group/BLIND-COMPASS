// Package servertest is a fake model.Controller with realistic data, backed by
// a real vault and store, for API tests and the UI devserver. No network.
package servertest

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	blockcatalog "blind-compass/internal/catalog"
	"blind-compass/internal/backup"
	"blind-compass/internal/model"
	"blind-compass/internal/store"
	"blind-compass/internal/vault"
	"github.com/miekg/dns"
)

// fakeCA has the shape of a certificate but is not one.
const fakeCA = "-----BEGIN CERTIFICATE-----\n" +
	"ZmFrZSBwcmltYXJ5IGNlcnRpZmljYXRlIGZvciB0aGUgZGV2c2VydmVyIG9ubHkg\n" +
	"bm90IGEgcmVhbCBrZXkgb3IgY2VydGlmaWNhdGUsIGp1c3QgdGhlIHNoYXBlLg==\n" +
	"-----END CERTIFICATE-----\n"

type Fake struct {
	Vault   *vault.Vault
	store   *store.Store
	dataDir string
	backups *backup.Manager
	homeLAN *model.HomeLANInfo

	mu      sync.Mutex
	started time.Time
	next    time.Time
	rot     uint64
	exit    int
	queryID uint64
	recent  []model.QueryEvent // newest first
	subs    map[chan model.QueryEvent]struct{}
	pauses  map[model.PauseScope]time.Time
	listsAt time.Time

	scenario string
	plane    string    // the VPN and upstream settings the data plane runs
	applied  time.Time // when they changed
	saved    bool      // settings changed since Seed
	testing  string
	events   []model.Event
	eventID  uint64
}

var (
	_ model.Controller        = (*Fake)(nil)
	_ model.ReleaseController = (*Fake)(nil)
)

// New creates a fake whose database lives in dir.
func New(dir string) (*Fake, error) {
	v, err := vault.Open(filepath.Join(dir, "master.key"))
	if err != nil {
		return nil, err
	}
	st, err := store.Open(filepath.Join(dir, "fake.db"), v)
	if err != nil {
		return nil, err
	}
	bm, err := backup.NewManager(backup.Options{DataDir: dir, Store: st, Vault: v, AppVersion: "0.1.0-alpha.1-fake"})
	if err != nil {
		_ = st.Close()
		return nil, err
	}
	now := time.Now()
	f := &Fake{Vault: v, store: st, dataDir: dir, backups: bm, started: now.Add(-3 * time.Hour), next: now.Add(27 * time.Minute), rot: 6,
		listsAt: now.Add(-time.Hour), subs: map[chan model.QueryEvent]struct{}{}, pauses: map[model.PauseScope]time.Time{}}
	for i := range 40 {
		f.Record(f.sample(now.Add(time.Duration(i-40) * 3 * time.Second)))
	}
	return f, nil
}

func (f *Fake) Close() error { return f.store.Close() }

// Seed applies cfg over the current config.
func (f *Fake) Seed(cfg *model.Config) error {
	_, err := f.store.Apply(context.Background(), cfg, model.ApplyOptions{})
	stored := dataPlane(f.cfg())
	f.mu.Lock()
	f.plane = stored // a seed is already applied
	f.mu.Unlock()
	return err
}

// Demo is a realistic configuration. The keys are throwaway test values.
func Demo() *model.Config {
	c := store.DefaultConfig()
	c.Site = model.SiteConfig{Name: "home", BaseDomain: "int.example.com"}
	c.Listeners = []model.ListenerConfig{
		{Name: "dns", Protocol: model.ProtoDNS, Address: "127.0.0.1:5353"},
		{Name: "dot", Protocol: model.ProtoDoT, Address: "127.0.0.1:8853"},
	}
	c.Views = []model.ViewConfig{
		{Name: "lan", ClientCIDRs: []string{"10.110.20.0/24"}, Action: model.ViewAllow},
		{Name: "tailnet", ClientCIDRs: []string{"100.64.0.0/10"}, Action: model.ViewAllow},
		{Name: "local", ClientCIDRs: []string{"127.0.0.0/8", "::1/128"}, Action: model.ViewAllow},
	}
	c.Zones = []model.ZoneConfig{
		{Name: "int.example.com", Views: []string{"lan"}, AutoPTR: true, Records: []model.RecordConfig{
			{Name: "id", Type: "A", Value: "10.110.20.10"}, {Name: "nas", Type: "A", Value: "10.110.20.11"},
			{Name: "compass", Type: "CNAME", Value: "nas"},
		}},
		{Name: "int.example.com", Views: []string{"tailnet"}, Records: []model.RecordConfig{{Name: "id", Type: "A", Value: "100.91.0.10"}}},
		{Name: "lab.example", Policy: model.ZoneFallthrough, Raw: "$TTL 300\nprinter IN A 10.110.20.30\n"},
	}
	c.Blocklists = []model.BlocklistConfig{
		{Name: "adguard-dns", URL: "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt"},
		{Name: "stevenblack", URL: "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts", Format: "hosts", Views: []string{"lan"}},
	}
	c.Rules = []model.RuleConfig{{Rule: "||ads.example.net^", Comment: "noisy"}, {Rule: "@@||cdn.example.org^", Views: []string{"lan"}}}
	c.VPN.Profiles = []model.WireGuardProfile{
		{Name: "proton-ch", Operator: "proton", Jurisdiction: "CH", PrivateKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
			PublicKey: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=", Endpoint: "192.0.2.10:51820", Addresses: []string{"10.2.0.2/32"}},
		{Name: "ivpn-is", Operator: "ivpn", Jurisdiction: "IS", PrivateKey: "AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=",
			PublicKey: "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=", Endpoint: "198.51.100.7:51820", Addresses: []string{"10.3.0.2/32"}},
	}
	return c
}

func (f *Fake) cfg() *model.Config {
	c, _, err := f.store.Load(context.Background())
	if err != nil {
		return store.DefaultConfig()
	}
	return c
}

func (f *Fake) Store() model.ConfigStore         { return f.store }
func (f *Fake) Egress() model.Egress             { return egress{f} }
func (f *Fake) Upstream() model.UpstreamResolver { return upstream{f} }
func (f *Fake) Filter() model.FilterEngine       { return filterEngine{f} }
func (f *Fake) Queries() model.QueryLog          { return f }

func (f *Fake) Metrics() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintln(w, "blind_compass_queries_total 42")
	})
}

func (f *Fake) Status() model.DaemonStatus {
	c, rev, _ := f.store.Load(context.Background())
	nodeName := ""
	if c != nil {
		nodeName = c.HA.NodeName
	}
	st := model.DaemonStatus{Node: model.EffectiveNodeName(nodeName), Version: "0.0.0-fake", StartedAt: f.started, Revision: rev, ActiveRevision: rev,
		PersistingQueries: c != nil && c.Telemetry.PersistQueries}
	if c != nil {
		for _, l := range c.Listeners {
			st.Listeners = append(st.Listeners, model.ListenerStatus{ListenerConfig: l, Running: true})
		}
	}
	if f.Egress().Status().Healthy {
		st.LookupsPerMinute = 14.8
	}
	return st
}

func (f *Fake) ReverseResolvers() []model.ReverseResolverStatus {
	cfg := f.cfg()
	listeners := make(map[netip.AddrPort]bool, len(cfg.Listeners))
	for _, l := range cfg.Listeners {
		if ap, err := netip.ParseAddrPort(l.Address); err == nil {
			listeners[netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())] = true
		}
	}
	out := make([]model.ReverseResolverStatus, 0, len(cfg.ReverseResolvers))
	for _, r := range cfg.ReverseResolvers {
		status := model.ReverseResolverStatus{Address: r.Address, CIDRs: slices.Clone(r.CIDRs), Active: true}
		if ap, err := model.ParseReverseEndpoint(r.Address); err == nil && listeners[ap] {
			status.Active = false
			status.Skipped = "matches a listener on this Node"
		}
		out = append(out, status)
	}
	return out
}

func (f *Fake) TLSStatus() model.TLSStatus {
	return model.TLSStatus{Mode: f.cfg().TLS.Mode, Ready: false}
}

func (f *Fake) HAStatus() model.HAStatus {
	st := model.HAStatus{Mode: f.cfg().HA.Mode, Peers: []model.HAPeer{}}
	if st.Mode == model.HAPrimary {
		st.CAPEM = fakeCA
	}
	return st
}

func (f *Fake) PairStatus() model.PairStatus {
	st := f.Status()
	ha := f.HAStatus()
	role := ha.Mode
	if role == "" {
		role = model.HAStandalone
	}
	egress := f.Egress().Status()
	activeTunnels := make([]string, 0, len(egress.Tunnels))
	for _, t := range egress.Tunnels {
		if t.State == model.TunnelActive {
			activeTunnels = append(activeTunnels, t.Name)
		}
	}
	admitted := 0
	for _, r := range f.Upstream().Status().Routes {
		if r.State == "active" {
			admitted++
		}
	}
	cs := f.CacheStats()
	var hitShare float64
	if total := cs.Hits + cs.StaleHits + cs.Misses; total > 0 {
		hitShare = float64(cs.Hits+cs.StaleHits) / float64(total)
	}
	running := 0
	for _, l := range st.Listeners {
		if l.Running {
			running++
		}
	}
	self := model.NodeSummary{
		Node:             st.Node,
		Role:             role,
		Version:          st.Version,
		StartedAt:        st.StartedAt,
		Revision:         st.Revision,
		PrimaryRevision:  ha.PrimaryRevision,
		EgressHealthy:    egress.Healthy,
		ActiveTunnels:    activeTunnels,
		AdmittedRoutes:   admitted,
		LookupsPerMinute: st.LookupsPerMinute,
		CacheHitShare:    hitShare,
		BlockingEnabled:  !f.cfg().Blocking.Disabled,
		BlockingPaused:   len(f.Filter().Paused()) > 0,
		ListenersRunning: running,
		ListenersTotal:   len(st.Listeners),
		ConfigError:      st.ConfigError,
	}
	return model.PairStatus{
		Mode:           role,
		Self:           model.PairSelf{Node: self.Node, Role: role, Summary: self},
		Peer:           nil,
		SharedSettings: model.SharedSettingsStatus{Writable: true},
	}
}

func (f *Fake) CallPeer(context.Context, model.PeerRequest) (model.PeerResponse, error) {
	if mode := f.cfg().HA.Mode; mode == "" || mode == model.HAStandalone {
		return model.PeerResponse{}, model.ErrNotPaired
	}
	return model.PeerResponse{}, model.ErrPeerUnreachable
}

func (f *Fake) ForwardSCIM(context.Context, model.SCIMRequest) (model.SCIMResponse, error) {
	return model.SCIMResponse{}, model.ErrPeerUnreachable
}

func (f *Fake) ForwardAuth(context.Context, model.AuthUpdate) (model.ApplyResult, error) {
	if f.cfg().HA.Mode != model.HASecondary {
		return model.ApplyResult{}, model.ErrNotPaired
	}
	return model.ApplyResult{}, model.ErrPeerUnreachable
}

func (f *Fake) ForwardSharedApply(context.Context, model.SharedApplyRequest) (model.ApplyResult, error) {
	if f.cfg().HA.Mode != model.HASecondary {
		return model.ApplyResult{}, model.ErrNotPaired
	}
	return model.ApplyResult{}, model.ErrPeerUnreachable
}

func (f *Fake) SyncedConfig(ctx context.Context) (*model.Config, int64, int64, error) {
	cfg, rev, err := f.store.Load(ctx)
	if err != nil {
		return nil, 0, 0, err
	}
	return cfg, rev, f.HAStatus().PrimaryRevision, nil
}

func (f *Fake) WaitForPrimaryRevision(context.Context, int64) error { return nil }

func (f *Fake) CacheStats() model.CacheStats {
	return model.CacheStats{Entries: 1843, Hits: 20411, StaleHits: 512, Misses: 3120, Refreshes: 977}
}
func (f *Fake) FlushCache(string) {}

func (f *Fake) Simulate(_ context.Context, r model.SimulateRequest) (model.SimulateResult, error) {
	name := strings.ToLower(strings.TrimSuffix(r.Name, "."))
	typ := r.Type
	if typ == "" {
		typ = "A"
	}
	listener, view, err := f.classify(r.Listener, r.Client)
	if err != nil {
		return model.SimulateResult{}, err
	}
	e := model.QueryEvent{Time: time.Now(), Client: r.Client, View: view, Listener: listener, Transport: "simulate",
		Name: name, Type: typ, Rcode: "NOERROR", Source: model.SourceUpstream, Millis: 41.2, Route: sampleRoute()}
	if view == "" {
		e.Rcode, e.Source, e.Route = "REFUSED", model.SourceRefused, nil
		return model.SimulateResult{Event: e}, nil
	}
	res := model.SimulateResult{Answer: []string{name + ".\t300\tIN\t" + typ + "\t203.0.113.5"}}
	if strings.HasSuffix(name, "int.example.com") {
		ip := "10.110.20.10"
		if view == "tailnet" {
			ip = "100.91.0.10"
		}
		e.Source, e.Route, e.Millis = model.SourceAuth, nil, 0.2
		res.Answer = []string{name + ".\t300\tIN\tA\t" + ip}
	}
	res.Event = e
	return res, nil
}

// classify mirrors the daemon: the first view matching listener and client
// wins. With no listener given, the first one whose views admit the client is
// used, else the first configured one. view is "" when the client is refused.
func (f *Fake) classify(listener, client string) (string, string, error) {
	cfg := f.cfg()
	addr, err := netip.ParseAddr(client)
	if err != nil {
		return "", "", errors.New("client must be an IP address")
	}
	var names []string
	for _, l := range cfg.Listeners {
		names = append(names, l.Name)
	}
	if listener != "" {
		if !slices.Contains(names, listener) {
			return "", "", errors.New("unknown listener")
		}
		names = []string{listener}
	}
	for _, name := range names {
		for _, v := range cfg.Views {
			if len(v.Listeners) != 0 && !slices.Contains(v.Listeners, name) {
				continue
			}
			if len(v.ClientCIDRs) != 0 && !slices.ContainsFunc(v.ClientCIDRs, func(c string) bool {
				p, err := netip.ParsePrefix(c)
				return err == nil && p.Contains(addr)
			}) {
				continue
			}
			if v.Action != model.ViewAllow {
				break // this listener refuses the client
			}
			return name, v.Name, nil
		}
	}
	if len(names) == 0 {
		return "", "", errors.New("no listeners configured")
	}
	return names[0], "", nil
}

func (f *Fake) ParseWireGuardConf(text string) (model.WireGuardProfile, []string, error) {
	p := model.WireGuardProfile{Name: "imported"}
	for _, line := range strings.Split(text, "\n") {
		k, v, found := strings.Cut(line, "=")
		if !found {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.TrimSpace(k) {
		case "PrivateKey":
			p.PrivateKey = model.Secret(v)
		case "PresharedKey":
			p.PresharedKey = model.Secret(v)
		case "PublicKey":
			p.PublicKey = v
		case "Endpoint":
			p.Endpoint = v
		case "Address":
			p.Addresses = strings.Split(v, ",")
		}
	}
	if p.PrivateKey == "" {
		return p, nil, errors.New("no PrivateKey in [Interface]")
	}
	return p, []string{"DNS line ignored"}, nil
}

func (f *Fake) CheckZone(name, text string) ([]model.RecordConfig, error) {
	p := dns.NewZoneParser(strings.NewReader(text), dns.Fqdn(name), "")
	p.SetDefaultTTL(300)
	var out []model.RecordConfig
	for rr, ok := p.Next(); ok; rr, ok = p.Next() {
		h := rr.Header()
		out = append(out, model.RecordConfig{Name: h.Name, Type: dns.TypeToString[h.Rrtype], TTL: h.Ttl,
			Value: strings.TrimPrefix(rr.String(), h.String())})
	}
	return out, p.Err()
}

// ---- query log ----

func (f *Fake) sample(at time.Time) model.QueryEvent {
	names := []string{"example.com", "api.github.com", "ads.example.net", "id.int.example.com", "telemetry.example.org", "debian.org"}
	clients := []struct{ address, name string }{
		{"10.110.20.55", "workstation.int.example.com"},
		{"10.110.20.61", "laptop.int.example.com"},
		{"100.91.218.31", "phone.tailnet.ts.net"},
	}
	name, client := names[rand.IntN(len(names))], clients[rand.IntN(len(clients))]
	e := model.QueryEvent{Time: at, Client: client.address, ClientName: client.name, View: "lan", Listener: "dns", Transport: "udp", Name: name,
		Type: "A", Rcode: "NOERROR", Source: model.SourceCache, Millis: 0.3}
	if strings.HasPrefix(client.address, "100.") {
		e.View = "tailnet"
	}
	switch {
	case name == "ads.example.net" || name == "telemetry.example.org":
		e.Source, e.List, e.Rule = model.SourceBlocked, "adguard-dns", "||"+name+"^"
	case name == "id.int.example.com":
		e.Source = model.SourceAuth
	case rand.IntN(2) == 0:
		e.Source, e.Millis, e.Route = model.SourceUpstream, 20+rand.Float64()*60, sampleRoute()
	}
	return e
}

// Tick records one synthetic query, for the devserver's live stream.
func (f *Fake) Tick() { f.Record(f.sample(time.Now())) }

func (f *Fake) Record(e model.QueryEvent) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.queryID++
	e.ID = f.queryID
	f.recent = append([]model.QueryEvent{e}, f.recent...)
	if len(f.recent) > 2000 {
		f.recent = f.recent[:2000]
	}
	for ch := range f.subs {
		select {
		case ch <- e:
		default:
		}
	}
}

func (f *Fake) Recent(limit int) []model.QueryEvent {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.recent[:min(limit, len(f.recent))])
}

func (f *Fake) Subscribe(buffer int) (<-chan model.QueryEvent, func()) {
	ch := make(chan model.QueryEvent, buffer)
	f.mu.Lock()
	f.subs[ch] = struct{}{}
	f.mu.Unlock()
	return ch, func() {
		f.mu.Lock()
		delete(f.subs, ch)
		f.mu.Unlock()
	}
}

// Subscribers reports the number of live subscriptions.
func (f *Fake) Subscribers() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.subs)
}

// ---- egress and upstream ----

type egress struct{ f *Fake }

func (e egress) Acquire(context.Context) (model.EgressLease, error) { return nil, model.ErrNoEgress }

func (e egress) AcquireTunnel(context.Context, string) (model.EgressLease, error) {
	return nil, model.ErrNoEgress
}

func sampleRoute() *model.RouteInfo {
	r := routeStatus(0, "us-dal-wg-001-6", "us-dal-wg-001").RouteInfo
	return &r
}

type upstream struct{ f *Fake }

func (u upstream) Resolve(context.Context, *dns.Msg) (*dns.Msg, model.RouteInfo, error) {
	return nil, model.RouteInfo{}, model.ErrNoEgress
}
func (u upstream) Rebenchmark(context.Context) error { return nil }
func (u upstream) Status() model.UpstreamStatus {
	return model.UpstreamStatus{Hops: u.f.cfg().Upstream.Hops, Routes: u.f.routes()}
}

// ---- filter ----

type filterEngine struct{ f *Fake }

func (x filterEngine) Match(model.FilterRequest) model.FilterVerdict {
	return model.FilterVerdict{Action: model.FilterNone}
}

func (x filterEngine) CheckAnswer(model.FilterRequest, []dns.RR) model.FilterVerdict {
	return model.FilterVerdict{Action: model.FilterNone}
}

// Protections shows every state the console can meet: list-backed Protections
// that are switched on cycle through active, waiting and failed.
func (x filterEngine) Protections() model.ProtectionsStatus {
	c := x.f.cfg()
	x.f.mu.Lock()
	defer x.f.mu.Unlock()
	out := model.ProtectionsStatus{Budget: model.RuleBudget{Used: 1_270_000, Limit: 5_000_000}}
	states := []string{model.ProtectionActive, model.ProtectionWaiting, model.ProtectionFailed}
	var lists int
	for _, p := range blockcatalog.Protections() {
		st := model.ProtectionStatus{
			ID: p.ID, Name: p.Name, Description: p.Description, Recommended: p.Recommended, Warning: p.Warning,
			Kind: p.Kind, Enabled: slices.Contains(c.Protections.Enabled, p.ID), State: model.ProtectionOff,
		}
		if st.Enabled && !c.Blocking.Disabled {
			st.State = model.ProtectionActive
			if p.Kind == blockcatalog.KindLists {
				st.State = states[lists%len(states)]
				lists++
			}
		}
		if entries, ok := blockcatalog.Entries(p.ID); ok && st.Enabled {
			st.Rules = strings.Count(entries, "||")
		}
		for _, source := range p.Sources {
			s := model.ProtectionSource{Name: source.Name, URL: source.URL}
			switch st.State {
			case model.ProtectionActive:
				s.Rules, s.UpdatedAt = 48213, x.f.listsAt
			case model.ProtectionFailed:
				s.LastError = "HTTPS list returned status 503"
			}
			st.Rules += s.Rules
			st.Sources = append(st.Sources, s)
		}
		out.Protections = append(out.Protections, st)
	}
	return out
}

func (x filterEngine) Pause(s model.PauseScope, d time.Duration) {
	x.f.mu.Lock()
	defer x.f.mu.Unlock()
	x.f.pauses[s] = time.Now().Add(d)
}

func (x filterEngine) Resume(s model.PauseScope) {
	x.f.mu.Lock()
	defer x.f.mu.Unlock()
	delete(x.f.pauses, s)
}

func (x filterEngine) Paused() []model.PauseStatus {
	x.f.mu.Lock()
	defer x.f.mu.Unlock()
	var out []model.PauseStatus
	for s, until := range x.f.pauses {
		if time.Now().Before(until) {
			out = append(out, model.PauseStatus{PauseScope: s, Until: until})
		}
	}
	return out
}

func (x filterEngine) Refresh(context.Context) error {
	x.f.mu.Lock()
	defer x.f.mu.Unlock()
	x.f.listsAt = time.Now()
	return nil
}

func (x filterEngine) Lists() []model.ListStatus {
	c := x.f.cfg()
	x.f.mu.Lock()
	defer x.f.mu.Unlock()
	var out []model.ListStatus
	for i, l := range c.Blocklists {
		if !l.Disabled {
			_, known := blockcatalog.Lookup(l.Catalog)
			out = append(out, model.ListStatus{Name: l.Name, URL: l.URL, Rules: 48213 + i*97000, Skipped: i * 12, UpdatedAt: x.f.listsAt,
				Catalog: l.Catalog, Orphaned: l.Catalog != "" && !known})
		}
	}
	return out
}
