package app

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/miekg/dns"

	"blind-compass/internal/dns/authzone"
	"blind-compass/internal/dns/cache"
	"blind-compass/internal/model"
	"blind-compass/internal/vpn"
)

func (a *App) Store() model.ConfigStore         { return a.store }
func (a *App) Egress() model.Egress             { return a.pool }
func (a *App) Upstream() model.UpstreamResolver { return a.engine }
func (a *App) Filter() model.FilterEngine       { return a.filter }
func (a *App) Queries() model.QueryLog          { return a.qlog }
func (a *App) Metrics() http.Handler            { return a.metrics.Handler() }

func (a *App) Status() model.DaemonStatus {
	a.stateMu.Lock()
	tel := a.applied.telemetry
	node := model.EffectiveNodeName(a.applied.ha.NodeName)
	rev := a.storeRevision
	activeRev := a.activeRevision
	cfgErr := a.configError
	listeners := slices.Clone(a.listeners)
	a.stateMu.Unlock()

	var retention int
	if tel.PersistQueries {
		retention = tel.RetentionDays
		if retention <= 0 {
			retention = model.DefaultPersistentRetentionDays
		}
	}
	return model.DaemonStatus{
		Node:               node,
		Version:            a.opts.Version,
		StartedAt:          a.startedAt,
		Revision:           rev,
		ActiveRevision:     activeRev,
		ConfigError:        cfgErr,
		DirectEgress:       a.opts.Startup.AllowDirectEgress,
		PersistingQueries:  tel.PersistQueries,
		HistoryDisabled:    tel.DisableHistory,
		QueryRetentionDays: retention,
		HomeLAN:            a.HomeLAN(),
		LookupsPerMinute:   float64(a.qlog.rate.recent(time.Now())),
		Listeners:          listeners,
	}
}

func (a *App) ReverseResolvers() []model.ReverseResolverStatus {
	return a.reverse.Statuses()
}

func (a *App) TLSStatus() model.TLSStatus {
	st := a.tlsMgr.Status()
	consoleURL := a.consoleURL()
	if st.Mode == "" && a.homeCert != nil {
		return model.TLSStatus{
			Mode:              "self-signed",
			Ready:             true,
			Subject:           a.homeCert.Leaf.Subject.String(),
			Names:             []string{a.opts.HomeLAN.IP.String()},
			Issuer:            "self-signed (console)",
			NotAfter:          a.homeCert.Leaf.NotAfter,
			FingerprintSHA256: a.homeCert.FingerprintSHA256,
			SelfSigned:        true,
			ConsoleURL:        consoleURL,
		}
	}
	return model.TLSStatus{
		Mode:              st.Mode,
		Ready:             !st.NotAfter.IsZero(),
		Subject:           st.Subject,
		Names:             st.SANs,
		Issuer:            st.Issuer,
		NotAfter:          st.NotAfter,
		NextRenewal:       st.NextRenewal,
		LastError:         st.LastError,
		FingerprintSHA256: st.FingerprintSHA256,
		SelfSigned:        st.SelfSigned,
		ConsoleURL:        consoleURL,
	}
}

func (a *App) HAStatus() model.HAStatus {
	st := a.haMgr.Status()
	st.CAPEM = a.haMgr.CAPEM()
	return st
}

func (a *App) nodeSummary() model.NodeSummary {
	st := a.Status()
	haSt := a.haMgr.Status()
	egress := a.pool.Status()
	up := a.engine.Status()
	cacheSt := a.CacheStats()
	lists := a.filter.Lists()
	prots := a.filter.Protections()
	paused := len(a.filter.Paused()) > 0

	a.stateMu.Lock()
	blockingEnabled := !a.applied.blocking.Disabled
	a.stateMu.Unlock()

	role := haSt.Mode
	if role == "" {
		role = model.HAStandalone
	}
	activeTunnels := make([]string, 0, len(egress.Tunnels))
	for _, t := range egress.Tunnels {
		if t.State == model.TunnelActive {
			activeTunnels = append(activeTunnels, t.Name)
		}
	}
	admitted := 0
	for _, r := range up.Routes {
		if r.State == "active" {
			admitted++
		}
	}
	var hitShare float64
	hits := cacheSt.Hits + cacheSt.StaleHits
	if total := hits + cacheSt.Misses; total > 0 {
		hitShare = float64(hits) / float64(total)
	}
	failedLists := 0
	for _, l := range lists {
		if l.LastError != "" {
			failedLists++
		}
	}
	failedProts := 0
	for _, p := range prots.Protections {
		if p.State == model.ProtectionFailed {
			failedProts++
		}
	}
	listenersRunning := 0
	for _, l := range st.Listeners {
		if l.Running {
			listenersRunning++
		}
	}
	return model.NodeSummary{
		AuthVersion:       model.AuthVersion,
		SCIMRevision:      a.store.SCIMRevision(),
		Node:              st.Node,
		Role:              role,
		Version:           st.Version,
		StartedAt:         st.StartedAt,
		Revision:          st.Revision,
		PrimaryRevision:   haSt.PrimaryRevision,
		EgressHealthy:     egress.Healthy,
		ActiveTunnels:     activeTunnels,
		AdmittedRoutes:    admitted,
		LookupsPerMinute:  st.LookupsPerMinute,
		CacheHitShare:     hitShare,
		BlockingEnabled:   blockingEnabled,
		BlockingPaused:    paused,
		FailedLists:       failedLists,
		FailedProtections: failedProts,
		ListenersRunning:  listenersRunning,
		ListenersTotal:    len(st.Listeners),
		ConfigError:       st.ConfigError,
	}
}

func (a *App) PairStatus() model.PairStatus {
	self := a.nodeSummary()
	peer := a.haMgr.PairPeer()
	shared := model.SharedSettingsStatus{Writable: true}
	if self.Role == model.HASecondary {
		switch {
		case peer == nil:
			shared.Writable = false
			shared.Reason = "The Primary has not been reached yet."
		case !peer.Reachable:
			shared.Writable = false
			shared.Reason = "The Primary is unreachable; shared settings can only be changed when the Primary is online."
		}
	}
	return model.PairStatus{
		Mode:           self.Role,
		Self:           model.PairSelf{Node: self.Node, Role: self.Role, Summary: self},
		Peer:           peer,
		SharedSettings: shared,
	}
}

func (a *App) CallPeer(ctx context.Context, req model.PeerRequest) (model.PeerResponse, error) {
	return a.haMgr.CallPeer(ctx, req)
}

func (a *App) ForwardSCIM(ctx context.Context, req model.SCIMRequest) (model.SCIMResponse, error) {
	return a.haMgr.ForwardSCIM(ctx, req)
}

func (a *App) handleSCIMForward(ctx context.Context, req model.SCIMRequest) (model.SCIMResponse, error) {
	a.lifeMu.Lock()
	srv := a.ctrlSrv
	a.lifeMu.Unlock()
	if srv == nil {
		return model.SCIMResponse{}, model.ErrPeerUnreachable
	}
	return srv.HandleSCIMForward(ctx, req)
}

func (a *App) ForwardAuth(ctx context.Context, update model.AuthUpdate) (model.ApplyResult, error) {
	return a.haMgr.ForwardAuth(ctx, update)
}

func (a *App) ForwardSharedApply(ctx context.Context, req model.SharedApplyRequest) (model.ApplyResult, error) {
	return a.haMgr.ForwardSharedApply(ctx, req)
}

func (a *App) SyncedConfig(ctx context.Context) (*model.Config, int64, int64, error) {
	return a.haMgr.SyncedConfig(ctx)
}

func (a *App) WaitForPrimaryRevision(ctx context.Context, rev int64) error {
	if err := a.haMgr.WaitForPrimaryRevision(ctx, rev); err != nil {
		return err
	}
	_, localRev, err := a.store.Load(ctx)
	if err != nil {
		return err
	}
	for {
		a.stateMu.Lock()
		storeRev := a.storeRevision
		activeRev := a.activeRevision
		cfgErr := a.configError
		ch := a.revApplied
		a.stateMu.Unlock()
		if activeRev >= localRev {
			return nil
		}
		if storeRev >= localRev {
			msg := cfgErr
			if msg == "" {
				msg = "configuration activation failed"
			}
			return &model.ActivationError{Message: msg}
		}
		select {
		case <-ch:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (a *App) handlePeerCall(ctx context.Context, req model.PeerRequest) (model.PeerResponse, error) {
	a.lifeMu.Lock()
	srv := a.ctrlSrv
	a.lifeMu.Unlock()
	if srv == nil {
		return model.PeerResponse{}, model.ErrPeerUnreachable
	}
	return srv.HandlePeerCall(ctx, req)
}

func (a *App) rawCacheStats() cache.Stats {
	a.stateMu.Lock()
	c := a.curCache
	a.stateMu.Unlock()
	if c == nil {
		return cache.Stats{}
	}
	return c.Stats()
}

func (a *App) CacheStats() model.CacheStats {
	s := a.rawCacheStats()
	return model.CacheStats{
		Entries:   s.Entries,
		Hits:      s.Hits,
		StaleHits: s.Stale,
		Misses:    s.Misses,
	}
}

func (a *App) FlushCache(name string) {
	a.stateMu.Lock()
	c := a.curCache
	a.stateMu.Unlock()
	if c == nil {
		return
	}
	if name == "" {
		c.Flush()
		return
	}
	c.FlushName(name)
}

func (a *App) Simulate(ctx context.Context, r model.SimulateRequest) (model.SimulateResult, error) {
	client, err := netip.ParseAddr(strings.TrimSpace(r.Client))
	if err != nil {
		return model.SimulateResult{}, fmt.Errorf("invalid client IP: %w", err)
	}
	name := strings.TrimSpace(r.Name)
	if name == "" {
		return model.SimulateResult{}, errors.New("query name is required")
	}
	q, err := diagnosticQuestion(name, r.Type)
	if err != nil {
		return model.SimulateResult{}, err
	}

	listener := strings.TrimSpace(r.Listener)
	if listener == "" {
		a.stateMu.Lock()
		for i, l := range a.applied.allListen {
			admitted := false
			if a.curViews != nil {
				_, admitted = a.curViews.Classify(l.Name, client)
			}
			if i == 0 || admitted {
				listener = l.Name
			}
			if admitted {
				break
			}
		}
		a.stateMu.Unlock()
	}

	resp, ev := a.pipeline.Handle(ctx, model.QueryRequest{
		Msg:       q,
		Listener:  listener,
		Client:    client.WithZone("").Unmap(),
		Transport: "simulate",
	})
	if ev.ClientName == "" {
		ev.ClientName = a.reverse.ResolveNow(ctx, ev.View, client)
	}
	if resp == nil {
		return model.SimulateResult{Event: ev, Dropped: true}, nil
	}
	res := model.SimulateResult{Event: ev}
	for _, rr := range resp.Answer {
		res.Answer = append(res.Answer, rr.String())
	}
	for _, rr := range resp.Ns {
		res.Ns = append(res.Ns, rr.String())
	}
	return res, nil
}

func (a *App) ParseWireGuardConf(text string) (model.WireGuardProfile, []string, error) {
	return vpn.ParseConf([]byte(text))
}

func (a *App) MullvadLocations() []model.MullvadLocation {
	return a.pool.Locations()
}

func (a *App) CheckZone(name, text string) ([]model.RecordConfig, error) {
	name = strings.TrimSpace(name)
	if _, ok := dns.IsDomainName(name); !ok || name == "" {
		return nil, fmt.Errorf("invalid zone name %q", name)
	}
	if _, err := authzone.Build([]model.ZoneConfig{{Name: name, Raw: text}}, authzone.Options{BaseDir: a.zonesDir}); err != nil {
		return nil, err
	}
	p := dns.NewZoneParser(strings.NewReader(text), dns.Fqdn(name), "")
	p.SetDefaultTTL(300)
	p.SetIncludeAllowed(false)
	var records []model.RecordConfig
	for rr, ok := p.Next(); ok; rr, ok = p.Next() {
		h := rr.Header()
		records = append(records, model.RecordConfig{
			Name:  h.Name,
			Type:  dns.TypeToString[h.Rrtype],
			TTL:   h.Ttl,
			Value: strings.TrimPrefix(rr.String(), h.String()),
		})
	}
	if err := p.Err(); err != nil {
		return nil, err
	}
	return records, nil
}
