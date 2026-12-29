package app

import (
	"errors"
	"fmt"
	"net/netip"
	"reflect"
	"slices"

	"github.com/miekg/dns"

	dnsserver "blind-compass/internal/dns"
	"blind-compass/internal/dns/authzone"
	"blind-compass/internal/dns/cache"
	"blind-compass/internal/dns/reverse"
	"blind-compass/internal/dns/views"
	"blind-compass/internal/dohdot"
	"blind-compass/internal/model"
	"blind-compass/internal/telemetry"
)

// appliedState tracks the last successfully applied configuration per section
// so unchanged sections are never restarted and failed sections keep their
// previous data plane.
type appliedState struct {
	initialized bool
	views       []model.ViewConfig
	zones       []model.ZoneConfig
	blocklists  []model.BlocklistConfig
	rules       []model.RuleConfig
	blocking    model.BlockingConfig
	protections model.ProtectionsConfig
	cache       model.CacheConfig
	telemetry   model.TelemetryConfig
	archive     model.ArchiveConfig
	archiveMode string
	archiveNode string
	assistant   model.AssistantConfig
	upstream    model.UpstreamConfig
	dnssec      model.DNSSECConfig
	vpn         model.VPNConfig
	vpnHAMode   string
	tls         model.TLSConfig
	ha          model.HAConfig
	dnsListen   []model.ListenerConfig
	encListen   []model.ListenerConfig
	allListen   []model.ListenerConfig
	reverse     []model.ReverseResolverConfig

	zonesFailed    bool
	filterFailed   bool
	upstreamFailed bool
	vpnFailed      bool
	haFailed       bool
}

func filterPlainDNSListeners(all []model.ListenerConfig) []model.ListenerConfig {
	var out []model.ListenerConfig
	for _, l := range all {
		if l.Protocol == model.ProtoDNS {
			out = append(out, l)
		}
	}
	return out
}

func filterEncryptedListeners(all []model.ListenerConfig) []model.ListenerConfig {
	var out []model.ListenerConfig
	for _, l := range all {
		if l.Protocol == model.ProtoDoT || l.Protocol == model.ProtoDoH {
			out = append(out, l)
		}
	}
	return out
}

// applyRevision reconciles cfg into the live data plane. Failed sections
// report ConfigError and close off DNS paths whose policy cannot be applied.
func (a *App) applyRevision(cfg *model.Config, rev int64, initial bool) {
	a.reconcileMu.Lock()
	defer a.reconcileMu.Unlock()

	a.stateMu.Lock()
	if !initial && rev <= a.storeRevision {
		a.stateMu.Unlock()
		return
	}
	prev := a.applied
	curViews := a.curViews
	curZones := a.curZones
	curCache := a.curCache
	curValidator := a.curValidator
	a.stateMu.Unlock()

	var errs []error

	viewsChanged := curViews == nil || !reflect.DeepEqual(prev.views, cfg.Views)
	zonesChanged := viewsChanged || !prev.initialized || prev.zonesFailed || !reflect.DeepEqual(prev.zones, cfg.Zones)
	filterChanged := !prev.initialized || prev.filterFailed ||
		!reflect.DeepEqual(prev.blocklists, cfg.Blocklists) ||
		!reflect.DeepEqual(prev.rules, cfg.Rules) ||
		prev.blocking != cfg.Blocking ||
		!slices.Equal(prev.protections.Enabled, cfg.Protections.Enabled)
	cacheChanged := !prev.initialized || prev.cache != cfg.Cache
	archiveNode := model.EffectiveNodeName(cfg.HA.NodeName)
	archiveChanged := !prev.initialized || prev.archive != cfg.Archive || prev.archiveMode != cfg.HA.Mode || prev.archiveNode != archiveNode
	assistantChanged := !prev.initialized || prev.assistant != cfg.Assistant
	telemetryChanged := !prev.initialized || prev.telemetry != cfg.Telemetry
	upstreamChanged := !prev.initialized || prev.upstreamFailed || !reflect.DeepEqual(prev.upstream, cfg.Upstream)
	vpnChanged := !prev.initialized || prev.vpnFailed || prev.vpnHAMode != cfg.HA.Mode || !reflect.DeepEqual(prev.vpn, cfg.VPN)
	tlsChanged := !prev.initialized || !reflect.DeepEqual(prev.tls, cfg.TLS)
	haChanged := !prev.initialized || prev.haFailed || prev.ha != cfg.HA
	dnssecChanged := !prev.initialized || !reflect.DeepEqual(prev.dnssec, cfg.DNSSEC)
	nextDNSListeners := filterPlainDNSListeners(cfg.Listeners)
	dnsListenersChanged := !prev.initialized || !reflect.DeepEqual(prev.dnsListen, nextDNSListeners)
	nextEncListeners := filterEncryptedListeners(cfg.Listeners)
	encListenersChanged := !prev.initialized || !reflect.DeepEqual(prev.encListen, nextEncListeners)
	reverseChanged := zonesChanged || dnsListenersChanged || encListenersChanged ||
		!reflect.DeepEqual(prev.allListen, cfg.Listeners) || !reflect.DeepEqual(prev.reverse, cfg.ReverseResolvers)

	// Phase 1: build everything that can fail BEFORE swapping live pointers.
	nextViews := curViews
	viewsOK := false
	if viewsChanged {
		built, err := views.New(cfg.Views)
		if err != nil {
			nextViews = nil
			errs = append(errs, fmt.Errorf("views: %w", err))
		} else {
			nextViews = built
			viewsOK = true
		}
	}

	nextZones := curZones
	var zoneEngine model.ZoneViewEngine
	if curZones != nil {
		zoneEngine = curZones
	}
	zonesOK := false
	if zonesChanged {
		options := authzone.Options{BaseDir: a.zonesDir}
		built, err := authzone.Build(cfg.Zones, options)
		if err != nil {
			errs = append(errs, fmt.Errorf("zones: %w", err))
			recovered, failed := authzone.Recover(cfg.Zones, options, curZones, func(z model.ZoneConfig) bool {
				return sameZoneAudience(z.Views, prev.views, cfg.Views) && slices.ContainsFunc(prev.zones, func(old model.ZoneConfig) bool {
					// An edited zone may have dropped records, so only an unchanged one is reused.
					return reflect.DeepEqual(old, z)
				})
			})
			nextZones = recovered
			zoneEngine = guardedZones{base: recovered, guard: zoneGuard(failed)}
		} else {
			nextZones = built
			zoneEngine = built
			zonesOK = true
		}
	}

	filterOK := false
	if filterChanged {
		if err := a.filter.Configure(cfg.Blocklists, cfg.Rules, cfg.Blocking, cfg.Protections); err != nil {
			errs = append(errs, fmt.Errorf("filter: %w", err))
		} else {
			filterOK = true
		}
	}

	var newQLog *telemetry.QueryLog
	var oldQLog *telemetry.QueryLog
	telemetryOK := false
	if telemetryChanged {
		curQLog := a.qlog.load()
		needNew := curQLog == nil ||
			prev.telemetry.DisableHistory != cfg.Telemetry.DisableHistory ||
			prev.telemetry.PersistQueries != cfg.Telemetry.PersistQueries ||
			prev.telemetry.PersistPath != cfg.Telemetry.PersistPath ||
			prev.telemetry.RetentionDays != cfg.Telemetry.RetentionDays
		if needNew {
			built, err := telemetry.NewQueryLogInDir(cfg.Telemetry, a.opts.DataDir)
			if err != nil {
				errs = append(errs, fmt.Errorf("telemetry: %w", err))
			} else {
				built.SetSink(a.archive.Record)
				newQLog = built
				telemetryOK = true
			}
		} else {
			curQLog.Resize(cfg.Telemetry.RingSize)
			telemetryOK = true
		}
	}

	nextValidator := curValidator
	dnssecOK := false
	if dnssecChanged {
		// A new validator also drops the keys trusted under the old anchors.
		built, err := newValidator(cfg.DNSSEC)
		if err != nil {
			errs = append(errs, fmt.Errorf("dnssec: %w", err))
		} else {
			nextValidator, dnssecOK = built, true
		}
	}

	// A new trust policy takes an empty cache with it, swapped in together:
	// nothing validated under the old anchors is served under the new ones.
	replaceCache := cacheChanged || dnssecOK
	nextCache := curCache
	var oldCache *cache.Cache
	if replaceCache {
		nextCache = cache.New(cfg.Cache, a.engine.Resolve)
		oldCache = curCache
	}

	// Before the upstream is configured: admission tests for what validation needs.
	if dnssecOK {
		a.engine.SetValidator(nextValidator)
	}

	upstreamOK := false
	if upstreamChanged {
		if err := a.engine.Configure(cfg.Upstream); err != nil {
			errs = append(errs, fmt.Errorf("upstream: %w", err))
		} else {
			upstreamOK = true
		}
	}

	vpnOK := false
	if vpnChanged {
		if err := a.pool.ConfigureForHA(cfg.VPN, cfg.HA.Mode); err != nil {
			errs = append(errs, fmt.Errorf("vpn: %w", err))
		} else {
			vpnOK = true
		}
	}

	if archiveChanged {
		a.archive.Configure(cfg.Archive, cfg.HA.Mode, archiveNode)
	}
	if assistantChanged {
		a.assistant.Configure(cfg.Assistant)
	}

	// Guard both the current sockets and the proposed listeners during the swap.
	var reverseListeners []model.ListenerConfig
	var reverseStatuses []model.ReverseResolverStatus
	var newlySkipped []string
	if reverseChanged {
		reverseListeners = a.reverseListenerEndpoints(cfg.Listeners, prev.dnsListen, prev.encListen)
		reverseStatuses, newlySkipped = a.reverse.Reconfigure(zoneEngine, cfg.ReverseResolvers, reverseListeners)
	}

	// Phase 2: swap pipeline components atomically.
	if viewsChanged || zonesChanged || filterChanged || upstreamChanged || vpnChanged || cacheChanged || dnssecChanged || newQLog != nil {
		if newQLog != nil {
			oldQLog = a.qlog.swap(newQLog)
		}
		a.stateMu.Lock()
		a.curViews = nextViews
		a.curZones = nextZones
		a.curCache = nextCache
		a.curValidator = nextValidator
		a.stateMu.Unlock()

		var classifier model.ViewClassifier
		if nextViews != nil {
			classifier = nextViews
		}
		var filterEngine model.FilterEngine
		if !filterChanged || filterOK {
			filterEngine = a.filter
		}
		// Cache hits and refreshes must obey the same policy as fresh upstream queries.
		var upstream model.UpstreamResolver
		var queryCache *cache.Cache
		if filterEngine != nil && (!upstreamChanged || upstreamOK) && (!vpnChanged || vpnOK) &&
			(!cfg.DNSSEC.Enabled() || nextValidator != nil) {
			upstream, queryCache = a.engine, nextCache
		}
		a.pipeline.SetComponents(dnsserver.Components{
			Classifier: classifier,
			Zones:      &ddrZoneEngine{base: zoneEngine, app: a},
			Filter:     filterEngine,
			Cache:      queryCache,
			Upstream:   upstream,
			Log:        a.reverse,
			Metrics:    a.metrics,
			Validator:  nextValidator,
		})
	}

	if oldCache != nil {
		oldCache.Close()
	}
	if oldQLog != nil {
		_ = oldQLog.Close()
	}

	// Phase 3: reconcile listeners and management services (no stateMu held).
	var dnsListenErr error
	dnsListenOK := false
	if dnsListenersChanged {
		if err := a.dnsServer.Apply(nextDNSListeners); err != nil {
			dnsListenErr = err
			errs = append(errs, fmt.Errorf("listeners: %w", err))
		} else {
			dnsListenOK = true
		}
	}

	tlsOK := false
	if tlsChanged {
		if err := a.tlsMgr.Configure(cfg.TLS); err != nil {
			errs = append(errs, fmt.Errorf("tls: %w", err))
		} else {
			tlsOK = true
			if !initial && cfg.TLS.Mode != "" && cfg.TLS.Mode != "acme" {
				a.tlsMgr.Start()
			}
		}
	}

	var encListenErr error
	encListenOK := false
	if encListenersChanged || (tlsOK && len(nextEncListeners) > 0) {
		if err := a.dohdotSrv.Apply(nextEncListeners); err != nil {
			encListenErr = err
			errs = append(errs, fmt.Errorf("dohdot: %w", err))
		} else {
			encListenOK = true
			a.publishDDRListeners(nextEncListeners)
		}
	}

	if reverseChanged {
		boundDNS, boundEnc := prev.dnsListen, prev.encListen
		if dnsListenOK {
			boundDNS = nextDNSListeners
		}
		if encListenOK {
			boundEnc = nextEncListeners
		}
		if listeners := a.reverseListenerEndpoints(cfg.Listeners, boundDNS, boundEnc); !slices.Equal(reverseListeners, listeners) {
			var skipped []string
			reverseStatuses, skipped = a.reverse.Reconfigure(zoneEngine, cfg.ReverseResolvers, listeners)
			newlySkipped = append(newlySkipped, skipped...)
		}
		for _, status := range reverseStatuses {
			if status.Skipped == reverse.SkippedSelfLoop && slices.Contains(newlySkipped, status.Address) {
				a.log.Warn("reverse resolver skipped", "address", status.Address, "reason", status.Skipped)
				a.event(model.EventWarn, "config", "reverse-resolver-skipped", status.Address,
					"The Reverse Resolver matches a listener on this Node and was skipped.")
				newlySkipped = slices.DeleteFunc(newlySkipped, func(address string) bool { return address == status.Address })
			}
		}
	}

	haOK := false
	if haChanged {
		err := a.haMgr.Configure(cfg.HA)
		if initial {
			err = errors.Join(err, a.haMgr.Start())
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("ha: %w", err))
		} else {
			haOK = true
		}
	}

	// Flush cache ONLY when views, zones, filters, or upstream policy changed
	// (and the cache was not just replaced with a fresh one).
	if !replaceCache && nextCache != nil && (viewsOK || zonesOK || filterOK || upstreamOK) {
		nextCache.Flush()
	}

	listeners := a.buildListenerStatuses(cfg.Listeners, dnsListenErr, encListenErr)
	var cfgErrStr string
	if len(errs) > 0 {
		cfgErrStr = errors.Join(errs...).Error()
	}

	// Update per-section applied snapshots only for sections that succeeded.
	a.stateMu.Lock()
	a.storeRevision = rev
	a.applied.initialized = true
	a.applied.zonesFailed = zonesChanged && !zonesOK
	a.applied.filterFailed = filterChanged && !filterOK
	a.applied.upstreamFailed = upstreamChanged && !upstreamOK
	a.applied.vpnFailed = vpnChanged && !vpnOK
	a.applied.haFailed = haChanged && !haOK
	if viewsOK {
		a.applied.views = slices.Clone(cfg.Views)
	}
	if zonesChanged {
		a.applied.zones = slices.Clone(cfg.Zones)
	}
	if filterOK {
		a.applied.blocklists = slices.Clone(cfg.Blocklists)
		a.applied.rules = slices.Clone(cfg.Rules)
		a.applied.blocking = cfg.Blocking
		a.applied.protections.Enabled = slices.Clone(cfg.Protections.Enabled)
	}
	if cacheChanged {
		a.applied.cache = cfg.Cache
	}
	if archiveChanged {
		a.applied.archive = cfg.Archive
		a.applied.archiveMode = cfg.HA.Mode
		a.applied.archiveNode = archiveNode
	}
	if assistantChanged {
		a.applied.assistant = cfg.Assistant
	}
	if telemetryOK {
		a.applied.telemetry = cfg.Telemetry
	}
	if upstreamOK {
		a.applied.upstream = cfg.Upstream
	}
	if dnssecOK {
		a.applied.dnssec = cfg.DNSSEC.Clone()
	}
	if vpnOK {
		a.applied.vpn = cfg.VPN
		a.applied.vpnHAMode = cfg.HA.Mode
	}
	if tlsOK {
		a.applied.tls = (&model.Config{TLS: cfg.TLS}).Clone().TLS
	}
	if haOK {
		a.applied.ha = cfg.HA
	}
	if dnsListenOK {
		a.applied.dnsListen = slices.Clone(nextDNSListeners)
	}
	if encListenOK {
		a.applied.encListen = slices.Clone(nextEncListeners)
	}
	a.applied.allListen = slices.Clone(cfg.Listeners)
	if reverseChanged {
		a.applied.reverse = (&model.Config{ReverseResolvers: cfg.ReverseResolvers}).Clone().ReverseResolvers
	}
	a.listeners = listeners
	a.configError = cfgErrStr
	if cfgErrStr == "" {
		a.activeRevision = rev
	}
	close(a.revApplied)
	a.revApplied = make(chan struct{})
	a.stateMu.Unlock()

	if !assistantChanged && (viewsChanged || zonesChanged) {
		a.assistant.CloseIdleConnections()
	}

	if cfgErrStr != "" {
		a.log.Warn("configuration revision applied with errors", "revision", rev, "error", cfgErrStr)
		a.event(model.EventError, "config", "failed", "", fmt.Sprintf("Settings could not be fully applied (revision %d).", rev))
	} else {
		a.log.Info("configuration revision applied", "revision", rev)
		a.event(model.EventInfo, "config", "applied", "", fmt.Sprintf("Settings applied (revision %d).", rev))
	}
}

// Include live sockets on allocated ports and sockets kept after a failed bind.
func (a *App) reverseListenerEndpoints(configured []model.ListenerConfig, bound ...[]model.ListenerConfig) []model.ListenerConfig {
	out := slices.Clone(configured)
	for _, listeners := range bound {
		for _, listener := range listeners {
			transport := string(listener.Protocol)
			if listener.Protocol == model.ProtoDNS {
				transport = "udp"
			}
			if addr := a.ListenerAddr(listener.Name, transport); addr != nil {
				listener.Address = addr.String()
				if !slices.Contains(out, listener) {
					out = append(out, listener)
				}
			}
		}
	}
	return out
}

func (a *App) buildListenerStatuses(configured []model.ListenerConfig, dnsErr, encErr error) []model.ListenerStatus {
	out := make([]model.ListenerStatus, 0, len(configured))
	for _, l := range configured {
		st := model.ListenerStatus{ListenerConfig: l}
		switch l.Protocol {
		case model.ProtoDNS:
			if a.dnsServer.Addr(l.Name, "tcp") != nil || a.dnsServer.Addr(l.Name, "udp") != nil {
				st.Running = true
			}
			if dnsErr != nil && !st.Running {
				st.Error = dnsErr.Error()
			}
		case model.ProtoDoT, model.ProtoDoH:
			if a.dohdotSrv.Addr(l.Name) != nil {
				st.Running = true
			}
			if encErr != nil && !st.Running {
				st.Error = encErr.Error()
			}
		}
		out = append(out, st)
	}
	return out
}

type ddrSnapshot struct {
	listeners []model.ListenerConfig
	certNames []string
}

// The listener reconciliation and certificate watcher both publish here.
func (a *App) updateDDR(update func(*ddrSnapshot)) {
	for {
		prev := a.ddr.Load()
		next := new(ddrSnapshot)
		if prev != nil {
			*next = *prev
		}
		update(next)
		if a.ddr.CompareAndSwap(prev, next) {
			return
		}
	}
}

func (a *App) publishDDRListeners(configs []model.ListenerConfig) {
	active := make([]model.ListenerConfig, 0, len(configs))
	for _, l := range configs {
		if addr := a.dohdotSrv.Addr(l.Name); addr != nil {
			l.Address = addr.String()
			active = append(active, l)
		}
	}
	a.updateDDR(func(next *ddrSnapshot) { next.listeners = active })
}

type ddrZoneEngine struct {
	base model.ZoneViewEngine
	app  *App
}

func (d *ddrZoneEngine) Lookup(view string, q dns.Question) model.AuthResult {
	if d.base != nil {
		if res := d.base.Lookup(view, q); res.Handled {
			return res
		}
	}
	if !dns.IsSubDomain("resolver.arpa.", q.Name) {
		return model.AuthResult{}
	}
	if state := d.app.ddr.Load(); state != nil {
		return dohdot.DDRLookup(q, state.listeners, state.certNames)
	}
	return dohdot.DDRLookup(q, nil, nil)
}

// resolveLocalZone resolves host to IP addresses strictly from the Node's
// in-process authoritative zones, returning the first configured View that
// answers with at least one A or AAAA record.
func (a *App) resolveLocalZone(host string) []netip.Addr {
	a.stateMu.Lock()
	zones := a.curZones
	views := slices.Clone(a.applied.views)
	a.stateMu.Unlock()

	if zones == nil {
		return nil
	}
	fqdn := dns.Fqdn(host)
	if _, ok := dns.IsDomainName(fqdn); !ok {
		return nil
	}

	lookupInView := func(view string) []netip.Addr {
		var addrs []netip.Addr
		for _, qtype := range []uint16{dns.TypeA, dns.TypeAAAA} {
			res := zones.Lookup(view, dns.Question{Name: fqdn, Qtype: qtype, Qclass: dns.ClassINET})
			if !res.Handled || res.Rcode != dns.RcodeSuccess {
				continue
			}
			for _, rr := range res.Answer {
				switch r := rr.(type) {
				case *dns.A:
					if ip, ok := netip.AddrFromSlice(r.A.To4()); ok {
						addrs = append(addrs, ip.Unmap())
					}
				case *dns.AAAA:
					if ip, ok := netip.AddrFromSlice(r.AAAA.To16()); ok {
						addrs = append(addrs, ip.Unmap())
					}
				}
			}
		}
		return addrs
	}

	triedAny := false
	for _, v := range views {
		if v.Action != "" && v.Action != model.ViewAllow {
			continue
		}
		triedAny = true
		if addrs := lookupInView(v.Name); len(addrs) > 0 {
			return addrs
		}
	}
	if !triedAny {
		return lookupInView("")
	}
	return nil
}
