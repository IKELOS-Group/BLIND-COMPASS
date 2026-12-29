package app

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"blind-compass/internal/backup"
	"blind-compass/internal/diagreport"
	"blind-compass/internal/homelan"
	"blind-compass/internal/model"
)

type observedLookup struct {
	listener string
	client   string
	at       time.Time
	count    uint64
}

// lanObserver records privacy-safe client IP timestamps (never domain names)
// strictly while onboarding device verification is active.
type lanObserver struct {
	active atomic.Bool
	mu     sync.Mutex
	seen   []observedLookup
}

func (o *lanObserver) record(listener, client string, at time.Time) {
	if client == "" {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	for i := range o.seen {
		if o.seen[i].client == client && o.seen[i].listener == listener {
			o.seen[i].count++
			if at.After(o.seen[i].at) {
				o.seen[i].at = at
			}
			return
		}
	}
	if len(o.seen) >= 128 {
		o.seen = o.seen[1:]
	}
	o.seen = append(o.seen, observedLookup{listener: listener, client: client, at: at, count: 1})
}

func (o *lanObserver) clear() {
	o.active.Store(false)
	o.mu.Lock()
	o.seen = nil
	o.mu.Unlock()
}

func (o *lanObserver) snapshot() []observedLookup {
	o.mu.Lock()
	defer o.mu.Unlock()
	return slices.Clone(o.seen)
}

func (a *App) homeLANControlTLSConfig() *tls.Config {
	mgrCfg := a.tlsMgr.TLSConfig("h2", "http/1.1")
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		NextProtos: []string{"h2", "http/1.1"},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if st := a.tlsMgr.Status(); st.Mode != "" && !st.NotAfter.IsZero() && mgrCfg.GetCertificate != nil {
				if cert, err := mgrCfg.GetCertificate(hello); err == nil && cert != nil {
					return cert, nil
				}
			}
			return &a.homeCert.TLSCert, nil
		},
	}
}

func (a *App) activeConsoleCertInfo() (fingerprint string, selfSigned bool) {
	if st := a.tlsMgr.Status(); st.Mode != "" && !st.NotAfter.IsZero() && st.FingerprintSHA256 != "" {
		return st.FingerprintSHA256, st.SelfSigned
	}
	if a.homeCert != nil {
		return a.homeCert.FingerprintSHA256, true
	}
	return "", false
}

func (a *App) consoleURL() string {
	a.lifeMu.Lock()
	defer a.lifeMu.Unlock()
	return a.ctrlTLSURL
}

func (a *App) HomeLAN() *model.HomeLANInfo {
	if a.opts.HomeLAN == nil {
		return nil
	}
	port := 8053
	a.lifeMu.Lock()
	addr, url := a.ctrlAddr, a.ctrlTLSURL
	a.lifeMu.Unlock()
	if ap, err := netip.ParseAddrPort(addr); err == nil {
		port = int(ap.Port())
	} else if ap, err := netip.ParseAddrPort(a.opts.ControlAddr); err == nil && ap.Port() != 0 {
		port = int(ap.Port())
	}
	fp, selfSigned := a.activeConsoleCertInfo()
	var subnet string
	if a.opts.HomeLAN.Subnet.IsValid() {
		subnet = a.opts.HomeLAN.Subnet.String()
	}
	return &model.HomeLANInfo{
		Enabled:               true,
		IP:                    a.opts.HomeLAN.IP.String(),
		Port:                  port,
		Subnet:                subnet,
		Interface:             a.opts.HomeLAN.Interface,
		ConsoleURL:            url,
		CertFingerprintSHA256: fp,
		SelfSigned:            selfSigned,
	}
}

func (a *App) loadOnboardingState(ctx context.Context) (model.OnboardingState, bool, error) {
	raw, err := a.store.KVGet(ctx, model.KVOnboardingBucket, model.KVOnboardingKey)
	if err != nil || len(raw) == 0 {
		return model.OnboardingState{CompletedSteps: []string{}}, false, err
	}
	var st model.OnboardingState
	if err := json.Unmarshal(raw, &st); err != nil {
		return model.OnboardingState{CompletedSteps: []string{}}, false, nil
	}
	if st.CompletedSteps == nil {
		st.CompletedSteps = []string{}
	}
	return st, true, nil
}

func (a *App) saveOnboardingState(ctx context.Context, st model.OnboardingState) error {
	st.UpdatedAt = time.Now().UTC()
	if st.CompletedSteps == nil {
		st.CompletedSteps = []string{}
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if err := a.store.KVPut(ctx, model.KVOnboardingBucket, model.KVOnboardingKey, raw); err != nil {
		return err
	}
	active := onboardingIsActive(st)
	if active {
		a.qlog.observer.active.Store(true)
	} else {
		a.qlog.observer.clear()
	}
	return nil
}

func (a *App) ensureInitialOnboarding(ctx context.Context) error {
	a.onboardingMu.Lock()
	defer a.onboardingMu.Unlock()
	_, found, err := a.loadOnboardingState(ctx)
	if err != nil || found {
		return err
	}
	return a.saveOnboardingState(ctx, model.OnboardingState{
		Started:        true,
		CurrentStep:    model.OnboardingStepWelcome,
		CompletedSteps: []string{},
	})
}

func (a *App) syncOnboardingObserver(ctx context.Context) {
	st, found, err := a.loadOnboardingState(ctx)
	if err == nil && found && onboardingIsActive(st) {
		a.qlog.observer.active.Store(true)
	}
}

func (a *App) StartOnboarding(ctx context.Context) error {
	a.onboardingMu.Lock()
	defer a.onboardingMu.Unlock()
	st, _, err := a.loadOnboardingState(ctx)
	if err != nil {
		return err
	}
	st.Started = true
	st.Dismissed = false
	if st.CurrentStep == "" {
		st.CurrentStep = model.OnboardingStepWelcome
	}
	return a.saveOnboardingState(ctx, st)
}

func onboardingRemainingSteps(st model.OnboardingState) []string {
	var rem []string
	welcomeDone := slices.Contains(st.CompletedSteps, model.OnboardingStepWelcome) ||
		st.VPNVerified || st.LANDNSConfirmed || st.Completed
	if !welcomeDone {
		rem = append(rem, model.OnboardingStepWelcome)
	}
	if !st.VPNVerified {
		rem = append(rem, model.OnboardingStepVPN)
	}
	if !st.LANDNSConfirmed {
		rem = append(rem, model.OnboardingStepDNSPrivacy)
	}
	if !st.DeviceVerified {
		rem = append(rem, model.OnboardingStepDeviceTest)
	}
	if !(st.Completed && st.DeviceVerified) {
		rem = append(rem, model.OnboardingStepRouter)
	}
	if rem == nil {
		return []string{}
	}
	return rem
}

func onboardingIsActive(st model.OnboardingState) bool {
	return st.Started && !st.Completed && !st.Dismissed && len(onboardingRemainingSteps(st)) > 0
}

func (a *App) suggestedLANDNS() (ip string, cidrs []string) {
	if a.opts.HomeLAN != nil && a.opts.HomeLAN.IP.IsValid() {
		ip = a.opts.HomeLAN.IP.String()
		if a.opts.HomeLAN.Subnet.IsValid() {
			cidrs = []string{a.opts.HomeLAN.Subnet.String()}
		} else if a.opts.HomeLAN.IP.Is4() {
			cidrs = []string{netip.PrefixFrom(a.opts.HomeLAN.IP, 24).Masked().String()}
		}
		return ip, cidrs
	}
	if candidates, err := homelan.HostInterfaces(); err == nil {
		if sel, err := homelan.Resolve("auto", candidates); err == nil {
			return sel.IP.String(), []string{sel.Subnet.String()}
		}
		for _, c := range candidates {
			if !c.Up || c.Loopback || c.PointToPoint {
				continue
			}
			for _, p := range c.Prefixes {
				if p.Addr().Is4() && p.Addr().IsPrivate() {
					sub := p
					if sub.Bits() == 32 {
						sub = netip.PrefixFrom(p.Addr(), 24)
					}
					return p.Addr().String(), []string{sub.Masked().String()}
				}
			}
		}
	}
	return "", []string{}
}

func (a *App) cachedPort53Check(daemon model.DaemonStatus, suggestedIP string) *model.PreflightCheck {
	for _, l := range daemon.Listeners {
		if _, port, err := net.SplitHostPort(l.Address); err == nil && port == "53" && l.Running && l.Error == "" {
			return &model.PreflightCheck{
				ID:      "port53",
				Title:   "DNS port 53 availability",
				Status:  "ok",
				Summary: "Blind Compass is actively listening on DNS port 53 (" + l.Address + ").",
			}
		}
	}
	addr, err := netip.ParseAddr(suggestedIP)
	if err != nil || !addr.Is4() {
		return nil
	}
	a.port53Mu.Lock()
	defer a.port53Mu.Unlock()
	if a.port53Cached != nil && time.Since(a.port53At) < 10*time.Second {
		cp := *a.port53Cached
		return &cp
	}
	chk := homelan.ProbeDNS53(addr)
	a.port53Cached = &chk
	a.port53At = time.Now()
	cp := chk
	return &cp
}

func (a *App) diagInput(ctx context.Context, probe53 bool) (diagreport.Input, error) {
	cfg, _, err := a.store.Load(ctx)
	if err != nil {
		return diagreport.Input{}, err
	}
	daemon := a.Status()
	home := a.HomeLAN()
	var backupSched *model.BackupScheduleStatus
	if ov, err := a.backups.Overview(ctx); err == nil {
		s := ov.Schedule
		backupSched = &s
	}
	var port53 *model.PreflightCheck
	if probe53 {
		sugIP, _ := a.suggestedLANDNS()
		port53 = a.cachedPort53Check(daemon, sugIP)
	}
	return diagreport.Input{
		Now:            time.Now().UTC(),
		DataDir:        a.opts.DataDir,
		Config:         cfg,
		Daemon:         daemon,
		Egress:         a.pool.Status(),
		Upstream:       a.engine.Status(),
		TLS:            a.TLSStatus(),
		HA:             a.HAStatus(),
		Cache:          a.CacheStats(),
		Protections:    a.filter.Protections(),
		Lists:          a.filter.Lists(),
		Events:         a.Events(50),
		BackupSchedule: backupSched,
		HomeLAN:        home,
		Port53Check:    port53,
	}, nil
}

func (a *App) buildOnboardingStatus(ctx context.Context, st model.OnboardingState, callerIP string) (model.OnboardingStatus, error) {
	in, err := a.diagInput(ctx, true)
	if err != nil {
		return model.OnboardingStatus{}, err
	}
	sugIP, sugCIDRs := a.suggestedLANDNS()
	histMode, retDays := diagreport.DetectQueryHistoryMode(in.Config.Telemetry)
	fp, selfSigned := a.activeConsoleCertInfo()
	cleanCaller := ""
	if addr, err := netip.ParseAddr(strings.TrimSpace(callerIP)); err == nil {
		cleanCaller = addr.Unmap().WithZone("").String()
	}
	rem := onboardingRemainingSteps(st)
	return model.OnboardingStatus{
		Active:                onboardingIsActive(st),
		State:                 st,
		RemainingSteps:        rem,
		CallerIP:              cleanCaller,
		SuggestedLANIP:        sugIP,
		SuggestedPort:         53,
		SuggestedCIDRs:        sugCIDRs,
		ConsoleURL:            a.consoleURL(),
		CertFingerprintSHA256: fp,
		CertSelfSigned:        selfSigned,
		DirectEgressAllowed:   a.opts.Startup.AllowDirectEgress,
		Preflight:             diagreport.BuildPreflight(in),
		Profiles:              diagreport.ProtectionProfiles(),
		CurrentProfile:        diagreport.DetectProtectionProfile(in.Config),
		CurrentHistoryMode:    histMode,
		CurrentRetentionDays:  retDays,
		ListReadiness:         diagreport.SummarizeListReadiness(in.Config, in.Protections, in.Lists),
	}, nil
}

func (a *App) OnboardingStatus(ctx context.Context, callerIP string) (model.OnboardingStatus, error) {
	a.onboardingMu.Lock()
	st, _, err := a.loadOnboardingState(ctx)
	a.onboardingMu.Unlock()
	if err != nil {
		return model.OnboardingStatus{}, err
	}
	return a.buildOnboardingStatus(ctx, st, callerIP)
}

func (a *App) UpdateOnboarding(ctx context.Context, callerIP string, patch model.OnboardingUpdate) (model.OnboardingStatus, error) {
	if patch.CurrentStep != "" && !slices.Contains(model.OnboardingSteps, patch.CurrentStep) {
		return model.OnboardingStatus{}, fmt.Errorf("unknown onboarding step %q", patch.CurrentStep)
	}
	for _, step := range patch.CompletedSteps {
		if !slices.Contains(model.OnboardingSteps, step) {
			return model.OnboardingStatus{}, fmt.Errorf("unknown onboarding step %q", step)
		}
	}

	a.onboardingMu.Lock()
	st, _, err := a.loadOnboardingState(ctx)
	if err != nil {
		a.onboardingMu.Unlock()
		return model.OnboardingStatus{}, err
	}
	if patch.Started != nil {
		st.Started = *patch.Started
	}
	if patch.Dismissed != nil {
		st.Dismissed = *patch.Dismissed
	}
	if patch.Completed != nil {
		if *patch.Completed && !st.DeviceVerified {
			a.onboardingMu.Unlock()
			return model.OnboardingStatus{}, errors.New("verify one device before completing whole-network setup")
		}
		st.Completed = *patch.Completed
	}
	if patch.CurrentStep != "" {
		if patch.CurrentStep == model.OnboardingStepRouter && !st.DeviceVerified {
			a.onboardingMu.Unlock()
			return model.OnboardingStatus{}, errors.New("verify one device before opening whole-network router instructions")
		}
		st.CurrentStep = patch.CurrentStep
	}
	if patch.CompletedSteps != nil {
		st.CompletedSteps = slices.Clone(patch.CompletedSteps)
	}
	if patch.DevicePlatform != nil {
		st.DevicePlatform = strings.TrimSpace(*patch.DevicePlatform)
	}
	if patch.PreviousDNS != nil {
		st.PreviousDNS = strings.TrimSpace(*patch.PreviousDNS)
	}
	if patch.TestDeviceIP != nil {
		ipStr := strings.TrimSpace(*patch.TestDeviceIP)
		if ipStr != "" {
			if _, err := netip.ParseAddr(ipStr); err != nil {
				a.onboardingMu.Unlock()
				return model.OnboardingStatus{}, errors.New("test_device_ip must be a valid IP address")
			}
		}
		st.TestDeviceIP = ipStr
	}
	if patch.RouterPreviousDNS != nil {
		st.RouterPreviousDNS = strings.TrimSpace(*patch.RouterPreviousDNS)
	}
	if err := a.saveOnboardingState(ctx, st); err != nil {
		a.onboardingMu.Unlock()
		return model.OnboardingStatus{}, err
	}
	a.onboardingMu.Unlock()
	return a.buildOnboardingStatus(ctx, st, callerIP)
}

func (a *App) VerifyOnboardingVPN(ctx context.Context, callerIP, queryName string) (model.VPNVerifyResult, error) {
	name := strings.TrimSpace(queryName)
	if name == "" {
		name = "example.com"
	}
	egress := a.pool.Status()
	directTunnelIDs := map[string]bool{"direct": true}
	var nonDirectActive int
	var faultHints []string
	for _, t := range egress.Tunnels {
		if t.Direct {
			directTunnelIDs[t.ID] = true
			continue
		}
		if t.State == model.TunnelActive {
			nonDirectActive++
		}
		if t.Fault != nil {
			switch t.Fault.Code {
			case model.FaultNoReply:
				faultHints = appendUnique(faultHints, fmt.Sprintf("Server %s did not complete a WireGuard handshake. Check your private key, tunnel IP, endpoint IP:port, and UDP firewall rules.", t.Name))
			case model.FaultKey, model.FaultConfig:
				faultHints = appendUnique(faultHints, fmt.Sprintf("Server %s rejected the WireGuard key or profile settings.", t.Name))
			case model.FaultSlowRoutes:
				hint := fmt.Sprintf("Routes on %s exceeded the latency limit.", t.Name)
				if r := t.Fault.Routes; r != nil && r.BestMillis > r.LimitMillis && r.LimitMillis > 0 {
					hint = fmt.Sprintf("The fastest route rejected for latency on %s took %.0f ms (median) against a %.0f ms limit.", t.Name, math.Ceil(r.BestMillis), r.LimitMillis)
				}
				faultHints = appendUnique(faultHints, hint+" Choose a closer VPN location or adjust Latency limit in VPN & Routes → Settings.")
			case model.FaultBackupOnly:
				faultHints = appendUnique(faultHints, fmt.Sprintf("%s is serving from a backup route only: no route within the latency limit works.", t.Name))
			case model.FaultFewOperators:
				faultHints = appendUnique(faultHints, "No Relay/Resolver pair had distinct operators from your VPN provider. Check your VPN operator name.")
			default:
				faultHints = appendUnique(faultHints, fmt.Sprintf("Tunnel %s reported fault: %s.", t.Name, t.Fault.Code))
			}
		}
	}

	out := model.VPNVerifyResult{
		Name:    name,
		Answers: []string{},
		Hints:   []string{},
	}

	traceCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	traceRes, traceErr := a.Trace(traceCtx, model.TraceRequest{Name: name, Type: "A"})
	cancel()

	out.TotalMillis = traceRes.TotalMillis
	out.Rcode = traceRes.Rcode
	if len(traceRes.Answer) > 0 {
		out.Answers = slices.Clone(traceRes.Answer)
	}

	var won *model.TraceAttempt
	for i := range traceRes.Attempts {
		if traceRes.Attempts[i].Won {
			won = &traceRes.Attempts[i]
			break
		}
	}

	if won != nil {
		r := won.Route
		out.Tunnel = r.TunnelName
		out.VPNOperator = r.VPNOperator
		out.Relay = r.Relay
		out.RelayOperator = r.RelayOperator
		out.Resolver = r.Resolver
		out.ResolverOperator = r.ResolverOperator
		out.Protocol = r.Protocol

		if directTunnelIDs[r.TunnelID] || strings.EqualFold(r.VPNOperator, "direct") || nonDirectActive == 0 && a.opts.Startup.AllowDirectEgress {
			out.OK = false
			out.DirectRejected = true
			out.Diagnosis = "The lookup succeeded over direct host egress (--allow-direct-egress), not a VPN tunnel. Direct lookups cannot satisfy the VPN requirement."
			out.Hints = appendUnique(faultHints,
				"Configure Mullvad or a WireGuard profile and wait for an active VPN tunnel.",
				"Restart blind-compassd without --allow-direct-egress so lookups never bypass the VPN.",
			)
			st, _ := a.OnboardingStatus(ctx, callerIP)
			out.Onboarding = st
			return out, nil
		}
	}

	if traceErr != nil || won == nil || traceRes.Error != "" || traceRes.Rcode != "NOERROR" || len(traceRes.Answer) == 0 {
		out.OK = false
		switch {
		case len(egress.Tunnels) == 0:
			out.Diagnosis = "No VPN tunnel is configured yet."
			out.Hints = appendUnique(faultHints, "Save your Mullvad credentials or import a WireGuard .conf profile above first.")
		case nonDirectActive == 0 && a.opts.Startup.AllowDirectEgress:
			out.DirectRejected = true
			out.Diagnosis = "No verified VPN tunnel is active, and direct host egress cannot satisfy the VPN requirement."
			out.Hints = appendUnique(faultHints, "Check your WireGuard key, tunnel IP, and endpoint IP:port, then restart without --allow-direct-egress.")
		case nonDirectActive == 0:
			out.Diagnosis = "The VPN tunnel is not active and verified yet."
			out.Hints = appendUnique(faultHints,
				"Wait a few seconds if the tunnel is still connecting or verifying routes.",
				"Verify that your WireGuard private key, assigned tunnel IP, and literal IP:port endpoint are correct.",
			)
		case traceErr != nil:
			out.Diagnosis = "Could not run the upstream verification lookup: " + traceErr.Error()
			out.Hints = faultHints
		default:
			msg := traceRes.Error
			if msg == "" {
				msg = "upstream returned " + traceRes.Rcode
			}
			out.Diagnosis = "Upstream lookup through the tunnel did not succeed (" + msg + ")."
			out.Hints = appendUnique(faultHints, "Check VPN & Routes for quarantined routes or try rotating to another VPN server.")
		}
		st, _ := a.OnboardingStatus(ctx, callerIP)
		out.Onboarding = st
		return out, nil
	}

	out.OK = true
	routeDesc := fmt.Sprintf("%s -> %s", out.Tunnel, out.Resolver)
	if out.Relay != "" {
		routeDesc = fmt.Sprintf("%s -> %s -> %s", out.Tunnel, out.Relay, out.Resolver)
	}

	a.onboardingMu.Lock()
	st, _, err := a.loadOnboardingState(ctx)
	if err == nil {
		st.Started = true
		st.Dismissed = false
		st.VPNVerified = true
		st.VPNVerifiedAt = time.Now().UTC()
		st.VPNVerifiedTunnel = out.Tunnel
		st.VPNVerifiedRoute = routeDesc
		st.CompletedSteps = appendUnique(st.CompletedSteps, model.OnboardingStepWelcome, model.OnboardingStepVPN)
		_ = a.saveOnboardingState(ctx, st)
	}
	a.onboardingMu.Unlock()

	status, err := a.OnboardingStatus(ctx, callerIP)
	if err != nil {
		return out, err
	}
	out.Onboarding = status
	return out, nil
}

func (a *App) waitLocalRevision(ctx context.Context, rev int64) {
	waitCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	for {
		a.stateMu.Lock()
		seen := a.storeRevision >= rev
		ch := a.revApplied
		a.stateMu.Unlock()
		if seen {
			return
		}
		select {
		case <-ch:
		case <-waitCtx.Done():
			return
		}
	}
}

func (a *App) ConfirmLANDNS(ctx context.Context, callerIP string, req model.LANConfirmRequest) (model.LANConfirmResult, error) {
	if !req.Confirmed {
		return model.LANConfirmResult{}, errors.New("explicit confirmation is required before enabling LAN DNS")
	}
	a.onboardingMu.Lock()
	stCheck, _, err := a.loadOnboardingState(ctx)
	a.onboardingMu.Unlock()
	if err != nil {
		return model.LANConfirmResult{}, err
	}
	if !stCheck.VPNVerified {
		return model.LANConfirmResult{}, errors.New("verify an external lookup through the VPN before enabling LAN DNS")
	}

	listenIP, err := netip.ParseAddr(strings.TrimSpace(req.ListenIP))
	if err != nil || listenIP.IsUnspecified() {
		return model.LANConfirmResult{}, errors.New("listen_ip must be an explicit IP address on this machine")
	}
	listenIP = listenIP.Unmap()
	port := req.Port
	if port == 0 {
		port = 53
	}
	if port < 1 || port > 65535 {
		return model.LANConfirmResult{}, errors.New("port must be between 1 and 65535")
	}
	if len(req.AllowedCIDRs) == 0 {
		return model.LANConfirmResult{}, errors.New("at least one allowed network or device is required")
	}
	cidrs := make([]string, 0, len(req.AllowedCIDRs))
	for _, raw := range req.AllowedCIDRs {
		s := strings.TrimSpace(raw)
		if !strings.Contains(s, "/") {
			ip, err := netip.ParseAddr(s)
			if err != nil {
				return model.LANConfirmResult{}, fmt.Errorf("invalid allowed address %q", raw)
			}
			ip = ip.Unmap()
			bits := 128
			if ip.Is4() {
				bits = 32
			}
			cidrs = appendUnique(cidrs, netip.PrefixFrom(ip, bits).String())
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return model.LANConfirmResult{}, fmt.Errorf("invalid allowed CIDR %q", raw)
		}
		cidrs = appendUnique(cidrs, p.Masked().String())
	}

	lanAddr := netip.AddrPortFrom(listenIP, uint16(port)).String()

	cfg, rev, err := a.store.Load(ctx)
	if err != nil {
		return model.LANConfirmResult{}, err
	}
	next := cfg.Clone()
	next.Listeners = slices.Clone(cfg.Listeners)
	next.Views = slices.Clone(cfg.Views)
	next.Blocklists = slices.Clone(cfg.Blocklists)

	if req.ProtectionProfile != "" {
		if err := diagreport.ApplyProtectionProfile(next, req.ProtectionProfile); err != nil {
			return model.LANConfirmResult{}, err
		}
	}
	if req.QueryHistoryMode != "" {
		if err := diagreport.ApplyQueryHistoryMode(next, req.QueryHistoryMode, req.RetentionDays); err != nil {
			return model.LANConfirmResult{}, err
		}
	}

	// Update or add the "lan" DNS listener while keeping loopback listeners intact.
	lanIdx := slices.IndexFunc(next.Listeners, func(l model.ListenerConfig) bool { return l.Name == "lan" })
	if lanIdx >= 0 {
		next.Listeners[lanIdx] = model.ListenerConfig{Name: "lan", Protocol: model.ProtoDNS, Address: lanAddr}
	} else if addrIdx := slices.IndexFunc(next.Listeners, func(l model.ListenerConfig) bool {
		return l.Protocol == model.ProtoDNS && l.Address == lanAddr
	}); addrIdx >= 0 {
		// Reuse an existing listener already bound to the exact requested address.
		next.Listeners[addrIdx].Protocol = model.ProtoDNS
	} else {
		next.Listeners = append(next.Listeners, model.ListenerConfig{Name: "lan", Protocol: model.ProtoDNS, Address: lanAddr})
	}

	targetListener := "lan"
	if !slices.ContainsFunc(next.Listeners, func(l model.ListenerConfig) bool { return l.Name == "lan" }) {
		for _, l := range next.Listeners {
			if l.Address == lanAddr {
				targetListener = l.Name
				break
			}
		}
	}

	viewCfg := model.ViewConfig{
		Name:        "lan",
		Listeners:   []string{targetListener},
		ClientCIDRs: cidrs,
		Action:      model.ViewAllow,
	}
	viewIdx := slices.IndexFunc(next.Views, func(v model.ViewConfig) bool { return v.Name == "lan" })
	if viewIdx >= 0 {
		viewCfg.NoBlocking = next.Views[viewIdx].NoBlocking
		viewCfg.NoUpstream = next.Views[viewIdx].NoUpstream
		next.Views[viewIdx] = viewCfg
	} else {
		next.Views = append([]model.ViewConfig{viewCfg}, next.Views...)
	}

	res, err := a.store.Apply(ctx, next, model.ApplyOptions{ExpectedRevision: rev})
	if err != nil {
		return model.LANConfirmResult{}, err
	}
	a.waitLocalRevision(ctx, res.Revision)

	// Invalidate cached port 53 preflight check and kick list refresh if egress is up.
	a.port53Mu.Lock()
	a.port53Cached = nil
	a.port53Mu.Unlock()
	if a.pool.Status().Healthy {
		go func() { _ = a.filter.Refresh(a.ctx) }()
	}

	daemon := a.Status()
	var running bool
	var listenerErr string
	for _, l := range daemon.Listeners {
		if l.Name == targetListener || l.Address == lanAddr {
			running = l.Running && l.Error == ""
			listenerErr = l.Error
			break
		}
	}
	if !running && listenerErr == "" && daemon.ConfigError != "" {
		listenerErr = daemon.ConfigError
	}

	a.onboardingMu.Lock()
	st, _, err := a.loadOnboardingState(ctx)
	if err == nil {
		st.Started = true
		st.Dismissed = false
		st.LANDNSAddress = lanAddr
		st.LANDNSCIDRs = cidrs
		st.ProtectionProfile = req.ProtectionProfile
		st.QueryHistoryMode = req.QueryHistoryMode
		if running {
			st.LANDNSConfirmed = true
			st.LANDNSConfirmedAt = time.Now().UTC()
			st.CompletedSteps = appendUnique(st.CompletedSteps, model.OnboardingStepDNSPrivacy)
		} else {
			st.LANDNSConfirmed = false
		}
		_ = a.saveOnboardingState(ctx, st)
	}
	a.onboardingMu.Unlock()

	onb, err := a.OnboardingStatus(ctx, callerIP)
	if err != nil {
		return model.LANConfirmResult{}, err
	}
	return model.LANConfirmResult{
		OK:              running,
		ListenerAddress: lanAddr,
		ListenerRunning: running,
		ListenerError:   listenerErr,
		Revision:        res.Revision,
		Onboarding:      onb,
	}, nil
}

func (a *App) ApplyPrivacyChoices(ctx context.Context, req model.PrivacyApplyRequest) (model.ApplyResult, error) {
	cfg, rev, err := a.store.Load(ctx)
	if err != nil {
		return model.ApplyResult{}, err
	}
	next := cfg.Clone()
	next.Blocklists = slices.Clone(cfg.Blocklists)
	if req.ProtectionProfile != "" {
		if err := diagreport.ApplyProtectionProfile(next, req.ProtectionProfile); err != nil {
			return model.ApplyResult{}, err
		}
	}
	if req.QueryHistoryMode != "" {
		if err := diagreport.ApplyQueryHistoryMode(next, req.QueryHistoryMode, req.RetentionDays); err != nil {
			return model.ApplyResult{}, err
		}
	}
	res, err := a.store.Apply(ctx, next, model.ApplyOptions{ExpectedRevision: rev})
	if err != nil {
		return model.ApplyResult{}, err
	}
	if res.Changed && a.pool.Status().Healthy {
		go func() { _ = a.filter.Refresh(a.ctx) }()
	}
	return res, nil
}

func (a *App) VerifyOnboardingDevice(ctx context.Context, callerIP string, req model.DeviceVerifyRequest) (model.DeviceVerifyResult, error) {
	var targetAddr netip.Addr
	if s := strings.TrimSpace(req.ClientIP); s != "" {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return model.DeviceVerifyResult{}, errors.New("client_ip must be a valid IP address")
		}
		targetAddr = addr.Unmap()
	}

	a.onboardingMu.Lock()
	st, _, err := a.loadOnboardingState(ctx)
	if err != nil {
		a.onboardingMu.Unlock()
		return model.DeviceVerifyResult{}, err
	}
	if !st.LANDNSConfirmed {
		a.onboardingMu.Unlock()
		return model.DeviceVerifyResult{}, errors.New("confirm and enable LAN DNS before verifying a device")
	}
	if s := strings.TrimSpace(req.DevicePlatform); s != "" {
		st.DevicePlatform = s
	}
	if s := strings.TrimSpace(req.PreviousDNS); s != "" {
		st.PreviousDNS = s
	}
	if targetAddr.IsValid() {
		st.TestDeviceIP = targetAddr.String()
	}
	since := st.LANDNSConfirmedAt
	if since.IsZero() {
		since = a.startedAt
	}
	allowedPrefixes := make([]netip.Prefix, 0, len(st.LANDNSCIDRs))
	for _, c := range st.LANDNSCIDRs {
		if p, err := netip.ParsePrefix(c); err == nil {
			allowedPrefixes = append(allowedPrefixes, p)
		}
	}
	_ = a.saveOnboardingState(ctx, st)
	a.onboardingMu.Unlock()

	matchesClient := func(clientStr string, at time.Time) (string, bool) {
		if !since.IsZero() && at.Before(since.Add(-time.Second)) {
			return "", false
		}
		addr, err := netip.ParseAddr(clientStr)
		if err != nil {
			return "", false
		}
		addr = addr.Unmap()
		if targetAddr.IsValid() {
			return addr.String(), addr == targetAddr
		}
		if len(allowedPrefixes) > 0 {
			for _, p := range allowedPrefixes {
				if p.Contains(addr) {
					return addr.String(), true
				}
			}
			return "", false
		}
		return addr.String(), !addr.IsLoopback()
	}

	var matchedClient string
	var matchedAt time.Time
	var lookupsSeen uint64

	for _, obs := range a.qlog.observer.snapshot() {
		if c, ok := matchesClient(obs.client, obs.at); ok {
			lookupsSeen += obs.count
			if obs.at.After(matchedAt) {
				matchedClient = c
				matchedAt = obs.at
			}
		}
	}
	if lookupsSeen == 0 {
		for _, ev := range a.Queries().Recent(500) {
			if ev.Transport == "simulate" || ev.Source == model.SourceRefused {
				continue
			}
			if c, ok := matchesClient(ev.Client, ev.Time); ok {
				lookupsSeen++
				if ev.Time.After(matchedAt) {
					matchedClient = c
					matchedAt = ev.Time
				}
			}
		}
	}

	if lookupsSeen > 0 {
		a.onboardingMu.Lock()
		st, _, err := a.loadOnboardingState(ctx)
		if err == nil {
			st.DeviceVerified = true
			st.DeviceVerifiedAt = matchedAt.UTC()
			st.DeviceVerifiedClient = matchedClient
			st.CompletedSteps = appendUnique(st.CompletedSteps, model.OnboardingStepDeviceTest)
			_ = a.saveOnboardingState(ctx, st)
		}
		a.onboardingMu.Unlock()

		onb, err := a.OnboardingStatus(ctx, callerIP)
		if err != nil {
			return model.DeviceVerifyResult{}, err
		}
		return model.DeviceVerifyResult{
			Verified:       true,
			ObservedClient: matchedClient,
			ObservedAt:     matchedAt.UTC(),
			LookupsSeen:    lookupsSeen,
			Message:        fmt.Sprintf("Confirmed: %d DNS lookup(s) from %s reached Blind Compass.", lookupsSeen, matchedClient),
			Onboarding:     onb,
		}, nil
	}

	onb, err := a.OnboardingStatus(ctx, callerIP)
	if err != nil {
		return model.DeviceVerifyResult{}, err
	}
	targetDesc := "your test device"
	if targetAddr.IsValid() {
		targetDesc = targetAddr.String()
	}
	dnsHost := st.LANDNSAddress
	if h, _, err := net.SplitHostPort(dnsHost); err == nil {
		dnsHost = h
	}
	return model.DeviceVerifyResult{
		Verified:   false,
		Message:    fmt.Sprintf("No lookup from %s has reached %s yet. Point that device's DNS to %s and open an uncached site (or run: nslookup example.com %s), then confirm again.", targetDesc, st.LANDNSAddress, dnsHost, dnsHost),
		Onboarding: onb,
	}, nil
}

func (a *App) Diagnostics(ctx context.Context) (model.DiagnosticsReport, error) {
	in, err := a.diagInput(ctx, false)
	if err != nil {
		return model.DiagnosticsReport{}, err
	}
	in.DNSSEC = a.recentDNSSEC(ctx)
	return diagreport.Evaluate(in), nil
}

func (a *App) SupportReport(ctx context.Context) (model.SupportReport, error) {
	in, err := a.diagInput(ctx, false)
	if err != nil {
		return model.SupportReport{}, err
	}
	in.DNSSEC = a.recentDNSSEC(ctx)
	return diagreport.BuildSupportReport(in), nil
}

func (a *App) BackupsOverview(ctx context.Context) (model.BackupsOverview, error) {
	return a.backups.Overview(ctx)
}

func (a *App) UpdateBackupSchedule(ctx context.Context, req model.BackupScheduleUpdate) (model.BackupScheduleStatus, error) {
	return a.backups.UpdateSchedule(ctx, req)
}

func (a *App) ExportBackup(ctx context.Context, password string, opts model.BackupCreateOptions) (model.BackupExportResult, error) {
	if opts.AppVersion == "" {
		opts.AppVersion = a.opts.Version
	}
	if opts.Kind == "" {
		opts.Kind = model.BackupKindManual
	}
	data, summary, err := backup.Create(ctx, a.opts.DataDir, a.store, a.vault, password, opts)
	if err != nil {
		return model.BackupExportResult{}, err
	}
	filename := fmt.Sprintf("blind-compass-%s-%s.bcbak", summary.Kind, summary.CreatedAt.UTC().Format("20060102T150405Z"))
	return model.BackupExportResult{
		Filename: filename,
		Summary:  summary,
		Backup:   string(data),
	}, nil
}

func (a *App) CreateLocalBackup(ctx context.Context, password string, opts model.BackupCreateOptions) (model.BackupLocalCreateResult, error) {
	if opts.AppVersion == "" {
		opts.AppVersion = a.opts.Version
	}
	return a.backups.CreateLocal(ctx, password, opts)
}

func (a *App) ReadLocalBackup(ctx context.Context, filename string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return a.backups.ReadFile(filename)
}

func (a *App) DeleteLocalBackup(ctx context.Context, filename string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return a.backups.DeleteFile(filename)
}

func (a *App) VerifyBackup(ctx context.Context, backupData []byte, password string) (model.BackupSummary, error) {
	if err := ctx.Err(); err != nil {
		return model.BackupSummary{}, err
	}
	return backup.Verify(backupData, password)
}

func (a *App) RestoreBackup(ctx context.Context, backupData []byte, password string) (model.BackupRestoreResult, error) {
	res, err := backup.Restore(ctx, a.opts.DataDir, a.store, a.vault, backupData, password)
	if err != nil {
		return model.BackupRestoreResult{}, err
	}
	a.waitLocalRevision(ctx, res.Revision)
	a.syncOnboardingObserver(ctx)
	return res, nil
}

func appendUnique(base []string, values ...string) []string {
	out := slices.Clone(base)
	for _, v := range values {
		if v != "" && !slices.Contains(out, v) {
			out = append(out, v)
		}
	}
	return out
}
