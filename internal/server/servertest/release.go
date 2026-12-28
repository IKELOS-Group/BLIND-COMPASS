package servertest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"blind-compass/internal/backup"
	"blind-compass/internal/diagreport"
	"blind-compass/internal/model"
)

func (f *Fake) SetHomeLAN(info *model.HomeLANInfo) {
	f.mu.Lock()
	f.homeLAN = info
	f.mu.Unlock()
}

func (f *Fake) HomeLAN() *model.HomeLANInfo {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.homeLAN == nil {
		return nil
	}
	cp := *f.homeLAN
	return &cp
}

func (f *Fake) loadOnboarding(ctx context.Context) (model.OnboardingState, error) {
	raw, err := f.store.KVGet(ctx, model.KVOnboardingBucket, model.KVOnboardingKey)
	if err != nil || len(raw) == 0 {
		return model.OnboardingState{CompletedSteps: []string{}}, err
	}
	var st model.OnboardingState
	if json.Unmarshal(raw, &st) != nil {
		return model.OnboardingState{CompletedSteps: []string{}}, nil
	}
	if st.CompletedSteps == nil {
		st.CompletedSteps = []string{}
	}
	return st, nil
}

func (f *Fake) saveOnboarding(ctx context.Context, st model.OnboardingState) error {
	st.UpdatedAt = time.Now().UTC()
	if st.CompletedSteps == nil {
		st.CompletedSteps = []string{}
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	return f.store.KVPut(ctx, model.KVOnboardingBucket, model.KVOnboardingKey, raw)
}

func fakeRemaining(st model.OnboardingState) []string {
	var rem []string
	if !(slices.Contains(st.CompletedSteps, model.OnboardingStepWelcome) || st.VPNVerified || st.LANDNSConfirmed || st.Completed) {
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

func (f *Fake) StartOnboarding(ctx context.Context) error {
	st, err := f.loadOnboarding(ctx)
	if err != nil {
		return err
	}
	st.Started = true
	st.Dismissed = false
	if st.CurrentStep == "" {
		st.CurrentStep = model.OnboardingStepWelcome
	}
	return f.saveOnboarding(ctx, st)
}

func (f *Fake) diagInput(ctx context.Context) diagreport.Input {
	cfg := f.cfg()
	var sched *model.BackupScheduleStatus
	if ov, err := f.backups.Overview(ctx); err == nil {
		s := ov.Schedule
		sched = &s
	}
	return diagreport.Input{
		Now:            time.Now().UTC(),
		DataDir:        f.dataDir,
		Config:         cfg,
		Daemon:         f.Status(),
		Egress:         f.Egress().Status(),
		Upstream:       f.Upstream().Status(),
		TLS:            f.TLSStatus(),
		HA:             f.HAStatus(),
		Cache:          f.CacheStats(),
		Protections:    f.Filter().Protections(),
		Lists:          f.Filter().Lists(),
		Events:         f.Events(50),
		BackupSchedule: sched,
		HomeLAN:        f.HomeLAN(),
	}
}

func (f *Fake) OnboardingStatus(ctx context.Context, callerIP string) (model.OnboardingStatus, error) {
	st, err := f.loadOnboarding(ctx)
	if err != nil {
		return model.OnboardingStatus{}, err
	}
	in := f.diagInput(ctx)
	rem := fakeRemaining(st)
	histMode, retDays := diagreport.DetectQueryHistoryMode(in.Config.Telemetry)
	sugIP := "192.168.1.50"
	sugCIDRs := []string{"192.168.1.0/24"}
	var consoleURL, fp string
	var selfSigned bool
	if h := f.HomeLAN(); h != nil && h.Enabled {
		if h.IP != "" {
			sugIP = h.IP
		}
		if h.Subnet != "" {
			sugCIDRs = []string{h.Subnet}
		}
		consoleURL = h.ConsoleURL
		fp = h.CertFingerprintSHA256
		selfSigned = h.SelfSigned
	}
	return model.OnboardingStatus{
		Active:                st.Started && !st.Completed && !st.Dismissed && len(rem) > 0,
		State:                 st,
		RemainingSteps:        rem,
		CallerIP:              callerIP,
		SuggestedLANIP:        sugIP,
		SuggestedPort:         53,
		SuggestedCIDRs:        sugCIDRs,
		ConsoleURL:            consoleURL,
		CertFingerprintSHA256: fp,
		CertSelfSigned:        selfSigned,
		Preflight:             diagreport.BuildPreflight(in),
		Profiles:              diagreport.ProtectionProfiles(),
		CurrentProfile:        diagreport.DetectProtectionProfile(in.Config),
		CurrentHistoryMode:    histMode,
		CurrentRetentionDays:  retDays,
		ListReadiness:         diagreport.SummarizeListReadiness(in.Config, in.Protections, in.Lists),
	}, nil
}

func (f *Fake) UpdateOnboarding(ctx context.Context, callerIP string, patch model.OnboardingUpdate) (model.OnboardingStatus, error) {
	st, err := f.loadOnboarding(ctx)
	if err != nil {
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
			return model.OnboardingStatus{}, errors.New("verify one device before completing whole-network setup")
		}
		st.Completed = *patch.Completed
	}
	if patch.CurrentStep != "" {
		if patch.CurrentStep == model.OnboardingStepRouter && !st.DeviceVerified {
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
		st.TestDeviceIP = strings.TrimSpace(*patch.TestDeviceIP)
	}
	if patch.RouterPreviousDNS != nil {
		st.RouterPreviousDNS = strings.TrimSpace(*patch.RouterPreviousDNS)
	}
	if err := f.saveOnboarding(ctx, st); err != nil {
		return model.OnboardingStatus{}, err
	}
	return f.OnboardingStatus(ctx, callerIP)
}

func (f *Fake) VerifyOnboardingVPN(ctx context.Context, callerIP, queryName string) (model.VPNVerifyResult, error) {
	if queryName == "" {
		queryName = "example.com"
	}
	egress := f.Egress().Status()
	if !egress.Healthy {
		onb, _ := f.OnboardingStatus(ctx, callerIP)
		return model.VPNVerifyResult{
			OK:         false,
			Name:       queryName,
			Answers:    []string{},
			Diagnosis:  "No active VPN tunnel is verified yet.",
			Hints:      []string{"Configure Mullvad or a WireGuard profile first."},
			Onboarding: onb,
		}, nil
	}
	st, _ := f.loadOnboarding(ctx)
	st.Started = true
	st.VPNVerified = true
	st.VPNVerifiedAt = time.Now().UTC()
	st.VPNVerifiedTunnel = "us-dal-wg-001"
	st.VPNVerifiedRoute = "us-dal-wg-001 -> relay -> resolver"
	if !slices.Contains(st.CompletedSteps, model.OnboardingStepWelcome) {
		st.CompletedSteps = append(st.CompletedSteps, model.OnboardingStepWelcome)
	}
	if !slices.Contains(st.CompletedSteps, model.OnboardingStepVPN) {
		st.CompletedSteps = append(st.CompletedSteps, model.OnboardingStepVPN)
	}
	_ = f.saveOnboarding(ctx, st)
	onb, _ := f.OnboardingStatus(ctx, callerIP)
	return model.VPNVerifyResult{
		OK:               true,
		Name:             queryName,
		Rcode:            "NOERROR",
		Answers:          []string{queryName + ". 300 IN A 93.184.215.14"},
		Tunnel:           "us-dal-wg-001",
		VPNOperator:      "mullvad",
		Relay:            "anon-relay",
		RelayOperator:    "relay-op",
		Resolver:         "quad9",
		ResolverOperator: "quad9",
		Protocol:         "dnscrypt",
		TotalMillis:      38.5,
		Hints:            []string{},
		Onboarding:       onb,
	}, nil
}

func (f *Fake) ConfirmLANDNS(ctx context.Context, callerIP string, req model.LANConfirmRequest) (model.LANConfirmResult, error) {
	if !req.Confirmed {
		return model.LANConfirmResult{}, errors.New("explicit confirmation is required")
	}
	st, err := f.loadOnboarding(ctx)
	if err != nil {
		return model.LANConfirmResult{}, err
	}
	if !st.VPNVerified {
		return model.LANConfirmResult{}, errors.New("verify VPN before enabling LAN DNS")
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(req.ListenIP))
	if err != nil || ip.IsUnspecified() {
		return model.LANConfirmResult{}, errors.New("invalid listen_ip")
	}
	port := req.Port
	if port == 0 {
		port = 53
	}
	addr := netip.AddrPortFrom(ip.Unmap(), uint16(port)).String()
	cfg, rev, err := f.store.Load(ctx)
	if err != nil {
		return model.LANConfirmResult{}, err
	}
	next := cfg.Clone()
	next.Listeners = append(slices.Clone(cfg.Listeners), model.ListenerConfig{Name: "lan", Protocol: model.ProtoDNS, Address: addr})
	next.Views = append([]model.ViewConfig{{Name: "lan", Listeners: []string{"lan"}, ClientCIDRs: req.AllowedCIDRs, Action: model.ViewAllow}}, cfg.Views...)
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
	res, err := f.store.Apply(ctx, next, model.ApplyOptions{ExpectedRevision: rev})
	if err != nil {
		return model.LANConfirmResult{}, err
	}
	st.LANDNSConfirmed = true
	st.LANDNSConfirmedAt = time.Now().UTC()
	st.LANDNSAddress = addr
	st.LANDNSCIDRs = slices.Clone(req.AllowedCIDRs)
	st.ProtectionProfile = req.ProtectionProfile
	st.QueryHistoryMode = req.QueryHistoryMode
	if !slices.Contains(st.CompletedSteps, model.OnboardingStepDNSPrivacy) {
		st.CompletedSteps = append(st.CompletedSteps, model.OnboardingStepDNSPrivacy)
	}
	_ = f.saveOnboarding(ctx, st)
	onb, _ := f.OnboardingStatus(ctx, callerIP)
	return model.LANConfirmResult{
		OK:              true,
		ListenerAddress: addr,
		ListenerRunning: true,
		Revision:        res.Revision,
		Onboarding:      onb,
	}, nil
}

func (f *Fake) ApplyPrivacyChoices(ctx context.Context, req model.PrivacyApplyRequest) (model.ApplyResult, error) {
	cfg, rev, err := f.store.Load(ctx)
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
	return f.store.Apply(ctx, next, model.ApplyOptions{ExpectedRevision: rev})
}

func (f *Fake) VerifyOnboardingDevice(ctx context.Context, callerIP string, req model.DeviceVerifyRequest) (model.DeviceVerifyResult, error) {
	st, err := f.loadOnboarding(ctx)
	if err != nil {
		return model.DeviceVerifyResult{}, err
	}
	if !st.LANDNSConfirmed {
		return model.DeviceVerifyResult{}, errors.New("confirm LAN DNS first")
	}
	client := strings.TrimSpace(req.ClientIP)
	for _, ev := range f.Recent(200) {
		if client == "" || ev.Client == client {
			st.DeviceVerified = true
			st.DeviceVerifiedAt = ev.Time
			st.DeviceVerifiedClient = ev.Client
			if !slices.Contains(st.CompletedSteps, model.OnboardingStepDeviceTest) {
				st.CompletedSteps = append(st.CompletedSteps, model.OnboardingStepDeviceTest)
			}
			_ = f.saveOnboarding(ctx, st)
			onb, _ := f.OnboardingStatus(ctx, callerIP)
			return model.DeviceVerifyResult{
				Verified:       true,
				ObservedClient: ev.Client,
				ObservedAt:     ev.Time,
				LookupsSeen:    1,
				Message:        fmt.Sprintf("Confirmed lookup from %s.", ev.Client),
				Onboarding:     onb,
			}, nil
		}
	}
	onb, _ := f.OnboardingStatus(ctx, callerIP)
	return model.DeviceVerifyResult{
		Verified:   false,
		Message:    "No lookup seen from that device yet.",
		Onboarding: onb,
	}, nil
}

func (f *Fake) Diagnostics(ctx context.Context) (model.DiagnosticsReport, error) {
	return diagreport.Evaluate(f.diagInput(ctx)), nil
}

func (f *Fake) SupportReport(ctx context.Context) (model.SupportReport, error) {
	return diagreport.BuildSupportReport(f.diagInput(ctx)), nil
}

func (f *Fake) BackupsOverview(ctx context.Context) (model.BackupsOverview, error) {
	return f.backups.Overview(ctx)
}

func (f *Fake) UpdateBackupSchedule(ctx context.Context, req model.BackupScheduleUpdate) (model.BackupScheduleStatus, error) {
	return f.backups.UpdateSchedule(ctx, req)
}

func (f *Fake) ExportBackup(ctx context.Context, password string, opts model.BackupCreateOptions) (model.BackupExportResult, error) {
	if opts.AppVersion == "" {
		opts.AppVersion = "0.1.0-alpha.1-fake"
	}
	if opts.Kind == "" {
		opts.Kind = model.BackupKindManual
	}
	data, summary, err := backup.Create(ctx, f.dataDir, f.store, f.Vault, password, opts)
	if err != nil {
		return model.BackupExportResult{}, err
	}
	return model.BackupExportResult{
		Filename: fmt.Sprintf("blind-compass-%s-%s.bcbak", summary.Kind, summary.CreatedAt.UTC().Format("20060102T150405Z")),
		Summary:  summary,
		Backup:   string(data),
	}, nil
}

func (f *Fake) CreateLocalBackup(ctx context.Context, password string, opts model.BackupCreateOptions) (model.BackupLocalCreateResult, error) {
	return f.backups.CreateLocal(ctx, password, opts)
}

func (f *Fake) ReadLocalBackup(_ context.Context, filename string) ([]byte, error) {
	return f.backups.ReadFile(filename)
}

func (f *Fake) DeleteLocalBackup(_ context.Context, filename string) error {
	return f.backups.DeleteFile(filename)
}

func (f *Fake) VerifyBackup(_ context.Context, backupData []byte, password string) (model.BackupSummary, error) {
	return backup.Verify(backupData, password)
}

func (f *Fake) RestoreBackup(ctx context.Context, backupData []byte, password string) (model.BackupRestoreResult, error) {
	return backup.Restore(ctx, f.dataDir, f.store, f.Vault, backupData, password)
}
