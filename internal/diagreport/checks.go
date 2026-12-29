package diagreport

import (
	"fmt"
	"net"
	"os"
	"runtime"
	"slices"
	"strings"
	"time"

	"blind-compass/internal/model"
	"golang.org/x/sys/unix"
)

type Input struct {
	Now            time.Time
	DataDir        string
	Config         *model.Config
	Daemon         model.DaemonStatus
	Egress         model.EgressStatus
	Upstream       model.UpstreamStatus
	TLS            model.TLSStatus
	HA             model.HAStatus
	Cache          model.CacheStats
	Protections    model.ProtectionsStatus
	Lists          []model.ListStatus
	Events         []model.Event
	BackupSchedule *model.BackupScheduleStatus
	HomeLAN        *model.HomeLANInfo
	Port53Check    *model.PreflightCheck
	DNSSEC         *model.DNSSECTestResult
}

func Evaluate(in Input) model.DiagnosticsReport {
	now := in.Now
	if now.IsZero() {
		now = time.Now()
	}
	checks := []model.HealthCheck{
		connectivity(in),
		tunnelHealth(in),
		privateResolution(in),
		operatorSeparation(in.Upstream),
		listReadiness(in),
		dnsListeners(in),
		storage(in),
		dnssecHealth(in.DNSSEC),
	}
	overall := "ok"
	for _, check := range checks {
		if check.Status == "bad" {
			overall = "bad"
			break
		}
		if check.Status == "warn" {
			overall = "warn"
		}
	}
	return model.DiagnosticsReport{GeneratedAt: now.UTC(), Overall: overall, Checks: checks, DNSSEC: in.DNSSEC}
}

func connectivity(in Input) model.HealthCheck {
	check := model.HealthCheck{ID: model.CheckConnectivity, Title: "Connectivity", Status: "ok", Summary: "The appliance has a working egress path."}
	switch {
	case !in.Egress.Healthy:
		check.Status = "bad"
		check.Summary = "No healthy egress path is available."
		check.Remediation = "Check network access and the VPN configuration."
	case in.Daemon.DirectEgress || in.Egress.DirectEgressAllowed:
		check.Status = "warn"
		check.Summary = "Direct egress is allowed."
		check.Remediation = "Use a verified VPN and restart without the direct-egress override."
	}
	return check
}

func tunnelHealth(in Input) model.HealthCheck {
	var active, pending, failed int
	for _, t := range in.Egress.Tunnels {
		if t.Direct {
			continue
		}
		switch t.State {
		case model.TunnelActive:
			active++
		case model.TunnelConnecting, model.TunnelVerifying:
			pending++
		case model.TunnelFailed:
			failed++
		}
	}
	check := model.HealthCheck{ID: model.CheckTunnelHealth, Title: "Tunnel health", Status: "ok",
		Summary: fmt.Sprintf("%d active VPN tunnels, %d connecting or verifying, %d failed.", active, pending, failed),
	}
	switch {
	case active == 0 && pending == 0:
		check.Status = "bad"
	case active == 0 || failed > 0:
		check.Status = "warn"
	}
	if check.Status != "ok" {
		check.Remediation = "Review VPN profile settings and tunnel handshakes."
	}
	return check
}

func privateResolution(in Input) model.HealthCheck {
	direct := map[string]bool{"direct": true}
	for _, t := range in.Egress.Tunnels {
		if t.Direct {
			direct[t.ID] = true
		}
	}
	var active int
	for _, route := range in.Upstream.Routes {
		_, stranded := in.Upstream.Stranded[route.TunnelID]
		if route.State == "active" && !stranded && !direct[route.TunnelID] && route.VPNOperator != "direct" &&
			encryptedProtocol(route.Protocol) && (in.Upstream.Hops == model.TwoHop || route.Relay != "" || route.RelayOperator != "") {
			active++
		}
	}
	check := model.HealthCheck{ID: model.CheckPrivateResolution, Title: "Private resolution", Status: "ok",
		Summary: fmt.Sprintf("%d active encrypted routes through a VPN.", active),
	}
	switch {
	case active == 0:
		check.Status = "bad"
		check.Remediation = "Check the VPN and upstream route tests."
	case in.Upstream.Hops == model.TwoHop:
		check.Status = "warn"
		check.Summary += " Two-hop mode uses no relay."
	}
	return check
}

func encryptedProtocol(protocol string) bool {
	return protocol == "dnscrypt" || protocol == "odoh" || protocol == "doh"
}

func operatorSeparation(upstream model.UpstreamStatus) model.HealthCheck {
	check := model.HealthCheck{ID: model.CheckOperatorSeparation, Title: "Operator and network separation", Status: "ok",
		Summary: "Active routes use distinct operators, ASNs, and network prefixes for their VPN, relay, and resolver hops.",
	}
	var active, unknown int
	for _, route := range upstream.Routes {
		if route.State != "active" {
			continue
		}
		active++
		vpn := normalizeOperator(route.VPNOperator)
		relay := normalizeOperator(route.RelayOperator)
		resolver := normalizeOperator(route.ResolverOperator)
		if vpn != "" && vpn == resolver || relay != "" && (relay == resolver || relay == vpn) {
			check.Status = "bad"
			check.Summary = "An active route uses the same operator for multiple hops."
			check.Remediation = "Review upstream operator settings and choose independent operators."
			return check
		}
		if vpn == "" || vpn == "direct" || resolver == "" || upstream.Hops != model.TwoHop && relay == "" {
			unknown++
		}
	}
	for _, fault := range []model.FaultCode{model.FaultVPNNetworkUnknown, model.FaultVPNNetworkOverlap, model.FaultInsufficientDisjointRoutes} {
		for _, report := range upstream.Stranded {
			if report.Fault != fault {
				continue
			}
			check.Status = "warn"
			check.Summary = separationEventText[string(fault)]
			if fault == model.FaultInsufficientDisjointRoutes {
				check.Summary = "At least one tunnel lacks two operator-disjoint routes and cannot serve upstream lookups."
			}
			return check
		}
	}
	switch {
	case active == 0 || unknown != 0:
		check.Status = "warn"
		check.Summary = "Operator and network separation could not be confirmed for every active route."
	case upstream.Hops == model.TwoHop:
		check.Summary = "Active two-hop routes use distinct operators, ASNs, and network prefixes for the VPN and resolver."
	}
	return check
}

func normalizeOperator(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "unknown" {
		return ""
	}
	return name
}

func listReadiness(in Input) model.HealthCheck {
	lists := SummarizeListReadiness(in.Config, in.Protections, in.Lists)
	check := model.HealthCheck{ID: model.CheckListReadiness, Title: "List readiness", Status: "ok", Summary: lists.Summary}
	switch {
	case in.Config == nil:
		check.Status = "warn"
		check.Summary = "List configuration is unavailable."
	case lists.Failed > 0:
		check.Status = "bad"
	case !lists.Ready:
		check.Status = "warn"
	}
	if check.Status != "ok" {
		check.Remediation = "Review the enabled lists and their most recent refresh status."
	}
	return check
}

func dnsListeners(in Input) model.HealthCheck {
	check := model.HealthCheck{ID: model.CheckDNSListeners, Title: "DNS listeners", Status: "ok"}
	var running, stopped int
	for _, listener := range in.Daemon.Listeners {
		if listener.Running && listener.Error == "" {
			running++
		} else {
			stopped++
		}
	}
	check.Summary = fmt.Sprintf("%d DNS listeners running, %d unavailable.", running, stopped)
	switch {
	case running == 0:
		check.Status = "bad"
	case stopped > 0:
		check.Status = "warn"
	}
	if check.Status != "ok" {
		check.Remediation = "Check DNS listener addresses, port conflicts and permissions."
	}
	return check
}

func storage(in Input) model.HealthCheck {
	probe := storagePreflight(in.DataDir)
	check := model.HealthCheck{
		ID: model.CheckStorage, Title: "Storage", Status: probe.Status,
		Summary: probe.Summary, Remediation: probe.Resolution,
		Detail: backupSummary(in.BackupSchedule) + " " + persistenceSummary(in),
	}
	if in.Daemon.ConfigError != "" {
		check.Status = "bad"
		check.Summary += " The daemon reports a configuration error."
		check.Remediation = "Review the configuration error in the local console."
	} else if in.BackupSchedule != nil && in.BackupSchedule.LastError != "" && check.Status == "ok" {
		check.Status = "warn"
		check.Remediation = "Review the most recent backup failure in the local console."
	}
	return check
}

func storagePreflight(dataDir string) model.PreflightCheck {
	check := model.PreflightCheck{ID: "storage", Title: "Storage", Status: "ok"}
	if dataDir == "" {
		check.Status = "warn"
		check.Summary = "Data directory free space and permissions were not checked."
		return check
	}
	var stat unix.Statfs_t
	if err := unix.Statfs(dataDir, &stat); err != nil {
		check.Status = "bad"
		check.Summary = "Could not read free space in the data directory."
		check.Resolution = "Check that the data directory exists and is accessible."
		return check
	}
	freeMiB := uint64(stat.Bavail) * uint64(stat.Bsize) / (1024 * 1024)
	check.Summary = fmt.Sprintf("%d MiB available in the data directory.", freeMiB)
	switch {
	case freeMiB < 64:
		check.Status = "bad"
	case freeMiB < 256:
		check.Status = "warn"
	}
	if check.Status != "ok" {
		check.Resolution = "Free space in the data directory or expand its filesystem."
	}
	info, err := os.Stat(dataDir)
	if err != nil || !info.IsDir() ||
		unix.Faccessat(unix.AT_FDCWD, dataDir, unix.R_OK|unix.W_OK|unix.X_OK, unix.AT_EACCESS) != nil {
		check.Status = "bad"
		check.Summary += " The data directory is not readable, writable and searchable by the daemon."
		check.Resolution = "Grant the daemon user access to the data directory."
	}
	return check
}

func backupSummary(schedule *model.BackupScheduleStatus) string {
	switch {
	case schedule == nil:
		return "Backup schedule status is unavailable."
	case !schedule.Enabled:
		return "Scheduled backups are disabled."
	case schedule.LastError != "":
		return "Scheduled backups are enabled. The last run failed."
	case schedule.LastRunAt.IsZero():
		return "Scheduled backups are enabled. No backup has run yet."
	default:
		return "Scheduled backups are enabled. The last run was " + schedule.LastRunAt.UTC().Format(time.RFC3339) + "."
	}
}

func persistenceSummary(in Input) string {
	if in.Daemon.HistoryDisabled {
		return "Node query history is disabled."
	}
	if !in.Daemon.PersistingQueries {
		return "Disk query persistence is off."
	}
	days := in.Daemon.QueryRetentionDays
	if days <= 0 && in.Config != nil {
		days = in.Config.Telemetry.RetentionDays
	}
	if days <= 0 {
		days = model.DefaultPersistentRetentionDays
	}
	return fmt.Sprintf("Disk query persistence is on with %d days of retention.", days)
}

func BuildPreflight(in Input) []model.PreflightCheck {
	platform := model.PreflightCheck{ID: "architecture", Title: "CPU architecture", Status: "ok",
		Summary: fmt.Sprintf("The appliance is running on %s/%s.", runtime.GOOS, runtime.GOARCH),
	}
	if runtime.GOOS != "linux" || runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		platform.Status = "warn"
		platform.Resolution = "The Compose release targets Linux on 64-bit AMD64 or ARM64."
	}
	console := model.PreflightCheck{ID: "console", Title: "Console network address", Status: "warn", Summary: "A direct LAN console address is not configured."}
	home := in.HomeLAN
	if home == nil {
		home = in.Daemon.HomeLAN
	}
	if home != nil && home.Enabled && home.IP != "" {
		console.Status = "ok"
		console.Summary = fmt.Sprintf("The LAN console uses %s on port %d.", home.IP, home.Port)
	}
	port := model.PreflightCheck{ID: "port53", Title: "DNS port 53 availability", Status: "warn", Summary: "DNS port 53 availability has not been checked."}
	if in.Port53Check != nil {
		port = *in.Port53Check
	} else if slices.ContainsFunc(in.Daemon.Listeners, func(l model.ListenerStatus) bool {
		_, port, err := net.SplitHostPort(l.Address)
		return l.Running && err == nil && port == "53"
	}) {
		port.Status = "ok"
		port.Summary = "Blind Compass already has a running listener on DNS port 53."
	}
	vpn := model.PreflightCheck{ID: "vpn", Title: "VPN prerequisites", Status: "warn", Summary: "No enabled Mullvad or WireGuard profile is configured."}
	vpn.Resolution = "Configure Mullvad or an enabled WireGuard profile before testing private resolution."
	if in.Config != nil && (in.Config.VPN.Mullvad != nil && !in.Config.VPN.Mullvad.Disabled ||
		slices.ContainsFunc(in.Config.VPN.Profiles, func(p model.WireGuardProfile) bool { return !p.Disabled })) {
		vpn.Status = "ok"
		vpn.Summary = "Mullvad or a WireGuard profile is configured."
		vpn.Resolution = ""
	}
	checks := []model.PreflightCheck{platform, storagePreflight(in.DataDir), console, port, vpn}
	if in.Daemon.DirectEgress {
		checks = append(checks, model.PreflightCheck{
			ID: "direct-egress", Title: "Direct egress override", Status: "warn",
			Summary:    "The direct-egress override allows lookups outside the VPN.",
			Resolution: "Verify the VPN and restart without --allow-direct-egress.",
		})
	}
	return checks
}
