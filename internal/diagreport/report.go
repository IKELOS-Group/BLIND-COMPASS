package diagreport

import (
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"blind-compass/internal/catalog"
	"blind-compass/internal/model"
)

var (
	releaseVersion = regexp.MustCompile(`^v?[0-9]{1,8}\.[0-9]{1,8}\.[0-9]{1,8}(-(alpha|beta|rc)(\.[0-9]{1,8})?)?$`)
	addressToken   = regexp.MustCompile(`\[[0-9A-Fa-f:.]+(%[A-Za-z0-9_.-]+)?\](:[0-9]+)?|[0-9A-Fa-f:.]+(%[A-Za-z0-9_.-]+)?`)
	cgnatRange     = netip.MustParsePrefix("100.64.0.0/10")
)

func BuildSupportReport(in Input) model.SupportReport {
	diagnostics := Evaluate(in)
	diagnostics.DNSSEC = nil // Probe routes may contain custom names.
	version := in.Daemon.Version
	if version != "dev" && !releaseVersion.MatchString(version) {
		version = "unknown"
	}
	report := model.SupportReport{
		GeneratedAt: diagnostics.GeneratedAt, Product: model.FullProductName, Version: version,
		Filename:    "blind-compass-support-" + diagnostics.GeneratedAt.Format("20060102T150405Z") + ".txt",
		Included:    []string{"Appliance version and status", "Health checks", "Egress, routes and list counts", "Storage and backup schedule status", "Recent event codes and redacted addresses"},
		Redacted:    []string{"Tokens, passwords, hashes and cryptographic keys", "Query names, client hostnames, zones and custom rules", "Raw addresses, custom URLs, paths and free-form diagnostic text"},
		Diagnostics: diagnostics,
	}

	var b strings.Builder
	fmt.Fprintf(&b, "%s Support Report\nGenerated %s\n", report.Product, report.GeneratedAt.Format(time.RFC3339))
	fmt.Fprintf(&b, "\nSanitization Notice\nIncluded: %s.\nRedacted: %s.\n",
		strings.Join(report.Included, "; "), strings.Join(report.Redacted, "; "))
	fmt.Fprintf(&b, "\nAppliance Summary\nVersion: %s\nOverall health: %s\nConfiguration revision: %d (active %d)\nConsole TLS ready: %t\nHA mode: %s (%d peers)\nCache entries: %d\n",
		version, diagnostics.Overall, in.Daemon.Revision, in.Daemon.ActiveRevision, in.TLS.Ready,
		known(in.HA.Mode, "standalone", "primary", "secondary"), len(in.HA.Peers), in.Cache.Entries)
	for _, listener := range in.Daemon.Listeners {
		fmt.Fprintf(&b, "DNS listener: %s %s (running: %t)\n",
			known(string(listener.Protocol), "dns", "dot", "doh"), maskedEndpoint(listener.Address), listener.Running)
	}

	fmt.Fprintf(&b, "\n%d Health Checks\n", len(diagnostics.Checks))
	for _, check := range diagnostics.Checks {
		fmt.Fprintf(&b, "%s [%s]: %s\n", check.Title, check.Status, check.Summary)
		if check.Remediation != "" {
			fmt.Fprintf(&b, "  %s\n", check.Remediation)
		}
	}

	writeEgressSummary(&b, in)
	writeListSummary(&b, in)
	fmt.Fprintf(&b, "\nStorage & Backup Schedule Status\n%s\n%s\n%s\n",
		diagnostics.Checks[len(diagnostics.Checks)-1].Summary, backupSummary(in.BackupSchedule), persistenceSummary(in))
	if schedule := in.BackupSchedule; schedule != nil && schedule.Enabled {
		fmt.Fprintf(&b, "Backups retained: %d\n", schedule.RetentionCount)
		if !schedule.NextRunAt.IsZero() {
			fmt.Fprintf(&b, "Next scheduled run: %s\n", schedule.NextRunAt.UTC().Format(time.RFC3339))
		}
	}
	writeEvents(&b, in)
	report.Text = b.String()
	return report
}

func known(value string, allowed ...string) string {
	if slices.Contains(allowed, value) {
		return value
	}
	return "unknown"
}

func writeEgressSummary(b *strings.Builder, in Input) {
	fmt.Fprintf(b, "\nEgress & Route Summary\nMode: %s. Healthy: %t. Direct egress allowed: %t.\n",
		known(string(in.Egress.Mode), "rotate", "scatter"), in.Egress.Healthy, in.Daemon.DirectEgress || in.Egress.DirectEgressAllowed)
	fmt.Fprintf(b, "%d tunnels, %d routes, %d stranded tunnels. Hop mode: %s.\n",
		len(in.Egress.Tunnels), len(in.Upstream.Routes), len(in.Upstream.Stranded), known(string(in.Upstream.Hops), "2-hop", "3-hop"))

	// Custom operator labels can contain arbitrary text. Number aliases within
	// this report so repeated operators are still identifiable across hops.
	operators := map[string]string{}
	operator := func(name string) string {
		name = normalizeOperator(name)
		switch name {
		case "":
			return "unknown"
		case "mullvad", "direct", "quad9", "cloudflare", "adguard", "nextdns":
			return name
		}
		if alias, ok := operators[name]; ok {
			return alias
		}
		alias := fmt.Sprintf("operator %d", len(operators)+1)
		operators[name] = alias
		return alias
	}
	for _, t := range in.Egress.Tunnels {
		fmt.Fprintf(b, "Tunnel: %s, %s, endpoint %s\n", operator(t.Operator),
			known(string(t.State), "active", "connecting", "verifying", "draining", "failed"), maskedEndpoint(t.Endpoint))
	}

	counts := make(map[string]int)
	for _, r := range in.Upstream.Routes {
		ops := operator(r.VPNOperator)
		if r.RelayOperator != "" {
			ops += " -> " + operator(r.RelayOperator)
		}
		ops += " -> " + operator(r.ResolverOperator)
		key := fmt.Sprintf("%s, %s, %s", ops, known(r.Protocol, "dnscrypt", "odoh", "doh"), known(r.State, "active", "quarantined", "trusted"))
		counts[key]++
	}
	keys := make([]string, 0, len(counts))
	for key := range counts {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		fmt.Fprintf(b, "Routes: %s (%d)\n", key, counts[key])
	}
}

func writeListSummary(b *strings.Builder, in Input) {
	readiness := SummarizeListReadiness(in.Config, in.Protections, in.Lists)
	fmt.Fprintf(b, "\nFiltering & List Readiness\nProtection profile: %s\n%s\n",
		DetectProtectionProfile(in.Config), readiness.Summary)
	for _, status := range in.Protections.Protections {
		if _, ok := catalog.ProtectionByID(status.ID); ok && status.Enabled {
			fmt.Fprintf(b, "Protection %s: %d rules\n", status.ID, status.Rules)
		}
	}
	if in.Config == nil {
		return
	}
	for _, list := range in.Config.Blocklists {
		if list.Disabled {
			continue
		}
		label := "<custom-https-url>"
		if _, ok := catalog.Lookup(list.Catalog); ok {
			label = list.Catalog
		} else if strings.HasPrefix(strings.ToLower(list.URL), "file:") {
			label = "<local-file-url>"
		} else if list.Catalog != "" {
			label = "<unknown-catalog-list>"
		}
		var rules int
		if i := listStatusIndex(list, in.Lists); i >= 0 {
			rules = in.Lists[i].Rules
		}
		fmt.Fprintf(b, "List %s: %d rules\n", label, rules)
	}
}

var separationEventText = map[string]string{
	"network_unknown":                             "A relay or resolver address was not found in the built-in network table.",
	"network_overlap":                             "The relay and resolver share a network.",
	string(model.FaultVPNNetworkUnknown):          "The VPN endpoint address was not found in the built-in network table.",
	string(model.FaultVPNNetworkOverlap):          "The VPN endpoint shares a network with another hop.",
	string(model.FaultInsufficientDisjointRoutes): "The tunnel needs two routes, and no operator may appear in both of them in any role.",
	"odoh_key_disagreement":                       "VPN exits returned different ODoH keys. New confirmations are paused for one hour.",
}

func writeEvents(b *strings.Builder, in Input) {
	b.WriteString("\nSanitized Recent Diagnostic Events\n")
	if len(in.Events) == 0 {
		b.WriteString("No recent diagnostic events.\n")
	}
	for _, e := range in.Events[:min(25, len(in.Events))] {
		level := known(string(e.Level), "info", "warn", "error")
		kind := known(e.Kind, "tunnel", "server", "route", "config", "lists", "daemon")
		code := known(e.Code, "active", "rotated", "started", "applied", "failed", "refreshed", "reverse-resolver-skipped",
			"test_ok", "test_failed", "admitted", "slow", "lossy", "no_dnssec", "dnssec", "dnssec_material", "lost", "bogus_data", "network_unknown", "network_overlap", "odoh_key_disagreement",
			string(model.FaultKey), string(model.FaultConfig), string(model.FaultNoReply), string(model.FaultSlowRoutes),
			string(model.FaultFewOperators), string(model.FaultVPNNetworkUnknown), string(model.FaultVPNNetworkOverlap), string(model.FaultInsufficientDisjointRoutes), string(model.FaultNoRoutes), string(model.FaultStalled), string(model.FaultRoutesLost))
		fmt.Fprintf(b, "%s [%s] %s / %s (count %d)", e.Last.UTC().Format(time.RFC3339), level, kind, code, e.Count)
		if explanation := separationEventText[code]; explanation != "" {
			fmt.Fprintf(b, " %s", explanation)
		}
		if addresses := maskedAddresses(e.Subject, e.Message); len(addresses) > 0 {
			fmt.Fprintf(b, ", addresses: %s", strings.Join(addresses, ", "))
		}
		b.WriteByte('\n')
	}
	if in.Daemon.ConfigError != "" {
		writeErrorAddresses(b, "Configuration error", in.Daemon.ConfigError)
	}
	if in.TLS.LastError != "" {
		writeErrorAddresses(b, "TLS error", in.TLS.LastError)
	}
	if in.HA.LastError != "" {
		writeErrorAddresses(b, "HA error", in.HA.LastError)
	}
	if in.BackupSchedule != nil && in.BackupSchedule.LastError != "" {
		writeErrorAddresses(b, "Backup error", in.BackupSchedule.LastError)
	}
	for _, l := range in.Daemon.Listeners {
		if l.Error != "" {
			writeErrorAddresses(b, "DNS listener error", l.Error)
		}
	}
	for _, t := range in.Egress.Tunnels {
		if t.LastError != "" {
			writeErrorAddresses(b, "Tunnel error", t.LastError)
		}
		if t.Fault != nil && t.Fault.Detail != "" {
			writeErrorAddresses(b, "Tunnel fault", t.Fault.Detail)
		}
	}
}

func writeErrorAddresses(b *strings.Builder, label, raw string) {
	if addresses := maskedAddresses(raw); len(addresses) > 0 {
		fmt.Fprintf(b, "%s addresses: %s\n", label, strings.Join(addresses, ", "))
	}
}

// Only emit parsed address markers from unstructured messages. Everything
// else in those messages can be a secret or a private name.
func maskedAddresses(values ...string) []string {
	var out []string
	for _, raw := range values {
		for _, token := range addressToken.FindAllString(raw, -1) {
			token = strings.Trim(token, ".")
			addr := maskAddress(token)
			if addr == "" && strings.Contains(token, ".") {
				// A label immediately followed by an IPv4 literal can share a
				// colon with the address token (for example, "IP:10.0.0.1").
				addr = maskAddress(strings.TrimPrefix(token, ":"))
			}
			if addr != "" && !slices.Contains(out, addr) {
				out = append(out, addr)
			}
		}
	}
	return out
}

func maskedEndpoint(s string) string {
	if mask := maskAddress(s); mask != "" {
		return mask
	}
	return "<redacted-address>"
}

func maskAddress(s string) string {
	var port string
	var ip netip.Addr
	if endpoint, err := netip.ParseAddrPort(s); err == nil {
		ip = endpoint.Addr()
		port = ":" + strconv.Itoa(int(endpoint.Port()))
	} else {
		ip, _ = netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(s, "["), "]"))
	}
	switch ip = ip.Unmap(); {
	case !ip.IsValid():
		return ""
	case ip.IsLoopback():
		return "<loopback>" + port
	case ip.IsPrivate():
		return "<private-ip>" + port
	case cgnatRange.Contains(ip):
		return "<cgnat-ip>" + port
	default:
		return "<redacted-ip>" + port
	}
}
