package store

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"blind-compass/internal/catalog"
	"blind-compass/internal/dns/authzone"
	"blind-compass/internal/dns/filter"
	"blind-compass/internal/model"
	"blind-compass/internal/telemetry"
	"blind-compass/internal/tlsmanager"
	"blind-compass/internal/upstream"
	"github.com/miekg/dns"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/net/http/httpguts"
)

const (
	maxTTL               = authzone.MaxTTL
	maxCacheEntries      = 250_000
	maxScatterTunnels    = 16
	maxUpstreamPoolSize  = 64
	maxRefreshInterval   = 30 * 24 * time.Hour
	maxRotationInterval  = 7 * 24 * time.Hour
	maxDrainGrace        = time.Hour
	maxStaleAge          = 7 * 24 * time.Hour
	maxUpstreamRTTMillis = 30_000
	maxUpstreamRetry     = time.Hour
)

type validation struct {
	errs []error
}

func (v *validation) require(ok bool, path, message string) {
	if !ok {
		v.errs = append(v.errs, fmt.Errorf("%s: %s", path, message))
	}
}

func (v *validation) duration(path string, value model.Duration, upper time.Duration) {
	v.require(value >= 0 && value.D() <= upper, path, "must be between 0 and "+upper.String())
}

func (v *validation) ttl(path string, value uint32) {
	v.require(value <= maxTTL, path, "must not exceed 604800 seconds")
}

func (v *validation) enum(path, value string, values ...string) {
	v.require(slices.Contains(values, value), path, "must be one of "+strings.Join(values, ", "))
}

func (v *validation) cidrs(path string, values []string) {
	for i, value := range values {
		_, err := netip.ParsePrefix(value)
		v.require(err == nil, indexed(path, i), "must be an IP CIDR")
	}
}

func (v *validation) refs(path string, values []string, known map[string]bool) {
	for i, name := range values {
		v.require(known[name], indexed(path, i), "unknown reference")
	}
}

func indexed(path string, i int) string {
	return fmt.Sprintf("%s[%d]", path, i)
}

func (v *validation) name(path, name string, used map[string]bool) {
	v.require(strings.TrimSpace(name) != "", path, "is required")
	v.require(!used[name], path, "must be unique")
	used[name] = true
}

func ipPort(address string, allowZero bool) bool {
	a, err := netip.ParseAddrPort(address)
	return err == nil && (allowZero || a.Port() != 0)
}

func validDNSName(name string) bool {
	_, ok := dns.IsDomainName(name)
	return name != "" && !strings.ContainsAny(name, " \t\r\n") && ok
}

func validate(c *model.Config, zonesDir string, v *validation) {
	v.require(c.Version == model.ConfigVersion, "version", fmt.Sprintf("must be %d", model.ConfigVersion))
	if c.Site.BaseDomain != "" {
		v.require(validDNSName(c.Site.BaseDomain), "site.base_domain", "must be a DNS name")
	}
	listeners := make(map[string]bool)
	for i, l := range c.Listeners {
		path := indexed("listeners", i)
		v.name(path+".name", l.Name, listeners)
		v.enum(path+".protocol", string(l.Protocol), string(model.ProtoDNS), string(model.ProtoDoT), string(model.ProtoDoH))
		v.require(ipPort(l.Address, true), path+".address", "must be an IP literal and port")
	}
	views := make(map[string]bool)
	for i, view := range c.Views {
		path := indexed("views", i)
		v.name(path+".name", view.Name, views)
		v.enum(path+".action", view.Action, model.ViewAllow, model.ViewRefuse, model.ViewDrop)
		v.refs(path+".listeners", view.Listeners, listeners)
		v.cidrs(path+".client_cidrs", view.ClientCIDRs)
	}

	zoneErrors := len(v.errs)
	validateZones(c.Zones, views, zonesDir, v)
	if len(v.errs) == zoneErrors {
		zones := c.Zones
		if zonesDir == "" {
			// Offline checks have no zone directory. Compile the inline data
			// and scope structure after checking the file paths lexically.
			zones = slices.Clone(zones)
			for i := range zones {
				zones[i].File = ""
			}
		}
		if _, err := authzone.Build(zones, authzone.Options{BaseDir: zonesDir}); err != nil {
			v.errs = append(v.errs, fmt.Errorf("zones: %w", err))
		}
	}
	validateReverseResolvers(c.ReverseResolvers, v)
	names := make(map[string]bool)
	entries := make(map[string]bool)
	for i, l := range c.Blocklists {
		path := indexed("blocklists", i)
		v.name(path+".name", l.Name, names)
		v.enum(path+".format", l.Format, "auto", "adblock", "hosts", "domains")
		v.refs(path+".views", l.Views, views)
		u, err := url.Parse(l.URL)
		v.require(err == nil && u.User == nil &&
			((u.Scheme == "https" && u.Hostname() != "") ||
				(u.Scheme == "file" && (u.Host == "" || u.Host == "localhost") && u.Path != "")),
			path+".url", "must be an HTTPS or local file URL")
		if l.Catalog != "" {
			v.require(!entries[l.Catalog], path+".catalog", "must be unique")
			entries[l.Catalog] = true
		}
	}
	for i, r := range c.Rules {
		path := indexed("rules", i)
		v.require(strings.TrimSpace(r.Rule) != "" && !strings.ContainsAny(r.Rule, "\r\n"), path+".rule", "must be a non-empty rule on one line")
		v.refs(path+".views", r.Views, views)
	}
	if err := filter.ValidateRules(c.Rules); err != nil {
		v.errs = append(v.errs, fmt.Errorf("rules: %w", err))
	}
	v.enum("blocking.mode", c.Blocking.Mode, "zero-ip", "nxdomain", "refused")
	v.ttl("blocking.ttl", c.Blocking.TTL)
	v.duration("blocking.refresh_interval", c.Blocking.RefreshInterval, maxRefreshInterval)
	validateVPN(c.VPN, v)
	validateUpstream(c.Upstream, v)
	validateDNSSEC(c.DNSSEC, v)

	v.require(c.Cache.MaxEntries > 0 && c.Cache.MaxEntries <= maxCacheEntries, "cache.max_entries", "must be between 1 and 250000")
	v.duration("cache.stale_max_age", c.Cache.StaleMaxAge, maxStaleAge)
	v.ttl("cache.stale_ttl", c.Cache.StaleTTL)
	v.ttl("cache.max_ttl", c.Cache.MaxTTL)
	v.require(c.Cache.MinTTL <= c.Cache.MaxTTL && c.Cache.MinTTL <= maxTTL, "cache.min_ttl", "must not exceed cache.max_ttl or 604800 seconds")
	v.require(c.Telemetry.RingSize > 0 && c.Telemetry.RingSize <= telemetry.MaxRingSize,
		"telemetry.ring_size", fmt.Sprintf("must be between 1 and %d", telemetry.MaxRingSize))
	v.require(telemetry.ValidPersistPath(c.Telemetry.PersistPath), "telemetry.persist_path", "must be a plain filename")
	v.require(!(c.Telemetry.DisableHistory && c.Telemetry.PersistQueries),
		"telemetry.persist_queries", "cannot persist queries when telemetry.disable_history is enabled")
	v.require(c.Telemetry.RetentionDays >= 0 && c.Telemetry.RetentionDays <= 3650,
		"telemetry.retention_days", "must be between 0 and 3650")

	v.enum("tls.mode", c.TLS.Mode, "", "pem", "tailscale", "acme")
	v.require(tlsmanager.ValidTailscaleSocket(c.TLS.Tailscale), "tls.tailscale_socket",
		"must be an absolute path to tailscaled.sock or tailscaled.socket")
	for i, domain := range c.TLS.Domains {
		v.require(validDNSName(domain), indexed("tls.domains", i), "must be a DNS name")
	}
	if c.TLS.Mode == "pem" {
		v.require(c.TLS.CertPEM != "" || c.TLS.CertFile != "", "tls.cert_pem", "a certificate or certificate file is required")
		v.require(c.TLS.KeyPEM != "" || c.TLS.KeyFile != "", "tls.key_pem", "a key or key file is required")
	}
	if c.TLS.Mode == "acme" {
		v.require(c.TLS.ACME != nil, "tls.acme", "settings are required in ACME mode")
	}
	if a := c.TLS.ACME; a != nil {
		v.enum("tls.acme.provider", a.Provider, "cloudflare", "route53", "rfc2136")
		if a.DirectoryURL != "" {
			u, err := url.Parse(a.DirectoryURL)
			v.require(err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil,
				"tls.acme.directory_url", "must be an HTTPS URL")
		}
	}

	validateArchive(c.Archive, v)
	validateAssistant(c.Assistant, v)

	v.enum("ha.mode", c.HA.Mode, model.HAStandalone, model.HAPrimary, model.HASecondary)
	if c.HA.NodeName != "" {
		v.require(validNodeName(c.HA.NodeName), "ha.node_name", "must be 1 to 64 printable characters without leading or trailing spaces")
	}
	if c.HA.Mode == model.HAPrimary || c.HA.ListenAddress != "" {
		v.require(ipPort(c.HA.ListenAddress, false), "ha.listen_address", "must be an IP literal and non-zero port")
	}
	if c.HA.Mode == model.HASecondary || c.HA.PrimaryURL != "" {
		u, err := url.Parse(c.HA.PrimaryURL)
		v.require(err == nil && u.Scheme == "https" && u.User == nil && u.RawQuery == "" && u.Fragment == "" && ipPort(u.Host, false),
			"ha.primary_url", "must be an HTTPS URL with an IP literal and non-zero port")
	}
	if c.HA.ServerName != "" {
		v.require(validDNSName(c.HA.ServerName) || isIP(c.HA.ServerName), "ha.server_name", "must be a DNS name or IP literal")
	}
	clear(names)
	for i, r := range c.Auth.Realms {
		path := indexed("auth.realms", i)
		v.require(model.ValidRealmID(r.ID), path+".id", "must match [a-z0-9][a-z0-9-]{0,31}")
		v.require(!names[r.ID], path+".id", "must be unique")
		names[r.ID] = true
		validateRealm(r, path, v)
	}
	clear(names)
	for i, u := range c.Auth.Users {
		path := indexed("auth.users", i)
		v.name(path+".username", u.Username, names)
		v.require(u.PasswordHash != "", path+".password_hash", "is required")
	}
}

func validateRealm(r model.RealmConfig, path string, v *validation) {
	if r.Enabled || r.Issuer != "" {
		v.require(model.ValidAssistantURL(r.Issuer), path+".issuer", "must be an HTTPS URL or loopback HTTP URL without userinfo, query or fragment")
	}
	if r.Address != "" {
		addr, _, _, ok := model.ParseAssistantAddress(r.Address)
		v.require(ok && (!strings.HasPrefix(r.Issuer, "http://") || addr.IsLoopback()),
			path+".address", "must be a literal IP or IP:port, and loopback for HTTP")
	}
	if r.CAPEM != "" {
		v.require(x509.NewCertPool().AppendCertsFromPEM([]byte(r.CAPEM)) && !strings.Contains(r.CAPEM, "PRIVATE KEY"),
			path+".ca_pem", "must contain a PEM certificate")
	}
	v.require(slices.Contains(r.Scopes, "openid"), path+".scopes", "must include openid")
	for i, scope := range r.Scopes {
		v.require(scope != "" && strings.IndexFunc(scope, func(r rune) bool {
			return r < '!' || r > '~' || r == '"' || r == '\\'
		}) < 0, indexed(path+".scopes", i), "must be an OAuth scope token")
	}
	singleLine := func(s string) bool {
		return strings.TrimSpace(s) != "" && len(s) <= 128 &&
			strings.IndexFunc(s, func(r rune) bool { return unicode.IsControl(r) || r == '\u2028' || r == '\u2029' }) < 0
	}
	v.require(singleLine(r.UsernameClaim), path+".username_claim", "must be 1 to 128 characters on one line")
	v.require(singleLine(r.GroupsClaim), path+".groups_claim", "must be 1 to 128 characters on one line")
	for i, group := range r.AllowedGroups {
		v.require(singleLine(group), indexed(path+".allowed_groups", i), "must be 1 to 128 characters on one line")
	}
	if r.Enabled {
		v.require(r.ClientID != "", path+".client_id", "is required")
		v.require(len(r.AllowedGroups) != 0, path+".allowed_groups", "at least one allowed group is required")
	}
	if r.SCIMEnabled {
		v.require(r.SCIMToken != "", path+".scim_token", "is required")
	}
}

// Listener matches are handled at runtime on each Node so shared rules can replicate.
func validateReverseResolvers(rules []model.ReverseResolverConfig, v *validation) {
	if len(rules) > 64 {
		v.require(false, "reverse_resolvers", "at most 64 Reverse Resolvers")
		return
	}
	seen := make(map[string]bool, len(rules))
	for i, r := range rules {
		path := indexed("reverse_resolvers", i)
		nerr := len(v.errs)
		if _, err := model.ParseReverseEndpoint(r.Address); err != nil {
			v.require(false, path+".address", err.Error())
		}
		if len(r.CIDRs) > 64 {
			v.require(false, path+".cidrs", "at most 64 CIDRs")
			continue
		}
		for j, value := range r.CIDRs {
			p, err := netip.ParsePrefix(value)
			v.require(err == nil && model.IsReversePrefixAllowed(p), indexed(path+".cidrs", j), "must be a private, local, or CGNAT IP CIDR")
		}
		if len(v.errs) != nerr {
			continue
		}
		cidrs := slices.Clone(r.CIDRs)
		slices.Sort(cidrs)
		key := r.Address + " " + strings.Join(slices.Compact(cidrs), ",")
		v.require(!seen[key], path, "duplicate Reverse Resolver")
		seen[key] = true
	}
}

func validateArchive(c model.ArchiveConfig, v *validation) {
	if c.Enabled || c.URL != "" {
		v.require(model.ValidArchiveURL(c.URL), "archive.url", "must be an HTTP or HTTPS URL with an IP literal and non-zero port")
	}
	if c.CAPEM != "" {
		v.require(x509.NewCertPool().AppendCertsFromPEM([]byte(c.CAPEM)) && !strings.Contains(c.CAPEM, "PRIVATE KEY"),
			"archive.ca_pem", "must contain a PEM certificate")
	}
	v.require(model.ValidArchiveIdentifier(c.Database), "archive.database", "must be a ClickHouse identifier of up to 64 letters, digits or underscores, starting with a letter or underscore")
	v.require(model.ValidArchiveIdentifier(c.Table), "archive.table", "must be a ClickHouse identifier of up to 64 letters, digits or underscores, starting with a letter or underscore")
	v.require(c.RetentionDays >= 1 && c.RetentionDays <= 3650, "archive.retention_days", "must be 1 to 3650")
	if c.Enabled {
		v.require(c.WriteUser != "", "archive.write_user", "is required")
		v.require(c.ReadUser != "", "archive.read_user", "is required")
	}
}

func validateAssistant(c model.AssistantConfig, v *validation) {
	if c.Enabled || c.URL != "" {
		v.require(model.ValidAssistantURL(c.URL), "assistant.url", "must be an HTTPS URL (or HTTP for loopback) without userinfo or query")
	}
	if c.Address != "" {
		addr, _, _, ok := model.ParseAssistantAddress(c.Address)
		v.require(ok, "assistant.address", "must be an IP literal or IP and non-zero port")
		if ok && c.URL != "" {
			if u, err := url.Parse(c.URL); err == nil && u.Scheme == "http" {
				v.require(addr.IsLoopback(), "assistant.address", "must be a loopback address for HTTP URLs")
			}
		}
	}
	if c.CAPEM != "" {
		v.require(x509.NewCertPool().AppendCertsFromPEM([]byte(c.CAPEM)) && !strings.Contains(c.CAPEM, "PRIVATE KEY"),
			"assistant.ca_pem", "must contain a PEM certificate")
	}
	if c.Enabled {
		v.require(strings.TrimSpace(c.Model) != "", "assistant.model", "is required")
	}
	if c.Model != "" {
		v.require(len(c.Model) <= 256 && !strings.ContainsAny(c.Model, "\r\n"), "assistant.model", "must be at most 256 characters on one line")
	}
	v.require(c.MaxAnswerTokens >= 100 && c.MaxAnswerTokens <= 8000, "assistant.max_answer_tokens", "must be 100 to 8000")
}

// checkCatalogNames rejects a subscription whose Catalog name another list
// already uses. A subscription that startup left under its former name for that
// reason, because a release renamed the entry, may be written back unchanged.
func checkCatalogNames(lists, stored []model.BlocklistConfig, v *validation) {
	for i, l := range lists {
		entry, known := catalog.Lookup(l.Catalog)
		if !known || l.Name != entry.Name && slices.ContainsFunc(stored, func(old model.BlocklistConfig) bool {
			return old.Catalog == l.Catalog && old.Name == l.Name
		}) {
			continue
		}
		for j, other := range lists {
			if i != j && other.Name == entry.Name {
				v.require(false, indexed("blocklists", i)+".name", fmt.Sprintf("Catalog entry %q is named %q, which %s already uses",
					l.Catalog, entry.Name, indexed("blocklists", j)))
			}
		}
	}
}

func isIP(value string) bool {
	_, err := netip.ParseAddr(value)
	return err == nil
}

func validNodeName(name string) bool {
	if len(name) == 0 || len(name) > 64 || strings.TrimSpace(name) != name {
		return false
	}
	for i := 0; i < len(name); i++ {
		if name[i] < 0x20 || name[i] == 0x7f {
			return false
		}
	}
	return true
}

func validateZones(zones []model.ZoneConfig, views map[string]bool, zonesDir string, v *validation) {
	type scope struct {
		all   bool
		views map[string]bool
	}
	scopes := make(map[string]scope)
	for i, z := range zones {
		path := indexed("zones", i)
		v.require(validDNSName(z.Name), path+".name", "must be a DNS name")
		v.enum(path+".policy", string(z.Policy), string(model.ZoneAuthoritative), string(model.ZoneFallthrough), string(model.ZoneNXDomain))
		v.refs(path+".views", z.Views, views)
		seen, exists := scopes[z.Name]
		if !exists {
			seen.views = make(map[string]bool)
		}
		overlap := exists && (seen.all || len(z.Views) == 0)
		for _, name := range z.Views {
			overlap = overlap || seen.views[name]
		}
		v.require(!overlap, path+".views", "must be disjoint from other zones with the same name")
		for _, name := range z.Views {
			seen.views[name] = true
		}
		seen.all = seen.all || len(z.Views) == 0
		scopes[z.Name] = seen

		if z.Raw != "" {
			v.require(validZone(strings.NewReader(z.Raw), z.Name), path+".raw", "must be parseable BIND zone data")
		}
		if z.File != "" {
			_, err := authzone.ZoneFilePath(zonesDir, z.File)
			v.require(err == nil, path+".file", "must be a local path or inside the zone directory")
		}
		for j, r := range z.Records {
			recPath := indexed(path+".records", j)
			v.ttl(recPath+".ttl", r.TTL)
			v.refs(recPath+".views", r.Views, views)
			owner := r.Name
			switch {
			case owner == "@":
				owner = dns.Fqdn(z.Name)
			case owner != "" && !dns.IsFqdn(owner):
				owner = dns.Fqdn(owner)
				if z.Name != "." {
					owner += dns.Fqdn(z.Name)
				}
			}
			nameOK := validDNSName(owner) && dns.IsSubDomain(dns.Fqdn(z.Name), owner)
			v.require(nameOK, recPath+".name", "must be a DNS name within its zone")
			rrtype, knownType := dns.StringToType[r.Type]
			knownType = knownType && zoneRRType(rrtype)
			v.require(knownType, recPath+".type", "must be a supported DNS record type")
			if nameOK && knownType {
				p := dns.NewZoneParser(strings.NewReader(fmt.Sprintf("%s %d IN %s %s", owner, r.TTL, r.Type, r.Value)), dns.Fqdn(z.Name), "")
				rr, ok := p.Next()
				_, extra := p.Next()
				v.require(ok && !extra && p.Err() == nil && rr.Header().Rrtype == rrtype && rr.Header().Name == owner && validRR(rr, dns.Fqdn(z.Name)),
					recPath+".value", "must be parseable RDATA for the record type")
			}
		}
	}
}

func validZone(r io.Reader, name string) bool {
	p := dns.NewZoneParser(r, dns.Fqdn(name), "")
	p.SetDefaultTTL(300)
	for rr, ok := p.Next(); ok; rr, ok = p.Next() {
		if !validRR(rr, dns.Fqdn(name)) {
			return false
		}
	}
	return p.Err() == nil
}

func zoneRRType(rrtype uint16) bool {
	switch rrtype {
	case dns.TypeNone, dns.TypeOPT, dns.TypeTSIG, dns.TypeTKEY, dns.TypeAXFR, dns.TypeIXFR, dns.TypeANY:
		return false
	default:
		return true
	}
}

func validRR(rr dns.RR, origin string) bool {
	h := rr.Header()
	if h.Ttl > maxTTL {
		return false
	}
	if h.Class != dns.ClassINET || !dns.IsSubDomain(origin, h.Name) || !zoneRRType(h.Rrtype) {
		return false
	}
	if h.Rrtype == dns.TypeSOA && !strings.EqualFold(origin, h.Name) {
		return false
	}
	switch value := rr.(type) {
	case *dns.A:
		if value.A.To4() == nil {
			return false
		}
	case *dns.AAAA:
		if value.AAAA.To16() == nil {
			return false
		}
	case *dns.CNAME:
		if value.Target == "" {
			return false
		}
	}
	_, err := dns.PackRR(rr, make([]byte, dns.Len(rr)), 0, nil, false)
	return err == nil && h.Rdlength != 0
}

func validateVPN(c model.VPNConfig, v *validation) {
	v.enum("vpn.mode", string(c.Mode), string(model.EgressRotate), string(model.EgressScatter))
	v.require(c.MinInterval > 0 && c.MinInterval.D() <= maxRotationInterval,
		"vpn.min_interval", "must be positive and at most 168h")
	v.require(c.MaxInterval >= c.MinInterval, "vpn.max_interval", "must not be less than vpn.min_interval")
	v.require(c.MaxInterval > 0 && c.MaxInterval.D() <= maxRotationInterval,
		"vpn.max_interval", "must be positive and at most 168h")
	v.duration("vpn.drain_grace", c.DrainGrace, maxDrainGrace)
	v.require(c.ScatterTunnels >= 0 && c.ScatterTunnels <= maxScatterTunnels, "vpn.scatter_tunnels", "must be between 0 and 16")
	names := make(map[string]bool)
	for i, p := range c.Profiles {
		path := indexed("vpn.profiles", i)
		v.name(path+".name", p.Name, names)
		v.require(strings.TrimSpace(p.Operator) != "", path+".operator", "is required")
		v.require(p.PrivateKey != "", path+".private_key", "is required")
		v.require(wgKey([]byte(p.PublicKey)), path+".public_key", "must be a base64-encoded 32-byte WireGuard key")
		v.require(ipPort(p.Endpoint, false), path+".endpoint", "must be an IP literal and non-zero port")
		v.require(len(p.Addresses) > 0, path+".addresses", "at least one address is required")
		v.cidrs(path+".addresses", p.Addresses)
		v.cidrs(path+".allowed_ips", p.AllowedIPs)
		v.require(p.MTU > 0 && p.MTU <= 65535, path+".mtu", "must be between 1 and 65535")
		v.require(p.PersistentKeepalive >= 0 && p.PersistentKeepalive <= 65535,
			path+".persistent_keepalive", "must be between 0 and 65535")
	}
	if m := c.Mullvad; m != nil {
		v.require(m.Disabled || m.PrivateKey != "", "vpn.mullvad.private_key", "is required when enabled")
		v.require(m.Disabled || len(m.Addresses) > 0, "vpn.mullvad.addresses", "at least one address is required when enabled")
		v.cidrs("vpn.mullvad.addresses", m.Addresses)
		v.require(m.Port > 0 && m.Port <= 65535, "vpn.mullvad.port", "must be between 1 and 65535")
		v.require(m.Latitude >= -90 && m.Latitude <= 90, "vpn.mullvad.latitude", "must be between -90 and 90")
		v.require(m.Longitude >= -180 && m.Longitude <= 180, "vpn.mullvad.longitude", "must be between -180 and 180")
		v.require(m.MaxDistanceKM >= 0 && !math.IsInf(m.MaxDistanceKM, 0), "vpn.mullvad.max_distance_km", "must be finite and non-negative")
	}
}

func validateUpstream(c model.UpstreamConfig, v *validation) {
	v.enum("upstream.hops", string(c.Hops), string(model.ThreeHop), string(model.TwoHop))
	protocols := []string{"dnscrypt", "odoh"}
	if c.Hops == model.TwoHop {
		protocols = append(protocols, "doh")
	}
	for i, p := range c.Protocols {
		v.enum(indexed("upstream.protocols", i), p, protocols...)
	}
	v.require(!slices.Contains(c.Protocols, "odoh") || slices.Contains(c.Protocols, "dnscrypt"),
		"upstream.protocols", "odoh requires dnscrypt to resolve relay and resolver hostnames through the tunnel")
	v.require(c.PoolSize >= 2 && c.PoolSize <= maxUpstreamPoolSize, "upstream.pool_size", "must be between 2 and 64 to allow two operator-disjoint routes")
	share := c.ODoHSharePercent()
	v.require(share >= 0 && share <= 100, "upstream.odoh_share", "must be between 0 and 100")
	v.require(c.MaxRTTMillis > 0 && c.MaxRTTMillis <= maxUpstreamRTTMillis, "upstream.max_rtt_ms", "must be between 1 and 30000")
	v.require(c.BackupMaxRTTMillis >= c.MaxRTTMillis && c.BackupMaxRTTMillis <= maxUpstreamRTTMillis,
		"upstream.backup_max_rtt_ms", "must be between max_rtt_ms and 30000")
	v.require(c.RetryAfter > 0 && c.RetryAfter.D() <= maxUpstreamRetry, "upstream.retry_after", "must be positive and at most 1h")
	for _, group := range []struct {
		path   string
		stamps []model.HopStamp
		relay  bool
	}{{"upstream.relays", c.Relays, true}, {"upstream.resolvers", c.Resolvers, false}} {
		names := make(map[string]bool)
		for i, h := range group.stamps {
			path := indexed(group.path, i)
			v.name(path+".name", h.Name, names)
			if _, err := upstream.ParseHopStamp(h.Stamp, group.relay); err != nil {
				v.require(false, path+".stamp", err.Error())
			}
			v.require(upstream.KnownOperator(h.Operator), path+".operator", "must identify a known operator")
		}
	}
}

func validateDNSSEC(c model.DNSSECConfig, v *validation) {
	for i, name := range c.NegativeTrustAnchors {
		path := indexed("dnssec.negative_trust_anchors", i)
		v.require(validDNSName(name), path, "must be a DNS name")
		v.require(name != ".", path, "cannot be the DNS root; use dnssec.validate: false to turn off validation")
	}
	for i, anchor := range c.TrustAnchors {
		if _, err := model.ParseTrustAnchor(anchor); err != nil {
			v.require(false, indexed("dnssec.trust_anchors", i), err.Error())
		}
	}
}

func wgKey(value []byte) bool {
	if len(value) != base64.StdEncoding.EncodedLen(32) {
		return false
	}
	var decoded [33]byte
	defer clear(decoded[:])
	n, err := base64.StdEncoding.Strict().Decode(decoded[:], value)
	return err == nil && n == 32
}

func validSecretValue(aad string, value []byte) error {
	switch aad {
	case model.AADWireGuardPrivateKey, model.AADWireGuardPSK:
		if !wgKey(value) {
			return errors.New("must be a base64-encoded 32-byte WireGuard key")
		}
	case model.AADArchiveWriteUser, model.AADArchiveWritePassword, model.AADArchiveReadUser, model.AADArchiveReadPassword, model.AADAssistantAPIKey:
		if !httpguts.ValidHeaderFieldValue(string(value)) {
			return errors.New("must be a valid HTTP header value")
		}
	case model.AADOIDCClientSecret, model.AADSCIMToken:
		if !httpguts.ValidHeaderFieldValue(string(value)) || strings.IndexFunc(string(value), unicode.IsControl) >= 0 {
			return errors.New("must be a valid HTTP header value without control characters")
		}
		if aad == model.AADSCIMToken && len(value) < 16 {
			return errors.New("must contain at least 16 bytes")
		}
	case model.AADPasswordHash:
		if !isPasswordHash(value) {
			return errors.New("must be an argon2id PHC or bcrypt password hash")
		}
	}
	return nil
}

func isPasswordHash(value []byte) bool {
	if bytes.ContainsAny(value, "\r\n") {
		return false
	}
	if len(value) == 60 && value[4] >= '0' && value[4] <= '9' &&
		value[5] >= '0' && value[5] <= '9' && value[6] == '$' &&
		(bytes.HasPrefix(value, []byte("$2a$")) ||
			bytes.HasPrefix(value, []byte("$2b$")) || bytes.HasPrefix(value, []byte("$2y$"))) {
		_, err := bcrypt.Cost(value)
		alphabet := "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789./"
		for _, c := range value[7:] {
			if !strings.ContainsRune(alphabet, rune(c)) {
				return false
			}
		}
		return err == nil
	}
	parts := bytes.Split(value, []byte("$"))
	if len(parts) != 6 || len(parts[0]) != 0 || !bytes.Equal(parts[1], []byte("argon2id")) ||
		!bytes.Equal(parts[2], []byte("v=19")) {
		return false
	}
	params := bytes.Split(parts[3], []byte(","))
	if len(params) != 3 {
		return false
	}
	var costs [3]uint64
	for i, name := range []string{"m=", "t=", "p="} {
		raw, ok := bytes.CutPrefix(params[i], []byte(name))
		if !ok {
			return false
		}
		n, err := strconv.ParseUint(string(raw), 10, 32)
		if err != nil || n == 0 {
			return false
		}
		costs[i] = n
	}
	if costs[2] > 255 || costs[0] < 8*costs[2] {
		return false
	}
	for i, min := range []int{8, 4} {
		raw := parts[i+4]
		decoded := make([]byte, base64.RawStdEncoding.DecodedLen(len(raw)))
		n, err := base64.RawStdEncoding.Strict().Decode(decoded, raw)
		clear(decoded)
		if err != nil || n < min {
			return false
		}
	}
	return true
}

// Validate checks a standalone config before it has been applied to a vault.
// Redacted and sealed secrets pass: only the destination store can judge them.
func Validate(input *model.Config) error {
	if input == nil {
		return errors.New("config is required")
	}
	c := normalize(input)
	var v validation
	validate(c, "", &v)
	checkCatalogNames(c.Blocklists, nil, &v)
	_ = c.EachSecret(func(path, aad string, s model.Secret) (model.Secret, error) {
		if s.IsPlaintext() {
			plaintext := []byte(s)
			err := validSecretValue(aad, plaintext)
			clear(plaintext)
			if err != nil {
				v.require(false, path, err.Error())
			}
		}
		return s, nil
	})
	return errors.Join(v.errs...)
}
