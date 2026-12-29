package store

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"
	"time"

	"blind-compass/internal/catalog"
	"blind-compass/internal/model"
	"gopkg.in/yaml.v3"
)

type ExportMode uint8

const (
	Redacted ExportMode = iota
	Sealed
)

func ParseYAML(data []byte) (*model.Config, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var cfg *model.Config
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("decode config YAML: %w", err)
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errors.New("config YAML must contain one document")
	}
	if cfg == nil {
		return nil, errors.New("config YAML must contain a mapping")
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("decode config YAML: %w", err)
	}
	auth := mappingValue(doc.Content[0], "auth")
	cfg.Auth.Presence = model.AuthPresence{
		LocalDisabled: mappingValue(auth, "local_disabled") != nil,
		Users:         mappingValue(auth, "users") != nil,
		Realms:        mappingValue(auth, "realms") != nil,
	}
	return cfg, nil
}

// Look through YAML aliases and merge keys, which the typed decoder also honors.
func mappingValue(node *yaml.Node, key string) *yaml.Node {
	if node == nil {
		return nil
	}
	switch node.Kind {
	case yaml.AliasNode:
		return mappingValue(node.Alias, key)
	case yaml.SequenceNode:
		for _, child := range node.Content {
			if value := mappingValue(child, key); value != nil {
				return value
			}
		}
	case yaml.MappingNode:
		var merge *yaml.Node
		for i := 0; i < len(node.Content); i += 2 {
			field := node.Content[i]
			if field.ShortTag() == "!!merge" {
				merge = node.Content[i+1]
			} else if field.Value == key {
				return node.Content[i+1]
			}
		}
		return mappingValue(merge, key)
	}
	return nil
}

func ExportYAML(cfg *model.Config, mode ExportMode) ([]byte, error) {
	if cfg == nil {
		return nil, errors.New("config is required")
	}
	switch mode {
	case Redacted:
		cfg = cfg.Redacted()
	case Sealed:
		err := cfg.Clone().EachSecret(func(path, _ string, s model.Secret) (model.Secret, error) {
			if s != "" && !s.IsSealed() {
				return s, fmt.Errorf("%s: sealed export requires an encrypted value", path)
			}
			return s, nil
		})
		if err != nil {
			return nil, err
		}
	default:
		return nil, errors.New("unknown export mode")
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(cfg); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ExportPlaintextYAML renders cfg with its unsealed secrets readable. It exists
// for importers, which hand secrets to a new vault through a private file or a
// direct apply. Never use it on a stored config or for display.
func ExportPlaintextYAML(cfg *model.Config) ([]byte, error) {
	if cfg == nil {
		return nil, errors.New("config is required")
	}
	// Secret refuses to marshal plaintext, so stand-ins are marshalled and
	// replaced afterwards. JSON strings are valid YAML scalars.
	out := cfg.Clone()
	var replacements []string
	err := out.EachSecret(func(path, _ string, s model.Secret) (model.Secret, error) {
		if !s.IsPlaintext() {
			return s, nil
		}
		quoted, err := json.Marshal(string(s))
		if err != nil {
			return s, fmt.Errorf("%s: %w", path, err)
		}
		standIn := model.SealedPrefix + rand.Text()
		replacements = append(replacements, standIn, string(quoted))
		return model.Secret(standIn), nil
	})
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := errors.Join(enc.Encode(out), enc.Close()); err != nil {
		return nil, err
	}
	return []byte(strings.NewReplacer(replacements...).Replace(buf.String())), nil
}

var (
	defaultArchive   = model.ArchiveConfig{Database: "blind_compass", Table: "lookups", RetentionDays: 90}
	defaultAssistant = model.AssistantConfig{MaxAnswerTokens: 1500}
)

func defaultDNSSEC() model.DNSSECConfig {
	validate := true
	return model.DNSSECConfig{Validate: &validate}
}

func DefaultConfig() *model.Config {
	return &model.Config{
		Version:   model.ConfigVersion,
		Listeners: []model.ListenerConfig{{Name: "dns", Protocol: model.ProtoDNS, Address: "127.0.0.1:5353"}},
		Views:     []model.ViewConfig{{Name: "local", ClientCIDRs: []string{"127.0.0.0/8", "::1/128"}, Action: model.ViewAllow}},
		Blocking:  model.BlockingConfig{Mode: "zero-ip", TTL: 60},
		VPN: model.VPNConfig{
			Mode: model.EgressRotate, MinInterval: model.Duration(15 * time.Minute),
			MaxInterval: model.Duration(45 * time.Minute), DrainGrace: model.Duration(5 * time.Second), ScatterTunnels: 2,
		},
		Upstream: model.UpstreamConfig{
			Hops: model.ThreeHop, Protocols: []string{"dnscrypt"},
			PoolSize: 6, ODoHShare: new(model.DefaultODoHShare), MaxRTTMillis: model.DefaultMaxRTTMillis, BackupMaxRTTMillis: model.DefaultBackupMaxRTTMillis, RetryAfter: model.Duration(1200 * time.Millisecond),
		},
		Cache:     model.CacheConfig{MaxEntries: 100000, StaleMaxAge: model.Duration(24 * time.Hour), StaleTTL: 30, MaxTTL: 86400},
		DNSSEC:    defaultDNSSEC(),
		Telemetry: model.TelemetryConfig{RingSize: 2000},
		Archive:   defaultArchive,
		Assistant: defaultAssistant,
		HA:        model.HAConfig{Mode: model.HAStandalone},
	}
}

func defaultTo[T comparable](value *T, fallback T) {
	var zero T
	if *value == zero {
		*value = fallback
	}
}

func nilIfEmpty[T any](s []T) []T {
	if len(s) == 0 {
		return nil
	}
	return s
}

// snapshotCatalog writes each known Catalog entry's fields into its
// subscription. A subscription to an unknown entry keeps what was stored.
func snapshotCatalog(lists []model.BlocklistConfig) {
	for i := range lists {
		l := &lists[i]
		entry, ok := catalog.Lookup(l.Catalog)
		if !ok {
			continue
		}
		l.URL, l.Format, l.Allow = entry.URL, entry.Format, entry.Allow
		// A release may rename an entry to a name another list already has.
		// Keep the old name then: names must stay unique.
		taken := slices.ContainsFunc(lists, func(other model.BlocklistConfig) bool {
			return other.Catalog != l.Catalog && other.Name == entry.Name
		})
		if !taken || l.Name == "" {
			l.Name = entry.Name
		}
	}
}

// defaultLaterSettings fills upstream settings that a config stored by an
// earlier release lacks. A read applies it too, so that the value shown is the
// value in effect.
func defaultLaterSettings(u *model.UpstreamConfig) {
	defaultTo(&u.ODoHShare, new(model.DefaultODoHShare))
	// A stored latency limit above the default must still load.
	defaultTo(&u.BackupMaxRTTMillis, max(model.DefaultBackupMaxRTTMillis, u.MaxRTTMillis))
}

// Normalize returns a deep copy of input with defaults applied and empty
// slices canonicalized in the same way Store.Apply does before diffing.
func Normalize(input *model.Config) *model.Config {
	return normalize(input)
}

func normalize(input *model.Config) *model.Config {
	c := input.Clone()
	d := DefaultConfig()
	defaultTo(&c.Version, d.Version)
	// A nil collection represents omitted YAML. An explicit empty collection
	// disables the default listeners/views and survives export.
	if c.Listeners == nil {
		c.Listeners = d.Listeners
	}
	if c.Views == nil {
		c.Views = d.Views
	}
	c.Listeners = append([]model.ListenerConfig{}, c.Listeners...)
	for i := range c.Listeners {
		defaultTo(&c.Listeners[i].Protocol, model.ProtoDNS)
	}
	c.Views = append([]model.ViewConfig{}, c.Views...)
	for i := range c.Views {
		v := &c.Views[i]
		defaultTo(&v.Action, model.ViewAllow)
		v.Listeners = nilIfEmpty(v.Listeners)
		v.ClientCIDRs = nilIfEmpty(v.ClientCIDRs)
	}
	c.Zones = append([]model.ZoneConfig{}, c.Zones...)
	for i := range c.Zones {
		z := &c.Zones[i]
		if z.Name != "" {
			z.Name = strings.ToLower(z.Name)
			if !strings.HasSuffix(z.Name, "..") {
				z.Name = strings.TrimSuffix(z.Name, ".")
			}
			if z.Name == "" {
				z.Name = "."
			}
		}
		defaultTo(&z.Policy, model.ZoneAuthoritative)
		z.Views = nilIfEmpty(z.Views)
		z.Records = nilIfEmpty(append([]model.RecordConfig{}, z.Records...))
		for j := range z.Records {
			r := &z.Records[j]
			r.Type = strings.ToUpper(r.Type)
			defaultTo(&r.TTL, 300)
			r.Views = nilIfEmpty(r.Views)
		}
	}
	c.ReverseResolvers = nilIfEmpty(c.ReverseResolvers)
	for i := range c.ReverseResolvers {
		r := &c.ReverseResolvers[i]
		r.Address = strings.TrimSpace(r.Address)
		if ap, err := model.ParseReverseEndpoint(r.Address); err == nil {
			r.Address = ap.String()
		}
		r.CIDRs = nilIfEmpty(r.CIDRs)
		for j, value := range r.CIDRs {
			value = strings.TrimSpace(value)
			if p, err := netip.ParsePrefix(value); err == nil {
				value = p.Masked().String()
			}
			r.CIDRs[j] = value
		}
	}
	c.Blocklists = append([]model.BlocklistConfig{}, c.Blocklists...)
	for i := range c.Blocklists {
		l := &c.Blocklists[i]
		defaultTo(&l.Format, "auto")
		l.Views = nilIfEmpty(l.Views)
	}
	snapshotCatalog(c.Blocklists)
	c.Protections.Enabled = nilIfEmpty(c.Protections.Enabled)
	c.Rules = append([]model.RuleConfig{}, c.Rules...)
	for i := range c.Rules {
		c.Rules[i].Views = nilIfEmpty(c.Rules[i].Views)
	}
	defaultTo(&c.Blocking.Mode, d.Blocking.Mode)
	defaultTo(&c.Blocking.TTL, d.Blocking.TTL)
	defaultTo(&c.VPN.Mode, d.VPN.Mode)
	defaultTo(&c.VPN.MinInterval, d.VPN.MinInterval)
	defaultTo(&c.VPN.MaxInterval, d.VPN.MaxInterval)
	defaultTo(&c.VPN.DrainGrace, d.VPN.DrainGrace)
	defaultTo(&c.VPN.ScatterTunnels, d.VPN.ScatterTunnels)
	c.VPN.Profiles = nilIfEmpty(c.VPN.Profiles)
	for i := range c.VPN.Profiles {
		p := &c.VPN.Profiles[i]
		defaultTo(&p.MTU, 1420)
		p.Addresses = nilIfEmpty(p.Addresses)
		p.AllowedIPs = nilIfEmpty(p.AllowedIPs)
	}
	if m := c.VPN.Mullvad; m != nil {
		defaultTo(&m.Port, 51820)
		m.Addresses = nilIfEmpty(m.Addresses)
		m.Countries = nilIfEmpty(m.Countries)
		m.Cities = nilIfEmpty(m.Cities)
	}
	defaultTo(&c.Upstream.Hops, d.Upstream.Hops)
	defaultTo(&c.Upstream.PoolSize, d.Upstream.PoolSize)
	defaultTo(&c.Upstream.MaxRTTMillis, d.Upstream.MaxRTTMillis)
	defaultLaterSettings(&c.Upstream)
	defaultTo(&c.Upstream.RetryAfter, d.Upstream.RetryAfter)
	if len(c.Upstream.Protocols) == 0 {
		c.Upstream.Protocols = d.Upstream.Protocols
	}
	c.Upstream.ExcludeOperators = nilIfEmpty(c.Upstream.ExcludeOperators)
	c.Upstream.Resolvers = nilIfEmpty(c.Upstream.Resolvers)
	c.Upstream.Relays = nilIfEmpty(c.Upstream.Relays)
	defaultTo(&c.Cache.MaxEntries, d.Cache.MaxEntries)
	defaultTo(&c.Cache.StaleMaxAge, d.Cache.StaleMaxAge)
	defaultTo(&c.Cache.StaleTTL, d.Cache.StaleTTL)
	defaultTo(&c.Cache.MaxTTL, d.Cache.MaxTTL)
	if c.DNSSEC.Validate == nil {
		c.DNSSEC.Validate = d.DNSSEC.Validate
	}
	c.DNSSEC.NegativeTrustAnchors = nilIfEmpty(c.DNSSEC.NegativeTrustAnchors)
	for i, name := range c.DNSSEC.NegativeTrustAnchors {
		c.DNSSEC.NegativeTrustAnchors[i] = strings.ToLower(strings.TrimSpace(name))
	}
	c.DNSSEC.TrustAnchors = nilIfEmpty(c.DNSSEC.TrustAnchors)
	defaultTo(&c.Telemetry.RingSize, d.Telemetry.RingSize)
	defaultTo(&c.Archive.Database, d.Archive.Database)
	defaultTo(&c.Archive.Table, d.Archive.Table)
	defaultTo(&c.Archive.RetentionDays, d.Archive.RetentionDays)
	defaultTo(&c.Assistant.MaxAnswerTokens, d.Assistant.MaxAnswerTokens)
	c.TLS.Domains = nilIfEmpty(c.TLS.Domains)
	if c.TLS.ACME != nil && len(c.TLS.ACME.Credentials) == 0 {
		c.TLS.ACME.Credentials = nil
	}
	defaultTo(&c.HA.Mode, d.HA.Mode)
	c.Auth.Users = nilIfEmpty(c.Auth.Users)
	c.Auth.Realms = nilIfEmpty(c.Auth.Realms)
	for i := range c.Auth.Realms {
		r := &c.Auth.Realms[i]
		r.ID = strings.TrimSpace(r.ID)
		r.Name = strings.TrimSpace(r.Name)
		r.Issuer = strings.TrimSpace(r.Issuer)
		r.Address = strings.TrimSpace(r.Address)
		r.ClientID = strings.TrimSpace(r.ClientID)
		if len(r.Scopes) == 0 {
			r.Scopes = []string{"openid", "profile", "email", "groups"}
		}
		defaultTo(&r.UsernameClaim, "preferred_username")
		defaultTo(&r.GroupsClaim, "groups")
		r.AllowedGroups = nilIfEmpty(r.AllowedGroups)
		for j := range r.AllowedGroups {
			r.AllowedGroups[j] = strings.TrimSpace(r.AllowedGroups[j])
		}
	}
	return c
}
