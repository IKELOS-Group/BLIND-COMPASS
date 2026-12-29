package ha

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"blind-compass/internal/dns/authzone"
	"blind-compass/internal/model"
	"blind-compass/internal/vault"
	"github.com/miekg/dns"
)

type snapshot struct {
	SCIM     *model.SCIMSnapshot `json:"scim,omitempty"`
	Revision int64               `json:"revision"`
	Config   *replica            `json:"config,omitempty"`
	Error    string              `json:"error,omitempty"`
}

// replica is the wire allowlist. Settings for the node itself stay in its store.
type replica struct {
	Version          int                           `json:"version"`
	Site             model.SiteConfig              `json:"site"`
	Views            []model.ViewConfig            `json:"views"`
	Zones            []model.ZoneConfig            `json:"zones"`
	ReverseResolvers []model.ReverseResolverConfig `json:"reverse_resolvers"`
	Blocklists       []model.BlocklistConfig       `json:"blocklists"`
	Rules            []model.RuleConfig            `json:"rules"`
	Blocking         model.BlockingConfig          `json:"blocking"`
	// Protections is absent from an older primary, which has none enabled.
	Protections    model.ProtectionsConfig `json:"protections"`
	Upstream       model.UpstreamConfig    `json:"upstream"`
	Cache          model.CacheConfig       `json:"cache"`
	DNSSEC         *model.DNSSECConfig     `json:"dnssec,omitempty"`
	VPN            model.VPNConfig         `json:"vpn"`
	AuthReplicated bool                    `json:"auth_replicated,omitempty"`
	Auth           model.AuthConfig        `json:"auth,omitempty"`
	Archive        model.ArchiveConfig     `json:"archive"`
	Assistant      model.AssistantConfig   `json:"assistant"`
}

func makeSnapshot(ctx context.Context, store model.ConfigStore, localVault model.SecretVault, token []byte, zonesDir string) (snapshot, error) {
	cfg, revision, err := store.Load(ctx)
	if err != nil {
		return snapshot{}, fmt.Errorf("load HA config: %w", err)
	}
	zones := slices.Clone(cfg.Zones)
	for i := range zones {
		zone := &zones[i]
		if zone.File == "" {
			continue
		}
		raw, err := inlineZone(*zone, zonesDir)
		if err != nil {
			return snapshot{}, fmt.Errorf("inline zone %q: %w", zone.Name, err)
		}
		zone.Raw, zone.File = raw, ""
	}
	c := cfg.Clone()
	c = &model.Config{VPN: c.VPN, Auth: c.Auth, Archive: c.Archive, Assistant: c.Assistant}
	if err := c.EachSecret(func(path, aad string, value model.Secret) (model.Secret, error) {
		if value == "" {
			return "", nil
		}
		plain, err := localVault.Open(value, aad)
		defer clear(plain)
		if err != nil {
			return "", fmt.Errorf("open %s for replication: %w", path, err)
		}
		return vault.Wrap(plain, token, aad+":"+path)
	}); err != nil {
		return snapshot{}, err
	}
	scim := store.SCIMSnapshot()
	return snapshot{Revision: revision, SCIM: &scim, Config: &replica{
		AuthReplicated: true,
		Version:        cfg.Version, Site: cfg.Site, Views: cfg.Views, Zones: zones,
		ReverseResolvers: cfg.ReverseResolvers,
		Blocklists:       cfg.Blocklists, Rules: cfg.Rules, Blocking: cfg.Blocking,
		Protections: cfg.Protections,
		Upstream:    cfg.Upstream, Cache: cfg.Cache, DNSSEC: &cfg.DNSSEC, VPN: c.VPN, Auth: c.Auth, Archive: c.Archive, Assistant: c.Assistant,
	}}, nil
}

func (r *replica) unwrap(token []byte) error {
	c := &model.Config{VPN: r.VPN, Auth: r.Auth, Archive: r.Archive, Assistant: r.Assistant}
	if err := c.EachSecret(func(path, aad string, value model.Secret) (model.Secret, error) {
		if value == "" {
			return "", nil
		}
		plain, err := vault.Unwrap(value, token, aad+":"+path)
		defer clear(plain)
		if err != nil {
			return "", fmt.Errorf("authenticate replicated %s: %w", path, err)
		}
		secret := model.Secret(plain)
		if !secret.IsPlaintext() {
			return "", fmt.Errorf("invalid replicated secret at %s", path)
		}
		return secret, nil
	}); err != nil {
		return err
	}
	r.Auth, r.VPN = c.Auth, c.VPN
	r.Archive = c.Archive
	r.Assistant = c.Assistant
	return nil
}

func inlineZone(zone model.ZoneConfig, zonesDir string) (string, error) {
	data, err := authzone.ReadZoneFile(zonesDir, zone.File)
	if err != nil {
		return "", fmt.Errorf("read zone file: %w", err)
	}
	var raw bytes.Buffer
	// Parse each source independently as the DNS engine does. In particular
	// the file's final $ORIGIN and $TTL must not carry into the original Raw.
	for _, source := range []io.Reader{bytes.NewReader(data), strings.NewReader(zone.Raw)} {
		p := dns.NewZoneParser(source, dns.Fqdn(zone.Name), "")
		p.SetDefaultTTL(300)
		for rr, ok := p.Next(); ok; rr, ok = p.Next() {
			raw.WriteString(rr.String())
			raw.WriteByte('\n')
		}
		if err := p.Err(); err != nil {
			return "", errors.New("cannot parse zone file or raw records")
		}
	}
	return raw.String(), nil
}

func (r *replica) apply(ctx context.Context, store model.ConfigStore) (string, error) {
	for {
		local, revision, err := store.Load(ctx)
		if err != nil {
			return "", err
		}
		next := local.Clone()
		next.Site, next.Blocking, next.Upstream, next.Cache = r.Site, r.Blocking, r.Upstream, r.Cache
		if r.DNSSEC != nil {
			next.DNSSEC = r.DNSSEC.Clone()
		}
		next.Protections = r.Protections
		next.ReverseResolvers = r.ReverseResolvers
		next.Archive = r.Archive
		next.Assistant = r.Assistant
		next.VPN = r.vpnFor(local.VPN)
		if r.AuthReplicated {
			next.Auth = (&model.Config{Auth: r.Auth}).Clone().Auth
		} else if len(r.Auth.Users) > 0 {
			next.Auth.Users = slices.Clone(r.Auth.Users)
		}
		warnings := r.projectViews(next)
		_, err = store.Apply(ctx, next, model.ApplyOptions{ExpectedRevision: revision})
		if !errors.Is(err, model.ErrRevisionConflict) || ctx.Err() != nil {
			return warnings, err
		}
	}
}

func (r *replica) vpnFor(local model.VPNConfig) model.VPNConfig {
	vpn := (&model.Config{VPN: r.VPN}).Clone().VPN
	// Status/README should recommend a separate WireGuard device key for
	// each node. Two nodes sharing a key at the same peer steal its endpoint.
	localProfiles := make(map[string]model.WireGuardProfile, len(local.Profiles))
	for _, profile := range local.Profiles {
		localProfiles[profile.Name] = profile
	}
	for i := range vpn.Profiles {
		profile := &vpn.Profiles[i]
		override := localProfiles[profile.Name]
		if override.PrivateKey != "" {
			profile.PrivateKey = override.PrivateKey
		}
		if len(override.Addresses) != 0 {
			profile.Addresses = override.Addresses
		}
	}
	if vpn.Mullvad != nil && local.Mullvad != nil {
		if local.Mullvad.PrivateKey != "" {
			vpn.Mullvad.PrivateKey = local.Mullvad.PrivateKey
		}
		if len(local.Mullvad.Addresses) != 0 {
			vpn.Mullvad.Addresses = local.Mullvad.Addresses
		}
	}
	return vpn
}

func (r *replica) projectViews(next *model.Config) string {
	listeners := make(map[string]bool, len(next.Listeners))
	for _, listener := range next.Listeners {
		listeners[listener.Name] = true
	}
	views := make(map[string]bool, len(r.Views))
	var warnings []string
	// An explicitly empty view list must survive store normalization.
	next.Views = make([]model.ViewConfig, 0, len(r.Views))
	for _, view := range r.Views {
		for _, name := range view.Listeners {
			if !listeners[name] {
				warnings = append(warnings, fmt.Sprintf("view %q references missing listener %q", view.Name, name))
			}
		}
		if matching := scoped(&view.Listeners, listeners); matching {
			views[view.Name] = true
			next.Views = append(next.Views, view)
		}
	}
	// If a view has no matching local listener, it and config scoped
	// exclusively to it are unreachable. Dropping the scope would widen it.
	next.Zones = nil
	for _, zone := range r.Zones {
		if !scoped(&zone.Views, views) {
			continue
		}
		records := make([]model.RecordConfig, 0, len(zone.Records))
		for _, record := range zone.Records {
			if scoped(&record.Views, views) {
				records = append(records, record)
			}
		}
		zone.Records = records
		next.Zones = append(next.Zones, zone)
	}
	next.Blocklists = nil
	for _, list := range r.Blocklists {
		if scoped(&list.Views, views) {
			next.Blocklists = append(next.Blocklists, list)
		}
	}
	next.Rules = nil
	for _, rule := range r.Rules {
		if scoped(&rule.Views, views) {
			next.Rules = append(next.Rules, rule)
		}
	}
	return strings.Join(warnings, "; ")
}

func scoped(scope *[]string, known map[string]bool) bool {
	if len(*scope) == 0 {
		return true
	}
	*scope = slices.DeleteFunc(slices.Clone(*scope), func(name string) bool { return !known[name] })
	return len(*scope) > 0
}
