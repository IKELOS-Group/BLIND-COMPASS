// Package diagreport builds local health and support reports from appliance state.
package diagreport

import (
	"fmt"
	"slices"

	"blind-compass/internal/catalog"
	"blind-compass/internal/model"
)

func ProtectionProfiles() []model.ProtectionProfileSpec {
	essential := []string{"threat-intel", "local-addresses", "crypto-mining", "idn-homographs"}
	return []model.ProtectionProfileSpec{
		{
			ID: model.ProfileEssential, Name: "Essential",
			Description: "Blocks known malware, phishing, DNS rebinding, cryptominers and look-alike IDN homographs.",
			Protections: essential, CatalogLists: []string{},
		},
		{
			ID: model.ProfileBalanced, Name: "Balanced", Recommended: true,
			Description: "Recommended for households: Essential safeguards plus curated ad and common tracker blocking with low site breakage.",
			Protections: slices.Clone(essential), CatalogLists: []string{"hagezi-normal", "adguard-dns-popup"},
		},
		{
			ID: model.ProfileStrict, Name: "Strict",
			Description:  "Broader ad, tracker, telemetry, newly generated domain, dynamic DNS and high-risk TLD blocking.",
			Warning:      "Strict filtering has a higher risk of breaking legitimate websites, shortened links, free-hosted project pages or apps, and may require custom allow rules.",
			Protections:  append(slices.Clone(essential), "generated-domains", "high-risk-tlds", "dynamic-dns", "tunneling", "data-drop"),
			CatalogLists: []string{"hagezi-pro-plus"},
		},
		{
			ID: model.ProfileCustom, Name: "Custom",
			Description: "Keep or choose individual Protections and Blocklists yourself.",
			Protections: []string{}, CatalogLists: []string{},
		},
		{
			ID: model.ProfileDisabled, Name: "Disabled", BlockingDisabled: true,
			Description: "Turns off DNS filtering while preserving encrypted VPN and relay resolution.",
			Protections: []string{}, CatalogLists: []string{},
		},
	}
}

func ApplyProtectionProfile(cfg *model.Config, profileID string) error {
	for _, profile := range ProtectionProfiles() {
		if profile.ID != profileID {
			continue
		}
		switch profileID {
		case model.ProfileDisabled, model.ProfileCustom:
			cfg.Blocking.Disabled = profile.BlockingDisabled
		default:
			lists := make([]model.BlocklistConfig, 0, len(cfg.Blocklists)+len(profile.CatalogLists))
			for _, list := range cfg.Blocklists {
				if list.Allow || list.Catalog == "" {
					lists = append(lists, list)
				}
			}
			for _, id := range profile.CatalogLists {
				entry, ok := catalog.Lookup(id)
				if !ok {
					return fmt.Errorf("unknown catalog list %q in profile %q", id, profileID)
				}
				lists = append(lists, model.BlocklistConfig{
					Catalog: id, Name: entry.Name, URL: entry.URL, Format: entry.Format, Allow: entry.Allow,
				})
			}
			cfg.Blocking.Disabled = false
			cfg.Protections.Enabled = profile.Protections
			cfg.Blocklists = lists
		}
		return nil
	}
	return fmt.Errorf("unknown protection profile %q", profileID)
}

func DetectProtectionProfile(cfg *model.Config) string {
	if cfg == nil {
		return model.ProfileCustom
	}
	if cfg.Blocking.Disabled {
		return model.ProfileDisabled
	}
	var active []string
	for _, list := range cfg.Blocklists {
		if list.Disabled || list.Allow {
			continue
		}
		if list.Catalog == "" || len(list.Views) > 0 {
			return model.ProfileCustom
		}
		active = append(active, list.Catalog)
	}
	slices.Sort(active)
	prots := slices.Clone(cfg.Protections.Enabled)
	slices.Sort(prots)
	for _, profile := range ProtectionProfiles() {
		switch profile.ID {
		case model.ProfileEssential, model.ProfileBalanced, model.ProfileStrict:
			slices.Sort(profile.Protections)
			slices.Sort(profile.CatalogLists)
			if slices.Equal(prots, profile.Protections) && slices.Equal(active, profile.CatalogLists) {
				return profile.ID
			}
		}
	}
	return model.ProfileCustom
}

func ApplyQueryHistoryMode(cfg *model.Config, mode string, retentionDays int) error {
	t := &cfg.Telemetry
	switch mode {
	case model.HistoryMaxPrivacy:
		t.DisableHistory, t.PersistQueries = true, false
	case model.HistoryStandard:
		t.DisableHistory, t.PersistQueries = false, false
		if t.RingSize <= 0 {
			t.RingSize = 2000
		}
	case model.HistoryPersistent:
		if retentionDays < 0 || retentionDays > 3650 {
			return fmt.Errorf("retention days must be between 0 and 3650")
		}
		if retentionDays == 0 {
			retentionDays = model.DefaultPersistentRetentionDays
		}
		t.DisableHistory, t.PersistQueries = false, true
		t.RetentionDays = retentionDays
	default:
		return fmt.Errorf("unknown query history mode %q", mode)
	}
	return nil
}

func DetectQueryHistoryMode(t model.TelemetryConfig) (mode string, retentionDays int) {
	switch {
	case t.DisableHistory:
		return model.HistoryMaxPrivacy, 0
	case t.PersistQueries:
		if t.RetentionDays <= 0 {
			t.RetentionDays = model.DefaultPersistentRetentionDays
		}
		return model.HistoryPersistent, t.RetentionDays
	default:
		return model.HistoryStandard, 0
	}
}

func SummarizeListReadiness(cfg *model.Config, prots model.ProtectionsStatus, lists []model.ListStatus) model.ListReadinessSummary {
	out := model.ListReadinessSummary{Ready: true, Summary: "No lists are enabled."}
	if cfg != nil && cfg.Blocking.Disabled {
		out.Summary = "DNS filtering is disabled."
		return out
	}
	if cfg == nil {
		return out
	}

	protectionStatus := make(map[string]model.ProtectionStatus, len(prots.Protections))
	for _, p := range prots.Protections {
		protectionStatus[p.ID] = p
	}
	for _, id := range cfg.Protections.Enabled {
		p, ok := catalog.ProtectionByID(id)
		if !ok || p.Kind == catalog.KindCheck {
			continue
		}
		out.Total++
		status := protectionStatus[id]
		switch {
		case status.State == model.ProtectionFailed || status.LastError != "":
			out.Failed++
		case status.State == model.ProtectionActive && status.Rules > 0:
			out.Active++
		default:
			out.Waiting++
		}
	}

	for _, list := range cfg.Blocklists {
		if list.Disabled {
			continue
		}
		out.Total++
		i := listStatusIndex(list, lists)
		switch {
		case i < 0:
			out.Waiting++
		case lists[i].Rules > 0:
			// A refresh failure can leave the previously downloaded rules in use.
			out.Active++
		case lists[i].LastError != "" || !lists[i].UpdatedAt.IsZero():
			out.Failed++
		default:
			out.Waiting++
		}
	}
	out.Ready = out.Waiting == 0 && out.Failed == 0
	if out.Total > 0 {
		out.Summary = fmt.Sprintf("%d of %d lists and list-backed protections are active. %d waiting, %d failed.", out.Active, out.Total, out.Waiting, out.Failed)
	}
	return out
}

func listStatusIndex(list model.BlocklistConfig, statuses []model.ListStatus) int {
	return slices.IndexFunc(statuses, func(status model.ListStatus) bool {
		if list.Catalog != "" && list.Catalog == status.Catalog {
			return true
		}
		return list.Name != "" && list.Name == status.Name &&
			(list.URL == "" || status.URL == "" || list.URL == status.URL)
	})
}
