package ikelos

import (
	"bytes"
	"fmt"
	"net/netip"
	"net/url"
	"slices"
	"strings"

	"blind-compass/internal/model"
	"github.com/miekg/dns"
	"golang.org/x/crypto/bcrypt"
	"gopkg.in/yaml.v3"
)

func (in *importer) importAdGuard(data []byte) error {
	doc, err := yamlDocument(data)
	if err != nil {
		return fmt.Errorf("AdGuardHome.yaml: %w", err)
	}
	r := &siteReader{importer: in, paths: make(map[*yaml.Node]string), used: make(map[*yaml.Node]bool)}
	r.index(doc, "AdGuardHome.yaml")
	r.siteFilters(nodeField(doc, "filters"), "")
	for _, entry := range r.entries(nodeField(doc, "whitelist_filters")) {
		l := model.BlocklistConfig{Allow: true}
		readField(r, entry.node, &l.Name, "name")
		readField(r, entry.node, &l.URL, "url")
		var enabled bool
		if readField(r, entry.node, &enabled, "enabled") {
			l.Disabled = !enabled
		}
		in.addFilter(l, r.paths[entry.node])
	}
	r.siteRules(nodeField(doc, "user_rules"), "")

	for _, entry := range r.entries(nodeField(doc, "users")) {
		var user model.UserConfig
		readField(r, entry.node, &user.Username, "name", "username")
		readField(r, entry.node, &user.PasswordHash, "password", "password_hash")
		hash := []byte(user.PasswordHash)
		_, err := bcrypt.Cost(hash)
		format := len(hash) == 60 && (bytes.HasPrefix(hash, []byte("$2a$")) ||
			bytes.HasPrefix(hash, []byte("$2b$")) || bytes.HasPrefix(hash, []byte("$2y$")))
		clear(hash)
		switch {
		case user.Username == "" || err != nil || !format:
			in.warn(r.paths[entry.node], "user skipped because a name and bcrypt hash are required")
		case slices.ContainsFunc(in.cfg.Auth.Users, func(u model.UserConfig) bool { return u.Username == user.Username }):
			in.warn(r.paths[entry.node], "duplicate user skipped")
		default:
			in.cfg.Auth.Users = append(in.cfg.Auth.Users, user)
		}
	}

	for _, section := range []*yaml.Node{nodeField(doc, "dns"), nodeField(doc, "filtering")} {
		var mode string
		if readField(r, section, &mode, "blocking_mode") {
			switch mode {
			case "default", "null_ip":
				in.cfg.Blocking.Mode = "zero-ip"
			case "nxdomain", "refused":
				in.cfg.Blocking.Mode = mode
			default:
				in.warn(r.paths[nodeField(section, "blocking_mode")], "blocking response mode has no equivalent")
			}
		}
		readField(r, section, &in.cfg.Blocking.TTL, "blocked_response_ttl")
		var enabled bool
		if readField(r, section, &enabled, "protection_enabled") {
			in.cfg.Blocking.Disabled = !enabled
		}
		in.adGuardRewrites(r, nodeField(section, "rewrites"))
	}

	d := nodeField(doc, "dns")
	var size int
	if readField(r, d, &size, "cache_size") {
		if size <= 0 {
			in.cfg.Cache.Disabled = true
		} else {
			// AdGuard budgets bytes, while blind-compass budgets entries.
			in.cfg.Cache.MaxEntries = max(1, size/512)
			in.warn(r.paths[nodeField(d, "cache_size")], "converted cache bytes to entries using 512 bytes per entry")
		}
	}
	var enabled, optimistic bool
	if readField(r, d, &enabled, "cache_enabled") {
		in.cfg.Cache.Disabled = !enabled
	}
	if readField(r, d, &optimistic, "cache_optimistic") {
		in.cfg.Cache.DisableOptimistic = !optimistic
	}
	readField(r, d, &in.cfg.Cache.MinTTL, "cache_ttl_min")
	readField(r, d, &in.cfg.Cache.MaxTTL, "cache_ttl_max")
	return nil
}

func (in *importer) addFilter(list model.BlocklistConfig, path string) {
	u, err := url.Parse(list.URL)
	if err != nil || u.User != nil || !(u.Scheme == "https" && u.Hostname() != "" ||
		u.Scheme == "file" && (u.Host == "" || u.Host == "localhost") && u.Path != "") {
		in.warn(path, "filter skipped because it needs an HTTPS or local file URL")
		return
	}
	if list.Name == "" {
		list.Name = u.Hostname()
		if list.Name == "" {
			list.Name = "file-filter"
		}
	}
	for _, old := range in.cfg.Blocklists {
		if old.Name == list.Name && old.URL == list.URL && old.Allow == list.Allow &&
			old.Disabled == list.Disabled && old.Format == list.Format && slices.Equal(old.Views, list.Views) {
			return
		}
	}
	for i, base := 2, list.Name; slices.ContainsFunc(in.cfg.Blocklists, func(l model.BlocklistConfig) bool { return l.Name == list.Name }); i++ {
		list.Name = fmt.Sprintf("%s-%d", base, i)
	}
	in.cfg.Blocklists = append(in.cfg.Blocklists, list)
}

func (in *importer) adGuardRewrites(r *siteReader, n *yaml.Node) {
	zones := make(map[string]*model.ZoneConfig)
	var order []string
	for _, entry := range r.entries(n) {
		var domain, answer string
		readField(r, entry.node, &domain, "domain", "name")
		readField(r, entry.node, &answer, "answer", "value")
		var enabled = true
		readField(r, entry.node, &enabled, "enabled")
		if !enabled {
			continue
		}
		name, owner := domain, "@"
		if suffix, wildcard := strings.CutPrefix(domain, "*."); wildcard {
			name, owner = suffix, "*"
		}
		if !usableName(name) || answer == "" || answer == "A" || answer == "AAAA" {
			in.warn(r.paths[entry.node], "rewrite skipped because it needs a domain and an IP or CNAME answer")
			continue
		}
		rec := model.RecordConfig{Name: owner, Type: "CNAME", Value: dns.Fqdn(answer)}
		if ip, err := netip.ParseAddr(answer); err == nil {
			rec.Type = "AAAA"
			if ip.Is4() {
				rec.Type = "A"
			}
			rec.Value = ip.String()
		} else if !usableName(answer) {
			in.warn(r.paths[entry.node], "rewrite answer is invalid")
			continue
		}
		name = normalizedName(name)
		z := zones[name]
		if z == nil {
			order = append(order, name)
			z = &model.ZoneConfig{Name: name, Policy: model.ZoneFallthrough}
			zones[name] = z
		}
		z.Records = addUniqueRecord(z.Records, rec)
	}
	for _, name := range order {
		in.addZone(*zones[name])
	}
}

func addUniqueRecord(dst []model.RecordConfig, record model.RecordConfig) []model.RecordConfig {
	for _, item := range dst {
		if item.Name == record.Name && item.Type == record.Type && item.Value == record.Value &&
			item.TTL == record.TTL && slices.Equal(item.Views, record.Views) {
			return dst
		}
	}
	return append(dst, record)
}
