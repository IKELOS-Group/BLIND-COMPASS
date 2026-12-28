package ikelos

import (
	"bytes"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"blind-compass/internal/model"
	"github.com/miekg/dns"
	"gopkg.in/yaml.v3"
)

const templateValue = "__BLIND_COMPASS_TEMPLATE__"

var jinja = regexp.MustCompile(`(?s)\{\{.*?\}\}`)

type yamlField struct {
	name string
	node *yaml.Node
}

func fields(n *yaml.Node) []yamlField {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	var out []yamlField
	for i := 0; i < len(n.Content); i += 2 {
		key := n.Content[i]
		name := key.Value
		if key.Kind != yaml.ScalarNode || strings.Contains(name, templateValue) {
			name = fmt.Sprintf("[key at line %d]", key.Line)
		}
		out = append(out, yamlField{name, n.Content[i+1]})
	}
	return out
}

func keyName(name string) string {
	return strings.ToLower(strings.ReplaceAll(name, "-", "_"))
}

func nodeField(n *yaml.Node, names ...string) *yaml.Node {
	for _, f := range fields(n) {
		for _, name := range names {
			if keyName(f.name) == name {
				return f.node
			}
		}
	}
	return nil
}

func yamlDocument(data []byte) (*yaml.Node, error) {
	var doc yaml.Node
	dec := yaml.NewDecoder(bytes.NewReader(jinja.ReplaceAllLiteral(data, []byte(templateValue))))
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("invalid YAML")
	}
	if len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("expected a YAML mapping")
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("expected one YAML document")
	}
	return doc.Content[0], nil
}

type siteReader struct {
	*importer
	root  *os.Root
	paths map[*yaml.Node]string
	used  map[*yaml.Node]bool
	refs  []siteReference
}

type siteReference struct {
	node *yaml.Node
	core bool
}

func (in *importer) importSite(root *os.Root, path string) error {
	data, err := readLocal(root, path)
	if err != nil {
		return fmt.Errorf("read site YAML: %w", err)
	}
	n, err := yamlDocument(data)
	if err != nil {
		return fmt.Errorf("site.yml: %w", err)
	}
	r := &siteReader{importer: in, root: root, paths: make(map[*yaml.Node]string), used: make(map[*yaml.Node]bool)}
	r.index(n, "site.yml")
	r.walk(n, "")
	in.addSiteNetworks()
	for _, ref := range r.refs {
		r.referencedFile(ref.node, ref.core)
	}
	r.report(n)
	return nil
}

func (r *siteReader) index(n *yaml.Node, path string) {
	r.paths[n] = path
	for _, f := range fields(n) {
		r.index(f.node, path+"."+f.name)
	}
	if n.Kind == yaml.SequenceNode {
		for i, child := range n.Content {
			r.index(child, fmt.Sprintf("%s[%d]", path, i))
		}
	}
}

func template(n *yaml.Node) bool {
	return n.Kind == yaml.AliasNode || n.Kind == yaml.ScalarNode && strings.Contains(n.Value, templateValue)
}

func (r *siteReader) report(n *yaml.Node) {
	for _, f := range fields(n) {
		if !r.used[f.node] && !template(f.node) {
			r.warn(r.paths[f.node], "unmapped key")
		}
		r.report(f.node)
	}
	if n.Kind == yaml.SequenceNode {
		for _, child := range n.Content {
			r.report(child)
		}
	}
	if template(n) {
		r.warn(r.paths[n], "template expression or YAML alias skipped")
	}
}

func (r *siteReader) walk(n *yaml.Node, scope string) {
	if n.Kind == yaml.SequenceNode {
		for _, child := range n.Content {
			r.walk(child, scope)
		}
		return
	}
	for _, f := range fields(n) {
		key := keyName(f.name)
		switch key {
		case "site", "dns", "network", "networks", "vars":
			if f.node.Kind == yaml.MappingNode {
				r.used[f.node] = true
				if key == "site" {
					readField(r, f.node, &r.cfg.Site.Name, "name")
				}
			}
			r.walk(f.node, scope)
		case "site_name":
			r.decode(f.node, &r.cfg.Site.Name)
		case "base_domain", "domain":
			r.decode(f.node, &r.cfg.Site.BaseDomain)
		case "lan", "tailnet", "tailscale":
			netName := key
			if key == "tailscale" {
				netName = "tailnet"
			}
			if f.node.Kind != yaml.MappingNode {
				r.networkValue(f.node, netName, false)
				continue
			}
			r.used[f.node] = true
			r.walk(f.node, netName)
		case "lan_ip", "lan_ipv4", "lan_ipv6", "lan_dns_ip", "lan_ips", "lan_address", "lan_addresses":
			r.networkValue(f.node, "lan", false)
		case "tailnet_ip", "tailnet_ipv4", "tailnet_ipv6", "tailnet_dns_ip", "tailnet_ips", "tailnet_addresses", "tailscale_ip", "tailscale_ips", "tailscale_ipv4", "tailscale_ipv6":
			r.networkValue(f.node, "tailnet", false)
		case "lan_cidr", "lan_cidrs", "lan_subnet", "lan_subnets":
			r.networkValue(f.node, "lan", true)
		case "tailnet_cidr", "tailnet_cidrs", "tailnet_subnet", "tailnet_subnets", "tailscale_cidr", "tailscale_cidrs":
			r.networkValue(f.node, "tailnet", true)
		case "ip", "ips", "ipv4", "ipv6", "address", "addresses", "dns_ip", "bind":
			if scope != "" {
				r.networkValue(f.node, scope, false)
			} else {
				r.walk(f.node, scope)
			}
		case "cidr", "cidrs", "client_cidrs", "subnet", "subnets", "allowed_cidrs":
			if scope != "" {
				r.networkValue(f.node, scope, true)
			} else {
				r.walk(f.node, scope)
			}
		case "views":
			r.siteViews(f.node)
		case "listeners":
			r.siteListeners(f.node)
		case "zones", "dns_zones", "bind_zones":
			r.siteZones(f.node, scope)
		case "blocklists", "filters", "filter_lists":
			r.siteFilters(f.node, scope)
		case "rules", "user_rules", "custom_rules":
			r.siteRules(f.node, scope)
		case "nxdomain", "nxdomain_zones", "blocked_zones":
			r.siteNXDomain(f.node, scope)
		case "vpn", "wireguard":
			r.siteVPN(f.node)
		case "mullvad":
			r.siteMullvad(f.node)
		case "zone_files":
			r.zoneFiles(f.node, scope)
		case "corefile", "corefile_path":
			r.refs = append(r.refs, siteReference{f.node, true})
		case "adguard_path", "adguard_config_path", "adguard_file":
			r.refs = append(r.refs, siteReference{f.node, false})
		default:
			r.walk(f.node, scope)
		}
	}
}

func (r *siteReader) decode(n *yaml.Node, dst any) bool {
	if n == nil {
		return false
	}
	r.used[n] = true
	if template(n) || n.Tag == "!!null" {
		return false
	}
	if err := n.Decode(dst); err != nil {
		r.warn(r.paths[n], "unsupported value shape")
		return false
	}
	return true
}

func readField[T any](r *siteReader, n *yaml.Node, dst *T, names ...string) bool {
	return r.decode(nodeField(n, names...), dst)
}

func (r *siteReader) strings(n *yaml.Node) []string {
	if n == nil {
		return nil
	}
	r.used[n] = true
	if n.Kind == yaml.SequenceNode {
		var values []string
		for _, item := range n.Content {
			var value string
			if r.decode(item, &value) {
				values = append(values, value)
			}
		}
		return values
	}
	var value string
	if r.decode(n, &value) {
		return []string{value}
	}
	return nil
}

func (r *siteReader) networkValue(n *yaml.Node, scope string, cidr bool) {
	net := r.networks[scope]
	if net == nil {
		return
	}
	for _, raw := range r.strings(n) {
		if p, err := netip.ParsePrefix(raw); err == nil {
			net.cidrs = addUnique(net.cidrs, p.Masked().String())
			continue
		}
		if ip, err := netip.ParseAddr(raw); err == nil {
			if cidr {
				net.cidrs = addUnique(net.cidrs, netip.PrefixFrom(ip, ip.BitLen()).String())
			} else {
				net.addresses = addUnique(net.addresses, ip.String())
			}
			continue
		}
		if addr, err := netip.ParseAddrPort(raw); err == nil && !cidr {
			net.addresses = addUnique(net.addresses, addr.String())
			continue
		}
		r.warn(r.paths[n], "network value is not an IP address or CIDR")
	}
}

func (r *siteReader) entries(n *yaml.Node) []yamlField {
	if n == nil || template(n) {
		return nil
	}
	r.used[n] = true
	switch n.Kind {
	case yaml.MappingNode:
		return fields(n)
	case yaml.SequenceNode:
		var out []yamlField
		for _, child := range n.Content {
			out = append(out, yamlField{node: child})
		}
		return out
	default:
		return []yamlField{{node: n}}
	}
}

func (r *siteReader) siteListeners(n *yaml.Node) {
	for _, entry := range r.entries(n) {
		l := model.ListenerConfig{Name: entry.name}
		child := entry.node
		r.used[child] = true
		if template(child) {
			continue
		}
		readField(r, child, &l.Name, "name")
		readField(r, child, &l.Protocol, "protocol")
		if child.Kind == yaml.ScalarNode {
			r.decode(child, &l.Address)
		} else {
			readField(r, child, &l.Address, "address", "bind")
		}
		if l.Protocol == "" {
			l.Protocol = model.ProtoDNS
		}
		if l.Name == "" || l.Address == "" {
			r.warn(r.paths[child], "listener has no name or address")
			continue
		}
		r.cfg.Listeners = append(r.cfg.Listeners, l)
	}
}

func (r *siteReader) siteViews(n *yaml.Node) {
	for _, entry := range r.entries(n) {
		v := model.ViewConfig{Name: entry.name}
		child := entry.node
		r.used[child] = true
		if template(child) {
			continue
		}
		readField(r, child, &v.Name, "name")
		v.Listeners = r.strings(nodeField(child, "listeners", "listener"))
		cidrs := nodeField(child, "client_cidrs", "cidrs", "cidr", "networks")
		if child.Kind == yaml.ScalarNode || child.Kind == yaml.SequenceNode {
			cidrs = child
		}
		for _, raw := range r.strings(cidrs) {
			if cidr, ok := hostCIDR(raw); ok {
				v.ClientCIDRs = append(v.ClientCIDRs, cidr)
			} else {
				r.warn(r.paths[cidrs], "invalid view CIDR")
			}
		}
		readField(r, child, &v.Action, "action")
		readField(r, child, &v.NoBlocking, "no_blocking")
		readField(r, child, &v.NoUpstream, "no_upstream")
		for _, f := range fields(child) {
			switch keyName(f.name) {
			case "zones", "dns_zones":
				r.siteZones(f.node, v.Name)
			case "nxdomain", "nxdomain_zones", "blocked_zones":
				r.siteNXDomain(f.node, v.Name)
			case "ip", "address", "bind", "ips":
				r.networkValue(f.node, v.Name, false)
			case "blocklists", "filters":
				r.siteFilters(f.node, v.Name)
			case "rules", "user_rules":
				r.siteRules(f.node, v.Name)
			}
		}
		if v.Name == "" {
			r.warn(r.paths[child], "view has no name")
		} else if r.view(v.Name) != nil {
			r.warn(r.paths[child], "duplicate view skipped")
		} else {
			r.cfg.Views = append(r.cfg.Views, v)
		}
	}
}

func (r *siteReader) zoneScope(child *yaml.Node, scope string) []string {
	views := r.strings(nodeField(child, "views", "view"))
	if len(views) == 0 && scope != "" {
		views = []string{scope}
	}
	return views
}

func (r *siteReader) siteZones(n *yaml.Node, scope string) {
	for _, entry := range r.entries(n) {
		child := entry.node
		r.used[child] = true
		if template(child) {
			continue
		}
		z := model.ZoneConfig{Name: entry.name}
		readField(r, child, &z.Name, "name", "zone", "domain", "origin")
		z.Views = r.zoneScope(child, scope)
		readField(r, child, &z.Policy, "policy")
		readField(r, child, &z.AutoPTR, "auto_ptr")
		readField(r, child, &z.Raw, "raw")
		var file string
		readField(r, child, &file, "file", "path", "zone_file")
		records := nodeField(child, "records", "rrs")
		switch child.Kind {
		case yaml.ScalarNode:
			var value string
			if r.decode(child, &value) {
				if z.Name == "" {
					z.Name = value
				} else {
					file = value
				}
			}
		case yaml.SequenceNode:
			records = child
		}
		if !usableName(z.Name) {
			r.warn(r.paths[child], "zone has no valid name")
			continue
		}
		z.Records = r.siteRecords(records)
		if records == nil {
			for _, candidate := range fields(child) {
				record := candidate.node
				_, ipErr := netip.ParseAddr(record.Value)
				if ipErr == nil || nodeField(record, "type", "rrtype", "value", "rdata", "a", "aaaa", "cname", "txt", "mx") != nil {
					z.Records = append(z.Records, r.record(record, candidate.name)...)
				}
			}
		}
		if file != "" {
			r.readZone(r.root, file, z.Name, z.Views, z.Policy, r.paths[child])
			if len(z.Records) == 0 && z.Raw == "" {
				continue
			}
		}
		r.addZone(z)
	}
}

func (r *siteReader) siteRecords(n *yaml.Node) []model.RecordConfig {
	var out []model.RecordConfig
	for _, item := range r.entries(n) {
		out = append(out, r.record(item.node, item.name)...)
	}
	return out
}

func (r *siteReader) record(n *yaml.Node, name string) []model.RecordConfig {
	r.used[n] = true
	if template(n) {
		return nil
	}
	if n.Kind == yaml.SequenceNode {
		var records []model.RecordConfig
		for _, item := range n.Content {
			records = append(records, r.record(item, name)...)
		}
		return records
	}
	rec := model.RecordConfig{Name: name}
	readField(r, n, &rec.Name, "name", "owner", "host")
	readField(r, n, &rec.Type, "type", "rrtype")
	readField(r, n, &rec.TTL, "ttl")
	rec.Views = r.zoneScope(n, "")
	var out []model.RecordConfig
	add := func(base model.RecordConfig, values []string) {
		for _, value := range values {
			c := base
			c.Value = value
			if c.Type == "" {
				if ip, err := netip.ParseAddr(value); err == nil {
					c.Type = "AAAA"
					if ip.Is4() {
						c.Type = "A"
					}
				} else if strings.Contains(value, ".") && usableName(value) {
					c.Type = "CNAME"
					c.Value = dns.Fqdn(value)
				}
			}
			if c.Name == "" || c.Type == "" {
				r.warn(r.paths[n], "record needs an owner and type")
				continue
			}
			out = append(out, c)
		}
	}
	if n.Kind == yaml.ScalarNode {
		add(rec, r.strings(n))
		return out
	}
	add(rec, r.strings(nodeField(n, "value", "values", "rdata", "ip", "address", "target")))
	for _, f := range fields(n) {
		if rrtype, ok := dns.StringToType[strings.ToUpper(f.name)]; ok && dns.TypeToRR[rrtype] != nil {
			typed := rec
			typed.Type = strings.ToUpper(f.name)
			add(typed, r.strings(f.node))
		}
	}
	if len(out) == 0 {
		r.warn(r.paths[n], "record has no usable data")
	}
	return out
}

func (r *siteReader) siteNXDomain(n *yaml.Node, scope string) {
	for _, entry := range r.entries(n) {
		child := entry.node
		r.used[child] = true
		if template(child) {
			continue
		}
		name := entry.name
		if child.Kind == yaml.SequenceNode && (r.networks[keyName(name)] != nil || r.view(name) != nil) {
			r.siteNXDomain(child, name)
			continue
		}
		if name == "" && child.Kind == yaml.ScalarNode {
			r.decode(child, &name)
		}
		readField(r, child, &name, "name", "zone", "domain")
		views := r.zoneScope(child, scope)
		if entry.name != "" && child.Kind == yaml.SequenceNode {
			views = r.strings(child)
		}
		if strings.HasPrefix(name, "*.") {
			name = strings.TrimPrefix(name, "*.")
			r.warn(r.paths[child], "wildcard NXDOMAIN is represented as a subtree including its apex")
		}
		if usableName(name) {
			r.addZone(model.ZoneConfig{Name: name, Policy: model.ZoneNXDomain, Views: views})
		} else {
			r.warn(r.paths[child], "NXDOMAIN zone has no valid name")
		}
	}
}

func (r *siteReader) siteFilters(n *yaml.Node, scope string) {
	for _, entry := range r.entries(n) {
		child := entry.node
		r.used[child] = true
		if template(child) {
			continue
		}
		l := model.BlocklistConfig{Name: entry.name}
		readField(r, child, &l.Name, "name")
		readField(r, child, &l.URL, "url")
		readField(r, child, &l.Format, "format")
		readField(r, child, &l.Allow, "allow")
		readField(r, child, &l.Disabled, "disabled")
		var enabled bool
		if readField(r, child, &enabled, "enabled") {
			l.Disabled = !enabled
		}
		if child.Kind == yaml.ScalarNode {
			r.decode(child, &l.URL)
		}
		l.Views = r.zoneScope(child, scope)
		r.addFilter(l, r.paths[child])
	}
}

func (r *siteReader) siteRules(n *yaml.Node, scope string) {
	for _, entry := range r.entries(n) {
		child := entry.node
		r.used[child] = true
		if template(child) {
			continue
		}
		var rule model.RuleConfig
		rule.Views = r.zoneScope(child, scope)
		readField(r, child, &rule.Comment, "comment")
		if child.Kind == yaml.ScalarNode {
			r.decode(child, &rule.Rule)
		} else {
			readField(r, child, &rule.Rule, "rule", "value")
		}
		if strings.TrimSpace(rule.Rule) != "" {
			r.cfg.Rules = append(r.cfg.Rules, rule)
		} else {
			r.warn(r.paths[child], "rule has no text")
		}
	}
}

func (r *siteReader) siteVPN(n *yaml.Node) {
	r.used[n] = true
	v := &r.cfg.VPN
	readField(r, n, &v.Mode, "mode", "egress_mode")
	readField(r, n, &v.MinInterval, "min_interval", "rotate_min")
	readField(r, n, &v.MaxInterval, "max_interval", "rotate_max")
	readField(r, n, &v.DrainGrace, "drain_grace")
	readField(r, n, &v.ScatterTunnels, "scatter_tunnels")
	if mode := nodeField(n, "mullvad"); mode != nil {
		r.siteMullvad(mode)
	}
	for _, item := range r.entries(nodeField(n, "profiles", "wireguard_profiles")) {
		p := model.WireGuardProfile{Name: item.name}
		child := item.node
		r.used[child] = true
		if template(child) {
			continue
		}
		readField(r, child, &p.Name, "name")
		readField(r, child, &p.Operator, "operator", "provider")
		readField(r, child, &p.Jurisdiction, "jurisdiction")
		readField(r, child, &p.PrivateKey, "private_key")
		readField(r, child, &p.PresharedKey, "preshared_key", "psk")
		readField(r, child, &p.PublicKey, "public_key", "peer_public_key")
		readField(r, child, &p.Endpoint, "endpoint")
		p.Addresses = r.strings(nodeField(child, "addresses", "address"))
		p.AllowedIPs = r.strings(nodeField(child, "allowed_ips"))
		readField(r, child, &p.MTU, "mtu")
		readField(r, child, &p.PersistentKeepalive, "persistent_keepalive")
		readField(r, child, &p.Disabled, "disabled")
		if p.Name == "" || p.Operator == "" || p.PrivateKey == "" || p.PublicKey == "" || p.Endpoint == "" || len(p.Addresses) == 0 {
			r.warn(r.paths[child], "incomplete WireGuard profile skipped")
			continue
		}
		v.Profiles = append(v.Profiles, p)
	}
}

func (r *siteReader) siteMullvad(n *yaml.Node) {
	r.used[n] = true
	if template(n) {
		return
	}
	m := &model.MullvadConfig{}
	readField(r, n, &m.PrivateKey, "private_key")
	m.Addresses = r.strings(nodeField(n, "addresses", "address"))
	m.Countries = r.strings(nodeField(n, "countries", "country"))
	m.Cities = r.strings(nodeField(n, "cities", "city"))
	readField(r, n, &m.OwnedOnly, "owned_only")
	readField(r, n, &m.MaxDistanceKM, "max_distance_km")
	readField(r, n, &m.Latitude, "latitude")
	readField(r, n, &m.Longitude, "longitude")
	readField(r, n, &m.Port, "port")
	readField(r, n, &m.Disabled, "disabled")
	var enabled bool
	if readField(r, n, &enabled, "enabled") || n.Kind == yaml.ScalarNode && r.decode(n, &enabled) {
		m.Disabled = !enabled
	}
	if !m.Disabled && (m.PrivateKey == "" || len(m.Addresses) == 0) {
		r.warn(r.paths[n], "Mullvad profile disabled because credentials or addresses are missing")
		m.Disabled = true
	}
	r.cfg.VPN.Mullvad = m
}

func (r *siteReader) zoneFiles(n *yaml.Node, scope string) {
	for _, item := range r.entries(n) {
		var path string
		if !r.decode(item.node, &path) {
			continue
		}
		var views []string
		if scope != "" {
			views = []string{scope}
		}
		r.readZone(r.root, path, item.name, views, model.ZoneAuthoritative, r.paths[item.node])
	}
}

func (r *siteReader) referencedFile(n *yaml.Node, core bool) {
	var path string
	if !r.decode(n, &path) {
		return
	}
	data, err := readLocal(r.root, path)
	if err != nil {
		r.warn(r.paths[n], "referenced file could not be read inside the site directory")
		return
	}
	if core {
		root := r.root
		if parent := filepath.Dir(path); parent != "." {
			root, err = r.root.OpenRoot(parent)
			if err != nil {
				r.warn(r.paths[n], "referenced Corefile directory could not be opened")
				return
			}
			defer root.Close()
		}
		err = r.importCore(data, root, nil)
	} else {
		err = r.importAdGuard(data)
	}
	if err != nil {
		r.warn(r.paths[n], "referenced file could not be converted")
	}
}

func linePath(source string, line int) string {
	return source + ":" + strconv.Itoa(line)
}
