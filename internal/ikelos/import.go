// Package ikelos imports local DNS configuration into blind-compass.
package ikelos

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"blind-compass/internal/model"
	"blind-compass/internal/store"
	"github.com/miekg/dns"
	"golang.org/x/sys/unix"
)

type Options struct {
	SitePath     string
	ZoneDir      string
	CorefilePath string
	AdGuardPath  string
}

type importer struct {
	cfg      *model.Config
	warnings []string
	zones    []model.ZoneConfig
	consumed map[string]bool
	networks map[string]*network
}

type network struct {
	addresses []string
	cidrs     []string
}

func Import(opts Options) (*model.Config, []string, error) {
	if opts == (Options{}) {
		return nil, nil, errors.New("at least one import source is required")
	}
	in := &importer{
		cfg: store.DefaultConfig(), consumed: make(map[string]bool),
		networks: map[string]*network{"lan": {}, "tailnet": {}},
	}
	in.cfg.Listeners, in.cfg.Views = nil, nil
	var siteRoot *os.Root
	if opts.SitePath != "" {
		var err error
		siteRoot, err = os.OpenRoot(filepath.Dir(opts.SitePath))
		if err != nil {
			return nil, nil, fmt.Errorf("open site directory: %w", err)
		}
		defer siteRoot.Close()
		if err := in.importSite(siteRoot, filepath.Base(opts.SitePath)); err != nil {
			return nil, in.warnings, err
		}
	}
	if opts.CorefilePath != "" {
		if err := in.readCorefile(opts.CorefilePath, opts.ZoneDir); err != nil {
			return nil, in.warnings, err
		}
	}
	if opts.AdGuardPath != "" {
		data, err := os.ReadFile(opts.AdGuardPath)
		if err != nil {
			return nil, in.warnings, fmt.Errorf("read AdGuardHome YAML: %w", err)
		}
		if err := in.importAdGuard(data); err != nil {
			return nil, in.warnings, err
		}
	}

	if siteRoot != nil {
		in.discoverZones(siteRoot, false)
	}
	if opts.ZoneDir != "" {
		root, err := os.OpenRoot(opts.ZoneDir)
		if err != nil {
			return nil, in.warnings, fmt.Errorf("open zone directory: %w", err)
		}
		in.discoverZones(root, true)
		root.Close()
	}
	d := store.DefaultConfig()
	if len(in.cfg.Listeners) == 0 {
		in.cfg.Listeners = d.Listeners
	}
	if len(in.cfg.Views) == 0 {
		in.cfg.Views = d.Views
	}
	in.finishZones()
	if err := store.Validate(in.cfg); err != nil {
		return nil, in.warnings, fmt.Errorf("validate imported configuration: %w", err)
	}
	return in.cfg, in.warnings, nil
}

func (in *importer) warn(path, message string) {
	in.warnings = append(in.warnings, path+": "+message)
}

func addUnique[T comparable](dst []T, values ...T) []T {
	for _, v := range values {
		if !slices.Contains(dst, v) {
			dst = append(dst, v)
		}
	}
	return dst
}

func normalizedName(name string) string {
	return strings.ToLower(dns.Fqdn(strings.TrimSpace(name)))
}

func usableName(name string) bool {
	_, ok := dns.IsDomainName(name)
	return ok && name != "" && !strings.ContainsAny(name, " \t\r\n")
}

func hostCIDR(value string) (string, bool) {
	if p, err := netip.ParsePrefix(value); err == nil {
		return p.Masked().String(), true
	}
	if ip, err := netip.ParseAddr(value); err == nil && ip.Zone() == "" {
		return netip.PrefixFrom(ip, ip.BitLen()).String(), true
	}
	return "", false
}

func (in *importer) bind(name string, address netip.AddrPort) string {
	for _, l := range in.cfg.Listeners {
		if l.Protocol == model.ProtoDNS && l.Address == address.String() {
			return l.Name
		}
	}
	for i, base := 2, name; slices.ContainsFunc(in.cfg.Listeners, func(l model.ListenerConfig) bool { return l.Name == name }); i++ {
		name = base + "-" + strconv.Itoa(i)
	}
	in.cfg.Listeners = append(in.cfg.Listeners, model.ListenerConfig{Name: name, Protocol: model.ProtoDNS, Address: address.String()})
	return name
}

func (in *importer) view(name string) *model.ViewConfig {
	for i := range in.cfg.Views {
		if in.cfg.Views[i].Name == name {
			return &in.cfg.Views[i]
		}
	}
	return nil
}

func (in *importer) addSiteNetworks() {
	for _, name := range []string{"lan", "tailnet"} {
		n := in.networks[name]
		if len(n.addresses) == 0 && len(n.cidrs) == 0 {
			continue
		}
		var listeners []string
		for _, raw := range n.addresses {
			address, err := netip.ParseAddrPort(raw)
			if err != nil {
				ip, _ := netip.ParseAddr(raw)
				address = netip.AddrPortFrom(ip, 53)
			}
			listeners = append(listeners, in.bind(name, address))
		}
		v := in.view(name)
		if v == nil {
			in.cfg.Views = append(in.cfg.Views, model.ViewConfig{Name: name})
			v = &in.cfg.Views[len(in.cfg.Views)-1]
		}
		v.Listeners = addUnique(v.Listeners, listeners...)
		v.ClientCIDRs = addUnique(v.ClientCIDRs, n.cidrs...)
	}
}

func (in *importer) addZone(z model.ZoneConfig) {
	z.Name = normalizedName(z.Name)
	in.zones = append(in.zones, z)
}

// A global zone acts as a baseline for concrete view overrides. Split it into
// disjoint view rows only when the same zone also has scoped data.
func (in *importer) finishZones() {
	groups := make(map[string][]model.ZoneConfig)
	var order []string
	for _, z := range in.zones {
		if _, ok := groups[z.Name]; !ok {
			order = append(order, z.Name)
		}
		groups[z.Name] = append(groups[z.Name], z)
	}
	for _, name := range order {
		group := groups[name]
		if !slices.ContainsFunc(group, func(z model.ZoneConfig) bool { return len(z.Views) != 0 }) {
			in.cfg.Zones = append(in.cfg.Zones, in.mergeZones(name, "", group))
			continue
		}
		for _, view := range in.cfg.Views {
			var matching []model.ZoneConfig
			for _, z := range group {
				if slices.Contains(z.Views, view.Name) {
					matching = append(matching, z)
				}
			}
			for _, z := range group {
				if len(z.Views) == 0 {
					matching = append(matching, z)
				}
			}
			if len(matching) > 0 {
				in.cfg.Zones = append(in.cfg.Zones, in.mergeZones(name, view.Name, matching))
			}
		}
		for _, z := range group {
			for _, view := range z.Views {
				if in.view(view) == nil {
					in.warn("zones["+name+"].views", "unknown view skipped")
				}
			}
		}
	}
}

func (in *importer) mergeZones(name, view string, zones []model.ZoneConfig) model.ZoneConfig {
	result := model.ZoneConfig{Name: name, Policy: zones[0].Policy}
	if view != "" {
		result.Views = []string{view}
	}
	if result.Policy == model.ZoneNXDomain {
		return result
	}
	for _, z := range zones {
		if z.Policy == model.ZoneNXDomain {
			continue
		}
		if result.Raw == "" {
			result.Raw = z.Raw
		} else if z.Raw != "" && result.Raw != z.Raw {
			in.warn("zones["+name+"].raw", "overlapping BIND sources, using the first")
		}
		result.AutoPTR = result.AutoPTR || z.AutoPTR
		type rrset struct{ name, rrtype, views string }
		key := func(r model.RecordConfig) rrset {
			owner := r.Name
			if owner == "@" {
				owner = name
			} else if !dns.IsFqdn(owner) && name != "." {
				owner = dns.Fqdn(owner) + name
			}
			return rrset{normalizedName(owner), strings.ToUpper(r.Type), strings.Join(r.Views, "\x00")}
		}
		prior := make(map[rrset]bool)
		for _, r := range result.Records {
			prior[key(r)] = true
		}
		for _, r := range z.Records {
			if !prior[key(r)] {
				result.Records = append(result.Records, r)
			}
		}
	}
	return result
}

// readLocal limits implicit input references to their declared root, including
// when a relative path traverses a symbolic link.
func readLocal(root *os.Root, name string) ([]byte, error) {
	if !filepath.IsLocal(name) {
		return nil, errors.New("path is outside the source directory")
	}
	f, err := root.OpenFile(name, os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("source must be a regular file")
	}
	return io.ReadAll(f)
}

func (in *importer) discoverZones(root *os.Root, recursive bool) {
	err := fs.WalkDir(root.FS(), ".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			in.warn("zone files", "could not scan a directory entry")
			return nil
		}
		if entry.IsDir() && path != "." && !recursive {
			return fs.SkipDir
		}
		if entry.IsDir() || !strings.HasPrefix(entry.Name(), "db.") {
			return nil
		}
		if in.consumed[zoneFileKey(root, path)] {
			return nil
		}
		in.readZone(root, path, "", nil, model.ZoneAuthoritative, "BIND "+filepath.ToSlash(path))
		return nil
	})
	if err != nil {
		in.warn("zone files", "could not scan the source directory")
	}
}

func zoneFileKey(root *os.Root, path string) string {
	absolute, err := filepath.Abs(filepath.Join(root.Name(), path))
	if err != nil {
		return filepath.Join(root.Name(), path)
	}
	if real, err := filepath.EvalSymlinks(absolute); err == nil {
		return real
	}
	return absolute
}

func (in *importer) readZone(root *os.Root, path, origin string, views []string, policy model.ZonePolicy, source string) bool {
	if filepath.IsLocal(path) {
		in.consumed[zoneFileKey(root, path)] = true
	}
	data, err := readLocal(root, path)
	if err != nil {
		in.warn(source, "zone file could not be read inside the source directory")
		return false
	}
	if origin == "" {
		origin = zoneOrigin(data, filepath.Base(path))
	}
	if !usableName(origin) {
		in.warn(source, "could not determine zone origin")
		return false
	}

	p := dns.NewZoneParser(strings.NewReader(string(data)), normalizedName(origin), "")
	p.SetDefaultTTL(300)
	for rr, ok := p.Next(); ok; rr, ok = p.Next() {
		if !dns.IsSubDomain(normalizedName(origin), rr.Header().Name) {
			in.warn(source, "zone contains a record outside its origin")
			return false
		}
	}
	if p.Err() != nil {
		in.warn(source, "invalid BIND zone or unsupported include")
		return false
	}
	in.addZone(model.ZoneConfig{Name: origin, Raw: string(data), Views: views, Policy: policy})
	return true
}

func zoneOrigin(data []byte, filename string) string {
	for line := range strings.SplitSeq(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 2 && strings.EqualFold(fields[0], "$ORIGIN") {
			return fields[1]
		}
	}
	if name, ok := strings.CutPrefix(filename, "db."); ok {
		return name
	}
	p := dns.NewZoneParser(strings.NewReader(string(data)), ".", "")
	p.SetDefaultTTL(300)
	for rr, ok := p.Next(); ok; rr, ok = p.Next() {
		if soa, ok := rr.(*dns.SOA); ok {
			return soa.Hdr.Name
		}
	}
	return ""
}
