package ikelos

import (
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"blind-compass/internal/model"
	"blind-compass/internal/store"
	"blind-compass/internal/vault"
	"github.com/miekg/dns"
)

func TestImportSyntheticSplitHorizon(t *testing.T) {
	fixture := filepath.Join("..", "..", "testdata", "ikelos")
	cfg, warnings, err := Import(Options{
		SitePath:     filepath.Join(fixture, "site.yml"),
		ZoneDir:      filepath.Join(fixture, "zones"),
		CorefilePath: filepath.Join(fixture, "Corefile"),
		AdGuardPath:  filepath.Join(fixture, "AdGuardHome.yaml"),
	})
	if err != nil {
		t.Fatal(err, warnings)
	}
	if cfg.Site.Name != "home-dns-01" || cfg.Site.BaseDomain != "example.test" {
		t.Fatal("site identity missing")
	}
	if len(cfg.Listeners) != 2 {
		t.Fatal("expected two DNS listeners", cfg.Listeners)
	}
	for _, expected := range []struct {
		name string
		addr string
		cidr string
	}{{"lan", "10.110.20.10:53", "10.110.20.0/24"}, {"tailnet", "100.92.168.97:53", "100.64.0.0/10"}} {
		if !slices.ContainsFunc(cfg.Listeners, func(l model.ListenerConfig) bool { return l.Name == expected.name && l.Address == expected.addr }) {
			t.Fatal("missing DNS listener", expected.name)
		}
		if !slices.ContainsFunc(cfg.Views, func(v model.ViewConfig) bool {
			return v.Name == expected.name && slices.Equal(v.Listeners, []string{expected.name}) && slices.Equal(v.ClientCIDRs, []string{expected.cidr})
		}) {
			t.Fatal("missing split-horizon scope", expected.name, cfg.Views)
		}
	}
	checkA(t, zoneFor(t, cfg, "int.example.test.", "lan"), "id.int.example.test.", "10.110.20.20")
	checkA(t, zoneFor(t, cfg, "int.example.test.", "tailnet"), "id.int.example.test.", "100.118.66.14")
	checkA(t, zoneFor(t, cfg, "lan.example.test.", "lan"), "dns01.lan.example.test.", "10.110.20.10")
	checkA(t, zoneFor(t, cfg, "sample.test.", "lan"), "home.sample.test.", "10.110.20.30")
	for _, name := range []string{"lan.example.test.", "home.sample.test."} {
		if zoneFor(t, cfg, name, "tailnet").Policy != model.ZoneNXDomain {
			t.Fatal("tailnet did not block", name)
		}
	}

	router := zoneFor(t, cfg, "router.lan.example.test.", "lan")
	if router.Policy != model.ZoneFallthrough || router.AutoPTR || len(router.Records) != 1 || router.Records[0].TTL != 90 {
		t.Fatal("hosts directives were not mapped", router)
	}
	siteZone := zoneFor(t, cfg, "dev.example.test.", "lan")
	if len(siteZone.Records) != 4 || siteZone.Records[0].Name != "gateway" || siteZone.Records[1].Type != "A" {
		t.Fatal("map-form site records were not imported", siteZone)
	}
	if len(cfg.Blocklists) != 2 || cfg.Blocklists[0].Disabled || !cfg.Blocklists[1].Disabled ||
		len(cfg.Rules) != 2 || cfg.Blocking.Mode != "nxdomain" || cfg.Blocking.TTL != 30 ||
		cfg.Cache.MaxEntries != 128 || cfg.Cache.MinTTL != 30 || cfg.Cache.MaxTTL != 600 || !cfg.Cache.DisableOptimistic {
		t.Fatal("AdGuard settings were not imported")
	}
	rewrite := zoneFor(t, cfg, "rewrite.example.org.", "tailnet")
	if len(rewrite.Records) != 2 || rewrite.Records[0].Type != "A" || rewrite.Records[0].Value != "10.110.20.40" ||
		rewrite.Records[1].Name != "*" || rewrite.Records[1].Type != "CNAME" {
		t.Fatal("AdGuard rewrites were not imported", rewrite)
	}
	if len(cfg.Auth.Users) != 1 || cfg.Auth.Users[0].Username != "synthetic-admin" ||
		!cfg.Auth.Users[0].PasswordHash.IsPlaintext() {
		t.Fatal("missing bcrypt import")
	}
	if cfg.VPN.Mullvad == nil || !cfg.VPN.Mullvad.Disabled || !slices.Equal(cfg.VPN.Mullvad.Countries, []string{"us"}) {
		t.Fatal("Mullvad settings were not imported")
	}
	warn := strings.Join(warnings, "\n")
	for _, path := range []string{
		"site.yml.inventory", "site.yml.inventory.dns.unpublished_setting",
		"site.yml.inventory.custom", "site.yml.inventory.custom.cluster_token",
		"site.yml.inventory.address_from_ansible",
	} {
		if !strings.Contains(warn, path+":") {
			t.Errorf("missing warning for %s, got %s", path, warn)
		}
	}
	for _, value := range []string{"never-copy-this-value-to-warnings", "templated_ip", string(cfg.Auth.Users[0].PasswordHash)} {
		if strings.Contains(warn, value) {
			t.Fatal("warning disclosed a source value")
		}
	}

	v, err := vault.NewFromKey(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	s, err := store.Open(filepath.Join(t.TempDir(), "import.db"), v)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	result, err := s.Apply(t.Context(), cfg, model.ApplyOptions{})
	if err != nil || !result.Changed {
		t.Fatal("store rejected imported configuration", err)
	}
	snapshot, rev, err := s.Load(t.Context())
	if err != nil || !snapshot.Auth.Users[0].PasswordHash.IsSealed() {
		t.Fatal("imported password hash was not sealed", err)
	}
	data, err := store.ExportYAML(snapshot, store.Sealed)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := store.ParseYAML(data)
	if err != nil {
		t.Fatal(err)
	}
	result, err = s.Apply(t.Context(), parsed, model.ApplyOptions{})
	if err != nil || result.Changed || result.Revision != rev {
		t.Fatal("export of imported config did not round trip", result, err)
	}
}

func zoneFor(t *testing.T, cfg *model.Config, name, view string) model.ZoneConfig {
	t.Helper()
	for _, z := range cfg.Zones {
		if dns.Fqdn(z.Name) == name && (len(z.Views) == 0 || slices.Contains(z.Views, view)) {
			return z
		}
	}
	t.Fatalf("missing zone %s in %s", name, view)
	return model.ZoneConfig{}
}

func checkA(t *testing.T, z model.ZoneConfig, owner, address string) {
	t.Helper()
	p := dns.NewZoneParser(strings.NewReader(z.Raw), dns.Fqdn(z.Name), "")
	for rr, ok := p.Next(); ok; rr, ok = p.Next() {
		if a, ok := rr.(*dns.A); ok && a.Hdr.Name == owner && a.A.String() == address {
			return
		}
	}
	t.Fatalf("missing A %s in %s", owner, z.Name)
}

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestSiteReferencesStayInsideSiteAndUnknownPathsAreReported(t *testing.T) {
	dir, outside := t.TempDir(), t.TempDir()
	writeFile(t, filepath.Join(outside, "db.outside.test"), "$ORIGIN outside.test.\n@ 300 IN A 192.0.2.1\n")
	if err := os.Symlink(filepath.Join(outside, "db.outside.test"), filepath.Join(dir, "escape")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "data"), 0700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(dir, "data", "db.local.test"), "$ORIGIN local.test.\n@ 300 IN A 192.0.2.3\n")
	writeFile(t, filepath.Join(dir, "data", "Corefile"), `. {
    bind 127.0.0.2
    hosts {
        192.0.2.4 inside.test
        fallthrough
    }
}
`)
	site := filepath.Join(dir, "site.yml")
	writeFile(t, site, `wrapper:
  base-domain: example.test
  corefile: data/Corefile
  zones:
    - name: local.test
      file: data/db.local.test
      records:
        - name: lan
          type: AAAA
          value: 2001:db8::2
          vendor_extra: never-print-this
    - name: outside.test
      file: escape
    - name: traversal.test
      file: ../db.outside.test
    - name: invalid.test
      records:
        - name: lan
          type: A
          value: "{{ private_tpl }}"
  vendor:
    private_key: never-print-this
    nested_list:
      - option: never-print-this
`)
	cfg, warnings, err := Import(Options{SitePath: site})
	if err != nil {
		t.Fatal(err, warnings)
	}
	checkA(t, zoneFor(t, cfg, "local.test.", "core-1"), "local.test.", "192.0.2.3")
	if !slices.ContainsFunc(cfg.Zones, func(z model.ZoneConfig) bool { return z.Name == "inside.test." }) {
		t.Fatal("relative Corefile reference was ignored")
	}
	if slices.ContainsFunc(cfg.Zones, func(z model.ZoneConfig) bool {
		return z.Name == "outside.test." || z.Name == "traversal.test."
	}) {
		t.Fatal("import escaped the site root")
	}
	warn := strings.Join(warnings, "\n")
	for _, path := range []string{
		"site.yml.wrapper.zones[0].records[0].vendor_extra", "site.yml.wrapper.zones[1]",
		"site.yml.wrapper.zones[2]", "site.yml.wrapper.zones[3].records[0].value",
		"site.yml.wrapper.vendor.private_key", "site.yml.wrapper.vendor.nested_list[0].option",
	} {
		if !strings.Contains(warn, path+":") {
			t.Errorf("missing warning at %s", path)
		}
	}
	if strings.Contains(warn, "never-print-this") || strings.Contains(warn, "private_tpl") {
		t.Fatal("warnings leaked input values")
	}
}

func TestCoreViewACLTemplateAndHostsFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "Corefile")
	writeFile(t, filepath.Join(dir, "hosts"), "192.0.2.1 hosted.example.org alias.example.org\n")
	writeFile(t, path, `.:5300 {
    bind ::1
    view split {
        expr "incidr(client_ip(), '192.0.2.0/24') || incidr(client_ip(), '2001:db8::/32')"
    }
    acl {
        drop net 192.0.2.128/25
        allow net 192.0.2.0/24 2001:db8::/32
        block
    }
    hosts hosts {
        ttl 25
        fallthrough
    }
    template IN ANY . {
        match "^.*\.blocked\.example\.org\.$"
        rcode NXDOMAIN
        fallthrough
    }
    template IN A . {
        rcode NXDOMAIN
    }
}
`)
	cfg, warnings, err := Import(Options{CorefilePath: path})
	if err != nil {
		t.Fatal(err, warnings)
	}
	if len(cfg.Listeners) != 1 || cfg.Listeners[0].Address != "[::1]:5300" {
		t.Fatal("IPv6 bind or port lost", cfg.Listeners)
	}
	firstAction := func(client string) string {
		ip := netip.MustParseAddr(client)
		for _, v := range cfg.Views {
			for _, cidr := range v.ClientCIDRs {
				if netip.MustParsePrefix(cidr).Contains(ip) {
					return v.Action
				}
			}
		}
		return model.ViewRefuse
	}
	if firstAction("192.0.2.129") != model.ViewDrop || firstAction("192.0.2.11") != model.ViewAllow ||
		firstAction("2001:db8::3") != model.ViewAllow || firstAction("203.0.113.1") != model.ViewRefuse {
		t.Fatal("ACL did not preserve first-match rules", cfg.Views)
	}
	for _, host := range []string{"hosted.example.org.", "alias.example.org."} {
		z := zoneFor(t, cfg, host, "split")
		if !z.AutoPTR || len(z.Records) != 1 || z.Records[0].Value != "192.0.2.1" || z.Records[0].TTL != 25 {
			t.Fatal("hosts file was not imported", z)
		}
	}
	if z := zoneFor(t, cfg, "blocked.example.org.", "split"); z.Policy != model.ZoneNXDomain {
		t.Fatal("NXDOMAIN template suffix was not imported", z)
	}
	if !strings.Contains(strings.Join(warnings, "\n"), "template class or type") {
		t.Fatal("unsupported type-specific template was silently ignored")
	}
}

func TestUnsupportedCoreViewDoesNotPublishScopedZoneGlobally(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "Corefile")
	writeFile(t, filepath.Join(dir, "db.internal.test"), "$ORIGIN internal.test.\n@ 300 IN A 192.0.2.5\n")
	if err := os.Symlink("db.internal.test", filepath.Join(dir, "scoped")); err != nil {
		t.Fatal(err)
	}
	writeFile(t, path, `internal.test {
    view unsupported {
        expr type() == 'A'
    }
    file scoped
}
`)
	cfg, warnings, err := Import(Options{CorefilePath: path, ZoneDir: dir})
	if err != nil {
		t.Fatal(err, warnings)
	}
	if len(cfg.Zones) != 0 {
		t.Fatal("discovery published a zone from a skipped CoreDNS view")
	}
	if !strings.Contains(strings.Join(warnings, "\n"), "view expression cannot be represented") {
		t.Fatal("missing unsupported view warning")
	}
}
