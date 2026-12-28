package catalog_test

import (
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"blind-compass/internal/catalog"
	"blind-compass/internal/dns/filter"
	"blind-compass/internal/model"
)

var kebab = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

var formats = []string{"adblock", "hosts", "domains"}

func https(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil
}

// The engine refuses a download URL with a fragment; a homepage may have one.
func downloadable(raw string) bool { return https(raw) && !strings.Contains(raw, "#") }

func TestCatalogData(t *testing.T) {
	c := catalog.Get()
	var groups []string
	for _, g := range c.Groups {
		groups = append(groups, g.ID)
		if g.Name == "" {
			t.Errorf("group %q has no name", g.ID)
		}
	}
	if !slices.Equal(groups, []string{"general", "security", "regional", "other"}) {
		t.Errorf("groups: %v", groups)
	}
	if len(c.Lists) == 0 {
		t.Fatal("no lists")
	}
	ids, names := map[string]bool{}, map[string]bool{}
	for _, l := range c.Lists {
		if !kebab.MatchString(l.ID) || ids[l.ID] {
			t.Errorf("%q: ID is not unique kebab-case", l.ID)
		}
		if l.Name == "" || names[l.Name] {
			t.Errorf("%q: name %q is empty or repeated", l.ID, l.Name)
		}
		ids[l.ID], names[l.Name] = true, true
		if !slices.Contains(groups, l.Group) || !slices.Contains(formats, l.Format) {
			t.Errorf("%q: group %q, format %q", l.ID, l.Group, l.Format)
		}
		if !downloadable(l.URL) || !https(l.Homepage) {
			t.Errorf("%q: URLs must be https", l.ID)
		}
	}
}

func TestProtectionData(t *testing.T) {
	ids := map[string]bool{}
	dir := t.TempDir()
	var lists []model.BlocklistConfig
	lines := map[string]int{}
	for _, p := range catalog.Protections() {
		if !kebab.MatchString(p.ID) || ids[p.ID] || p.Name == "" || p.Description == "" {
			t.Errorf("%q: bad or repeated entry", p.ID)
		}
		ids[p.ID] = true
		switch p.Kind {
		case catalog.KindLists:
			if len(p.Sources) == 0 {
				t.Errorf("%q: no sources", p.ID)
			}
			for _, s := range p.Sources {
				if s.Name == "" || !downloadable(s.URL) || !slices.Contains(formats, s.Format) {
					t.Errorf("%q: bad source %+v", p.ID, s)
				}
			}
		case catalog.KindEmbedded:
			body, ok := catalog.Entries(p.ID)
			if !ok {
				t.Errorf("%q: embedded file %q is missing", p.ID, p.Embedded)
				continue
			}
			for line := range strings.Lines(body) {
				if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "!") {
					lines[p.ID]++
				}
			}
			if err := os.WriteFile(filepath.Join(dir, p.Embedded), []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
			lists = append(lists, model.BlocklistConfig{Name: p.ID, Format: "adblock", URL: "file://" + p.Embedded})
		case catalog.KindCheck:
			if p.Check != catalog.CheckLocalAddresses && p.Check != catalog.CheckIDNHomographs {
				t.Errorf("%q: unknown check %q", p.ID, p.Check)
			}
		default:
			t.Errorf("%q: unknown kind %q", p.ID, p.Kind)
		}
	}
	e := filter.New(filter.Options{BaseDir: dir})
	defer e.Close()
	if err := e.Configure(lists, nil, model.BlockingConfig{}, model.ProtectionsConfig{}); err != nil {
		t.Fatal(err)
	}
	for _, status := range e.Lists() {
		if status.Skipped != 0 || status.Rules != lines[status.Name] || status.Rules == 0 {
			t.Errorf("%q: %d rules and %d skipped of %d lines", status.Name, status.Rules, status.Skipped, lines[status.Name])
		}
	}
}
