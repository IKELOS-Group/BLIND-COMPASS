package store

import (
	"reflect"
	"slices"
	"strings"
	"testing"

	"blind-compass/internal/catalog"
	"blind-compass/internal/model"
)

func catalogEntry(t *testing.T) catalog.List {
	t.Helper()
	lists := catalog.Get().Lists
	if len(lists) == 0 {
		t.Fatal("empty Catalog")
	}
	return lists[0]
}

func TestCatalogSubscriptionsAndProtections(t *testing.T) {
	s, v, path := testStore(t)
	entry := catalogEntry(t)
	c := testConfig()
	c.Blocklists = []model.BlocklistConfig{
		{Catalog: entry.ID, Disabled: true},
		{Name: "old", Catalog: "removed-entry", URL: "https://example.com/old", Format: "domains"},
	}
	c.Protections.Enabled = []string{"tunneling", "from-a-newer-peer"}
	if _, err := s.Apply(t.Context(), c, model.ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	got, rev, err := s.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	want := model.BlocklistConfig{Name: entry.Name, URL: entry.URL, Format: entry.Format, Allow: entry.Allow, Catalog: entry.ID, Disabled: true}
	if !reflect.DeepEqual(got.Blocklists[0], want) || got.Blocklists[1].URL != "https://example.com/old" ||
		got.Blocklists[1].Catalog != "removed-entry" || !slices.Equal(got.Protections.Enabled, c.Protections.Enabled) {
		t.Fatalf("stored: %+v %+v", got.Blocklists, got.Protections)
	}

	data, err := ExportYAML(got, Sealed)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseYAML(data)
	if err != nil {
		t.Fatal(err)
	}
	if res, err := s.Apply(t.Context(), parsed, model.ApplyOptions{}); err != nil || res.Changed {
		t.Fatalf("round trip: %+v %v", res, err)
	}

	duplicate := got.Clone()
	duplicate.Blocklists = append(slices.Clone(got.Blocklists), model.BlocklistConfig{Name: "again", Catalog: entry.ID})
	if _, err := s.Apply(t.Context(), duplicate, model.ApplyOptions{}); err == nil || !strings.Contains(err.Error(), "catalog") {
		t.Fatalf("duplicate Catalog entry: %v", err)
	}

	// A release that changes an entry reaches the stored snapshot at startup.
	if _, err := s.db.Exec(`UPDATE blocklists SET data=json_set(data, '$.url', 'https://example.com/moved') WHERE position=0`); err != nil {
		t.Fatal(err)
	}
	s.Close()
	s, err = Open(path, v)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	got, next, err := s.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if next != rev+1 || got.Blocklists[0].URL != entry.URL {
		t.Fatalf("revision %d after %d: %+v", next, rev, got.Blocklists[0])
	}
}

func TestMigrationAddsProtections(t *testing.T) {
	s, v, path := testStore(t)
	for _, statement := range []string{"DELETE FROM settings WHERE key='protections'", "PRAGMA user_version=1"} {
		if _, err := s.db.Exec(statement); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()
	s, err := Open(path, v)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	got, rev, err := s.Load(t.Context())
	if err != nil || rev != 1 || got.Protections.Enabled != nil {
		t.Fatalf("after migration: %+v %d %v", got, rev, err)
	}
	var version int
	if err := s.db.QueryRow("PRAGMA user_version").Scan(&version); err != nil || version != len(migrations) {
		t.Fatalf("version %d: %v", version, err)
	}
}

func TestCatalogNameAlreadyUsed(t *testing.T) {
	s, v, path := testStore(t)
	entry := catalogEntry(t)
	mine := model.BlocklistConfig{Name: entry.Name, URL: "https://example.com/mine"}
	for _, name := range []string{"", entry.Name, "something else"} {
		c := testConfig()
		c.Blocklists = []model.BlocklistConfig{mine, {Name: name, Catalog: entry.ID}}
		_, err := s.Apply(t.Context(), c, model.ApplyOptions{})
		if err == nil || !strings.Contains(err.Error(), "blocklists[0]") || !strings.Contains(err.Error(), "blocklists[1]") ||
			!strings.Contains(err.Error(), entry.ID) {
			t.Fatalf("name %q: %v", name, err)
		}
		if err := Validate(c); err == nil {
			t.Fatalf("name %q passed offline validation", name)
		}
	}

	// A release that renames an entry onto a name in use keeps the old name,
	// at startup and on later writes of that config.
	c := testConfig()
	c.Blocklists = []model.BlocklistConfig{{Name: "mine", URL: mine.URL}, {Catalog: entry.ID}}
	if _, err := s.Apply(t.Context(), c, model.ApplyOptions{}); err != nil {
		t.Fatal(err)
	}
	for _, statement := range []struct {
		position int
		name     string
	}{{1, "former name"}, {0, entry.Name}} {
		if _, err := s.db.Exec(`UPDATE blocklists SET name=?1, data=json_set(data, '$.name', ?1) WHERE position=?2`,
			statement.name, statement.position); err != nil {
			t.Fatal(err)
		}
	}
	s.Close()
	s, err := Open(path, v)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	got, _, err := s.Load(t.Context())
	if err != nil || got.Blocklists[1].Name != "former name" {
		t.Fatalf("startup: %+v %v", got, err)
	}
	next := got.Clone()
	next.Site.Name = "changed"
	if _, err := s.Apply(t.Context(), next, model.ApplyOptions{}); err != nil {
		t.Fatalf("unrelated write: %v", err)
	}
}
