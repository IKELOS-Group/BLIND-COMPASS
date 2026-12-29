package store

import (
	"slices"
	"strings"
	"testing"

	"blind-compass/internal/model"
)

const rootAnchor = ". IN DS 20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D"

func TestDNSSECDefaultsWhenOmitted(t *testing.T) {
	parsed, err := ParseYAML([]byte("version: 1\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !parsed.DNSSEC.Enabled() {
		t.Error("an omitted section must mean validation is on")
	}
	for name, c := range map[string]*model.Config{"yaml": Normalize(parsed), "default": DefaultConfig(), "zero": Normalize(&model.Config{})} {
		if !c.DNSSEC.Enabled() || c.DNSSEC.Validate == nil || len(c.DNSSEC.TrustAnchors)+len(c.DNSSEC.NegativeTrustAnchors) != 0 {
			t.Errorf("%s: %+v", name, c.DNSSEC)
		}
	}
}

func TestDNSSECApplyAndExportRoundTrip(t *testing.T) {
	s, _, _ := testStore(t)
	cfg := DefaultConfig()
	off := false
	cfg.DNSSEC = model.DNSSECConfig{Validate: &off, NegativeTrustAnchors: []string{"Corp.Example"}, TrustAnchors: []string{rootAnchor}}
	res, err := s.Apply(t.Context(), cfg, model.ApplyOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(res.Changes, "dnssec: updated") {
		t.Errorf("changes: %v", res.Changes)
	}
	loaded, _, err := s.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	exported, err := ExportYAML(loaded, Redacted)
	if err != nil {
		t.Fatal(err)
	}
	again, err := ParseYAML(exported)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []*model.Config{loaded, again} {
		if c.DNSSEC.Enabled() || !slices.Equal(c.DNSSEC.NegativeTrustAnchors, []string{"corp.example"}) ||
			!slices.Equal(c.DNSSEC.TrustAnchors, []string{rootAnchor}) {
			t.Fatalf("%+v", c.DNSSEC)
		}
	}
	// A clone shares nothing with its original.
	clone := loaded.Clone()
	*clone.DNSSEC.Validate = true
	clone.DNSSEC.TrustAnchors[0] = "changed"
	if loaded.DNSSEC.Enabled() || loaded.DNSSEC.TrustAnchors[0] != rootAnchor {
		t.Fatal("clone shares DNSSEC state")
	}

	// A database written before the section existed means the defaults.
	if _, err := s.db.ExecContext(t.Context(), "DELETE FROM settings WHERE key='dnssec'"); err != nil {
		t.Fatal(err)
	}
	old, _, err := s.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !old.DNSSEC.Enabled() || old.DNSSEC.Validate == nil || old.DNSSEC.TrustAnchors != nil {
		t.Fatalf("old database: %+v", old.DNSSEC)
	}
}

func TestDNSSECValidation(t *testing.T) {
	digest := strings.Repeat("AB", 32)
	for name, c := range map[string]model.DNSSECConfig{
		"negative anchor":    {NegativeTrustAnchors: []string{"not a name"}},
		"not a record":       {TrustAnchors: []string{"nonsense"}},
		"wrong type":         {TrustAnchors: []string{". IN A 192.0.2.1"}},
		"short digest":       {TrustAnchors: []string{". IN DS 1 13 2 ABCD"}},
		"unknown digest":     {TrustAnchors: []string{". IN DS 1 13 9 " + digest}},
		"unknown algorithm":  {TrustAnchors: []string{". IN DS 1 200 2 " + digest}},
		"two lines":          {TrustAnchors: []string{rootAnchor + "\n" + rootAnchor}},
		"zone file commands": {TrustAnchors: []string{"$INCLUDE /etc/passwd"}},
	} {
		cfg := DefaultConfig()
		cfg.DNSSEC = c
		if err := Validate(cfg); err == nil || !strings.Contains(err.Error(), "dnssec.") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestRejectRootNegativeTrustAnchor(t *testing.T) {
	s, _, _ := testStore(t)
	cfg := DefaultConfig()
	cfg.DNSSEC.NegativeTrustAnchors = []string{" . "}
	_, err := s.Apply(t.Context(), cfg, model.ApplyOptions{})
	if err == nil || !strings.Contains(err.Error(), "dnssec.negative_trust_anchors[0]") ||
		!strings.Contains(err.Error(), "validate: false") {
		t.Fatalf("Apply error = %v, want root anchor rejection with guidance", err)
	}
}
