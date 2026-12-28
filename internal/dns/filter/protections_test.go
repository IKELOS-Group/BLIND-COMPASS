package filter

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"blind-compass/internal/catalog"
	"blind-compass/internal/model"
	"golang.org/x/net/idna"
)

func protect(t *testing.T, e *Engine, lists []model.BlocklistConfig, rules []model.RuleConfig, blocking model.BlockingConfig, ids ...string) {
	t.Helper()
	if err := e.Configure(lists, rules, blocking, model.ProtectionsConfig{Enabled: ids}); err != nil {
		t.Fatal(err)
	}
}

// embeddedRules returns the first name of an embedded Protection and its size.
func embeddedRules(t *testing.T, id string) (string, int) {
	t.Helper()
	body, ok := catalog.Entries(id)
	if !ok {
		t.Fatalf("no embedded list %q", id)
	}
	var first string
	var count int
	for line := range strings.Lines(body) {
		if name, ok := strings.CutPrefix(strings.TrimSpace(line), "||"); ok {
			count++
			if first == "" {
				first = strings.TrimSuffix(name, "^")
			}
		}
	}
	return first, count
}

func protectionStatus(t *testing.T, e *Engine, id string) model.ProtectionStatus {
	t.Helper()
	for _, p := range e.Protections().Protections {
		if p.ID == id {
			return p
		}
	}
	t.Fatalf("no Protection %q", id)
	return model.ProtectionStatus{}
}

func TestEmbeddedProtectionAndExceptions(t *testing.T) {
	name, count := embeddedRules(t, "tunneling")
	e := New(Options{BaseDir: t.TempDir()})
	t.Cleanup(func() { _ = e.Close() })
	protect(t, e, nil, []model.RuleConfig{{Rule: "@@||ok." + name + "^"}}, model.BlockingConfig{}, "tunneling", "unknown-id")

	got := e.Match(request("a." + name))
	if got.Action != model.FilterBlock || got.Protection != "tunneling" || got.List != "Tunneling Endpoints" {
		t.Fatalf("verdict: %+v", got)
	}
	if got := e.Match(request("ok." + name)); got.Action != model.FilterAllow || got.Protection != "" {
		t.Fatalf("exception: %+v", got)
	}
	if st := protectionStatus(t, e, "tunneling"); st.State != model.ProtectionActive || !st.Enabled || st.Rules != count || len(st.Sources) != 0 {
		t.Fatalf("status: %+v", st)
	}
	if used := e.Protections().Budget.Used; used != count+1 {
		t.Fatalf("used %d, want %d", used, count+1)
	}
	if len(e.Lists()) != 0 {
		t.Fatal("a Protection is listed as a Blocklist")
	}

	scope := model.PauseScope{}
	e.Pause(scope, 1<<40)
	if got := e.Match(request(name)); got.Action != model.FilterNone {
		t.Fatalf("paused: %+v", got)
	}
	if st := protectionStatus(t, e, "tunneling"); st.State != model.ProtectionActive {
		t.Fatalf("paused state: %+v", st)
	}
	e.Resume(scope)

	protect(t, e, nil, nil, model.BlockingConfig{Disabled: true}, "tunneling", "local-addresses")
	if got := e.Match(request(name)); got.Action != model.FilterNone {
		t.Fatalf("disabled: %+v", got)
	}
	if st := protectionStatus(t, e, "local-addresses"); st.State != model.ProtectionOff || !st.Enabled {
		t.Fatalf("disabled state: %+v", st)
	}
}

func TestHomographScripts(t *testing.T) {
	e := New(Options{})
	t.Cleanup(func() { _ = e.Close() })
	allowed := "xn--pypal-4ve.org"
	protect(t, e, nil, []model.RuleConfig{{Rule: "@@||" + allowed + "^"}}, model.BlockingConfig{}, "idn-homographs")
	for name, blocked := range map[string]bool{
		"pаypal.example":     true, // Latin and Cyrillic
		"gοogle.example":     true, // Latin and Greek
		"www.pаypal.example": true,
		"пример.example":     false, // Cyrillic only
		"abc漢字かなカナ.example":  false, // Latin, Han, Hiragana, Katakana
		"abc漢ㄅ.example":      false,
		"abc漢한.example":      false,
		"かな한.example":        true,
		"münchen.example":    false,
		"plain.example":      false,
		"xn--999999999.test": false, // does not decode
		"pаypal.org":         false, // excepted by the Custom Rule above
	} {
		got := e.Match(request(lowerOrSame(name)))
		if (got.Action == model.FilterBlock) != blocked {
			t.Errorf("%s: %+v", name, got)
		}
		if blocked && (got.Protection != "idn-homographs" || got.Rule != "label mixes scripts" || got.List != "") {
			t.Errorf("%s attribution: %+v", name, got)
		}
	}
}

// lowerOrSame gives the ASCII form a client would ask for.
func lowerOrSame(name string) string {
	labels := strings.Split(name, ".")
	for i, label := range labels {
		if ascii, err := idna.Punycode.ToASCII(label); err == nil {
			labels[i] = ascii
		}
	}
	return strings.Join(labels, ".")
}

func listsClient(bodies map[string]string) *http.Client {
	return &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		body, ok := bodies[r.URL.String()]
		status := http.StatusOK
		if !ok {
			status = http.StatusNotFound
		}
		return &http.Response{StatusCode: status, ContentLength: int64(len(body)), Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
}

func TestListProtectionStates(t *testing.T) {
	p, _ := catalog.ProtectionByID("threat-intel")
	bodies := map[string]string{}
	e := New(Options{Client: listsClient(bodies)})
	t.Cleanup(func() { _ = e.Close() })
	protect(t, e, nil, nil, model.BlockingConfig{}, p.ID)
	if st := protectionStatus(t, e, p.ID); st.State != model.ProtectionWaiting || len(st.Sources) != len(p.Sources) {
		t.Fatalf("waiting: %+v", st)
	}
	if err := e.Refresh(t.Context()); err == nil {
		t.Fatal("missing sources refreshed")
	}
	if st := protectionStatus(t, e, p.ID); st.State != model.ProtectionFailed || st.Sources[0].LastError == "" {
		t.Fatalf("failed: %+v", st)
	}
	for i, s := range p.Sources {
		bodies[s.URL] = "||threat" + string(rune('a'+i)) + ".example^\n"
	}
	if err := e.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	if st := protectionStatus(t, e, p.ID); st.State != model.ProtectionActive || st.Rules != len(p.Sources) {
		t.Fatalf("active: %+v", st)
	}
	got := e.Match(request("threata.example"))
	if got.Protection != p.ID || got.List != p.Sources[0].Name {
		t.Fatalf("attribution: %+v", got)
	}
	delete(bodies, p.Sources[0].URL)
	if err := e.Refresh(t.Context()); err == nil {
		t.Fatal("missing source refreshed")
	}
	if st := protectionStatus(t, e, p.ID); st.State != model.ProtectionActive || st.Sources[0].LastError == "" {
		t.Fatalf("stale: %+v", st)
	}
}

func TestBudgetKeepsProtections(t *testing.T) {
	name, count := embeddedRules(t, "tunneling")
	const big, small, grows = "https://lists.example/big", "https://lists.example/small", "https://lists.example/grows"
	bodies := map[string]string{big: "one.example\ntwo.example\n", small: "three.example\n"}
	e := New(Options{Client: listsClient(bodies)})
	t.Cleanup(func() { _ = e.Close() })
	e.ruleLimit = count + 1
	lists := []model.BlocklistConfig{
		{Name: "big", URL: big, Format: "domains"},
		{Name: "small", URL: small, Format: "domains"},
	}
	protect(t, e, lists, nil, model.BlockingConfig{}, "tunneling")
	if err := e.Refresh(t.Context()); err == nil || !strings.Contains(err.Error(), "budget") {
		t.Fatalf("overflow: %v", err)
	}
	got := e.Lists()
	if got[0].Rules != 0 || !strings.Contains(got[0].LastError, "budget") || got[1].Rules != 1 || got[1].LastError != "" {
		t.Fatalf("lists: %+v", got)
	}
	for q, action := range map[string]model.FilterAction{
		name: model.FilterBlock, "one.example": model.FilterNone, "three.example": model.FilterBlock,
	} {
		if v := e.Match(request(q)); v.Action != action {
			t.Errorf("%s: %+v", q, v)
		}
	}
	if b := e.Protections().Budget; b.Used != count+1 || b.Limit != count+1 {
		t.Fatalf("budget: %+v", b)
	}
	// Switching the Protection off makes room without another download.
	protect(t, e, lists, nil, model.BlockingConfig{})
	if got := e.Lists(); got[0].Rules != 2 || got[0].LastError != "" {
		t.Fatalf("room: %+v", got)
	}

	// $badfilter in a Blocklist does not reach into a Protection.
	bodies[grows] = "||" + name + "^$badfilter\n"
	e.ruleLimit = count + 10
	protect(t, e, []model.BlocklistConfig{{Name: "grows", URL: grows}}, nil, model.BlockingConfig{}, "tunneling")
	_ = e.Refresh(t.Context())
	if v := e.Match(request(name)); v.Action != model.FilterBlock {
		t.Fatalf("Blocklist canceled a Protection rule: %+v", v)
	}
}

func TestOrphanedCatalogSubscription(t *testing.T) {
	const url = "https://lists.example/gone"
	e := New(Options{Client: listsClient(map[string]string{url: "gone.example\n"})})
	t.Cleanup(func() { _ = e.Close() })
	protect(t, e, []model.BlocklistConfig{{Name: "gone", Catalog: "no-such-entry", URL: url, Format: "domains"}}, nil, model.BlockingConfig{})
	if err := e.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := e.Lists()[0]; !got.Orphaned || got.Catalog != "no-such-entry" || got.Rules != 1 {
		t.Fatalf("status: %+v", got)
	}
	if v := e.Match(request("gone.example")); v.Action != model.FilterBlock || v.Protection != "" {
		t.Fatalf("verdict: %+v", v)
	}
}
