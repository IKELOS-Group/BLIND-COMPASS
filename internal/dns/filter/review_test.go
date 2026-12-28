package filter

import (
	"strings"
	"testing"

	"blind-compass/internal/catalog"
	"blind-compass/internal/model"
)

func TestOverBudgetListContributesNothing(t *testing.T) {
	const first, second = "https://lists.example/first", "https://lists.example/second"
	e := New(Options{Client: listsClient(map[string]string{
		first:  "||blocked.example^\n",
		second: "||blocked.example^$badfilter\n||one.example^\n||two.example^\n||three.example^\n",
	})})
	t.Cleanup(func() { _ = e.Close() })
	e.ruleLimit = 2
	protect(t, e, []model.BlocklistConfig{{Name: "first", URL: first}, {Name: "second", URL: second}}, nil, model.BlockingConfig{})
	_ = e.Refresh(t.Context())
	if got := e.Lists(); got[0].Rules != 1 || got[1].Rules != 0 || got[1].LastError == "" {
		t.Fatalf("lists: %+v", got)
	}
	if v := e.Match(request("blocked.example")); v.Action != model.FilterBlock {
		t.Fatalf("a list that was left out canceled a rule: %+v", v)
	}
}

// protectionSource configures one list-backed Protection that serves body.
func protectionSource(t *testing.T, body string, lists []model.BlocklistConfig, bodies map[string]string, rules []model.RuleConfig) *Engine {
	t.Helper()
	p, _ := catalog.ProtectionByID("dynamic-dns")
	if bodies == nil {
		bodies = map[string]string{}
	}
	bodies[p.Sources[0].URL] = body
	e := New(Options{Client: listsClient(bodies)})
	t.Cleanup(func() { _ = e.Close() })
	protect(t, e, lists, rules, model.BlockingConfig{}, p.ID)
	if err := e.Refresh(t.Context()); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestProtectionRewritesArePlainBlocks(t *testing.T) {
	e := protectionSource(t, "||a.example^$dnsrewrite=NXDOMAIN;;\n||b.example^$dnsrewrite=REFUSED\n||c.example^$dnsrewrite=NOERROR;;\n", nil, nil, nil)
	for _, name := range []string{"a.example", "b.example", "c.example"} {
		if v := e.Match(request(name)); v.Action != model.FilterBlock || v.Protection != "dynamic-dns" || len(v.Answer) != 1 {
			t.Errorf("%s: %+v", name, v)
		}
	}
}

func TestProtectionImportantIsIgnored(t *testing.T) {
	const allow, block = "https://lists.example/allow", "https://lists.example/block"
	e := protectionSource(t, "||by-list.example^$important\n||by-rule.example^$important\n",
		[]model.BlocklistConfig{{Name: "allow", URL: allow, Allow: true}, {Name: "block", URL: block}},
		map[string]string{allow: "||by-list.example^\n||own.example^\n", block: "||own.example^$important\n"},
		[]model.RuleConfig{{Rule: "@@||by-rule.example^"}})
	for name, action := range map[string]model.FilterAction{
		"by-list.example": model.FilterAllow, "by-rule.example": model.FilterAllow,
		// An operator's own Blocklist keeps $important.
		"own.example": model.FilterBlock,
	} {
		if v := e.Match(request(name)); v.Action != action {
			t.Errorf("%s: %+v", name, v)
		}
	}
}

func TestProtectionStateIsPerSource(t *testing.T) {
	p, _ := catalog.ProtectionByID("threat-intel")
	e := New(Options{Client: listsClient(map[string]string{p.Sources[0].URL: "||a.example^\n"})})
	t.Cleanup(func() { _ = e.Close() })
	protect(t, e, nil, nil, model.BlockingConfig{}, p.ID)
	_ = e.Refresh(t.Context())
	if st := protectionStatus(t, e, p.ID); st.State != model.ProtectionFailed || st.Rules != 1 || st.LastError != "" {
		t.Fatalf("status: %+v", st)
	}
}

func TestEmbeddedProtectionOverBudget(t *testing.T) {
	_, count := embeddedRules(t, "tunneling")
	e := New(Options{})
	t.Cleanup(func() { _ = e.Close() })
	e.ruleLimit = count - 1
	protect(t, e, nil, nil, model.BlockingConfig{}, "tunneling")
	if st := protectionStatus(t, e, "tunneling"); st.State != model.ProtectionFailed || st.Rules != 0 ||
		!strings.Contains(st.LastError, "budget") {
		t.Fatalf("status: %+v", st)
	}
}
