package filter

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"blind-compass/internal/model"
	"github.com/miekg/dns"
)

func configure(t *testing.T, e *Engine, lists []model.BlocklistConfig, rules []model.RuleConfig, config model.BlockingConfig) {
	t.Helper()
	if err := e.Configure(lists, rules, config, model.ProtectionsConfig{}); err != nil {
		t.Fatal(err)
	}
}

func request(name string) model.FilterRequest {
	return model.FilterRequest{Name: name, Qtype: dns.TypeA, View: "lan", Client: netip.MustParseAddr("192.0.2.5")}
}

func TestMixedRules(t *testing.T) {
	e := New(Options{BaseDir: "testdata/filters"})
	t.Cleanup(func() { _ = e.Close() })
	configure(t, e, []model.BlocklistConfig{
		{Name: "mixed", URL: "file://mixed.txt", Views: []string{"lan"}},
		{Name: "allow", URL: "file://allow.txt", Allow: true},
	}, []model.RuleConfig{
		{Rule: "example.com", Views: []string{"guest"}},
		{Rule: "@@force.example.com", Views: []string{"lan"}},
		{Rule: "||force-allow.example.com^$important"},
		{Rule: "||important.example^$important"},
		{Rule: "@@||important.example^$important"},
		{Rule: "||bücher.example^"},
	}, model.BlockingConfig{TTL: 42})
	for _, tc := range []struct {
		name   string
		action model.FilterAction
		list   string
	}{
		{"ExAmPle.CoM.", model.FilterBlock, "mixed"},
		{"a.example.com", model.FilterBlock, "mixed"},
		{"notexample.com", model.FilterNone, ""},
		{"example.com.other", model.FilterNone, ""},
		{"allow.example.com", model.FilterAllow, "mixed"},
		{"force.example.com", model.FilterAllow, "custom"},
		{"a.force.example.com", model.FilterBlock, "mixed"},
		{"force-allow.example.com", model.FilterBlock, "custom"},
		{"important.example", model.FilterAllow, "custom"},
		{"list-allow.example", model.FilterAllow, "allow"},
		{"cancel.example", model.FilterNone, ""},
		{"bad.example", model.FilterBlock, "mixed"},
		{"name-client.example", model.FilterNone, ""},
		{"types.example", model.FilterBlock, "mixed"},
		{"a.deny.example", model.FilterBlock, "mixed"},
		{"a.inside.deny.example", model.FilterNone, ""},
		{"anchored.example", model.FilterBlock, "mixed"},
		{"sub.anchored.example", model.FilterNone, ""},
		{"deep.sub.stars.example", model.FilterBlock, "mixed"},
		{"stars.example", model.FilterNone, ""},
		{"sub.ads.glob.example", model.FilterBlock, "mixed"},
		{"ad123s.glob.example", model.FilterBlock, "mixed"},
		{"ads.otherglob.example", model.FilterNone, ""},
		{"track123.example", model.FilterBlock, "mixed"},
		{"untrack123.example", model.FilterNone, ""},
		{"hosts.example", model.FilterBlock, "mixed"},
		{"alternate.example", model.FilterBlock, "mixed"},
		{"localhost", model.FilterNone, ""},
		{"local-rewrite.example", model.FilterRewrite, "mixed"},
		{"plain.example", model.FilterBlock, "mixed"},
		{"a.plain.example", model.FilterNone, ""},
		{"path.example", model.FilterNone, ""},
		{"browser.example", model.FilterNone, ""},
		{"bücher.example", model.FilterBlock, "custom"},
		{"XN--BCHER-KVA.example", model.FilterBlock, "custom"},
		{"double.example", model.FilterNone, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := e.Match(request(tc.name))
			if v.Action != tc.action || v.List != tc.list || (v.List != "" && v.Rule == "") {
				t.Fatalf("Match(%q) = %+v, want %s from %q", tc.name, v, tc.action, tc.list)
			}
			if v.Action == model.FilterBlock {
				if len(v.Answer) != 1 || v.Answer[0].Header().Ttl != 42 || v.Answer[0].Header().Name != dns.Fqdn(tc.name) ||
					v.Answer[0].(*dns.A).A.String() != "0.0.0.0" {
					t.Fatalf("unexpected answer %+v", v.Answer)
				}
			}
		})
	}
	q := request("example.com")
	q.View = "guest"
	if v := e.Match(q); v.List != "custom" {
		t.Fatalf("guest rule = %+v", v)
	}
	q.Name = "a.example.com"
	if v := e.Match(q); v.Action != model.FilterNone {
		t.Fatalf("guest matched lan list: %+v", v)
	}
	q = request("bad.example")
	for _, ip := range []string{"192.0.2.1", "203.0.113.3", "2001:db8::2"} {
		q.Client = netip.MustParseAddr(ip)
		if v := e.Match(q); v.Action != model.FilterNone {
			t.Fatalf("excluded client matched: %+v", v)
		}
	}
	q.Client = netip.MustParseAddr("2001:db8::1")
	if v := e.Match(q); v.Action != model.FilterBlock {
		t.Fatalf("IPv6 client verdict = %+v", v)
	}
	q = request("types.example")
	q.Qtype = dns.TypeAAAA
	if v := e.Match(q); v.Action != model.FilterNone {
		t.Fatalf("excluded type matched: %+v", v)
	}
	q = request("example.com")
	for _, typ := range []uint16{dns.TypeHTTPS, dns.TypeSVCB, dns.TypeAAAA} {
		q.Qtype = typ
		v := e.Match(q)
		if v.Action != model.FilterBlock || v.Rcode != dns.RcodeSuccess {
			t.Fatalf("Qtype %d verdict = %+v", typ, v)
		}
		if typ == dns.TypeAAAA {
			if len(v.Answer) != 1 || v.Answer[0].(*dns.AAAA).AAAA.String() != "::" {
				t.Fatalf("AAAA answer = %v", v.Answer)
			}
		} else if len(v.Answer) != 0 {
			t.Fatalf("Qtype %d should be NODATA: %+v", typ, v)
		}
	}
	lists := e.Lists()
	if lists[0].Rules != 16 || lists[0].Skipped != 12 || lists[0].LastError != "" {
		t.Fatalf("unexpected list status %+v", lists[0])
	}
}

func TestModesAndRewrites(t *testing.T) {
	e := New(Options{})
	t.Cleanup(func() { _ = e.Close() })
	rules := []model.RuleConfig{
		{Rule: "block.example"},
		{Rule: "v4.example$dnsrewrite=192.0.2.2"},
		{Rule: "v6.example$dnsrewrite=NOERROR;AAAA;2001:db8::1"},
		{Rule: "cname.example$dnsrewrite=target.example"},
		{Rule: "long-cname.example$dnsrewrite=NOERROR;CNAME;BÜCHER.example"},
		{Rule: "nx.example$dnsrewrite=NXDOMAIN"},
		{Rule: "refused.example$dnsrewrite=REFUSED;;"},
		{Rule: "empty.example$dnsrewrite=NOERROR"},
		{Rule: `txt.example$dnsrewrite=NOERROR;TXT;"hello world"`},
		{Rule: "missing.example$dnsrewrite="},
	}
	for _, mode := range []struct {
		name string
		code int
	}{{"", dns.RcodeSuccess}, {"nxdomain", dns.RcodeNameError}, {"refused", dns.RcodeRefused}} {
		configure(t, e, nil, rules, model.BlockingConfig{Mode: mode.name})
		v := e.Match(request("block.example"))
		if v.Action != model.FilterBlock || v.Rcode != mode.code {
			t.Fatalf("mode %q verdict = %+v", mode.name, v)
		}
	}
	for _, tc := range []struct {
		name  string
		typ   uint16
		rcode int
		cname string
		data  string
	}{
		{"v4.example", dns.TypeA, 0, "", "192.0.2.2"},
		{"v4.example", dns.TypeAAAA, 0, "", ""},
		{"v6.example", dns.TypeAAAA, 0, "", "2001:db8::1"},
		{"cname.example", dns.TypeHTTPS, 0, "target.example.", ""},
		{"long-cname.example", dns.TypeA, 0, "xn--bcher-kva.example.", ""},
		{"nx.example", dns.TypeA, dns.RcodeNameError, "", ""},
		{"refused.example", dns.TypeA, dns.RcodeRefused, "", ""},
		{"empty.example", dns.TypeA, 0, "", ""},
		{"txt.example", dns.TypeTXT, 0, "", `"hello world"`},
	} {
		q := request(tc.name)
		q.Qtype = tc.typ
		v := e.Match(q)
		if v.Action != model.FilterRewrite || v.Rcode != tc.rcode || v.RewriteCNAME != tc.cname {
			t.Fatalf("%s rewrite = %+v", tc.name, v)
		}
		if tc.data != "" {
			if len(v.Answer) != 1 || !strings.HasSuffix(v.Answer[0].String(), "\t"+tc.data) || v.Answer[0].Header().Ttl != 60 {
				t.Fatalf("%s answer = %v", tc.name, v.Answer)
			}
			v.Answer[0].Header().Ttl = 0
			if e.Match(q).Answer[0].Header().Ttl != 60 {
				t.Fatal("caller mutated compiled answer")
			}
		} else if len(v.Answer) != 0 {
			t.Fatalf("%s got answers %v", tc.name, v.Answer)
		}
	}
	if e.Match(request("missing.example")).Action != model.FilterNone {
		t.Fatal("empty rewrite value matched")
	}
	configure(t, e, nil, rules, model.BlockingConfig{Disabled: true})
	if e.Match(request("v4.example")).Action != model.FilterNone {
		t.Fatal("disabled filtering returned a verdict")
	}
}

func TestPause(t *testing.T) {
	now := time.Now()
	e := New(Options{BaseDir: "testdata/filters", Clock: func() time.Time { return now }})
	t.Cleanup(func() { _ = e.Close() })
	configure(t, e, []model.BlocklistConfig{{Name: "local", URL: "file://mixed.txt"}}, []model.RuleConfig{
		{Rule: "example.com$important"},
		{Rule: "@@allow.example"},
		{Rule: "rewrite.example$dnsrewrite=192.0.2.1"},
	}, model.BlockingConfig{})
	scope := model.PauseScope{View: "lan", Client: "192.0.2.0/24"}
	e.Pause(scope, time.Minute)
	for _, tc := range []struct {
		name string
		want model.FilterAction
	}{
		{"example.com", model.FilterNone},
		{"allow.example", model.FilterAllow},
		{"rewrite.example", model.FilterRewrite},
		{"local-rewrite.example", model.FilterNone},
	} {
		if v := e.Match(request(tc.name)); v.Action != tc.want {
			t.Fatalf("during pause %s = %+v", tc.name, v)
		}
	}
	if p := e.Paused(); len(p) != 1 || p[0].PauseScope != scope || !p[0].Until.Equal(now.Add(time.Minute)) {
		t.Fatalf("paused = %+v", p)
	}
	q := request("example.com")
	q.View = "guest"
	if e.Match(q).Action != model.FilterBlock {
		t.Fatal("pause escaped configured view")
	}
	q.View, q.Client = "lan", netip.MustParseAddr("203.0.113.4")
	if e.Match(q).Action != model.FilterBlock {
		t.Fatal("pause escaped configured client")
	}
	e.Resume(scope)
	if e.Match(request("example.com")).Action != model.FilterBlock {
		t.Fatal("resume did not restore blocking")
	}
	e.Pause(model.PauseScope{}, time.Minute)
	if e.Match(q).Action != model.FilterNone {
		t.Fatal("global pause missed client")
	}
	now = now.Add(time.Minute)
	if len(e.Paused()) != 0 || e.Match(q).Action != model.FilterBlock {
		t.Fatal("pause did not expire")
	}
	e.Pause(model.PauseScope{Client: "::ffff:192.0.2.5"}, time.Minute)
	if e.Match(request("example.com")).Action != model.FilterNone {
		t.Fatal("client-only pause missed mapped address")
	}
	e.Resume(model.PauseScope{Client: "192.0.2.5"})
	if len(e.Paused()) != 0 {
		t.Fatal("resume missed equivalent mapped address")
	}
	e.Pause(model.PauseScope{View: "lan"}, time.Minute)
	if e.Match(q).Action != model.FilterNone {
		t.Fatal("view-only pause missed client")
	}
}

func TestBadfilterViewsAndRegexLimit(t *testing.T) {
	e := New(Options{BaseDir: "testdata/filters"})
	t.Cleanup(func() { _ = e.Close() })
	rules := []model.RuleConfig{
		{Rule: "||canceled.example^"},
		{Rule: "||canceled.example^$badfilter", Views: []string{"lan"}},
		{Rule: "||example.com^$badfilter", Views: []string{"lan"}},
		{Rule: "||cancel.example^$important,dnstype=A"},
	}
	for i := range maxRegex + 1 {
		rules = append(rules, model.RuleConfig{Rule: fmt.Sprintf("/^r%d[.]example$/", i)})
	}
	configure(t, e, []model.BlocklistConfig{{Name: "mixed", URL: "file://mixed.txt"}}, rules, model.BlockingConfig{})
	if e.Match(request("example.com")).Action != model.FilterNone ||
		e.Match(request("cancel.example")).List != "custom" {
		t.Fatal("badfilter did not honor custom rule precedence")
	}
	q := request("example.com")
	q.View = "outside"
	if e.Match(q).List != "mixed" {
		t.Fatal("custom badfilter canceled a list rule outside its view")
	}
	q = request("canceled.example")
	if e.Match(q).Action != model.FilterNone {
		t.Fatal("badfilter did not cancel in lan")
	}
	q.View = "outside"
	if e.Match(q).Action != model.FilterBlock {
		t.Fatal("badfilter canceled outside lan")
	}
	if e.Match(request("r31.example")).Action != model.FilterBlock || e.Match(request("r32.example")).Action != model.FilterNone {
		t.Fatal("regex limit not applied")
	}
}

func TestLocalConfinement(t *testing.T) {
	e := New(Options{BaseDir: t.TempDir()})
	t.Cleanup(func() { _ = e.Close() })
	absolute, err := filepath.Abs("testdata/filters/mixed.txt")
	if err != nil {
		t.Fatal(err)
	}
	configure(t, e, []model.BlocklistConfig{{Name: "escape", URL: "file://" + absolute}}, nil, model.BlockingConfig{})
	if e.Refresh(context.Background()) == nil || e.Match(request("example.com")).Action != model.FilterNone {
		t.Fatal("absolute path escaped confinement")
	}
}

func BenchmarkMatch500K(b *testing.B) {
	const count = 500_000
	var body strings.Builder
	body.Grow(count * len("||d000000.example^\n"))
	for i := range count {
		fmt.Fprintf(&body, "||d%06d.example^\n", i)
	}
	lists := []listState{{config: model.BlocklistConfig{Name: "bench"}, body: body.String()}}
	e := New(Options{})
	defer e.Close()
	s, err := compile(model.BlockingConfig{}, nil, lists, maxCompiledRules)
	if err != nil {
		b.Fatal(err)
	}
	e.current.Store(s)
	// Include backing capacities and the shared body used to recover rule text.
	retained := uintptr(cap(s.entries))*unsafe.Sizeof(entry{}) + uintptr(cap(s.slots))*unsafe.Sizeof(uint32(0)) +
		uintptr(body.Cap()) + uintptr(len(s.keys))
	names := make([]string, 4096)
	for i := range names {
		names[i] = fmt.Sprintf("sub.d%06d.example.", i*113%count)
	}
	for _, tc := range []struct {
		name string
		hit  bool
	}{{"hit", true}, {"miss", false}} {
		b.Run(tc.name, func(b *testing.B) {
			b.ReportAllocs()
			q := request("not-listed.example.")
			q.Qtype = dns.TypeHTTPS
			var v model.FilterVerdict
			for i := 0; b.Loop(); i++ {
				if tc.hit {
					q.Name = names[i%len(names)]
				}
				v = e.Match(q)
			}
			b.ReportMetric(float64(retained)/count, "retained-B/rule")
			if (v.Action == model.FilterBlock) != tc.hit {
				b.Fatal(v)
			}
		})
	}
}

func TestEqualPriorityRewritesCombineByQueryType(t *testing.T) {
	e := New(Options{})
	t.Cleanup(func() { e.Close() })
	configure(t, e, nil, []model.RuleConfig{
		{Rule: "||dual.group.example^$dnsrewrite=192.0.2.1"},
		{Rule: "||dual.group.example^$dnsrewrite=2001:db8::1"},
		{Rule: "||dual.group.example^$dnsrewrite=192.0.2.2"},
		{Rule: "||dual.group.example^$dnsrewrite=192.0.2.9", Views: []string{"guest"}},
		{Rule: "||group.example^$dnsrewrite=192.0.2.8"},
		{Rule: "alias.example$dnsrewrite=NXDOMAIN"},
		{Rule: "alias.example$dnsrewrite=192.0.2.7"},
		{Rule: "priority.example$dnsrewrite=192.0.2.1,important"},
		{Rule: "priority.example$dnsrewrite=2001:db8::2"},
	}, model.BlockingConfig{TTL: 42})

	for _, tc := range []struct {
		name string
		typ  uint16
		code int
		want []string
	}{
		{"dual.group.example", dns.TypeA, dns.RcodeSuccess, []string{"192.0.2.1", "192.0.2.2"}},
		{"dual.group.example", dns.TypeAAAA, dns.RcodeSuccess, []string{"2001:db8::1"}},
		{"dual.group.example", dns.TypeANY, dns.RcodeSuccess, []string{"192.0.2.1", "2001:db8::1", "192.0.2.2"}},
		{"dual.group.example", dns.TypeTXT, dns.RcodeSuccess, nil},
		{"alias.example", dns.TypeA, dns.RcodeNameError, nil},
		{"priority.example", dns.TypeAAAA, dns.RcodeSuccess, nil},
	} {
		q := request(tc.name)
		q.Qtype = tc.typ
		got := e.Match(q)
		if got.Action != model.FilterRewrite || got.Rcode != tc.code || len(got.Answer) != len(tc.want) {
			t.Errorf("%s %s: got %+v, want %v with rcode %d", tc.name, dns.TypeToString[tc.typ], got, tc.want, tc.code)
			continue
		}
		for i, rr := range got.Answer {
			if h := rr.Header(); h.Name != dns.Fqdn(tc.name) || h.Ttl != 42 || h.Class != dns.ClassINET ||
				!strings.HasSuffix(rr.String(), "\t"+tc.want[i]) {
				t.Errorf("answer %d: got %v, want %s", i, rr, tc.want[i])
			}
		}
	}
}

func TestSuffixlessRuleBudgetPrioritizesCustom(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rules")
	var body strings.Builder
	for i := range 1002 {
		fmt.Fprintf(&body, "@@host%d.*\n", i)
	}
	if err := os.WriteFile(path, []byte(body.String()), 0600); err != nil {
		t.Fatal(err)
	}
	e := New(Options{BaseDir: dir})
	defer e.Close()
	configure(t, e, []model.BlocklistConfig{{Name: "list", URL: "file://rules"}}, []model.RuleConfig{{Rule: "custom.*"}}, model.BlockingConfig{})
	if got := e.Lists()[0]; got.Rules != 999 || got.Skipped != 3 {
		t.Errorf("suffixless rules not bounded: %+v", got)
	}
	if got := e.Match(request("custom.test")); got.Action != model.FilterBlock {
		t.Error("custom rule displaced")
	}
	if got := e.Match(request("host1001.test")); got.Action != model.FilterNone {
		t.Error("suffixless rule beyond budget compiled")
	}
}

func BenchmarkSuffixlessRules(b *testing.B) {
	e := New(Options{})
	defer e.Close()
	var rules []model.RuleConfig
	prefix := strings.Repeat("a", 59)
	for i := range maxFallbackRules {
		rules = append(rules, model.RuleConfig{Rule: fmt.Sprintf("literal.%s%03d*", prefix, i)})
	}
	if err := e.Configure(nil, rules, model.BlockingConfig{}, model.ProtectionsConfig{}); err != nil {
		b.Fatal(err)
	}
	if n := len(e.current.Load().fallback); n != maxFallbackRules {
		b.Fatalf("benchmark compiled %d fallback rules, want %d", n, maxFallbackRules)
	}
	q := request("literal." + prefix + "zzz")
	b.ReportAllocs()
	for b.Loop() {
		e.Match(q)
	}
}
