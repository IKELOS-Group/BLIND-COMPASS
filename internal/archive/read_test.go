package archive

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestArchiveFilterParameters(t *testing.T) {
	const hostile = "'; DROP TABLE x; --"
	from := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	filter := Filter{
		Nodes: []string{hostile}, From: from, To: from.Add(time.Hour),
		Client: hostile, ClientName: " Laptop.LAN. ", ClientCIDR: "192.0.2.0/24", View: hostile, Name: hostile, NameMatch: "regex",
		Types: []string{hostile}, Rcodes: []string{hostile}, Sources: []string{hostile},
		Rule: hostile, List: hostile, Protection: hostile, Answer: hostile, Route: hostile,
	}
	f := newFake(t, nil)
	a, cfg := testArchive(t, f)
	a.Configure(cfg, "secondary", "test-node")
	before := &Cursor{Time: from.Add(30 * time.Minute), Node: hostile, EventID: 42}
	if _, err := a.Search(t.Context(), SearchRequest{Filter: filter, Before: before}); err != nil {
		t.Fatal(err)
	}
	in := f.next(t)
	if strings.Contains(in.sql, hostile) || strings.Contains(in.sql, filter.ClientCIDR) ||
		!strings.Contains(in.sql, "match(name, {name:String})") || !strings.Contains(in.sql, beforeCursor) ||
		!strings.Contains(in.sql, "client_name = {client_name:String}") || strings.Contains(in.sql, "laptop.lan") {
		t.Fatalf("unsafe or incomplete SQL: %s", in.sql)
	}
	for _, field := range []string{"client", "view", "name", "rule", "list", "protection", "answer", "route", "before_node"} {
		if !strings.Contains(in.sql, "{"+field+":String}") || in.params.Get("param_"+field) != hostile {
			t.Fatalf("missing string parameter %s", field)
		}
	}
	for _, field := range []string{"nodes", "types", "rcodes", "sources"} {
		var values []string
		if in.params.Get("param_"+field) == "" || json.Unmarshal([]byte(in.params.Get("param_"+field)), &values) != nil ||
			len(values) != 1 || values[0] != hostile || !strings.Contains(in.sql, "{"+field+":String}") {
			t.Fatalf("missing array parameter %s", field)
		}
	}
	for field, want := range map[string]string{
		"param_client_name": "laptop.lan",
		"param_client_cidr": filter.ClientCIDR, "param_from": "1798200000000", "param_to": "1798203600000",
		"param_before_event_id": "42", "param_before_time": "1798201800000",
		"param_limit": "201", "max_execution_time": "20", "max_result_rows": "201", "readonly": "1",
	} {
		if got := in.params.Get(field); got != want {
			t.Errorf("%s=%q, want %q", field, got, want)
		}
	}
	if in.user != "reader" || in.key != "read-key" {
		t.Fatal("read used wrong credentials")
	}
	filter.ClientCIDR = hostile
	var input InputError
	if _, err := a.Search(t.Context(), SearchRequest{Filter: filter}); !errors.As(err, &input) {
		t.Fatalf("invalid CIDR accepted: %v", err)
	}
	filter.ClientCIDR, filter.NameMatch = "", hostile
	if _, err := a.Search(t.Context(), SearchRequest{Filter: filter}); !errors.As(err, &input) {
		t.Fatalf("invalid name_match accepted: %v", err)
	}
	for _, match := range []string{"exact", "suffix", "wildcard"} {
		filter.NameMatch = match
		if _, err := a.Search(t.Context(), SearchRequest{Filter: filter}); err != nil {
			t.Fatal(err)
		}
		got := f.next(t)
		if !strings.Contains(got.sql, "{name:String}") || strings.Contains(got.sql, "DROP") ||
			!strings.Contains(got.params.Get("param_name"), "drop table") {
			t.Fatalf("unbound %s filter", match)
		}
	}
	for _, match := range []struct{ mode, name, param string }{
		{"suffix", "Example.TEST.", "example.test"},
		{"wildcard", "*.Example?.TEST.", `^.*\\.example.\\.test$`},
		{"regex", `^abc\.test$`, `^abc\\.test$`},
	} {
		_, params, err := (Filter{NameMatch: match.mode, Name: match.name}).bind(from)
		if err != nil || params.Get("param_name") != match.param {
			t.Fatalf("%s encoding: %q %v", match.mode, params.Get("param_name"), err)
		}
	}
}

func TestArchiveSearchPaginationAndLimits(t *testing.T) {
	const newest = `{"time":"2026-12-27T12:00:00.050Z","node":"peer","event_id":19,"client":"192.0.2.5","client_name":"laptop.lan","name":"example.test","route":"{\"resolver\":\"r1\"}"}`
	const older = `{"time":"2026-12-27T12:00:00.050Z","node":"local","event_id":20}`
	f := newFake(t, func(w http.ResponseWriter, _ *http.Request, in chRequest) {
		if in.params.Get("param_before_event_id") == "" {
			fmt.Fprintf(w, `{"data":[%s,%s]}`, newest, older)
		} else {
			fmt.Fprintf(w, `{"data":[%s]}`, older)
		}
	})
	a, cfg := testArchive(t, f)
	a.Configure(cfg, "secondary", "test-node")
	got, err := a.Search(t.Context(), SearchRequest{Limit: 1})
	if err != nil || len(got.Rows) != 1 || got.Rows[0].ID != 19 || got.Rows[0].ClientName != "laptop.lan" || got.Rows[0].Route == nil ||
		got.Rows[0].Route.Resolver != "r1" || got.Next == nil || got.Next.Node != "peer" || got.Next.EventID != 19 {
		t.Fatalf("first page: %+v %v", got, err)
	}
	in := f.next(t)
	if in.params.Get("param_limit") != "2" || !strings.Contains(in.sql, "ORDER BY time DESC, node DESC, event_id DESC") ||
		!strings.Contains(in.sql, "event_id, client, client_name,") {
		t.Fatalf("missing limit or sort: %s", in.sql)
	}
	next, err := a.Search(t.Context(), SearchRequest{Limit: 1, Before: got.Next})
	if err != nil || len(next.Rows) != 1 || next.Rows[0].ID != 20 || next.Next != nil {
		t.Fatalf("second page: %+v %v", next, err)
	}
	in = f.next(t)
	if !strings.Contains(in.sql, beforeCursor) || in.params.Get("param_before_time") != "1798372800050" ||
		in.params.Get("param_before_node") != "peer" || in.params.Get("param_before_event_id") != "19" {
		t.Fatalf("cursor not bound: %s / %v", in.sql, in.params)
	}
	var input InputError
	for _, limit := range []int{-1, 1001} {
		if _, err := a.Search(t.Context(), SearchRequest{Limit: limit}); !errors.As(err, &input) {
			t.Fatalf("search limit %d accepted: %v", limit, err)
		}
	}
}

func TestArchiveAggregationsAndStatus(t *testing.T) {
	const at = `"2026-12-27T12:00:00Z"`
	f := newFake(t, func(w http.ResponseWriter, _ *http.Request, in chRequest) {
		switch {
		case strings.Contains(in.sql, statusColumns):
			fmt.Fprintf(w, `{"data":[{"rows":5,"oldest":%s,"newest":%s}]}`, at, at)
		case strings.Contains(in.sql, "arrayJoin"):
			fmt.Fprintf(w, `{"data":[{"key":"answer","count":5,"first":%s,"last":%s}]}`, at, at)
		case strings.Contains(in.sql, "NOT IN"):
			fmt.Fprintf(w, `{"data":[{"key":"example.test","count":5,"first":%s}]}`, at)
		case strings.Contains(in.sql, "toStartOfInterval"):
			fmt.Fprintf(w, `{"data":[{"at":%s,"key":"cache","count":5,"avg_ms":0.5}]}`, at)
		default:
			http.Error(w, "unexpected SQL", 500)
		}
	})
	a, cfg := testArchive(t, f)
	a.Configure(cfg, "secondary", "test-node")
	status, err := a.Status(t.Context())
	if err != nil || !status.Enabled || !status.Reachable || status.Rows != 5 ||
		status.Oldest == nil || status.Newest == nil || status.LastOK == nil {
		t.Fatalf("status: %+v %v", status, err)
	}
	_ = f.next(t)
	top, err := a.Top(t.Context(), TopRequest{By: "answer", Limit: 500})
	if err != nil || len(top.Rows) != 1 || top.Rows[0].Count != 5 || top.Rows[0].Last == nil {
		t.Fatalf("top: %+v %v", top, err)
	}
	if in := f.next(t); in.params.Get("param_limit") != "500" {
		t.Fatal("missing top limit")
	}
	newKeys, err := a.NewKeys(t.Context(), NewRequest{By: "registered_domain", Since: *status.Oldest})
	if err != nil || len(newKeys.Rows) != 1 || newKeys.Rows[0].Key != "example.test" || newKeys.Rows[0].Last != nil {
		t.Fatalf("new: %+v %v", newKeys, err)
	}
	if in := f.next(t); !strings.Contains(in.sql, registered) ||
		!strings.Contains(in.sql, "ORDER BY first DESC, key ASC LIMIT {limit:UInt32}") ||
		in.params.Get("param_limit") != "500" || in.params.Get("max_result_rows") != "500" ||
		in.params.Get("param_retention_days") != "90" || in.params.Get("param_since") != "1798372800000" {
		t.Fatalf("new retention, limit or since missing: %s / %v", in.sql, in.params)
	}
	if _, err := a.NewKeys(t.Context(), NewRequest{By: "name", Since: *status.Oldest, Limit: 1000}); err != nil {
		t.Fatalf("new with max limit 1000 failed: %v", err)
	}
	if in := f.next(t); in.params.Get("param_limit") != "1000" || in.params.Get("max_result_rows") != "1000" {
		t.Fatalf("new explicit limit 1000 not bound: %v", in.params)
	}
	for _, badLimit := range []int{-1, 1001} {
		var input InputError
		if _, err := a.NewKeys(t.Context(), NewRequest{By: "name", Since: *status.Oldest, Limit: badLimit}); !errors.As(err, &input) {
			t.Fatalf("new limit %d accepted: %v", badLimit, err)
		}
	}
	series, err := a.Series(t.Context(), SeriesRequest{By: "source", StepSeconds: 60})
	if err != nil || len(series.Points) != 1 || series.Points[0].Key != "cache" || series.Points[0].AvgMS != .5 {
		t.Fatalf("series: %+v %v", series, err)
	}
	if in := f.next(t); in.params.Get("param_limit") != "2000" || in.params.Get("param_step_seconds") != "60" {
		t.Fatal("series limits missing")
	}
	var input InputError
	const hostile = "'; DROP TABLE x; --"
	for _, by := range []string{"", hostile} {
		if _, err := a.Top(t.Context(), TopRequest{By: by}); !errors.As(err, &input) {
			t.Fatalf("invalid group accepted: %v", err)
		}
	}
	if _, err := a.Top(t.Context(), TopRequest{By: "name", Limit: 501}); !errors.As(err, &input) {
		t.Fatalf("oversized top accepted: %v", err)
	}
	if _, err := a.Series(t.Context(), SeriesRequest{StepSeconds: 59}); !errors.As(err, &input) {
		t.Fatalf("short series step accepted: %v", err)
	}
}

func requireSQL(t *testing.T, in chRequest, clauses ...string) {
	t.Helper()
	for _, clause := range clauses {
		if !strings.Contains(in.sql, clause) {
			t.Errorf("missing %q in %s", clause, in.sql)
		}
	}
}

func TestArchiveClientGroupings(t *testing.T) {
	f := newFake(t, func(w http.ResponseWriter, _ *http.Request, in chRequest) {
		switch {
		case strings.Contains(in.sql, "uniqExact("):
			fmt.Fprint(w, `{"data":[{"key":"laptop.lan","client_name":"laptop.lan","client":"2001:db8::1","address_count":2,"count":5,"first":"2026-12-28T00:00:00Z","last":"2026-12-28T00:01:00Z"},{"key":"192.0.2.6","client":"192.0.2.6","address_count":1,"count":1}]}`)
		case strings.HasPrefix(in.sql, "SELECT client_name AS key"):
			fmt.Fprint(w, `{"data":[{"key":"laptop.lan","count":5}]}`)
		default:
			fmt.Fprint(w, `{"data":[{"key":"192.0.2.5","count":3},{"key":"2001:db8::1","count":2}]}`)
		}
	})
	a, cfg := testArchive(t, f)
	a.Configure(cfg, "secondary", "test-node")

	top, err := a.Top(t.Context(), TopRequest{By: "client_identity"})
	if err != nil || len(top.Rows) != 2 {
		t.Fatalf("client identity top: %+v %v", top, err)
	}
	named, unnamed := top.Rows[0], top.Rows[1]
	if named.Key != "laptop.lan" || named.ClientName != "laptop.lan" || named.Client != "2001:db8::1" ||
		named.AddressCount != 2 || named.Count != 5 || named.First.IsZero() || named.Last == nil ||
		unnamed.Key != "192.0.2.6" || unnamed.ClientName != "" || unnamed.AddressCount != 1 {
		t.Fatalf("client identity groups: %+v", top.Rows)
	}
	in := f.next(t)
	requireSQL(t, in, "if(notEmpty(lookup.client_name), lookup.client_name, lookup.client) AS key",
		"anyLast(lookup.client) AS client", "uniqExact(lookup.client) AS address_count",
		"min(time) AS first, max(time) AS last")

	since := time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)
	for _, by := range []string{"client_name", "client"} {
		top, err := a.Top(t.Context(), TopRequest{By: by})
		if err != nil {
			t.Fatal(err)
		}
		topQuery := f.next(t)
		newKeys, err := a.NewKeys(t.Context(), NewRequest{By: by, Since: since})
		if err != nil {
			t.Fatal(err)
		}
		newQuery := f.next(t)
		requireSQL(t, topQuery, "SELECT "+by+" AS key", "GROUP BY key")
		requireSQL(t, newQuery, "SELECT "+by+" AS key", "NOT IN (SELECT "+by+" FROM", "GROUP BY key")
		if by == "client_name" {
			requireSQL(t, topQuery, "AND notEmpty(client_name)")
			requireSQL(t, newQuery, "AND notEmpty(client_name)")
			if len(top.Rows) != 1 || top.Rows[0].Key != "laptop.lan" || len(newKeys.Rows) != 1 || newKeys.Rows[0].Key != "laptop.lan" {
				t.Fatalf("hostname groups: top=%+v new=%+v", top, newKeys)
			}
		} else if len(top.Rows) != 2 || len(newKeys.Rows) != 2 ||
			strings.Contains(topQuery.sql, "client_name") || strings.Contains(newQuery.sql, "client_name") {
			t.Fatalf("IP groups: top=%+v new=%+v", top, newKeys)
		}
	}
}

func TestArchiveOverview(t *testing.T) {
	f := newFake(t, func(w http.ResponseWriter, _ *http.Request, in chRequest) {
		switch {
		case strings.Contains(in.sql, "toStartOfInterval"):
			fmt.Fprint(w, `{"data":[
				{"at":"2026-12-28T12:00:00Z","total":10,"blocked":3,"blocked_by_protections":2,"blocked_by_lists_rules":1,"cached":2,"stale":1,"authoritative":1,"rewritten":1,"upstream":1,"failed":1,"refused":1,"ms_sum":20},
				{"at":"2026-12-28T12:02:00Z","total":2,"blocked":1,"blocked_by_lists_rules":1,"upstream":1,"ms_sum":52}
			]}`)
		case strings.Contains(in.sql, "address_count"):
			fmt.Fprint(w, `{"data":[{"client_name":"laptop.lan","client":"2001:db8::1","address_count":2,"count":12}]}`)
		case strings.Contains(in.sql, "resolver_operator"):
			fmt.Fprint(w, `{"data":[{"resolver":"r1","operator":"op","count":2,"avg_ms":13.5}]}`)
		case strings.Contains(in.sql, "AND source = 'blocked'"):
			key := "www.example.com"
			if strings.Contains(in.sql, registered) {
				key = "example.com"
			}
			fmt.Fprintf(w, `{"data":[{"key":%q,"count":4,"list":"Free Hosting Domains","protection":"free-hosting","rule":"||example.com^","source_count":1}]}`, key)
		default:
			key := "www.example.com"
			if strings.Contains(in.sql, registered) {
				key = "example.com"
			}
			fmt.Fprintf(w, `{"data":[{"key":%q,"count":12}]}`, key)
		}
	})
	a, cfg := testArchive(t, f)
	a.Configure(cfg, "secondary", "test-node")
	from := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	filter := Filter{From: from, To: from.Add(time.Hour - time.Nanosecond), ClientName: " Laptop.LAN. "}
	for _, tc := range []struct {
		mode, key, expr  string
		limit, wantLimit int
	}{
		{"", "www.example.com", "name", 0, 10},
		{"name", "www.example.com", "name", 1, 1},
		{"registered_domain", "example.com", registered, 50, 50},
	} {
		t.Run(tc.mode, func(t *testing.T) {
			out, err := a.Overview(t.Context(), OverviewRequest{Filter: filter, DomainMode: tc.mode, TopLimit: tc.limit})
			if err != nil {
				t.Fatal(err)
			}
			if out.From != from || out.To != from.Add(time.Hour) || out.StepSeconds != 60 || out.RetentionDays != 90 || len(out.Series) != 60 {
				t.Fatalf("overview bounds: %+v", out)
			}
			wantTotals := OverviewTotals{Total: 12, Blocked: 4, BlockedByProtections: 2, BlockedByListsRules: 2,
				Cached: 2, Stale: 1, Authoritative: 1, Rewritten: 1, Upstream: 2, Failed: 1, Refused: 1, AvgMS: 6}
			if out.Totals != wantTotals || out.Totals.Blocked != out.Totals.BlockedByProtections+out.Totals.BlockedByListsRules {
				t.Fatalf("overview totals: %+v", out.Totals)
			}
			if want := (OverviewBucket{At: from, Total: 10, Blocked: 3, BlockedByProtections: 2, Cached: 2, Authoritative: 2, Upstream: 1, Failed: 2, AvgMS: 2}); out.Series[0] != want {
				t.Fatalf("first series bucket: %+v", out.Series[0])
			}
			if out.Series[2].Total != 2 || out.Series[2].AvgMS != 26 {
				t.Fatalf("third series bucket: %+v", out.Series[2])
			}
			for i, bucket := range out.Series {
				at := from.Add(time.Duration(i) * time.Minute)
				if bucket.At != at || i != 0 && i != 2 && bucket != (OverviewBucket{At: at}) {
					t.Fatalf("series bucket %d: %+v", i, bucket)
				}
			}
			if len(out.TopClients) != 1 || out.TopClients[0] != (ClientGroup{ClientName: "laptop.lan", Client: "2001:db8::1", AddressCount: 2, Count: 12}) ||
				len(out.TopLookups) != 1 || out.TopLookups[0] != (DomainGroup{Key: tc.key, Count: 12}) ||
				len(out.TopBlocked) != 1 || out.TopBlocked[0] != (DomainGroup{Key: tc.key, Count: 4, List: "Free Hosting Domains", Protection: "free-hosting", Rule: "||example.com^", SourceCount: 1}) ||
				len(out.TopResolvers) != 1 || out.TopResolvers[0] != (ResolverGroup{Resolver: "r1", Operator: "op", Count: 2, AvgMS: 13.5}) {
				t.Fatalf("overview rankings: %+v", out)
			}

			series, clients, lookups, blocked, resolvers := f.next(t), f.next(t), f.next(t), f.next(t), f.next(t)
			requireSQL(t, series, "toStartOfInterval(time, toIntervalSecond({step_seconds:UInt32}), 'UTC')",
				"count() AS total", "countIf(source = 'blocked') AS blocked",
				"countIf(source = 'blocked' AND notEmpty(protection)) AS blocked_by_protections",
				"countIf(source = 'blocked' AND empty(protection)) AS blocked_by_lists_rules",
				"countIf(source IN ('cache', 'stale')) AS cached", "countIf(source = 'stale') AS stale",
				"countIf(source = 'authoritative') AS authoritative", "countIf(source = 'rewrite') AS rewritten",
				"countIf(source = 'upstream') AS upstream", "countIf(source = 'failed') AS failed",
				"countIf(source = 'refused') AS refused", "sum(toFloat64(ms)) AS ms_sum")
			if series.params.Get("max_result_rows") != "120" || series.params.Get("param_step_seconds") != "60" {
				t.Fatalf("bucket limit or step missing: %v", series.params)
			}
			requireSQL(t, clients, "GROUP BY if(notEmpty(lookup.client_name), lookup.client_name, lookup.client)",
				"anyLast(lookup.client) AS client", "uniqExact(lookup.client) AS address_count", "ORDER BY count DESC, client_name ASC, client ASC")
			requireSQL(t, lookups, "SELECT "+tc.expr+" AS key", "ORDER BY count DESC, key ASC")
			requireSQL(t, blocked, "SELECT "+tc.expr+" AS k", "argMax(b.list, b.time) AS list", "argMax(b.protection, b.time) AS protection",
				"argMax(b.rule, b.time) AS rule", "AS source_count", "AND source = 'blocked'", "ORDER BY count DESC, key ASC")
			if strings.Contains(lookups.sql, "AND source = 'blocked'") {
				t.Fatal("all lookup ranking restricted to blocked lookups")
			}
			requireSQL(t, resolvers, "source = 'upstream' AND notEmpty(JSONExtractString(route, 'resolver'))",
				"anyLast(JSONExtractString(route, 'resolver_operator')) AS operator", "avg(toFloat64(ms)) AS avg_ms",
				"GROUP BY resolver ORDER BY count DESC, resolver ASC")
			if strings.Contains(resolvers.sql, "rtt_ms") {
				t.Fatal("resolver latency must come from lookup ms")
			}
			for _, query := range []chRequest{series, clients, lookups, blocked, resolvers} {
				requireSQL(t, query, timeRange, "client_name = {client_name:String}")
				if query.user != "reader" || query.key != "read-key" || query.params.Get("readonly") != "1" ||
					query.params.Get("param_client_name") != "laptop.lan" ||
					query.params.Get("param_from") != millisCeil(out.From) || query.params.Get("param_to") != millisCeil(out.To) {
					t.Fatalf("missing read credentials or filter parameters: %s / %v", query.sql, query.params)
				}
			}
			for _, query := range []chRequest{clients, lookups, blocked, resolvers} {
				requireSQL(t, query, "LIMIT {limit:UInt32}")
				want := strconv.Itoa(tc.wantLimit)
				if query.params.Get("param_limit") != want || query.params.Get("max_result_rows") != want {
					t.Fatalf("top limit must be %s: %s / %v", want, query.sql, query.params)
				}
			}
		})
	}
}

func TestArchiveOverviewEmptyAndAlignedRanges(t *testing.T) {
	f := newFake(t, nil)
	a, cfg := testArchive(t, f)
	a.Configure(cfg, "secondary", "test-node")
	from := time.Date(2026, 12, 28, 12, 0, 30, 0, time.UTC)
	for _, tc := range []struct {
		span   time.Duration
		step   uint32
		points int
	}{
		{time.Hour, 60, 61},
		{2 * time.Hour, 300, 25}, // 60-second intervals would cover 121 buckets.
		{90 * 24 * time.Hour, 86400, 91},
		{3 * 365 * 24 * time.Hour, 0, 0},
	} {
		t.Run(tc.span.String(), func(t *testing.T) {
			out, err := a.Overview(t.Context(), OverviewRequest{Filter: Filter{From: from, To: from.Add(tc.span)}})
			if err != nil {
				t.Fatal(err)
			}
			if out.Totals != (OverviewTotals{}) || out.TopClients == nil || out.TopLookups == nil || out.TopBlocked == nil || out.TopResolvers == nil {
				t.Fatalf("empty overview: %+v", out)
			}
			if out.StepSeconds < 60 || out.StepSeconds%60 != 0 || len(out.Series) == 0 || len(out.Series) > 120 ||
				tc.step != 0 && (out.StepSeconds != tc.step || len(out.Series) != tc.points) {
				t.Fatalf("step %d produced %d points", out.StepSeconds, len(out.Series))
			}
			step := time.Duration(out.StepSeconds) * time.Second
			for i, bucket := range out.Series {
				if bucket.At.Unix()%int64(out.StepSeconds) != 0 || bucket != (OverviewBucket{At: bucket.At}) ||
					i > 0 && bucket.At.Sub(out.Series[i-1].At) != step {
					t.Fatalf("empty bucket %d: %+v", i, bucket)
				}
			}
			first, last := out.Series[0].At, out.Series[len(out.Series)-1].At
			if first.After(out.From) || !first.Add(step).After(out.From) || !last.Before(out.To) || last.Add(step).Before(out.To) {
				t.Fatalf("bucket coverage %s to %s for %s to %s", first, last, out.From, out.To)
			}
			for range 5 {
				_ = f.next(t)
			}
		})
	}
	out, err := a.Overview(t.Context(), OverviewRequest{Filter: Filter{From: from.Add(time.Nanosecond), To: from.Add(2 * time.Nanosecond)}})
	if err != nil || !out.From.Equal(out.To) || out.Series == nil || len(out.Series) != 0 {
		t.Fatalf("range empty after rounding: %+v %v", out, err)
	}
}

func TestArchiveOverviewInputErrors(t *testing.T) {
	f := newFake(t, nil)
	a, cfg := testArchive(t, f)
	a.Configure(cfg, "secondary", "test-node")
	for _, req := range []OverviewRequest{
		{DomainMode: "client"},
		{TopLimit: -1},
		{TopLimit: 51},
		{Filter: Filter{ClientCIDR: "laptop.lan"}},
	} {
		var input InputError
		if _, err := a.Overview(t.Context(), req); !errors.As(err, &input) {
			t.Fatalf("request %+v: expected an InputError, got %v", req, err)
		}
		if req.DomainMode != "" && input.Error() != "domain_mode must be name or registered_domain" {
			t.Fatalf("domain_mode error: %v", input)
		}
	}
	select {
	case query := <-f.requests:
		t.Fatalf("invalid input reached ClickHouse: %s", query.sql)
	default:
	}
}

func TestArchiveReadsFallbackWhenClientNameColumnMissing(t *testing.T) {
	f := newFake(t, func(w http.ResponseWriter, _ *http.Request, req chRequest) {
		sql := req.sql
		if strings.Contains(sql, "client_name") && !strings.Contains(sql, "'' AS client_name") {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte("Code: 47. DB::Exception: Missing columns: 'client_name' while processing query. (UNKNOWN_IDENTIFIER)"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.Contains(sql, "SELECT time, node, event_id, client, view"):
			_, _ = w.Write([]byte(`{"data":[{"time":"2026-12-28T00:00:00.000Z","node":"n1","event_id":1,"client":"10.0.0.5","view":"lan","listener":"dns","transport":"udp","name":"example.com","type":"A","rcode":"NOERROR","source":"cache","rule":"","list":"","protection":"","answers":[],"route":"","ms":0.3,"error":""}]}`))
		case strings.Contains(sql, "countIf(source = 'blocked')"):
			_, _ = w.Write([]byte(`{"data":[{"at":"2026-12-28T00:00:00.000Z","total":2,"blocked":0,"blocked_by_protections":0,"blocked_by_lists_rules":0,"cached":2,"stale":0,"authoritative":0,"rewritten":0,"upstream":0,"failed":0,"refused":0,"ms_sum":1.0}]}`))
		case strings.Contains(sql, "'' AS client_name"):
			_, _ = w.Write([]byte(`{"data":[{"key":"10.0.0.5","client_name":"","client":"10.0.0.5","address_count":1,"count":2,"first":"2026-12-28T00:00:00.000Z","last":"2026-12-28T00:01:00.000Z"}]}`))
		default:
			_, _ = w.Write([]byte(`{"data":[]}`))
		}
	})
	a, cfg := testArchive(t, f)
	a.Configure(cfg, "secondary", "test-node")

	res, err := a.Search(t.Context(), SearchRequest{Limit: 10})
	if err != nil || len(res.Rows) != 1 || res.Rows[0].Client != "10.0.0.5" {
		t.Fatalf("Search fallback = %+v, %v", res, err)
	}
	top, err := a.Top(t.Context(), TopRequest{By: "client_identity", Limit: 10})
	if err != nil || len(top.Rows) != 1 || top.Rows[0].Client != "10.0.0.5" {
		t.Fatalf("Top(client_identity) fallback = %+v, %v", top, err)
	}
	day := time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)
	ov, err := a.Overview(t.Context(), OverviewRequest{Filter: Filter{From: day, To: day.Add(24 * time.Hour)}})
	if err != nil || ov.Totals.Total != 2 || len(ov.TopClients) != 1 || ov.TopClients[0].Client != "10.0.0.5" {
		t.Fatalf("Overview fallback = %+v, %v", ov, err)
	}

	var input InputError
	if _, err := a.Search(t.Context(), SearchRequest{Filter: Filter{ClientName: "laptop.lan"}}); !errors.As(err, &input) {
		t.Fatalf("expected InputError when filtering by missing client_name, got %v", err)
	}
	if _, err := a.Top(t.Context(), TopRequest{By: "client_name"}); !errors.As(err, &input) {
		t.Fatalf("expected InputError when grouping by missing client_name, got %v", err)
	}
}

func TestArchiveSearchDNSSECOutcome(t *testing.T) {
	f := newFake(t, func(w http.ResponseWriter, _ *http.Request, in chRequest) {
		if strings.Contains(in.sql, "verdict, do, cd, ad, ede") {
			fmt.Fprint(w, `{"data":[{"event_id":1,"verdict":"bogus","do":true,"cd":false,"ad":true,"ede":[0,65535]},{"event_id":2,"verdict":"","do":false,"cd":false,"ad":false,"ede":[]}]}`)
			return
		}
		fmt.Fprint(w, `{"data":[{"event_id":1},{"event_id":2}]}`)
	})
	a, cfg := testArchive(t, f)
	a.Configure(cfg, "secondary", "test-node")
	at := time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)
	res, err := a.Search(t.Context(), SearchRequest{Filter: Filter{From: at, To: at.Add(time.Hour)}})
	if err != nil || len(res.Rows) != 2 {
		t.Fatalf("Search = %+v, %v", res, err)
	}
	row, old := res.Rows[0], res.Rows[1]
	if row.Verdict != "bogus" || !row.DO || row.CD || !row.AD || len(row.EDE) != 2 || row.EDE[0] != 0 || row.EDE[1] != 65535 {
		t.Fatalf("Search DNSSEC outcome = %+v", row.DNSSECOutcome)
	}
	if old.Verdict != "" || old.DO || old.CD || old.AD || len(old.EDE) != 0 {
		t.Fatalf("Search old row DNSSEC outcome = %+v", old.DNSSECOutcome)
	}
}

func TestArchiveTopFiltersBogusByName(t *testing.T) {
	f := newFake(t, nil)
	a, cfg := testArchive(t, f)
	a.Configure(cfg, "secondary", "test-node")
	var req TopRequest
	if err := json.Unmarshal([]byte(`{"by":"name","filter":{"from":"2026-12-28T00:00:00Z","to":"2026-12-28T01:00:00Z","verdict":"bogus","ede":0}}`), &req); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Top(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	in := f.next(t)
	requireSQL(t, in, "SELECT name AS key", "verdict = {verdict:String}", "has(ede, {ede:UInt16})", "GROUP BY key")
	if in.params.Get("param_verdict") != "bogus" || in.params.Get("param_ede") != "0" {
		t.Fatalf("unexpected DNSSEC parameters: %v", in.params)
	}
}

func TestArchiveOverviewCountsBogus(t *testing.T) {
	f := newFake(t, func(w http.ResponseWriter, _ *http.Request, in chRequest) {
		if strings.Contains(in.sql, "countIf(verdict = 'bogus') AS bogus") {
			fmt.Fprint(w, `{"data":[{"at":"2026-12-28T00:00:00Z","total":4,"failed":2,"refused":1,"bogus":2},{"at":"2026-12-28T00:01:00Z","total":2,"failed":1,"bogus":1}]}`)
			return
		}
		fmt.Fprint(w, `{"data":[]}`)
	})
	a, cfg := testArchive(t, f)
	a.Configure(cfg, "secondary", "test-node")
	at := time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)
	out, err := a.Overview(t.Context(), OverviewRequest{Filter: Filter{From: at, To: at.Add(3 * time.Minute)}})
	if err != nil || len(out.Series) != 3 {
		t.Fatalf("Overview = %+v, %v", out, err)
	}
	if out.Totals.Failed != 3 || out.Totals.Refused != 1 || out.Series[0].Failed != 3 ||
		out.Totals.Bogus != 3 || out.Series[0].Bogus != 2 || out.Series[1].Bogus != 1 || out.Series[2].Bogus != 0 {
		t.Fatalf("Overview counts = %+v", out)
	}
}

func TestArchiveReadsFallbackWhenDNSSECColumnsMissing(t *testing.T) {
	for _, missingClientName := range []bool{false, true} {
		t.Run(fmt.Sprintf("missing_client_name=%t", missingClientName), func(t *testing.T) {
			f := newFake(t, func(w http.ResponseWriter, _ *http.Request, in chRequest) {
				sql := in.sql
				var missing []string
				if missingClientName && strings.Contains(sql, "client_name") && !strings.Contains(sql, "'' AS client_name") {
					missing = append(missing, "'client_name'")
				}
				if strings.Contains(sql, "verdict") {
					missing = append(missing, "'verdict'")
				}
				if strings.Contains(sql, "has(ede,") {
					missing = append(missing, "'ede'")
				}
				if len(missing) > 0 {
					w.Header().Set("X-ClickHouse-Exception-Code", "47")
					http.Error(w, "Missing columns: "+strings.Join(missing, " ")+" while processing query: "+sql, http.StatusBadRequest)
					return
				}
				switch {
				case strings.HasPrefix(sql, "SELECT time, node, event_id"):
					if strings.Contains(sql, "client, client_name") {
						fmt.Fprint(w, `{"data":[{"event_id":1,"client_name":"laptop.lan"}]}`)
					} else {
						fmt.Fprint(w, `{"data":[{"event_id":1}]}`)
					}
				case strings.Contains(sql, "countIf(source = 'blocked')"):
					fmt.Fprint(w, `{"data":[{"at":"2026-12-28T00:00:00Z","total":1,"failed":1}]}`)
				default:
					fmt.Fprint(w, `{"data":[]}`)
				}
			})
			a, cfg := testArchive(t, f)
			a.Configure(cfg, "secondary", "test-node")
			at := time.Date(2026, 12, 28, 0, 0, 0, 0, time.UTC)
			base := Filter{From: at, To: at.Add(time.Minute)}
			wantClientName := "laptop.lan"
			if missingClientName {
				wantClientName = ""
			}
			res, err := a.Search(t.Context(), SearchRequest{Filter: base})
			if err != nil || len(res.Rows) != 1 || res.Rows[0].Verdict != "" || res.Rows[0].ClientName != wantClientName {
				t.Fatalf("Search fallback = %+v, %v", res, err)
			}
			out, err := a.Overview(t.Context(), OverviewRequest{Filter: base})
			if err != nil || out.Totals.Total != 1 || out.Totals.Bogus != 0 || len(out.Series) != 1 || out.Series[0].Failed != 1 || out.Series[0].Bogus != 0 {
				t.Fatalf("Overview fallback = %+v, %v", out, err)
			}
			for _, condition := range []string{`"verdict":"bogus"`, `"ede":6`} {
				filter := base
				if err := json.Unmarshal([]byte("{"+condition+"}"), &filter); err != nil {
					t.Fatal(err)
				}
				_, searchErr := a.Search(t.Context(), SearchRequest{Filter: filter})
				_, topErr := a.Top(t.Context(), TopRequest{Filter: filter, By: "name"})
				_, overviewErr := a.Overview(t.Context(), OverviewRequest{Filter: filter})
				_, newErr := a.NewKeys(t.Context(), NewRequest{Filter: filter, By: "name", Since: at})
				_, seriesErr := a.Series(t.Context(), SeriesRequest{Filter: filter, StepSeconds: 60})
				for _, err := range []error{searchErr, topErr, overviewErr, newErr, seriesErr} {
					var input InputError
					if !errors.As(err, &input) {
						t.Errorf("expected InputError for %s, got %v", condition, err)
					}
				}
			}
		})
	}
}
