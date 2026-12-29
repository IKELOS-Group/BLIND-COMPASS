package archive

import (
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"blind-compass/internal/model"
)

func tableName(cfg model.ArchiveConfig) string {
	if !model.ValidArchiveIdentifier(cfg.Database) || !model.ValidArchiveIdentifier(cfg.Table) {
		return ""
	}
	return "`" + cfg.Database + "`.`" + cfg.Table + "`"
}

func createTable(table string, days int) string {
	return fmt.Sprintf(`CREATE TABLE IF NOT EXISTS %s (
    time DateTime64(3, 'UTC'),
    node LowCardinality(String),
    event_id UInt64,
    client String,
    client_name String DEFAULT '',
    view LowCardinality(String),
    listener LowCardinality(String),
    transport LowCardinality(String),
    name String,
    type LowCardinality(String),
    rcode LowCardinality(String),
    source LowCardinality(String),
    rule String,
    list LowCardinality(String),
    protection LowCardinality(String),
    answers Array(String),
    route String,
    ms Float32,
    error String,
    verdict LowCardinality(String) DEFAULT '',
    do Bool DEFAULT false,
    cd Bool DEFAULT false,
    ad Bool DEFAULT false,
    ede Array(UInt16) DEFAULT []
) ENGINE = MergeTree
PARTITION BY toDate(time)
ORDER BY (time, node)
TTL time + INTERVAL %d DAY
SETTINGS non_replicated_deduplication_window = 40000`, table, days)
}

func addClientNameColumn(table string) string {
	return "ALTER TABLE " + table + " ADD COLUMN IF NOT EXISTS client_name String DEFAULT '' AFTER client"
}

func addDNSSECColumns(table string) string {
	return "ALTER TABLE " + table + ` ADD COLUMN IF NOT EXISTS verdict LowCardinality(String) DEFAULT '',
    ADD COLUMN IF NOT EXISTS do Bool DEFAULT false,
    ADD COLUMN IF NOT EXISTS cd Bool DEFAULT false,
    ADD COLUMN IF NOT EXISTS ad Bool DEFAULT false,
    ADD COLUMN IF NOT EXISTS ede Array(UInt16) DEFAULT []`
}

func modifyTTL(table string, days int) string {
	return "ALTER TABLE " + table + " MODIFY TTL time + INTERVAL " + strconv.Itoa(days) + " DAY"
}

func insertRows(table string) string {
	return "INSERT INTO " + table + " FORMAT JSONEachRow"
}

const (
	statusColumns  = "count() AS rows, minOrNull(time) AS oldest, maxOrNull(time) AS newest"
	timeRange      = "time >= fromUnixTimestamp64Milli({from:Int64}, 'UTC') AND time < fromUnixTimestamp64Milli({to:Int64}, 'UTC')"
	beforeCursor   = "(time, node, event_id) < (fromUnixTimestamp64Milli({before_time:Int64}, 'UTC'), {before_node:String}, {before_event_id:UInt64})"
	registered     = "if(empty(cutToFirstSignificantSubdomainWithWWW(name)), name, cutToFirstSignificantSubdomainWithWWW(name))"
	clientIdentity = "if(notEmpty(lookup.client_name), lookup.client_name, lookup.client)"
)

func statusSQL(table string) string {
	return "SELECT " + statusColumns + " FROM " + table + " FORMAT JSON"
}

func searchSQL(table, where string, withClientName, withDNSSEC bool) string {
	cols := "time, node, event_id, client"
	if withClientName {
		cols += ", client_name"
	}
	cols += ", view, listener, transport, name, type, rcode, source, rule, list, protection, answers, route, ms, error"
	if withDNSSEC {
		cols += ", verdict, do, cd, ad, ede"
	}
	return "SELECT " + cols + " FROM " + table +
		" WHERE " + where + " ORDER BY time DESC, node DESC, event_id DESC LIMIT {limit:UInt32} FORMAT JSON"
}

func topSQL(table, where, key string) string {
	if key == clientIdentity {
		return clientGroupsSQL(table, where, true)
	}
	if key == "client_name" {
		where += " AND notEmpty(client_name)"
	}
	return "SELECT " + key + " AS key, count() AS count, min(time) AS first, max(time) AS last FROM " + table +
		" WHERE " + where + " GROUP BY key ORDER BY count DESC, key ASC LIMIT {limit:UInt32} FORMAT JSON"
}

func newSQL(table, where, key string) string {
	if key == "client_name" {
		where += " AND notEmpty(client_name)"
	}
	return "SELECT " + key + " AS key, count() AS count, min(time) AS first FROM " + table +
		" WHERE " + where + " AND time >= fromUnixTimestamp64Milli({since:Int64}, 'UTC')" +
		" AND key NOT IN (SELECT " + key + " FROM " + table +
		" WHERE time >= now64(3, 'UTC') - toIntervalDay({retention_days:UInt16}) AND time < fromUnixTimestamp64Milli({since:Int64}, 'UTC'))" +
		" GROUP BY key ORDER BY first DESC, key ASC LIMIT {limit:UInt32} FORMAT JSON"
}

func seriesSQL(table, where, key string) string {
	return "SELECT toStartOfInterval(time, toIntervalSecond({step_seconds:UInt32}), 'UTC') AS at, " +
		key + " AS key, count() AS count, avg(ms) AS avg_ms FROM " + table +
		" WHERE " + where + " GROUP BY at, key ORDER BY at ASC, key ASC LIMIT {limit:UInt32} FORMAT JSON"
}

func overviewBucketsSQL(table, where string, withDNSSEC bool) string {
	verdicts := ""
	if withDNSSEC {
		verdicts = "\n    countIf(verdict = 'bogus') AS bogus,\n    countIf(verdict = 'secure') AS secure,"
	}
	return `SELECT toStartOfInterval(time, toIntervalSecond({step_seconds:UInt32}), 'UTC') AS at,
    count() AS total,
    countIf(source = 'blocked') AS blocked,
    countIf(source = 'blocked' AND notEmpty(protection)) AS blocked_by_protections,
    countIf(source = 'blocked' AND empty(protection)) AS blocked_by_lists_rules,
    countIf(source IN ('cache', 'stale')) AS cached,
    countIf(source = 'stale') AS stale,
    countIf(source = 'authoritative') AS authoritative,
    countIf(source = 'rewrite') AS rewritten,
    countIf(source = 'upstream') AS upstream,
    countIf(source = 'failed') AS failed,
    countIf(source = 'refused') AS refused,` + verdicts + `
    sum(toFloat64(ms)) AS ms_sum FROM ` + table +
		" WHERE " + where + " GROUP BY at ORDER BY at ASC FORMAT JSON"
}

func clientGroupsSQL(table, where string, withTimes bool) string {
	cols := "if(notEmpty(lookup.client_name), lookup.client_name, '') AS client_name, anyLast(lookup.client) AS client, " +
		"uniqExact(lookup.client) AS address_count, count() AS count"
	order := "client_name ASC, client ASC"
	if withTimes {
		cols = clientIdentity + " AS key, " + cols + ", min(time) AS first, max(time) AS last"
		order = "key ASC"
	}
	// Keep source columns qualified so ClickHouse does not substitute output
	// aliases, and scope the filter to the original columns before grouping.
	return "SELECT " + cols + " FROM (SELECT client_name, client, time FROM " + table + " WHERE " + where + ") AS lookup" +
		" GROUP BY " + clientIdentity + ", client_name ORDER BY count DESC, " + order + " LIMIT {limit:UInt32} FORMAT JSON"
}

func clientGroupsLegacySQL(table, where string, withTimes bool) string {
	cols := "'' AS client_name, client, toUInt64(1) AS address_count, count() AS count"
	if withTimes {
		cols = "client AS key, " + cols + ", min(time) AS first, max(time) AS last"
	}
	return "SELECT " + cols + " FROM " + table + " WHERE " + where +
		" GROUP BY client ORDER BY count DESC, client ASC LIMIT {limit:UInt32} FORMAT JSON"
}

func overviewDomainsSQL(table, where, key string) string {
	return "SELECT " + key + " AS key, count() AS count FROM " + table +
		" WHERE " + where + " GROUP BY key ORDER BY count DESC, key ASC LIMIT {limit:UInt32} FORMAT JSON"
}

func overviewBlockedSQL(table, where, key string) string {
	return "SELECT b.k AS key, count() AS count, " +
		"argMax(b.list, b.time) AS list, argMax(b.protection, b.time) AS protection, argMax(b.rule, b.time) AS rule, " +
		"uniqExact(concat(b.protection, ':', b.list)) AS source_count " +
		"FROM (SELECT " + key + " AS k, list, protection, rule, time FROM " + table + " WHERE " + where + " AND source = 'blocked') AS b " +
		"GROUP BY b.k ORDER BY count DESC, key ASC LIMIT {limit:UInt32} FORMAT JSON"
}

func overviewResolversSQL(table, where string) string {
	const resolver = "JSONExtractString(route, 'resolver')"
	return "SELECT " + resolver + " AS resolver, anyLast(JSONExtractString(route, 'resolver_operator')) AS operator, " +
		"count() AS count, avg(toFloat64(ms)) AS avg_ms FROM " + table +
		" WHERE " + where + " AND source = 'upstream' AND notEmpty(" + resolver + ")" +
		" GROUP BY resolver ORDER BY count DESC, resolver ASC LIMIT {limit:UInt32} FORMAT JSON"
}

func topKey(by string) (string, bool) {
	switch by {
	case "name", "client", "client_name", "view", "node", "type", "rcode", "source", "rule", "list", "protection":
		return by, true
	case "client_identity":
		return clientIdentity, true
	case "answer":
		return "arrayJoin(arrayDistinct(answers))", true
	case "registered_domain":
		return registered, true
	}
	return "", false
}

func newKey(by string) (string, bool) {
	switch by {
	case "name", "client", "client_name":
		return by, true
	case "registered_domain":
		return registered, true
	}
	return "", false
}

func seriesKey(by string) (string, bool) {
	switch by {
	case "":
		return "''", true
	case "node", "source", "view", "rcode":
		return by, true
	}
	return "", false
}

func filterSQL(f Filter, name string, params url.Values) string {
	clauses := []string{timeRange}
	for _, field := range []struct {
		name, value, clause string
	}{
		{"client", f.Client, "client = {client:String}"},
		{"client_name", f.ClientName, "client_name = {client_name:String}"},
		{"client_cidr", f.ClientCIDR, "isIPAddressInRange(client, {client_cidr:String})"},
		{"view", f.View, "view = {view:String}"},
		{"verdict", f.Verdict, "verdict = {verdict:String}"},
		{"rule", f.Rule, "rule = {rule:String}"},
		{"list", f.List, "list = {list:String}"},
		{"protection", f.Protection, "protection = {protection:String}"},
		{"answer", f.Answer, "has(answers, {answer:String})"},
		{"route", f.Route, "(route = {route:String} OR JSONExtractString(route, 'resolver') = {route:String})"},
	} {
		if field.value != "" {
			stringParam(params, field.name, field.value)
			clauses = append(clauses, field.clause)
		}
	}
	for _, field := range []struct {
		name, clause string
		values       []string
	}{
		{"nodes", "has(JSONExtract({nodes:String}, 'Array(String)'), node)", f.Nodes},
		{"types", "has(JSONExtract({types:String}, 'Array(String)'), type)", f.Types},
		{"rcodes", "has(JSONExtract({rcodes:String}, 'Array(String)'), rcode)", f.Rcodes},
		{"sources", "has(JSONExtract({sources:String}, 'Array(String)'), source)", f.Sources},
	} {
		if len(field.values) != 0 {
			stringListParam(params, field.name, field.values)
			clauses = append(clauses, field.clause)
		}
	}
	if f.EDE != nil {
		params.Set("param_ede", strconv.FormatUint(uint64(*f.EDE), 10))
		clauses = append(clauses, "has(ede, {ede:UInt16})")
	}
	if name != "" {
		stringParam(params, "name", name)
		switch f.NameMatch {
		case "suffix":
			clauses = append(clauses, "(name = {name:String} OR endsWith(name, concat('.', {name:String})))")
		case "wildcard", "regex":
			clauses = append(clauses, "match(name, {name:String})")
		default:
			clauses = append(clauses, "name = {name:String}")
		}
	}
	return strings.Join(clauses, " AND ")
}
