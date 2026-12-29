package archive

import (
	"context"
	"math"
	"strconv"
	"time"
)

type OverviewRequest struct {
	Filter     Filter `json:"filter"`
	DomainMode string `json:"domain_mode,omitempty"` // "" / "name" (default) or "registered_domain"
	TopLimit   int    `json:"top_limit,omitempty"`   // default 10, max 50
}

type OverviewTotals struct {
	Total                uint64  `json:"total"`
	Blocked              uint64  `json:"blocked"`                // source = 'blocked'
	BlockedByProtections uint64  `json:"blocked_by_protections"` // source = 'blocked' AND protection != ''
	BlockedByListsRules  uint64  `json:"blocked_by_lists_rules"` // source = 'blocked' AND protection = ''
	Cached               uint64  `json:"cached"`                 // source IN ('cache', 'stale')
	Stale                uint64  `json:"stale"`                  // source = 'stale'
	Authoritative        uint64  `json:"authoritative"`          // source = 'authoritative'
	Rewritten            uint64  `json:"rewritten"`              // source = 'rewrite'
	Upstream             uint64  `json:"upstream"`               // source = 'upstream'
	Failed               uint64  `json:"failed"`                 // source = 'failed'
	Refused              uint64  `json:"refused"`                // source = 'refused'
	Secure               uint64  `json:"secure"`                 // verdict = 'secure'
	Bogus                uint64  `json:"bogus"`                  // verdict = 'bogus'
	AvgMS                float64 `json:"avg_ms"`                 // mean ms across all lookups (0 when total == 0)
}

type OverviewBucket struct {
	At                   time.Time `json:"at"`
	Total                uint64    `json:"total"`
	Blocked              uint64    `json:"blocked"`
	BlockedByProtections uint64    `json:"blocked_by_protections"`
	Cached               uint64    `json:"cached"`        // cache + stale
	Authoritative        uint64    `json:"authoritative"` // authoritative + rewrite
	Upstream             uint64    `json:"upstream"`
	Failed               uint64    `json:"failed"` // failed + refused
	Bogus                uint64    `json:"bogus"`
	AvgMS                float64   `json:"avg_ms"`
}

type ClientGroup struct {
	ClientName   string `json:"client_name"`   // non-empty when rolled up by recorded hostname
	Client       string `json:"client"`        // representative/latest IP
	AddressCount uint64 `json:"address_count"` // distinct client IPs in this group (>= 1)
	Count        uint64 `json:"count"`
}

type DomainGroup struct {
	Key         string `json:"key"`
	Count       uint64 `json:"count"`
	List        string `json:"list,omitempty"`
	Protection  string `json:"protection,omitempty"`
	Rule        string `json:"rule,omitempty"`
	SourceCount uint64 `json:"source_count,omitempty"`
}

type ResolverGroup struct {
	Resolver string  `json:"resolver"`
	Operator string  `json:"operator"`
	Count    uint64  `json:"count"`
	AvgMS    float64 `json:"avg_ms"` // mean lookup ms over source = 'upstream' rows for this resolver
}

type OverviewResult struct {
	From            time.Time        `json:"from"`
	To              time.Time        `json:"to"`
	StepSeconds     uint32           `json:"step_seconds"`
	RetentionDays   int              `json:"retention_days"`
	Totals          OverviewTotals   `json:"totals"`
	Series          []OverviewBucket `json:"series"`
	TopClients      []ClientGroup    `json:"top_clients"`
	TopLookups      []DomainGroup    `json:"top_lookups"`
	TopBlocked      []DomainGroup    `json:"top_blocked"`
	TopResolvers    []ResolverGroup  `json:"top_resolvers"`
	DNSSECAvailable bool             `json:"dnssec_available"`
}

func (a *Archive) Overview(ctx context.Context, req OverviewRequest) (OverviewResult, error) {
	now := time.Now()
	f := req.Filter.WithDefaultRange(now)
	where, params, err := f.bind(now)
	if err != nil {
		return OverviewResult{}, err
	}
	var domainKey string
	switch req.DomainMode {
	case "", "name":
		domainKey = "name"
	case "registered_domain":
		domainKey = registered
	default:
		return OverviewResult{}, invalid("domain_mode must be name or registered_domain")
	}
	limit, err := resultLimit(req.TopLimit, 10, 50)
	if err != nil {
		return OverviewResult{}, err
	}
	s, err := a.active()
	if err != nil {
		return OverviewResult{}, err
	}
	out := OverviewResult{From: RoundTime(f.From), To: RoundTime(f.To), RetentionDays: s.cfg.RetentionDays, DNSSECAvailable: true}
	out.StepSeconds = overviewStep(out.From, out.To)
	params.Set("param_step_seconds", strconv.FormatUint(uint64(out.StepSeconds), 10))
	rows, err := readRows[overviewBucketRow](ctx, s, overviewBucketsSQL(s.table, where, true), params, maxOverviewBuckets)
	if isMissingColumnErr(err, "verdict") {
		out.DNSSECAvailable = false
		rows, err = readRows[overviewBucketRow](ctx, s, overviewBucketsSQL(s.table, where, false), params, maxOverviewBuckets)
	}
	if isMissingColumnErr(err, "client_name") && f.ClientName != "" {
		return OverviewResult{}, invalid("Lookup Archive table does not have client_name yet; upgrade or grant ALTER ADD COLUMN on the Primary")
	}
	if err != nil {
		return OverviewResult{}, err
	}
	out.fillSeries(rows)

	params.Del("param_step_seconds")
	params.Set("param_limit", strconv.Itoa(limit))
	out.TopClients, err = readRows[ClientGroup](ctx, s, clientGroupsSQL(s.table, where, false), params, limit)
	if isMissingColumnErr(err, "client_name") {
		if f.ClientName != "" {
			return OverviewResult{}, invalid("Lookup Archive table does not have client_name yet; upgrade or grant ALTER ADD COLUMN on the Primary")
		}
		out.TopClients, err = readRows[ClientGroup](ctx, s, clientGroupsLegacySQL(s.table, where, false), params, limit)
	}
	if err != nil {
		return OverviewResult{}, err
	}
	out.TopLookups, err = readRows[DomainGroup](ctx, s, overviewDomainsSQL(s.table, where, domainKey), params, limit)
	if err != nil {
		return OverviewResult{}, err
	}
	out.TopBlocked, err = readRows[DomainGroup](ctx, s, overviewBlockedSQL(s.table, where, domainKey), params, limit)
	if err != nil {
		return OverviewResult{}, err
	}
	out.TopResolvers, err = readRows[ResolverGroup](ctx, s, overviewResolversSQL(s.table, where), params, limit)
	if err != nil {
		return OverviewResult{}, err
	}
	return out, nil
}

const maxOverviewBuckets = 120

func overviewStep(from, to time.Time) uint32 {
	if !from.Before(to) {
		return 60
	}
	// Count both partial buckets on UTC-aligned boundaries.
	first, last := from.Unix(), to.Add(-time.Millisecond).Unix()
	fits := func(step int64) bool {
		return (bucketStart(last, step)-bucketStart(first, step))/step+1 <= maxOverviewBuckets
	}
	for _, step := range [...]int64{60, 300, 900, 1800, 3600, 7200, 14400, 21600, 43200, 86400} {
		if fits(step) {
			return uint32(step)
		}
	}
	span := last - first + 1
	step := ((span+maxOverviewBuckets-1)/maxOverviewBuckets + 59) / 60 * 60
	if !fits(step) {
		// Allow one additional bucket for alignment of the partial edges.
		step = ((span+maxOverviewBuckets-2)/(maxOverviewBuckets-1) + 59) / 60 * 60
	}
	return uint32(step)
}

func bucketStart(seconds, step int64) int64 {
	return seconds - (seconds%step+step)%step
}

type overviewBucketRow struct {
	OverviewTotals
	At    time.Time `json:"at"`
	MSSum float64   `json:"ms_sum"`
}

func (out *OverviewResult) fillSeries(rows []overviewBucketRow) {
	out.Series = make([]OverviewBucket, 0, maxOverviewBuckets)
	if !out.From.Before(out.To) {
		return
	}
	buckets := make(map[int64]overviewBucketRow, len(rows))
	for _, row := range rows {
		buckets[row.At.Unix()] = row
	}
	var msSum float64
	totals := &out.Totals
	step := int64(out.StepSeconds)
	for seconds := bucketStart(out.From.Unix(), step); seconds <= out.To.Add(-time.Millisecond).Unix(); seconds += step {
		row := buckets[seconds]
		out.Series = append(out.Series, OverviewBucket{
			At: time.Unix(seconds, 0).UTC(), Total: row.Total, Blocked: row.Blocked,
			BlockedByProtections: row.BlockedByProtections, Cached: row.Cached,
			Authoritative: row.Authoritative + row.Rewritten, Upstream: row.Upstream,
			Failed: row.Failed + row.Refused, Bogus: row.Bogus, AvgMS: overviewAverage(row.MSSum, row.Total),
		})
		totals.Total += row.Total
		totals.Blocked += row.Blocked
		totals.BlockedByProtections += row.BlockedByProtections
		totals.BlockedByListsRules += row.BlockedByListsRules
		totals.Cached += row.Cached
		totals.Stale += row.Stale
		totals.Authoritative += row.Authoritative
		totals.Rewritten += row.Rewritten
		totals.Upstream += row.Upstream
		totals.Failed += row.Failed
		totals.Refused += row.Refused
		totals.Bogus += row.Bogus
		totals.Secure += row.Secure
		msSum += row.MSSum
	}
	totals.AvgMS = overviewAverage(msSum, totals.Total)
}

func overviewAverage(sum float64, count uint64) float64 {
	if count == 0 || math.IsNaN(sum) || math.IsInf(sum, 0) {
		return 0
	}
	return sum / float64(count)
}
