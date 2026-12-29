package archive

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strconv"
	"time"

	"blind-compass/internal/model"
)

type Cursor struct {
	Time    time.Time `json:"time"`
	Node    string    `json:"node"`
	EventID uint64    `json:"event_id"`
}

type SearchRequest struct {
	Filter Filter  `json:"filter"`
	Limit  int     `json:"limit"`
	Before *Cursor `json:"before"`
}

type Row struct {
	model.QueryEvent
	Node string `json:"node"`
}

type SearchResult struct {
	Rows            []Row   `json:"rows"`
	Next            *Cursor `json:"next"`
	DNSSECAvailable bool    `json:"dnssec_available"`
}

type TopRequest struct {
	Filter Filter `json:"filter"`
	By     string `json:"by"`
	Limit  int    `json:"limit"`
}

type NewRequest struct {
	Filter Filter    `json:"filter"`
	Since  time.Time `json:"since"`
	By     string    `json:"by"`
	Limit  int       `json:"limit"`
}

type Group struct {
	Key          string     `json:"key"`
	ClientName   string     `json:"client_name,omitempty"`
	Client       string     `json:"client,omitempty"`
	AddressCount uint64     `json:"address_count,omitempty"`
	Count        uint64     `json:"count"`
	First        time.Time  `json:"first"`
	Last         *time.Time `json:"last,omitempty"`
}

type Groups struct {
	Rows []Group `json:"rows"`
}

type SeriesRequest struct {
	Filter      Filter `json:"filter"`
	StepSeconds uint32 `json:"step_seconds"`
	By          string `json:"by"`
}

type Point struct {
	At    time.Time `json:"at"`
	Key   string    `json:"key"`
	Count uint64    `json:"count"`
	AvgMS float64   `json:"avg_ms"`
}

type SeriesResult struct {
	Points []Point `json:"points"`
}

type tableStats struct {
	Rows   uint64     `json:"rows"`
	Oldest *time.Time `json:"oldest"`
	Newest *time.Time `json:"newest"`
}

type Status struct {
	Enabled        bool       `json:"enabled"`
	Reachable      bool       `json:"reachable"`
	LastOK         *time.Time `json:"last_ok"`
	LastError      string     `json:"last_error"`
	Queued         int        `json:"queued"`
	SpooledBatches int        `json:"spooled_batches"`
	SpooledBytes   int64      `json:"spooled_bytes"`
	Sent           uint64     `json:"sent"`
	Dropped        uint64     `json:"dropped"`
	LagSeconds     float64    `json:"lag_seconds"`
	tableStats
}

func (a *Archive) Enabled() bool {
	_, err := a.active()
	return err == nil
}

func (a *Archive) Status(ctx context.Context) (Status, error) {
	s, err := a.active()
	if err != nil {
		return Status{}, err
	}
	rows, err := readRows[tableStats](ctx, s, statusSQL(s.table), url.Values{}, 1)
	if err == nil && len(rows) != 1 {
		err = errors.New("invalid Lookup Archive status response")
	}
	s.mu.Lock()
	if err == nil {
		s.local.lastOK = time.Now().UTC()
	}
	local := s.local
	s.mu.Unlock()
	out := Status{
		Enabled: true, Reachable: err == nil, LastError: local.lastError,
		Queued: len(s.queue) + local.buffered, SpooledBatches: local.spooledBatches, SpooledBytes: local.spooledBytes,
		Sent: a.sent.Load(), Dropped: a.dropped.Load(),
	}
	if !local.lastOK.IsZero() {
		out.LastOK = &local.lastOK
	}
	for _, t := range []time.Time{local.oldestPending, local.oldestSpooled} {
		if !t.IsZero() {
			out.LagSeconds = max(out.LagSeconds, time.Since(t).Seconds())
		}
	}
	if err != nil {
		if out.LastError == "" {
			out.LastError = err.Error()
		}
		return out, err
	}
	out.tableStats = rows[0]
	return out, nil
}

func (a *Archive) Search(ctx context.Context, req SearchRequest) (SearchResult, error) {
	s, err := a.active()
	if err != nil {
		return SearchResult{}, err
	}
	where, params, err := req.Filter.bind(time.Now())
	if err != nil {
		return SearchResult{}, err
	}
	limit, err := resultLimit(req.Limit, 200, 1000)
	if err != nil {
		return SearchResult{}, err
	}
	params.Set("param_limit", strconv.Itoa(limit+1))
	if req.Before != nil {
		c := req.Before
		if c.Time.IsZero() || c.Node == "" || c.EventID == 0 {
			return SearchResult{}, invalid("before requires time, node and event_id")
		}
		params.Set("param_before_time", strconv.FormatInt(c.Time.UnixMilli(), 10))
		stringParam(params, "before_node", c.Node)
		params.Set("param_before_event_id", strconv.FormatUint(c.EventID, 10))
		where += " AND " + beforeCursor
	}
	withClientName, withDNSSEC := true, true
	var rows []wireEvent
	for {
		rows, err = readRows[wireEvent](ctx, s, searchSQL(s.table, where, withClientName, withDNSSEC), params, limit+1)
		missingClientName := isMissingColumnErr(err, "client_name")
		if missingClientName && req.Filter.ClientName != "" {
			return SearchResult{}, invalid("Lookup Archive table does not have client_name yet; upgrade or grant ALTER ADD COLUMN on the Primary")
		}
		missingDNSSEC := isMissingColumnErr(err, "verdict", "do", "cd", "ad", "ede")
		if !(withClientName && missingClientName || withDNSSEC && missingDNSSEC) {
			break
		}
		withClientName = withClientName && !missingClientName
		withDNSSEC = withDNSSEC && !missingDNSSEC
	}
	if err != nil {
		return SearchResult{}, err
	}
	out := SearchResult{Rows: make([]Row, 0, min(limit, len(rows))), DNSSECAvailable: withDNSSEC}
	for _, r := range rows[:min(limit, len(rows))] {
		e := r.QueryEvent
		e.ID, e.Answers = r.EventID, r.Answers
		if r.Route != "" {
			e.Route = new(model.RouteInfo)
			if err := json.Unmarshal([]byte(r.Route), e.Route); err != nil {
				return SearchResult{}, errors.New("invalid Lookup Archive Route")
			}
		}
		out.Rows = append(out.Rows, Row{QueryEvent: e, Node: r.Node})
	}
	if len(rows) > limit {
		last := out.Rows[limit-1]
		out.Next = &Cursor{Time: last.Time, Node: last.Node, EventID: last.ID}
	}
	return out, nil
}

func (a *Archive) Top(ctx context.Context, req TopRequest) (Groups, error) {
	s, err := a.active()
	if err != nil {
		return Groups{}, err
	}
	key, ok := topKey(req.By)
	if !ok {
		return Groups{}, invalid("unsupported top grouping")
	}
	limit, err := resultLimit(req.Limit, 100, 500)
	if err != nil {
		return Groups{}, err
	}
	where, params, err := req.Filter.bind(time.Now())
	if err != nil {
		return Groups{}, err
	}
	params.Set("param_limit", strconv.Itoa(limit))
	rows, err := readRows[Group](ctx, s, topSQL(s.table, where, key), params, limit)
	if isMissingColumnErr(err, "client_name") {
		if req.Filter.ClientName != "" || req.By == "client_name" {
			return Groups{}, invalid("Lookup Archive table does not have client_name yet; upgrade or grant ALTER ADD COLUMN on the Primary")
		}
		if req.By == "client_identity" {
			rows, err = readRows[Group](ctx, s, clientGroupsLegacySQL(s.table, where, true), params, limit)
		}
	}
	return Groups{Rows: rows}, err
}

func (a *Archive) NewKeys(ctx context.Context, req NewRequest) (Groups, error) {
	s, err := a.active()
	if err != nil {
		return Groups{}, err
	}
	key, ok := newKey(req.By)
	if !ok {
		return Groups{}, invalid("unsupported new grouping")
	}
	if req.Since.IsZero() {
		return Groups{}, invalid("since is required")
	}
	limit, err := resultLimit(req.Limit, 500, 1000)
	if err != nil {
		return Groups{}, err
	}
	where, params, err := req.Filter.bind(time.Now())
	if err != nil {
		return Groups{}, err
	}
	params.Set("param_since", millisCeil(req.Since))
	params.Set("param_retention_days", strconv.Itoa(s.cfg.RetentionDays))
	params.Set("param_limit", strconv.Itoa(limit))
	rows, err := readRows[Group](ctx, s, newSQL(s.table, where, key), params, limit)
	if isMissingColumnErr(err, "client_name") && (req.Filter.ClientName != "" || req.By == "client_name") {
		return Groups{}, invalid("Lookup Archive table does not have client_name yet; upgrade or grant ALTER ADD COLUMN on the Primary")
	}
	return Groups{Rows: rows}, err
}

func (a *Archive) Series(ctx context.Context, req SeriesRequest) (SeriesResult, error) {
	s, err := a.active()
	if err != nil {
		return SeriesResult{}, err
	}
	key, ok := seriesKey(req.By)
	if !ok {
		return SeriesResult{}, invalid("unsupported series grouping")
	}
	if req.StepSeconds < 60 {
		return SeriesResult{}, invalid("step_seconds must be at least 60")
	}
	where, params, err := req.Filter.bind(time.Now())
	if err != nil {
		return SeriesResult{}, err
	}
	params.Set("param_step_seconds", strconv.FormatUint(uint64(req.StepSeconds), 10))
	const limit = 2000
	params.Set("param_limit", strconv.Itoa(limit))
	points, err := readRows[Point](ctx, s, seriesSQL(s.table, where, key), params, limit)
	if isMissingColumnErr(err, "client_name") && req.Filter.ClientName != "" {
		return SeriesResult{}, invalid("Lookup Archive table does not have client_name yet; upgrade or grant ALTER ADD COLUMN on the Primary")
	}
	return SeriesResult{Points: points}, err
}

func readRows[T any](ctx context.Context, s *shipper, sql string, params url.Values, limit int) ([]T, error) {
	if s.setupErr != nil {
		return nil, s.setupErr
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(s.ctx, cancel)
	defer stop()
	params.Set("readonly", "1")
	params.Set("max_execution_time", "20")
	params.Set("max_result_rows", strconv.Itoa(limit))
	params.Set("result_overflow_mode", "throw")
	params.Set("date_time_output_format", "iso")
	params.Set("output_format_json_quote_64bit_integers", "0")
	data, err := s.client.do(ctx, sql, params, nil, true)
	if err != nil {
		for _, field := range []string{"verdict", "ede"} {
			if params.Has("param_"+field) && isMissingColumnErr(err, field) {
				return nil, invalid("Lookup Archive table does not have " + field + " yet; upgrade or grant ALTER ADD COLUMN on the Primary")
			}
		}
		return nil, err
	}
	var response struct {
		Data []T `json:"data"`
	}
	if err := json.Unmarshal(data, &response); err != nil || response.Data == nil || len(response.Data) > limit {
		return nil, errors.New("invalid Lookup Archive response")
	}
	return response.Data, nil
}

func resultLimit(value, fallback, maxValue int) (int, error) {
	if value == 0 {
		return fallback, nil
	}
	if value < 0 || value > maxValue {
		return 0, invalid("limit must be between 1 and " + strconv.Itoa(maxValue))
	}
	return value, nil
}
