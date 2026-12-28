package assistant

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"time"
	"unicode/utf8"

	"blind-compass/internal/archive"
)

const (
	maxToolRows         = 50
	maxSeriesPoint      = 200
	maxToolErrorChars   = 300
	maxEchoedFieldChars = 40
)

type toolDefinition struct {
	Type     string             `json:"type"`
	Function toolFunctionSchema `json:"function"`
}

type toolFunctionSchema struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	Parameters  map[string]any `json:"parameters"`
}

var filterSchema = map[string]any{
	"type":        "object",
	"description": "Lookup Archive filter. Omitted 'to' defaults to now (UTC); omitted 'from' defaults to 24 hours before 'to'.",
	"properties": map[string]any{
		"nodes":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Filter by Node names."},
		"from":        map[string]any{"type": "string", "description": "Inclusive start time in RFC3339 UTC (e.g. 2026-12-27T00:00:00Z)."},
		"to":          map[string]any{"type": "string", "description": "Exclusive end time in RFC3339 UTC."},
		"client":      map[string]any{"type": "string", "description": "Exact client IP address."},
		"client_name": map[string]any{"type": "string", "description": "Exact recorded client hostname (lowercased, no trailing dot), e.g. laptop.lan.example.com."},
		"client_cidr": map[string]any{"type": "string", "description": "Client IP CIDR prefix (e.g. 192.168.1.0/24)."},
		"view":        map[string]any{"type": "string", "description": "Exact View name."},
		"name":        map[string]any{"type": "string", "description": "DNS domain name or pattern."},
		"name_match":  map[string]any{"type": "string", "enum": []string{"exact", "suffix", "wildcard", "regex"}, "description": "How 'name' is matched (default exact)."},
		"types":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "DNS query types (e.g. A, AAAA, HTTPS, TXT, PTR)."},
		"rcodes":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "DNS response codes (e.g. NOERROR, NXDOMAIN, SERVFAIL, REFUSED)."},
		"sources":     map[string]any{"type": "array", "items": map[string]any{"type": "string", "enum": []string{"authoritative", "blocked", "rewrite", "cache", "stale", "upstream", "refused", "failed"}}, "description": "How the Node answered."},
		"rule":        map[string]any{"type": "string", "description": "Exact blocking or rewrite rule."},
		"list":        map[string]any{"type": "string", "description": "Exact blocklist name, or 'custom' for a custom rule."},
		"protection":  map[string]any{"type": "string", "description": "Exact Protection ID."},
		"answer":      map[string]any{"type": "string", "description": "Exact answer value contained in answers."},
		"route":       map[string]any{"type": "string", "description": "Exact upstream resolver name or route JSON."},
	},
	"additionalProperties": false,
}

var archiveTools = []toolDefinition{
	{
		Type: "function",
		Function: toolFunctionSchema{
			Name:        "search",
			Description: "Return individual DNS lookup rows from the Lookup Archive, newest first (limit capped at 50).",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"filter": filterSchema,
					"limit":  map[string]any{"type": "integer", "minimum": 1, "maximum": maxToolRows, "description": "Maximum rows to return (1 to 50, default 50)."},
					"before": map[string]any{
						"type":        "object",
						"description": "Pagination cursor from a previous search result's 'next' field.",
						"properties": map[string]any{
							"time":     map[string]any{"type": "string"},
							"node":     map[string]any{"type": "string"},
							"event_id": map[string]any{"type": "integer"},
						},
						"required":             []string{"time", "node", "event_id"},
						"additionalProperties": false,
					},
				},
				"additionalProperties": false,
			},
		},
	},
	{
		Type: "function",
		Function: toolFunctionSchema{
			Name:        "top",
			Description: "Aggregate DNS lookups by a grouping field, ordered by count descending (limit capped at 50).",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"filter": filterSchema,
					"by": map[string]any{
						"type":        "string",
						"enum":        []string{"name", "registered_domain", "client", "client_name", "view", "node", "type", "rcode", "source", "rule", "list", "protection", "answer"},
						"description": "Field to group by.",
					},
					"limit": map[string]any{"type": "integer", "minimum": 1, "maximum": maxToolRows, "description": "Maximum groups to return (1 to 50, default 50)."},
				},
				"required":             []string{"by"},
				"additionalProperties": false,
			},
		},
	},
	{
		Type: "function",
		Function: toolFunctionSchema{
			Name:        "new",
			Description: "Find domains, registered domains, or clients first seen at or after 'since' and not seen earlier within retention (limit capped at 50).",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"filter": filterSchema,
					"since":  map[string]any{"type": "string", "description": "RFC3339 UTC timestamp; return keys first seen at or after this time."},
					"by": map[string]any{
						"type":        "string",
						"enum":        []string{"name", "registered_domain", "client", "client_name"},
						"description": "Key to check for first appearance.",
					},
					"limit": map[string]any{"type": "integer", "minimum": 1, "maximum": maxToolRows, "description": "Maximum groups to return (1 to 50, default 50)."},
				},
				"required":             []string{"since", "by"},
				"additionalProperties": false,
			},
		},
	},
	{
		Type: "function",
		Function: toolFunctionSchema{
			Name:        "series",
			Description: "Return time-bucketed lookup counts and average latency (at most 200 points; step_seconds >= 60).",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"filter": filterSchema,
					"step_seconds": map[string]any{
						"type":        "integer",
						"minimum":     60,
						"description": "Bucket size in seconds (>= 60). Must produce at most 200 buckets across the filter time range; omit to auto-select.",
					},
					"by": map[string]any{
						"type":        "string",
						"enum":        []string{"", "node", "source", "view", "rcode"},
						"description": "Optional series split dimension.",
					},
				},
				"additionalProperties": false,
			},
		},
	},
}

func isKnownTool(name string) bool {
	switch name {
	case "search", "top", "new", "series":
		return true
	default:
		return false
	}
}

func decodeToolArgs(raw string, dst any) error {
	trimmed := bytes.TrimSpace([]byte(raw))
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return fmt.Errorf("arguments must be a JSON object")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return fmt.Errorf("%s", sanitizeDecodeError(err))
	}
	if _, err := dec.Token(); err != io.EOF {
		return fmt.Errorf("arguments must contain one JSON object")
	}
	return nil
}

func sanitizeDecodeError(err error) string {
	var timeErr *time.ParseError
	if errors.As(err, &timeErr) {
		return "invalid arguments: invalid timestamp; expected RFC3339 UTC"
	}
	msg := err.Error()
	const unknownPrefix = `json: unknown field "`
	if rest, ok := strings.CutPrefix(msg, unknownPrefix); ok {
		field := strings.TrimSuffix(rest, `"`)
		if utf8.RuneCountInString(field) > maxEchoedFieldChars {
			field = truncateRunes(field, maxEchoedFieldChars) + "..."
		}
		return boundToolError(fmt.Sprintf("invalid arguments: unknown field %q", field))
	}
	return boundToolError("invalid arguments: " + truncateLongQuoted(msg, maxEchoedFieldChars))
}

func truncateLongQuoted(s string, maxChars int) string {
	var b strings.Builder
	for len(s) > 0 {
		open := strings.IndexByte(s, '"')
		if open < 0 {
			b.WriteString(s)
			break
		}
		b.WriteString(s[:open+1])
		s = s[open+1:]
		closeIdx := strings.IndexByte(s, '"')
		if closeIdx < 0 {
			if utf8.RuneCountInString(s) > maxChars {
				b.WriteString(truncateRunes(s, maxChars))
				b.WriteString("...")
			} else {
				b.WriteString(s)
			}
			break
		}
		quoted := s[:closeIdx]
		if utf8.RuneCountInString(quoted) > maxChars {
			b.WriteString(truncateRunes(quoted, maxChars))
			b.WriteString("...")
		} else {
			b.WriteString(quoted)
		}
		b.WriteByte('"')
		s = s[closeIdx+1:]
	}
	return b.String()
}

func boundToolError(msg string) string {
	if utf8.RuneCountInString(msg) <= maxToolErrorChars {
		return msg
	}
	return truncateRunes(msg, maxToolErrorChars-3) + "..."
}

func normalizeToolFilter(f archive.Filter, now time.Time) archive.Filter {
	f = f.WithDefaultRange(archive.RoundTime(now))
	f.From = archive.RoundTime(f.From)
	f.To = archive.RoundTime(f.To)
	return f
}

func capToolLimit(limit int) int {
	if limit == 0 || limit > maxToolRows {
		return maxToolRows
	}
	return limit
}

var cleanSeriesSteps = []uint32{
	60, 300, 600, 900, 1800, 3600, 7200, 14400, 21600, 43200, 86400, 172800, 604800,
}

func chooseSeriesStep(spanSeconds float64) uint32 {
	if spanSeconds < 60 {
		return 60
	}
	minStep := uint32(math.Ceil(spanSeconds / float64(maxSeriesPoint)))
	if minStep < 60 {
		minStep = 60
	}
	for _, step := range cleanSeriesSteps {
		if step >= minStep {
			return step
		}
	}
	days := (minStep + 86399) / 86400
	return days * 86400
}

type toolOutcome struct {
	request    any
	rows       int
	resultJSON string
	errMsg     string
}

func executeArchiveTool(ctx context.Context, reader ArchiveReader, now time.Time, name, rawArgs string) toolOutcome {
	switch name {
	case "search":
		var req archive.SearchRequest
		if err := decodeToolArgs(rawArgs, &req); err != nil {
			return toolOutcome{request: map[string]any{}, errMsg: boundToolError(err.Error())}
		}
		req.Filter = normalizeToolFilter(req.Filter, now)
		req.Limit = capToolLimit(req.Limit)
		res, err := reader.Search(ctx, req)
		if err != nil {
			return toolOutcome{request: req, errMsg: boundToolError(err.Error())}
		}
		data, _ := json.Marshal(res)
		return toolOutcome{request: req, rows: len(res.Rows), resultJSON: string(data)}

	case "top":
		var req archive.TopRequest
		if err := decodeToolArgs(rawArgs, &req); err != nil {
			return toolOutcome{request: map[string]any{}, errMsg: boundToolError(err.Error())}
		}
		req.Filter = normalizeToolFilter(req.Filter, now)
		req.Limit = capToolLimit(req.Limit)
		res, err := reader.Top(ctx, req)
		if err != nil {
			return toolOutcome{request: req, errMsg: boundToolError(err.Error())}
		}
		data, _ := json.Marshal(res)
		return toolOutcome{request: req, rows: len(res.Rows), resultJSON: string(data)}

	case "new":
		var req archive.NewRequest
		if err := decodeToolArgs(rawArgs, &req); err != nil {
			return toolOutcome{request: map[string]any{}, errMsg: boundToolError(err.Error())}
		}
		req.Filter = normalizeToolFilter(req.Filter, now)
		req.Since = archive.RoundTime(req.Since)
		req.Limit = capToolLimit(req.Limit)
		res, err := reader.NewKeys(ctx, req)
		if err != nil {
			return toolOutcome{request: req, errMsg: boundToolError(err.Error())}
		}
		data, _ := json.Marshal(res)
		return toolOutcome{request: req, rows: len(res.Rows), resultJSON: string(data)}

	case "series":
		var req archive.SeriesRequest
		if err := decodeToolArgs(rawArgs, &req); err != nil {
			return toolOutcome{request: map[string]any{}, errMsg: boundToolError(err.Error())}
		}
		req.Filter = normalizeToolFilter(req.Filter, now)
		if err := req.Filter.Validate(now); err != nil {
			return toolOutcome{request: req, errMsg: boundToolError(err.Error())}
		}
		spanSeconds := math.Ceil(req.Filter.To.Sub(req.Filter.From).Seconds())
		if req.StepSeconds == 0 {
			req.StepSeconds = chooseSeriesStep(spanSeconds)
		} else if req.StepSeconds >= 60 {
			buckets := math.Ceil(spanSeconds / float64(req.StepSeconds))
			if buckets > maxSeriesPoint {
				minStep := uint32(math.Ceil(spanSeconds / float64(maxSeriesPoint)))
				if minStep < 60 {
					minStep = 60
				}
				return toolOutcome{
					request: req,
					errMsg:  boundToolError(fmt.Sprintf("step_seconds %d over this time range produces %.0f buckets (max %d); use step_seconds >= %d", req.StepSeconds, buckets, maxSeriesPoint, minStep)),
				}
			}
		}
		res, err := reader.Series(ctx, req)
		if err != nil {
			return toolOutcome{request: req, errMsg: boundToolError(err.Error())}
		}
		if len(res.Points) > maxSeriesPoint {
			total := len(res.Points)
			res.Points = res.Points[:maxSeriesPoint]
			payload := struct {
				Points      []archive.Point `json:"points"`
				Truncated   bool            `json:"truncated"`
				TotalPoints int             `json:"total_points"`
			}{Points: res.Points, Truncated: true, TotalPoints: total}
			data, _ := json.Marshal(payload)
			return toolOutcome{request: req, rows: len(res.Points), resultJSON: string(data)}
		}
		data, _ := json.Marshal(res)
		return toolOutcome{request: req, rows: len(res.Points), resultJSON: string(data)}
	}
	return toolOutcome{request: map[string]any{}, errMsg: "unknown tool"}
}
