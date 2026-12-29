package archive

import (
	"encoding/json"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type Filter struct {
	Nodes      []string  `json:"nodes"`
	From       time.Time `json:"from"`
	To         time.Time `json:"to"`
	Client     string    `json:"client"`
	ClientName string    `json:"client_name"`
	ClientCIDR string    `json:"client_cidr"`
	View       string    `json:"view"`
	Name       string    `json:"name"`
	NameMatch  string    `json:"name_match"`
	Types      []string  `json:"types"`
	Rcodes     []string  `json:"rcodes"`
	Sources    []string  `json:"sources"`
	Verdict    string    `json:"verdict,omitempty"`
	EDE        *uint16   `json:"ede,omitempty"`
	Rule       string    `json:"rule"`
	List       string    `json:"list"`
	Protection string    `json:"protection"`
	Answer     string    `json:"answer"`
	Route      string    `json:"route"`
}

// WithDefaultRange returns a copy of f with zero To defaulted to now and zero
// From defaulted to 24 hours before To, matching archive reads.
func (f Filter) WithDefaultRange(now time.Time) Filter {
	if f.To.IsZero() {
		f.To = now
	}
	if f.From.IsZero() {
		f.From = f.To.Add(-24 * time.Hour)
	}
	return f
}

// Validate checks f using the exact same rules as archive reads.
func (f Filter) Validate(now time.Time) error {
	_, _, err := f.bind(now)
	return err
}

func (f Filter) bind(now time.Time) (string, url.Values, error) {
	f = f.WithDefaultRange(now)
	if !f.From.Before(f.To) {
		return "", nil, invalid("filter.from must be before filter.to")
	}
	if f.ClientCIDR != "" {
		if _, err := netip.ParsePrefix(f.ClientCIDR); err != nil {
			return "", nil, invalid("filter.client_cidr must be an IP CIDR")
		}
	}
	name := f.Name
	switch f.NameMatch {
	case "", "exact", "suffix", "wildcard":
		name = strings.ToLower(strings.TrimSuffix(name, "."))
	case "regex":
		if _, err := regexp.Compile(name); err != nil {
			return "", nil, invalid("filter.name must be a valid RE2 expression")
		}
	default:
		return "", nil, invalid("filter.name_match must be exact, suffix, wildcard or regex")
	}
	if f.NameMatch == "wildcard" && name != "" {
		name = "^" + strings.NewReplacer(`\*`, ".*", `\?`, ".").Replace(regexp.QuoteMeta(name)) + "$"
	}
	f.ClientName = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(f.ClientName), "."))
	params := url.Values{
		"param_from": {millisCeil(f.From)},
		"param_to":   {millisCeil(f.To)},
	}
	return filterSQL(f, name, params), params, nil
}

// RoundTime rounds a non-zero timestamp up to the archive's millisecond
// precision in UTC, matching the inclusive/exclusive bounds ClickHouse uses.
func RoundTime(t time.Time) time.Time {
	if t.IsZero() {
		return t
	}
	t = t.UTC()
	if t.Nanosecond()%int(time.Millisecond) != 0 {
		t = t.Truncate(time.Millisecond).Add(time.Millisecond)
	}
	return t
}

func millisCeil(t time.Time) string {
	return strconv.FormatInt(RoundTime(t).UnixMilli(), 10)
}

func stringParam(params url.Values, name, value string) {
	params.Set("param_"+name, escapeParam.Replace(value))
}

func stringListParam(params url.Values, name string, values []string) {
	raw, _ := json.Marshal(values)
	stringParam(params, name, string(raw))
}
