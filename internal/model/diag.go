package model

import (
	"errors"
	"time"
)

// Diagnostics: what the VPN & Routes page shows. Everything here lives in
// memory only. No field may carry a name a client looked up, except
// TraceResult, which goes only to the user who typed the name.

var (
	// ErrBusy means another server test or trace is still running.
	ErrBusy = errors.New("another test is still running")
	// ErrServerInUse means the server already has a tunnel; a second one with
	// the same key would steal its session.
	ErrServerInUse = errors.New("this server is in use")
	// ErrUnknownServer means the active configuration has no such server.
	ErrUnknownServer = errors.New("no such server in the active configuration")
	// ErrLocalName means a trace was refused because the name must not leave
	// the appliance (a local zone or a special-use domain).
	ErrLocalName = errors.New("this name is local and is never sent upstream")
)

// ---- Events ----

type EventLevel string

const (
	EventInfo  EventLevel = "info"
	EventWarn  EventLevel = "warn"
	EventError EventLevel = "error"
)

// Event is one line of the diagnostic log. Events with the same Kind, Code and
// Subject fold into one: the newest message wins, Count and Last move on.
// Message is one plain English sentence.
type Event struct {
	ID      uint64     `json:"id"`
	First   time.Time  `json:"first"`
	Last    time.Time  `json:"last"`
	Count   int        `json:"count"`
	Level   EventLevel `json:"level"`
	Kind    string     `json:"kind"`    // "tunnel", "server", "route", "config", "lists", "daemon"
	Code    string     `json:"code"`    // stable, e.g. "active", "rotated", a FaultCode
	Subject string     `json:"subject"` // server name, or "relay → resolver"
	Message string     `json:"message"`
}

// EventFunc records an event; the log sets ID, First, Last and Count. It must
// not block. Packages treat a nil EventFunc as "discard".
type EventFunc func(Event)

// ---- Servers ----

type FaultCode string

const (
	FaultKey          FaultCode = "key"           // our key cannot be opened or is malformed
	FaultConfig       FaultCode = "config"        // the device rejected the profile
	FaultNoReply      FaultCode = "no_reply"      // no handshake: wrong key, wrong address or a blocked port; WireGuard does not say which
	FaultSlowRoutes   FaultCode = "slow_routes"   // most tested routes are over the latency limit
	FaultFewOperators FaultCode = "few_operators" // the hop rules leave no relay and resolver pair to test
	FaultNoRoutes     FaultCode = "no_routes"     // routes were tested and failed for other reasons
	FaultStalled      FaultCode = "stalled"       // the tunnel stopped passing traffic
	FaultRoutesLost   FaultCode = "routes_lost"   // routes worked and then all failed
)

// Fault says why a server could not be used.
type Fault struct {
	Code   FaultCode    `json:"code"`
	Detail string       `json:"detail"` // the underlying error, free of secrets
	At     time.Time    `json:"at"`
	Count  int          `json:"count"` // failures in a row
	Routes *RouteReport `json:"routes,omitempty"`
}

// RouteReport sums up route testing on one tunnel.
type RouteReport struct {
	Eligible    int     `json:"eligible"` // relay and resolver pairs the hop rules allow
	Tested      int     `json:"tested"`   // Admitted plus the four below
	Admitted    int     `json:"admitted"`
	TooSlow     int     `json:"too_slow"`
	Lossy       int     `json:"lossy"`
	NoDNSSEC    int     `json:"no_dnssec"`
	Failed      int     `json:"failed"`   // any other reason
	BestMillis  float64 `json:"best_ms"`  // fastest pair that is admitted or only too slow, 0 if none
	LimitMillis float64 `json:"limit_ms"` // max_rtt in force
}

// Server states. A server is in exactly one.
const (
	ServerExit       = "exit"
	ServerConnecting = "connecting"
	ServerVerifying  = "verifying"
	ServerDraining   = "draining"
	ServerTesting    = "testing"
	ServerFailed     = "failed"
	ServerIdle       = "idle"
)

// ServerStatus is one server of the active configuration.
type ServerStatus struct {
	Name     string `json:"name"`
	Operator string `json:"operator"`
	Mullvad  bool   `json:"mullvad"`
	Country  string `json:"country"`   // "us"; "" for own profiles
	City     string `json:"city"`      // "dal"
	CityName string `json:"city_name"` // "Dallas, TX"
	Owned    bool   `json:"owned"`     // Mullvad owns the hardware
	Endpoint string `json:"endpoint"`
	State    string `json:"state"`
	TunnelID string `json:"tunnel_id,omitempty"`
	Fault    *Fault `json:"fault,omitempty"` // last failure, cleared by a success or a config change
}

// ServerPreview answers "what would these settings match?" without saving.
type ServerPreview struct {
	Servers   int               `json:"servers"` // Mullvad matches plus enabled profiles
	Profiles  int               `json:"profiles"`
	Locations []MullvadLocation `json:"locations"` // matching servers only, by city
	// MullvadTotal counts matches across both halves when Mullvad is enabled in an HA pair.
	MullvadTotal *int `json:"mullvad_total,omitempty"`
	// MullvadNoMatch explains an empty share when the other node has matches.
	MullvadNoMatch string `json:"mullvad_no_match,omitempty"`
	// Without says how many Mullvad servers would match if one filter were
	// dropped. It lists only filters that are set.
	Without []FilterEffect `json:"without"`
	// Unknown lists configured countries and cities the catalog does not have.
	Unknown []string `json:"unknown"`
}

type FilterEffect struct {
	Filter  string `json:"filter"` // "places" (countries and cities), "owned_only", "distance"
	Servers int    `json:"servers"`
}

// ServerTest is the outcome of trying one server without using it for lookups.
type ServerTest struct {
	Name            string       `json:"name"`
	OK              bool         `json:"ok"`
	HandshakeMillis float64      `json:"handshake_ms"`
	TotalMillis     float64      `json:"total_ms"`
	Routes          *RouteReport `json:"routes,omitempty"`
	Fault           *Fault       `json:"fault,omitempty"`
}

// ---- Trace ----

type TraceRequest struct {
	Name string `json:"name"` // default "example.com"
	Type string `json:"type"` // default "A"
}

// TraceResult describes one real lookup that skipped the filter and the cache
// and is not in the query log.
type TraceResult struct {
	Name        string         `json:"name"`
	Type        string         `json:"type"`
	Rcode       string         `json:"rcode,omitempty"`
	Answer      []string       `json:"answer"`
	TotalMillis float64        `json:"total_ms"` // measured, including a first attempt that lost
	Hops        []TraceHop     `json:"hops"`     // of the winning attempt, in order
	Attempts    []TraceAttempt `json:"attempts"`
	Error       string         `json:"error,omitempty"`
}

// TraceHop is one leg. Only the total can be measured, because no hop can see
// the others, so Millis is an estimate whenever Estimated is set.
type TraceHop struct {
	Kind      string  `json:"kind"` // "vpn", "relay", "resolver"
	Name      string  `json:"name"`
	Operator  string  `json:"operator"`
	Millis    float64 `json:"ms"`
	Estimated bool    `json:"estimated"`
}

type TraceAttempt struct {
	Route  RouteInfo `json:"route"`
	Millis float64   `json:"ms"`
	Won    bool      `json:"won"`
	Error  string    `json:"error,omitempty"`
}

// ---- Route history ----

// RouteHistoryStep is the width of one RoutePoint; RouteHistoryWindow is how
// far back the history goes.
const (
	RouteHistoryStep   = 15 * time.Second
	RouteHistoryWindow = 10 * time.Minute
)

// RouteHistory is the recent latency of one route. Steps without lookups have
// no point.
type RouteHistory struct {
	TunnelID string       `json:"tunnel_id"`
	Relay    string       `json:"relay"`
	Resolver string       `json:"resolver"`
	Points   []RoutePoint `json:"points"`
}

type RoutePoint struct {
	At       time.Time `json:"at"` // start of the step
	Millis   float64   `json:"ms"` // mean of successful lookups, 0 if none
	Queries  int       `json:"queries"`
	Failures int       `json:"failures"`
}
