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
	FaultKey                        FaultCode = "key"           // our key cannot be opened or is malformed
	FaultConfig                     FaultCode = "config"        // the device rejected the profile
	FaultNoReply                    FaultCode = "no_reply"      // no handshake: wrong key, wrong address or a blocked port; WireGuard does not say which
	FaultSlowRoutes                 FaultCode = "slow_routes"   // most tested routes are over the latency limit
	FaultFewOperators               FaultCode = "few_operators" // the hop rules leave no relay and resolver pair to test
	FaultVPNNetworkUnknown          FaultCode = "vpn_network_unknown"
	FaultVPNNetworkOverlap          FaultCode = "vpn_network_overlap"
	FaultInsufficientDisjointRoutes FaultCode = "insufficient_disjoint_routes" // no independent route pair is ready
	FaultNoRoutes                   FaultCode = "no_routes"                    // routes were tested and failed for other reasons
	FaultBackupOnly                 FaultCode = "backup_only"                  // no route within the latency limit works; backups answer
	FaultStalled                    FaultCode = "stalled"                      // the tunnel stopped passing traffic
	FaultRoutesLost                 FaultCode = "routes_lost"                  // routes worked and then all failed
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
	Fault       FaultCode `json:"fault,omitempty"`
	Eligible    int       `json:"eligible"` // relay and resolver pairs the hop rules allow
	Tested      int       `json:"tested"`   // Admitted plus the four below
	Admitted    int       `json:"admitted"`
	TooSlow     int       `json:"too_slow"`
	Lossy       int       `json:"lossy"`
	NoDNSSEC    int       `json:"no_dnssec"`
	Failed      int       `json:"failed"`   // any other reason
	BestMillis  float64   `json:"best_ms"`  // fastest pair that is admitted or only too slow, 0 if none
	LimitMillis float64   `json:"limit_ms"` // max_rtt in force
	// BackupOnly reports a tunnel below the serving minimum that still answers
	// lookups, from backup routes, while a replacement is sought.
	BackupOnly bool `json:"backup_only,omitempty"`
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
	DO   bool   `json:"do,omitempty"`
	CD   bool   `json:"cd,omitempty"`
	Name string `json:"name"` // default "example.com"
	Type string `json:"type"` // default "A"
}

// TraceResult describes one real lookup that skipped the filter and the cache
// and is not in the query log.
type TraceResult struct {
	DNSSECOutcome
	Name        string         `json:"name"`
	Type        string         `json:"type"`
	Rcode       string         `json:"rcode,omitempty"`
	Answer      []string       `json:"answer"`
	TotalMillis float64        `json:"total_ms"` // measured, including a first attempt that lost
	Hops        []TraceHop     `json:"hops"`     // of the winning attempt, in order
	Attempts    []TraceAttempt `json:"attempts"`
	Retry       *TraceRetry    `json:"retry,omitempty"`
	Chain       *TraceChain    `json:"chain,omitempty"`
	Error       string         `json:"error,omitempty"`
}

type DNSSECTestResult struct {
	Status   string          `json:"status"` // "ok", "bad", "incomplete", "could_not_run"
	Summary  string          `json:"summary"`
	Leaked   int             `json:"leaked"`
	Attempts []DNSSECAttempt `json:"attempts"`
}

type DNSSECAttempt struct {
	Name          string     `json:"name"`
	ExpectedRcode string     `json:"expected_rcode"`
	Rcode         string     `json:"rcode"`
	AD            bool       `json:"ad"`
	EDE           []uint16   `json:"ede,omitempty"`
	Route         *RouteInfo `json:"route,omitempty"`
	Error         string     `json:"error,omitempty"`
	// Verdict is set when the outcome came from our own validation.
	Verdict string `json:"verdict,omitempty"`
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

// TraceChain accounts for a traced lookup's DNSSEC verdict.
type TraceChain struct {
	Links      []ChainLink      `json:"links"` // validated zones, root first
	Signatures []ChainSignature `json:"signatures,omitempty"`
	End        *ChainEnd        `json:"end,omitempty"` // nil when secure
}

// ChainLink is a validated zone and the key that signed its DNSKEY set.
type ChainLink struct {
	Zone      string `json:"zone"`
	KeyTag    uint16 `json:"key_tag"`
	Algorithm string `json:"algorithm"`
}

// ChainSignature is a verified signature over records of the answer.
type ChainSignature struct {
	Name      string `json:"name"`
	Type      string `json:"type"`
	Signer    string `json:"signer"`
	KeyTag    uint16 `json:"key_tag"`
	Algorithm string `json:"algorithm"`
}

// ChainEnd is where an insecure or bogus verdict was reached, and why.
type ChainEnd struct {
	Zone   string `json:"zone"`
	Step   string `json:"step"`
	Reason string `json:"reason"`
}

// TraceRetry is the second route a traced lookup needed: why the first answer
// was not taken, and what the other route gave.
type TraceRetry struct {
	First        RouteInfo  `json:"first"`
	FirstVerdict string     `json:"first_verdict,omitempty"` // empty when there was nothing to validate
	Reason       string     `json:"reason"`
	Route        *RouteInfo `json:"route,omitempty"` // nil when no other route answered
	Verdict      string     `json:"verdict,omitempty"`
	Error        string     `json:"error,omitempty"`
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
