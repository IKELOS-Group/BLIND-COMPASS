package model

import (
	"context"
	"net/http"
	"time"
)

// Controller is what the REST API sees of the running daemon (implemented by
// internal/app). Config changes go through Store().Apply only: the app watches
// the store and reconfigures itself. Nothing here can enable direct egress.
type Controller interface {
	Store() ConfigStore
	Egress() Egress
	Upstream() UpstreamResolver
	Filter() FilterEngine
	Queries() QueryLog
	Metrics() http.Handler

	Status() DaemonStatus
	ReverseResolvers() []ReverseResolverStatus
	TLSStatus() TLSStatus
	HAStatus() HAStatus
	PairStatus() PairStatus
	CallPeer(ctx context.Context, req PeerRequest) (PeerResponse, error)
	ForwardAuth(ctx context.Context, update AuthUpdate) (ApplyResult, error)
	ForwardSCIM(ctx context.Context, req SCIMRequest) (SCIMResponse, error)
	ForwardSharedApply(ctx context.Context, req SharedApplyRequest) (ApplyResult, error)
	SyncedConfig(ctx context.Context) (cfg *Config, localRev int64, primaryRev int64, err error)
	WaitForPrimaryRevision(ctx context.Context, rev int64) error
	CacheStats() CacheStats
	FlushCache(name string) // "" = everything

	// Simulate runs a query through the real pipeline as if it came from Client.
	Simulate(ctx context.Context, r SimulateRequest) (SimulateResult, error)
	// ParseWireGuardConf converts a wg-quick file. The result carries plaintext
	// keys: pass it straight to Store().Apply, never to a response.
	ParseWireGuardConf(text string) (p WireGuardProfile, warnings []string, err error)
	// MullvadLocations lists the catalog for the city and country pickers.
	MullvadLocations() []MullvadLocation
	// CheckZone validates BIND text and returns its records.
	CheckZone(name, text string) ([]RecordConfig, error)

	// Events returns the newest limit events, newest first.
	Events(limit int) []Event
	// Servers lists every server the active configuration matches.
	Servers() []ServerStatus
	// PreviewServers evaluates unsaved VPN settings. It ignores keys and
	// addresses, so a draft without them still gets a count.
	PreviewServers(c VPNConfig) (ServerPreview, error)
	// TestServer opens a temporary tunnel that never carries client lookups.
	// A failed test is a result, not an error. Errors: ErrBusy, ErrServerInUse,
	// ErrUnknownServer.
	TestServer(ctx context.Context, name string) (ServerTest, error)
	// Trace resolves a name upstream and reports the way it went. A failed
	// lookup is a result, not an error. Errors: ErrBusy, ErrLocalName, bad input.
	Trace(ctx context.Context, r TraceRequest) (TraceResult, error)
	TestDNSSEC(ctx context.Context) (DNSSECTestResult, error)
	RouteHistory() []RouteHistory
}

type DaemonStatus struct {
	Node               string           `json:"node"`
	Version            string           `json:"version"`
	StartedAt          time.Time        `json:"started_at"`
	Revision           int64            `json:"revision"`        // revision in the store
	ActiveRevision     int64            `json:"active_revision"` // revision last applied to the data plane
	ConfigError        string           `json:"config_error,omitempty"`
	DirectEgress       bool             `json:"direct_egress_allowed"`
	PersistingQueries  bool             `json:"persisting_queries"`
	HistoryDisabled    bool             `json:"history_disabled,omitempty"`
	QueryRetentionDays int              `json:"query_retention_days,omitempty"`
	HomeLAN            *HomeLANInfo     `json:"home_lan,omitempty"`
	Listeners          []ListenerStatus `json:"listeners"`
	LookupsPerMinute   float64          `json:"lookups_per_minute"` // client lookups, mean of the last minute
}

type ListenerStatus struct {
	ListenerConfig
	Running bool   `json:"running"`
	Error   string `json:"error,omitempty"`
}

type ReverseResolverStatus struct {
	Address string   `json:"address"`
	CIDRs   []string `json:"cidrs"`
	Active  bool     `json:"active"`
	Skipped string   `json:"skipped,omitempty"`
}

type TLSStatus struct {
	Mode              string    `json:"mode"`
	Ready             bool      `json:"ready"`
	Subject           string    `json:"subject,omitempty"`
	Names             []string  `json:"names,omitempty"`
	Issuer            string    `json:"issuer,omitempty"`
	NotAfter          time.Time `json:"not_after"`
	NextRenewal       time.Time `json:"next_renewal"`
	LastError         string    `json:"last_error,omitempty"`
	FingerprintSHA256 string    `json:"fingerprint_sha256,omitempty"`
	SelfSigned        bool      `json:"self_signed,omitempty"`
	ConsoleURL        string    `json:"console_url,omitempty"`
}

type HAPeer struct {
	Address  string    `json:"address"`
	Revision int64     `json:"revision"`
	LastSeen time.Time `json:"last_seen"`
}

type HAStatus struct {
	Mode            string    `json:"mode"`
	Connected       bool      `json:"connected"`        // secondary: stream is up
	PrimaryRevision int64     `json:"primary_revision"` // secondary: last one applied
	LastSync        time.Time `json:"last_sync"`
	LastError       string    `json:"last_error,omitempty"`
	Peers           []HAPeer  `json:"peers"` // primary: connected secondaries
	// CAPEM is the primary's generated certificate (public), to paste into a
	// secondary's ha.ca_pem. Empty when the TLS manager supplies the certificate.
	CAPEM string `json:"ca_pem,omitempty"`
}

type CacheStats struct {
	Entries   int    `json:"entries"`
	Hits      uint64 `json:"hits"`
	StaleHits uint64 `json:"stale_hits"`
	Misses    uint64 `json:"misses"`
	Refreshes uint64 `json:"refreshes"`
}

type SimulateRequest struct {
	DO       bool   `json:"do,omitempty"`
	CD       bool   `json:"cd,omitempty"`
	Name     string `json:"name"`
	Type     string `json:"type"`     // default "A"
	Client   string `json:"client"`   // source IP to simulate
	Listener string `json:"listener"` // default: the first listener whose views admit Client
}

type SimulateResult struct {
	Event   QueryEvent `json:"event"`
	Dropped bool       `json:"dropped"`
	Answer  []string   `json:"answer"`
	Ns      []string   `json:"authority"`
}

type MullvadLocation struct {
	Country     string  `json:"country"` // "us"
	CountryName string  `json:"country_name"`
	City        string  `json:"city"` // "dal"
	CityName    string  `json:"city_name"`
	Relays      int     `json:"relays"`
	Owned       int     `json:"owned"` // of Relays, on hardware Mullvad owns
	Latitude    float64 `json:"latitude"`
	Longitude   float64 `json:"longitude"`
}
