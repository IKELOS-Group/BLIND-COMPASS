package model

import (
	"errors"
	"os"
	"strings"
	"time"
)

var (
	// ErrNotPaired indicates a Peer operation was requested in standalone mode.
	ErrNotPaired = errors.New("not in a Pair")
	// ErrPeerUnreachable indicates the Peer could not be reached over the HA channel.
	ErrPeerUnreachable = errors.New("Peer is unreachable")
	// ErrPeerBusy indicates the Peer call concurrency limit was reached.
	ErrPeerBusy = errors.New("too many Peer calls in flight")
)

// ActivationError reports that a replicated revision was stored locally but
// could not be activated into the live runtime on this Node.
type ActivationError struct {
	Message string
}

func (e *ActivationError) Error() string { return e.Message }

// PeerRequest carries an in-process control API call to the Peer over the HA channel.
type PeerRequest struct {
	Method      string `json:"method"`
	Path        string `json:"path"`
	Query       string `json:"query,omitempty"`
	ContentType string `json:"content_type,omitempty"`
	IfMatch     string `json:"if_match,omitempty"`
	Scope       string `json:"scope,omitempty"`
	Body        []byte `json:"body,omitempty"`
}

// PeerResponse is the Peer's control API response returned over the HA channel.
type PeerResponse struct {
	Status      int    `json:"status"`
	ContentType string `json:"content_type,omitempty"`
	ETag        string `json:"etag,omitempty"`
	Body        []byte `json:"body,omitempty"`
}

// AuthUpdate carries an account or password change forwarded internally from
// a Secondary to the Primary. It is never exposed via /api/v1/peer.
type AuthUpdate struct {
	ExpectedRevision int64                       `json:"expected_revision"`
	Username         string                      `json:"username,omitempty"`
	PasswordHash     string                      `json:"password_hash,omitempty"`
	Users            []AuthUserUpdate            `json:"users"`
	Realms           *[]RealmConfig              `json:"realms,omitempty"`
	RealmSecrets     map[string]AuthRealmSecrets `json:"realm_secrets,omitempty"`
	LocalDisabled    *bool                       `json:"local_disabled,omitempty"`
	AuthKind         string                      `json:"auth_kind,omitempty"`
	AuthRealm        string                      `json:"auth_realm,omitempty"`
}

// AuthRealmSecrets carries opened credentials within the sealed HA envelope.
type AuthRealmSecrets struct {
	ClientSecret string
	SCIMToken    string
}

type AuthUserUpdate struct {
	Username     string `json:"username,omitempty"`
	PasswordHash string `json:"password_hash,omitempty"`
}

// SharedApplyRequest carries a merged shared+auth YAML apply forwarded
// internally from a Secondary to the Primary so shared settings and accounts
// commit together in one atomic store transaction.
type SharedApplyRequest struct {
	ExpectedRevision int64  `json:"expected_revision"`
	DryRun           bool   `json:"dry_run,omitempty"`
	Scope            string `json:"scope,omitempty"`
	YAML             []byte `json:"yaml"`
	AuthPresent      bool   `json:"auth_present,omitempty"`
	AuthKind         string `json:"auth_kind,omitempty"`
	AuthRealm        string `json:"auth_realm,omitempty"`
}

// DefaultNodeName returns the OS hostname, lowercased, first DNS label.
func DefaultNodeName() string {
	host, err := os.Hostname()
	if err != nil {
		return "node"
	}
	host = strings.TrimSpace(host)
	if first, _, ok := strings.Cut(host, "."); ok {
		host = first
	}
	host = strings.ToLower(host)
	if host == "" {
		return "node"
	}
	return host
}

// EffectiveNodeName returns the configured Node name or DefaultNodeName.
func EffectiveNodeName(configured string) string {
	if s := strings.TrimSpace(configured); s != "" {
		return s
	}
	return DefaultNodeName()
}

// NodeSummary is the compact status snapshot exchanged between the two Nodes
// of a Pair. It never carries looked-up names, client addresses, or secrets.
type NodeSummary struct {
	AuthVersion       int       `json:"auth_version"`
	SCIMRevision      int64     `json:"scim_revision"`
	Node              string    `json:"node"`
	Role              string    `json:"role"`
	Version           string    `json:"version"`
	StartedAt         time.Time `json:"started_at"`
	Revision          int64     `json:"revision"`
	PrimaryRevision   int64     `json:"primary_revision"`
	EgressHealthy     bool      `json:"egress_healthy"`
	ActiveTunnels     []string  `json:"active_tunnels"`
	AdmittedRoutes    int       `json:"admitted_routes"`
	LookupsPerMinute  float64   `json:"lookups_per_minute"`
	CacheHitShare     float64   `json:"cache_hit_share"`
	BlockingEnabled   bool      `json:"blocking_enabled"`
	BlockingPaused    bool      `json:"blocking_paused"`
	FailedLists       int       `json:"failed_lists"`
	FailedProtections int       `json:"failed_protections"`
	ListenersRunning  int       `json:"listeners_running"`
	ListenersTotal    int       `json:"listeners_total"`
	ConfigError       string    `json:"config_error,omitempty"`
}

type PairSelf struct {
	Node    string      `json:"node"`
	Role    string      `json:"role"`
	Summary NodeSummary `json:"summary"`
}

type PairPeer struct {
	Node      string      `json:"node"`
	Role      string      `json:"role"`
	Reachable bool        `json:"reachable"`
	LastSeen  time.Time   `json:"last_seen"`
	Summary   NodeSummary `json:"summary"`
}

type SharedSettingsStatus struct {
	Writable bool   `json:"writable"`
	Reason   string `json:"reason"`
}

type PairStatus struct {
	Mode           string               `json:"mode"`
	Self           PairSelf             `json:"self"`
	Peer           *PairPeer            `json:"peer"`
	SharedSettings SharedSettingsStatus `json:"shared_settings"`
}

// SCIMRequest is carried only over the authenticated, sealed HA channel.
type SCIMRequest struct {
	Method      string
	Realm       string
	SubPath     string
	Query       string
	Body        []byte
	TokenDigest string
	Clear       bool
	Sub         string
	SID         string
	LogoutToken string
	LogoutID    string
	RevokedAt   time.Time
}

type SCIMResponse struct {
	PeerResponse
	Revision int64
	Location string
}
