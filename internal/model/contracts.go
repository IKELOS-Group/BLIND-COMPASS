package model

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/miekg/dns"
)

var (
	// ErrNoEgress means no verified tunnel exists. Callers fail closed (SERVFAIL).
	ErrNoEgress = errors.New("no verified VPN egress available")
	// ErrNoRoute means no admitted relay/resolver route exists on the tunnel.
	ErrNoRoute = errors.New("no admitted upstream route available")
)

// ---- Egress (implemented by internal/vpn) ----

// TunnelDialer is the only way upstream, filter and ACME code reaches the
// Internet. Networks: "udp", "udp4", "udp6", "tcp", "tcp4", "tcp6". The address MUST be a
// literal ip:port; hostnames are an error and are never sent to a system resolver.
type TunnelDialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
	Info() TunnelInfo
}

type TunnelInfo struct {
	ID           string     `json:"id"`   // unique per tunnel instance, not per profile
	Name         string     `json:"name"` // profile name or Mullvad hostname
	Operator     string     `json:"operator"`
	Jurisdiction string     `json:"jurisdiction"`
	City         string     `json:"city"`
	Country      string     `json:"country"`
	MTU          int        `json:"mtu"`
	Direct       bool       `json:"direct"` // host network; only with --allow-direct-egress
	EndpointAddr netip.Addr `json:"-"`      // WireGuard endpoint; the public exit IP can differ
}

// EgressLease pins a tunnel open until Release (idempotent). Draining tunnels
// close when their last lease is released or the drain grace expires.
type EgressLease interface {
	TunnelDialer
	Release()
}

type Egress interface {
	// Acquire returns the active tunnel (rotate) or picks one (scatter).
	// It returns ErrNoEgress when nothing is verified; it never falls back.
	Acquire(ctx context.Context) (EgressLease, error)
	// AcquireTunnel pins the tunnel with this TunnelInfo.ID, which may be
	// draining, and returns ErrNoEgress once it is gone.
	AcquireTunnel(ctx context.Context, id string) (EgressLease, error)
	Status() EgressStatus
	// RotateNow does one make-before-break rotation synchronously.
	RotateNow(ctx context.Context) error
}

// SelectiveEgress can lease a tunnel that meets a caller's routing requirements.
type SelectiveEgress interface {
	Egress
	AcquireWhere(context.Context, func(TunnelInfo) bool) (EgressLease, error)
}

// TunnelVerifier (implemented by internal/upstream) proves a candidate tunnel
// carries working routes before any query uses it.
type TunnelVerifier interface {
	// VerifyTunnel benchmarks and admits routes for d; nil means usable.
	VerifyTunnel(ctx context.Context, d TunnelDialer) error
	// ForgetTunnel drops all state and sockets for a closed tunnel.
	ForgetTunnel(id string)
	// RouteReport sums up testing on a tunnel VerifyTunnel has seen and
	// ForgetTunnel has not; ok is false for any other id.
	RouteReport(id string) (r RouteReport, ok bool)
}

type TunnelState string

const (
	TunnelConnecting TunnelState = "connecting"
	TunnelVerifying  TunnelState = "verifying"
	TunnelActive     TunnelState = "active"
	TunnelDraining   TunnelState = "draining"
	TunnelFailed     TunnelState = "failed"
)

type TunnelStatus struct {
	TunnelInfo
	State         TunnelState `json:"state"`
	Endpoint      string      `json:"endpoint"`
	Since         time.Time   `json:"since"`
	LastHandshake time.Time   `json:"last_handshake"`
	RTTMillis     float64     `json:"rtt_ms"`
	InFlight      int         `json:"in_flight"`
	RxBytes       uint64      `json:"rx_bytes"`
	TxBytes       uint64      `json:"tx_bytes"`
	LastError     string      `json:"last_error,omitempty"`
	Fault         *Fault      `json:"fault,omitempty"` // set when State is failed
	// Replacing marks a live tunnel that predates the current settings and only
	// serves until one that follows them is verified.
	Replacing bool `json:"replacing"`
}

type EgressStatus struct {
	Mode                EgressMode     `json:"mode"`
	Healthy             bool           `json:"healthy"`
	DirectEgressAllowed bool           `json:"direct_egress_allowed"` // read-only mirror of the CLI flag
	NextRotation        time.Time      `json:"next_rotation"`
	Rotations           uint64         `json:"rotations"`
	RetryAt             time.Time      `json:"retry_at"` // next attempt after failures; zero when none is waiting
	Tunnels             []TunnelStatus `json:"tunnels"`
}

// ---- Upstream (implemented by internal/upstream) ----

type UpstreamResolver interface {
	// Resolve sends q over an admitted route. It strips ECS, pads, and retries
	// once on a disjoint-operator route. It returns ErrNoEgress or ErrNoRoute
	// when it cannot do that safely.
	Resolve(ctx context.Context, q *dns.Msg) (*dns.Msg, RouteInfo, error)
	Status() UpstreamStatus
	Rebenchmark(ctx context.Context) error
}

type RouteInfo struct {
	TunnelID         string  `json:"tunnel_id"`
	TunnelName       string  `json:"tunnel_name"`
	VPNOperator      string  `json:"vpn_operator"`
	Relay            string  `json:"relay"` // "" in 2-hop mode
	RelayOperator    string  `json:"relay_operator"`
	Resolver         string  `json:"resolver"`
	ResolverOperator string  `json:"resolver_operator"`
	Protocol         string  `json:"protocol"` // "dnscrypt", "odoh", "doh"
	RTTMillis        float64 `json:"rtt_ms"`
}

type RouteStatus struct {
	RouteInfo
	State          string    `json:"state"`            // "active", "quarantined", or "trusted" for an ODoH target key
	Backup         bool      `json:"backup,omitempty"` // over max_rtt_ms: retries and last resort only
	Reason         string    `json:"reason,omitempty"`
	EWMAMillis     float64   `json:"ewma_ms"`
	LossPercent    float64   `json:"loss_percent"`
	Queries        uint64    `json:"queries"`
	Failures       uint64    `json:"failures"`
	DNSSEC         bool      `json:"dnssec"`
	LastProbe      time.Time `json:"last_probe"`
	KeyConfirmedAt time.Time `json:"key_confirmed_at,omitzero"`
	KeyRefreshAt   time.Time `json:"key_refresh_at,omitzero"`
	KeyExpiresAt   time.Time `json:"key_expires_at,omitzero"`
}

type UpstreamStatus struct {
	Hops   HopMode       `json:"hops"`
	Routes []RouteStatus `json:"routes"`
	// Stranded holds, by tunnel ID, why a tunnel cannot serve upstream queries.
	Stranded map[string]RouteReport `json:"stranded,omitempty"`
	// BackupDisjoint marks, by tunnel ID, a serving tunnel whose only route
	// with other operators to retry on is a backup.
	BackupDisjoint map[string]bool `json:"backup_disjoint,omitempty"`
}

// ---- DNS pipeline (implemented by internal/dns/...) ----

type ViewClassifier interface {
	// Classify returns the first matching view, or ok=false (refuse).
	Classify(listener string, client netip.Addr) (v ViewConfig, ok bool)
}

type AuthResult struct {
	Handled bool // false: continue down the pipeline
	Rcode   int
	Zone    string
	Answer  []dns.RR
	Ns      []dns.RR
	Extra   []dns.RR
	// Chase is set when Answer ends in a CNAME leaving local data: the pipeline
	// resolves it (filter, cache, upstream) and appends the result.
	Chase string
}

type ZoneViewEngine interface {
	Lookup(view string, q dns.Question) AuthResult
}

type FilterAction string

const (
	FilterNone    FilterAction = "none"
	FilterAllow   FilterAction = "allow" // explicit exception
	FilterBlock   FilterAction = "block"
	FilterRewrite FilterAction = "rewrite"
)

type FilterRequest struct {
	View   string
	Client netip.Addr
	Name   string // any case, trailing dot optional
	Qtype  uint16
}

type FilterVerdict struct {
	Action FilterAction
	Rule   string
	List   string // list name, or "custom"
	// Protection is the ID of the Protection that blocked, or empty.
	Protection string
	Rcode      int      // block and rewrite
	Answer     []dns.RR // owner name = the queried name
	// RewriteCNAME asks the pipeline to answer with a CNAME and resolve it.
	RewriteCNAME string
}

// PauseScope: both empty = global.
type PauseScope struct {
	View   string `json:"view,omitempty"`
	Client string `json:"client,omitempty"`
}

type PauseStatus struct {
	PauseScope
	Until time.Time `json:"until"`
}

type ListStatus struct {
	Name      string    `json:"name"`
	URL       string    `json:"url"`
	Rules     int       `json:"rules"`
	Skipped   int       `json:"skipped"` // unsupported or invalid lines
	UpdatedAt time.Time `json:"updated_at"`
	LastError string    `json:"last_error,omitempty"`
	Catalog   string    `json:"catalog"`  // Blocklist Catalog entry ID
	Orphaned  bool      `json:"orphaned"` // Catalog entry unknown to this binary
}

type ProtectionSource struct {
	Name      string    `json:"name"`
	URL       string    `json:"url"`
	Rules     int       `json:"rules"`
	UpdatedAt time.Time `json:"updated_at"`
	LastError string    `json:"last_error"`
}

// Protection states.
const (
	ProtectionOff     = "off"
	ProtectionActive  = "active"
	ProtectionWaiting = "waiting"
	ProtectionFailed  = "failed"
)

type ProtectionStatus struct {
	ID          string             `json:"id"`
	Name        string             `json:"name"`
	Description string             `json:"description"`
	Recommended bool               `json:"recommended"`
	Warning     string             `json:"warning"`
	Kind        string             `json:"kind"`
	Enabled     bool               `json:"enabled"`
	State       string             `json:"state"`
	Rules       int                `json:"rules"`
	Sources     []ProtectionSource `json:"sources"`
	// LastError says why an embedded list is not in force.
	LastError string `json:"last_error"`
}

// RuleBudget counts compiled rules against the shared limit.
type RuleBudget struct {
	Used  int `json:"used"`
	Limit int `json:"limit"`
}

type ProtectionsStatus struct {
	Protections []ProtectionStatus `json:"protections"`
	Budget      RuleBudget         `json:"budget"`
}

type FilterEngine interface {
	Match(FilterRequest) FilterVerdict
	// CheckAnswer applies the checks on an answer from upstream or the cache.
	CheckAnswer(FilterRequest, []dns.RR) FilterVerdict
	Protections() ProtectionsStatus
	Pause(scope PauseScope, d time.Duration) // memory only
	Resume(scope PauseScope)
	Paused() []PauseStatus
	Refresh(ctx context.Context) error // download all lists through the tunnel, swap atomically
	Lists() []ListStatus
}

type QueryRequest struct {
	Msg         *dns.Msg
	Listener    string
	Client      netip.Addr
	Transport   string // "udp", "tcp", "dot", "doh", "simulate"
	BypassCache bool
}

// QueryHandler is the whole pipeline. A nil response means drop silently.
// Every listener (UDP, TCP, DoT, DoH) and the UI simulator use it.
type QueryHandler interface {
	Handle(ctx context.Context, r QueryRequest) (*dns.Msg, QueryEvent)
}

// DNSSECOutcome describes the query flags and the DNSSEC metadata on its reply.
type DNSSECOutcome struct {
	DO bool `json:"do,omitempty"`
	CD bool `json:"cd,omitempty"`
	AD bool `json:"ad,omitempty"`
	// Verdict is our own validation result, empty when nothing was validated.
	Verdict string   `json:"verdict,omitempty"`
	EDE     []uint16 `json:"ede,omitempty"`
}

// maxEDECodes bounds how many extended error codes one reply may carry, so a
// resolver cannot inflate every answer it sends.
const maxEDECodes = 4

// EDECodes returns the distinct extended error info codes in wire order, up
// to maxEDECodes.
func EDECodes(msg *dns.Msg) []uint16 {
	var codes []uint16
	if opt := msg.IsEdns0(); opt != nil {
		for _, option := range opt.Option {
			ede, ok := option.(*dns.EDNS0_EDE)
			if !ok || slices.Contains(codes, ede.InfoCode) {
				continue
			}
			codes = append(codes, ede.InfoCode)
			if len(codes) == maxEDECodes {
				break
			}
		}
	}
	return codes
}

type QueryEvent struct {
	DNSSECOutcome
	ID         uint64    `json:"id"`
	Time       time.Time `json:"time"`
	Client     string    `json:"client"`
	ClientName string    `json:"client_name,omitempty"`
	View       string    `json:"view"`
	Listener   string    `json:"listener"`
	Transport  string    `json:"transport"`
	Name       string    `json:"name"`
	Type       string    `json:"type"`
	Rcode      string    `json:"rcode"`
	Source     string    `json:"source"` // Source* constants
	Rule       string    `json:"rule,omitempty"`
	List       string    `json:"list,omitempty"`
	// Protection is the ID of the Protection that blocked, or empty.
	Protection string     `json:"protection"`
	Answers    []string   `json:"answers,omitempty"`
	Route      *RouteInfo `json:"route,omitempty"`
	Millis     float64    `json:"ms"`
	Error      string     `json:"error,omitempty"`
}

const (
	SourceAuth     = "authoritative"
	SourceBlocked  = "blocked"
	SourceRewrite  = "rewrite"
	SourceCache    = "cache"
	SourceStale    = "stale"
	SourceUpstream = "upstream"
	SourceRefused  = "refused"
	SourceFailed   = "failed"
)

type QueryLog interface {
	Record(QueryEvent)                                // must not block
	Recent(limit int) []QueryEvent                    // newest first
	Subscribe(buffer int) (<-chan QueryEvent, func()) // slow subscribers lose events
}

// ---- State (implemented by internal/vault and internal/store) ----

type SecretVault interface {
	Seal(plaintext []byte, aad string) (Secret, error)
	// Open fails on anything not sealed by this vault with the same aad.
	Open(s Secret, aad string) ([]byte, error)
}

// ConfigStore holds one Config. Loaded configs carry sealed secrets only.
type ConfigStore interface {
	SCIMStore
	LockAuthWrite() func()
	Load(ctx context.Context) (cfg *Config, revision int64, err error)
	// Apply validates, seals plaintext secrets, keeps stored values for
	// RedactedMarker, and replaces the config in one transaction. An unchanged
	// config does not bump the revision. DryRun validates and diffs only.
	Apply(ctx context.Context, cfg *Config, opts ApplyOptions) (ApplyResult, error)
	// Watch signals after each committed revision; signals may coalesce.
	Watch() (<-chan int64, func())
	// KV is small local state never exported or replicated (API token hashes,
	// ACME account, issued certs). Get returns nil, nil when absent.
	KVGet(ctx context.Context, bucket, key string) ([]byte, error)
	KVPut(ctx context.Context, bucket, key string, value []byte) error
	KVDelete(ctx context.Context, bucket, key string) error
	KVList(ctx context.Context, bucket string) (map[string][]byte, error)
}

type ApplyOptions struct {
	DryRun           bool
	ExpectedRevision int64 // non-zero: fail with ErrRevisionConflict on mismatch
}

type ApplyResult struct {
	Revision int64    `json:"revision"`
	Changed  bool     `json:"changed"`
	Changes  []string `json:"changes"` // e.g. "zones[int.example.com]: updated"; never secret values
}

var ErrRevisionConflict = errors.New("configuration was changed by someone else")

// StartupOptions come from the command line only. Nothing at runtime may
// change them.
type StartupOptions struct {
	AllowDirectEgress bool
}
