// Package model holds the shared types and interfaces every blind-compass
// package compiles against. It imports no other internal package.
package model

import (
	"encoding/json"
	"strings"
	"time"
)

// ConfigVersion is the only accepted value of Config.Version.
const ConfigVersion = 1

const (
	SealedPrefix   = "enc:v1:"    // vault envelope prefix
	RedactedMarker = "<redacted>" // on apply: keep the value already stored
)

// Secret is a write-only config value. It holds either plaintext (inbound,
// before the store seals it), a vault envelope (SealedPrefix) or
// RedactedMarker. Plaintext can never be marshalled or printed.
type Secret string

func (s Secret) IsSealed() bool   { return strings.HasPrefix(string(s), SealedPrefix) }
func (s Secret) IsRedacted() bool { return s == RedactedMarker }
func (s Secret) IsPlaintext() bool {
	return s != "" && !s.IsSealed() && !s.IsRedacted()
}

// Redacted is "" for an unset secret and RedactedMarker otherwise.
func (s Secret) Redacted() Secret {
	if s == "" {
		return ""
	}
	return RedactedMarker
}

func (s Secret) String() string   { return string(s.Redacted()) }
func (s Secret) GoString() string { return s.String() }

func (s Secret) safe() string {
	if s.IsPlaintext() {
		return RedactedMarker
	}
	return string(s)
}

func (s Secret) MarshalJSON() ([]byte, error) { return json.Marshal(s.safe()) }
func (s Secret) MarshalYAML() (any, error)    { return s.safe(), nil }

// AAD labels binding a vault envelope to the kind of field it belongs to.
const (
	AADWireGuardPrivateKey = "wireguard-private-key"
	AADWireGuardPSK        = "wireguard-preshared-key"
	AADACMEToken           = "acme-dns-credential"
	AADHAToken             = "ha-cluster-token"
	AADTLSKey              = "tls-private-key"
	AADPasswordHash        = "admin-password-hash"
)

// Duration marshals as a Go duration string ("15m0s") in YAML and JSON.
type Duration time.Duration

func (d Duration) D() time.Duration             { return time.Duration(d) }
func (d Duration) String() string               { return time.Duration(d).String() }
func (d Duration) MarshalText() ([]byte, error) { return []byte(d.String()), nil }
func (d *Duration) UnmarshalText(b []byte) error {
	v, err := time.ParseDuration(string(b))
	*d = Duration(v)
	return err
}

// Config is the complete declarative configuration (YAML and JSON).
type Config struct {
	Version          int                     `yaml:"version" json:"version"`
	Site             SiteConfig              `yaml:"site" json:"site"`
	Listeners        []ListenerConfig        `yaml:"listeners" json:"listeners"`
	Views            []ViewConfig            `yaml:"views" json:"views"`
	Zones            []ZoneConfig            `yaml:"zones" json:"zones"`
	ReverseResolvers []ReverseResolverConfig `yaml:"reverse_resolvers,omitempty" json:"reverse_resolvers"`
	Blocklists       []BlocklistConfig       `yaml:"blocklists" json:"blocklists"`
	Rules            []RuleConfig            `yaml:"rules" json:"rules"`
	Blocking         BlockingConfig          `yaml:"blocking" json:"blocking"`
	// Protections are the Protections the operator has switched on.
	Protections ProtectionsConfig `yaml:"protections" json:"protections"`
	VPN         VPNConfig         `yaml:"vpn" json:"vpn"`
	Upstream    UpstreamConfig    `yaml:"upstream" json:"upstream"`
	Cache       CacheConfig       `yaml:"cache" json:"cache"`
	DNSSEC      DNSSECConfig      `yaml:"dnssec" json:"dnssec"`
	Telemetry   TelemetryConfig   `yaml:"telemetry" json:"telemetry"`
	Archive     ArchiveConfig     `yaml:"archive" json:"archive"`
	Assistant   AssistantConfig   `yaml:"assistant" json:"assistant"`
	TLS         TLSConfig         `yaml:"tls" json:"tls"`
	HA          HAConfig          `yaml:"ha" json:"ha"`
	Auth        AuthConfig        `yaml:"auth,omitempty" json:"auth"`
}

type SiteConfig struct {
	Name       string `yaml:"name" json:"name"`
	BaseDomain string `yaml:"base_domain" json:"base_domain"` // UI lives at compass.<base_domain>
}

type ListenerProtocol string

const (
	ProtoDNS ListenerProtocol = "dns" // UDP and TCP
	ProtoDoT ListenerProtocol = "dot"
	ProtoDoH ListenerProtocol = "doh"
)

type ListenerConfig struct {
	Name     string           `yaml:"name" json:"name"` // unique
	Protocol ListenerProtocol `yaml:"protocol" json:"protocol"`
	Address  string           `yaml:"address" json:"address"` // ip:port
}

// ViewConfig: views are tried in list order and the first match wins. A view
// matches when the listener is in Listeners (empty = any) and the client is in
// ClientCIDRs (empty = any). A client matching no view is refused.
type ViewConfig struct {
	Name        string   `yaml:"name" json:"name"` // unique
	Listeners   []string `yaml:"listeners,omitempty" json:"listeners"`
	ClientCIDRs []string `yaml:"client_cidrs,omitempty" json:"client_cidrs"`
	Action      string   `yaml:"action,omitempty" json:"action"` // "allow" (default), "refuse", "drop"
	NoBlocking  bool     `yaml:"no_blocking,omitempty" json:"no_blocking"`
	NoUpstream  bool     `yaml:"no_upstream,omitempty" json:"no_upstream"` // authoritative data only
}

const (
	ViewAllow  = "allow"
	ViewRefuse = "refuse"
	ViewDrop   = "drop"
)

type ZonePolicy string

const (
	ZoneAuthoritative ZonePolicy = "authoritative" // default: missing names are NXDOMAIN/NODATA
	ZoneFallthrough   ZonePolicy = "fallthrough"   // missing names continue down the pipeline
	ZoneNXDomain      ZonePolicy = "nxdomain"      // the entire subtree is NXDOMAIN
)

// ZoneConfig: the longest matching zone name visible to the view answers. Two
// zones may share a Name only when their Views are disjoint (empty = all).
// Raw holds BIND text; File names a zone file read at load time. Records are
// merged over Raw/File; a structured RRset replaces the same owner+type there.
type ZoneConfig struct {
	Name    string         `yaml:"name" json:"name"`
	Views   []string       `yaml:"views,omitempty" json:"views"`
	Policy  ZonePolicy     `yaml:"policy,omitempty" json:"policy"`
	File    string         `yaml:"file,omitempty" json:"file"`
	Raw     string         `yaml:"raw,omitempty" json:"raw"`
	Records []RecordConfig `yaml:"records,omitempty" json:"records"`
	AutoPTR bool           `yaml:"auto_ptr,omitempty" json:"auto_ptr"` // synthesize PTRs for A/AAAA
}

// RecordConfig: for one owner+type, records whose Views name the current view
// replace those with empty Views.
type RecordConfig struct {
	Name  string   `yaml:"name" json:"name"` // relative, "@", "*" or absolute with trailing dot
	Type  string   `yaml:"type" json:"type"`
	TTL   uint32   `yaml:"ttl,omitempty" json:"ttl"` // 0 = 300
	Value string   `yaml:"value" json:"value"`       // RDATA in presentation format
	Views []string `yaml:"views,omitempty" json:"views"`
}

// ReverseResolverConfig routes host-network PTR lookups for matching private,
// local, or CGNAT client addresses when no local zone answers. Rules are tried
// in list order; empty CIDRs match every allowed client address.
type ReverseResolverConfig struct {
	Address string   `yaml:"address" json:"address"`       // private/local/CGNAT ip or ip:port (default :53)
	CIDRs   []string `yaml:"cidrs,omitempty" json:"cidrs"` // optional private/local/CGNAT client prefixes
}

type BlocklistConfig struct {
	Name     string   `yaml:"name" json:"name"`               // unique
	URL      string   `yaml:"url" json:"url"`                 // https://, or file:// for local lists
	Format   string   `yaml:"format,omitempty" json:"format"` // "auto" (default), "adblock", "hosts", "domains"
	Views    []string `yaml:"views,omitempty" json:"views"`
	Disabled bool     `yaml:"disabled,omitempty" json:"disabled"`
	Allow    bool     `yaml:"allow,omitempty" json:"allow"` // entries are exceptions
	// Catalog is the Blocklist Catalog entry ID. A known entry supplies Name,
	// URL, Format and Allow; the stored values are a snapshot of it.
	Catalog string `yaml:"catalog,omitempty" json:"catalog"`
}

// RuleConfig is a custom rule in Adblock syntax. Custom rules outrank lists.
type RuleConfig struct {
	Rule    string   `yaml:"rule" json:"rule"`
	Views   []string `yaml:"views,omitempty" json:"views"`
	Comment string   `yaml:"comment,omitempty" json:"comment"`
}

type BlockingConfig struct {
	Disabled        bool     `yaml:"disabled,omitempty" json:"disabled"`
	Mode            string   `yaml:"mode,omitempty" json:"mode"` // "zero-ip" (default), "nxdomain", "refused"
	TTL             uint32   `yaml:"ttl,omitempty" json:"ttl"`   // default 60
	RefreshInterval Duration `yaml:"refresh_interval,omitempty" json:"refresh_interval"`
}

// ProtectionsConfig lists the enabled Protection IDs. Unknown IDs are kept and
// ignored.
type ProtectionsConfig struct {
	Enabled []string `yaml:"enabled,omitempty" json:"enabled"`
}

type EgressMode string

const (
	EgressRotate  EgressMode = "rotate"
	EgressScatter EgressMode = "scatter"
)

type VPNConfig struct {
	Mode           EgressMode         `yaml:"mode,omitempty" json:"mode"`
	MinInterval    Duration           `yaml:"min_interval,omitempty" json:"min_interval"` // default 15m
	MaxInterval    Duration           `yaml:"max_interval,omitempty" json:"max_interval"` // default 45m
	DrainGrace     Duration           `yaml:"drain_grace,omitempty" json:"drain_grace"`   // default 5s
	ScatterTunnels int                `yaml:"scatter_tunnels,omitempty" json:"scatter_tunnels"`
	Profiles       []WireGuardProfile `yaml:"profiles,omitempty" json:"profiles"`
	Mullvad        *MullvadConfig     `yaml:"mullvad,omitempty" json:"mullvad"`
}

// WireGuardProfile is a generic client profile. Endpoint must be ip:port:
// hostnames are rejected because resolving them needs plaintext DNS.
type WireGuardProfile struct {
	Name                string   `yaml:"name" json:"name"`         // unique
	Operator            string   `yaml:"operator" json:"operator"` // slug, required: feeds anti-collusion
	Jurisdiction        string   `yaml:"jurisdiction,omitempty" json:"jurisdiction"`
	PrivateKey          Secret   `yaml:"private_key" json:"private_key"`
	PresharedKey        Secret   `yaml:"preshared_key,omitempty" json:"preshared_key"`
	PublicKey           string   `yaml:"public_key" json:"public_key"` // peer
	Endpoint            string   `yaml:"endpoint" json:"endpoint"`
	Addresses           []string `yaml:"addresses" json:"addresses"`
	AllowedIPs          []string `yaml:"allowed_ips,omitempty" json:"allowed_ips"`
	MTU                 int      `yaml:"mtu,omitempty" json:"mtu"` // default 1420
	PersistentKeepalive int      `yaml:"persistent_keepalive,omitempty" json:"persistent_keepalive"`
	Disabled            bool     `yaml:"disabled,omitempty" json:"disabled"`
}

type MullvadConfig struct {
	Disabled      bool     `yaml:"disabled,omitempty" json:"disabled"`
	PrivateKey    Secret   `yaml:"private_key" json:"private_key"`
	Addresses     []string `yaml:"addresses" json:"addresses"`
	Countries     []string `yaml:"countries,omitempty" json:"countries"` // "us"; a server matches if its country or its city is listed
	Cities        []string `yaml:"cities,omitempty" json:"cities"`       // "dal" or "us-dal"
	OwnedOnly     bool     `yaml:"owned_only,omitempty" json:"owned_only"`
	MaxDistanceKM float64  `yaml:"max_distance_km,omitempty" json:"max_distance_km"`
	Latitude      float64  `yaml:"latitude,omitempty" json:"latitude"` // origin for MaxDistanceKM
	Longitude     float64  `yaml:"longitude,omitempty" json:"longitude"`
	Port          int      `yaml:"port,omitempty" json:"port"` // default 51820
}

type HopMode string

const (
	ThreeHop HopMode = "3-hop" // default: VPN -> relay -> resolver
	TwoHop   HopMode = "2-hop" // explicit opt-in: VPN -> resolver
)

// DefaultMaxRTTMillis bounds the median round trip through the entire DNS route.
const DefaultMaxRTTMillis = 90

// DefaultBackupMaxRTTMillis is the same bound for a backup route, which only
// retries and stands in, so it need not be fast.
const DefaultBackupMaxRTTMillis = 600

// DefaultODoHShare is the percentage of the route pool to try to fill with ODoH.
const DefaultODoHShare = 50

type UpstreamConfig struct {
	Hops         HopMode  `yaml:"hops,omitempty" json:"hops"`
	Protocols    []string `yaml:"protocols,omitempty" json:"protocols"`             // "dnscrypt", "odoh"; 2-hop also "doh"
	ODoHShare    *int     `yaml:"odoh_share,omitempty" json:"odoh_share,omitempty"` // nil uses the default; zero disables ODoH
	PoolSize     int      `yaml:"pool_size,omitempty" json:"pool_size"`             // default 6 routes per tunnel
	MaxRTTMillis int      `yaml:"max_rtt_ms,omitempty" json:"max_rtt_ms"`           // default 90 ms
	// BackupMaxRTTMillis is at least MaxRTTMillis; default 600 ms, or
	// MaxRTTMillis where that is higher.
	BackupMaxRTTMillis int      `yaml:"backup_max_rtt_ms,omitempty" json:"backup_max_rtt_ms"`
	RetryAfter         Duration `yaml:"retry_after,omitempty" json:"retry_after"` // default 1200ms
	// Deprecated: ignored, and kept only so that older configurations load.
	// Admission now tests what dnssec.validate calls for.
	RequireDNSSEC                bool       `yaml:"require_dnssec,omitempty" json:"require_dnssec,omitempty"`
	RequireDistinctJurisdictions bool       `yaml:"require_distinct_jurisdictions,omitempty" json:"require_distinct_jurisdictions"`
	ExcludeOperators             []string   `yaml:"exclude_operators,omitempty" json:"exclude_operators"`
	Resolvers                    []HopStamp `yaml:"resolvers,omitempty" json:"resolvers"` // extra; non-empty with Exclusive replaces built-ins
	Relays                       []HopStamp `yaml:"relays,omitempty" json:"relays"`
	Exclusive                    bool       `yaml:"exclusive,omitempty" json:"exclusive"`
}

func (c UpstreamConfig) ODoHSharePercent() int {
	if c.ODoHShare == nil {
		return DefaultODoHShare
	}
	return *c.ODoHShare
}

// HopStamp is a resolver or relay given by its sdns:// stamp.
type HopStamp struct {
	Name         string `yaml:"name" json:"name"`
	Stamp        string `yaml:"stamp" json:"stamp"`
	Operator     string `yaml:"operator" json:"operator"` // required: unknown operators are never paired
	Jurisdiction string `yaml:"jurisdiction,omitempty" json:"jurisdiction"`
	ASN          int    `yaml:"asn,omitempty" json:"asn"` // Deprecated: retained for config compatibility, ignored.
}

type CacheConfig struct {
	Disabled          bool     `yaml:"disabled,omitempty" json:"disabled"`
	MaxEntries        int      `yaml:"max_entries,omitempty" json:"max_entries"` // default 100000
	DisableOptimistic bool     `yaml:"disable_optimistic,omitempty" json:"disable_optimistic"`
	StaleMaxAge       Duration `yaml:"stale_max_age,omitempty" json:"stale_max_age"` // default 24h
	StaleTTL          uint32   `yaml:"stale_ttl,omitempty" json:"stale_ttl"`         // default 30
	MinTTL            uint32   `yaml:"min_ttl,omitempty" json:"min_ttl"`
	MaxTTL            uint32   `yaml:"max_ttl,omitempty" json:"max_ttl"` // default 86400
}

type TelemetryConfig struct {
	DisableHistory bool   `yaml:"disable_history,omitempty" json:"disable_history"` // true: keep no individual query history
	RingSize       int    `yaml:"ring_size,omitempty" json:"ring_size"`             // default 2000
	PersistQueries bool   `yaml:"persist_queries,omitempty" json:"persist_queries"` // default false: memory only
	PersistPath    string `yaml:"persist_path,omitempty" json:"persist_path"`       // basename in DataDir/logs (default queries.jsonl), used only with PersistQueries
	RetentionDays  int    `yaml:"retention_days,omitempty" json:"retention_days"`   // days to keep persisted queries on disk (0 = default 7 when PersistQueries is true)
}

type TLSConfig struct {
	Mode      string      `yaml:"mode,omitempty" json:"mode"` // "", "pem", "tailscale", "acme"
	CertPEM   string      `yaml:"cert_pem,omitempty" json:"cert_pem"`
	KeyPEM    Secret      `yaml:"key_pem,omitempty" json:"key_pem"`
	CertFile  string      `yaml:"cert_file,omitempty" json:"cert_file"`
	KeyFile   string      `yaml:"key_file,omitempty" json:"key_file"`
	Domains   []string    `yaml:"domains,omitempty" json:"domains"`
	Tailscale string      `yaml:"tailscale_socket,omitempty" json:"tailscale_socket"`
	ACME      *ACMEConfig `yaml:"acme,omitempty" json:"acme"`
}

type ACMEConfig struct {
	Email        string            `yaml:"email" json:"email"`
	DirectoryURL string            `yaml:"directory_url,omitempty" json:"directory_url"`
	Provider     string            `yaml:"provider" json:"provider"` // "cloudflare", "route53", "rfc2136"
	Credentials  map[string]Secret `yaml:"credentials,omitempty" json:"credentials"`
}

const (
	HAStandalone = "standalone"
	HAPrimary    = "primary"
	HASecondary  = "secondary"
)

type HAConfig struct {
	Mode          string `yaml:"mode,omitempty" json:"mode"`
	NodeName      string `yaml:"node_name,omitempty" json:"node_name"`
	ListenAddress string `yaml:"listen_address,omitempty" json:"listen_address"` // primary: ip:port
	PrimaryURL    string `yaml:"primary_url,omitempty" json:"primary_url"`       // secondary: https://ip:port, IP literal only
	ServerName    string `yaml:"server_name,omitempty" json:"server_name"`       // expected TLS name
	CAPEM         string `yaml:"ca_pem,omitempty" json:"ca_pem"`
	Token         Secret `yaml:"token,omitempty" json:"token"`
}

type AuthConfig struct {
	LocalDisabled  bool          `yaml:"local_disabled" json:"local_disabled"`
	Users          []UserConfig  `yaml:"users" json:"users"`
	Realms         []RealmConfig `yaml:"realms" json:"realms"`
	Presence       AuthPresence  `yaml:"-" json:"-"`
	ExportExplicit bool          `yaml:"-" json:"-"`
}

// UserConfig: PasswordHash is argon2id PHC ($argon2id$...) or bcrypt ($2a/$2b/$2y$).
type UserConfig struct {
	Username     string `yaml:"username" json:"username"`
	PasswordHash Secret `yaml:"password_hash" json:"password_hash"`
}
