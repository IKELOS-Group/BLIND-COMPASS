package model

import (
	"context"
	"time"
)

const (
	VendorName              = "IKELOS"
	ProductName             = "Blind Compass"
	FullProductName         = "IKELOS Blind Compass"
	SetupTokenDockerCommand = "docker compose exec blind-compass blind-compassctl setup-token"

	AADBackupSchedulePassword = "backup-schedule-password"

	KVOnboardingBucket  = "onboarding"
	KVOnboardingKey     = "wizard"
	KVBackupsBucket     = "backups"
	KVBackupScheduleKey = "schedule"
)

// HomeLANInfo describes the direct LAN HTTPS console when --home-lan is active.
type HomeLANInfo struct {
	Enabled               bool   `json:"enabled"`
	IP                    string `json:"ip,omitempty"`
	Port                  int    `json:"port,omitempty"`
	Subnet                string `json:"subnet,omitempty"`
	Interface             string `json:"interface,omitempty"`
	ConsoleURL            string `json:"console_url,omitempty"`
	CertFingerprintSHA256 string `json:"cert_fingerprint_sha256,omitempty"`
	SelfSigned            bool   `json:"self_signed"`
}

// Protection profile IDs offered by the wizard and Blocking page.
const (
	ProfileEssential = "essential"
	ProfileBalanced  = "balanced"
	ProfileStrict    = "strict"
	ProfileCustom    = "custom"
	ProfileDisabled  = "disabled"
)

type ProtectionProfileSpec struct {
	ID               string   `json:"id"`
	Name             string   `json:"name"`
	Description      string   `json:"description"`
	Recommended      bool     `json:"recommended,omitempty"`
	Warning          string   `json:"warning,omitempty"`
	BlockingDisabled bool     `json:"blocking_disabled"`
	Protections      []string `json:"protections"`
	CatalogLists     []string `json:"catalog_lists"`
}

// Query history privacy modes from the release plan.
const (
	HistoryMaxPrivacy = "max_privacy"
	HistoryStandard   = "standard"
	HistoryPersistent = "persistent"

	DefaultPersistentRetentionDays = 7
)

// Ordered onboarding wizard steps.
const (
	OnboardingStepWelcome    = "welcome"
	OnboardingStepVPN        = "vpn"
	OnboardingStepDNSPrivacy = "dns_privacy"
	OnboardingStepDeviceTest = "device_test"
	OnboardingStepRouter     = "router"
)

var OnboardingSteps = []string{
	OnboardingStepWelcome,
	OnboardingStepVPN,
	OnboardingStepDNSPrivacy,
	OnboardingStepDeviceTest,
	OnboardingStepRouter,
}

// OnboardingState persists across browser closures and container restarts in store KV.
type OnboardingState struct {
	Started              bool      `json:"started"`
	Completed            bool      `json:"completed"`
	Dismissed            bool      `json:"dismissed"`
	CurrentStep          string    `json:"current_step"`
	CompletedSteps       []string  `json:"completed_steps"`
	VPNVerified          bool      `json:"vpn_verified"`
	VPNVerifiedAt        time.Time `json:"vpn_verified_at,omitzero"`
	VPNVerifiedTunnel    string    `json:"vpn_verified_tunnel,omitempty"`
	VPNVerifiedRoute     string    `json:"vpn_verified_route,omitempty"`
	LANDNSConfirmed      bool      `json:"lan_dns_confirmed"`
	LANDNSConfirmedAt    time.Time `json:"lan_dns_confirmed_at,omitzero"`
	LANDNSAddress        string    `json:"lan_dns_address,omitempty"`
	LANDNSCIDRs          []string  `json:"lan_dns_cidrs,omitempty"`
	ProtectionProfile    string    `json:"protection_profile,omitempty"`
	QueryHistoryMode     string    `json:"query_history_mode,omitempty"`
	DevicePlatform       string    `json:"device_platform,omitempty"`
	PreviousDNS          string    `json:"previous_dns,omitempty"`
	TestDeviceIP         string    `json:"test_device_ip,omitempty"`
	DeviceVerified       bool      `json:"device_verified"`
	DeviceVerifiedAt     time.Time `json:"device_verified_at,omitzero"`
	DeviceVerifiedClient string    `json:"device_verified_client,omitempty"`
	RouterPreviousDNS    string    `json:"router_previous_dns,omitempty"`
	UpdatedAt            time.Time `json:"updated_at,omitzero"`
}

type PreflightCheck struct {
	ID         string `json:"id"`
	Title      string `json:"title"`
	Status     string `json:"status"` // "ok", "warn", "bad"
	Summary    string `json:"summary"`
	Detail     string `json:"detail,omitempty"`
	Resolution string `json:"resolution,omitempty"`
}

type ListReadinessSummary struct {
	Ready   bool   `json:"ready"`
	Total   int    `json:"total"`
	Active  int    `json:"active"`
	Waiting int    `json:"waiting"`
	Failed  int    `json:"failed"`
	Summary string `json:"summary"`
}

type OnboardingStatus struct {
	Active                bool                    `json:"active"`
	State                 OnboardingState         `json:"state"`
	RemainingSteps        []string                `json:"remaining_steps"`
	CallerIP              string                  `json:"caller_ip,omitempty"`
	SuggestedLANIP        string                  `json:"suggested_lan_ip,omitempty"`
	SuggestedPort         int                     `json:"suggested_port"`
	SuggestedCIDRs        []string                `json:"suggested_cidrs"`
	ConsoleURL            string                  `json:"console_url,omitempty"`
	CertFingerprintSHA256 string                  `json:"cert_fingerprint_sha256,omitempty"`
	CertSelfSigned        bool                    `json:"cert_self_signed"`
	DirectEgressAllowed   bool                    `json:"direct_egress_allowed"`
	Preflight             []PreflightCheck        `json:"preflight"`
	Profiles              []ProtectionProfileSpec `json:"profiles"`
	CurrentProfile        string                  `json:"current_profile"`
	CurrentHistoryMode    string                  `json:"current_history_mode"`
	CurrentRetentionDays  int                     `json:"current_retention_days"`
	ListReadiness         ListReadinessSummary    `json:"list_readiness"`
}

type OnboardingUpdate struct {
	Started           *bool    `json:"started,omitempty"`
	Completed         *bool    `json:"completed,omitempty"`
	Dismissed         *bool    `json:"dismissed,omitempty"`
	CurrentStep       string   `json:"current_step,omitempty"`
	CompletedSteps    []string `json:"completed_steps,omitempty"`
	DevicePlatform    *string  `json:"device_platform,omitempty"`
	PreviousDNS       *string  `json:"previous_dns,omitempty"`
	TestDeviceIP      *string  `json:"test_device_ip,omitempty"`
	RouterPreviousDNS *string  `json:"router_previous_dns,omitempty"`
}

type VPNVerifyResult struct {
	OK               bool             `json:"ok"`
	Name             string           `json:"name"`
	Rcode            string           `json:"rcode,omitempty"`
	Answers          []string         `json:"answers"`
	Tunnel           string           `json:"tunnel,omitempty"`
	VPNOperator      string           `json:"vpn_operator,omitempty"`
	Relay            string           `json:"relay,omitempty"`
	RelayOperator    string           `json:"relay_operator,omitempty"`
	Resolver         string           `json:"resolver,omitempty"`
	ResolverOperator string           `json:"resolver_operator,omitempty"`
	Protocol         string           `json:"protocol,omitempty"`
	TotalMillis      float64          `json:"total_ms"`
	DirectRejected   bool             `json:"direct_rejected,omitempty"`
	Diagnosis        string           `json:"diagnosis,omitempty"`
	Hints            []string         `json:"hints"`
	Onboarding       OnboardingStatus `json:"onboarding"`
}

type LANConfirmRequest struct {
	Confirmed         bool     `json:"confirmed"`
	ListenIP          string   `json:"listen_ip"`
	Port              int      `json:"port"`
	AllowedCIDRs      []string `json:"allowed_cidrs"`
	ProtectionProfile string   `json:"protection_profile"`
	QueryHistoryMode  string   `json:"query_history_mode"`
	RetentionDays     int      `json:"retention_days,omitempty"`
}

type LANConfirmResult struct {
	OK              bool             `json:"ok"`
	ListenerAddress string           `json:"listener_address"`
	ListenerRunning bool             `json:"listener_running"`
	ListenerError   string           `json:"listener_error,omitempty"`
	Revision        int64            `json:"revision"`
	Onboarding      OnboardingStatus `json:"onboarding"`
}

type PrivacyApplyRequest struct {
	ProtectionProfile string `json:"protection_profile"`
	QueryHistoryMode  string `json:"query_history_mode"`
	RetentionDays     int    `json:"retention_days,omitempty"`
}

type DeviceVerifyRequest struct {
	ClientIP       string `json:"client_ip,omitempty"`
	DevicePlatform string `json:"device_platform,omitempty"`
	PreviousDNS    string `json:"previous_dns,omitempty"`
}

type DeviceVerifyResult struct {
	Verified       bool             `json:"verified"`
	ObservedClient string           `json:"observed_client,omitempty"`
	ObservedAt     time.Time        `json:"observed_at,omitzero"`
	LookupsSeen    uint64           `json:"lookups_seen"`
	Message        string           `json:"message"`
	Onboarding     OnboardingStatus `json:"onboarding"`
}

// Health check IDs from the release plan.
const (
	CheckConnectivity       = "connectivity"
	CheckTunnelHealth       = "tunnel_health"
	CheckPrivateResolution  = "private_resolution"
	CheckOperatorSeparation = "operator_separation"
	CheckListReadiness      = "list_readiness"
	CheckDNSListeners       = "dns_listeners"
	CheckStorage            = "storage"
	CheckDNSSEC             = "dnssec"
)

type HealthCheck struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Status      string `json:"status"` // "ok", "warn", "bad"
	Summary     string `json:"summary"`
	Detail      string `json:"detail,omitempty"`
	Remediation string `json:"remediation,omitempty"`
}

type DiagnosticsReport struct {
	GeneratedAt time.Time         `json:"generated_at"`
	Overall     string            `json:"overall"` // "ok", "warn", "bad"
	Checks      []HealthCheck     `json:"checks"`
	DNSSEC      *DNSSECTestResult `json:"dnssec,omitempty"`
}

type SupportReport struct {
	GeneratedAt time.Time         `json:"generated_at"`
	Product     string            `json:"product"`
	Version     string            `json:"version"`
	Filename    string            `json:"filename"`
	Included    []string          `json:"included"`
	Redacted    []string          `json:"redacted"`
	Diagnostics DiagnosticsReport `json:"diagnostics"`
	Text        string            `json:"text"`
}

// Portable encrypted backup types (ADR-0005).
const (
	BackupFormatName    = "ikelos-blind-compass-backup"
	BackupFormatVersion = 1

	BackupKindManual     = "manual"
	BackupKindScheduled  = "scheduled"
	BackupKindPreUpgrade = "pre-upgrade"
)

type BackupCreateOptions struct {
	Kind                string
	IncludeQueryHistory bool
	AppVersion          string
}

type BackupSummary struct {
	Format               string    `json:"format"`
	FormatVersion        int       `json:"format_version"`
	CreatedAt            time.Time `json:"created_at"`
	AppVersion           string    `json:"app_version"`
	Kind                 string    `json:"kind,omitempty"`
	SiteName             string    `json:"site_name,omitempty"`
	UsersCount           int       `json:"users_count"`
	RealmsCount          int       `json:"realms_count"`
	VPNProfilesCount     int       `json:"vpn_profiles_count"`
	MullvadEnabled       bool      `json:"mullvad_enabled"`
	ListenersCount       int       `json:"listeners_count"`
	ViewsCount           int       `json:"views_count"`
	ZonesCount           int       `json:"zones_count"`
	ZoneFilesCount       int       `json:"zone_files_count"`
	BlocklistsCount      int       `json:"blocklists_count"`
	RulesCount           int       `json:"rules_count"`
	ProtectionsCount     int       `json:"protections_count"`
	IncludesQueryHistory bool      `json:"includes_query_history"`
}

type BackupFileEntry struct {
	Filename  string    `json:"filename"`
	Kind      string    `json:"kind"`
	SizeBytes int64     `json:"size_bytes"`
	CreatedAt time.Time `json:"created_at"`
}

type BackupScheduleUpdate struct {
	Enabled        bool   `json:"enabled"`
	Interval       string `json:"interval"`        // e.g. "24h", "168h"
	RetentionCount int    `json:"retention_count"` // e.g. 7
	Password       string `json:"password,omitempty"`
}

type BackupScheduleStatus struct {
	Enabled        bool      `json:"enabled"`
	Interval       string    `json:"interval"`
	RetentionCount int       `json:"retention_count"`
	HasPassword    bool      `json:"has_password"`
	LastRunAt      time.Time `json:"last_run_at,omitzero"`
	LastFile       string    `json:"last_file,omitempty"`
	LastError      string    `json:"last_error,omitempty"`
	NextRunAt      time.Time `json:"next_run_at,omitzero"`
}

type BackupsOverview struct {
	Schedule BackupScheduleStatus `json:"schedule"`
	Files    []BackupFileEntry    `json:"files"`
}

type BackupExportResult struct {
	Filename string        `json:"filename"`
	Summary  BackupSummary `json:"summary"`
	Backup   string        `json:"backup"`
}

type BackupLocalCreateResult struct {
	File    BackupFileEntry `json:"file"`
	Summary BackupSummary   `json:"summary"`
}

type BackupRestoreResult struct {
	Revision int64         `json:"revision"`
	Summary  BackupSummary `json:"summary"`
	Warnings []string      `json:"warnings"`
}

// ReleaseController is the optional extension interface implemented by App (and
// test controllers) for 0.1.0-alpha.1 onboarding, diagnostics, support reports,
// and portable backups.
type ReleaseController interface {
	HomeLAN() *HomeLANInfo
	OnboardingStatus(ctx context.Context, callerIP string) (OnboardingStatus, error)
	UpdateOnboarding(ctx context.Context, callerIP string, patch OnboardingUpdate) (OnboardingStatus, error)
	StartOnboarding(ctx context.Context) error
	VerifyOnboardingVPN(ctx context.Context, callerIP, queryName string) (VPNVerifyResult, error)
	ConfirmLANDNS(ctx context.Context, callerIP string, req LANConfirmRequest) (LANConfirmResult, error)
	ApplyPrivacyChoices(ctx context.Context, req PrivacyApplyRequest) (ApplyResult, error)
	VerifyOnboardingDevice(ctx context.Context, callerIP string, req DeviceVerifyRequest) (DeviceVerifyResult, error)
	Diagnostics(ctx context.Context) (DiagnosticsReport, error)
	SupportReport(ctx context.Context) (SupportReport, error)
	BackupsOverview(ctx context.Context) (BackupsOverview, error)
	UpdateBackupSchedule(ctx context.Context, req BackupScheduleUpdate) (BackupScheduleStatus, error)
	ExportBackup(ctx context.Context, password string, opts BackupCreateOptions) (BackupExportResult, error)
	CreateLocalBackup(ctx context.Context, password string, opts BackupCreateOptions) (BackupLocalCreateResult, error)
	ReadLocalBackup(ctx context.Context, filename string) ([]byte, error)
	DeleteLocalBackup(ctx context.Context, filename string) error
	VerifyBackup(ctx context.Context, backupData []byte, password string) (BackupSummary, error)
	RestoreBackup(ctx context.Context, backupData []byte, password string) (BackupRestoreResult, error)
}
