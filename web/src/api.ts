import type { AssistantConfig } from './logic/assistant'
import type { DNSSECOutcome, DNSSECTestResult } from './logic/dnssec'
import { apiPath, type NodeSelection } from './logic/pair'

export type { NodeSelection } from './logic/pair'

// Types mirror internal/model JSON.
export type Scope = { view?: string; client?: string }
export interface Listener { name: string; protocol: string; address: string }
export interface View { name: string; listeners: string[] | null; client_cidrs: string[] | null; action: string; no_blocking: boolean; no_upstream: boolean }
export interface DNSRecord { name: string; type: string; ttl: number; value: string; views: string[] | null }
export interface Zone { name: string; views: string[] | null; policy: string; file: string; raw: string; records: DNSRecord[] | null; auto_ptr: boolean }
export interface ReverseResolver { address: string; cidrs: string[] | null }
export interface ReverseResolverStatus { address: string; cidrs: string[] | null; active: boolean; skipped?: string }
export interface Blocklist { name: string; url: string; format: string; views: string[] | null; disabled: boolean; allow: boolean; catalog: string }
export interface CatalogGroup { id: string; name: string; description: string }
export interface CatalogEntry { id: string; group: string; name: string; description: string; homepage: string; url: string; format: string; allow: boolean }
export interface Catalog { groups: CatalogGroup[]; lists: CatalogEntry[] }
export interface ListStatus { name: string; rules: number; skipped: number; updated_at: string; last_error?: string; catalog: string; orphaned: boolean }
export interface ProtectionSource { name: string; url: string; rules: number; updated_at: string; last_error: string }
export interface Protection {
  id: string; name: string; description: string; recommended?: boolean; warning?: string; kind: 'lists' | 'embedded' | 'check'
  enabled: boolean; state: 'off' | 'active' | 'waiting' | 'failed'; rules: number; sources: ProtectionSource[] | null; last_error: string
}
export interface Protections { protections: Protection[]; budget: { used: number; limit: number } }
export interface Rule { rule: string; views: string[] | null; comment: string }
export interface Profile {
  name: string; operator: string; jurisdiction: string; private_key: string; preshared_key: string; public_key: string
  endpoint: string; addresses: string[] | null; allowed_ips: string[] | null; mtu: number; persistent_keepalive: number; disabled: boolean
}
export interface Mullvad {
  disabled: boolean; private_key: string; addresses: string[] | null; countries: string[] | null; cities: string[] | null
  owned_only: boolean; max_distance_km: number; latitude: number; longitude: number; port: number
}
export interface Stamp { name: string; stamp: string; operator: string; jurisdiction: string; asn: number }
export interface UserAccount {
  username: string
  password_hash?: string
}
export interface RealmConfig {
  id: string
  name: string
  enabled: boolean
  issuer: string
  address: string
  ca_pem: string
  client_id: string
  client_secret: string
  scopes: string[] | null
  username_claim: string
  groups_claim: string
  allowed_groups: string[] | null
  scim_enabled: boolean
  scim_token: string
}
export interface AuthConfig {
  local_disabled: boolean
  users: UserAccount[] | null
  realms: RealmConfig[] | null
}
export interface Config {
  auth: AuthConfig
  site: { name: string; base_domain: string }
  listeners: Listener[]
  views: View[]
  zones: Zone[]
  reverse_resolvers: ReverseResolver[]
  blocklists: Blocklist[]
  rules: Rule[]
  protections: { enabled: string[] | null }
  blocking: { disabled: boolean; mode: string; ttl: number; refresh_interval: string }
  vpn: { mode: string; min_interval: string; max_interval: string; drain_grace: string; scatter_tunnels: number; profiles: Profile[] | null; mullvad: Mullvad | null }
  upstream: {
    hops: string; protocols: string[]; odoh_share?: number; pool_size: number; max_rtt_ms: number; backup_max_rtt_ms: number; retry_after: string
    require_distinct_jurisdictions: boolean; exclude_operators: string[] | null; resolvers: Stamp[] | null; relays: Stamp[] | null; exclusive: boolean
  }
  dnssec: { validate?: boolean; negative_trust_anchors?: string[]; trust_anchors?: string[] }
  cache: { disabled: boolean; max_entries: number; disable_optimistic: boolean; stale_max_age: string; stale_ttl: number; min_ttl: number; max_ttl: number }
  telemetry: { disable_history: boolean; ring_size: number; persist_queries: boolean; persist_path: string; retention_days: number }
  archive?: { enabled: boolean }
  assistant: AssistantConfig
  tls: {
    mode: string; cert_pem: string; key_pem: string; cert_file: string; key_file: string; domains: string[] | null; tailscale_socket: string
    acme: { email: string; directory_url: string; provider: string; credentials: Record<string, string> | null } | null
  }
  ha: { mode: string; node_name: string; listen_address: string; primary_url: string; server_name: string; ca_pem: string; token: string }
}
export interface Route {
  tunnel_id: string; tunnel_name: string; vpn_operator: string; relay: string; relay_operator: string; resolver: string
  resolver_operator: string; protocol: string; rtt_ms: number
}
export interface RouteStatus extends Route { state: string; reason?: string; ewma_ms: number; loss_percent: number; queries: number; failures: number; dnssec: boolean }
export interface Tunnel { id: string; name: string; operator: string; jurisdiction: string; state: string; endpoint: string; rtt_ms: number; in_flight: number; last_error?: string }
export interface Egress { mode: string; healthy: boolean; direct_egress_allowed: boolean; next_rotation: string; rotations: number; tunnels: Tunnel[] }
export interface Status {
  version: string; started_at: string; revision: number; active_revision: number; config_error?: string; direct_egress_allowed: boolean; persisting_queries: boolean
  listeners: (Listener & { running: boolean; error?: string })[]
}
export interface QueryEvent extends DNSSECOutcome {
  id: number; time: string; client: string; client_name?: string; view: string; listener: string; transport: string; name: string; type: string
  rcode: string; source: string; rule?: string; list?: string; protection?: string; answers?: string[]; route?: Route; ms: number; error?: string
}

export interface OverviewTotals {
  total: number; blocked: number; blocked_by_protections: number; blocked_by_lists_rules: number
  secure?: number; bogus?: number; cached: number; stale: number; authoritative: number; rewritten: number; upstream: number; failed: number; refused: number; avg_ms: number
}
export interface OverviewBucket {
  at: string; total: number; blocked: number; blocked_by_protections: number
  cached: number; authoritative: number; upstream: number; failed: number; bogus?: number; avg_ms: number
}
export interface ClientGroup { client_name: string; client: string; address_count: number; count: number }
export interface DomainGroup { key: string; count: number; list?: string; protection?: string; rule?: string; source_count?: number }
export interface ResolverGroup { resolver: string; operator: string; count: number; avg_ms: number }
export interface OverviewResult {
  from: string; to: string; step_seconds: number; retention_days: number
  totals: OverviewTotals; series: OverviewBucket[]; dnssec_available?: boolean
  top_clients: ClientGroup[]; top_lookups: DomainGroup[]; top_blocked: DomainGroup[]; top_resolvers: ResolverGroup[]
}
// ---- onboarding, diagnostics, support and backups (internal/model/release.go) ----

export type ProfileID = 'essential' | 'balanced' | 'strict' | 'custom' | 'disabled'
export type HistoryMode = 'max_privacy' | 'standard' | 'persistent'
export type OnboardingStepID = 'welcome' | 'vpn' | 'dns_privacy' | 'device_test' | 'router'

export interface ProtectionProfileSpec {
  id: ProfileID; name: string; description: string; recommended?: boolean; warning?: string
  blocking_disabled: boolean; protections: string[] | null; catalog_lists: string[] | null
}
export interface OnboardingState {
  started: boolean; completed: boolean; dismissed: boolean; current_step: string; completed_steps: string[] | null
  vpn_verified: boolean; vpn_verified_at?: string; vpn_verified_tunnel?: string; vpn_verified_route?: string
  lan_dns_confirmed: boolean; lan_dns_confirmed_at?: string; lan_dns_address?: string; lan_dns_cidrs?: string[]
  protection_profile?: string; query_history_mode?: string; device_platform?: string; previous_dns?: string; test_device_ip?: string
  device_verified: boolean; device_verified_at?: string; device_verified_client?: string; router_previous_dns?: string; updated_at?: string
}
export type CheckStatus = 'ok' | 'warn' | 'bad'
export interface PreflightCheck { id: string; title: string; status: CheckStatus; summary: string; detail?: string; resolution?: string }
export interface ListReadinessSummary { ready: boolean; total: number; active: number; waiting: number; failed: number; summary: string }
export interface OnboardingStatus {
  active: boolean; state: OnboardingState; remaining_steps: string[] | null; caller_ip?: string
  suggested_lan_ip?: string; suggested_port: number; suggested_cidrs: string[] | null
  console_url?: string; cert_fingerprint_sha256?: string; cert_self_signed: boolean; direct_egress_allowed: boolean
  preflight: PreflightCheck[] | null; profiles: ProtectionProfileSpec[] | null; current_profile: string
  current_history_mode: string; current_retention_days: number; list_readiness: ListReadinessSummary
}
export interface OnboardingUpdate {
  started?: boolean; completed?: boolean; dismissed?: boolean; current_step?: string; completed_steps?: string[]
  device_platform?: string; previous_dns?: string; test_device_ip?: string; router_previous_dns?: string
}
export interface VPNVerifyResult {
  ok: boolean; name: string; rcode?: string; answers: string[] | null; tunnel?: string; vpn_operator?: string; relay?: string
  relay_operator?: string; resolver?: string; resolver_operator?: string; protocol?: string; total_ms: number
  direct_rejected?: boolean; diagnosis?: string; hints: string[] | null; onboarding: OnboardingStatus
}
export interface LANConfirmRequest {
  confirmed: boolean; listen_ip: string; port: number; allowed_cidrs: string[]; protection_profile: string
  query_history_mode: string; retention_days?: number
}
export interface LANConfirmResult {
  ok: boolean; listener_address: string; listener_running: boolean; listener_error?: string; revision: number; onboarding: OnboardingStatus
}
export interface PrivacyApplyRequest { protection_profile: string; query_history_mode: string; retention_days?: number }
export interface PrivacyApplyResult { revision: number; changed: boolean; changes: string[] | null }
export interface DeviceVerifyRequest { client_ip?: string; device_platform?: string; previous_dns?: string }
export interface DeviceVerifyResult {
  verified: boolean; observed_client?: string; observed_at?: string; lookups_seen: number; message: string; onboarding: OnboardingStatus
}
export interface HealthCheck { id: string; title: string; status: CheckStatus; summary: string; detail?: string; remediation?: string }
export interface DiagnosticsReport { generated_at: string; overall: CheckStatus; checks: HealthCheck[] | null; dnssec?: DNSSECTestResult }
export interface SupportReport {
  generated_at: string; product: string; version: string; filename: string; included: string[] | null; redacted: string[] | null
  diagnostics: DiagnosticsReport; text: string
}
export type BackupKind = 'manual' | 'scheduled' | 'pre-upgrade'
export interface BackupSummary {
  format: string; format_version: number; created_at: string; app_version: string; kind?: string; site_name?: string
  users_count: number; realms_count: number; vpn_profiles_count: number; mullvad_enabled: boolean; listeners_count: number
  views_count: number; zones_count: number; zone_files_count: number; blocklists_count: number; rules_count: number
  protections_count: number; includes_query_history: boolean
}
export interface BackupFileEntry { filename: string; kind: string; size_bytes: number; created_at: string }
export interface BackupScheduleUpdate { enabled: boolean; interval: string; retention_count: number; password?: string }
export interface BackupScheduleStatus {
  enabled: boolean; interval: string; retention_count: number; has_password: boolean
  last_run_at?: string; last_file?: string; last_error?: string; next_run_at?: string
}
export interface BackupsOverview { schedule: BackupScheduleStatus; files: BackupFileEntry[] | null }
export interface BackupExportResult { filename: string; summary: BackupSummary; backup: string }
export interface BackupLocalCreateResult { file: BackupFileEntry; summary: BackupSummary }
export interface BackupRestoreResult { revision: number; summary: BackupSummary; warnings: string[] | null }

export interface FieldError { path: string; message: string }

export class APIError extends Error {
  constructor(public status: number, message: string, public fields: FieldError[] = [], public data?: { enabled?: boolean; peer_unreachable?: boolean }) {
    super(message)
  }
}

export const auth = { csrf: '', onExpired: () => {} }

/** `text` returns a successful response body as it is, for the plain-text endpoints. */
export interface Opts { body?: unknown; yaml?: string; revision?: number; background?: boolean; text?: boolean; node?: NodeSelection; signal?: AbortSignal }

export async function call<T>(method: string, path: string, o: Opts = {}): Promise<T> {
  const headers: Record<string, string> = {}
  if (auth.csrf) headers['X-CSRF-Token'] = auth.csrf
  if (o.revision) headers['If-Match'] = `"${o.revision}"`
  if (o.background) headers['X-Background'] = '1'
  let body: string | undefined
  if (o.yaml !== undefined) {
    headers['Content-Type'] = 'application/yaml'
    body = o.yaml
  } else if (o.body !== undefined) {
    headers['Content-Type'] = 'application/json'
    body = JSON.stringify(o.body)
  }
  let res: Response
  try {
    res = await fetch(apiPath(method, path, o.node), { method, headers, body, signal: o.signal })
  } catch {
    throw new APIError(0, 'Cannot reach the server')
  }
  if (o.text && res.ok) return (await res.text()) as T
  const data = await res.json().catch(() => ({}))
  if (!res.ok) {
    if (res.status === 401 && !path.startsWith('/auth/')) auth.onExpired()
    throw new APIError(res.status, data.error ?? res.statusText, data.fields, data)
  }
  return data as T
}

export const testDNSSEC = () => call<DNSSECTestResult>('POST', '/diagnostics/dnssec')

export const describe = (e: unknown) =>
  e instanceof APIError ? [e.message, ...e.fields.map((f) => `${f.path}: ${f.message}`)].join('\n') : String(e)
