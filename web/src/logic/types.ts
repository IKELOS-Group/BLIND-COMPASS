// Wire shapes of internal/model used by the diagnosis, mirrored from the Go JSON.
import type { Config } from '../api'

export type VPN = Config['vpn']
export type Upstream = Config['upstream']
export interface Settings { vpn: VPN; upstream: Upstream }

export type FaultCode = 'key' | 'config' | 'no_reply' | 'slow_routes' | 'few_operators' | 'no_routes' | 'stalled' | 'routes_lost'
  | 'vpn_network_unknown' | 'vpn_network_overlap' | 'insufficient_disjoint_routes' | 'backup_only'
export interface RouteReport {
  fault?: FaultCode
  eligible: number; tested: number; admitted: number; too_slow: number; lossy: number; no_dnssec: number; failed: number
  best_ms: number; limit_ms: number
  /** Below the minimum, but still answering from backup routes. */
  backup_only?: boolean
}
export interface Fault { code: FaultCode; detail: string; at: string; count: number; routes?: RouteReport }

export interface Server {
  name: string; operator: string; mullvad: boolean; country: string; city: string; city_name: string; owned: boolean
  endpoint: string; state: string; tunnel_id?: string; fault?: Fault
}
export interface Location {
  country: string; country_name: string; city: string; city_name: string; relays: number; owned: number; latitude: number; longitude: number
}
export interface Preview {
  servers: number; profiles: number; locations: Location[]; without: { filter: string; servers: number }[]; unknown: string[]
  mullvad_total?: number; mullvad_no_match?: string
}
export interface TunnelStatus {
  id: string; name: string; operator: string; jurisdiction: string; state: string; endpoint: string; rtt_ms: number; fault?: Fault; last_error?: string; replacing?: boolean
}
export interface EgressStatus {
  mode: string; healthy: boolean; direct_egress_allowed: boolean; next_rotation: string; retry_at: string; rotations: number; tunnels: TunnelStatus[]
}
export interface Route {
  tunnel_id: string; tunnel_name: string; relay: string; relay_operator: string; resolver: string; resolver_operator: string; protocol: string
  key_confirmed_at?: string; key_refresh_at?: string; key_expires_at?: string
  rtt_ms: number; state: string; backup?: boolean; reason?: string; ewma_ms: number; loss_percent: number; queries: number; dnssec: boolean
}
export interface DaemonStatus {
  revision: number; active_revision: number; config_error?: string; direct_egress_allowed: boolean; persisting_queries: boolean; lookups_per_minute: number
}
