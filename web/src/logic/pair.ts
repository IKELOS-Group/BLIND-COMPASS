export type NodeSelection = 'this' | 'peer'
type PairRole = 'primary' | 'secondary'

export function apiPath(method: string, path: string, node: NodeSelection = 'this'): string {
  const route = path.split('?', 1)[0]
  // Specific Node calls opt in. Only the console's per-Node routes are eligible for proxying.
  const nodeRead = /^\/(status|egress|upstream|lists|protections|pauses|cache|tls|events|servers|queries|config|reverse-resolvers)$/.test(route)
    || /^\/(upstream\/history|mullvad\/locations|protections\/[^/]+\/entries)$/.test(route)
  const nodeAction = /^\/(egress\/rotate|upstream\/rebenchmark|lists\/refresh|cache\/flush|servers\/(preview|test)|trace)$/.test(route)
  const nodeSection = /^\/config\/(listeners|tls|telemetry)$/.test(route)
  const canProxy = (method === 'GET' && nodeRead) || (method === 'POST' && nodeAction) || ((method === 'PUT' || method === 'PATCH') && nodeSection)
  return '/api/v1' + (node === 'peer' && canProxy ? '/peer' : '') + path
}

export interface NodeSummary {
  node: string; role: PairRole | 'standalone'; version: string; started_at: string; revision: number; primary_revision: number
  egress_healthy: boolean; active_tunnels: string[]; admitted_routes: number; lookups_per_minute: number; cache_hit_share: number
  blocking_enabled: boolean; blocking_paused: boolean; failed_lists: number; failed_protections: number
  listeners_running: number; listeners_total: number; config_error?: string
}

interface PairNode { node: string; role: PairRole | 'standalone'; summary: NodeSummary }
export interface Peer extends PairNode { reachable: boolean; last_seen: string }
export interface PairStatus {
  mode: PairNode['role']; self: PairNode; peer: Peer | null; shared_settings: { writable: boolean; reason: string }
}

export const roleName = (role: PairRole | 'standalone') => ({ primary: 'Primary', secondary: 'Secondary', standalone: 'Standalone' })[role]

export function summaryAge(lastSeen: string, now: number): string {
  const time = Date.parse(lastSeen)
  if (!Number.isFinite(time) || lastSeen.startsWith('0001-')) return 'age unknown'
  const seconds = Math.floor((now - time) / 1000)
  if (seconds < 1) return 'just now'
  const [count, unit] = seconds < 60 ? [seconds, 'second'] : seconds < 3600 ? [Math.floor(seconds / 60), 'minute']
    : seconds < 86400 ? [Math.floor(seconds / 3600), 'hour'] : [Math.floor(seconds / 86400), 'day']
  return `${count} ${unit}${count === 1 ? '' : 's'} ago`
}

export interface Pause { view?: string; client?: string; until: string }
interface PauseNodeResult { ok: boolean; error?: string }
export interface PauseResponse { this: PauseNodeResult; peer?: PauseNodeResult; pauses: Pause[] }

export function pauseResultWords(result: PauseResponse, action: 'pause' | 'resume'): string[] {
  const line = (node: string, r: PauseNodeResult) => r.ok
    ? `${node}: Blocking ${action === 'pause' ? 'paused' : 'resumed'}.`
    : `${node}: Could not ${action} blocking. ${r.error ?? ''}`.trim()
  return [line('This Node', result.this), ...(result.peer ? [line('Peer', result.peer)] : [])]
}
