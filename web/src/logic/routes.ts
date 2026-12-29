import type { Route } from './types.ts'

export function routeState(r: Pick<Route, 'state' | 'protocol' | 'relay' | 'reason'>) {
  const reason = r.reason ?? ''
  if (r.protocol === 'odoh' && r.state === 'trusted') return { label: 'Trusted', tone: 'ok', keyStatus: true } as const
  if (r.protocol === 'odoh' && !r.relay && r.state === 'quarantined') {
    if (reason.startsWith('ODoH target key is untrusted')) return { label: 'Key cooldown', tone: 'bad', keyStatus: true } as const
    if (reason.endsWith('(other exits are in the same network)')) return { label: 'Same exit network', tone: 'busy', keyStatus: true } as const
    if (reason === 'waiting: target key needs a matching fetch from a distinct VPN exit') return { label: 'Waiting for second exit', tone: 'busy', keyStatus: true } as const
    if (reason.startsWith('waiting: ')) return { label: 'Waiting for key', tone: 'busy', keyStatus: true } as const
    if (reason.startsWith('ODoH needs "dnscrypt"')) return { label: 'Needs DNSCrypt', tone: 'bad', keyStatus: true } as const
  }
  return { label: r.state, tone: r.state === 'active' ? 'ok' : 'bad', keyStatus: false } as const
}

/** Routes whose tunnel still exists; a route of a tunnel that has gone is not counted anywhere. */
export const liveRoutes = <R extends { tunnel_id: string }>(routes: R[] | undefined, tunnels: { id: string }[] | undefined): R[] =>
  routes?.filter((r) => tunnels?.some((t) => t.id === r.tunnel_id)) ?? []

/** Routes lookups are being sent over. */
export const usableRoutes = <R extends { state: string }>(routes: R[]): R[] => routes.filter((r) => r.state === 'active')

export const routeKey = (r: { tunnel_id: string; relay: string; resolver: string }) => `${r.tunnel_id}|${r.relay}|${r.resolver}`

export type RouteFilter = 'active' | 'quarantined' | 'all'

export const effectiveRouteFilter = (chosen: RouteFilter, activeCount: number, quarantinedCount: number): RouteFilter =>
  chosen === 'active' && activeCount === 0 && quarantinedCount > 0 ? 'quarantined' : chosen

export const filterRoutes = <R extends { state: string }>(routes: readonly R[], filter: RouteFilter): R[] =>
  filter === 'all' ? [...routes] : routes.filter((r) => (r.state === 'active') === (filter === 'active'))

/** Names of the exits whose only other way to retry a lookup is a backup route. */
export const backupDisjointExits = (routes: readonly { tunnel_id: string; tunnel_name: string }[], marked: Record<string, boolean> | undefined): string[] =>
  [...new Map(routes.filter((r) => marked?.[r.tunnel_id]).map((r) => [r.tunnel_id, r.tunnel_name])).values()]

/** Names of the exits answering lookups from backup routes alone. */
export const backupOnlyExits = (routes: readonly { tunnel_id: string; tunnel_name: string }[], stranded: Record<string, { backup_only?: boolean }> | undefined): string[] =>
  backupDisjointExits(routes, Object.fromEntries(Object.entries(stranded ?? {}).map(([id, r]) => [id, r.backup_only ?? false])))

type SortableRoute = Parameters<typeof routeKey>[0] & { backup?: boolean; state: string; ewma_ms: number; queries?: number }
const roundedLatency = (ms: number) => ms > 0 ? Math.round(ms) : Number.POSITIVE_INFINITY

export function compareRoutes(a: SortableRoute, b: SortableRoute): number {
  const active = Number(b.state === 'active') - Number(a.state === 'active')
  if (active) return active
  const tunnel = a.tunnel_id.localeCompare(b.tunnel_id)
  const backup = Number(a.backup ?? false) - Number(b.backup ?? false)
  const latency = roundedLatency(a.ewma_ms) - roundedLatency(b.ewma_ms)
  const order = a.state === 'active'
    ? tunnel || backup || latency
    : Number((b.queries ?? 0) > 0) - Number((a.queries ?? 0) > 0) || latency || tunnel
  return order || routeKey(a).localeCompare(routeKey(b))
}

export const sortRoutes = <R extends SortableRoute>(routes: readonly R[]): R[] => [...routes].sort(compareRoutes)
