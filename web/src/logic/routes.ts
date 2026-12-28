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

type SortableRoute = Parameters<typeof routeKey>[0] & { state: string; ewma_ms: number; queries?: number }
const roundedLatency = (ms: number) => ms > 0 ? Math.round(ms) : Number.POSITIVE_INFINITY

export function compareRoutes(a: SortableRoute, b: SortableRoute): number {
  const active = Number(b.state === 'active') - Number(a.state === 'active')
  if (active) return active
  const tunnel = a.tunnel_id.localeCompare(b.tunnel_id)
  const latency = roundedLatency(a.ewma_ms) - roundedLatency(b.ewma_ms)
  const order = a.state === 'active'
    ? tunnel || latency
    : Number((b.queries ?? 0) > 0) - Number((a.queries ?? 0) > 0) || latency || tunnel
  return order || routeKey(a).localeCompare(routeKey(b))
}

export const sortRoutes = <R extends SortableRoute>(routes: readonly R[]): R[] => [...routes].sort(compareRoutes)
