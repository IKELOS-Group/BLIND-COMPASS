// Pure helpers for the Overview statistics. Only types come from api.ts.
import type { ClientGroup, DomainGroup, OverviewBucket, OverviewResult, OverviewTotals, Protection, QueryEvent, ResolverGroup } from '../api.ts'
import { protectionName } from './blocking.ts'
import type { PairStatus } from './pair.ts'

export type TimeWindow = '1h' | '24h' | '7d' | '30d' | '90d'
export type NodeScope = 'both' | 'this' | 'peer'
export type DomainMode = 'name' | 'registered_domain'
/** Where the numbers come from: the Lookup Archive or the Nodes' in-memory rings. */
export type StatsSource = 'archive' | 'ring'

const HOUR = 3600_000
export const timeWindows: readonly { id: TimeWindow; ms: number }[] = [
  { id: '1h', ms: HOUR },
  { id: '24h', ms: 24 * HOUR },
  { id: '7d', ms: 7 * 24 * HOUR },
  { id: '30d', ms: 30 * 24 * HOUR },
  { id: '90d', ms: 90 * 24 * HOUR },
]
const windowMs = (window: TimeWindow) => timeWindows.find((w) => w.id === window)!.ms

/** True when the window reaches further back than the archive keeps. Unknown retention gates nothing. */
export function exceedsRetention(window: TimeWindow, retentionDays: number | undefined): boolean {
  return !!retentionDays && retentionDays > 0 && windowMs(window) > retentionDays * 24 * HOUR
}

/** The Node name a single-Node scope filters on; empty for Both Nodes or an unknown name. */
export function scopeNodeName(scope: NodeScope, pair: PairStatus | undefined): string {
  if (scope === 'this') return pair?.self.node ?? ''
  if (scope === 'peer') return pair?.peer?.node ?? ''
  return ''
}

export interface OverviewRequest {
  filter: { from: string; to: string; nodes?: string[] }
  domain_mode: DomainMode
  top_limit: number
}

/**
 * The body for `POST /archive/overview`. Both Nodes sends no Node filter, so rows
 * recorded under an earlier Node name still count. Returns null for a Peer whose
 * name is unknown: without a filter it would show Both Nodes under that label.
 */
export function buildOverviewRequest(
  o: { window: TimeWindow; scope: NodeScope; pair?: PairStatus; domainMode: DomainMode },
  nowMs = Date.now(),
): OverviewRequest | null {
  const node = scopeNodeName(o.scope, o.pair)
  if (o.scope === 'peer' && !node) return null
  return {
    filter: {
      from: new Date(nowMs - windowMs(o.window)).toISOString(),
      to: new Date(nowMs).toISOString(),
      ...(node ? { nodes: [node] } : {}),
    },
    domain_mode: o.domainMode,
    top_limit: 10,
  }
}

/** 409: the archive is off. 503: it cannot be reached. Anything else must be shown, not hidden by a fallback. */
export function classifyOverviewError(err: unknown): 'disabled' | 'unreachable' | 'error' {
  const status = (err as { status?: unknown } | null | undefined)?.status
  return status === 409 ? 'disabled' : status === 503 ? 'unreachable' : 'error'
}

// ---- in-memory fallback ----

const niceSteps = [60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 21600, 43200, 86400]
const maxBuckets = 60

function chooseStep(oldestMs: number, newestMs: number): number {
  const fits = (step: number) => Math.floor(newestMs / (step * 1000)) - Math.floor(oldestMs / (step * 1000)) < maxBuckets
  const nice = niceSteps.find(fits)
  if (nice) return nice
  let step = 86400
  while (!fits(step)) step += 86400
  return step
}

const emptyBucket = (atMs: number): OverviewBucket => ({
  at: new Date(atMs).toISOString(), total: 0, blocked: 0, blocked_by_protections: 0, cached: 0, authoritative: 0, upstream: 0, failed: 0, bogus: 0, avg_ms: 0,
})

/** One bucket per step from `from` to `to`, with zeros where nothing was recorded. */
export function zeroFill(series: OverviewBucket[], from: string, to: string, stepSeconds: number): OverviewBucket[] {
  const step = stepSeconds * 1000
  const fromMs = Date.parse(from)
  const toMs = Date.parse(to)
  if (!series.length || !(step > 0) || Number.isNaN(fromMs) || Number.isNaN(toMs)) return series
  const anchor = Date.parse(series[0].at)
  const start = anchor - Math.max(0, Math.floor((anchor - fromMs) / step)) * step
  const end = Math.max(toMs, Date.parse(series[series.length - 1].at))
  const count = Math.min(1000, Math.floor((end - start) / step) + 1)
  const byIndex = new Map(series.map((b) => [Math.round((Date.parse(b.at) - start) / step), b]))
  return Array.from({ length: count }, (_, i) => byIndex.get(i) ?? emptyBucket(start + i * step))
}

/** Join the rings of several Nodes. IDs are only unique within one Node, so repeats are dropped per ring. */
export function mergeEvents(...rings: QueryEvent[][]): QueryEvent[] {
  return rings.flatMap((ring) => [...new Map(ring.map((e) => [`${e.id}/${e.time}`, e])).values()])
}

export const normalizeName = (name: string) => name.trim().toLowerCase().replace(/(?<=.)\.$/, '')

const compare = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0)

function topNames(events: QueryEvent[], limit: number): DomainGroup[] {
  const counts = new Map<string, number>()
  for (const e of events) {
    const key = normalizeName(e.name)
    if (key) counts.set(key, (counts.get(key) ?? 0) + 1)
  }
  return [...counts]
    .map(([key, count]) => ({ key, count }))
    .sort((a, b) => b.count - a.count || compare(a.key, b.key))
    .slice(0, limit)
}

function topBlocked(events: QueryEvent[], limit: number): DomainGroup[] {
  const groups = new Map<string, { count: number; latest: number; list: string; protection: string; rule: string; sources: Set<string> }>()
  for (const e of events) {
    if (e.source !== 'blocked') continue
    const key = normalizeName(e.name)
    if (!key) continue
    const at = Date.parse(e.time)
    let g = groups.get(key)
    if (!g) groups.set(key, (g = { count: 0, latest: -Infinity, list: '', protection: '', rule: '', sources: new Set() }))
    g.count++
    g.sources.add(`${e.protection ?? ''}\0${e.list ?? ''}`)
    if (at >= g.latest) {
      g.latest = at
      g.list = e.list ?? ''
      g.protection = e.protection ?? ''
      g.rule = e.rule ?? ''
    }
  }
  return [...groups]
    .map(([key, g]) => ({
      key,
      count: g.count,
      ...(g.list ? { list: g.list } : {}),
      ...(g.protection ? { protection: g.protection } : {}),
      ...(g.rule ? { rule: g.rule } : {}),
      ...(g.sources.size ? { source_count: g.sources.size } : {}),
    }))
    .sort((a, b) => b.count - a.count || compare(a.key, b.key))
    .slice(0, limit)
}

function topClients(events: QueryEvent[], limit: number): ClientGroup[] {
  const groups = new Map<string, { client_name: string; client: string; latest: number; addresses: Set<string>; count: number }>()
  for (const e of events) {
    const name = normalizeName(e.client_name ?? '')
    const key = name ? `name:${name}` : `ip:${e.client}`
    const at = Date.parse(e.time)
    let g = groups.get(key)
    if (!g) groups.set(key, (g = { client_name: name, client: e.client, latest: at, addresses: new Set(), count: 0 }))
    if (at > g.latest) {
      g.latest = at
      g.client = e.client
    }
    g.addresses.add(e.client)
    g.count++
  }
  return [...groups.values()]
    .map((g) => ({ client_name: g.client_name, client: g.client, address_count: g.addresses.size, count: g.count }))
    .sort((a, b) => b.count - a.count || compare(a.client_name || a.client, b.client_name || b.client))
    .slice(0, limit)
}

function topResolvers(events: QueryEvent[], limit: number): ResolverGroup[] {
  const groups = new Map<string, { operator: string; count: number; ms: number }>()
  for (const e of events) {
    const resolver = e.source === 'upstream' ? e.route?.resolver : ''
    if (!resolver) continue
    let g = groups.get(resolver)
    if (!g) groups.set(resolver, (g = { operator: '', count: 0, ms: 0 }))
    g.operator ||= e.route?.resolver_operator ?? ''
    g.count++
    g.ms += e.ms
  }
  return [...groups]
    .map(([resolver, g]) => ({ resolver, operator: g.operator, count: g.count, avg_ms: g.ms / g.count }))
    .sort((a, b) => b.count - a.count || compare(a.resolver, b.resolver))
    .slice(0, limit)
}

/** The same shape the archive returns, computed from lookups held in memory. */
export function buildOverviewFromEvents(events: QueryEvent[], topLimit = 10): OverviewResult {
  const timed = events.map((e) => ({ e, at: Date.parse(e.time) })).filter((x) => !Number.isNaN(x.at))
  const sample = timed.map((x) => x.e)
  const oldest = timed.reduce((m, x) => Math.min(m, x.at), Infinity)
  const newest = timed.reduce((m, x) => Math.max(m, x.at), -Infinity)
  const step = timed.length ? chooseStep(oldest, newest) : 60

  const totals: OverviewTotals = {
    total: 0, blocked: 0, blocked_by_protections: 0, blocked_by_lists_rules: 0, cached: 0, stale: 0,
    authoritative: 0, rewritten: 0, upstream: 0, failed: 0, refused: 0, secure: 0, bogus: 0, avg_ms: 0,
  }
  const buckets = new Map<number, OverviewBucket>()
  let ms = 0
  for (const { e, at } of timed) {
    const atMs = Math.floor(at / (step * 1000)) * step * 1000
    let b = buckets.get(atMs)
    if (!b) buckets.set(atMs, (b = emptyBucket(atMs)))
    totals.total++
    if (e.verdict === 'secure') totals.secure = (totals.secure ?? 0) + 1
    if (e.verdict === 'bogus') {
      totals.bogus = (totals.bogus ?? 0) + 1
      b.bogus = (b.bogus ?? 0) + 1
    }
    b.total++
    ms += e.ms
    b.avg_ms += e.ms // a sum until the loop ends
    switch (e.source) {
      case 'blocked':
        totals.blocked++
        b.blocked++
        if (e.protection) {
          totals.blocked_by_protections++
          b.blocked_by_protections++
        } else totals.blocked_by_lists_rules++
        break
      case 'cache':
      case 'stale':
        totals.cached++
        b.cached++
        if (e.source === 'stale') totals.stale++
        break
      case 'authoritative':
      case 'rewrite':
        if (e.source === 'rewrite') totals.rewritten++
        else totals.authoritative++
        b.authoritative++
        break
      case 'upstream':
        totals.upstream++
        b.upstream++
        break
      case 'failed':
      case 'refused':
        if (e.source === 'refused') totals.refused++
        else totals.failed++
        b.failed++
    }
  }
  totals.avg_ms = totals.total ? ms / totals.total : 0

  const from = timed.length ? new Date(oldest).toISOString() : ''
  const to = timed.length ? new Date(newest).toISOString() : ''
  const series = [...buckets].sort((a, b) => a[0] - b[0]).map(([, b]) => ({ ...b, avg_ms: b.avg_ms / b.total }))
  return {
    from, to, step_seconds: step, retention_days: 0, dnssec_available: true, totals,
    series: zeroFill(series, from, to, step),
    top_clients: topClients(sample, topLimit),
    top_lookups: topNames(sample, topLimit),
    top_blocked: topBlocked(sample, topLimit),
    top_resolvers: topResolvers(sample, topLimit),
  }
}

// ---- links and words ----

export type DrillTarget =
  | { kind: 'client'; row: ClientGroup }
  | { kind: 'lookup' | 'blocked'; row: DomainGroup }
  | { kind: 'resolver'; row: ResolverGroup }

export interface DrillContext {
  source: StatsSource
  window: TimeWindow
  /** The Node name when one Node is in scope; empty for Both Nodes. */
  node: string
  /** Selected scope on Overview, carried to Queries in ring fallback mode. */
  scope?: NodeScope
  domainMode: DomainMode
}

function searchParams(window: TimeWindow, node: string) {
  const p = new URLSearchParams()
  p.set('range', window)
  if (node) p.set('nodes', node)
  return p
}

export const buildSearchLink = (window: TimeWindow, node: string) => `#/search?${searchParams(window, node)}`

export function buildOverviewDrillHref(target: DrillTarget, ctx: DrillContext): string {
  if (ctx.source === 'ring') {
    const term = target.kind === 'client' ? target.row.client_name || target.row.client : target.kind === 'resolver' ? target.row.resolver : target.row.key
    const only = target.kind === 'blocked' ? '&source=blocked' : target.kind === 'resolver' ? '&source=upstream' : ''
    const nodeParam = ctx.scope === 'this' || ctx.scope === 'peer' ? `&node=${ctx.scope}` : ''
    return `#/queries?q=${encodeURIComponent(term)}${only}${nodeParam}`
  }
  const p = searchParams(ctx.window, ctx.node)
  if (target.kind === 'client') {
    if (target.row.client_name) p.set('client_name', target.row.client_name)
    else p.set('client', target.row.client)
  } else if (target.kind === 'resolver') {
    p.set('sources', 'upstream')
    p.set('route', target.row.resolver)
  } else {
    if (target.kind === 'blocked') p.set('sources', 'blocked')
    p.set('name', target.row.key)
    p.set('match', ctx.domainMode === 'registered_domain' ? 'suffix' : 'exact')
  }
  return `#/search?${p}`
}

/** Format the Protection, Blocklist, or Custom Rule that blocked a lookup row. */
export function formatBlockSource(row: DomainGroup, protections?: readonly Protection[]): string | undefined {
  const prot = row.protection ? protectionName(protections, row.protection) : ''
  const rawList = row.list?.trim() ?? ''
  const isCustom = !prot && (rawList === 'custom' || (!rawList && !!row.rule))
  const list = rawList && rawList !== 'custom' ? rawList : ''

  let base = ''
  if (prot) {
    base = list && list.toLowerCase() !== prot.toLowerCase() ? `Protection: ${prot} (${list})` : `Protection: ${prot}`
  } else if (isCustom) {
    base = 'Custom Rule'
  } else if (list) {
    base = list
  }

  const ruleHead = (row.rule?.split('$', 1)[0] ?? '').trim()
  const exactAdblock = `||${row.key.toLowerCase()}^`
  const showRule =
    !!ruleHead &&
    ruleHead.toLowerCase() !== exactAdblock &&
    ruleHead.toLowerCase() !== row.key.toLowerCase() &&
    ruleHead.length <= 64

  const parts = [base, showRule ? ruleHead : ''].filter(Boolean)
  if (!parts.length) return undefined
  const extra = (row.source_count ?? 0) > 1 ? ` (+${(row.source_count ?? 1) - 1} more)` : ''
  return parts.join(' · ') + extra
}

/** A share as words: a small but real share never reads as 0%. */
export function percent(part: number, whole: number): string {
  if (!whole || !part) return '0%'
  const value = (part / whole) * 100
  if (value < 0.1) return '<0.1%'
  return `${value < 10 ? Math.round(value * 10) / 10 : Math.round(value)}%`
}
