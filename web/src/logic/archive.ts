// Types and pure helpers for the Lookup Archive API and Search page.
import type { QueryEvent, Route } from '../api.ts'
import { dnssecVerdicts, edeLabel, type DNSSECVerdict } from './dnssec.ts'

export interface ArchiveConfig {
  enabled: boolean
  url: string
  ca_pem: string
  database: string
  table: string
  write_user: string
  write_password: string
  read_user: string
  read_password: string
  retention_days: number
}

export const defaultArchiveConfig: ArchiveConfig = {
  enabled: false,
  url: '',
  ca_pem: '',
  database: 'blind_compass',
  table: 'lookups',
  write_user: '',
  write_password: '',
  read_user: '',
  read_password: '',
  retention_days: 90,
}

export interface ArchiveStatus {
  enabled: boolean
  reachable: boolean
  last_ok: string | null
  last_error: string
  queued: number
  spooled_batches: number
  spooled_bytes: number
  sent: number
  dropped: number
  lag_seconds: number
  rows: number
  oldest: string | null
  newest: string | null
}

export type NameMatch = 'exact' | 'suffix' | 'wildcard' | 'regex'
export type RangePreset = '1h' | '24h' | '7d' | '30d' | '90d' | 'custom'
export type TopBy =
  | 'name'
  | 'registered_domain'
  | 'client'
  | 'client_name'
  | 'client_identity'
  | 'view'
  | 'node'
  | 'type'
  | 'rcode'
  | 'source'
  | 'rule'
  | 'list'
  | 'protection'
  | 'answer'
export type NewBy = 'name' | 'registered_domain' | 'client' | 'client_name'
export type SeriesBy = '' | 'node' | 'source' | 'view' | 'rcode'
export type ClientsBy = 'client_identity' | 'client' | 'client_name'
export type DecidedBy = 'list' | 'rule' | 'protection'
export type SearchTab = 'lookups' | 'top-names' | 'top-domains' | 'top-clients' | 'top-blocked' | 'top-bogus' | 'decided' | 'new'
export type NewSincePreset = '1h' | '24h' | '7d' | '30d' | 'custom'

export interface ArchiveFilter {
  nodes?: string[]
  from?: string
  to?: string
  client?: string
  client_cidr?: string
  client_name?: string
  view?: string
  name?: string
  name_match?: NameMatch
  types?: string[]
  rcodes?: string[]
  sources?: string[]
  verdict?: DNSSECVerdict
  ede?: number
  rule?: string
  list?: string
  protection?: string
  answer?: string
  route?: string
}

export interface ArchiveCursor {
  time: string
  node: string
  event_id: number
}

export interface ArchiveRow extends QueryEvent {
  node: string
}

export interface SearchResult {
  rows: ArchiveRow[]
  next: ArchiveCursor | null
  dnssec_available?: boolean
}

export interface ArchiveGroup {
  key: string
  count: number
  first: string
  last?: string
  client_name?: string
  client?: string
  address_count?: number
}

export interface GroupsResult {
  rows: ArchiveGroup[]
}

export interface SeriesPoint {
  at: string
  key: string
  count: number
  avg_ms: number
}

export interface SeriesResult {
  points: SeriesPoint[]
}

export interface SearchState {
  range: RangePreset
  from: string
  to: string
  nodes: string[]
  client: string
  clientCIDR?: string
  clientName: string
  view: string
  name: string
  nameMatch: NameMatch
  types: string[]
  rcodes: string[]
  sources: string[]
  verdict?: DNSSECVerdict
  ede?: number
  rule: string
  list: string
  protection: string
  answer: string
  route: string
  tab: SearchTab
  clientsBy: ClientsBy
  decidedBy: DecidedBy
  newBy: NewBy
  newSince: NewSincePreset
  newSinceAt: string
  seriesBy: SeriesBy
}

export const defaultSearchState: SearchState = {
  range: '24h',
  from: '',
  to: '',
  nodes: [],
  client: '',
  clientName: '',
  view: '',
  name: '',
  nameMatch: 'exact',
  types: [],
  rcodes: [],
  sources: [],
  rule: '',
  list: '',
  protection: '',
  answer: '',
  route: '',
  tab: 'lookups',
  clientsBy: 'client_identity',
  decidedBy: 'list',
  newBy: 'name',
  newSince: '24h',
  newSinceAt: '',
  seriesBy: '',
}

export const rangePresets: readonly { id: RangePreset; label: string; ms?: number }[] = [
  { id: '1h', label: 'Last hour', ms: 60 * 60 * 1000 },
  { id: '24h', label: '24 hours', ms: 24 * 60 * 60 * 1000 },
  { id: '7d', label: '7 days', ms: 7 * 24 * 60 * 60 * 1000 },
  { id: '30d', label: '30 days', ms: 30 * 24 * 60 * 60 * 1000 },
  { id: '90d', label: '90 days', ms: 90 * 24 * 60 * 60 * 1000 },
  { id: 'custom', label: 'Custom' },
]

export const newSincePresets: readonly { id: NewSincePreset; label: string; ms?: number }[] = [
  { id: '1h', label: 'Last hour', ms: 60 * 60 * 1000 },
  { id: '24h', label: '24 hours', ms: 24 * 60 * 60 * 1000 },
  { id: '7d', label: '7 days', ms: 7 * 24 * 60 * 60 * 1000 },
  { id: '30d', label: '30 days', ms: 30 * 24 * 60 * 60 * 1000 },
  { id: 'custom', label: 'Custom time' },
]

export const nameMatchOptions: readonly [NameMatch, string][] = [
  ['exact', 'Exact'],
  ['suffix', 'Suffix (domain + subdomains)'],
  ['wildcard', 'Wildcard (* and ?)'],
  ['regex', 'Regex (RE2)'],
]

export const sourceInfo: Record<string, { label: string; tone: 'ok' | 'busy' | 'bad' | 'idle'; color: string }> = {
  upstream: { label: 'Upstream', tone: 'ok', color: 'var(--color-accent)' },
  cache: { label: 'Cache', tone: 'ok', color: 'var(--color-ok)' },
  stale: { label: 'Stale cache', tone: 'busy', color: '#74c0fc' },
  authoritative: { label: 'Local DNS', tone: 'ok', color: '#94d82d' },
  rewrite: { label: 'Rewritten', tone: 'busy', color: 'var(--color-warn)' },
  blocked: { label: 'Blocked', tone: 'bad', color: 'var(--color-bad)' },
  refused: { label: 'Refused', tone: 'bad', color: '#e599f7' },
  failed: { label: 'Failed', tone: 'bad', color: '#ffa94d' },
}

export const knownSources = Object.keys(sourceInfo)

export function resultLabel(source: string): string {
  return sourceInfo[source]?.label ?? (source || 'Unknown')
}

export function resultTone(source: string): 'ok' | 'busy' | 'bad' | 'idle' {
  return sourceInfo[source]?.tone ?? 'idle'
}

const validRanges = new Set<RangePreset>(['1h', '24h', '7d', '30d', '90d', 'custom'])
const validMatches = new Set<NameMatch>(['exact', 'suffix', 'wildcard', 'regex'])
const validTabs = new Set<SearchTab>(['lookups', 'top-names', 'top-domains', 'top-clients', 'top-blocked', 'top-bogus', 'decided', 'new'])
const validClientsBy = new Set<ClientsBy>(['client_identity', 'client', 'client_name'])
const validDecided = new Set<DecidedBy>(['list', 'rule', 'protection'])
const validNewBy = new Set<NewBy>(['name', 'registered_domain', 'client', 'client_name'])
const validNewSince = new Set<NewSincePreset>(['1h', '24h', '7d', '30d', 'custom'])
const validSeriesBy = new Set<SeriesBy>(['', 'node', 'source', 'view', 'rcode'])

function splitList(raw: string | null, upper = false): string[] {
  if (!raw) return []
  const seen = new Set<string>()
  const out: string[] = []
  for (const part of raw.split(',')) {
    const trimmed = part.trim()
    if (!trimmed) continue
    const val = upper ? trimmed.toUpperCase() : trimmed
    if (!seen.has(val)) {
      seen.add(val)
      out.push(val)
    }
  }
  return out
}

/** Client hostnames are recorded lowercase and without the trailing dot. */
function normalizeClientName(name: string): string {
  return name.trim().toLowerCase().replace(/\.+$/, '')
}

export function parseEDE(value: string): number | undefined {
  const text = value.trim()
  const code = Number(text)
  return /^\d+$/.test(text) && code <= 65535 ? code : undefined
}

/** Parse search state from a URLSearchParams or `#/search?...` hash string. */
export function parseSearchURL(hashOrQuery: string): SearchState {
  const qIndex = hashOrQuery.indexOf('?')
  const query = qIndex >= 0 ? hashOrQuery.slice(qIndex + 1) : hashOrQuery.startsWith('#') ? '' : hashOrQuery
  const p = new URLSearchParams(query)

  const rawRange = p.get('range') as RangePreset | null
  const range: RangePreset = rawRange && validRanges.has(rawRange) ? rawRange : '24h'
  const rawMatch = p.get('match') as NameMatch | null
  const nameMatch: NameMatch = rawMatch && validMatches.has(rawMatch) ? rawMatch : 'exact'
  const rawTab = p.get('tab') as SearchTab | null
  const tab: SearchTab = rawTab && validTabs.has(rawTab) ? rawTab : 'lookups'
  const rawClientsBy = p.get('clients_by') as ClientsBy | null
  const clientsBy: ClientsBy = rawClientsBy && validClientsBy.has(rawClientsBy) ? rawClientsBy : 'client_identity'
  const rawDecided = p.get('decided') as DecidedBy | null
  const decidedBy: DecidedBy = rawDecided && validDecided.has(rawDecided) ? rawDecided : 'list'
  const rawNewBy = p.get('new_by') as NewBy | null
  const newBy: NewBy = rawNewBy && validNewBy.has(rawNewBy) ? rawNewBy : 'name'
  const rawSince = p.get('since') as NewSincePreset | null
  const newSince: NewSincePreset = rawSince && validNewSince.has(rawSince) ? rawSince : '24h'
  const rawSplit = (p.get('split') ?? '') as SeriesBy
  const seriesBy: SeriesBy = validSeriesBy.has(rawSplit) ? rawSplit : ''
  const client = (p.get('client') ?? '').trim()
  const clientCIDR = (p.get('client_cidr') ?? '').trim()

  const verdict = dnssecVerdicts.find((v) => v === p.get('verdict'))
  const ede = parseEDE(p.get('ede') ?? '')

  return {
    range,
    from: range === 'custom' ? (p.get('from') ?? '') : '',
    to: range === 'custom' ? (p.get('to') ?? '') : '',
    nodes: splitList(p.get('nodes')),
    client: client || clientCIDR,
    ...(client && clientCIDR ? { clientCIDR } : {}),
    clientName: normalizeClientName(p.get('client_name') ?? ''),
    view: (p.get('view') ?? '').trim(),
    name: (p.get('name') ?? '').trim(),
    nameMatch,
    types: splitList(p.get('types'), true),
    rcodes: splitList(p.get('rcodes'), true),
    sources: splitList(p.get('sources')),
    ...(verdict ? { verdict } : {}),
    ...(ede !== undefined ? { ede } : {}),
    rule: (p.get('rule') ?? '').trim(),
    list: (p.get('list') ?? '').trim(),
    protection: (p.get('protection') ?? '').trim(),
    answer: (p.get('answer') ?? '').trim(),
    route: (p.get('route') ?? '').trim(),
    tab,
    clientsBy,
    decidedBy,
    newBy,
    newSince,
    newSinceAt: newSince === 'custom' ? (p.get('since_at') ?? '') : '',
    seriesBy,
  }
}

/** Serialize search state to a canonical `#/search` or `#/search?...` hash. */
export function buildSearchHash(state: SearchState): string {
  const p = new URLSearchParams()
  if (state.range !== '24h') p.set('range', state.range)
  if (state.range === 'custom') {
    if (state.from) p.set('from', state.from)
    if (state.to) p.set('to', state.to)
  }
  if (state.nodes.length) p.set('nodes', state.nodes.join(','))
  if (state.client.trim()) p.set('client', state.client.trim())
  if (state.clientCIDR) p.set('client_cidr', state.clientCIDR)
  const clientName = normalizeClientName(state.clientName)
  if (clientName) p.set('client_name', clientName)
  if (state.view.trim()) p.set('view', state.view.trim())
  if (state.name.trim()) {
    p.set('name', state.name.trim())
    if (state.nameMatch !== 'exact') p.set('match', state.nameMatch)
  }
  if (state.types.length) p.set('types', state.types.join(','))
  if (state.rcodes.length) p.set('rcodes', state.rcodes.join(','))
  if (state.sources.length) p.set('sources', state.sources.join(','))
  if (state.verdict) p.set('verdict', state.verdict)
  if (state.ede !== undefined) p.set('ede', String(state.ede))
  if (state.rule.trim()) p.set('rule', state.rule.trim())
  if (state.list.trim()) p.set('list', state.list.trim())
  if (state.protection.trim()) p.set('protection', state.protection.trim())
  if (state.answer.trim()) p.set('answer', state.answer.trim())
  if (state.route.trim()) p.set('route', state.route.trim())
  if (state.tab !== 'lookups') p.set('tab', state.tab)
  if (state.tab === 'top-clients' && state.clientsBy !== 'client_identity') p.set('clients_by', state.clientsBy)
  if (state.tab === 'decided' && state.decidedBy !== 'list') p.set('decided', state.decidedBy)
  if (state.tab === 'new') {
    if (state.newBy !== 'name') p.set('new_by', state.newBy)
    if (state.newSince !== '24h') p.set('since', state.newSince)
    if (state.newSince === 'custom' && state.newSinceAt) p.set('since_at', state.newSinceAt)
  }
  if (state.seriesBy) p.set('split', state.seriesBy)
  const qs = p.toString()
  return qs ? `#/search?${qs}` : '#/search'
}

/** Resolve preset or custom timestamps into concrete UTC bounds. */
export function resolveTimeRange(
  state: Pick<SearchState, 'range' | 'from' | 'to'>,
  nowMs = Date.now(),
): { fromMs: number; toMs: number; fromISO: string; toISO: string; valid: boolean; error: string } {
  if (state.range !== 'custom') {
    const preset = rangePresets.find((r) => r.id === state.range)
    const span = preset?.ms ?? 24 * 60 * 60 * 1000
    const toMs = nowMs
    const fromMs = toMs - span
    return {
      fromMs,
      toMs,
      fromISO: new Date(fromMs).toISOString(),
      toISO: new Date(toMs).toISOString(),
      valid: true,
      error: '',
    }
  }

  const parsedTo = state.to ? Date.parse(state.to) : nowMs
  if (Number.isNaN(parsedTo)) {
    return { fromMs: nowMs - 86400_000, toMs: nowMs, fromISO: '', toISO: '', valid: false, error: 'Custom "To" time is not a valid date.' }
  }
  const parsedFrom = state.from ? Date.parse(state.from) : parsedTo - 24 * 60 * 60 * 1000
  if (Number.isNaN(parsedFrom)) {
    return { fromMs: parsedTo - 86400_000, toMs: parsedTo, fromISO: '', toISO: '', valid: false, error: 'Custom "From" time is not a valid date.' }
  }
  if (parsedFrom >= parsedTo) {
    return {
      fromMs: parsedFrom,
      toMs: parsedTo,
      fromISO: new Date(parsedFrom).toISOString(),
      toISO: new Date(parsedTo).toISOString(),
      valid: false,
      error: '"From" time must be earlier than "To" time.',
    }
  }
  return {
    fromMs: parsedFrom,
    toMs: parsedTo,
    fromISO: new Date(parsedFrom).toISOString(),
    toISO: new Date(parsedTo).toISOString(),
    valid: true,
    error: '',
  }
}

/** Resolve the "first seen since" timestamp for the New view. */
export function resolveNewSince(
  state: Pick<SearchState, 'newSince' | 'newSinceAt'>,
  nowMs = Date.now(),
): { sinceISO: string; valid: boolean; error: string } {
  if (state.newSince !== 'custom') {
    const preset = newSincePresets.find((p) => p.id === state.newSince)
    const span = preset?.ms ?? 24 * 60 * 60 * 1000
    return { sinceISO: new Date(nowMs - span).toISOString(), valid: true, error: '' }
  }
  if (!state.newSinceAt) {
    return { sinceISO: '', valid: false, error: 'Choose a "Since" time.' }
  }
  const ms = Date.parse(state.newSinceAt)
  if (Number.isNaN(ms)) {
    return { sinceISO: '', valid: false, error: '"Since" time is not a valid date.' }
  }
  return { sinceISO: new Date(ms).toISOString(), valid: true, error: '' }
}

/** Convert UI search state into the JSON filter object expected by `/api/v1/archive/*`. */
export function buildArchiveFilter(
  state: SearchState,
  nowMs = Date.now(),
  overrides?: Partial<ArchiveFilter>,
): ArchiveFilter {
  const { fromISO, toISO } = resolveTimeRange(state, nowMs)
  const filter: ArchiveFilter = {}
  if (fromISO) filter.from = fromISO
  if (toISO) filter.to = toISO
  if (state.nodes.length) filter.nodes = [...state.nodes]
  const client = state.client.trim()
  if (client) {
    if (client.includes('/')) filter.client_cidr = client
    else filter.client = client
  }
  if (state.clientCIDR) filter.client_cidr = state.clientCIDR
  const clientName = normalizeClientName(state.clientName)
  if (clientName) filter.client_name = clientName
  if (state.view.trim()) filter.view = state.view.trim()
  if (state.name.trim()) {
    filter.name = state.name.trim()
    filter.name_match = state.nameMatch
  }
  if (state.types.length) filter.types = state.types.map((t) => t.toUpperCase())
  if (state.rcodes.length) filter.rcodes = state.rcodes.map((r) => r.toUpperCase())
  if (state.sources.length) filter.sources = [...state.sources]
  if (state.verdict) filter.verdict = state.verdict
  if (state.ede !== undefined) filter.ede = state.ede
  if (state.rule.trim()) filter.rule = state.rule.trim()
  if (state.list.trim()) filter.list = state.list.trim()
  if (state.protection.trim()) filter.protection = state.protection.trim()
  if (state.answer.trim()) filter.answer = state.answer.trim()
  if (state.route.trim()) filter.route = state.route.trim()
  return overrides ? { ...filter, ...overrides } : filter
}

export type ClickFilterField =
  | 'node'
  | 'client'
  | 'client_name'
  | 'view'
  | 'name'
  | 'registered_domain'
  | 'type'
  | 'rcode'
  | 'source'
  | 'rule'
  | 'list'
  | 'protection'
  | 'answer'
  | 'route'

function addUnique(list: readonly string[], value: string): string[] {
  return list.includes(value) ? [...list] : [...list, value]
}

/** Return a new SearchState with a clicked value applied as a filter. */
export function applyClickFilter(state: SearchState, field: ClickFilterField, rawValue: string): SearchState {
  const value = rawValue.trim()
  if (!value) return state
  switch (field) {
    case 'node':
      return { ...state, nodes: addUnique(state.nodes, value) }
    case 'client':
      return { ...state, client: value }
    case 'client_name':
      return { ...state, clientName: normalizeClientName(value) }
    case 'view':
      return { ...state, view: value }
    case 'name':
      return { ...state, name: value, nameMatch: 'exact' }
    case 'registered_domain':
      return { ...state, name: value, nameMatch: 'suffix' }
    case 'type':
      return { ...state, types: addUnique(state.types, value.toUpperCase()) }
    case 'rcode':
      return { ...state, rcodes: addUnique(state.rcodes, value.toUpperCase()) }
    case 'source':
      return { ...state, sources: addUnique(state.sources, value) }
    case 'rule':
      return { ...state, rule: value }
    case 'list':
      return { ...state, list: value }
    case 'protection':
      return { ...state, protection: value }
    case 'answer':
      return { ...state, answer: value }
    case 'route':
      return { ...state, route: value }
  }
}

export interface FilterChip {
  id: string
  label: string
  remove: (state: SearchState) => SearchState
}

/** Build removable summary chips for all active non-time filters. */
export function activeFilterChips(
  state: SearchState,
  protectionLabel?: (id: string) => string,
): FilterChip[] {
  const chips: FilterChip[] = []
  for (const node of state.nodes) {
    chips.push({ id: `node:${node}`, label: `Node: ${node}`, remove: (s) => ({ ...s, nodes: s.nodes.filter((n) => n !== node) }) })
  }
  if (state.client.trim()) {
    const label = state.client.includes('/') ? `CIDR: ${state.client}` : `Client: ${state.client}`
    chips.push({ id: 'client', label, remove: (s) => ({ ...s, client: '' }) })
  }
  if (state.clientCIDR) {
    chips.push({ id: 'client_cidr', label: `CIDR: ${state.clientCIDR}`, remove: (s) => ({ ...s, clientCIDR: undefined }) })
  }
  if (state.clientName.trim()) {
    chips.push({ id: 'client_name', label: `Client hostname: ${state.clientName}`, remove: (s) => ({ ...s, clientName: '' }) })
  }
  if (state.view.trim()) {
    chips.push({ id: 'view', label: `View: ${state.view}`, remove: (s) => ({ ...s, view: '' }) })
  }
  if (state.name.trim()) {
    const mode = state.nameMatch === 'exact' ? '' : ` (${state.nameMatch})`
    chips.push({ id: 'name', label: `Name${mode}: ${state.name}`, remove: (s) => ({ ...s, name: '', nameMatch: 'exact' }) })
  }
  for (const type of state.types) {
    chips.push({ id: `type:${type}`, label: `Type: ${type}`, remove: (s) => ({ ...s, types: s.types.filter((t) => t !== type) }) })
  }
  for (const rcode of state.rcodes) {
    chips.push({ id: `rcode:${rcode}`, label: `Rcode: ${rcode}`, remove: (s) => ({ ...s, rcodes: s.rcodes.filter((r) => r !== rcode) }) })
  }
  for (const source of state.sources) {
    chips.push({ id: `source:${source}`, label: `Result: ${resultLabel(source)}`, remove: (s) => ({ ...s, sources: s.sources.filter((x) => x !== source) }) })
  }
  if (state.verdict) chips.push({ id: 'verdict', label: `DNSSEC: ${state.verdict}`, remove: (s) => ({ ...s, verdict: undefined }) })
  if (state.ede !== undefined) chips.push({ id: 'ede', label: `Extended error ${edeLabel(state.ede)}`, remove: (s) => ({ ...s, ede: undefined }) })
  if (state.rule.trim()) {
    chips.push({ id: 'rule', label: `Rule: ${state.rule}`, remove: (s) => ({ ...s, rule: '' }) })
  }
  if (state.list.trim()) {
    chips.push({ id: 'list', label: `List: ${state.list}`, remove: (s) => ({ ...s, list: '' }) })
  }
  if (state.protection.trim()) {
    const name = protectionLabel ? protectionLabel(state.protection) : state.protection
    chips.push({ id: 'protection', label: `Protection: ${name}`, remove: (s) => ({ ...s, protection: '' }) })
  }
  if (state.answer.trim()) {
    chips.push({ id: 'answer', label: `Answer: ${state.answer}`, remove: (s) => ({ ...s, answer: '' }) })
  }
  if (state.route.trim()) {
    chips.push({ id: 'route', label: `Route: ${state.route}`, remove: (s) => ({ ...s, route: '' }) })
  }
  return chips
}

export function hasAdvancedFilters(state: SearchState): boolean {
  return Boolean(
    state.nodes.length ||
      state.types.length ||
      state.rcodes.length ||
      state.sources.length || state.verdict || state.ede !== undefined ||
      state.rule.trim() ||
      state.list.trim() ||
      state.protection.trim() ||
      state.answer.trim() ||
      state.route.trim(),
  )
}

const cleanSteps = [
  60, // 1m
  300, // 5m
  600, // 10m
  900, // 15m
  1800, // 30m
  3600, // 1h
  7200, // 2h
  14400, // 4h
  21600, // 6h
  43200, // 12h
  86400, // 1d
  172800, // 2d
  604800, // 7d
]

/**
 * Pick a readable `step_seconds` (>= 60) for a time range while staying safely
 * below the backend's 2,000-point cap even when splitting across series keys.
 */
export function chooseStepSeconds(fromMs: number, toMs: number, maxBuckets = 96, maxSeriesKeys = 1): number {
  const spanSeconds = Math.max(60, Math.ceil((toMs - fromMs) / 1000))
  const safeBuckets = Math.max(1, Math.min(maxBuckets, Math.floor(1800 / Math.max(1, maxSeriesKeys))))
  const minStep = Math.max(60, Math.ceil(spanSeconds / safeBuckets))
  for (const step of cleanSteps) {
    if (step >= minStep) return step
  }
  // Round up to whole days for very long ranges.
  return Math.ceil(minStep / 86400) * 86400
}

export function formatStep(seconds: number): string {
  if (seconds < 3600) {
    const m = Math.round(seconds / 60)
    return `${m} min`
  }
  if (seconds < 86400) {
    const h = Math.round(seconds / 3600)
    return h === 1 ? '1 hour' : `${h} hours`
  }
  const d = Math.round(seconds / 86400)
  return d === 1 ? '1 day' : `${d} days`
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let val = bytes
  let i = 0
  while (val >= 1024 && i < units.length - 1) {
    val /= 1024
    i++
  }
  return i === 0 ? `${Math.round(val)} B` : `${val.toFixed(val >= 10 ? 1 : 2)} ${units[i]}`
}

export function formatLag(seconds: number, pending = false): string {
  if (!Number.isFinite(seconds) || seconds < 1) return pending ? 'Under 1 s behind' : 'Up to date'
  const total = Math.round(seconds)
  if (total < 60) return `${total} s behind`
  const mins = Math.floor(total / 60)
  const remS = total % 60
  if (mins < 60) return remS ? `${mins} m ${remS} s behind` : `${mins} m behind`
  const hours = Math.floor(mins / 60)
  const remM = mins % 60
  if (hours < 24) return remM ? `${hours} h ${remM} m behind` : `${hours} h behind`
  const days = Math.floor(hours / 24)
  const remH = hours % 24
  return remH ? `${days} d ${remH} h behind` : `${days} d behind`
}

export function formatRoute(route?: Route): { summary: string; detail: string; filterValue: string } | null {
  if (!route) return null
  const hops = [route.tunnel_name, route.relay, route.resolver].filter(Boolean)
  const summary = route.resolver || hops.join(' → ')
  const detail = [hops.join(' → '), route.protocol, route.rtt_ms ? `${Math.round(route.rtt_ms)} ms` : ''].filter(Boolean).join(' · ')
  return { summary, detail, filterValue: route.resolver || '' }
}

/** Convert an ISO timestamp to `YYYY-MM-DDTHH:MM` in local time for datetime-local inputs. */
export function toDateTimeLocal(iso: string): string {
  if (!iso) return ''
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return ''
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`
}

/** Convert a `datetime-local` input string back to UTC ISO string. */
export function fromDateTimeLocal(local: string): string {
  if (!local) return ''
  const d = new Date(local)
  return Number.isNaN(d.getTime()) ? '' : d.toISOString()
}

export interface SeriesBucket {
  atMs: number
  total: number
  byKey: Record<string, number>
  avgMs: number
}

export interface SeriesKeyTotal {
  key: string
  label: string
  count: number
  share: number
  color: string
}

export interface SeriesModel {
  buckets: SeriesBucket[]
  keys: SeriesKeyTotal[]
  maxBucketTotal: number
  totalLookups: number
  peakBucket: { atMs: number; count: number } | null
  avgMs: number
  stepSeconds: number
}

const fallbackPalette = ['#43c6d9', '#5fd08c', '#e6b450', '#ff7668', '#b197fc', '#74c0fc', '#ffa94d', '#94d82d']

export function seriesKeyColor(key: string, splitBy: SeriesBy, index: number): string {
  if (splitBy === 'source' && sourceInfo[key]) return sourceInfo[key].color
  if (splitBy === '') return 'var(--color-accent)'
  return fallbackPalette[index % fallbackPalette.length]
}

export function seriesKeyLabel(key: string, splitBy: SeriesBy): string {
  if (splitBy === '') return 'Lookups'
  if (splitBy === 'source') return resultLabel(key)
  return key || '(none)'
}

/**
 * Align ClickHouse series points onto a regular time grid and compute summary
 * metrics for accessible text descriptions and SVG rendering.
 */
export function buildSeriesModel(
  points: readonly SeriesPoint[],
  fromMs: number,
  toMs: number,
  stepSeconds: number,
  splitBy: SeriesBy,
): SeriesModel {
  const stepMs = Math.max(60, stepSeconds) * 1000
  const startBucket = Math.floor(fromMs / stepMs) * stepMs
  const endBucket = Math.floor(Math.max(fromMs, toMs - 1) / stepMs) * stepMs

  const bucketMap = new Map<number, { total: number; byKey: Record<string, number>; weightedMs: number }>()
  const totalSlots = Math.floor((endBucket - startBucket) / stepMs) + 1
  if (totalSlots > 0 && totalSlots <= 400) {
    for (let t = startBucket; t <= endBucket; t += stepMs) {
      bucketMap.set(t, { total: 0, byKey: {}, weightedMs: 0 })
    }
  }

  const keyTotals = new Map<string, number>()
  let totalLookups = 0
  let totalWeightedMs = 0

  for (const pt of points) {
    const rawMs = Date.parse(pt.at)
    if (Number.isNaN(rawMs)) continue
    const atMs = Math.floor(rawMs / stepMs) * stepMs
    let bucket = bucketMap.get(atMs)
    if (!bucket) {
      bucket = { total: 0, byKey: {}, weightedMs: 0 }
      bucketMap.set(atMs, bucket)
    }
    const key = splitBy === '' ? 'all' : pt.key
    bucket.total += pt.count
    bucket.byKey[key] = (bucket.byKey[key] ?? 0) + pt.count
    bucket.weightedMs += pt.avg_ms * pt.count
    keyTotals.set(key, (keyTotals.get(key) ?? 0) + pt.count)
    totalLookups += pt.count
    totalWeightedMs += pt.avg_ms * pt.count
  }

  const buckets: SeriesBucket[] = [...bucketMap.entries()]
    .sort((a, b) => a[0] - b[0])
    .map(([atMs, b]) => ({
      atMs,
      total: b.total,
      byKey: b.byKey,
      avgMs: b.total > 0 ? b.weightedMs / b.total : 0,
    }))

  let maxBucketTotal = 0
  let peakBucket: { atMs: number; count: number } | null = null
  for (const b of buckets) {
    if (b.total > maxBucketTotal) {
      maxBucketTotal = b.total
      peakBucket = { atMs: b.atMs, count: b.total }
    }
  }

  const sortedKeys = [...keyTotals.entries()].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
  const keys: SeriesKeyTotal[] = sortedKeys.map(([key, count], idx) => ({
    key,
    label: seriesKeyLabel(key, splitBy),
    count,
    share: totalLookups > 0 ? count / totalLookups : 0,
    color: seriesKeyColor(key, splitBy, idx),
  }))

  return {
    buckets,
    keys,
    maxBucketTotal,
    totalLookups,
    peakBucket,
    avgMs: totalLookups > 0 ? totalWeightedMs / totalLookups : 0,
    stepSeconds,
  }
}

export function formatBucketTime(ms: number, spanMs: number): string {
  const d = new Date(ms)
  if (spanMs <= 48 * 60 * 60 * 1000) {
    return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
  }
  return d.toLocaleDateString([], { month: 'short', day: 'numeric' })
}
