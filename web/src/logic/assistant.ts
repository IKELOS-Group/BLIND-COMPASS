import {
  activeFilterChips,
  buildSearchHash,
  defaultSearchState,
  type ArchiveCursor,
  type ArchiveFilter,
  type SearchState,
  type SeriesBy,
  type TopBy,
} from './archive.ts'

export interface AssistantConfig {
  enabled: boolean
  url: string
  address: string
  ca_pem: string
  model: string
  api_key: string
  max_answer_tokens: number
}

export interface AssistantStatus {
  enabled: boolean
  model: string
  busy: boolean
  last_ok: string | null
  last_error: string
}

export interface AssistantTurn {
  role: 'user' | 'assistant'
  content: string
}

export const questionLimit = 2_000

// Match Go's strings.TrimSpace for questions and history turns.
export const trimAssistantText = (text: string): string => text.replace(/^\p{White_Space}+|\p{White_Space}+$/gu, '')

export function trimHistory(history: readonly AssistantTurn[]): AssistantTurn[] {
  return history
    .map((turn) => ({ ...turn, content: trimAssistantText(turn.content) }))
    .filter((turn) => turn.content)
    .slice(-10)
    .map((turn) => ({ ...turn, content: [...turn.content].slice(0, 8_000).join('') }))
}

export const toolLabels = {
  search: 'Find lookups',
  top: 'Count most frequent results',
  new: 'Find newly seen results',
  series: 'Count lookups over time',
}

type ArchiveTool = keyof typeof toolLabels
type RequestFilter = Omit<ArchiveFilter, 'nodes' | 'types' | 'rcodes' | 'sources' | 'name_match'> & {
  nodes?: string[] | null
  types?: string[] | null
  rcodes?: string[] | null
  sources?: string[] | null
  name_match?: ArchiveFilter['name_match'] | ''
}

export interface QueryRequest {
  filter?: RequestFilter | null
  by?: TopBy | SeriesBy
  since?: string
  limit?: number
  before?: ArchiveCursor | null
  step_seconds?: number
}

export type AssistantQuery = {
  type: 'query'
  n: number
  tool: ArchiveTool
  request: QueryRequest
} & ({ rows: number; error?: never } | { rows?: never; error: string })

export type AskEvent = AssistantQuery
  | { type: 'answer'; text: string; rounds: number; queries: number }
  | { type: 'error'; error: string }

function parseEvent(line: string): AskEvent {
  const event = JSON.parse(line) as Partial<AskEvent> | null
  if (event?.type === 'query' && typeof event.n === 'number' && event.tool && Object.hasOwn(toolLabels, event.tool)
    && event.request && typeof event.request === 'object' && (typeof event.rows === 'number' || typeof event.error === 'string')) {
    return event as AssistantQuery
  }
  if (event?.type === 'answer' && typeof event.text === 'string' && typeof event.rounds === 'number' && typeof event.queries === 'number') {
    return { type: 'answer', text: event.text, rounds: event.rounds, queries: event.queries }
  }
  if (event?.type === 'error' && typeof event.error === 'string') return { type: 'error', error: event.error }
  throw new Error('Invalid Assistant response line')
}

/** Parse decoded NDJSON, retaining any incomplete line for the next chunk. */
export function createAskParser() {
  let pending = ''
  function* push(chunk: string): Generator<AskEvent> {
    const lines = (pending + chunk).split('\n')
    pending = lines.pop() ?? ''
    for (const line of lines) if (line.trim()) yield parseEvent(line)
  }
  return { push, finish: (chunk = '') => push(`${chunk}\n`) }
}

function timestamp(value?: string): string {
  return value && value !== '0001-01-01T00:00:00Z' ? value : ''
}

function searchStateForQuery({ tool, request }: AssistantQuery): SearchState {
  const filter = request.filter ?? {}
  const from = timestamp(filter.from)
  const to = timestamp(filter.to)
  const state: SearchState = {
    ...defaultSearchState,
    range: from || to ? 'custom' : '24h',
    from,
    to,
    nodes: filter.nodes ?? [],
    client: filter.client || filter.client_cidr || '',
    ...(filter.client && filter.client_cidr ? { clientCIDR: filter.client_cidr } : {}),
    clientName: filter.client_name ?? '',
    view: filter.view ?? '',
    name: filter.name ?? '',
    nameMatch: filter.name_match || 'exact',
    types: filter.types ?? [],
    rcodes: filter.rcodes ?? [],
    sources: filter.sources ?? [],
    rule: filter.rule ?? '',
    list: filter.list ?? '',
    protection: filter.protection ?? '',
    answer: filter.answer ?? '',
    route: filter.route ?? '',
  }
  const { by, since } = request
  if (tool === 'top') {
    if (by === 'name') state.tab = 'top-names'
    if (by === 'registered_domain') state.tab = 'top-domains'
    if (by === 'client' || by === 'client_name' || by === 'client_identity') {
      state.tab = 'top-clients'
      state.clientsBy = by
    }
    if (by === 'list' || by === 'rule' || by === 'protection') {
      state.tab = 'decided'
      state.decidedBy = by
    }
  }
  if (tool === 'new' && (by === 'name' || by === 'registered_domain' || by === 'client' || by === 'client_name') && timestamp(since)) {
    state.tab = 'new'
    state.newBy = by
    state.newSince = 'custom'
    state.newSinceAt = since ?? ''
  }
  if (tool === 'series' && (by === 'node' || by === 'source' || by === 'view' || by === 'rcode')) state.seriesBy = by
  return state
}

const groupingLabels = new Map<TopBy, string>([
  ['name', 'name'], ['registered_domain', 'registered domain'], ['client', 'client'], ['client_name', 'client hostname'], ['client_identity', 'client'], ['view', 'View'], ['node', 'Node'],
  ['type', 'record type'], ['rcode', 'response code'], ['source', 'result'], ['rule', 'Custom Rule'],
  ['list', 'Blocklist or Allowlist'], ['protection', 'Protection'], ['answer', 'DNS answer'],
])

const timeWords = (iso: string) => iso.replace(/T(\d)/, ' $1').replace(/(?:\.0+)?Z$/, ' UTC')

export function describeQuery(query: AssistantQuery): string {
  const state = searchStateForQuery(query)
  const { from, to } = state
  const range = from ? `From ${timeWords(from)} to ${to ? timeWords(to) : 'now'}` : to ? `24 hours ending ${timeWords(to)}` : 'Last 24 hours'
  const parts = [range, ...activeFilterChips(state).map((chip) => chip.label)]
  const by = query.request.by && groupingLabels.get(query.request.by)
  if (query.tool !== 'search' && by) parts.push(`Grouped by ${by}`)
  if (state.newSinceAt) parts.push(`First seen since ${timeWords(state.newSinceAt)}`)
  return parts.join(' · ')
}

/** Match the archive's millisCeil before Search parses the timestamps. */
function replayTimestamp(value: string): string {
  const parts = /^(.+\.\d{3})(\d+)(Z|[+-]\d{2}:\d{2})$/.exec(value)
  if (!parts) return value
  const milliseconds = Date.parse(parts[1] + parts[3])
  const roundUp = /[1-9]/.test(parts[2]) ? 1 : 0
  return Number.isFinite(milliseconds) ? new Date(milliseconds + roundUp).toISOString() : value
}

export function querySearchHash(query: AssistantQuery): string {
  const state = searchStateForQuery(query)
  return buildSearchHash({
    ...state,
    from: replayTimestamp(state.from),
    to: replayTimestamp(state.to),
    newSinceAt: replayTimestamp(state.newSinceAt),
  })
}

function searchParams(hash: string): URLSearchParams {
  const start = hash.indexOf('?')
  return new URLSearchParams(start === -1 ? '' : hash.slice(start + 1))
}

export const askIsOpen = (hash: string): boolean => searchParams(hash).get('ask') === '1'

export function withAskOpen(hash: string, open: boolean): string {
  const params = searchParams(hash)
  if (open) params.set('ask', '1')
  else params.delete('ask')
  const query = params.toString()
  return query ? `#/search?${query}` : '#/search'
}
