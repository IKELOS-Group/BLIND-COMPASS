import type { ComponentChildren } from 'preact'
import { useEffect, useState } from 'preact/hooks'
import { call, describe, type Config, type ListStatus, type OverviewBucket, type OverviewResult, type Protections, type QueryEvent, type RouteStatus, type Status } from '../api'
import { resultLabel, sourceInfo } from '../logic/archive'
import {
  buildOverviewDrillHref,
  buildOverviewFromEvents,
  buildOverviewRequest,
  buildSearchLink,
  classifyOverviewError,
  exceedsRetention,
  formatBlockSource,
  mergeEvents,
  percent,
  scopeNodeName,
  timeWindows,
  zeroFill,
  type DomainMode,
  type DrillTarget,
  type NodeScope,
  type StatsSource,
  type TimeWindow,
} from '../logic/overview'
import { pauseResultWords, roleName, type Pause, type PairStatus, type PauseResponse } from '../logic/pair'
import { liveRoutes, usableRoutes } from '../logic/routes'
import type { EgressStatus } from '../logic/types'
import { usePair } from '../pair'
import { PeerAge, SummaryDetails } from '../pair-status'
import { egressWord } from '../shell'
import { clock, Empty, ErrorNote, Loading, Note, State, useAction, useData, useFeed, useNow } from '../ui'
import { eventTime } from '../vpn/events'

interface Upstream { routes: RouteStatus[] }
interface Cache { entries: number }

const count = (n: number) => n.toLocaleString()

// ---- blocking pause ----

function PauseControl() {
  const { pair, paired } = usePair()
  const config = useFeed<{ config: Config }>('/config', 5000)
  const own = useFeed<Pause[]>('/pauses', 5000)
  const other = useFeed<Pause[]>('/pauses', 5000, 'peer', paired && !!pair?.peer?.reachable)
  const [result, setResult] = useState<{ response: PauseResponse; action: 'pause' | 'resume' }>()
  const action = useAction()
  const now = useNow()
  const current = (list: Pause[] | undefined) => (list ?? []).filter((p) => Date.parse(p.until) > now)
  const global = (list: Pause[]) => list.find((p) => !p.view && !p.client)
  const mine = current(own.data)
  const theirs = paired ? current(other.data) : []
  const paused = [global(mine), global(theirs)]
  const until = Math.max(0, ...paused.map((p) => (p ? Date.parse(p.until) : 0)))
  const scoped = [...mine, ...theirs].some((p) => p.view || p.client)
  const where = !paired || !other.data || (paused[0] && paused[1]) ? '' : paused[0] ? ' on This Node' : ' on the Peer'
  const off = config.data?.config.blocking.disabled

  const run = (verb: 'pause' | 'resume', seconds?: number) => void action.run(async () => {
    setResult(undefined)
    const response = await call<PauseResponse>(verb === 'pause' ? 'POST' : 'DELETE', '/pauses', {
      body: { ...(seconds ? { seconds } : {}), nodes: paired ? 'both' : 'this' },
    })
    setResult({ response, action: verb })
    void own.reload()
    void other.reload()
    dispatchEvent(new Event('config-changed'))
  })
  const partial = result && (!result.response.this.ok || result.response.peer?.ok === false)

  return (
    <div role="group" aria-label="Blocking">
      <div class="flex flex-wrap items-center gap-2">
        <b class="font-semibold">Blocking</b>
        {until ? <State tone="busy">paused{where}</State> : off ? <State tone="idle">off</State> : config.data ? <State tone="ok">on</State> : <span class="text-muted">…</span>}
        {until > 0 ? (
          <>
            <span class="text-warn">Paused — <span class="font-mono">{clock(until - now)}</span></span>
            <button type="button" class="btn btn-sm" disabled={action.busy} onClick={() => run('resume')}>Resume</button>
          </>
        ) : !off && (
          <span class="flex flex-wrap items-center gap-1.5">
            <span class="text-muted text-xs">Pause{paired ? ' Both Nodes' : ''}</span>
            {[5, 15, 60].map((m) => (
              <button type="button" class="btn btn-sm" aria-label={`Pause blocking for ${m === 60 ? '1 hour' : `${m} minutes`}`} disabled={action.busy} onClick={() => run('pause', m * 60)}>
                {m === 60 ? '1h' : `${m}m`}
              </button>
            ))}
          </span>
        )}
        {scoped && <a href="#/blocking" class="touch inline-flex items-center text-xs">Some Views or clients are paused →</a>}
      </div>
      <ErrorNote error={action.error || own.error} />
      {partial && <Note tone="warn">{pauseResultWords(result.response, result.action).join('\n')}</Note>}
    </div>
  )
}

// ---- top status row ----

function PairStatusRow({ pair }: { pair: PairStatus }) {
  const { node, selectNode } = usePair()
  const peer = pair.peer
  return (
    <div class="space-y-2">
      <section aria-label="Nodes in this Pair" class="grid grid-cols-1 gap-4 sm:grid-cols-2">
        {(['this', 'peer'] as const).map((target) => {
          const entry = target === 'this' ? pair.self : peer
          const selected = node === target
          return (
            <button key={target} type="button" aria-pressed={selected} onClick={() => selectNode(target)}
              class={`card min-w-0 space-y-2 p-3.5 text-left hover:bg-elevated ${selected ? 'ring-1 ring-inset ring-accent' : ''}`}>
              <span class="flex flex-wrap items-baseline gap-x-2 [overflow-wrap:anywhere]">
                <b>{entry?.node ?? 'Peer'}</b>
                <span class="text-muted">{roleName(entry?.role ?? (pair.mode === 'primary' ? 'secondary' : 'primary'))} · {target === 'this' ? 'This Node' : 'Peer'}</span>
                {selected && <span class="text-accent">Selected</span>}
              </span>
              {target === 'peer' && !peer?.reachable && (
                <span class="text-warn block">Peer is unreachable. {peer ? <PeerAge peer={peer} /> : 'No status has been received yet.'}</span>
              )}
              {entry && <SummaryDetails summary={entry.summary} />}
            </button>
          )
        })}
      </section>
      <div class="card px-3.5 py-2">
        <PauseControl />
      </div>
    </div>
  )
}

function Chip(p: { href: string; title: string; children: ComponentChildren }) {
  return (
    <a href={p.href} class="btn btn-sm touch">
      <span class="text-muted">{p.title}</span> {p.children}
    </a>
  )
}

function NodeCard() {
  const egress = useFeed<EgressStatus>('/egress', 3000)
  const upstream = useFeed<Upstream>('/upstream', 5000)
  const status = useFeed<Status>('/status', 5000)
  const config = useFeed<{ config: Config }>('/config', 5000)
  const cache = useFeed<Cache>('/cache', 10000)
  const lists = useFeed<ListStatus[]>('/lists', 10000)
  const protections = useFeed<Protections>('/protections', 10000)
  const rotate = useAction()
  const e = egress.data
  const word = e && egressWord(e).text
  const routes = e && upstream.data ? usableRoutes(liveRoutes(upstream.data.routes, e.tunnels)).length : undefined
  const exits = e?.tunnels.filter((t) => t.state === 'active') ?? []
  const c = config.data?.config
  const enabledLists = new Set((c?.blocklists ?? []).filter((l) => !l.disabled).map((l) => l.name))
  const failedLists = (lists.data ?? []).filter((l) => enabledLists.has(l.name) && l.last_error).length
  const failedProtections = (protections.data?.protections ?? []).filter((p) => p.enabled && p.state === 'failed').length
  const listeners = status.data?.listeners ?? []
  const stopped = listeners.filter((l) => !l.running)
  const run = () => void rotate.run(async () => (await call('POST', '/egress/rotate'), dispatchEvent(new Event('config-changed'))))
  return (
    <section class="card" aria-label="Node and Egress">
      <header class="pane-head justify-between">
        <div class="flex min-w-0 flex-wrap items-center gap-x-3">
          <h2>Node &amp; Egress</h2>
          {e && (!e.healthy ? <State tone="bad">fail-closed</State> : word === 'DIRECT' ? <State tone="busy">direct</State> : <State tone="ok">up</State>)}
          {e && (
            <span class="text-muted text-xs [overflow-wrap:anywhere]">
              {e.mode} · {exits.length} active Exit{exits.length === 1 ? '' : 's'}
              {exits.length > 0 && <> (<span class="font-mono">{exits.map((t) => t.name).join(', ')}</span>)</>}
              {routes !== undefined && ` · ${routes} usable Route${routes === 1 ? '' : 's'}`}
            </span>
          )}
        </div>
        <div class="flex flex-wrap items-center gap-3">
          <a href="#/routes" class="touch inline-flex items-center text-[13px]">VPN &amp; Routes →</a>
          <button type="button" class="btn" disabled={rotate.busy || !e} onClick={run}>{rotate.busy ? 'Rotating…' : 'Rotate'}</button>
        </div>
      </header>
      <div class="space-y-2 px-3.5 py-2.5 [overflow-wrap:anywhere]">
        <ErrorNote error={rotate.error || egress.error || upstream.error || status.error || config.error} />
        {e?.tunnels.map((t) => t.last_error && <Note tone="bad">{`${t.name}: ${t.last_error}`}</Note>)}
        {routes === 0 && <Note tone="bad">No usable Routes. <a href="#/routes" class="text-bad">Lookups cannot leave.</a></Note>}
        {stopped.map((l) => (
          <Note key={l.name} tone="bad">{`Listener ${l.name} · ${l.address}: ${l.error || 'stopped'}`}</Note>
        ))}
        {(failedLists > 0 || failedProtections > 0) && (
          <Note tone="bad">
            {[failedLists > 0 && `${failedLists} Blocklist${failedLists === 1 ? '' : 's'} failed`, failedProtections > 0 && `${failedProtections} Protection${failedProtections === 1 ? '' : 's'} failed`].filter(Boolean).join(' · ')}.{' '}
            <a href="#/blocking" class="text-bad">Check Blocking →</a>
          </Note>
        )}
        <div class="flex flex-wrap gap-2">
          <Chip href="#/system/network" title="Listeners">{status.data ? `${listeners.length - stopped.length}/${listeners.length} running` : '…'}</Chip>
          <Chip href="#/system/storage" title="Cache">{c?.cache.disabled ? 'off' : cache.data ? `${count(cache.data.entries)} entries` : '…'}</Chip>
          <Chip href="#/local-dns" title="Local DNS">{c ? `${c.zones?.length ?? 0} zones` : '…'}</Chip>
        </div>
        <PauseControl />
      </div>
    </section>
  )
}

// ---- statistics data ----

interface Statistics {
  key: string
  mode: StatsSource | 'error'
  result?: OverviewResult
  /** The grouping the archive result was asked for, which its links must match. */
  domainMode?: DomainMode
  /** Why the Lookup Archive is unreachable, while the numbers come from memory. */
  warning?: string
  error?: string
  /** Lookups in the in-memory sample. */
  sample?: number
  peerMissing?: boolean
}

function useStatistics(window: TimeWindow, scope: NodeScope, domainMode: DomainMode) {
  const { pair, paired } = usePair()
  const config = useFeed<{ config: Config }>('/config', 5000)
  const configReady = !!config.data || !!config.error
  const archiveEnabled = config.data?.config.archive?.enabled === true
  const self = pair?.self.node ?? ''
  const peer = pair?.peer?.node ?? ''
  const reachable = !!pair?.peer?.reachable
  // Grouping is left out so its cards stay in place while the new names load.
  const key = [window, scope, self, peer, archiveEnabled ? 'archive' : 'ring'].join('|')
  const [state, setState] = useState<Statistics>()
  const [nonce, setNonce] = useState(0)

  useEffect(() => {
    if (!configReady) return
    const controller = new AbortController()
    const { signal } = controller
    let pending = false

    const fromMemory = async (background: boolean, warning?: string): Promise<Statistics> => {
      const read = (node: 'this' | 'peer') => call<QueryEvent[] | null>('GET', '/queries?limit=2000', { node, background, signal })
      const wantPeer = paired && scope !== 'this'
      const [mine, theirs] = await Promise.all([
        scope === 'peer' ? undefined : read('this'),
        wantPeer && reachable ? read('peer').catch(() => undefined) : undefined,
      ])
      const peerMissing = wantPeer && theirs === undefined
      if (scope === 'peer' && peerMissing) return { key, mode: 'ring', warning, peerMissing }
      const events = mergeEvents(mine ?? [], theirs ?? [])
      return { key, mode: 'ring', result: buildOverviewFromEvents(events), sample: events.length, warning, peerMissing }
    }

    const load = async (background: boolean) => {
      if (pending) return
      pending = true
      let next: Statistics
      try {
        if (!archiveEnabled) {
          next = await fromMemory(background)
        } else {
          const body = buildOverviewRequest({ window, scope, pair, domainMode })
          if (!body) next = { key, mode: 'ring', peerMissing: true }
          else {
            try {
              const result = await call<OverviewResult>('POST', '/archive/overview', { body, background, signal })
              next = { key, mode: 'archive', result, domainMode }
            } catch (e) {
              const kind = classifyOverviewError(e)
              if (signal.aborted || kind === 'error') throw e
              next = await fromMemory(background, kind === 'unreachable' ? describe(e) : undefined)
            }
          }
        }
      } catch (e) {
        next = { key, mode: 'error', error: describe(e) }
      }
      pending = false
      if (!signal.aborted) setState(next)
    }

    const refresh = () => void load(true)
    void load(false)
    const timer = setInterval(refresh, 30000)
    addEventListener('config-changed', refresh)
    return () => {
      controller.abort()
      clearInterval(timer)
      removeEventListener('config-changed', refresh)
    }
  }, [key, configReady, archiveEnabled, domainMode, paired, reachable, nonce])

  return {
    /** The last answer, for the toolbar; it may belong to the previous selection. */
    last: state,
    current: state?.key === key ? state : undefined,
    retry: () => {
      setState(undefined)
      setNonce((n) => n + 1)
    },
  }
}

// ---- charts ----

function Sparkline({ values, color }: { values: number[]; color: string }) {
  const max = Math.max(1, ...values)
  const points = (values.length === 1 ? [values[0], values[0]] : values).map((v, i, all) => `${(i / (all.length - 1)) * 100},${30 - (v / max) * 28}`)
  if (!points.length) return <div class="h-8" />
  return (
    <svg viewBox="0 0 100 32" preserveAspectRatio="none" class="h-8 w-full" aria-hidden="true">
      <polygon points={`0,32 ${points.join(' ')} 100,32`} fill={color} opacity="0.15" />
      <polyline points={points.join(' ')} fill="none" stroke={color} stroke-width="1.5" vector-effect="non-scaling-stroke" />
    </svg>
  )
}

function Kpi(p: { title: string; value: string; share?: string; children: ComponentChildren; values: number[]; color: string }) {
  return (
    <section class="card flex min-w-0 flex-col gap-1 p-3.5" aria-label={p.title}>
      <h3>{p.title}</h3>
      <p class="flex flex-wrap items-baseline gap-x-2">
        <span class="font-mono text-2xl font-semibold">{p.value}</span>
        {p.share && <span class="text-muted font-mono">{p.share}</span>}
      </p>
      <p class="text-muted flex-1 text-xs [overflow-wrap:anywhere]">{p.children}</p>
      <Sparkline values={p.values} color={p.color} />
    </section>
  )
}

function Kpis({ result, series, span }: { result: OverviewResult; series: OverviewBucket[]; span: string }) {
  const t = result.totals
  const minutes = (Date.parse(result.to) - Date.parse(result.from)) / 60_000
  return (
    <div class="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
      <Kpi title="Total Lookups" value={count(t.total)} values={series.map((b) => b.total)} color="var(--color-accent)">
        {span}
        {minutes >= 1 && ` · ${(t.total / minutes).toLocaleString(undefined, { maximumFractionDigits: 1 })}/min`}
        {` · ${count(t.upstream)} upstream · ${count(t.authoritative)} authoritative`}
        {result.dnssec_available && <span class="block">{count(t.secure ?? 0)} validated secure · {count(t.bogus ?? 0)} bogus</span>}
      </Kpi>
      <Kpi title="Blocked Lookups" value={count(t.blocked)} share={percent(t.blocked, t.total)} values={series.map((b) => b.blocked)} color="var(--color-bad)">
        {count(t.blocked_by_lists_rules)} lists &amp; rules · {count(t.blocked_by_protections)} Protections
      </Kpi>
      <Kpi title="Blocked by Protections" value={count(t.blocked_by_protections)} share={percent(t.blocked_by_protections, t.total)} values={series.map((b) => b.blocked_by_protections)} color="var(--color-warn)">
        <a href="#/blocking/protections" class="touch inline-flex items-center">Manage Protections →</a>
      </Kpi>
      <Kpi title="Processing & Cache" value={`${t.avg_ms.toFixed(1)} ms`} values={series.map((b) => b.avg_ms)} color="var(--color-ok)">
        mean lookup time · {percent(t.cached, t.total)} cache hits ({count(t.cached)} cached{t.stale ? ` · ${count(t.stale)} stale` : ''})
      </Kpi>
    </div>
  )
}

const outcomes = [
  { field: 'cached', source: 'cache', label: 'Cached' },
  { field: 'upstream', source: 'upstream', label: 'Upstream' },
  { field: 'authoritative', source: 'authoritative', label: 'Authoritative' },
  { field: 'blocked', source: 'blocked', label: 'Blocked' },
  { field: 'failed', source: 'failed', label: 'Failed' },
] as const

function Activity({ result, series }: { result: OverviewResult; series: OverviewBucket[] }) {
  const t = result.totals
  const max = Math.max(1, ...series.map((b) => b.total))
  const slot = 1000 / Math.max(1, series.length)
  const spanMs = series.length * result.step_seconds * 1000
  const stamp = (at: string) =>
    new Date(at).toLocaleString(undefined, spanMs > 86400_000
      ? { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }
      : { hour: '2-digit', minute: '2-digit' })
  const ticks = [...new Set([0, Math.floor((series.length - 1) / 2), series.length - 1])].filter((i) => i >= 0)
  return (
    <section class="card" aria-label="Lookup Activity">
      <header class="pane-head justify-between">
        <h2>Lookup Activity</h2>
        <ul class="flex flex-wrap gap-x-4 gap-y-1 text-xs" aria-label="Outcomes">
          {outcomes.map((o) => (
            <li key={o.field} class="flex items-center gap-1.5">
              <span aria-hidden="true" class="size-2.5 rounded-sm" style={{ background: sourceInfo[o.source].color }} />
              {o.label}
              <span class="text-muted font-mono">{count(series.reduce((n, b) => n + b[o.field], 0))}</span>
            </li>
          ))}
          {result.dnssec_available && (
            <li class="flex items-center gap-1.5">
              <span aria-hidden="true" class="bg-warn h-0.5 w-3" />
              DNSSEC bogus <span class="text-muted font-mono">{count(t.bogus ?? 0)}</span>
            </li>
          )}
        </ul>
      </header>
      <div class="px-3.5 py-2.5">
        {!t.total || !series.length ? (
          <Empty>No lookups in this window.</Empty>
        ) : (
          <>
            <p class="text-muted mb-1 font-mono text-xs">peak {count(max)} per bucket</p>
            <svg viewBox="0 0 1000 160" preserveAspectRatio="none" class="border-line-strong block h-40 w-full border-b" role="img"
              aria-label={`${count(t.total)} lookups over time, ${count(t.blocked)} blocked, ${count(t.failed + t.refused)} failed${result.dnssec_available ? `, ${count(t.bogus ?? 0)} DNSSEC bogus` : ''}`}>
              {series.map((b, i) => {
                let top = 160
                const parts = outcomes.filter((o) => b[o.field] > 0)
                return (
                  <g key={b.at}>
                    <title>
                      {`${new Date(b.at).toLocaleString()}\nTotal: ${count(b.total)} · mean ${b.avg_ms.toFixed(1)} ms${parts.map((o) => `\n${o.label}: ${count(b[o.field])}`).join('')}${result.dnssec_available ? `\nDNSSEC bogus: ${count(b.bogus ?? 0)}` : ''}`}
                    </title>
                    {/* The whole slot answers a hover, not only the drawn bar. */}
                    <rect x={i * slot} y={0} width={slot} height={160} fill="transparent" />
                    {parts.map((o) => {
                      const height = (b[o.field] / max) * 158
                      top -= height
                      return <rect key={o.field} x={i * slot + slot * 0.11} y={top} width={slot * 0.78} height={height} fill={sourceInfo[o.source].color} />
                    })}
                  </g>
                )
              })}
              {result.dnssec_available && series.map((b, i) => {
                if (!b.bogus) return null
                const y = 160 - (b.bogus / max) * 158
                return <path key={b.at} d={`M${i * slot + slot * 0.11} ${y}h${slot * 0.78}`}
                  stroke="var(--color-warn)" stroke-width="2" vector-effect="non-scaling-stroke" pointer-events="none" />
              })}
            </svg>
            <div class="text-muted mt-1 flex justify-between gap-2 font-mono text-xs">
              {ticks.map((i) => <span key={i}>{stamp(series[i].at)}</span>)}
            </div>
          </>
        )}
      </div>
    </section>
  )
}

// ---- ranked cards ----

interface Row {
  id: string
  target: DrillTarget
  primary: string
  secondary?: string
  count: number
  detail?: string
  action?: { verb: 'allow' | 'block'; domain: string }
}

function Ranked(p: { title: string; unit: string; whole: number; rows: Row[]; href: (t: DrillTarget) => string; bad?: boolean; toggle?: ComponentChildren; empty: string }) {
  const { sharedReadOnly } = usePair()
  const action = useAction()
  const [message, setMessage] = useState('')
  const act = (verb: 'allow' | 'block', domain: string) => void action.run(async () => {
    setMessage('')
    await call('POST', `/rules/${verb}`, { body: { domain } })
    setMessage(`${domain} is now ${verb === 'allow' ? 'allowed' : 'blocked'}.`)
    dispatchEvent(new Event('config-changed'))
  })
  return (
    <section class="card min-w-0" aria-label={p.title}>
      <header class="pane-head justify-between">
        <h2>{p.title}</h2>
        {p.toggle}
      </header>
      <div class="px-3.5 py-2">
        <ErrorNote error={action.error} />
        {message && <Note tone="ok">{message}</Note>}
        {p.rows.length === 0 ? (
          <Empty>{p.empty}</Empty>
        ) : (
          <ol aria-label={`${p.title}: count and share of ${p.unit}`}>
            {p.rows.map((row) => (
              <li key={row.id} class="border-line flex items-center gap-2 border-t py-1.5 first:border-t-0">
                <div class="min-w-0 flex-1">
                  <div class="flex flex-wrap items-baseline justify-between gap-x-3">
                    <a href={p.href(row.target)} class="min-w-0 font-mono font-semibold [overflow-wrap:anywhere]">{row.primary}</a>
                    <span class="ml-auto font-mono whitespace-nowrap">
                      {count(row.count)} <span class="text-muted">{percent(row.count, p.whole)}</span>
                      {row.detail && <span class="text-muted"> · {row.detail}</span>}
                    </span>
                  </div>
                  {row.secondary && <div class="text-muted text-xs [overflow-wrap:anywhere]">{row.secondary}</div>}
                  <div aria-hidden="true" class={`mt-1 h-1 rounded-sm ${p.bad ? 'bg-bad/60' : 'bg-accent/50'}`}
                    style={{ width: `${Math.min(100, p.whole ? (row.count / p.whole) * 100 : 0)}%` }} />
                </div>
                {row.action && (
                  <button type="button" class="btn btn-sm w-14" disabled={sharedReadOnly || action.busy} title="Adds a Custom Rule; remove it under Blocking"
                    aria-label={`${row.action.verb === 'allow' ? 'Allow' : 'Block'} ${row.action.domain} for everyone`}
                    onClick={() => act(row.action!.verb, row.action!.domain)}>
                    {row.action.verb === 'allow' ? 'Allow' : 'Block'}
                  </button>
                )}
              </li>
            ))}
          </ol>
        )}
      </div>
    </section>
  )
}

function Segmented<T extends string>(p: { label: string; value: T; options: { id: T; text: string; disabled?: string }[]; onSelect: (v: T) => void }) {
  return (
    <div role="group" aria-label={p.label} class="flex flex-wrap gap-1">
      {p.options.map((o) => (
        <button type="button" class={`btn btn-sm ${p.value === o.id ? 'btn-primary' : ''}`} aria-pressed={p.value === o.id} disabled={!!o.disabled}
          title={o.disabled} aria-label={o.disabled ? `${o.text}, ${o.disabled}` : undefined} onClick={() => p.onSelect(o.id)}>
          {o.text}
        </button>
      ))}
    </div>
  )
}

// ---- statistics ----

function StatisticsSection() {
  const { pair, paired } = usePair()
  const protections = useFeed<Protections>('/protections', 30000).data?.protections
  const [pickedScope, setScope] = useState<NodeScope>('both')
  const [window, setWindow] = useState<TimeWindow>('24h')
  const [pickedDomains, setDomainMode] = useState<DomainMode>('name')
  const scope: NodeScope = paired ? pickedScope : 'this'
  const { last, current, retry } = useStatistics(window, scope, pickedDomains)

  const inMemory = last?.mode === 'ring'
  const retention = last?.result?.retention_days
  const node = scope === 'both' ? '' : scopeNodeName(scope, pair)
  const result = current?.result
  const series = result ? zeroFill(result.series ?? [], result.from, result.to, result.step_seconds) : []
  const source: StatsSource = current?.mode === 'ring' ? 'ring' : 'archive'
  const domainMode = current?.domainMode ?? 'name'
  const href = (target: DrillTarget) => buildOverviewDrillHref(target, { source, window, node, scope: paired ? scope : undefined, domainMode })
  const toggle = source === 'archive' && (
    <Segmented label="Group by" value={pickedDomains} onSelect={setDomainMode}
      options={[{ id: 'name', text: 'Names' }, { id: 'registered_domain', text: 'Domains' }]} />
  )
  const since = result?.from ? ` (since ${eventTime(result.from, false)})` : ''
  const exceeded = !inMemory && timeWindows.some((w) => exceedsRetention(w.id, retention))

  return (
    <section class="space-y-4" aria-label="Statistics">
      <div class="flex flex-wrap items-center justify-between gap-2">
        <div class="flex flex-wrap items-center gap-3">
          <h2>Statistics</h2>
          {paired && (
            <Segmented label="Nodes counted" value={scope} onSelect={setScope}
              options={[{ id: 'both', text: 'Both Nodes' }, { id: 'this', text: 'This Node' }, { id: 'peer', text: 'Peer' }]} />
          )}
        </div>
        {inMemory ? (
          <div class="flex flex-wrap items-center gap-2 text-xs" role="status">
            {current?.result && <span class="border-line-strong text-muted rounded-md border px-2 py-1">In-memory sample · last {count(current.sample ?? 0)} lookups{since}</span>}
            {current?.peerMissing && scope === 'both' && <span class="border-warn text-warn rounded-md border px-2 py-1">In-memory ring · This Node only (Peer unreachable)</span>}
          </div>
        ) : (
          last && (
            <div class="flex flex-wrap items-center gap-3">
              <Segmented label="Time window" value={window} onSelect={setWindow}
                options={timeWindows.map((w) => ({ id: w.id, text: w.id, disabled: exceedsRetention(w.id, retention) ? `exceeds ${retention}-day retention` : undefined }))} />
              {exceeded && <span class="text-muted text-xs">Longer windows exceed {retention}-day retention.</span>}
              <a href={buildSearchLink(window, node)} class="touch inline-flex items-center text-[13px]">Open in Search →</a>
            </div>
          )
        )}
      </div>

      {current?.warning && (
        <Note tone="warn">
          The Lookup Archive is unreachable: {current.warning}
          {'\n'}<button type="button" class="btn btn-sm mt-1" onClick={retry}>Retry Archive</button>
        </Note>
      )}
      {current?.mode === 'error' && (
        <Note tone="bad">
          {current.error}
          {'\n'}<button type="button" class="btn btn-sm mt-1" onClick={retry}>Retry</button>
        </Note>
      )}
      {!current && <Loading />}
      {current?.mode === 'ring' && !result && (
        <Note tone="warn">Peer is unreachable, so its lookups cannot be counted. {pair?.peer && <PeerAge peer={pair.peer} />}</Note>
      )}

      {result && (
        <>
          <Kpis result={result} series={series} span={source === 'ring' ? 'In-memory sample' : `Last ${window}`} />
          <Activity result={result} series={series} />
          <div class="grid grid-cols-1 items-start gap-4 lg:grid-cols-2">
            <Ranked title="Top Clients" unit="all lookups" whole={result.totals.total} href={href} empty="No clients yet."
              rows={(result.top_clients ?? []).map((c) => ({
                id: c.client_name || c.client,
                target: { kind: 'client', row: c },
                primary: c.client_name || c.client,
                secondary: !c.client_name ? undefined : c.address_count > 1 ? `${c.address_count} addresses (${c.client})` : c.client,
                count: c.count,
              }))} />
            <Ranked title="Top Lookups" unit="all lookups" whole={result.totals.total} href={href} toggle={toggle} empty="No lookups yet."
              rows={(result.top_lookups ?? []).map((d) => ({
                id: d.key, target: { kind: 'lookup', row: d }, primary: d.key, count: d.count, action: { verb: 'block', domain: d.key },
              }))} />
            <Ranked title="Top Blocked" unit="blocked lookups" whole={result.totals.blocked} href={href} toggle={toggle} bad empty="Nothing was blocked."
              rows={(result.top_blocked ?? []).map((d) => ({
                id: d.key, target: { kind: 'blocked', row: d }, primary: d.key, secondary: formatBlockSource(d, protections), count: d.count, action: { verb: 'allow', domain: d.key },
              }))} />
            <Ranked title="Top Resolvers" unit="upstream lookups" whole={result.totals.upstream} href={href} empty={`No ${resultLabel('upstream').toLowerCase()} lookups.`}
              rows={(result.top_resolvers ?? []).map((r) => ({
                id: r.resolver, target: { kind: 'resolver', row: r }, primary: r.resolver, secondary: r.operator, count: r.count,
                detail: `${r.avg_ms.toFixed(0)} ms mean`,
              }))} />
          </div>
        </>
      )}
    </section>
  )
}

function SharedSettings() {
  const config = useData<{ config: Config }>('/config', 5000)
  const c = config.data?.config
  const row = (href: string, title: string, detail: string, value: string) => (
    <a href={href} class="card hover:bg-elevated text-fg flex min-h-11 min-w-0 items-center gap-2 px-3.5 no-underline">
      <b class="shrink-0 font-semibold">{title}</b>
      <span class="text-muted min-w-0 flex-1 truncate text-xs">{detail}</span>
      <span class="shrink-0 whitespace-nowrap">{value}</span>
    </a>
  )
  return (
    <section aria-label="Shared settings">
      <h2 class="mb-2">Shared settings</h2>
      <div class="grid grid-cols-1 gap-4 sm:grid-cols-2">
        {row('#/blocking', 'Blocking', c ? `${c.blocklists?.length ?? 0} lists · ${c.protections.enabled?.length ?? 0} Protections` : '', c ? `${c.rules?.length ?? 0} Custom Rules` : '…')}
        {row('#/local-dns', 'Local DNS', c ? `${c.views?.length ?? 0} Views · ${c.site.base_domain || 'no base domain'}` : '', c ? `${c.zones?.length ?? 0} zones` : '…')}
      </div>
      <ErrorNote error={config.error} />
    </section>
  )
}

export function Overview() {
  const { pair, paired } = usePair()
  return (
    <div class="mx-auto max-w-[96rem] space-y-4 p-4">
      {paired && pair ? <PairStatusRow pair={pair} /> : <NodeCard />}
      <StatisticsSection />
      {paired && <SharedSettings />}
    </div>
  )
}
