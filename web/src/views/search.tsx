import { Fragment, type ComponentChildren } from 'preact'
import { useCallback, useEffect, useMemo, useRef, useState } from 'preact/hooks'
import { DnssecVerdict } from '../dnssec'
import { dnssecFlags, dnssecVerdicts, edeLabel, type DNSSECVerdict } from '../logic/dnssec'
import { APIError, call, describe, type Config, type Protection, type Protections } from '../api'
import {
  activeFilterChips,
  applyClickFilter,
  buildArchiveFilter,
  buildSearchHash,
  buildSeriesModel,
  chooseStepSeconds,
  defaultSearchState,
  formatBucketTime,
  formatRoute,
  formatStep,
  fromDateTimeLocal,
  hasAdvancedFilters,
  knownSources,
  nameMatchOptions,
  newSincePresets,
  parseEDE,
  parseSearchURL,
  rangePresets,
  resolveNewSince,
  resolveTimeRange,
  resultLabel,
  resultTone,
  toDateTimeLocal,
  type ArchiveCursor,
  type ArchiveFilter,
  type ArchiveGroup,
  type ArchiveRow,
  type ClickFilterField,
  type ClientsBy,
  type DecidedBy,
  type GroupsResult,
  type NameMatch,
  type NewBy,
  type NewSincePreset,
  type RangePreset,
  type SearchResult,
  type SearchState,
  type SearchTab,
  type SeriesBy,
  type SeriesPoint,
  type SeriesResult,
  type TopBy,
} from '../logic/archive'
import { askIsOpen, withAskOpen } from '../logic/assistant'
import { protectionName } from '../logic/blocking'
import { hrefFor } from '../logic/nav'
import { Card, Check, Empty, Field, ListInput, Loading, Note, Select, State, Table, Tabs, Text, useData, useFeed, when } from '../ui'
import { AskPanel } from './ask'

interface PairHint {
  self?: { node?: string }
  peer?: { node?: string } | null
}

type RequestError = { kind: 'disabled' | 'unreachable' | 'invalid' | 'empty' | 'other'; message: string } | null

function classifyError(err: unknown): RequestError {
  if (err instanceof APIError) {
    if (err.status === 409) return { kind: 'disabled', message: err.message }
    if (err.status === 503) return { kind: 'unreachable', message: err.message }
    if (err.status === 400) return { kind: 'invalid', message: describe(err) }
  }
  return { kind: 'other', message: describe(err) }
}

const searchTabs: [SearchTab, string][] = [
  ['lookups', 'Lookups'],
  ['top-names', 'Top names'],
  ['top-domains', 'Top domains'],
  ['top-clients', 'Top clients'],
  ['top-blocked', 'Top blocked'],
  ['top-bogus', 'Domains failing validation'],
  ['decided', 'What decided'],
  ['new', 'New'],
]

const splitOptions: [SeriesBy, string][] = [
  ['', 'Total'],
  ['source', 'Split by result'],
  ['node', 'Split by Node'],
  ['view', 'Split by View'],
  ['rcode', 'Split by response code'],
]

const clientsByOptions: [ClientsBy, string][] = [
  ['client_identity', 'Hostnames & addresses'],
  ['client', 'Addresses'],
  ['client_name', 'Hostnames'],
]

const decidedOptions: [DecidedBy, string][] = [
  ['list', 'Blocklist / Allowlist'],
  ['rule', 'Custom Rule'],
  ['protection', 'Protection'],
]

const newByOptions: [NewBy, string][] = [
  ['name', 'Names'],
  ['registered_domain', 'Registered domains'],
  ['client', 'Clients'],
  ['client_name', 'Client hostnames'],
]

function FilterLink({
  children,
  onClick,
  title,
  class: cls = '',
}: {
  children: ComponentChildren
  onClick: () => void
  title: string
  class?: string
}) {
  return (
    <button
      type="button"
      title={title}
      aria-label={title}
      onClick={onClick}
      class={`hover:text-accent cursor-pointer rounded-sm text-left underline decoration-dotted underline-offset-2 transition-colors [overflow-wrap:anywhere] ${cls}`}
    >
      {children}
    </button>
  )
}

function SeriesChart({
  points,
  loading,
  error,
  fromMs,
  toMs,
  stepSeconds,
  splitBy,
  onChangeSplit,
  onClickFilter,
}: {
  points: SeriesPoint[]
  loading: boolean
  error: RequestError
  fromMs: number
  toMs: number
  stepSeconds: number
  splitBy: SeriesBy
  onChangeSplit: (by: SeriesBy) => void
  onClickFilter: (field: ClickFilterField, value: string) => void
}) {
  const model = useMemo(() => buildSeriesModel(points, fromMs, toMs, stepSeconds, splitBy), [points, fromMs, toMs, stepSeconds, splitBy])
  const spanMs = Math.max(60_000, toMs - fromMs)

  const summaryText = useMemo(() => {
    if (loading && !points.length) return 'Loading lookup volume…'
    if (error) return ''
    if (!model.totalLookups) return `No lookups in this range (${formatStep(stepSeconds)} buckets).`
    const peak = model.peakBucket
      ? ` · Peak ${model.peakBucket.count.toLocaleString()} at ${formatBucketTime(model.peakBucket.atMs, spanMs)}`
      : ''
    return `${model.totalLookups.toLocaleString()} lookups · ${formatStep(stepSeconds)} buckets${peak} · Avg ${model.avgMs.toFixed(1)} ms`
  }, [loading, points.length, error, model, stepSeconds, spanMs])

  const W = 720
  const H = 148
  const padL = 48
  const padR = 10
  const padT = 10
  const padB = 24
  const plotW = W - padL - padR
  const plotH = H - padT - padB
  const maxY = Math.max(1, model.maxBucketTotal)
  const count = Math.max(1, model.buckets.length)
  const slotW = plotW / count
  const barW = Math.max(1.5, Math.min(28, slotW * 0.78))
  const barOffset = (slotW - barW) / 2
  const stackOrder = [...model.keys].reverse()

  const tickIndices =
    model.buckets.length <= 1
      ? [0]
      : model.buckets.length === 2
        ? [0, 1]
        : [0, Math.floor((model.buckets.length - 1) / 2), model.buckets.length - 1]

  const clickFieldForSplit = (by: SeriesBy): ClickFilterField | null => {
    if (by === 'source') return 'source'
    if (by === 'node') return 'node'
    if (by === 'view') return 'view'
    if (by === 'rcode') return 'rcode'
    return null
  }
  const legendField = clickFieldForSplit(splitBy)

  return (
    <Card
      title="Lookups over time"
      actions={
        <div class="w-44">
          <Select label="Chart breakdown" value={splitBy} options={splitOptions} onChange={(v) => onChangeSplit(v as SeriesBy)} />
        </div>
      }
    >
      {error && error.kind !== 'disabled' && error.kind !== 'unreachable' && error.kind !== 'invalid' && (
        <Note tone="bad">{error.message}</Note>
      )}
      {summaryText && (
        <p class="text-muted mb-2 text-xs" role="status">
          {summaryText}
        </p>
      )}
      {model.buckets.length > 0 && model.totalLookups > 0 && (
        <div class="w-full overflow-hidden">
          <svg viewBox={`0 0 ${W} ${H}`} class="block h-auto w-full" role="img" aria-label={summaryText}>
            {[0, 0.5, 1].map((frac) => {
              const y = padT + plotH * (1 - frac)
              const val = Math.round(maxY * frac)
              return (
                <g key={frac}>
                  <line x1={padL} y1={y} x2={W - padR} y2={y} stroke="var(--color-line-strong)" stroke-dasharray={frac === 0 ? undefined : '2 3'} stroke-width="1" />
                  <text x={padL - 6} y={y + 3.5} text-anchor="end" fill="var(--color-muted)" font-size="10.5" font-family="var(--font-mono)">
                    {val.toLocaleString()}
                  </text>
                </g>
              )
            })}
            {model.buckets.map((b, i) => {
              const x = padL + i * slotW + barOffset
              let accHeight = 0
              const bucketLabel = new Date(b.atMs).toLocaleString()
              const parts = model.keys
                .map((k) => {
                  const v = b.byKey[k.key] ?? 0
                  return v > 0 ? `${k.label}: ${v.toLocaleString()}` : ''
                })
                .filter(Boolean)
              const tip = `${bucketLabel}\nTotal: ${b.total.toLocaleString()} (avg ${b.avgMs.toFixed(1)} ms)${parts.length > 1 ? '\n' + parts.join(', ') : ''}`
              return (
                <g key={b.atMs}>
                  {stackOrder.map((k) => {
                    const v = b.byKey[k.key] ?? 0
                    if (!v) return null
                    const h = Math.max(1, (v / maxY) * plotH)
                    const y = padT + plotH - accHeight - h
                    accHeight += h
                    return (
                      <rect key={k.key} x={x} y={y} width={barW} height={h} fill={k.color} rx="1">
                        <title>{tip}</title>
                      </rect>
                    )
                  })}
                </g>
              )
            })}
            {tickIndices.map((idx, n) => {
              const b = model.buckets[idx]
              if (!b) return null
              const x = padL + idx * slotW + slotW / 2
              const anchor = n === 0 ? 'start' : n === tickIndices.length - 1 ? 'end' : 'middle'
              return (
                <text key={idx} x={anchor === 'start' ? padL : anchor === 'end' ? W - padR : x} y={H - 6} text-anchor={anchor} fill="var(--color-muted)" font-size="10.5" font-family="var(--font-mono)">
                  {formatBucketTime(b.atMs, spanMs)}
                </text>
              )
            })}
          </svg>
        </div>
      )}
      {splitBy !== '' && model.keys.length > 0 && (
        <ul class="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-xs" aria-label="Breakdown by category">
          {model.keys.map((k) => {
            const pct = `${Math.round(k.share * 1000) / 10}%`
            const content = (
              <span class="inline-flex items-center gap-1.5">
                <span aria-hidden="true" class="inline-block h-2.5 w-2.5 shrink-0 rounded-xs" style={{ background: k.color }} />
                <span>{k.label}</span>
                <span class="text-muted font-mono">
                  {k.count.toLocaleString()} ({pct})
                </span>
              </span>
            )
            return (
              <li key={k.key}>
                {legendField && k.key ? (
                  <button
                    type="button"
                    class="hover:text-accent cursor-pointer rounded-sm text-left"
                    title={`Filter by ${k.label}`}
                    onClick={() => onClickFilter(legendField, k.key)}
                  >
                    {content}
                  </button>
                ) : (
                  content
                )}
              </li>
            )
          })}
        </ul>
      )}
    </Card>
  )
}

function RowDetails({
  row,
  protections,
  onClickFilter,
}: {
  row: ArchiveRow
  protections?: readonly Protection[]
  onClickFilter: (field: ClickFilterField, value: string) => void
}) {
  const route = formatRoute(row.route)
  const answers = row.answers ?? []
  return (
    <dl class="bg-bg/70 border-line mt-2 grid grid-cols-1 gap-x-4 gap-y-1.5 rounded-md border p-2.5 text-xs sm:grid-cols-2 lg:grid-cols-3">
      <div>
        <dt class="text-muted">Time</dt>
        <dd class="font-mono">{when(row.time)}</dd>
      </div>
      <div>
        <dt class="text-muted">Node</dt>
        <dd class="font-mono">
          <FilterLink title={`Filter by Node ${row.node}`} onClick={() => onClickFilter('node', row.node)}>
            {row.node}
          </FilterLink>
        </dd>
      </div>
      <div>
        <dt class="text-muted">Client / View</dt>
        <dd class="font-mono">
          {row.client_name && (
            <>
              <FilterLink title={`Filter by client hostname ${row.client_name}`} onClick={() => onClickFilter('client_name', row.client_name!)}>
                {row.client_name}
              </FilterLink>
              {' · '}
            </>
          )}
          <FilterLink title={`Filter by client ${row.client}`} onClick={() => onClickFilter('client', row.client)}>
            {row.client}
          </FilterLink>
          {row.view && (
            <>
              {' · '}
              <FilterLink title={`Filter by View ${row.view}`} onClick={() => onClickFilter('view', row.view)}>
                {row.view}
              </FilterLink>
            </>
          )}
        </dd>
      </div>
      <div>
        <dt class="text-muted">Listener / Transport</dt>
        <dd class="font-mono">{[row.listener, row.transport].filter(Boolean).join(' · ') || '—'}</dd>
      </div>
      <div>
        <dt class="text-muted">Result / Response code</dt>
        <dd class="flex flex-wrap items-center gap-1.5">
          <FilterLink title={`Filter by result ${resultLabel(row.source)}`} onClick={() => onClickFilter('source', row.source)}>
            <State tone={resultTone(row.source)}>{resultLabel(row.source)}</State>
          </FilterLink>
          {row.rcode && (
            <FilterLink class="font-mono" title={`Filter by response code ${row.rcode}`} onClick={() => onClickFilter('rcode', row.rcode)}>
              {row.rcode}
            </FilterLink>
          )}
        </dd>
      </div>
      <div>
        <dt class="text-muted">Duration</dt>
        <dd class="font-mono">{row.ms.toFixed(1)} ms</dd>
      </div>
      {(row.protection || row.list || row.rule) && (
        <div class="sm:col-span-2 lg:col-span-3">
          <dt class="text-muted">What decided it</dt>
          <dd class="flex flex-wrap gap-x-3 gap-y-1">
            {row.protection && (
              <span>
                Protection:{' '}
                <FilterLink title={`Filter by Protection ${protectionName(protections, row.protection)}`} onClick={() => onClickFilter('protection', row.protection!)}>
                  {protectionName(protections, row.protection)}
                </FilterLink>
              </span>
            )}
            {row.list && (
              <span>
                List:{' '}
                <FilterLink class="font-mono" title={`Filter by list ${row.list}`} onClick={() => onClickFilter('list', row.list!)}>
                  {row.list}
                </FilterLink>
              </span>
            )}
            {row.rule && (
              <span>
                Rule:{' '}
                <FilterLink class="font-mono" title={`Filter by rule ${row.rule}`} onClick={() => onClickFilter('rule', row.rule!)}>
                  {row.rule}
                </FilterLink>
              </span>
            )}
          </dd>
        </div>
      )}
      <div class="sm:col-span-2 lg:col-span-3">
        <dt class="text-muted">Answers</dt>
        <dd class="flex flex-wrap gap-x-3 gap-y-0.5 font-mono">
          {answers.length === 0 ? (
            <span class="text-muted">—</span>
          ) : (
            answers.map((ans, idx) => (
              <FilterLink key={`${ans}-${idx}`} title={`Filter by answer ${ans}`} onClick={() => onClickFilter('answer', ans)}>
                {ans}
              </FilterLink>
            ))
          )}
        </dd>
      </div>
      {route && (
        <div class="sm:col-span-2 lg:col-span-3">
          <dt class="text-muted">Route</dt>
          <dd class="font-mono">
            {route.filterValue ? (
              <FilterLink title={`Filter by Route resolver ${route.filterValue}`} onClick={() => onClickFilter('route', route.filterValue)}>
                {route.detail}
              </FilterLink>
            ) : (
              route.detail
            )}
          </dd>
        </div>
      )}
      {row.error && (
        <div class="sm:col-span-2 lg:col-span-3">
          <dt class="text-muted">Error</dt>
          <dd class="text-bad font-mono [overflow-wrap:anywhere]">{row.error}</dd>
        </div>
      )}
    </dl>
  )
}

function DecidedSummary({
  row,
  protections,
  onClickFilter,
}: {
  row: ArchiveRow
  protections?: readonly Protection[]
  onClickFilter: (field: ClickFilterField, value: string) => void
}) {
  if (!row.protection && !row.list && !row.rule) return <span class="text-muted">—</span>
  return (
    <div class="flex flex-wrap gap-x-2 gap-y-0.5 text-xs">
      {row.protection && (
        <FilterLink title={`Filter by Protection ${protectionName(protections, row.protection)}`} onClick={() => onClickFilter('protection', row.protection!)}>
          {protectionName(protections, row.protection)}
        </FilterLink>
      )}
      {row.list && (
        <FilterLink class="font-mono" title={`Filter by list ${row.list}`} onClick={() => onClickFilter('list', row.list!)}>
          {row.list}
        </FilterLink>
      )}
      {row.rule && (
        <FilterLink class="text-muted font-mono" title={`Filter by rule ${row.rule}`} onClick={() => onClickFilter('rule', row.rule!)}>
          {row.rule}
        </FilterLink>
      )}
    </div>
  )
}

function LookupsTable({
  rows,
  dnssec,
  next,
  loadingMore,
  onLoadMore,
  protections,
  onClickFilter,
}: {
  rows: ArchiveRow[]
  dnssec: boolean
  next: ArchiveCursor | null
  loadingMore: boolean
  onLoadMore: () => void
  protections?: readonly Protection[]
  onClickFilter: (field: ClickFilterField, value: string) => void
}) {
  const [expanded, setExpanded] = useState<Set<string>>(() => new Set())
  const rowKey = (r: ArchiveRow) => `${r.time}|${r.node}|${r.id}`
  const toggle = (key: string) =>
    setExpanded((prev) => {
      const copy = new Set(prev)
      if (copy.has(key)) copy.delete(key)
      else copy.add(key)
      return copy
    })

  if (rows.length === 0) return <Empty>Nothing matched the current filters.</Empty>

  return (
    <div>
      {/* Desktop table */}
      <div class="hidden overflow-x-auto lg:block">
        <table class="w-full border-collapse text-[13.5px]">
          <thead>
            <tr>
              <th scope="col">Time</th>
              <th scope="col">Node</th>
              <th scope="col">Client</th>
              <th scope="col">Name</th>
              <th scope="col">Type</th>
              <th scope="col">Result</th>
              {dnssec && <th scope="col">DNSSEC verdict</th>}
              <th scope="col">Decided by</th>
              <th scope="col">Answers</th>
              <th scope="col">Route</th>
              <th scope="col">ms</th>
              <th scope="col"><span class="sr-only">Details</span></th>
            </tr>
          </thead>
          <tbody>
            {rows.map((r) => {
              const key = rowKey(r)
              const open = expanded.has(key)
              const route = formatRoute(r.route)
              const answers = r.answers ?? []
              return (
                <Fragment key={key}>
                  <tr>
                    <td class="text-muted font-mono text-xs whitespace-nowrap" title={when(r.time)}>
                      {new Date(r.time).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' })}
                    </td>
                    <td class="font-mono text-xs whitespace-nowrap">
                      <FilterLink title={`Filter by Node ${r.node}`} onClick={() => onClickFilter('node', r.node)}>
                        {r.node}
                      </FilterLink>
                    </td>
                    <td class="text-xs">
                      {r.client_name && (
                        <div class="font-mono">
                          <FilterLink title={`Filter by client hostname ${r.client_name}`} onClick={() => onClickFilter('client_name', r.client_name!)}>
                            {r.client_name}
                          </FilterLink>
                        </div>
                      )}
                      <div class={`font-mono whitespace-nowrap ${r.client_name ? 'text-muted' : ''}`}>
                        <FilterLink title={`Filter by client ${r.client}`} onClick={() => onClickFilter('client', r.client)}>
                          {r.client}
                        </FilterLink>
                      </div>
                      {r.view && (
                        <div class="text-muted">
                          <FilterLink title={`Filter by View ${r.view}`} onClick={() => onClickFilter('view', r.view)}>
                            {r.view}
                          </FilterLink>
                        </div>
                      )}
                    </td>
                    <td class="max-w-64 font-mono [overflow-wrap:anywhere]">
                      <FilterLink title={`Filter by name ${r.name}`} onClick={() => onClickFilter('name', r.name)}>
                        {r.name}
                      </FilterLink>
                    </td>
                    <td class="font-mono text-xs whitespace-nowrap">
                      <FilterLink title={`Filter by type ${r.type}`} onClick={() => onClickFilter('type', r.type)}>
                        {r.type}
                      </FilterLink>
                    </td>
                    <td class="whitespace-nowrap">
                      <FilterLink title={`Filter by result ${resultLabel(r.source)}`} onClick={() => onClickFilter('source', r.source)}>
                        <State tone={resultTone(r.source)}>{resultLabel(r.source)}</State>
                      </FilterLink>
                      {r.rcode && r.rcode !== 'NOERROR' && (
                        <div class="text-muted font-mono text-xs">
                          <FilterLink title={`Filter by response code ${r.rcode}`} onClick={() => onClickFilter('rcode', r.rcode)}>
                            {r.rcode}
                          </FilterLink>
                        </div>
                      )}
                    </td>
                    {dnssec && (
                      <td class="text-xs">
                        <DnssecVerdict outcome={r} />
                        <span class="text-muted block whitespace-nowrap">{dnssecFlags(r)}</span>
                      </td>
                    )}
                    <td class="max-w-44">
                      <DecidedSummary row={r} protections={protections} onClickFilter={onClickFilter} />
                    </td>
                    <td class="max-w-48 font-mono text-xs">
                      {answers.length === 0 ? (
                        <span class="text-muted">—</span>
                      ) : (
                        <div class="flex flex-wrap gap-x-2 gap-y-0.5">
                          {answers.slice(0, 2).map((ans, i) => (
                            <FilterLink key={`${ans}-${i}`} title={`Filter by answer ${ans}`} onClick={() => onClickFilter('answer', ans)}>
                              {ans}
                            </FilterLink>
                          ))}
                          {answers.length > 2 && (
                            <button type="button" class="text-muted hover:text-accent cursor-pointer" onClick={() => toggle(key)}>
                              +{answers.length - 2} more
                            </button>
                          )}
                        </div>
                      )}
                    </td>
                    <td class="max-w-36 font-mono text-xs">
                      {!route ? (
                        <span class="text-muted">—</span>
                      ) : route.filterValue ? (
                        <FilterLink title={`Filter by Route resolver ${route.filterValue} (${route.detail})`} onClick={() => onClickFilter('route', route.filterValue)}>
                          {route.summary}
                        </FilterLink>
                      ) : (
                        route.summary
                      )}
                    </td>
                    <td class="text-muted font-mono text-xs whitespace-nowrap">{r.ms.toFixed(1)}</td>
                    <td class="whitespace-nowrap">
                      <button
                        type="button"
                        class="btn btn-quiet btn-sm"
                        aria-expanded={open}
                        aria-label={open ? `Hide details for ${r.name}` : `Show details for ${r.name}`}
                        onClick={() => toggle(key)}
                      >
                        {open ? 'Hide' : 'Details'}
                      </button>
                    </td>
                  </tr>
                  {open && (
                    <tr>
                      <td colSpan={dnssec ? 12 : 11} class="pt-0 pb-3">
                        <RowDetails row={r} protections={protections} onClickFilter={onClickFilter} />
                      </td>
                    </tr>
                  )}
                </Fragment>
              )
            })}
          </tbody>
        </table>
      </div>

      {/* Narrow / phone layout: no sideways scroll, foldable details */}
      <ul class="divide-line divide-y lg:hidden">
        {rows.map((r) => {
          const key = rowKey(r)
          const open = expanded.has(key)
          return (
            <li key={key} class="py-2.5">
              <div class="flex items-start justify-between gap-2">
                <div class="min-w-0 font-mono text-[14px] [overflow-wrap:anywhere]">
                  <FilterLink title={`Filter by name ${r.name}`} onClick={() => onClickFilter('name', r.name)}>
                    {r.name}
                  </FilterLink>
                </div>
                <div class="text-muted flex shrink-0 items-center gap-2 font-mono text-xs">
                  <FilterLink title={`Filter by type ${r.type}`} onClick={() => onClickFilter('type', r.type)}>
                    {r.type}
                  </FilterLink>
                  <span>{r.ms.toFixed(1)} ms</span>
                </div>
              </div>
              <div class="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1">
                <FilterLink title={`Filter by result ${resultLabel(r.source)}`} onClick={() => onClickFilter('source', r.source)}>
                  <State tone={resultTone(r.source)}>{resultLabel(r.source)}</State>
                </FilterLink>
                {r.rcode && r.rcode !== 'NOERROR' && (
                  <FilterLink class="text-muted font-mono text-xs" title={`Filter by response code ${r.rcode}`} onClick={() => onClickFilter('rcode', r.rcode)}>
                    {r.rcode}
                  </FilterLink>
                )}
                {(r.protection || r.list || r.rule) && <DecidedSummary row={r} protections={protections} onClickFilter={onClickFilter} />}
              </div>
              {dnssec && (
                <div class="mt-1 flex flex-wrap items-center gap-2 text-xs">
                  <DnssecVerdict outcome={r} />
                  <span class="text-muted">{dnssecFlags(r)}</span>
                </div>
              )}
              <div class="text-muted mt-1 flex flex-wrap items-center justify-between gap-2 text-xs">
                <div class="flex flex-wrap items-center gap-x-2 gap-y-0.5 font-mono">
                  <span>{new Date(r.time).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' })}</span>
                  <span>·</span>
                  <FilterLink title={`Filter by Node ${r.node}`} onClick={() => onClickFilter('node', r.node)}>
                    {r.node}
                  </FilterLink>
                  <span>·</span>
                  {r.client_name && (
                    <>
                      <FilterLink title={`Filter by client hostname ${r.client_name}`} onClick={() => onClickFilter('client_name', r.client_name!)}>
                        {r.client_name}
                      </FilterLink>
                      <span>·</span>
                    </>
                  )}
                  <FilterLink title={`Filter by client ${r.client}`} onClick={() => onClickFilter('client', r.client)}>
                    {r.client}
                  </FilterLink>
                </div>
                <button type="button" class="btn btn-quiet btn-sm" aria-expanded={open} onClick={() => toggle(key)}>
                  {open ? 'Hide details' : 'Details'}
                </button>
              </div>
              {open && <RowDetails row={r} protections={protections} onClickFilter={onClickFilter} />}
            </li>
          )
        })}
      </ul>

      <div class="mt-3 flex flex-wrap items-center justify-between gap-2">
        <span class="text-muted text-xs" role="status">
          Showing {rows.length.toLocaleString()} {rows.length === 1 ? 'lookup' : 'lookups'}
          {next ? ' (more available)' : ''}
        </span>
        {next && (
          <button type="button" class="btn" disabled={loadingMore} onClick={onLoadMore}>
            {loadingMore ? 'Loading more…' : 'Load more'}
          </button>
        )}
      </div>
    </div>
  )
}

function GroupedTable({
  rows,
  keyLabel,
  clickField,
  showLast,
  protections,
  onClickFilter,
  emptyText,
}: {
  rows: ArchiveGroup[]
  keyLabel: string
  clickField: ClickFilterField
  showLast: boolean
  protections?: readonly Protection[]
  onClickFilter: (field: ClickFilterField, value: string) => void
  emptyText: string
}) {
  if (rows.length === 0) return <Empty>{emptyText}</Empty>
  const maxCount = Math.max(1, ...rows.map((r) => r.count))
  const head = showLast ? [keyLabel, 'Count', 'First seen', 'Last seen'] : [keyLabel, 'Count', 'First seen']

  return (
    <Table head={head}>
      {rows.map((g, i) => {
        const display =
          !g.key
            ? '(none)'
            : clickField === 'protection'
              ? protectionName(protections, g.key)
              : g.key
        const widthPct = Math.max(2, Math.round((g.count / maxCount) * 100))
        return (
          <tr key={`${g.key}-${i}`}>
            <td class={clickField === 'protection' ? '' : 'font-mono [overflow-wrap:anywhere]'}>
              {clickField === 'client' && g.client_name ? (
                <>
                  <FilterLink title={`Filter by client hostname ${g.client_name}`} onClick={() => onClickFilter('client_name', g.client_name!)}>
                    {g.client_name}
                  </FilterLink>
                  <span class="text-muted block text-xs">
                    {(g.address_count ?? 1) > 1 ? `${g.address_count} addresses (${g.client})` : g.client}
                  </span>
                </>
              ) : g.key ? (
                <FilterLink title={`Filter by ${keyLabel.toLowerCase()} ${display}`} onClick={() => onClickFilter(clickField, g.key)}>
                  {display}
                </FilterLink>
              ) : (
                <span class="text-muted italic">(none)</span>
              )}
            </td>
            <td class="min-w-32">
              <div class="flex items-center gap-2">
                <span class="min-w-12 font-mono">{g.count.toLocaleString()}</span>
                <span aria-hidden="true" class="bg-line hidden h-1.5 flex-1 overflow-hidden rounded-full sm:block">
                  <span class="bg-accent block h-full" style={{ width: `${widthPct}%` }} />
                </span>
              </div>
            </td>
            <td class="text-muted font-mono text-xs whitespace-nowrap">{when(g.first)}</td>
            {showLast && <td class="text-muted font-mono text-xs whitespace-nowrap">{g.last ? when(g.last) : '—'}</td>}
          </tr>
        )
      })}
    </Table>
  )
}

export function Search() {
  const [committed, setCommitted] = useState<SearchState>(() => parseSearchURL(location.hash))
  const [draft, setDraft] = useState<SearchState>(() => parseSearchURL(location.hash))
  const [showAdvanced, setShowAdvanced] = useState(() => hasAdvancedFilters(parseSearchURL(location.hash)))
  const [runNonce, setRunNonce] = useState(0)

  const configData = useData<{ config: Config }>('/config').data?.config
  const protections = useFeed<Protections>('/protections', 60000).data?.protections
  const pairHint = useData<PairHint>('/pair').data

  const knownNodes = useMemo(() => {
    const set = new Set<string>()
    if (pairHint?.self?.node) set.add(pairHint.self.node)
    if (pairHint?.peer?.node) set.add(pairHint.peer.node)
    for (const n of draft.nodes) set.add(n)
    return [...set]
  }, [pairHint, draft.nodes])

  const viewOptions = useMemo(() => {
    const names = (configData?.views ?? []).map((v) => v.name)
    if (draft.view && !names.includes(draft.view)) names.push(draft.view)
    return [['', 'All Views'], ...names.map((v): [string, string] => [v, v])] as [string, string][]
  }, [configData, draft.view])

  const protectionOptions = useMemo(() => {
    const list: [string, string][] = [['', 'All Protections']]
    for (const p of protections ?? []) list.push([p.id, p.name])
    if (draft.protection && !list.some(([id]) => id === draft.protection)) list.push([draft.protection, draft.protection])
    return list
  }, [protections, draft.protection])

  const commitState = useCallback((next: SearchState, bump = false) => {
    setDraft(next)
    setCommitted(next)
    const nextHash = withAskOpen(buildSearchHash(next), askIsOpen(location.hash))
    if (location.hash !== nextHash) history.replaceState(null, '', nextHash)
    if (bump) setRunNonce((n) => n + 1)
  }, [])

  // Follow browser back/forward or pasted #/search?... links.
  useEffect(() => {
    const onHash = () => {
      if (!location.hash.startsWith('#/search')) return
      const parsed = parseSearchURL(location.hash)
      setDraft(parsed)
      setCommitted(parsed)
      if (hasAdvancedFilters(parsed)) setShowAdvanced(true)
    }
    const refresh = () => setRunNonce((n) => n + 1)
    addEventListener('hashchange', onHash)
    addEventListener('config-changed', refresh)
    return () => {
      removeEventListener('hashchange', onHash)
      removeEventListener('config-changed', refresh)
    }
  }, [])

  const onClickFilter = useCallback(
    (field: ClickFilterField, value: string) => {
      const next = applyClickFilter(committed, field, value)
      if (hasAdvancedFilters(next)) setShowAdvanced(true)
      commitState(next)
    },
    [committed, commitState],
  )

  // Query execution state.
  const [loading, setLoading] = useState(false)
  const [loadingMore, setLoadingMore] = useState(false)
  const [error, setError] = useState<RequestError>(null)
  const [dnssec, setDNSSEC] = useState(false)
  const capability = useRef<{ nonce: number; available: boolean }>()
  const [rows, setRows] = useState<ArchiveRow[]>([])
  const [nextCursor, setNextCursor] = useState<ArchiveCursor | null>(null)
  const [groups, setGroups] = useState<ArchiveGroup[]>([])
  const [seriesPoints, setSeriesPoints] = useState<SeriesPoint[]>([])
  const [seriesLoading, setSeriesLoading] = useState(false)
  const [seriesError, setSeriesError] = useState<RequestError>(null)
  const [windowBounds, setWindowBounds] = useState(() => {
    const r = resolveTimeRange(committed)
    return { fromMs: r.fromMs, toMs: r.toMs, stepSeconds: chooseStepSeconds(r.fromMs, r.toMs, 96, 1) }
  })

  const activeFilterRef = useRef<ArchiveFilter>({})
  const seqRef = useRef(0)

  useEffect(() => {
    const seq = ++seqRef.current
    const nowMs = Date.now()
    const range = resolveTimeRange(committed, nowMs)
    if (!range.valid) {
      // A replayed interval can round to the same millisecond at both ends.
      if (range.fromISO && range.fromISO === range.toISO) {
        setError({ kind: 'empty', message: 'Nothing matched the current time range.' })
        setSeriesError(null)
      } else setError({ kind: 'invalid', message: range.error })
      setLoading(false)
      setSeriesLoading(false)
      return
    }
    if (committed.tab === 'new') {
      const since = resolveNewSince(committed, nowMs)
      if (!since.valid) {
        setError({ kind: 'invalid', message: since.error })
        setLoading(false)
        return
      }
    }

    const maxSeriesKeys = committed.seriesBy === 'source' ? 8 : committed.seriesBy ? 12 : 1
    const stepSeconds = chooseStepSeconds(range.fromMs, range.toMs, 96, maxSeriesKeys)
    setWindowBounds({ fromMs: range.fromMs, toMs: range.toMs, stepSeconds })

    setLoading(true)
    setLoadingMore(false)
    setError(null)
    setSeriesLoading(true)
    setSeriesError(null)

    const runMain = async (tabFilter: ArchiveFilter) => {
      try {
        if (committed.tab === 'lookups') {
          const res = await call<SearchResult>('POST', '/archive/search', { body: { filter: tabFilter, limit: 200 } })
          if (seqRef.current !== seq) return
          setRows(res.rows ?? [])
          setNextCursor(res.next ?? null)
        } else if (committed.tab === 'new') {
          const since = resolveNewSince(committed, nowMs)
          const res = await call<GroupsResult>('POST', '/archive/new', {
            body: { filter: tabFilter, since: since.sinceISO, by: committed.newBy },
          })
          if (seqRef.current !== seq) return
          setGroups(res.rows ?? [])
        } else {
          const byMap: Record<Exclude<SearchTab, 'lookups' | 'new' | 'decided'>, TopBy> = {
            'top-names': 'name',
            'top-domains': 'registered_domain',
            'top-clients': committed.clientsBy,
            'top-blocked': 'name',
            'top-bogus': 'name',
          }
          const by: TopBy = committed.tab === 'decided' ? committed.decidedBy : byMap[committed.tab]
          const res = await call<GroupsResult>('POST', '/archive/top', {
            body: { filter: tabFilter, by, limit: 100 },
          })
          if (seqRef.current !== seq) return
          setGroups(res.rows ?? [])
        }
      } catch (e) {
        if (seqRef.current !== seq) return
        setError(classifyError(e))
      } finally {
        if (seqRef.current === seq) setLoading(false)
      }
    }

    const runSeries = async (tabFilter: ArchiveFilter) => {
      try {
        const res = await call<SeriesResult>('POST', '/archive/series', {
          body: { filter: tabFilter, step_seconds: stepSeconds, by: committed.seriesBy },
        })
        if (seqRef.current !== seq) return
        setSeriesPoints(res.points ?? [])
      } catch (e) {
        if (seqRef.current !== seq) return
        setSeriesError(classifyError(e))
        setSeriesPoints([])
      } finally {
        if (seqRef.current === seq) setSeriesLoading(false)
      }
    }

    const run = async () => {
      const baseFilter = buildArchiveFilter(committed, nowMs)
      if (capability.current?.nonce !== runNonce) {
        const probe = await call<SearchResult>('POST', '/archive/search', {
          body: { filter: { from: range.fromISO, to: range.toISO }, limit: 1 },
        }).catch(() => undefined)
        if (seqRef.current !== seq) return
        if (probe) capability.current = { nonce: runNonce, available: probe.dnssec_available === true }
      }
      const available = capability.current?.nonce === runNonce ? capability.current.available : undefined
      setDNSSEC(available === true)
      if (available === false && (committed.tab === 'top-bogus' || baseFilter.verdict || baseFilter.ede !== undefined)) {
        commitState({ ...committed, verdict: undefined, ede: undefined, tab: committed.tab === 'top-bogus' ? 'lookups' : committed.tab })
        return
      }
      const tabFilter = committed.tab === 'top-blocked' ? { ...baseFilter, sources: ['blocked'] }
        : committed.tab === 'top-bogus' ? { ...baseFilter, verdict: 'bogus' as const }
        : baseFilter
      activeFilterRef.current = tabFilter
      await Promise.all([runMain(tabFilter), runSeries(tabFilter)])
    }
    void run()
    return () => { seqRef.current++ }
  }, [committed, runNonce, commitState])

  const loadMore = async () => {
    if (!nextCursor || loadingMore) return
    const seq = seqRef.current
    setLoadingMore(true)
    try {
      const res = await call<SearchResult>('POST', '/archive/search', {
        body: { filter: activeFilterRef.current, limit: 200, before: nextCursor },
      })
      if (seqRef.current !== seq) return
      setRows((prev) => [...prev, ...(res.rows ?? [])])
      setNextCursor(res.next ?? null)
    } catch (e) {
      if (seqRef.current !== seq) return
      setError(classifyError(e))
    } finally {
      if (seqRef.current === seq) setLoadingMore(false)
    }
  }

  const chips = useMemo(
    () => activeFilterChips(committed, (id) => protectionName(protections, id)),
    [committed, protections],
  )

  const advancedCount =
    (draft.nodes.length ? 1 : 0) +
    (draft.types.length ? 1 : 0) +
    (draft.rcodes.length ? 1 : 0) +
    (draft.sources.length ? 1 : 0) +
    (draft.rule.trim() ? 1 : 0) +
    (draft.list.trim() ? 1 : 0) +
    (draft.protection.trim() ? 1 : 0) +
    (draft.answer.trim() ? 1 : 0) +
    (draft.route.trim() ? 1 : 0) +
    (dnssec && draft.verdict ? 1 : 0) +
    (dnssec && draft.ede !== undefined ? 1 : 0)

  const isDisabled = error?.kind === 'disabled' || seriesError?.kind === 'disabled'
  const isUnreachable = !isDisabled && (error?.kind === 'unreachable' || seriesError?.kind === 'unreachable')
  const invalidMessage = error?.kind === 'invalid' ? error.message : seriesError?.kind === 'invalid' ? seriesError.message : ''

  const handleRangeSelect = (range: RangePreset) => {
    if (range === 'custom') {
      const bounds = resolveTimeRange(draft)
      const next: SearchState = {
        ...draft,
        range: 'custom',
        from: draft.from || bounds.fromISO,
        to: draft.to || bounds.toISO,
      }
      setDraft(next)
      return
    }
    commitState({ ...draft, range, from: '', to: '' })
  }

  const toggleSource = (src: string, checked: boolean) => {
    const nextSources = checked ? [...draft.sources, src] : draft.sources.filter((s) => s !== src)
    setDraft({ ...draft, sources: nextSources })
  }

  const toggleNode = (node: string, checked: boolean) => {
    const nextNodes = checked ? [...draft.nodes, node] : draft.nodes.filter((n) => n !== node)
    setDraft({ ...draft, nodes: nextNodes })
  }

  return (
    <div class="space-y-3">
      {isDisabled && (
        <Note tone="warn">
          <span class="flex flex-wrap items-center justify-between gap-2">
            <span>The Lookup Archive is not enabled. Enable it to search lookups across both Nodes.</span>
            <a class="btn btn-primary btn-sm no-underline" href={hrefFor('system', 'archive')}>
              Open System → Lookup Archive
            </a>
          </span>
        </Note>
      )}

      <Card
        title="Filters"
        actions={
          <>
            <button type="button" class="btn btn-sm" onClick={() => setShowAdvanced((v) => !v)} aria-expanded={showAdvanced}>
              {showAdvanced ? 'Hide more filters' : `More filters${advancedCount ? ` (${advancedCount})` : ''}`}
            </button>
            <button type="button" class="btn btn-quiet btn-sm" onClick={() => commitState({ ...defaultSearchState, tab: committed.tab, seriesBy: committed.seriesBy }, true)}>
              Reset
            </button>
          </>
        }
      >
        <form
          class="space-y-3"
          onSubmit={(e) => {
            e.preventDefault()
            commitState(draft, true)
          }}
        >
          {/* Time range presets */}
          <div class="flex flex-wrap items-center gap-1.5" role="group" aria-label="Time range">
            {rangePresets.map((p) => (
              <button
                key={p.id}
                type="button"
                class={`btn btn-sm ${draft.range === p.id ? 'btn-primary' : ''}`}
                aria-pressed={draft.range === p.id}
                onClick={() => handleRangeSelect(p.id)}
              >
                {p.label}
              </button>
            ))}
          </div>

          {draft.range === 'custom' && (
            <div class="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <Field label="From (local time)">
                <input
                  type="datetime-local"
                  value={toDateTimeLocal(draft.from)}
                  onInput={(e) => setDraft({ ...draft, from: fromDateTimeLocal(e.currentTarget.value) })}
                />
              </Field>
              <Field label="To (local time)">
                <input
                  type="datetime-local"
                  value={toDateTimeLocal(draft.to)}
                  onInput={(e) => setDraft({ ...draft, to: fromDateTimeLocal(e.currentTarget.value) })}
                />
              </Field>
            </div>
          )}

          {/* Core filter row */}
          <div class="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-5">
            <Field label="Name">
              <Text
                value={draft.name}
                onChange={(name) => setDraft({ ...draft, name })}
                placeholder="example.com"
                class="font-mono"
              />
            </Field>
            <Field label="Name match">
              <Select
                label="Name match mode"
                value={draft.nameMatch}
                options={[...nameMatchOptions]}
                onChange={(v) => setDraft({ ...draft, nameMatch: v as NameMatch })}
              />
            </Field>
            <Field label="Client address or CIDR">
              <Text
                value={draft.client}
                onChange={(client) => setDraft({ ...draft, client, clientCIDR: client.includes('/') ? undefined : draft.clientCIDR })}
                placeholder="192.0.2.10 or 192.0.2.0/24"
                class="font-mono"
              />
            </Field>
            <Field label="Client hostname">
              <Text
                value={draft.clientName}
                onChange={(clientName) => setDraft({ ...draft, clientName })}
                placeholder="laptop.lan.example.com"
                class="font-mono"
              />
            </Field>
            <Field label="View">
              <Select label="View" value={draft.view} options={viewOptions} onChange={(view) => setDraft({ ...draft, view })} />
            </Field>
          </div>

          {/* Advanced filters */}
          {showAdvanced && (
            <div class="border-line space-y-3 border-t pt-3">
              <div>
                <span class="text-muted mb-1 block text-xs">Result</span>
                <div class="flex flex-wrap gap-x-4 gap-y-1">
                  {knownSources.map((src) => (
                    <Check
                      key={src}
                      label={resultLabel(src)}
                      value={draft.sources.includes(src)}
                      onChange={(checked) => toggleSource(src, checked)}
                    />
                  ))}
                </div>
              </div>

              <div class="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
                <Field label="Nodes" hint="Comma-separated Node names">
                  <ListInput value={draft.nodes} onChange={(nodes) => setDraft({ ...draft, nodes })} placeholder="node-01, node-02" label="Nodes" />
                  {knownNodes.length > 0 && (
                    <div class="mt-1 flex flex-wrap gap-x-3 gap-y-0.5">
                      {knownNodes.map((n) => (
                        <Check key={n} label={n} value={draft.nodes.includes(n)} onChange={(checked) => toggleNode(n, checked)} />
                      ))}
                    </div>
                  )}
                </Field>
                <Field label="Record types" hint="e.g. A, AAAA, HTTPS">
                  <ListInput
                    value={draft.types}
                    onChange={(types) => setDraft({ ...draft, types: types.map((t) => t.toUpperCase()) })}
                    placeholder="A, AAAA, TXT"
                    label="Record types"
                  />
                </Field>
                <Field label="Response codes" hint="e.g. NOERROR, NXDOMAIN">
                  <ListInput
                    value={draft.rcodes}
                    onChange={(rcodes) => setDraft({ ...draft, rcodes: rcodes.map((r) => r.toUpperCase()) })}
                    placeholder="NXDOMAIN, SERVFAIL"
                    label="Response codes"
                  />
                </Field>
                <Field label="Protection">
                  <Select
                    label="Protection"
                    value={draft.protection}
                    options={protectionOptions}
                    onChange={(protection) => setDraft({ ...draft, protection })}
                  />
                </Field>
                <Field label="Blocklist / Allowlist">
                  <Text value={draft.list} onChange={(list) => setDraft({ ...draft, list })} placeholder="list name" class="font-mono" />
                </Field>
                <Field label="Custom Rule">
                  <Text value={draft.rule} onChange={(rule) => setDraft({ ...draft, rule })} placeholder="||ads.example^" class="font-mono" />
                </Field>
                <Field label="Answer">
                  <Text value={draft.answer} onChange={(answer) => setDraft({ ...draft, answer })} placeholder="IP or record data" class="font-mono" />
                </Field>
                {dnssec && (
                  <>
                    <Field label="DNSSEC verdict">
                      <Select value={draft.verdict ?? ''} options={[['', 'Any verdict'], ...dnssecVerdicts]}
                        onChange={(verdict) => setDraft({ ...draft, verdict: (verdict || undefined) as DNSSECVerdict | undefined })} />
                    </Field>
                    <Field label="Extended DNS error" hint={draft.ede === undefined ? 'Enter an error code from 0 to 65535.' : edeLabel(draft.ede)}>
                      <Text type="number" min={0} max={65535} value={draft.ede?.toString() ?? ''}
                        onChange={(value) => setDraft({ ...draft, ede: parseEDE(value) })} />
                    </Field>
                  </>
                )}
                <Field label="Route">
                  <Text value={draft.route} onChange={(route) => setDraft({ ...draft, route })} placeholder="Resolver name" class="font-mono" />
                </Field>
              </div>
            </div>
          )}

          {invalidMessage && <Note tone="bad">{invalidMessage}</Note>}

          <div class="flex flex-wrap items-center gap-2">
            <button type="submit" class="btn btn-primary" disabled={loading}>
              {loading ? 'Searching…' : 'Search'}
            </button>
            {chips.length > 0 && (
              <div class="flex flex-wrap items-center gap-1.5" aria-label="Active filters">
                {chips.map((c) => (
                  <button
                    key={c.id}
                    type="button"
                    class="border-accent/40 bg-elevated hover:border-accent inline-flex min-h-7 cursor-pointer items-center gap-1.5 rounded-md border px-2 text-xs"
                    title={`Remove filter ${c.label}`}
                    onClick={() => commitState(c.remove(committed))}
                  >
                    <span class="[overflow-wrap:anywhere]">{c.label}</span>
                    <span aria-hidden="true" class="text-muted">✕</span>
                  </button>
                ))}
              </div>
            )}
          </div>
        </form>
      </Card>

      <AskPanel
        filter={() => invalidMessage || error?.kind === 'empty' ? undefined : activeFilterRef.current}
        archiveProblem={isDisabled ? 'disabled' : isUnreachable ? 'unreachable' : undefined}
      />

      {isUnreachable && (
        <Note tone="bad">
          <span class="flex flex-wrap items-center justify-between gap-2">
            <span>
              The Lookup Archive is unreachable. Your filters have been kept.
              {(error?.message || seriesError?.message) && ` (${error?.message || seriesError?.message})`}
            </span>
            <button type="button" class="btn btn-sm" onClick={() => setRunNonce((n) => n + 1)}>
              Retry
            </button>
          </span>
        </Note>
      )}

      {!isDisabled && !invalidMessage && error?.kind !== 'empty' && (
        <SeriesChart
          points={seriesPoints}
          loading={seriesLoading}
          error={seriesError}
          fromMs={windowBounds.fromMs}
          toMs={windowBounds.toMs}
          stepSeconds={windowBounds.stepSeconds}
          splitBy={committed.seriesBy}
          onChangeSplit={(seriesBy) => commitState({ ...committed, seriesBy })}
          onClickFilter={onClickFilter}
        />
      )}

      {!isDisabled && (
        <Card title="Results">
          <Tabs
            label="Archive views"
            class="mb-3"
            tabs={dnssec ? searchTabs : searchTabs.filter(([id]) => id !== 'top-bogus')}
            current={committed.tab}
            onSelect={(tab) => commitState({ ...committed, tab })}
          />

          {committed.tab === 'top-bogus' && (
            <p class="text-muted mb-2 text-xs">Showing the most frequent names with a bogus DNSSEC verdict that match your other filters.</p>
          )}

          {committed.tab === 'top-blocked' && (
            <p class="text-muted mb-2 text-xs">Showing the most frequent blocked names matching your other filters.</p>
          )}

          {committed.tab === 'top-clients' && (
            <div class="mb-3 flex flex-wrap items-center gap-2">
              <span class="text-muted text-xs">Group by:</span>
              {clientsByOptions.map(([id, label]) => (
                <button
                  key={id}
                  type="button"
                  class={`btn btn-sm ${committed.clientsBy === id ? 'btn-primary' : ''}`}
                  aria-pressed={committed.clientsBy === id}
                  onClick={() => commitState({ ...committed, clientsBy: id })}
                >
                  {label}
                </button>
              ))}
            </div>
          )}

          {committed.tab === 'decided' && (
            <div class="mb-3 flex flex-wrap items-center gap-2">
              <span class="text-muted text-xs">Group by:</span>
              {decidedOptions.map(([id, label]) => (
                <button
                  key={id}
                  type="button"
                  class={`btn btn-sm ${committed.decidedBy === id ? 'btn-primary' : ''}`}
                  aria-pressed={committed.decidedBy === id}
                  onClick={() => commitState({ ...committed, decidedBy: id })}
                >
                  {label}
                </button>
              ))}
            </div>
          )}

          {committed.tab === 'new' && (
            <div class="mb-3 space-y-2">
              <p class="text-muted text-xs">
                Keys seen in the selected range at or after the chosen time, and never before it within the retention window.
              </p>
              <div class="flex flex-wrap items-end gap-2.5">
                <div class="w-44">
                  <Field label="Group by">
                    <Select
                      label="New grouping"
                      value={committed.newBy}
                      options={newByOptions}
                      onChange={(v) => commitState({ ...committed, newBy: v as NewBy })}
                    />
                  </Field>
                </div>
                <div class="w-40">
                  <Field label="First seen since">
                    <Select
                      label="First seen since"
                      value={committed.newSince}
                      options={newSincePresets.map((p): [string, string] => [p.id, p.label])}
                      onChange={(v) => {
                        const newSince = v as NewSincePreset
                        if (newSince === 'custom') {
                          const fallback = committed.newSinceAt || new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString()
                          commitState({ ...committed, newSince, newSinceAt: fallback })
                        } else {
                          commitState({ ...committed, newSince, newSinceAt: '' })
                        }
                      }}
                    />
                  </Field>
                </div>
                {committed.newSince === 'custom' && (
                  <div class="w-56">
                    <Field label="Since (local time)">
                      <input
                        type="datetime-local"
                        value={toDateTimeLocal(committed.newSinceAt)}
                        onInput={(e) => {
                          const iso = fromDateTimeLocal(e.currentTarget.value)
                          if (iso) commitState({ ...committed, newSinceAt: iso })
                        }}
                      />
                    </Field>
                  </div>
                )}
              </div>
            </div>
          )}

          {error && error.kind === 'other' && <Note tone="bad">{error.message}</Note>}

          {loading ? (
            <Loading />
          ) : error?.kind === 'empty' ? (
            <Empty>{error.message}</Empty>
          ) : isUnreachable || invalidMessage ? null : committed.tab === 'lookups' ? (
            <LookupsTable
              rows={rows}
              dnssec={dnssec}
              next={nextCursor}
              loadingMore={loadingMore}
              onLoadMore={() => void loadMore()}
              protections={protections}
              onClickFilter={onClickFilter}
            />
          ) : committed.tab === 'top-names' ? (
            <GroupedTable
              rows={groups}
              keyLabel="Name"
              clickField="name"
              showLast
              protections={protections}
              onClickFilter={onClickFilter}
              emptyText="Nothing matched the current filters."
            />
          ) : committed.tab === 'top-domains' ? (
            <GroupedTable
              rows={groups}
              keyLabel="Registered domain"
              clickField="registered_domain"
              showLast
              protections={protections}
              onClickFilter={onClickFilter}
              emptyText="Nothing matched the current filters."
            />
          ) : committed.tab === 'top-clients' ? (
            <GroupedTable
              rows={groups}
              keyLabel={committed.clientsBy === 'client_name' ? 'Client hostname' : 'Client'}
              clickField={committed.clientsBy === 'client_name' ? 'client_name' : 'client'}
              showLast
              protections={protections}
              onClickFilter={onClickFilter}
              emptyText="Nothing matched the current filters."
            />
          ) : committed.tab === 'top-bogus' ? (
            <GroupedTable
              rows={groups}
              keyLabel="Domain"
              clickField="name"
              showLast
              protections={protections}
              onClickFilter={onClickFilter}
              emptyText="No DNSSEC validation failures matched the current filters."
            />
          ) : committed.tab === 'top-blocked' ? (
            <GroupedTable
              rows={groups}
              keyLabel="Blocked name"
              clickField="name"
              showLast
              protections={protections}
              onClickFilter={onClickFilter}
              emptyText="No blocked lookups matched the current filters."
            />
          ) : committed.tab === 'decided' ? (
            <GroupedTable
              rows={groups}
              keyLabel={committed.decidedBy === 'list' ? 'Blocklist / Allowlist' : committed.decidedBy === 'rule' ? 'Custom Rule' : 'Protection'}
              clickField={committed.decidedBy}
              showLast
              protections={protections}
              onClickFilter={onClickFilter}
              emptyText="Nothing matched the current filters."
            />
          ) : (
            <GroupedTable
              rows={groups}
              keyLabel={committed.newBy === 'name' ? 'New name' : committed.newBy === 'registered_domain' ? 'New registered domain' : committed.newBy === 'client_name' ? 'New client hostname' : 'New client'}
              clickField={committed.newBy}
              showLast={false}
              protections={protections}
              onClickFilter={onClickFilter}
              emptyText="No newly seen items matched in this window."
            />
          )}
        </Card>
      )}
    </div>
  )
}
