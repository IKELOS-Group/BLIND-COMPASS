import { useEffect, useState } from 'preact/hooks'
import { call, describe, type Config, type Protections, type QueryEvent } from '../api'
import { DnssecDetail, DnssecVerdict } from '../dnssec'
import { protectionName } from '../logic/blocking'
import { dnssecStatus, dnssecTooltip } from '../logic/dnssec'
import { matchesQueryFilter, parseQueriesHash } from '../logic/queries'
import { usePair } from '../pair'
import { NodeSwitcher, PeerUnavailable, SharedReadOnly } from '../pair-status'
import { Card, Empty, ErrorNote, Note, Select, Table, Text, useAction, useFeed } from '../ui'

type Lookup = QueryEvent & { node?: string }
type QueryMode = 'this' | 'peer' | 'both'

function useArchiveEnabled(paired: boolean) {
  const config = useFeed<{ config: Config }>('/config', 5000, 'this', paired)
  return paired && config.data?.config.archive?.enabled === true
}

export function Queries() {
  const { paired, node, selectNode } = usePair()
  const archiveEnabled = useArchiveEnabled(paired)
  const [archiveSelected, setArchiveSelected] = useState(false)
  useEffect(() => { if (!archiveEnabled) setArchiveSelected(false) }, [archiveEnabled])
  useEffect(() => {
    const syncNode = () => {
      if (!paired || location.hash.split('?', 1)[0] !== '#/queries') return
      const target = parseQueriesHash(location.hash).node
      if (target) {
        setArchiveSelected(false)
        if (target !== node) selectNode(target)
      }
    }
    syncNode()
    addEventListener('hashchange', syncNode)
    return () => removeEventListener('hashchange', syncNode)
  }, [paired, node, selectNode])
  const both = archiveSelected && archiveEnabled
  const mode = both ? 'both' : node
  return (
    <>
      <NodeSwitcher both={both} onBoth={archiveEnabled ? () => setArchiveSelected(true) : undefined} onSingle={() => setArchiveSelected(false)} />
      {mode === 'peer' && <PeerUnavailable />}
      <QueryFeed key={mode} mode={mode} />
    </>
  )
}

function QueryFeed({ mode }: { mode: QueryMode }) {
  const { peerUnavailable, sharedReadOnly } = usePair()
  const [events, setEvents] = useState<Lookup[]>([])
  const [live, setLive] = useState(true)
  const [connected, setConnected] = useState(false)
  const [error, setError] = useState('')
  const [filter, setFilter] = useState(() => parseQueriesHash(location.hash).q)
  const [source, setSource] = useState(() => parseQueriesHash(location.hash).source)
  const [message, setMessage] = useState('')
  const a = useAction()
  const protections = useFeed<Protections>('/protections', 60000).data?.protections
  const offline = mode === 'peer' && peerUnavailable

  useEffect(() => {
    const onHash = () => {
      if (location.hash.split('?', 1)[0] !== '#/queries') return
      const next = parseQueriesHash(location.hash)
      setFilter(next.q)
      setSource(next.source)
    }
    addEventListener('hashchange', onHash)
    return () => removeEventListener('hashchange', onHash)
  }, [])

  useEffect(() => {
    if (!live || offline) return
    const controller = new AbortController()
    if (mode !== 'this') {
      let pending = false
      const load = async (background: boolean) => {
        if (pending) return
        pending = true
        const options = { background, signal: controller.signal }
        try {
          const rows = mode === 'both'
            ? (await call<{ rows: Lookup[] }>('POST', '/archive/search', { ...options, body: { filter: {}, limit: 200 } })).rows
            : await call<Lookup[]>('GET', '/queries?limit=200', { ...options, node: 'peer' })
          if (controller.signal.aborted) return
          setEvents(rows ?? [])
          setError('')
          setConnected(true)
        } catch (e) {
          if (controller.signal.aborted) return
          setConnected(false)
          setError(describe(e))
        } finally {
          pending = false
        }
      }
      void load(false)
      const timer = setInterval(() => void load(true), 5000)
      return () => { controller.abort(); clearInterval(timer) }
    }
    const merge = (more: QueryEvent[]) =>
      setEvents((old) => [...new Map([...more, ...old].map((e) => [e.id, e])).values()].sort((x, y) => y.id - x.id).slice(0, 500))
    void call<QueryEvent[]>('GET', '/queries?limit=200', { signal: controller.signal }).then((rows) => {
      if (!controller.signal.aborted) merge(rows)
    }, () => {})
    const es = new EventSource('/api/v1/queries/stream')
    es.onopen = () => setConnected(true)
    es.onerror = () => setConnected(false)
    es.onmessage = (m) => merge([JSON.parse(m.data)])
    return () => { controller.abort(); es.close(); setConnected(false) }
  }, [live, mode, offline])

  const shown = events.filter((e) => matchesQueryFilter(e, filter, source)).slice(0, 200)
  const act = (action: 'allow' | 'block', domain: string) =>
    void a.run(async () => {
      await call('POST', `/rules/${action}`, { body: { domain } })
      setMessage(`${domain} is now ${action === 'allow' ? 'allowed' : 'blocked'}.`)
      dispatchEvent(new Event('config-changed'))
    })

  return (
    <Card
      title={mode === 'both' ? 'Queries from Both Nodes' : 'Live queries'}
      actions={
        <>
          <span role="status" class={connected && !offline ? 'text-ok' : 'text-muted'}>
            {offline ? 'Peer unreachable' : !live ? 'stopped' : connected ? (mode === 'this' ? '● live' : 'refreshing') : error ? 'waiting to retry' : 'connecting…'}
          </span>
          <button class="btn" disabled={offline} onClick={() => setLive(!live)}>{live ? 'Stop' : 'Resume'}</button>
        </>
      }
    >
      {mode === 'this' && <p class="text-muted mb-2">The query log lives in memory only and is lost on restart, unless you turn on persistence under System.</p>}
      {mode === 'peer' && <p class="text-muted mb-2">The Peer’s query view refreshes every few seconds.</p>}
      {mode === 'both' && <p class="text-muted mb-2">Lookups from the Lookup Archive refresh every 5 seconds and are a few seconds behind.</p>}
      <SharedReadOnly />
      <div class="mb-2 flex flex-wrap gap-2">
        <div class="max-w-64"><Text value={filter} onChange={setFilter} placeholder="Filter name, client, hostname, view" aria-label="Filter queries" /></div>
        <div class="w-40">
          <Select label="Result" value={source} onChange={setSource} options={[['', 'all results'], 'upstream', 'cache', 'stale', 'blocked', 'rewrite', 'authoritative', 'refused', 'failed']} />
        </div>
      </div>
      <ErrorNote error={a.error || error} />
      {message && <Note tone="ok">{message}</Note>}
      {shown.length === 0 ? (
        <Empty>{events.length ? 'Nothing matches the filter.' : 'No queries yet.'}</Empty>
      ) : (
        <div class="max-h-[calc(100dvh-20rem)] min-h-64 overflow-auto">
          <Table class="queries" head={['Time', 'Client', 'Name', 'Type', 'Result', 'ms', '', ...(mode === 'both' ? ['Node'] : [])]}>
            {shown.map((e) => (
              <tr key={mode === 'both' ? `${e.node}/${e.time}/${e.id}` : e.id}>
                <td class="whitespace-nowrap">{new Date(e.time).toLocaleTimeString()}</td>
                <td>
                  {e.client_name ? (
                    <>
                      <span class="font-mono [overflow-wrap:anywhere]">{e.client_name}</span>
                      <span class="text-muted block font-mono text-xs">{e.client} · {e.view}</span>
                    </>
                  ) : (
                    <>{e.client} <span class="text-muted">{e.view}</span></>
                  )}
                </td>
                <td class="font-mono [overflow-wrap:anywhere]">{e.name}</td>
                <td>{e.type}</td>
                <td class={e.source === 'blocked' || e.source === 'failed' ? 'text-bad' : ''} title={[e.rule ?? e.error, dnssecTooltip(e)].filter(Boolean).join('\n') || undefined}>
                  {e.source}
                  {e.rcode !== 'NOERROR' && ` ${e.rcode}`}
                  {e.source === 'blocked' && e.protection && ` · ${protectionName(protections, e.protection)}`}
                  {dnssecStatus(e) && (
                    <details>
                      <summary class="touch cursor-pointer"><DnssecVerdict outcome={e} /></summary>
                      <DnssecDetail outcome={e} />
                    </details>
                  )}
                </td>
                <td>{e.ms.toFixed(1)}</td>
                <td>
                  {e.source === 'blocked' ? (
                    <button class="btn btn-sm" disabled={sharedReadOnly || offline} aria-label={`Allow ${e.name} for everyone`} title="Adds a custom rule; remove it under Blocking" onClick={() => act('allow', e.name)}>Allow</button>
                  ) : (
                    e.source !== 'authoritative' && <button class="btn btn-sm" disabled={sharedReadOnly || offline} aria-label={`Block ${e.name} for everyone`} title="Adds a custom rule; remove it under Blocking" onClick={() => act('block', e.name)}>Block</button>
                  )}
                </td>
                {mode === 'both' && <td class="[overflow-wrap:anywhere]">{e.node}</td>}
              </tr>
            ))}
          </Table>
        </div>
      )}
    </Card>
  )
}
