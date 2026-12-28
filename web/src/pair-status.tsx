import type { NodeSelection } from './api'
import { roleName, summaryAge, type NodeSummary, type Peer } from './logic/pair'
import { usePair } from './pair'
import { Note, State, useNow } from './ui'

export function NodeSwitcher({ both, onBoth, onSingle }: { both?: boolean; onBoth?: () => void; onSingle?: () => void } = {}) {
  const { pair, paired, node, selectNode } = usePair()
  if (!paired || !pair) return null
  const label = (name: string, location: string, role: string) => `${name} (${location}, ${role})`
  const value = both ? 'both' : node
  return (
    <label class="mb-3 flex flex-wrap items-center gap-x-3 gap-y-1">
      <span class="text-muted">Node</span>
      <span class="min-w-0 max-w-full">
        <select
          value={value}
          onChange={(e) => {
            const next = e.currentTarget.value
            if (next === 'both') onBoth?.()
            else if (selectNode(next as NodeSelection)) onSingle?.()
            else e.currentTarget.value = value
          }}
        >
          <option value="this">{label(pair.self.node, 'This Node', roleName(pair.self.role))}</option>
          <option value="peer">{pair.peer ? label(pair.peer.node, 'Peer', roleName(pair.peer.role)) : 'Peer (unreachable)'}</option>
          {onBoth && <option value="both">Both Nodes</option>}
        </select>
      </span>
    </label>
  )
}

export function PeerAge({ peer }: { peer: Peer }) {
  const now = useNow()
  return <>Last known values · {summaryAge(peer.last_seen, now)}.</>
}

export function SummaryEgress({ summary }: { summary: NodeSummary }) {
  const direct = summary.egress_healthy && summary.active_tunnels.includes('direct')
  return <State tone={!summary.egress_healthy ? 'bad' : direct ? 'busy' : 'ok'}>{!summary.egress_healthy ? 'Egress down' : direct ? 'Direct egress' : 'Egress up'}</State>
}

export function SummaryDetails({ summary: s }: { summary: NodeSummary }) {
  return (
    <>
      <span class="flex flex-wrap items-center gap-x-3 gap-y-1">
        <SummaryEgress summary={s} />
        <span>{Math.round(s.lookups_per_minute * 10) / 10} lookups/min</span>
      </span>
      <span class="text-muted block [overflow-wrap:anywhere]">
        {s.admitted_routes} Routes · {s.listeners_running}/{s.listeners_total} listeners running · {Math.round(s.cache_hit_share * 100)}% cache hits
        {s.active_tunnels.length > 0 && ` · ${s.active_tunnels.join(', ')}`}
      </span>
      <span class="text-muted block">Blocking {s.blocking_enabled ? (s.blocking_paused ? 'paused' : 'on') : 'off'} · {s.failed_lists} lists failed · {s.failed_protections} Protections failed</span>
      {s.config_error && <span class="text-bad block [overflow-wrap:anywhere]">Settings not applied. {s.config_error}</span>}
    </>
  )
}

export function PeerUnavailable() {
  const { pair, peerUnavailable } = usePair()
  if (!peerUnavailable) return null
  const peer = pair?.peer
  return (
    <section class="mb-3" aria-label="Peer status">
      <Note tone="warn">Peer is unreachable. Actions on the Peer are disabled. {peer ? <PeerAge peer={peer} /> : 'No status has been received yet.'}</Note>
      {peer && <div class="space-y-1"><SummaryDetails summary={peer.summary} /></div>}
    </section>
  )
}

export function SharedReadOnly() {
  const { pair, sharedReadOnly } = usePair()
  return sharedReadOnly && <Note tone="warn">Shared settings are read-only. {pair?.shared_settings.reason}</Note>
}
