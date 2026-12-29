import { useState } from 'preact/hooks'
import { separationFaults } from '../logic/diagnose'
import type { Fault, Server } from '../logic/types'
import { State, type Tone } from '../ui'

export interface TestResult {
  name: string; ok: boolean; handshake_ms: number; total_ms: number
  routes?: { tested: number; admitted: number; best_ms: number }
  fault?: Pick<Fault, 'code' | 'detail'>
}
export type Tests = Record<string, TestResult | { error: string } | 'running'>

const tones: Record<string, Tone> = { exit: 'ok', connecting: 'busy', verifying: 'busy', testing: 'busy', draining: 'idle', failed: 'bad', idle: 'idle' }
const faults: Record<string, string> = {
  key: 'the key cannot be used', config: 'settings rejected', no_reply: 'no handshake', slow_routes: 'routes too slow',
  few_operators: 'no route allowed', no_routes: 'no route passed', stalled: 'stopped passing traffic', routes_lost: 'routes stopped working',
  backup_only: 'serving from backup route only',
}
const faultText = (f: Pick<Fault, 'code' | 'detail'>) => separationFaults[f.code] ?? faults[f.code] ?? f.detail

function why(s: Server, tests: Tests): string {
  if (['exit', 'connecting', 'verifying', 'draining'].includes(s.state)) return 'In use: a second tunnel with the same key would break this one.'
  if (tests[s.name] === 'running' || s.state === 'testing') return 'This server is being tested.'
  return Object.values(tests).includes('running') ? 'Another test is running.' : ''
}

function Row({ s, tests, onTest }: { s: Server; tests: Tests; onTest: (name: string) => void }) {
  const [explain, setExplain] = useState(false)
  const t = tests[s.name]
  const blocked = why(s, tests)
  const detail =
    t === 'running' ? <span class="text-warn">Testing…</span>
    : t && 'error' in t ? <span class="text-bad">{t.error}</span>
    : t ? (
      <span class={t.ok ? 'text-ok' : 'text-bad'}>
        Test {t.ok ? 'passed' : 'failed'}:{' '}
        {t.fault ? faultText(t.fault) : `handshake ${Math.round(t.handshake_ms)} ms${t.routes ? `, ${t.routes.admitted} of ${t.routes.tested} routes` : ''}`}
      </span>
    ) : s.state === 'failed' && s.fault ? <span class="text-muted">{faultText(s.fault)}</span> : null
  return (
    <li class={`border-line/60 border-b py-0.5 pr-1 pl-3 ${s.state === 'exit' ? 'bg-ok/10' : 'hover:bg-elevated'}`}>
      <div class="flex min-h-7 items-center gap-1.5">
        <span class={`min-w-0 flex-1 truncate font-mono text-[12.5px] ${s.state === 'exit' ? 'text-ok' : ''}`} title={`${s.name} · ${s.endpoint}${s.owned ? ' · Mullvad-owned' : ''}`}>
          {s.name}
        </span>
        <State tone={tones[s.state] ?? 'idle'}>{s.state}</State>
        <button
          type="button"
          class={`btn btn-sm btn-quiet touch w-11 rail:w-9 px-0! ${blocked ? 'cursor-help! opacity-45' : ''}`}
          aria-label={`Test ${s.name}`}
          aria-disabled={!!blocked}
          title={blocked || `Open a temporary tunnel to ${s.name}`}
          onClick={() => (blocked ? setExplain(!explain) : onTest(s.name))}
        >
          test
        </button>
      </div>
      <div role="status" class="text-xs empty:hidden">
        {explain && blocked && <p class="text-muted pb-1">{blocked}</p>}
        {detail && <p class="pb-1">{detail}</p>}
      </div>
    </li>
  )
}

const IDLE_SHOWN = 12

export function Servers(p: { servers: Server[]; tests: Tests; onTest: (name: string) => void; error: string }) {
  const [typed, setQuery] = useState('')
  // What the user clicked, kept across polls. A search has its own.
  const [overrides, setOverrides] = useState<Record<string, boolean>>({})
  const [full, setFull] = useState<Set<string>>(new Set())
  const [showIdle, setShowIdle] = useState(false)
  const grouped = p.servers.length > 12
  const query = grouped ? typed.trim().toLowerCase() : ''
  const notable = (s: Server) => s.state !== 'idle' || !!p.tests[s.name]
  const found = query ? p.servers.filter((s) => [s.name, s.city_name, s.city, s.country, s.operator, s.state].some((x) => x?.toLowerCase().includes(query))) : p.servers
  const groups = new Map<string, Server[]>()
  for (const s of found) {
    const key = grouped ? s.city_name || (s.mullvad ? s.city : 'Own profiles') : ''
    groups.set(key, [...(groups.get(key) ?? []), s])
  }
  // Cities with something going on come first.
  const ordered = [...groups].sort((a, b) => Number(b[1].some(notable)) - Number(a[1].some(notable)))
  // With many servers, the cities where nothing happens share one row.
  const busy = ordered.filter(([, list]) => list.some(notable))
  const idle = ordered.slice(busy.length)
  const rolled = !query && p.servers.length > 24 && idle.length > 5
  const quiet = !busy.length
  const keyOf = (city: string) => (query ? `search:${city}` : city)
  const isOpen = (city: string, list: Server[], i: number) =>
    overrides[keyOf(city)] ?? (!!query || p.servers.length <= 24 || list.some(notable) || (quiet && !rolled && i === 0))
  const allOpen = (!rolled || showIdle) && ordered.every(([city, list], i) => isOpen(city, list, i))
  const group = ([city, list]: [string, Server[]], i: number) => {
    const open = !city || isOpen(city, list, i)
    let idle = 0
    const shown = city && !query && list.length > 15 && !full.has(city) ? list.filter((s) => notable(s) || ++idle <= IDLE_SHOWN) : list
    return (
      <div key={city}>
        {city && (
          <button type="button" class="bg-surface border-line touch text-muted hover:text-fg sticky top-0 z-1 flex min-h-8 w-full cursor-pointer items-center gap-2 border-b px-3.5 text-[13px] font-semibold" aria-expanded={open} onClick={() => setOverrides((o) => ({ ...o, [keyOf(city)]: !open }))}>
            <span aria-hidden="true" class="w-2.5">
              {open ? '▾' : '▸'}
            </span>
            {city}
            <span class="ml-auto font-mono font-normal">{list.length}</span>
          </button>
        )}
        {open && (
          <ul>
            {shown.map((s) => (
              <Row key={s.name} s={s} tests={p.tests} onTest={p.onTest} />
            ))}
          </ul>
        )}
        {open && shown.length < list.length && (
          <button type="button" class="btn btn-sm btn-quiet touch w-full" onClick={() => setFull((f) => new Set([...f, city]))}>
            Show all {list.length} in {city}
          </button>
        )}
      </div>
    )
  }
  return (
    <section class="pane area-servers" aria-label="Servers" id="panel-servers">
      <header class="pane-head">
        <h2>Servers</h2>
        <span class={p.servers.length ? 'text-muted' : 'text-bad'}>{p.servers.length} match</span>
      </header>
      {grouped && (
        <div class="border-line flex flex-none items-center gap-1.5 border-b px-2.5 py-1.5">
          <input type="search" value={typed} placeholder="Filter servers or cities…" aria-label="Filter servers" autocomplete="off" spellcheck={false} class="rail:min-h-7! text-[13px]" onInput={(e) => setQuery(e.currentTarget.value)} />
          {!query && (
            <button type="button" class="btn btn-sm btn-quiet touch" onClick={() => (setShowIdle(!allOpen), setOverrides(Object.fromEntries(ordered.map(([city]) => [city, !allOpen]))))}>
              {allOpen ? 'Collapse' : 'Expand'}
            </button>
          )}
        </div>
      )}
      <div class="min-h-0 flex-1 overflow-auto">
        {p.error && <p class="text-bad p-3.5">{p.error}</p>}
        {!p.servers.length && !p.error && <p class="text-muted p-3.5">No server passes the filters in Settings.</p>}
        {!!p.servers.length && !found.length && <p class="text-muted p-3.5">No server matches the filter.</p>}
        {(rolled ? busy : ordered).map(group)}
        {rolled && (
          <>
            <button type="button" class="border-line touch text-muted hover:text-fg min-h-9 w-full cursor-pointer border-b px-3.5 text-left text-[13px]" aria-expanded={showIdle} onClick={() => setShowIdle(!showIdle)}>
              {idle.length} {busy.length ? 'other cities' : 'cities'}, all idle · {showIdle ? 'Hide' : 'Show'}
            </button>
            {showIdle && idle.map((g, i) => group(g, busy.length + i))}
          </>
        )}
      </div>
    </section>
  )
}
