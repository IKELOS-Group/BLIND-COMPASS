import { useEffect, useRef, useState } from 'preact/hooks'
import { backupDisjointExits, backupOnlyExits, routeKey, routeState, sortRoutes, type RouteFilter } from '../logic/routes'
import type { Route } from '../logic/types'
import { State, Table, when } from '../ui'

export interface History { tunnel_id: string; relay: string; resolver: string; points: { at: string; ms: number; queries: number; failures: number }[] }
export { routeKey } from '../logic/routes'

function useWidth() {
  const ref = useRef<HTMLDivElement>(null)
  const [width, setWidth] = useState(0)
  useEffect(() => {
    const o = new ResizeObserver(([e]) => setWidth(Math.floor(e.contentRect.width)))
    o.observe(ref.current!)
    return () => o.disconnect()
  }, [])
  return { ref, width }
}

// The monospace face is about this wide per character at 12.5px.
const CHAR = 7.5
const fit = (s: string, px: number) => {
  const n = Math.floor(px / CHAR)
  return s.length > n ? s.slice(0, Math.max(1, n - 1)) + '…' : s
}

/**
 * The ways lookups can go. Drawn at one unit per pixel so text stays readable at
 * any width; narrow panes put the resolver under its relay. The caller provides
 * the text equivalent. Without `onSelect` it only shows; `tunnels` adds each
 * exit's handshake time under its name.
 */
export function PathMap(p: MapProps & { class?: string }) {
  const box = useWidth()
  return (
    <div ref={box.ref} class={`overflow-x-hidden ${p.class ?? ''}`}>
      {box.width > 0 && <Drawing {...p} width={box.width} />}
    </div>
  )
}

interface MapProps { routes: Route[]; selected?: string; onSelect?: (k: string) => void; tunnels?: { id: string; rtt_ms: number }[] }

function Drawing({ routes: given, width, selected, onSelect, tunnels: timed }: MapProps & { width: number }) {
  const routes = sortRoutes(given)
  const narrow = width < 520
  const rowH = narrow ? 42 : 32
  const height = routes.length * rowH + 20
  const y = (i: number) => 10 + rowH / 2 + i * rowH
  const tunnels = [...new globalThis.Map(routes.map((r) => [r.tunnel_id, r.tunnel_name]))]
  const tunnelY = (id: string) => {
    const mine = routes.map((r, i) => (r.tunnel_id === id ? y(i) : 0)).filter(Boolean)
    return (mine[0] + mine[mine.length - 1]) / 2
  }
  const exitX = narrow ? 14 : Math.min(150, Math.max(122, Math.floor(width * 0.2)))
  const relayX = narrow ? 52 : Math.max(exitX + 76, Math.floor(width * 0.33))
  const resolverX = narrow ? relayX : relayX + (width - 70 - relayX) * 0.5
  const msX = width - 14
  return (
    <svg width={width} height={height} viewBox={`0 0 ${width} ${height}`} class="block font-mono text-[12.5px]" role="img" aria-label="Paths from the exit through a relay to a resolver. The same routes are listed as text.">
      {routes.map((r, i) => {
        const k = routeKey(r)
        const bad = r.state !== 'active'
        const on = k === selected
        const from = tunnelY(r.tunnel_id)
        const mid = (exitX + relayX) / 2
        const name = r.relay || r.resolver
        const relayEnd = relayX + 20 + fit(name, resolverX - relayX - 48).length * CHAR
        const resolverEnd = Math.min(msX - 74, resolverX + 20 + fit(r.resolver, msX - resolverX - 76).length * CHAR)
        const paint = bad ? 'fill-bad' : 'fill-fg'
        const line = `M${exitX + 8} ${from}C${mid} ${from} ${mid} ${y(i)} ${relayX - 6} ${y(i)}`
        const rest =
          !narrow && r.relay ? `M${relayEnd} ${y(i)}H${resolverX - 10}M${resolverEnd} ${y(i)}H${msX - 74}` : !narrow ? `M${relayEnd} ${y(i)}H${msX - 74}` : ''
        return (
          <g class={onSelect ? 'cursor-pointer' : ''} onClick={onSelect && (() => onSelect(k))}>
            <rect x={relayX - 8} y={y(i) - rowH / 2} width={Math.max(0, width - relayX + 8)} height={rowH} class={on ? 'fill-accent/8' : 'fill-transparent'} />
            <path d={line + rest} fill="none" class={`${bad ? 'stroke-bad' : 'stroke-accent'} ${on ? '' : onSelect ? 'opacity-45' : 'opacity-60'}`} stroke-width={on ? 2.2 : 1.3} stroke-dasharray={bad ? '4 4' : undefined} />
            <circle cx={relayX} cy={y(i)} r="3.5" class={bad ? 'fill-bad' : 'fill-accent'} />
            {narrow ? (
              <>
                <text x={relayX + 10} y={y(i) - 3} class={paint}>{fit(name, msX - relayX - 76)}</text>
                <text x={relayX + 10} y={y(i) + 14} class={bad ? 'fill-bad' : 'fill-muted'}>{r.relay ? '→ ' + fit(r.resolver, msX - relayX - 90) : ''}</text>
              </>
            ) : (
              <>
                <text x={relayX + 10} y={y(i) + 4} class={paint}>{fit(name, resolverX - relayX - 48)}</text>
                {r.relay && (
                  <>
                    <circle cx={resolverX} cy={y(i)} r="3.5" class={bad ? 'fill-bad' : 'fill-accent'} />
                    <text x={resolverX + 10} y={y(i) + 4} class={paint}>{fit(r.resolver, msX - resolverX - 76)}</text>
                  </>
                )}
              </>
            )}
            <text x={msX} y={y(i) + 4} text-anchor="end" class={paint}>
              {bad ? '✕ ' : ''}
              {Math.round(r.ewma_ms)} ms
            </text>
          </g>
        )
      })}
      {tunnels.map(([id, name]) => (
        <g>
          <circle cx={exitX} cy={tunnelY(id)} r="6" class="fill-accent" />
          {!narrow && (
            <text x={exitX - 12} y={tunnelY(id) + (timed?.some((t) => t.id === id) ? -2 : 4)} text-anchor="end" class="fill-fg">
              {fit(name, exitX - 16)}
            </text>
          )}
          {!narrow && timed?.filter((t) => t.id === id).map((t) => (
            <text x={exitX - 12} y={tunnelY(id) + 13} text-anchor="end" class="fill-muted">{Math.round(t.rtt_ms)} ms</text>
          ))}
          <title>{name}</title>
        </g>
      ))}
    </svg>
  )
}

export function Paths(p: { routes: Route[]; empty: string; selected: string; onSelect: (k: string) => void }) {
  const r = p.routes.find((x) => routeKey(x) === p.selected)
  return (
    <div class="paths-box border-line flex-none border-b">
      <header class="pane-head">
        <h2>Paths</h2>
        {r && (
          <span class="text-muted min-w-0 font-mono text-[13px]">
            {[r.tunnel_name, r.relay, r.resolver].filter(Boolean).join(' → ')}:{' '}
            <span class={r.state === 'active' ? '' : 'text-bad'}>
              {r.state === 'active' ? `${r.backup ? 'Backup, ' : ''}${Math.round(r.ewma_ms)} ms, ${+r.loss_percent.toFixed(1)}% loss` : `${r.state}${r.reason ? ', ' + r.reason : ''}`}
            </span>
          </span>
        )}
      </header>
      {p.routes.length ? (
        <PathMap class="paths-map" routes={p.routes} selected={p.selected} onSelect={p.onSelect} />
      ) : (
        <p class="text-muted p-3.5">{p.empty}</p>
      )}
    </div>
  )
}

/** Ten minutes of latency; a gap is a step without lookups, a tick a failure. The `h0` draws a lone step as a dot. */
function Spark({ h, bad }: { h?: History; bad: boolean }) {
  const points = h?.points ?? []
  if (!points.length) return <span class="text-muted">–</span>
  const W = 92
  const H = 20
  const end = Date.parse(points[points.length - 1].at)
  const x = (at: string) => W - 2 - ((end - Date.parse(at)) / 600_000) * (W - 4)
  const top = Math.max(...points.map((p) => p.ms), 1) * 1.15
  let d = ''
  let previous = 0
  for (const p of points) {
    if (!p.ms) continue
    const at = Date.parse(p.at)
    d += `${previous && at - previous <= 31_000 ? 'L' : 'M'}${x(p.at).toFixed(1)} ${(H - 2 - (p.ms / top) * (H - 4)).toFixed(1)}h0`
    previous = at
  }
  const ok = points.filter((p) => p.ms)
  const mean = ok.length ? Math.round(ok.reduce((a, p) => a + p.ms, 0) / ok.length) : 0
  const failures = points.reduce((a, p) => a + p.failures, 0)
  const text = `${mean ? `mean ${mean} ms` : 'no successful lookups'}${failures ? `, ${failures} failed` : ''}`
  return (
    <svg width={W} height={H} viewBox={`0 0 ${W} ${H}`} role="img" aria-label={text} class="block max-w-full">
      <title>{text}</title>
      <path d={d} fill="none" class={bad ? 'stroke-bad' : 'stroke-accent'} stroke-width="1.6" stroke-linecap="round" />
      {points.filter((p) => p.failures).map((p) => (
        <path d={`M${x(p.at).toFixed(1)} ${H}v-5`} class="stroke-bad" stroke-width="1.5" />
      ))}
    </svg>
  )
}

export function Routes(p: {
  routes: Route[]; keyStates: Route[]; visible: Route[]; activeCount: number; chosen: RouteFilter; effectiveFilter: RouteFilter; onFilter: (filter: RouteFilter) => void
  empty: string; history: History[]; selected: string; onSelect: (k: string) => void; tunnels: number; error: string
  backupDisjoint?: Record<string, boolean>; stranded?: Record<string, { backup_only?: boolean }>
}) {
  const { chosen, effectiveFilter, visible } = p
  const disjointOnBackup = backupDisjointExits(p.routes, p.backupDisjoint)
  const backupOnly = backupOnlyExits(p.routes, p.stranded)
  const filters: [RouteFilter, string, number][] = [
    ['active', 'Active', p.activeCount],
    ['quarantined', 'Quarantined', p.routes.length - p.activeCount],
    ['all', 'All', p.routes.length],
  ]
  const pad = 'px-1.5 first:pl-3.5 @[34rem]:first:pl-2 @[48rem]:px-2 @[48rem]:first:pl-3.5'
  const th = pad + ' py-1.5 font-normal whitespace-nowrap'
  const td = pad + ' py-1 whitespace-nowrap align-middle'
  const extraCol = 'max-rail:table-cell hidden @[34rem]:table-cell'
  const two = 'block font-sans text-[12.5px] leading-tight text-muted'
  const name = 'block max-w-48 truncate rail:@[24rem]:max-w-none'
  const number = td + ' text-right overflow-hidden text-ellipsis'
  return (
    <div class="routes-box @container flex-1">
      <header class="pane-head justify-between">
        <div class="flex flex-wrap items-center gap-x-2">
          <h2>Routes</h2>
          {chosen === 'active' && effectiveFilter === 'quarantined' && <span class="text-warn text-xs">0 active — showing quarantined</span>}
        </div>
        <div class="flex flex-wrap items-center gap-1" role="group" aria-label="Filter routes">
          {filters.map(([id, label, count]) => (
            <button
              key={id}
              type="button"
              aria-pressed={effectiveFilter === id}
              class={`touch cursor-pointer whitespace-nowrap rounded-full border px-2 py-1 text-xs ${effectiveFilter === id ? 'border-accent bg-accent/15 text-accent font-medium' : 'border-line-strong text-muted hover:text-fg'}`}
              onClick={() => p.onFilter(id)}
            >
              {label} ({count})
            </button>
          ))}
        </div>
      </header>
      {p.error && <p class="text-bad p-3.5">{p.error}</p>}
      {backupOnly.map((exit) => (
        <p key={exit} class="text-warn px-3.5 py-1.5 text-[13px]">
          {exit}: serving from backup route only.
        </p>
      ))}
      {disjointOnBackup.map((exit) => (
        <p key={exit} class="text-muted px-3.5 py-1.5 text-[13px]">
          {exit}: the disjoint route is a backup, so a retry there is slower.
        </p>
      ))}
      {!visible.length ? (
        <p class="text-muted p-3.5">{p.routes.length && effectiveFilter === 'quarantined' ? 'No quarantined routes.' : p.empty}</p>
      ) : (
        <div class="routes-scroll relative overflow-x-auto" tabIndex={0} role="region" aria-label="Routes table">
          <table class="w-full border-collapse font-mono text-[13px] rail:@[24rem]:table-fixed">
            <thead class="font-sans">
              <tr>
                <th scope="col" class={th}>Relay</th>
                <th scope="col" class={th}>Resolver</th>
                <th scope="col" class={th + ' rail:@[24rem]:w-11 @[48rem]:w-14 text-right!'}>ms</th>
                <th scope="col" class={th + ' rail:@[24rem]:w-13 @[48rem]:w-16 text-right!'}>Loss</th>
                <th scope="col" class={th + ' ' + extraCol + ' @[34rem]:w-17 @[48rem]:w-22 text-right!'}>Lookups</th>
                <th scope="col" class={th + ' ' + extraCol + ' @[34rem]:w-23 @[48rem]:w-27'}>Last 10 min</th>
                <th scope="col" class={th + ' rail:@[24rem]:w-25 @[34rem]:w-26 @[48rem]:w-28'}>State</th>
              </tr>
            </thead>
            <tbody>
              {visible.map((r) => {
                const k = routeKey(r)
                const on = k === p.selected
                const state = routeState(r)
                const relay = r.relay || 'no relay'
                const relayDetail = (r.relay_operator || '2-hop') + (p.tunnels > 1 ? ` · ${r.tunnel_name}` : '')
                const ms = r.ewma_ms <= 0 ? '–' : Math.round(r.ewma_ms)
                const loss = r.ewma_ms <= 0 && r.queries === 0 ? '–' : `${+r.loss_percent.toFixed(1)}%`
                const queries = r.queries.toLocaleString()
                return (
                  <tr key={k} class={`cursor-pointer ${on ? 'bg-accent/10' : 'hover:bg-elevated'}`} onClick={() => p.onSelect(k)}>
                    <td class={td}>
                      <button type="button" class="touch w-full cursor-pointer text-left -outline-offset-2" aria-pressed={on} onClick={() => p.onSelect(k)}>
                        <span class={name} title={relay}>{relay}</span>
                        <span class={two + ' ' + name} title={relayDetail}>{relayDetail}</span>
                      </button>
                    </td>
                    <td class={td}>
                      <span class={name} title={r.resolver}>{r.resolver}</span>
                      {r.resolver && r.protocol === 'odoh' && <span class={two}>ODoH</span>}
                      <span class={two + ' ' + name} title={r.resolver_operator}>{r.resolver_operator}</span>
                      {r.state === 'active' && !r.dnssec && <span class="text-warn block font-sans text-[12.5px] leading-tight">failed DNSSEC test</span>}
                    </td>
                    <td class={number} title={String(ms)}>{ms}</td>
                    <td class={number} title={loss}>{loss}</td>
                    <td class={number + ' ' + extraCol} title={queries}>{queries}</td>
                    <td class={td + ' ' + extraCol}>
                      <Spark h={p.history.find((h) => routeKey(h) === k)} bad={r.state !== 'active'} />
                    </td>
                    <td class={td + ' font-sans'}>
                      <span title={r.reason}>
                        <State tone={state.tone}>{state.label}</State>
                      </span>
                      {r.backup && <span class={two} title="Over the latency limit: used to retry a failed lookup, or when every other route fails">Backup</span>}
                      {r.reason && <span class={two + ' max-w-56 whitespace-normal wrap-anywhere'}>{r.reason}</span>}
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}
      {p.keyStates.length > 0 && (
        <section aria-label="ODoH target keys">
          <header class="pane-head"><h3>ODoH target keys</h3></header>
          <div class="overflow-x-auto">
            <Table head={['Target', 'VPN exit', 'Key state', 'Confirmed', 'Refresh due', 'Expires']}>
              {p.keyStates.map((r) => {
                const state = routeState(r)
                return (
                  <tr key={routeKey(r)}>
                    <td>{r.resolver || 'All targets'}</td>
                    <td>{r.tunnel_name}</td>
                    <td>
                      <State tone={state.tone}>{state.label}</State>
                      {r.reason && <span class="text-muted block max-w-56 text-xs">{r.reason}</span>}
                    </td>
                    <td class="whitespace-nowrap">{when(r.key_confirmed_at ?? '')}</td>
                    <td class="whitespace-nowrap">{when(r.key_refresh_at ?? '')}</td>
                    <td class="whitespace-nowrap">{when(r.key_expires_at ?? '')}</td>
                  </tr>
                )
              })}
            </Table>
          </div>
        </section>
      )}
    </div>
  )
}
