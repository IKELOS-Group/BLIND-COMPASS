// Which step of the chain is broken, why, and what would fix it. Pure: it reads
// API data only, so it can be tested without a browser.
import type { DaemonStatus, EgressStatus, Fault, FaultCode, Location, Preview, Route, RouteReport, Server, Settings } from './types.ts'

export type StepID = 'settings' | 'servers' | 'tunnel' | 'routes' | 'dns'
export type StepState = 'ok' | 'bad' | 'busy' | 'wait'
export interface Step { id: StepID; label: string; value: string; state: StepState }

export type Field = 'mullvad_key' | 'mullvad_addresses' | 'sources' | 'places' | 'max_rtt' | 'port' | 'profiles' | 'hops'
/** A fix either edits the draft (never saves), moves to a field, or runs an action that changes no settings. */
export type Fix =
  | { label: string; kind: 'draft'; apply: (s: Settings) => Settings }
  | { label: string; kind: 'goto'; field: Field }
  | { label: string; kind: 'retest' }
  | { label: string; kind: 'test'; server: string }
  | { label: string; kind: 'import' }

export interface Problem { step: StepID; sentence: string; fixes: Fix[]; /** Replaces the step's usual heading. */ title?: string }
export interface Diagnosis { steps: Step[]; problem?: Problem; /** Lookups leave without a VPN. */ direct?: boolean }

export interface Input {
  settings: Settings
  status: DaemonStatus
  egress: EgressStatus
  servers: Server[]
  /** The preview of the saved settings, not of the draft. */
  preview?: Preview
  locations: Location[]
  routes: Route[]
  /** Tunnels without a usable route, by ID. */
  stranded?: Record<string, RouteReport>
  /** Milliseconds, to count down to the next attempt. */
  now: number
}

export const labels: Record<StepID, string> = {
  settings: 'Settings', servers: 'Servers matched', tunnel: 'Tunnel up', routes: 'Routes tested', dns: 'DNS working',
}

/** What the problem line and the save outcome say about a broken step. */
export const broken: Record<StepID, string> = {
  settings: 'Settings are incomplete', servers: 'No server matches', tunnel: 'No tunnel', routes: 'No usable route', dns: 'DNS is down',
}

/** Cities are saved as "dal" or "us-dal". */
export const cityPicked = (cities: string[] | null | undefined, l: { country: string; city: string }) =>
  !!cities?.some((c) => [l.city, `${l.country}-${l.city}`].includes(c.toLowerCase()))

const plural = (n: number, one: string, many = one + 's') => `${n} ${n === 1 ? one : many}`
/** "Dallas, TX" reads badly in a list. */
const town = (name: string) => name.split(',')[0]
const listed = (names: string[]) => (names.length < 3 ? names.join(' and ') : names.slice(0, -1).join(', ') + ' and ' + names.at(-1))

export const separationFaults: Partial<Record<FaultCode, string>> = {
  vpn_network_unknown: 'The VPN endpoint address was not found in the built-in network table.',
  vpn_network_overlap: 'The VPN endpoint shares a network with every otherwise eligible route.',
  insufficient_disjoint_routes: 'The tunnel needs two routes, and no operator may appear in both of them in any role.',
}
const routeFaults = new Set(['slow_routes', 'few_operators', 'no_routes', 'routes_lost', ...Object.keys(separationFaults)])
const ALT_PORTS = [53, 443, 123]

const withMullvad = (s: Settings, change: Partial<NonNullable<Settings['vpn']['mullvad']>>): Settings =>
  s.vpn.mullvad ? { ...s, vpn: { ...s.vpn, mullvad: { ...s.vpn.mullvad, ...change } } } : s

export function newMullvad(): NonNullable<Settings['vpn']['mullvad']> {
  return { disabled: false, private_key: '', addresses: [], countries: [], cities: [], owned_only: false, max_distance_km: 0, latitude: 0, longitude: 0, port: 51820 }
}

function settingsProblem(i: Input): Problem | undefined {
  const { vpn } = i.settings
  const m = vpn.mullvad && !vpn.mullvad.disabled ? vpn.mullvad : undefined
  const profiles = (vpn.profiles ?? []).filter((p) => !p.disabled)
  const bad = (sentence: string, fixes: Fix[]): Problem => ({ step: 'settings', sentence, fixes })
  if (!m && !profiles.length)
    return bad('No VPN source is set up. Add your Mullvad key, or import a WireGuard .conf file.', [
      { label: 'Add the Mullvad key', kind: 'goto', field: 'mullvad_key' },
      { label: 'Import a .conf', kind: 'import' },
    ])
  if (m && !m.private_key) return bad('Mullvad is on, but no private key is saved.', [{ label: 'Add the key', kind: 'goto', field: 'mullvad_key' }])
  if (m && !m.addresses?.length)
    return bad('Mullvad is on, but the address Mullvad gave your key is missing.', [{ label: 'Add the address', kind: 'goto', field: 'mullvad_addresses' }])
  // A rejected change to something else must not hide a working tunnel; the
  // warning at the top of every page still shows it.
  const error = i.status.config_error
  if (error && (!i.egress.healthy || /\b(vpn|upstream|egress)\b/i.test(error)))
    return bad(`The daemon rejected them: ${error}`, [{ label: 'Go to the settings', kind: 'goto', field: 'sources' }])
}

/** Kilometres between two points. */
function distance(a: { latitude: number; longitude: number }, b: { latitude: number; longitude: number }) {
  const rad = (x: number) => (x * Math.PI) / 180
  const h = Math.sin(rad(b.latitude - a.latitude) / 2) ** 2 + Math.cos(rad(a.latitude)) * Math.cos(rad(b.latitude)) * Math.sin(rad(b.longitude - a.longitude) / 2) ** 2
  return 2 * 6371 * Math.asin(Math.sqrt(h))
}

/** The unpicked city with matching servers that is closest to the picked ones. */
export function nearestCity(s: Settings, locations: Location[]): Location | undefined {
  const m = s.vpn.mullvad
  if (!m) return
  const picked = locations.filter((l) => cityPicked(m.cities, l) || m.countries?.includes(l.country))
  if (!picked.length) return
  const centre = {
    latitude: picked.reduce((a, l) => a + l.latitude, 0) / picked.length,
    longitude: picked.reduce((a, l) => a + l.longitude, 0) / picked.length,
  }
  return locations
    .filter((l) => !picked.includes(l) && (m.owned_only ? l.owned : l.relays) > 0)
    .filter((l) => !(m.max_distance_km > 0) || distance({ latitude: m.latitude, longitude: m.longitude }, l) <= m.max_distance_km)
    .sort((a, b) => distance(centre, a) - distance(centre, b))[0]
}

function serversProblem(i: Input): Problem {
  const { settings, preview, locations } = i
  const bad = (sentence: string, fixes: Fix[] = []): Problem => ({ step: 'servers', sentence, fixes })
  const m = settings.vpn.mullvad
  if (!m || m.disabled) return bad('No profile gives a usable server.', [{ label: 'Go to profiles', kind: 'goto', field: 'profiles' }])
  if (!locations.length) return bad('The Mullvad server list is empty, so nothing can match.')
  if (!preview) return bad('The reason could not be worked out yet.', [{ label: 'Check the filters', kind: 'goto', field: 'places' }])

  const fixes: Fix[] = []
  const without = (filter: string) => preview.without.find((w) => w.filter === filter)?.servers ?? 0
  const cities = locations.filter((l) => cityPicked(m.cities, l))
  const countries = [...new Set(locations.filter((l) => m.countries?.includes(l.country)).map((l) => l.country_name))]
  const places = [...cities.map((l) => town(l.city_name)), ...countries]

  if (preview.unknown.length)
    fixes.push({
      label: `Remove ${listed(preview.unknown)}`, kind: 'draft',
      apply: (s) => withMullvad(s, {
        countries: (s.vpn.mullvad?.countries ?? []).filter((x) => !preview.unknown.includes(x)),
        cities: (s.vpn.mullvad?.cities ?? []).filter((x) => !preview.unknown.includes(x)),
      }),
    })
  if (without('owned_only')) fixes.push({ label: `Allow rented servers (${without('owned_only')})`, kind: 'draft', apply: (s) => withMullvad(s, { owned_only: false }) })
  if (without('distance')) fixes.push({ label: `Remove the distance limit (${without('distance')})`, kind: 'draft', apply: (s) => withMullvad(s, { max_distance_km: 0 }) })
  const near = nearestCity(settings, locations)
  if (near)
    fixes.push({
      label: `Add ${town(near.city_name)} (${m.owned_only ? near.owned + ' owned' : plural(near.relays, 'server')})`, kind: 'draft',
      apply: (s) => withMullvad(s, { cities: [...(s.vpn.mullvad?.cities ?? []), near.city] }),
    })
  if (without('places')) fixes.push({ label: `Search everywhere (${without('places')})`, kind: 'draft', apply: (s) => withMullvad(s, { countries: [], cities: [] }) })

  const picked = locations.filter((l) => cityPicked(m.cities, l) || m.countries?.includes(l.country))
  let sentence: string
  if (preview.mullvad_no_match) sentence = preview.mullvad_no_match
  else if (preview.unknown.length && !picked.length) sentence = `The server list has no place called ${listed(preview.unknown)}.`
  else if (m.owned_only && picked.length && picked.every((l) => !l.owned))
    sentence = `Mullvad rents every server in ${listed(places)}, and you asked for Mullvad-owned servers only.`
  else if (without('distance'))
    sentence = `No server ${m.owned_only ? 'that Mullvad owns ' : ''}${places.length ? 'in your places ' : ''}is within ${m.max_distance_km} km of your location.`
  else if (without('owned_only')) sentence = 'You asked for Mullvad-owned servers only, and none of them match the other filters.'
  else if (without('places')) sentence = `No server matches ${places.length ? listed(places) : 'the places you picked'} with the other filters.`
  else {
    sentence = 'No server passes these filters together.'
    fixes.push({ label: 'Clear all filters', kind: 'draft', apply: (s) => withMullvad(s, { countries: [], cities: [], owned_only: false, max_distance_km: 0 }) })
  }
  return bad(sentence, fixes)
}

/**
 * Why there is no tunnel: the newest failure the pool reports. A server's own
 * record (it may be from a test, or from long ago) counts only when the pool
 * reports none.
 */
export function latestFault(egress: EgressStatus, servers: Server[]): { fault: Fault; server: string } | undefined {
  const newest = (all: { fault?: Fault; name: string }[]) =>
    all.flatMap((x) => (x.fault ? [{ fault: x.fault, server: x.name }] : [])).sort((a, b) => Date.parse(b.fault.at) - Date.parse(a.fault.at))[0]
  return newest(egress.tunnels) ?? newest(servers)
}

function retry(i: Input): string {
  const trying = i.egress.tunnels.find((t) => t.state === 'connecting' || t.state === 'verifying')
  if (trying) return ` Trying ${trying.name} now.`
  const wait = Math.ceil((Date.parse(i.egress.retry_at) - i.now) / 1000)
  return wait > 0 ? ` Next try in ${wait} s.` : ''
}

function otherServer(i: Input, not: string): Fix[] {
  const s = i.servers.find((s) => s.name !== not && (s.state === 'idle' || s.state === 'failed'))
  return s ? [{ label: `Test ${s.name}`, kind: 'test', server: s.name }] : []
}

function tunnelProblem(i: Input, fault: Fault, server: string): Problem {
  const bad = (sentence: string, fixes: Fix[]): Problem => ({ step: 'tunnel', sentence: sentence + retry(i), fixes })
  const s = i.servers.find((s) => s.name === server)
  const m = i.settings.vpn.mullvad
  const mullvad = s ? s.mullvad : !!m && !m.disabled
  const keyField: Field = mullvad ? 'mullvad_key' : 'profiles'
  switch (fault.code) {
    case 'key':
      return bad('The saved private key cannot be opened or is malformed.', [{ label: 'Replace the key', kind: 'goto', field: keyField }])
    case 'config':
      return bad(`The tunnel device rejected the settings for ${server}: ${fault.detail}.`, [{ label: 'Check the settings', kind: 'goto', field: keyField }])
    case 'stalled':
      return bad(`The tunnel to ${server} stopped passing traffic.`, otherServer(i, server))
    default: {
      const ports: Fix[] = mullvad
        ? ALT_PORTS.filter((p) => p !== m?.port).map((port) => ({ label: `Try port ${port}`, kind: 'draft', apply: (x) => withMullvad(x, { port }) }))
        : []
      return bad(`${server} did not answer the handshake. The key, the address or a blocked port can cause this, and WireGuard cannot tell which.`, [
        ...ports,
        { label: mullvad ? 'Check the key' : 'Check the profile', kind: 'goto', field: keyField },
        ...otherServer(i, server),
      ])
    }
  }
}

/** A limit just above the fastest pair, on a round number. */
export const limitAbove = (best: number) => Math.ceil((best + 5) / 10) * 10

function routeCounts(f: Fault): string {
  const r = f.routes
  if (!r || !r.tested) return ''
  const parts = [
    r.failed && `${r.failed} failed`, r.too_slow && `${r.too_slow} too slow`, r.lossy && `${r.lossy} lost packets`,
    r.no_dnssec && `${r.no_dnssec} failed the DNSSEC test`,
  ].filter(Boolean)
  return ` Tested ${plural(r.tested, 'route')}${parts.length ? ': ' + parts.join(', ') : ''}.`
}

function routesProblem(i: Input, fault: Fault, server: string): Problem {
  const bad = (sentence: string, fixes: Fix[]): Problem => ({ step: 'routes', sentence: sentence + retry(i), fixes })
  const u = i.settings.upstream
  // Testing routes again needs a tunnel; without one, only the server can be tried.
  const retest: Fix = i.egress.tunnels.some((t) => t.state === 'active')
    ? { label: 'Test routes again', kind: 'retest' }
    : { label: `Test ${server}`, kind: 'test', server }
  const set = (change: Partial<Settings['upstream']>) => (s: Settings): Settings => ({ ...s, upstream: { ...s.upstream, ...change } })
  const separation = separationFaults[fault.code]
  if (separation) return bad(separation + routeCounts(fault), [retest, ...otherServer(i, server)])
  if (fault.code === 'slow_routes') {
    const best = fault.routes?.best_ms ?? 0
    const limit = fault.routes?.limit_ms || u.max_rtt_ms
    const change: Fix = { label: 'Change the limit', kind: 'goto', field: 'max_rtt' }
    const slow = fault.routes?.too_slow
    const summary = `No usable route. ${slow ? plural(slow, 'route') : 'Tested routes'} exceeded the ${limit} ms limit.`
    if (!best) return bad(summary, [change])
    const next = limitAbove(best)
    // The report may predate a limit that has since been raised past it.
    const raise: Fix = next > Math.max(limit, u.max_rtt_ms) ? { label: `Raise the limit to ${next} ms`, kind: 'draft', apply: set({ max_rtt_ms: next, backup_max_rtt_ms: Math.max(next, u.backup_max_rtt_ms) }) } : change
    return bad(`${summary} The fastest of those took ${Math.ceil(best)} ms.`, [raise])
  }
  if (fault.code === 'few_operators') {
    const fixes: Fix[] = []
    if (u.exclude_operators?.length) fixes.push({ label: 'Allow excluded operators', kind: 'draft', apply: set({ exclude_operators: [] }) })
    const add = ['dnscrypt', 'odoh'].find((p) => !u.protocols.includes(p))
    if (add) fixes.push({ label: `Add ${add === 'odoh' ? 'ODoH' : 'DNSCrypt'}`, kind: 'draft', apply: set({ protocols: [...u.protocols, add] }) })
    if (u.require_distinct_jurisdictions)
      fixes.push({ label: 'Allow hops in one jurisdiction', kind: 'draft', apply: set({ require_distinct_jurisdictions: false }) })
    if (!fixes.length) fixes.push({ label: 'Check the hop rules', kind: 'goto', field: 'hops' })
    return bad('The hop rules leave no relay and resolver pair to test.', fixes)
  }
  if (fault.code === 'routes_lost') return bad(`Routes through ${server} worked and then all failed.${routeCounts(fault)}`, [retest])
  return bad(`No route through ${server} passed its test.${routeCounts(fault)}`, [retest])
}

/** The daemon names the fault when it gives up on a server; here the tunnel is still up. */
function strandedBy(r?: RouteReport): FaultCode {
  if (!r) return 'routes_lost'
  if (r.fault && (r.fault !== 'insufficient_disjoint_routes' || r.admitted > 0)) return r.fault
  if (!r.eligible) return 'few_operators'
  return r.too_slow && r.too_slow * 2 >= r.tested - r.admitted ? 'slow_routes' : 'no_routes'
}

export function diagnose(i: Input): Diagnosis {
  const { egress, servers, routes } = i
  const active = egress.tunnels.filter((t) => t.state === 'active')
  const live = routes.filter((r) => egress.tunnels.some((t) => t.id === r.tunnel_id))
  const usable = live.filter((r) => r.state === 'active')
  const trying = egress.tunnels.find((t) => t.state === 'connecting' || t.state === 'verifying')
  const last = latestFault(egress, servers)

  const m = i.settings.vpn.mullvad
  const profiles = (i.settings.vpn.profiles ?? []).filter((p) => !p.disabled).length
  const source = m && !m.disabled ? (m.private_key ? 'Mullvad key saved' : 'Mullvad key missing') : profiles ? plural(profiles, 'profile') : 'No VPN source'
  const value: Record<StepID, string> = {
    settings: source,
    servers: plural(servers.length, 'server'),
    tunnel: 'Waiting for a server',
    routes: 'Waiting for a tunnel',
    dns: 'Outside names fail',
  }
  const state: Record<StepID, StepState> = { settings: 'ok', servers: 'wait', tunnel: 'wait', routes: 'wait', dns: 'wait' }
  let problem: Problem | undefined
  const direct = egress.healthy && !active.some((t) => t.id !== 'direct')

  /** Routes and DNS while egress is up; a tunnel can be up and no lookup able to use it. */
  const judgeRoutes = () => {
    const onBackup = active.filter((t) => i.stranded?.[t.id]?.backup_only)
    const serving = usable.filter((r) => !i.stranded?.[r.tunnel_id] || i.stranded[r.tunnel_id].backup_only)
    const dead = active.filter((t) => !serving.some((r) => r.tunnel_id === t.id))
    if (!dead.length) {
      state.routes = state.dns = 'ok'
      value.routes = live.length ? `${usable.length} of ${live.length} usable` : 'Passed'
      const rate = Math.round(i.status.lookups_per_minute * 10) / 10
      value.dns = rate ? `${rate} lookups a minute${direct ? ', no VPN' : ''}` : direct ? 'Resolving without a VPN' : 'Outside names resolve'
      // Lookups are answered, so this is not a fault: the exit is being replaced.
      if (onBackup.length) {
        state.routes = 'busy'
        value.routes = 'Serving from backup route only' + (onBackup.length < active.length ? ` on ${onBackup.length} of ${active.length} exits` : '')
      }
      return
    }
    // With scatter, lookups are spread over every exit.
    const some = dead.length < active.length
    if (some) {
      state.dns = 'busy'
      value.dns = 'Some outside names fail'
    }
    const t = dead[0]
    const report = i.stranded?.[t.id]
    if (report && report.eligible > 0 && !report.tested) {
      state.routes = 'busy'
      value.routes = 'Testing now'
      return
    }
    state.routes = 'bad'
    value.routes = some ? `None on ${dead.length} of ${active.length} exits` : live.length ? `0 of ${live.length} usable` : 'None usable'
    if (problem) return
    const code = strandedBy(report)
    problem = routesProblem(i, { code, detail: '', at: '', count: 1, routes: report }, t.name)
    if (some) {
      problem.title = 'Not every exit works'
      const summary = `${dead.length} of ${active.length} exits ${dead.length === 1 ? 'has' : 'have'} no usable route, so some lookups fail.`
      problem.sentence = separationFaults[code] ? `${summary} ${t.name} cannot serve lookups. ${problem.sentence}` : summary
    }
  }

  const walk = () => {
    problem = settingsProblem(i)
    if (problem) {
      state.settings = 'bad'
      if (i.status.config_error) value.settings = 'Not applied'
      value.servers = 'Waiting for settings'
      // Direct egress resolves names whatever the VPN settings say.
      if (!direct) return
      value.servers = plural(servers.length, 'server')
    }
    if (!servers.length && !egress.healthy) {
      state.servers = 'bad'
      problem = serversProblem(i)
      return
    }
    state.servers = servers.length || !direct ? 'ok' : 'wait'

    if (egress.healthy) {
      const t = active[0]
      state.tunnel = direct ? 'busy' : 'ok'
      value.tunnel = direct ? 'Direct egress, no VPN' : active.length > 1 ? `${active.length} tunnels` : `${t.name}, ${Math.round(t.rtt_ms)} ms`
      if (direct && !servers.length && !problem) {
        state.servers = 'bad'
        problem = serversProblem(i)
      }
      judgeRoutes()
      return
    }

    // A first failure with another attempt running is not yet a broken step.
    const failing = last && (!trying || last.fault.count > 1 || routeFaults.has(last.fault.code)) ? last : undefined
    if (failing && routeFaults.has(failing.fault.code)) {
      state.tunnel = 'ok'
      value.tunnel = failing.server
      state.routes = 'bad'
      const r = failing.fault.routes
      value.routes = live.length ? `0 of ${live.length} usable` : r?.tested ? `0 of ${r.tested} usable` : 'None usable'
      problem = routesProblem(i, failing.fault, failing.server)
    } else if (failing) {
      state.tunnel = 'bad'
      value.tunnel = failing.fault.code === 'no_reply' ? 'No handshake' : 'Failed'
      problem = tunnelProblem(i, failing.fault, failing.server)
    } else if (trying?.state === 'verifying') {
      state.tunnel = 'ok'
      value.tunnel = trying.name
      state.routes = 'busy'
      value.routes = 'Testing now'
    } else {
      state.tunnel = 'busy'
      value.tunnel = trying ? `Connecting to ${trying.name}` : 'Connecting' + retry(i).replace(/^ Next try/, ', next try').replace(/\.$/, '')
    }
  }
  walk()

  const steps = (Object.keys(labels) as StepID[]).map((id) => ({ id, label: labels[id], value: value[id], state: state[id] }))
  return { steps, problem, direct }
}
