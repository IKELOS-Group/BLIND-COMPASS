// The unsaved draft in words, and what happened after it was saved.
import type { Diagnosis } from './diagnose.ts'
import { broken, cityPicked } from './diagnose.ts'
import type { Location, Settings } from './types.ts'

/** Go duration text to seconds: "1h0m0s", "15m", "1.2s", "800ms". NaN if it is not one. */
export function seconds(d: string): number {
  if (d === '0') return 0
  const units: Record<string, number> = { h: 3600, m: 60, s: 1, ms: 0.001 }
  let total = 0
  const rest = d.replace(/(\d+(?:\.\d+)?)(ms|h|m|s)/g, (_, n, u) => ((total += Number(n) * units[u]), ''))
  return d && !rest ? total : NaN
}

/** Seconds as Go prints a duration, so an untouched value never looks changed. */
export function duration(s: number): string {
  if (!s) return '0s'
  if (s < 1) return `${Math.round(s * 1000)}ms`
  const h = Math.floor(s / 3600)
  const m = Math.floor((s % 3600) / 60)
  const rest = Math.round((s % 60) * 1000) / 1000
  return `${h ? h + 'h' : ''}${h || m ? m + 'm' : ''}${rest}s`
}

const short = (d: string) => d.replace(/([hm])0s$/, '$1').replace(/h0m$/, 'h').replace(/m(?=\d)/, 'm ').replace(/h(?=\d)/, 'h ')
const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b)
const set = <T,>(a: T[] | null | undefined) => a ?? []
export const defaultODoHShare = 50

const onOff = (v: unknown) => (v ? 'on' : 'off')

export function changes(saved: Settings, draft: Settings, locations: Location[]): string[] {
  const out: string[] = []
  const city = (c: string) => locations.find((l) => cityPicked([c], l))?.city_name ?? c
  const country = (c: string) => locations.find((l) => l.country === c)?.country_name ?? c
  const places = (noun: string, a: string[], b: string[], name: (x: string) => string) => {
    for (const x of b.filter((x) => !a.includes(x))) out.push(`Add ${noun} ${name(x)}`)
    for (const x of a.filter((x) => !b.includes(x))) out.push(`Remove ${noun} ${name(x)}`)
  }
  const value = (label: string, a: unknown, b: unknown, unit = '') => {
    const show = (v: unknown) => (Array.isArray(v) ? v.join(', ') || 'none' : v === '' || v == null ? 'none' : `${v}${unit}`)
    if (!same(a, b)) out.push(`${label}: ${show(a)} → ${show(b)}`)
  }
  const flag = (label: string, a: unknown, b: unknown) => !!a !== !!b && out.push(`${label}: ${onOff(b)}`)
  const list = (label: string, a: string[] | null, b: string[] | null) => value(label, set(a), set(b))

  const a = saved.vpn
  const b = draft.vpn
  const m = a.mullvad
  const n = b.mullvad
  if (!m && n) out.push('Set up Mullvad')
  if (m && !n) out.push('Remove Mullvad and its key')
  if (n) {
    const o = m ?? { ...n, private_key: '', countries: [], cities: [], addresses: [], owned_only: false, max_distance_km: 0, port: 51820, disabled: false, latitude: 0, longitude: 0 }
    if (o.private_key !== n.private_key) out.push(n.private_key ? 'New Mullvad key' : 'Remove the Mullvad key')
    list('Mullvad address', o.addresses, n.addresses)
    flag('Mullvad', !o.disabled, !n.disabled)
    places('country', set(o.countries), set(n.countries), country)
    places('city', set(o.cities), set(n.cities), city)
    flag('Mullvad-owned servers only', o.owned_only, n.owned_only)
    value('Distance limit', o.max_distance_km, n.max_distance_km, ' km')
    value('Latitude', o.latitude, n.latitude)
    value('Longitude', o.longitude, n.longitude)
    value('Port', o.port, n.port)
  }

  value('Exit mode', a.mode, b.mode)
  if (a.min_interval !== b.min_interval || a.max_interval !== b.max_interval)
    out.push(`Rotate every ${short(a.min_interval)} to ${short(a.max_interval)} → ${short(b.min_interval)} to ${short(b.max_interval)}`)
  if (a.drain_grace !== b.drain_grace) out.push(`Drain time: ${short(a.drain_grace)} → ${short(b.drain_grace)}`)
  value('Scatter tunnels', a.scatter_tunnels, b.scatter_tunnels)

  const before = new Map(set(a.profiles).map((p) => [p.name, p]))
  for (const p of set(b.profiles)) {
    const old = before.get(p.name)
    before.delete(p.name)
    if (!old) out.push(`Add profile ${p.name}`)
    else if (!same(old, p)) out.push(!!old.disabled !== !!p.disabled && same({ ...old, disabled: p.disabled }, p) ? `Profile ${p.name}: ${onOff(!p.disabled)}` : `Change profile ${p.name}`)
  }
  for (const name of before.keys()) out.push(`Remove profile ${name}`)

  const u = saved.upstream
  const v = draft.upstream
  value('Latency limit', u.max_rtt_ms, v.max_rtt_ms, ' ms')
  value('Backup latency limit', u.backup_max_rtt_ms, v.backup_max_rtt_ms, ' ms')
  value('Path', u.hops, v.hops)
  list('Protocols', u.protocols, v.protocols)
  value('ODoH share', u.odoh_share ?? defaultODoHShare, v.odoh_share ?? defaultODoHShare, '%')
  value('Routes per tunnel', u.pool_size, v.pool_size)
  if (u.retry_after !== v.retry_after) out.push(`Retry after: ${short(u.retry_after)} → ${short(v.retry_after)}`)
  list('Excluded operators', u.exclude_operators, v.exclude_operators)
  flag('Distinct jurisdictions per hop', u.require_distinct_jurisdictions, v.require_distinct_jurisdictions)
  flag('Only my stamps', u.exclusive, v.exclusive)
  if (!same(set(u.relays), set(v.relays))) out.push('Change extra relays')
  if (!same(set(u.resolvers), set(v.resolvers))) out.push('Change extra resolvers')

  // Nothing may be saved without being named.
  if (!out.length && !same(saved, draft)) out.push('Other settings')
  return out
}

export interface Saved {
  /** The revision the save produced. */
  revision: number
  activeRevision: number
  configError?: string
  healthy: boolean
  exit?: string
  /** The exit predates these settings; lookups use it until a new one works. */
  replacing?: boolean
  /** Why the newest attempt at a new exit failed. */
  failure?: string
  diagnosis: Diagnosis
  elapsedMs: number
}
export interface Outcome { done: boolean; ok: boolean; text: string }

const SETTLE_MS = 3000 // a stale failure may still be on show right after a save
const PATIENCE_MS = 30_000

export function outcome(s: Saved): Outcome {
  const took = `${(s.elapsedMs / 1000).toFixed(1)} s`
  const waiting: Outcome = { done: false, ok: false, text: 'Saved. Applying…' }
  if (s.activeRevision < s.revision) {
    if (s.configError && s.elapsedMs > SETTLE_MS) return { done: true, ok: false, text: `Saved, but not applied: ${s.configError}` }
    return s.elapsedMs > PATIENCE_MS ? { done: true, ok: false, text: 'Saved, but the daemon has not applied it yet.' } : waiting
  }
  const { problem, steps } = s.diagnosis
  if (problem) {
    if (s.elapsedMs < SETTLE_MS) return waiting
    const dns = steps.find((x) => x.id === 'dns')!.state
    const why = `${problem.title ?? broken[problem.step]}: ${problem.sentence}`
    const text =
      dns === 'ok' ? `Saved. Lookups leave without a VPN. ${why}` : dns === 'busy' ? `Saved, but ${problem.sentence}` : `Saved, but DNS is down. ${why}`
    return { done: true, ok: false, text }
  }
  if (s.diagnosis.direct) {
    const without = 'Lookups leave without a VPN.'
    if (s.failure && s.elapsedMs > SETTLE_MS) return { done: true, ok: false, text: `Saved, but no VPN tunnel: ${s.failure}. ${without}` }
    if (s.elapsedMs > PATIENCE_MS) return { done: true, ok: false, text: `Saved, but no VPN tunnel is up. ${without}` }
    return { done: false, ok: false, text: 'Saved. Connecting…' }
  }
  if (s.replacing) {
    const old = `Still using ${s.exit} from before.`
    if (s.failure && s.elapsedMs > SETTLE_MS) return { done: true, ok: false, text: `Saved, but the new settings have not connected yet: ${s.failure}. ${old}` }
    if (s.elapsedMs > PATIENCE_MS) return { done: true, ok: false, text: `Saved, but no new server has connected yet. ${old}` }
    return { done: false, ok: false, text: 'Saved. Connecting with the new settings…' }
  }
  if (s.healthy && steps.every((x) => x.state === 'ok'))
    return { done: true, ok: true, text: s.exit ? `Saved. Connected to ${s.exit} in ${took}` : `Saved. Connected in ${took}` }
  if (s.elapsedMs > PATIENCE_MS) return { done: true, ok: false, text: 'Saved. Still connecting; see the events below.' }
  return { done: false, ok: false, text: 'Saved. Connecting…' }
}
