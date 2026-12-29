import assert from 'node:assert/strict'
import { test } from 'node:test'
import { changes, duration, outcome, seconds } from '../src/logic/changes.ts'
import { diagnose, newMullvad, type Input } from '../src/logic/diagnose.ts'
import { onRefresh } from '../src/logic/refresh.ts'
import { chainLines, retryLine, retrySteps } from '../src/logic/trace.ts'
import type { Fault, Location, Route, RouteReport, Settings } from '../src/logic/types.ts'

const city = (city: string, city_name: string, relays: number, owned: number, latitude: number, longitude: number): Location => ({
  country: 'us', country_name: 'USA', city, city_name, relays, owned, latitude, longitude,
})
const locations = [
  city('dal', 'Dallas', 13, 0, 32.8, -96.8), city('hou', 'Houston', 4, 0, 29.8, -95.4), city('txc', 'McAllen', 2, 0, 26.2, -98.2),
  city('okc', 'Oklahoma City', 3, 3, 35.5, -97.5), city('nyc', 'New York', 24, 3, 40.7, -74),
]

const settings = (): Settings => ({
  vpn: {
    mode: 'rotate', min_interval: '15m0s', max_interval: '45m0s', drain_grace: '5s', scatter_tunnels: 0, profiles: null,
    mullvad: { ...newMullvad(), private_key: '<redacted>', addresses: ['10.64.0.2/32'], cities: ['dal', 'txc', 'hou'] },
  },
  upstream: {
    hops: '3-hop', protocols: ['dnscrypt'], pool_size: 6, max_rtt_ms: 90, backup_max_rtt_ms: 600, retry_after: '1.2s',
    require_distinct_jurisdictions: false, exclude_operators: null, resolvers: null, relays: null, exclusive: false,
  },
})

const server = { name: 'us-dal-wg-001', operator: 'mullvad', mullvad: true, country: 'us', city: 'dal', city_name: 'Dallas', owned: false, endpoint: '192.0.2.1:51820', state: 'idle' }
const tunnel = { id: 't1', name: server.name, operator: 'mullvad', jurisdiction: 'us', state: 'active', endpoint: server.endpoint, rtt_ms: 14 }

const input = (over: Partial<Input> = {}): Input => ({
  settings: settings(),
  status: { revision: 2, active_revision: 2, direct_egress_allowed: false, persisting_queries: false, lookups_per_minute: 12 },
  egress: { mode: 'rotate', healthy: false, direct_egress_allowed: false, next_rotation: '', retry_at: '0001-01-01T00:00:00Z', rotations: 0, tunnels: [] },
  servers: [server], preview: { servers: 1, profiles: 0, locations: [], without: [], unknown: [] }, locations, routes: [], now: Date.now(),
  ...over,
})
const failed = (fault: Partial<Fault>) => {
  const f: Fault = { code: 'no_reply', detail: '', at: new Date().toISOString(), count: 3, ...fault }
  return input({ egress: { ...input().egress, tunnels: [{ ...tunnel, state: 'failed', fault: f }] } })
}
const route: Route = {
  tunnel_id: 't1', tunnel_name: server.name, relay: 'anon-cs-dal', relay_operator: 'cryptostorm', resolver: 'quad9', resolver_operator: 'quad9',
  protocol: 'dnscrypt', rtt_ms: 30, state: 'active', ewma_ms: 30, loss_percent: 0, queries: 1,
}
const up = { egress: { ...input().egress, healthy: true, tunnels: [tunnel] }, routes: [route] }
const states = (i: Input) => diagnose(i).steps.map((s) => s.state).join(' ')
const fixes = (i: Input) => diagnose(i).problem?.fixes.map((f) => f.label) ?? []

test('healthy chain has no problem', () => {
  const i = input(up)
  assert.equal(states(i), 'ok ok ok ok ok')
  assert.equal(diagnose(i).problem, undefined)
})

test('a tunnel without a usable route is not working DNS', () => {
  const stranded = (r: Partial<RouteReport>) => ({ ...up, routes: [], stranded: { t1: { eligible: 9, tested: 9, admitted: 0, too_slow: 0, lossy: 0, no_dnssec: 0, failed: 0, best_ms: 0, limit_ms: 90, ...r } } })
  const none = input(stranded({ eligible: 0, tested: 0 }))
  none.settings.upstream.exclude_operators = ['quad9']
  assert.equal(states(none), 'ok ok ok bad wait')
  assert.equal(fixes(none)[0], 'Allow excluded operators')
  assert.deepEqual(fixes(input(stranded({ too_slow: 9, best_ms: 118 }))), ['Raise the limit to 130 ms'])
  assert.equal(states(input(stranded({ tested: 0 }))), 'ok ok ok busy wait')
})

test('no source breaks the first step and later steps wait', () => {
  const s = settings()
  s.vpn.mullvad = null
  const i = input({ settings: s, servers: [] })
  assert.equal(states(i), 'bad wait wait wait wait')
  assert.deepEqual(fixes(i), ['Add the Mullvad key', 'Import a .conf'])
})

test('owned only in rented cities offers both ways out, as drafts', () => {
  const s = settings()
  s.vpn.mullvad!.owned_only = true
  const i = input({ settings: s, servers: [], preview: { servers: 0, profiles: 0, locations: [], unknown: [], without: [{ filter: 'places', servers: 6 }, { filter: 'owned_only', servers: 19 }] } })
  const d = diagnose(i)
  assert.equal(states(i), 'ok bad wait wait wait')
  assert.equal(d.problem!.sentence, 'Mullvad rents every server in Dallas, Houston and McAllen, and you asked for Mullvad-owned servers only.')
  assert.deepEqual(fixes(i), ['Allow rented servers (19)', 'Add Oklahoma City (3 owned)', 'Search everywhere (6)'])
  const fix = d.problem!.fixes[1]
  assert(fix.kind === 'draft')
  assert.deepEqual(fix.apply(s).vpn.mullvad!.cities, ['dal', 'txc', 'hou', 'okc'])
  assert.deepEqual(s.vpn.mullvad!.cities, ['dal', 'txc', 'hou'], 'the saved settings are untouched')
})

test('no reply offers other ports', () => {
  const i = failed({})
  assert.equal(states(i), 'ok ok bad wait wait')
  assert.deepEqual(fixes(i).slice(0, 4), ['Try port 53', 'Try port 443', 'Try port 123', 'Check the key'])
})

test('a first failure while another attempt runs is still connecting', () => {
  const i = failed({ count: 1 })
  i.egress.tunnels.push({ ...tunnel, id: 't2', state: 'connecting' })
  assert.equal(states(i), 'ok ok busy wait wait')
})

test('slow routes raise the limit to just above the fastest', () => {
  const i = failed({ code: 'slow_routes', routes: { eligible: 9, tested: 6, admitted: 0, too_slow: 6, lossy: 0, no_dnssec: 0, failed: 0, best_ms: 109, limit_ms: 90 } })
  assert.equal(states(i), 'ok ok ok bad wait')
  assert.deepEqual(fixes(i), ['Raise the limit to 120 ms'])
})

test('raising the latency limit past the backup limit raises both', () => {
  const i = failed({ code: 'slow_routes', routes: { eligible: 9, tested: 6, admitted: 0, too_slow: 6, lossy: 0, no_dnssec: 0, failed: 0, best_ms: 700, limit_ms: 90 } })
  const fix = diagnose(i).problem!.fixes[0]
  assert.ok(fix.kind === 'draft')
  const { upstream } = fix.apply(i.settings)
  assert.deepEqual([upstream.max_rtt_ms, upstream.backup_max_rtt_ms], [710, 710])
})

test('separation faults explain why a tunnel cannot serve', () => {
  for (const [code, explanation] of [
    ['insufficient_disjoint_routes', /two routes, and no operator may appear in both of them in any role/],
    ['vpn_network_unknown', /VPN endpoint address was not found in the built-in network table/],
    ['vpn_network_overlap', /VPN endpoint shares a network with every otherwise eligible route/],
  ] as const) {
    const report = { ...none, fault: code, admitted: 1 }
    for (const i of [failed({ code, routes: report }), input({ ...up, stranded: { t1: report } })]) {
      assert.equal(states(i), 'ok ok ok bad wait', code)
      assert.equal(diagnose(i).problem?.step, 'routes')
      assert.match(diagnose(i).problem!.sentence, explanation)
    }
  }
})

test('ODoH share and pool size changes name their new values', () => {
  const saved = settings()
  const draft = settings()
  draft.upstream.odoh_share = 0
  draft.upstream.pool_size = 2
  assert.deepEqual(changes(saved, draft, locations), ['ODoH share: 50% → 0%', 'Routes per tunnel: 6 → 2'])
})

test('latency advice distinguishes slow routes from lost probes', () => {
  const i = failed({ code: 'slow_routes', routes: { eligible: 9, tested: 6, admitted: 0, too_slow: 4, lossy: 2, no_dnssec: 0, failed: 0, best_ms: 90.4, limit_ms: 90 } })
  assert.match(diagnose(i).problem!.sentence, /4 routes exceeded the 90 ms limit. The fastest of those took 91 ms/)
})

test('changes are listed in words', () => {
  const a = settings()
  const b = settings()
  b.vpn.mullvad!.cities = ['dal', 'txc', 'hou', 'okc']
  b.vpn.mullvad!.private_key = 'typed'
  b.upstream.max_rtt_ms = 120
  b.vpn.min_interval = duration(20 * 60)
  assert.deepEqual(changes(a, b, locations), ['New Mullvad key', 'Add city Oklahoma City', 'Rotate every 15m to 45m → 20m to 45m', 'Latency limit: 90 ms → 120 ms'])
  assert.deepEqual(changes(a, settings(), locations), [])
})

test('durations round trip as Go writes them', () => {
  for (const d of ['15m0s', '1h0m0s', '1.2s', '800ms', '5s', '0s']) assert.equal(duration(seconds(d)), d)
})

test('outcome waits for the apply, then names the exit or the broken step', () => {
  const ok = diagnose(input(up))
  const base = { revision: 3, activeRevision: 3, healthy: true, exit: server.name, diagnosis: ok, elapsedMs: 1200 }
  assert.equal(outcome(base).text, 'Saved. Connected to us-dal-wg-001 in 1.2 s')
  assert.equal(outcome({ ...base, activeRevision: 2 }).done, false)
  const bad = { ...base, healthy: false, diagnosis: diagnose(failed({})) }
  assert.equal(outcome(bad).done, false)
  assert.match(outcome({ ...bad, elapsedMs: 5000 }).text, /^Saved, but DNS is down\. No tunnel: /)
  const old = { ...base, replacing: true }
  assert.equal(outcome(old).done, false)
  assert.match(outcome({ ...old, elapsedMs: 5000, failure: 'the server did not reply' }).text, /have not connected yet: the server did not reply\. Still using us-dal-wg-001/)
})

test('the pool fault outranks a newer failure of some other server', () => {
  const i = failed({ code: 'few_operators', at: '2026-01-01T00:00:00Z' })
  i.servers.push({ ...server, name: 'us-hou-wg-003', state: 'failed', fault: { code: 'no_reply', detail: '', at: new Date().toISOString(), count: 2 } })
  assert.equal(diagnose(i).problem!.step, 'routes')
})

const none: RouteReport = { eligible: 9, tested: 9, admitted: 0, too_slow: 0, lossy: 0, no_dnssec: 0, failed: 9, best_ms: 0, limit_ms: 90 }

test('one of two scatter exits without a route is not all green', () => {
  const i = input({ ...up, egress: { ...up.egress, tunnels: [tunnel, { ...tunnel, id: 't2', name: 'us-hou-wg-001' }] }, stranded: { t2: none } })
  const d = diagnose(i)
  assert.equal(states(i), 'ok ok ok bad busy')
  assert.equal(d.steps[4].value, 'Some outside names fail')
  assert.equal(d.problem!.sentence, '1 of 2 exits has no usable route, so some lookups fail.')
  assert.deepEqual(fixes(i), ['Test routes again'])
  const saved = outcome({ revision: 3, activeRevision: 3, healthy: true, diagnosis: d, elapsedMs: 5000 })
  assert.equal(saved.text, 'Saved, but 1 of 2 exits has no usable route, so some lookups fail.')
})

test('an exit answering from a backup route is said to be doing so, not to be failing', () => {
  const report = { eligible: 9, tested: 3, admitted: 1, too_slow: 0, lossy: 2, no_dnssec: 0, failed: 0, best_ms: 200, limit_ms: 90 }
  const i = input({ ...up, stranded: { t1: { ...report, fault: 'insufficient_disjoint_routes', backup_only: true } } })
  const d = diagnose(i)
  assert.equal(states(i), 'ok ok ok busy ok')
  assert.equal(d.steps[3].value, 'Serving from backup route only')
  assert.equal(d.problem, undefined)
})

test('direct egress is working DNS without a VPN', () => {
  const direct = { ...tunnel, id: 'direct', name: 'direct' }
  const i = input({ egress: { ...up.egress, direct_egress_allowed: true, tunnels: [direct] }, routes: [{ ...route, tunnel_id: 'direct' }] })
  assert.equal(states(i), 'ok ok busy ok ok')
  assert.equal(diagnose(i).steps[2].value, 'Direct egress, no VPN')
  i.settings.vpn.mullvad = null
  i.servers = []
  assert.equal(states(i), 'bad wait busy ok ok')
  assert.match(outcome({ revision: 3, activeRevision: 3, healthy: true, diagnosis: diagnose(i), elapsedMs: 5000 }).text, /^Saved\. Lookups leave without a VPN\./)
})

test('a limit that is not higher is never offered', () => {
  const i = failed({ code: 'slow_routes', routes: { ...none, too_slow: 9, best_ms: 109 } })
  i.settings.upstream.max_rtt_ms = 200
  assert.deepEqual(fixes(i), ['Change the limit'])
})

test('without a tunnel the failed server is tested, not the routes', () => {
  assert.deepEqual(fixes(failed({ code: 'no_routes', routes: none })), [`Test ${server.name}`])
})

test('a newer revision never slides under a typed key', () => {
  const saved = settings()
  const limit = settings()
  limit.upstream.max_rtt_ms = 120
  assert.equal(onRefresh(saved, settings(), limit), 'adopt')
  assert.equal(onRefresh(saved, limit, settings()), 'rebase')
  const key = settings()
  key.vpn.mullvad!.private_key = 'typed'
  assert.equal(onRefresh(saved, key, settings()), 'conflict')
  const psk = settings()
  psk.vpn.profiles = [{ private_key: '<redacted>', preshared_key: 'typed' } as never]
  assert.equal(onRefresh(saved, psk, settings()), 'conflict')
})

test('the trace says in one line what the retry did', () => {
  const first = { route: { relay: 'a', resolver: 'b' }, ms: 1230, won: false, error: 'context canceled' }
  const retry = { route: { relay: 'c', resolver: 'd' }, ms: 30.2, won: true }
  assert.equal(retryLine([first, retry]), 'The first route (a → b) did not answer in time; the retry took 30 ms.')
  assert.equal(retryLine([retry]), '')
})

test('a traced retry reads as first route, retry, final verdict', () => {
  const first = { relay: 'r1', resolver: 'a' }
  assert.deepEqual(
    retrySteps({ first, first_verdict: 'bogus', reason: 'signature did not verify', route: { relay: 'r2', resolver: 'b' }, verdict: 'secure' }, 'secure'),
    ['First route r1 → a: bogus, signature did not verify.', 'Retry through r2 → b: secure.', 'Final verdict: secure.'],
  )
  assert.deepEqual(
    retrySteps({ first, reason: 'the resolver answered SERVFAIL', error: 'no operator-disjoint upstream route' }),
    ['First route r1 → a: the resolver answered SERVFAIL.', 'No retry answer: no operator-disjoint upstream route.'],
  )
})

test('a traced chain lists each zone and where it ended', () => {
  assert.deepEqual(
    chainLines({
      links: [{ zone: '.', key_tag: 20326, algorithm: 'RSASHA256' }],
      end: { zone: 'plain.test.', step: 'DS', reason: 'no DS for plain.test., proven by NSEC3' },
    }),
    ['. validated: key 20326, RSASHA256', 'Ends at plain.test. (DS): no DS for plain.test., proven by NSEC3'],
  )
})
