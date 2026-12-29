import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { QueryEvent } from '../src/api.ts'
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
  zeroFill,
  type DrillContext,
} from '../src/logic/overview.ts'
import type { PairStatus } from '../src/logic/pair.ts'

const base = Date.parse('2026-12-28T12:00:00Z')
let id = 0
const event = (o: Partial<QueryEvent> = {}, offsetS = 0): QueryEvent => ({
  id: ++id, time: new Date(base + offsetS * 1000).toISOString(), client: '10.0.0.1', view: '', listener: 'dns', transport: 'udp',
  name: 'example.com.', type: 'A', rcode: 'NOERROR', source: 'upstream', ms: 1, ...o,
})
const route = (resolver: string): QueryEvent['route'] => ({
  tunnel_id: 't', tunnel_name: 't', vpn_operator: '', relay: 'r', relay_operator: '', resolver, resolver_operator: `${resolver} Inc`, protocol: 'odoh', rtt_ms: 1,
})

test('totals add up across every source and empty input has no mean', () => {
  const events = [
    event({ source: 'blocked', protection: 'malware', ms: 2 }),
    event({ source: 'blocked', list: 'ads', ms: 2 }),
    event({ source: 'blocked', rule: '||x^', ms: 2 }),
    ...['cache', 'stale', 'authoritative', 'rewrite', 'upstream', 'failed', 'refused'].map((source) => event({ source, ms: 9 })),
  ]
  const { totals, series } = buildOverviewFromEvents(events)
  assert.deepEqual(totals, {
    total: 10, blocked: 3, blocked_by_protections: 1, blocked_by_lists_rules: 2, cached: 2, stale: 1,
    authoritative: 1, rewritten: 1, upstream: 1, failed: 1, refused: 1, secure: 0, bogus: 0, avg_ms: 6.9,
  })
  assert.equal(totals.blocked, totals.blocked_by_protections + totals.blocked_by_lists_rules)
  assert.equal(series.length, 1)
  const b = series[0]
  assert.deepEqual([b.cached, b.authoritative, b.upstream, b.blocked, b.failed], [2, 2, 1, 3, 2])
  assert.equal(b.cached + b.authoritative + b.upstream + b.blocked + b.failed, b.total)

  const empty = buildOverviewFromEvents([])
  assert.equal(empty.totals.avg_ms, 0)
  assert.equal(empty.totals.total, 0)
  assert.deepEqual(empty.series, [])
  assert.equal(empty.step_seconds, 60)
})

test('buckets are zero-filled and never exceed sixty', () => {
  const short = buildOverviewFromEvents([event({ ms: 4 }, 0), event({ ms: 8 }, 300)])
  assert.equal(short.step_seconds, 60)
  assert.deepEqual(short.series.map((b) => b.total), [1, 0, 0, 0, 0, 1])
  assert.deepEqual(short.series.map((b) => b.avg_ms), [4, 0, 0, 0, 0, 8])
  assert.equal(short.from, new Date(base).toISOString())
  assert.equal(short.to, new Date(base + 300_000).toISOString())

  for (const spanS of [3599, 3600, 86400, 40 * 86400, 200 * 86400]) {
    const r = buildOverviewFromEvents([event({}, 17), event({}, 17 + spanS)])
    assert.ok(r.step_seconds >= 60)
    assert.ok(r.series.length <= 60, `${spanS}s gave ${r.series.length} buckets`)
    assert.equal(r.series.reduce((n, b) => n + b.total, 0), 2)
  }
})

test('zeroFill completes a sparse archive series over the whole window', () => {
  const [b] = buildOverviewFromEvents([event()]).series
  const filled = zeroFill([b], new Date(base - 150_000).toISOString(), new Date(base + 120_000).toISOString(), 60)
  assert.deepEqual(filled.map((x) => x.total), [0, 0, 1, 0, 0])
})

test('clients with a name roll up across addresses; unnamed addresses stay apart', () => {
  const { top_clients } = buildOverviewFromEvents([
    event({ client: '10.0.0.5', client_name: 'Laptop.lan.' }, 1),
    event({ client: 'fd00::5', client_name: ' laptop.lan ' }, 2),
    event({ client: 'fd00::5', client_name: 'laptop.lan' }, 3),
    event({ client: '10.0.0.5', client_name: 'laptop.lan' }, 9),
    event({ client: '10.0.0.7' }),
    event({ client: '10.0.0.6' }),
  ])
  assert.deepEqual(top_clients, [
    { client_name: 'laptop.lan', client: '10.0.0.5', address_count: 2, count: 4 },
    { client_name: '', client: '10.0.0.6', address_count: 1, count: 1 },
    { client_name: '', client: '10.0.0.7', address_count: 1, count: 1 },
  ])
})

test('names are normalized, ties sort by key, and the limit applies', () => {
  const events = [
    event({ name: 'B.example.' }),
    event({ name: 'b.EXAMPLE', source: 'blocked', list: 'AdGuard DNS Blocklist', rule: '||b.example^' }),
    event({ name: 'c.example.' }),
    event({ name: 'a.example.' }),
  ]
  const r = buildOverviewFromEvents(events)
  assert.deepEqual(r.top_lookups, [{ key: 'b.example', count: 2 }, { key: 'a.example', count: 1 }, { key: 'c.example', count: 1 }])
  assert.deepEqual(r.top_blocked, [{ key: 'b.example', count: 1, list: 'AdGuard DNS Blocklist', rule: '||b.example^', source_count: 1 }])
  assert.equal(buildOverviewFromEvents(events, 1).top_lookups.length, 1)
})

test('formatBlockSource labels Blocklists, Protections, parent rules, Custom Rules, and multiple sources', () => {
  const protections = [
    { id: 'free-hosting', name: 'Free Hosting Domains' },
    { id: 'high-risk-tlds', name: 'High-Risk TLDs' },
  ] as Parameters<typeof formatBlockSource>[1]

  assert.equal(
    formatBlockSource({ key: 'ublockorigin.github.io', count: 10, protection: 'free-hosting', list: 'Free Hosting Domains', rule: '||github.io^' }, protections),
    'Protection: Free Hosting Domains · ||github.io^',
  )
  assert.equal(
    formatBlockSource({
      key: 'config.sdk.kochava.dewrain.life', count: 6, protection: 'high-risk-tlds',
      list: 'HaGeZi most abused TLDs', rule: '||*.life^$denyallow=2ch.life|billo.life|circles.life',
    }, protections),
    'Protection: High-Risk TLDs (HaGeZi most abused TLDs) · ||*.life^',
  )
  assert.equal(
    formatBlockSource({ key: 'app-measurement.com', count: 8, list: 'AdGuard DNS Blocklist', rule: '||app-measurement.com^' }, protections),
    'AdGuard DNS Blocklist',
  )
  assert.equal(
    formatBlockSource({ key: 'sub.ads.example', count: 2, list: 'custom', rule: '||ads.example^', source_count: 2 }, protections),
    'Custom Rule · ||ads.example^ (+1 more)',
  )
  assert.equal(formatBlockSource({ key: 'plain.example', count: 1 }, protections), undefined)
})

test('resolvers count upstream lookups only and report the true mean', () => {
  const { top_resolvers } = buildOverviewFromEvents([
    event({ route: route('quad'), ms: 10 }),
    event({ route: route('quad'), ms: 30 }),
    event({ route: route('quad'), ms: 500, source: 'cache' }),
    event({ route: route('alpha'), ms: 7 }),
    event({ ms: 7 }),
  ])
  assert.deepEqual(top_resolvers, [
    { resolver: 'quad', operator: 'quad Inc', count: 2, avg_ms: 20 },
    { resolver: 'alpha', operator: 'alpha Inc', count: 1, avg_ms: 7 },
  ])
})

test('merging rings drops repeats within a Node but keeps equal IDs from both', () => {
  const a = event()
  assert.equal(mergeEvents([a, a], [a]).length, 2)
})

const pair = { mode: 'primary', self: { node: 'dns-01' }, peer: { node: 'dns-02' } } as PairStatus

test('the archive request filters by Node only for a single Node', () => {
  const req = (scope: 'both' | 'this' | 'peer', p: PairStatus | undefined = pair) =>
    buildOverviewRequest({ window: '24h', scope, pair: p, domainMode: 'name' }, base)
  assert.deepEqual(req('both'), {
    filter: { from: '2026-12-27T12:00:00.000Z', to: '2026-12-28T12:00:00.000Z' }, domain_mode: 'name', top_limit: 10,
  })
  assert.deepEqual(req('this')?.filter.nodes, ['dns-01'])
  assert.deepEqual(req('peer')?.filter.nodes, ['dns-02'])
  assert.equal(req('peer', { ...pair, peer: null }), null)
  const unnamed = { ...pair, self: { ...pair.self, node: '' } }
  assert.equal('nodes' in req('this', unnamed)!.filter, false)
})

test('windows longer than the retention are gated', () => {
  assert.equal(exceedsRetention('30d', 29), true)
  assert.equal(exceedsRetention('90d', 29), true)
  assert.equal(exceedsRetention('7d', 29), false)
  assert.equal(exceedsRetention('30d', 30), false)
  assert.equal(exceedsRetention('24h', 1), false)
  assert.equal(exceedsRetention('90d', 0), false)
  assert.equal(exceedsRetention('90d', undefined), false)
})

test('only 409 and 503 fall back to memory', () => {
  assert.equal(classifyOverviewError({ status: 409 }), 'disabled')
  assert.equal(classifyOverviewError({ status: 503 }), 'unreachable')
  for (const status of [400, 500, 404, 0]) assert.equal(classifyOverviewError({ status }), 'error')
  assert.equal(classifyOverviewError(new Error('x')), 'error')
  assert.equal(classifyOverviewError(undefined), 'error')
})

const client = { client_name: 'laptop.lan', client: '10.0.0.5', address_count: 2, count: 1 }
const unnamed = { ...client, client_name: '', client: 'fd00::5' }
const domain = { key: 'ads.example', count: 1 }
const resolver = { resolver: 'quad & co', operator: '', count: 1, avg_ms: 1 }

test('archive links carry the window, Node and row filter', () => {
  const both: DrillContext = { source: 'archive', window: '7d', node: '', domainMode: 'name' }
  assert.equal(buildOverviewDrillHref({ kind: 'client', row: client }, both), '#/search?range=7d&client_name=laptop.lan')
  assert.equal(buildOverviewDrillHref({ kind: 'client', row: unnamed }, both), '#/search?range=7d&client=fd00%3A%3A5')
  assert.equal(buildOverviewDrillHref({ kind: 'lookup', row: domain }, both), '#/search?range=7d&name=ads.example&match=exact')
  assert.equal(
    buildOverviewDrillHref({ kind: 'blocked', row: domain }, { ...both, node: 'dns-02', domainMode: 'registered_domain' }),
    '#/search?range=7d&nodes=dns-02&sources=blocked&name=ads.example&match=suffix',
  )
  assert.equal(buildOverviewDrillHref({ kind: 'resolver', row: resolver }, both), '#/search?range=7d&sources=upstream&route=quad+%26+co')
  assert.equal(buildSearchLink('24h', ''), '#/search?range=24h')
  assert.equal(buildSearchLink('1h', 'dns-01'), '#/search?range=1h&nodes=dns-01')
})

test('fallback links go to Queries with an encoded term and single-Node scope', () => {
  const ring: DrillContext = { source: 'ring', window: '24h', node: 'dns-01', domainMode: 'name' }
  assert.equal(buildOverviewDrillHref({ kind: 'client', row: client }, ring), '#/queries?q=laptop.lan')
  assert.equal(buildOverviewDrillHref({ kind: 'client', row: client }, { ...ring, scope: 'peer' }), '#/queries?q=laptop.lan&node=peer')
  assert.equal(buildOverviewDrillHref({ kind: 'client', row: unnamed }, { ...ring, scope: 'this' }), '#/queries?q=fd00%3A%3A5&node=this')
  assert.equal(buildOverviewDrillHref({ kind: 'lookup', row: domain }, { ...ring, scope: 'both' }), '#/queries?q=ads.example')
  assert.equal(buildOverviewDrillHref({ kind: 'blocked', row: domain }, ring), '#/queries?q=ads.example&source=blocked')
  assert.equal(buildOverviewDrillHref({ kind: 'resolver', row: resolver }, ring), '#/queries?q=quad%20%26%20co&source=upstream')
})

test('percent never shows a real share as zero', () => {
  assert.equal(percent(0, 0), '0%')
  assert.equal(percent(1, 10_000), '<0.1%')
  assert.equal(percent(1, 30), '3.3%')
  assert.equal(percent(2, 3), '67%')
})

test('counts local DNSSEC verdicts independently of lookup sources', () => {
  const { totals, series } = buildOverviewFromEvents([
    event({ verdict: 'secure', source: 'cache' }),
    event({ verdict: 'bogus', source: 'upstream' }),
    event({ source: 'failed', ad: true, ede: [6] }),
  ])
  assert.equal(totals.secure, 1)
  assert.equal(totals.bogus, 1)
  assert.equal(series[0].bogus, 1)
  assert.equal(totals.failed, 1)
})
