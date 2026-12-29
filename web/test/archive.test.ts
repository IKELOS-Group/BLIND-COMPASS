import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  activeFilterChips,
  applyClickFilter,
  buildArchiveFilter,
  buildSearchHash,
  buildSeriesModel,
  chooseStepSeconds,
  defaultSearchState,
  formatBytes,
  formatLag,
  formatRoute,
  formatStep,
  hasAdvancedFilters,
  parseSearchURL,
  resolveNewSince,
  resolveTimeRange,
  resultLabel,
  resultTone,
} from '../src/logic/archive.ts'

test('parseSearchURL and buildSearchHash round-trip filters and omit defaults', () => {
  assert.deepEqual(parseSearchURL('#/search'), defaultSearchState)
  assert.equal(buildSearchHash(defaultSearchState), '#/search')

  const rich = {
    ...defaultSearchState,
    range: '7d' as const,
    nodes: ['dns-01', 'dns-02'],
    client: '192.0.2.0/24',
    view: 'lan',
    name: 'ads.example.com',
    nameMatch: 'suffix' as const,
    types: ['A', 'AAAA'],
    rcodes: ['NXDOMAIN'],
    sources: ['blocked', 'refused'],
    rule: '||ads.example.com^',
    list: 'oisd',
    protection: 'malware',
    answer: '0.0.0.0',
    route: 'mullvad-doh',
    tab: 'decided' as const,
    decidedBy: 'protection' as const,
    seriesBy: 'source' as const,
  }
  const hash = buildSearchHash(rich)
  assert.ok(hash.startsWith('#/search?'))
  assert.deepEqual(parseSearchURL(hash), rich)
})

test('parseSearchURL handles invalid parameters, custom ranges, client_cidr alias, and new tab state', () => {
  const fallback = parseSearchURL('#/search?range=bogus&match=nope&tab=unknown&split=weird')
  assert.equal(fallback.range, '24h')
  assert.equal(fallback.nameMatch, 'exact')
  assert.equal(fallback.tab, 'lookups')
  assert.equal(fallback.seriesBy, '')

  const custom = parseSearchURL(
    '#/search?range=custom&from=2026-12-20T00:00:00.000Z&to=2026-12-21T00:00:00.000Z&client_cidr=10.0.0.0/8&tab=new&new_by=registered_domain&since=custom&since_at=2026-12-20T12:00:00.000Z',
  )
  assert.equal(custom.range, 'custom')
  assert.equal(custom.from, '2026-12-20T00:00:00.000Z')
  assert.equal(custom.to, '2026-12-21T00:00:00.000Z')
  assert.equal(custom.client, '10.0.0.0/8')
  assert.equal(custom.tab, 'new')
  assert.equal(custom.newBy, 'registered_domain')
  assert.equal(custom.newSince, 'custom')
  assert.equal(custom.newSinceAt, '2026-12-20T12:00:00.000Z')
  assert.deepEqual(parseSearchURL(buildSearchHash(custom)), { ...custom })
})

test('buildArchiveFilter separates exact client IPs from CIDRs and resolves time presets', () => {
  const now = Date.parse('2026-12-28T12:00:00.000Z')

  const ipFilter = buildArchiveFilter(
    { ...defaultSearchState, range: '1h', client: '192.0.2.5', name: 'example.com', nameMatch: 'wildcard', types: ['a'] },
    now,
  )
  assert.equal(ipFilter.from, '2026-12-28T11:00:00.000Z')
  assert.equal(ipFilter.to, '2026-12-28T12:00:00.000Z')
  assert.equal(ipFilter.client, '192.0.2.5')
  assert.equal(ipFilter.client_cidr, undefined)
  assert.equal(ipFilter.name, 'example.com')
  assert.equal(ipFilter.name_match, 'wildcard')
  assert.deepEqual(ipFilter.types, ['A'])

  const cidrFilter = buildArchiveFilter({ ...defaultSearchState, client: '2001:db8::/64' }, now)
  assert.equal(cidrFilter.client, undefined)
  assert.equal(cidrFilter.client_cidr, '2001:db8::/64')

  const overridden = buildArchiveFilter(defaultSearchState, now, { sources: ['blocked'] })
  assert.deepEqual(overridden.sources, ['blocked'])
})

test('resolveTimeRange and resolveNewSince validate custom timestamps', () => {
  const now = Date.parse('2026-12-28T12:00:00.000Z')
  const reversed = resolveTimeRange(
    { range: 'custom', from: '2026-12-28T10:00:00.000Z', to: '2026-12-28T09:00:00.000Z' },
    now,
  )
  assert.equal(reversed.valid, false)
  assert.match(reversed.error, /earlier/)

  const badDate = resolveTimeRange({ range: 'custom', from: 'not-a-date', to: '2026-12-28T10:00:00.000Z' }, now)
  assert.equal(badDate.valid, false)

  const okCustom = resolveTimeRange(
    { range: 'custom', from: '2026-12-27T00:00:00.000Z', to: '2026-12-28T00:00:00.000Z' },
    now,
  )
  assert.equal(okCustom.valid, true)
  assert.equal(okCustom.fromISO, '2026-12-27T00:00:00.000Z')

  assert.equal(resolveNewSince({ newSince: '7d', newSinceAt: '' }, now).sinceISO, '2026-12-21T12:00:00.000Z')
  assert.equal(resolveNewSince({ newSince: 'custom', newSinceAt: '' }, now).valid, false)
  assert.equal(resolveNewSince({ newSince: 'custom', newSinceAt: '2026-12-25T00:00:00.000Z' }, now).valid, true)
})

test('applyClickFilter updates single and multi-value fields without duplicates', () => {
  let s = defaultSearchState
  s = applyClickFilter(s, 'node', 'dns-01')
  s = applyClickFilter(s, 'node', 'dns-01')
  s = applyClickFilter(s, 'node', 'dns-02')
  assert.deepEqual(s.nodes, ['dns-01', 'dns-02'])

  s = applyClickFilter(s, 'registered_domain', 'example.com')
  assert.equal(s.name, 'example.com')
  assert.equal(s.nameMatch, 'suffix')

  s = applyClickFilter(s, 'name', 'sub.example.com')
  assert.equal(s.name, 'sub.example.com')
  assert.equal(s.nameMatch, 'exact')

  s = applyClickFilter(s, 'type', 'aaaa')
  assert.deepEqual(s.types, ['AAAA'])

  s = applyClickFilter(s, 'source', 'blocked')
  s = applyClickFilter(s, 'protection', 'ads')
  s = applyClickFilter(s, 'answer', '0.0.0.0')
  s = applyClickFilter(s, 'route', 'quad9')
  assert.deepEqual(s.sources, ['blocked'])
  assert.equal(s.protection, 'ads')
  assert.equal(s.answer, '0.0.0.0')
  assert.equal(s.route, 'quad9')
  assert.equal(hasAdvancedFilters(s), true)

  const chips = activeFilterChips(s, (id) => (id === 'ads' ? 'Ads & trackers' : id))
  assert.ok(chips.some((c) => c.label === 'Protection: Ads & trackers'))
  const afterRemove = chips.find((c) => c.id === 'node:dns-01')!.remove(s)
  assert.deepEqual(afterRemove.nodes, ['dns-02'])
})

test('chooseStepSeconds picks readable intervals >= 60 and respects ClickHouse point budget', () => {
  const hour = 3600_000
  const day = 24 * hour
  assert.equal(chooseStepSeconds(0, hour), 60)
  assert.equal(chooseStepSeconds(0, day), 900) // 15 min
  assert.equal(chooseStepSeconds(0, 7 * day), 7200) // 2 hours
  assert.equal(chooseStepSeconds(0, 30 * day), 43200) // 12 hours
  assert.equal(chooseStepSeconds(0, 90 * day), 86400) // 1 day

  // Splitting across 8 results over 365 days stays under 1800 points.
  const stepYearSplit = chooseStepSeconds(0, 365 * day, 96, 8)
  assert.ok(stepYearSplit >= 60)
  assert.ok(((365 * 86400) / stepYearSplit) * 8 <= 1800)
})

test('buildSeriesModel fills empty buckets and computes totals, peak, and weighted average ms', () => {
  const from = Date.parse('2026-12-28T00:00:00.000Z')
  const to = Date.parse('2026-12-28T00:03:00.000Z')
  const model = buildSeriesModel(
    [
      { at: '2026-12-28T00:00:00.000Z', key: 'upstream', count: 10, avg_ms: 20 },
      { at: '2026-12-28T00:00:00.000Z', key: 'blocked', count: 30, avg_ms: 0.4 },
      { at: '2026-12-28T00:02:00.000Z', key: 'cache', count: 10, avg_ms: 1 },
    ],
    from,
    to,
    60,
    'source',
  )
  assert.equal(model.buckets.length, 3)
  assert.equal(model.buckets[0].total, 40)
  assert.equal(model.buckets[1].total, 0)
  assert.equal(model.buckets[2].total, 10)
  assert.equal(model.totalLookups, 50)
  assert.equal(model.peakBucket?.atMs, from)
  assert.equal(model.peakBucket?.count, 40)
  // Weighted avg: (10*20 + 30*0.4 + 10*1) / 50 = 222 / 50 = 4.44
  assert.ok(Math.abs(model.avgMs - 4.44) < 1e-6)
  assert.equal(model.keys[0].key, 'blocked')
  assert.equal(model.keys[0].label, 'Blocked')
  assert.equal(model.keys[0].share, 0.6)
})

test('formatting helpers render bytes, lag, step, routes, and result words', () => {
  assert.equal(formatBytes(0), '0 B')
  assert.equal(formatBytes(512), '512 B')
  assert.equal(formatBytes(1536), '1.50 KB')
  assert.equal(formatBytes(12 * 1024 * 1024), '12.0 MB')

  assert.equal(formatLag(0, false), 'Up to date')
  assert.equal(formatLag(0.4, true), 'Under 1 s behind')
  assert.equal(formatLag(45), '45 s behind')
  assert.equal(formatLag(125), '2 m 5 s behind')
  assert.equal(formatLag(7260), '2 h 1 m behind')

  assert.equal(formatStep(60), '1 min')
  assert.equal(formatStep(3600), '1 hour')
  assert.equal(formatStep(7200), '2 hours')
  assert.equal(formatStep(86400), '1 day')

  assert.equal(resultLabel('authoritative'), 'Local DNS')
  assert.equal(resultTone('blocked'), 'bad')
  assert.equal(resultTone('upstream'), 'ok')

  const r = formatRoute({
    tunnel_id: 't1',
    tunnel_name: 'us-dal-01',
    vpn_operator: 'mullvad',
    relay: 'relay-1',
    relay_operator: 'op1',
    resolver: 'quad9',
    resolver_operator: 'quad9',
    protocol: 'odoh',
    rtt_ms: 42.3,
  })
  assert.equal(r?.summary, 'quad9')
  assert.equal(r?.filterValue, 'quad9')
  assert.equal(r?.detail, 'us-dal-01 → relay-1 → quad9 · odoh · 42 ms')
})

test('client_name is normalized through URL, filter, click filter and chips', () => {
  const parsed = parseSearchURL('#/search?client_name=Laptop.LAN.Example.com.')
  assert.equal(parsed.clientName, 'laptop.lan.example.com')
  const hash = buildSearchHash({ ...defaultSearchState, clientName: ' Laptop.LAN.Example.com. ', tab: 'new', newBy: 'client_name' })
  assert.equal(hash, '#/search?client_name=laptop.lan.example.com&tab=new&new_by=client_name')
  assert.equal(parseSearchURL(hash).newBy, 'client_name')
  assert.equal(buildArchiveFilter(parsed).client_name, 'laptop.lan.example.com')
  assert.equal('client_name' in buildArchiveFilter(defaultSearchState), false)

  const clicked = applyClickFilter(defaultSearchState, 'client_name', 'NAS.lan.')
  assert.equal(clicked.clientName, 'nas.lan')
  const chip = activeFilterChips(clicked).find((c) => c.id === 'client_name')
  assert.equal(chip?.label, 'Client hostname: nas.lan')
  assert.equal(chip?.remove(clicked).clientName, '')
})

test('DNSSEC filters round-trip with extended error zero and the failing domains tab', () => {
  const state = parseSearchURL('#/search?verdict=secure&ede=0&tab=top-bogus')
  assert.equal(buildSearchHash(state), '#/search?verdict=secure&ede=0&tab=top-bogus')
  assert.equal(buildArchiveFilter(state).verdict, 'secure')
  assert.equal(buildArchiveFilter(state).ede, 0)
  assert.equal(buildArchiveFilter(parseSearchURL('#/search?ede=65536')).ede, undefined)
  assert.equal(buildArchiveFilter(parseSearchURL('#/search?verdict=unknown')).verdict, undefined)
})
