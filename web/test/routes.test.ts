import assert from 'node:assert/strict'
import { test } from 'node:test'
import { backupDisjointExits, compareRoutes, effectiveRouteFilter, filterRoutes, liveRoutes, routeKey, routeState, sortRoutes, usableRoutes } from '../src/logic/routes.ts'

interface TestRoute {
  tunnel_id: string; relay: string; resolver: string; state: string; ewma_ms: number; queries?: number
}

const route = (resolver: string, over: Partial<TestRoute> = {}): TestRoute => ({
  tunnel_id: 'exit-a', relay: 'relay-a', resolver, state: 'active', ewma_ms: 20, queries: 0, ...over,
})

test('labels ODoH key status separately from route quarantine', () => {
  const state = (reason: string) => routeState({ protocol: 'odoh', relay: '', state: 'quarantined', reason })
  assert.equal(state('waiting: target key not fetched yet (needs an admitted DNSCrypt route)').label, 'Waiting for key')
  assert.equal(state('waiting: target key needs a matching fetch from a distinct VPN exit').label, 'Waiting for second exit')
  assert.equal(state('waiting: target key needs a matching fetch from a distinct VPN exit (other exits are in the same network)').label, 'Same exit network')
  assert.equal(state('waiting: no current target key has agreement from two distinct VPN exits').label, 'Waiting for key')
  assert.equal(state('waiting: config fetch failed').label, 'Waiting for key')
  assert.equal(state('ODoH target key is untrusted after repeated disagreement between exits').label, 'Key cooldown')
  assert.equal(state('ODoH needs "dnscrypt" in protocols as well: without it no hostname can be resolved').label, 'Needs DNSCrypt')
  assert.equal(state('VPN and resolver share a network').label, 'quarantined')
})

test('liveRoutes keeps routes of existing tunnels in feed order regardless of state', () => {
  const active = route('active', { tunnel_id: 'exit-b' })
  const stale = route('stale', { tunnel_id: 'exit-gone' })
  const quarantined = route('quarantined', { state: 'quarantined' })
  const routes = [active, stale, quarantined]
  const tunnels = [{ id: 'exit-a' }, { id: 'exit-b' }]

  assert.deepEqual(liveRoutes(routes, tunnels), [active, quarantined])
  assert.deepEqual(liveRoutes(routes, []), [])
  assert.deepEqual(liveRoutes(routes, undefined), [])
  assert.deepEqual(liveRoutes(undefined, tunnels), [])
})

test('usableRoutes keeps only active routes in feed order', () => {
  const first = route('first')
  const second = route('second', { queries: 10 })
  assert.deepEqual(usableRoutes([first, route('failed', { state: 'quarantined' }), second, route('testing', { state: 'testing' })]), [first, second])
  assert.deepEqual(usableRoutes([]), [])
})

test('the default filter falls back during an outage and returns to active on recovery', () => {
  const chosen = 'active'
  assert.equal(effectiveRouteFilter(chosen, 2, 1), 'active')
  assert.equal(effectiveRouteFilter(chosen, 0, 3), 'quarantined')
  assert.equal(effectiveRouteFilter(chosen, 1, 2), 'active')
  assert.equal(effectiveRouteFilter(chosen, 0, 0), 'active')
})

test('explicit quarantined and all filters stay selected as route counts change', () => {
  for (const chosen of ['quarantined', 'all'] as const) {
    assert.equal(effectiveRouteFilter(chosen, 0, 3), chosen)
    assert.equal(effectiveRouteFilter(chosen, 1, 2), chosen)
    assert.equal(effectiveRouteFilter(chosen, 3, 0), chosen)
    assert.equal(effectiveRouteFilter(chosen, 0, 0), chosen)
  }
})

test('filterRoutes preserves row order and treats every non-active state as quarantined', () => {
  const active = route('active')
  const quarantined = route('quarantined', { state: 'quarantined' })
  const testing = route('testing', { state: 'testing' })
  const routes = Object.freeze([quarantined, active, testing])

  assert.deepEqual(filterRoutes(routes, 'active'), [active])
  assert.deepEqual(filterRoutes(routes, 'quarantined'), [quarantined, testing])
  assert.deepEqual(filterRoutes(routes, 'all'), routes)
  assert.notEqual(filterRoutes(routes, 'all'), routes)
  assert.deepEqual(filterRoutes([active], 'quarantined'), [])
})

test('sortRoutes puts active routes first, grouped by tunnel and ordered by rounded latency then route key', () => {
  const tiedFirst = route('resolver-b', { ewma_ms: 20.4 })
  const tiedSecond = route('resolver-a', { relay: 'relay-b', ewma_ms: 19.6 })
  const fastest = route('fast', { ewma_ms: 19.4 })
  const unknownFirst = route('unknown-a', { ewma_ms: 0 })
  const unknownSecond = route('unknown-b', { ewma_ms: -1 })
  const otherTunnel = route('fast-other-tunnel', { tunnel_id: 'exit-b', ewma_ms: 1 })
  const quarantined = route('failed', { state: 'quarantined', ewma_ms: 0.4, queries: 1 })
  const routes = Object.freeze([quarantined, tiedSecond, unknownSecond, otherTunnel, tiedFirst, unknownFirst, fastest])

  assert.equal(routeKey(tiedFirst), 'exit-a|relay-a|resolver-b')
  assert.deepEqual(sortRoutes(routes), [fastest, tiedFirst, tiedSecond, unknownFirst, unknownSecond, otherTunnel, quarantined])
  assert.deepEqual(sortRoutes([{ ...tiedSecond, ewma_ms: 20.4 }, { ...tiedFirst, ewma_ms: 19.6 }]).map(routeKey), [routeKey(tiedFirst), routeKey(tiedSecond)])
  assert.equal(compareRoutes(unknownFirst, { ...unknownFirst, ewma_ms: -1 }), 0)
})

test('sortRoutes puts live failures ahead of probe rejections, then sorts by rounded latency, tunnel, and key', () => {
  const failed = (resolver: string, over: Partial<TestRoute> = {}) => route(resolver, { state: 'quarantined', ...over })
  const liveFast = failed('live-fast', { tunnel_id: 'exit-b', ewma_ms: 70, queries: 2 })
  const liveSlow = failed('live-slow', { ewma_ms: 95, queries: 7 })
  const liveUnknown = failed('live-unknown', { ewma_ms: 0, queries: 1 })
  const probeFast = failed('probe-fast', { tunnel_id: 'exit-b', ewma_ms: 0.4 })
  const probeFirst = failed('probe-a', { ewma_ms: 20.4 })
  const probeSecond = failed('probe-b', { ewma_ms: 20.1, queries: undefined })
  const probeOtherTunnel = failed('probe-a', { tunnel_id: 'exit-b', ewma_ms: 19.6 })
  const probeNegativeMs = failed('negative-ms', { ewma_ms: -1 })
  const waitingForKey = failed('waiting-for-key', { ewma_ms: 0 })

  assert.deepEqual(
    sortRoutes([waitingForKey, probeOtherTunnel, liveUnknown, probeNegativeMs, probeSecond, liveSlow, probeFirst, probeFast, liveFast]),
    [liveFast, liveSlow, liveUnknown, probeFast, probeFirst, probeSecond, probeOtherTunnel, probeNegativeMs, waitingForKey],
  )
})

test('a backup route sorts after its exit’s primaries, and the exit is named', () => {
  const fast = { tunnel_id: 't1', tunnel_name: 'Dallas', relay: 'a', resolver: 'b', state: 'active', ewma_ms: 60 }
  const backup = { ...fast, relay: 'c', backup: true, ewma_ms: 20 }
  assert.deepEqual(sortRoutes([backup, fast]), [fast, backup])
  assert.deepEqual(backupDisjointExits([fast, backup], { t1: true }), ['Dallas'])
  assert.deepEqual(backupDisjointExits([fast, backup], undefined), [])
})
