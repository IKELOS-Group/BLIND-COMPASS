import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { QueryEvent } from '../src/api.ts'
import { matchesQueryFilter, parseQueriesHash } from '../src/logic/queries.ts'

const event: QueryEvent = {
  id: 1, time: '2026-12-28T00:00:00Z', client: '10.110.20.7', client_name: 'laptop.lan.example.com', view: 'lan', listener: 'lan', transport: 'udp',
  name: 'ads.example.net', type: 'A', rcode: 'NOERROR', source: 'blocked', ms: 1,
  route: { tunnel_name: 'tunnel', relay: 'relay-one', resolver: 'Quad9-doh', protocol: 'doh', rtt_ms: 10 } as QueryEvent['route'],
}

test('parseQueriesHash reads q, a known source, and an optional single-Node scope', () => {
  assert.deepEqual(parseQueriesHash('#/queries'), { q: '', source: '' })
  assert.deepEqual(parseQueriesHash('#/queries?q=laptop.lan&source=blocked'), { q: 'laptop.lan', source: 'blocked' })
  assert.deepEqual(parseQueriesHash('#/queries?q=laptop.lan&node=peer'), { q: 'laptop.lan', source: '', node: 'peer' })
  assert.deepEqual(parseQueriesHash('#/queries?q=a+b%26c&source=bogus&node=both'), { q: 'a b&c', source: '' })
})

test('matchesQueryFilter matches each searched field and the result', () => {
  for (const q of ['', 'ADS.example', '20.7', ' Laptop.LAN ', 'lan', 'quad9']) assert.equal(matchesQueryFilter(event, q, ''), true, q)
  assert.equal(matchesQueryFilter(event, 'relay-one', ''), false)
  // Fields are matched one by one, never across a boundary.
  assert.equal(matchesQueryFilter(event, 'net 10.110', ''), false)
  assert.equal(matchesQueryFilter(event, 'laptop', 'blocked'), true)
  assert.equal(matchesQueryFilter(event, 'laptop', 'cache'), false)
  assert.equal(matchesQueryFilter({ ...event, client_name: undefined, route: undefined }, 'laptop', ''), false)
})
