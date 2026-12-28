import assert from 'node:assert/strict'
import { test } from 'node:test'
import { apiPath, pauseResultWords, summaryAge } from '../src/logic/pair.ts'

test('per-Node reads and actions use the selected Node, preserving query parameters', () => {
  assert.equal(apiPath('GET', '/status'), '/api/v1/status')
  assert.equal(apiPath('GET', '/status', 'this'), '/api/v1/status')
  assert.equal(apiPath('GET', '/queries?limit=200', 'peer'), '/api/v1/peer/queries?limit=200')
  assert.equal(apiPath('GET', '/protections/example/entries', 'peer'), '/api/v1/peer/protections/example/entries')
  assert.equal(apiPath('POST', '/lists/refresh', 'peer'), '/api/v1/peer/lists/refresh')
  assert.equal(apiPath('POST', '/cache/flush', 'peer'), '/api/v1/peer/cache/flush')
  assert.equal(apiPath('GET', '/config', 'peer'), '/api/v1/peer/config')
  assert.equal(apiPath('GET', '/reverse-resolvers', 'peer'), '/api/v1/peer/reverse-resolvers')
  assert.equal(apiPath('PUT', '/config/telemetry', 'peer'), '/api/v1/peer/config/telemetry')
})

test('shared settings and local-only routes stay on This Node', () => {
  for (const [method, path] of [
    ['PUT', '/config/cache'], ['PUT', '/config/ha'], ['PATCH', '/config/auth'], ['POST', '/config/apply?dry_run=1'],
    ['POST', '/rules/block'], ['POST', '/wireguard/import'], ['DELETE', '/pauses'], ['GET', '/pair'],
    ['GET', '/ha'], ['GET', '/auth/session'], ['DELETE', '/tokens/id'], ['GET', '/queries/stream'],
    ['GET', '/archive/status'], ['POST', '/archive/search'], ['GET', '/config/export?secrets=sealed'],
  ]) {
    assert.equal(apiPath(method, path, 'peer'), '/api/v1' + path)
  }
})

test('summary ages handle units, invalid times and clocks ahead of the browser', () => {
  const lastSeen = '2026-12-28T00:00:00Z'
  const time = Date.parse(lastSeen)
  assert.equal(summaryAge(lastSeen, time - 5000), 'just now')
  assert.equal(summaryAge(lastSeen, time + 999), 'just now')
  assert.equal(summaryAge(lastSeen, time + 1000), '1 second ago')
  assert.equal(summaryAge(lastSeen, time + 59000), '59 seconds ago')
  assert.equal(summaryAge(lastSeen, time + 119000), '1 minute ago')
  assert.equal(summaryAge(lastSeen, time + 7200000), '2 hours ago')
  assert.equal(summaryAge(lastSeen, time + 86400000), '1 day ago')
  assert.equal(summaryAge('0001-01-01T00:00:00Z', time), 'age unknown')
  assert.equal(summaryAge('', time), 'age unknown')
})

test('pause and resume report success or failure for each Node in the response', () => {
  assert.deepEqual(pauseResultWords({ this: { ok: true }, pauses: [] }, 'pause'), ['This Node: Blocking paused.'])
  assert.deepEqual(pauseResultWords({ this: { ok: true }, peer: { ok: true }, pauses: [] }, 'resume'), [
    'This Node: Blocking resumed.', 'Peer: Blocking resumed.',
  ])
  assert.deepEqual(pauseResultWords({ this: { ok: true }, peer: { ok: false, error: 'Peer is unreachable' }, pauses: [] }, 'pause'), [
    'This Node: Blocking paused.', 'Peer: Could not pause blocking. Peer is unreachable',
  ])
  assert.deepEqual(pauseResultWords({ this: { ok: false }, pauses: [] }, 'resume'), ['This Node: Could not resume blocking.'])
})
