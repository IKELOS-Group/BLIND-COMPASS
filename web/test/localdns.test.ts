import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { Zone } from '../src/api.ts'
import { renameViewReferences, viewReferenceCounts } from '../src/logic/localdns.ts'

function zones(): Zone[] {
  const zone = { name: 'lab.example', policy: 'authoritative', file: '', raw: '', auto_ptr: false }
  return [
    { ...zone, views: ['lan', 'lan', 'guest'], records: [
      { name: '@', type: 'A', ttl: 300, value: '192.0.2.1', views: ['lan'] },
      { name: 'www', type: 'CNAME', ttl: 300, value: '@', views: null },
      { name: 'vpn', type: 'A', ttl: 300, value: '192.0.2.2', views: ['tailnet', 'lan-only'] },
    ] },
    { ...zone, views: ['tailnet'], records: null },
  ]
}

test('view references count each zone and record once, including same-name zones', () => {
  assert.deepEqual(viewReferenceCounts(zones()), new Map([
    ['lan', 2], ['guest', 1], ['tailnet', 2], ['lan-only', 1],
  ]))
})

test('renaming a view rewrites exact zone and record references and preserves all-view scopes', () => {
  const original = zones()
  const next = renameViewReferences(original, 'lan', 'private')
  assert.deepEqual(next[0].views, ['private', 'private', 'guest'])
  assert.deepEqual(next[0].records?.map((r) => r.views), [['private'], null, ['tailnet', 'lan-only']])
  assert.deepEqual(next[1], original[1])
  assert.deepEqual(original, zones())
})
