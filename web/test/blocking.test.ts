import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { Blocklist, Catalog, CatalogEntry } from '../src/api.ts'
import {
  budgetUse, catalogList, listKind, pending, protectionName, sameProtections, searchCatalog, stateWords, subscription, toggleProtection, urlList,
} from '../src/logic/blocking.ts'

const entry = (id: string, group: string, name: string, description = '', allow = false): CatalogEntry =>
  ({ id, group, name, description, allow, homepage: `https://example.org/${id}`, url: `https://example.org/${id}.txt`, format: 'adblock' })
const pro = entry('pro', 'general', 'Pro Blocker', 'Ads and tracking')
const ok = entry('ok', 'other', 'Exceptions', 'Sites that ads break', true)
const catalog: Catalog = {
  groups: ['general', 'security', 'other'].map((id) => ({ id, name: id, description: '' })),
  lists: [ok, pro],
}
const list = (over: Partial<Blocklist>): Blocklist => ({ ...urlList([]), ...over })

test('Catalog search keeps group order, matches name and description, and drops empty groups', () => {
  const ids = (q: string) => searchCatalog(catalog, q).map((g) => [g.id, g.lists.map((e) => e.id)])
  assert.deepEqual(ids(''), [['general', ['pro']], ['other', ['ok']]])
  assert.deepEqual(ids('  ADS  '), [['general', ['pro']], ['other', ['ok']]])
  assert.deepEqual(ids('ads tracking'), [['general', ['pro']]])
  assert.deepEqual(ids('exceptions'), [['other', ['ok']]])
  assert.deepEqual(ids('nothing'), [])
})

test('a subscription is found by Catalog ID, and a name used by another list blocks it', () => {
  assert.equal(subscription([], pro), 'available')
  assert.equal(subscription([list({ catalog: 'pro', name: 'old name' })], pro), 'added')
  assert.equal(subscription([list({ name: 'Pro Blocker' })], pro), 'name-taken')
})

test('a Catalog subscription carries the snapshot and the Allowlist flag', () => {
  assert.deepEqual(catalogList(ok), {
    catalog: 'ok', name: 'Exceptions', url: 'https://example.org/ok.txt', format: 'adblock', allow: true, views: [], disabled: false,
  })
  assert.equal(urlList([list({ name: 'list-2' })]).name, 'list-3')
})

test('list kind tells by-URL, Catalog and orphaned lists apart', () => {
  assert.equal(listKind(list({}), catalog).kind, 'url')
  assert.deepEqual(listKind(list({ catalog: 'pro' }), catalog), { kind: 'catalog', entry: pro })
  assert.equal(listKind(list({ catalog: 'gone' }), catalog).kind, 'orphaned')
  assert.equal(listKind(list({ catalog: 'gone' }), undefined, true).kind, 'orphaned')
  assert.equal(listKind(list({ catalog: 'pro' }), undefined).kind, 'catalog')
})

test('states are words, and only active is green', () => {
  assert.deepEqual(Object.values(stateWords).map((s) => s.word), ['Off', 'Active', 'Waiting for download', 'Failed'])
  assert.deepEqual(Object.values(stateWords).filter((s) => s.tone === 'ok').map((s) => s.word), ['Active'])
  assert.equal(pending(false, false), '')
  assert.equal(pending(false, true), 'Turns on when saved')
  assert.equal(pending(true, false), 'Turns off when saved')
})

test('switching a Protection changes only that ID and returns to null when empty', () => {
  assert.deepEqual(toggleProtection(null, 'b', true), ['b'])
  assert.deepEqual(toggleProtection(['b', 'from-a-newer-peer'], 'a', true), ['b', 'from-a-newer-peer', 'a'])
  assert.deepEqual(toggleProtection(['a', 'from-a-newer-peer'], 'a', false), ['from-a-newer-peer'])
  assert.deepEqual(toggleProtection(['a'], 'a', true), ['a'])
  assert.equal(toggleProtection(['a'], 'a', false), null)
  assert.equal(protectionName([{ id: 'a', name: 'A name' }], 'a'), 'A name')
  assert.equal(protectionName(undefined, 'a'), 'a')
})

test('unsaved Protections are a change of IDs, not of order or of how empty is written', () => {
  assert.equal(sameProtections({ enabled: null }, { enabled: [] }), true)
  assert.equal(sameProtections({ enabled: ['a', 'b'] }, { enabled: ['b', 'a'] }), true)
  assert.equal(sameProtections({ enabled: null }, { enabled: ['a'] }), false)
  assert.equal(sameProtections({ enabled: ['a', 'from-a-newer-peer'] }, { enabled: ['a'] }), false)
})

test('the rule budget reads compactly', () => {
  assert.equal(budgetUse({ used: 1_570_000, limit: 5_000_000 }).text, '1.57M of 5M rules')
  assert.equal(budgetUse({ used: 0, limit: 5_000_000 }).text, '0 of 5M rules')
  assert.equal(budgetUse({ used: 4_500_000, limit: 5_000_000 }).nearlyFull, true)
  assert.equal(budgetUse({ used: 6, limit: 5 }).fraction, 1)
})
