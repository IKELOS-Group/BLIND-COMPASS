import assert from 'node:assert/strict'
import { test } from 'node:test'
import { digest } from '../src/logic/events.ts'
import type { Event } from '../src/vpn/events.tsx'

const at = (second: string) => `2026-01-01T00:00:${second}Z`
const event = (id: number, message: string, over: Partial<Event> = {}): Event => {
  const time = at(String(id).padStart(2, '0'))
  return { id, message, first: time, last: time, level: 'warn', count: 1, ...over }
}

test('groups each benchmark verdict at its newest member and keeps the full time range', () => {
  const newest = event(6, 'relay → resolver is over the latency limit.', { first: at('04') })
  const unrelated = event(5, 'Settings applied', { level: 'info' })
  const passed = event(4, 'resolver passed its tests and is ready for lookups.', { level: 'info' })
  const older = event(3, 'other-resolver is over the latency limit.', { first: at('01'), count: 7 })
  const otherPassed = event(2, 'relay → other-resolver passed its tests and is ready for lookups.', { level: 'info' })
  const { rows, needsAttention } = digest([newest, unrelated, passed, older, otherPassed])

  assert.deepEqual(rows, [
    { ...newest, first: at('01'), count: 2, level: 'info', routine: true, message: '2 routes are over the latency limit.' },
    unrelated,
    { ...passed, first: otherPassed.first, count: 2, routine: true, message: '2 routes passed their tests and are ready for lookups.' },
  ])
  assert.equal(needsAttention, false)
  assert.equal(newest.first, at('04'))
  assert.equal(newest.level, 'warn')
})

test('counts distinct route subjects and keeps a single route message verbatim', () => {
  const newest = event(3, 'resolver is over the latency limit.', { count: 9, first: at('01.123456789') })
  const repeat = event(2, newest.message, { count: 4, first: at('01.1234') })
  const relayed = event(1, 'relay → resolver is over the latency limit.')

  assert.deepEqual(digest([newest, repeat]).rows, [
    { ...newest, first: repeat.first, count: 1, level: 'info', routine: true },
  ])
  assert.equal(digest([newest, repeat, relayed]).rows[0].count, 2)
})

test('different latency measurements for one route still count as one route', () => {
  const fields = { kind: 'route', code: 'slow', subject: 'relay → resolver' }
  const newest = event(3, 'relay → resolver took 153 ms (median), over the 90 ms limit.', fields)
  const repeat = event(2, 'relay → resolver took 160 ms (median), over the 90 ms limit.', fields)
  const other = event(1, 'relay → other took 180 ms (median), over the 90 ms limit.', { ...fields, subject: 'relay → other' })
  assert.equal(digest([newest, repeat]).rows[0].message, newest.message)
  const { rows, needsAttention } = digest([newest, repeat, other])
  assert.equal(rows.length, 1)
  assert.equal(rows[0].message, '2 routes are over the latency limit.')
  assert.equal(needsAttention, false)
})

test('quietly groups the other benchmark rejection verdicts', () => {
  for (const [suffix, plural] of [
    ['lost one or more test lookups.', 'lost one or more test lookups.'],
    ['did not validate a signed test name.', 'did not validate a signed test name.'],
    ['could not complete its tests.', 'could not complete their tests.'],
  ]) {
    const newest = event(3, `relay → first ${suffix}`)
    const older = event(2, `second ${suffix}`)
    assert.deepEqual(digest([newest, older]), {
      rows: [{ ...newest, message: `2 routes ${plural}`, first: older.first, count: 2, level: 'info', routine: true }],
      needsAttention: false,
    })
  }
})

test('passes other events through in order and flags warnings or errors', () => {
  const info = event(3, 'Settings applied', { level: 'info', count: 2 })
  const warning = event(2, 'relay → resolver was quarantined after repeated lookup failures.', { count: 5 })
  const error = event(1, 'Every route is over the 90 ms limit.', { level: 'error' })
  assert.deepEqual(digest([info, warning, error]), { rows: [info, warning, error], needsAttention: true })
  assert.equal(digest([info, warning]).needsAttention, true)
  assert.equal(digest([info, error]).needsAttention, true)
  assert.equal(digest([info]).needsAttention, false)
  assert.deepEqual(digest([]), { rows: [], needsAttention: false })
})
