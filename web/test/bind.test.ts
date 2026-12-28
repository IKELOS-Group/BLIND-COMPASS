import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { DNSRecord } from '../src/api.ts'
import { formatBindZone, fromBindRecords, mergeBindRecords } from '../src/logic/bind.ts'

const rr = (name: string, type: string, value: string, views: string[] | null = null, ttl = 300): DNSRecord =>
  ({ name, type, value, views, ttl })

test('BIND import shortens in-zone owners and single-name targets', () => {
  const views = ['lan']
  const parsed = [
    rr(' lab.example. ', ' ns ', 'Ns.LAB.example. ', null, 0),
    rr('Alias.lab.example.', 'cname', 'printer.lab.example.'),
    rr('_sip._tcp.lab.example.', 'SRV', '0 1 5060 phone.lab.example.'),
    rr('30.lab.example.', 'PTR', 'lab.example.'),
    rr('external.lab.example.', 'CNAME', 'target.other.net.'),
    rr('notlab.example.', 'TXT', ' "v=spf1 -all" '),
  ]
  const normalized = fromBindRecords(' LAB.Example.. ', parsed, views)
  assert.deepEqual(normalized, [
    rr('@', 'NS', 'Ns', ['lan']),
    rr('Alias', 'CNAME', 'printer', ['lan']),
    rr('_sip._tcp', 'SRV', '0 1 5060 phone.lab.example.', ['lan']),
    rr('30', 'PTR', 'lab.example.', ['lan']),
    rr('external', 'CNAME', 'target.other.net.', ['lan']),
    rr('notlab.example.', 'TXT', '"v=spf1 -all"', ['lan']),
  ])
  assert.notEqual(normalized[0].views, views)
  assert.notEqual(normalized[0].views, normalized[1].views)
  assert.deepEqual(fromBindRecords('lab.example', [rr('printer.lab.example.', 'A', '192.0.2.10')]),
    [rr('printer', 'A', '192.0.2.10', [])])
})

test('BIND merge skips duplicates, including within the import, and preserves distinct views and values', () => {
  const original = rr(' Printer ', ' a ', '192.0.2.10', ['tailnet', 'lan'])
  const otherView = rr('printer', 'A', '192.0.2.10', ['guest'])
  const otherValue = rr('printer', 'A', '192.0.2.11', ['lan', 'tailnet'])
  const existing = [original]
  assert.deepEqual(mergeBindRecords(existing, [
    rr('PRINTER', 'A', '192.0.2.10 ', ['lan', 'tailnet'], 60), otherView, otherValue, otherView,
  ]), { records: [original, otherView, otherValue], added: 2, skipped: 2 })
  assert.deepEqual(existing, [original])
  assert.deepEqual(original.views, ['tailnet', 'lan'])
  const apex = rr(' ', 'TXT', '"apex"')
  assert.deepEqual(mergeBindRecords([apex], [rr('@', 'TXT', '"apex"', [])]), { records: [apex], added: 0, skipped: 1 })
})

test('BIND replace drops old records and still deduplicates incoming records', () => {
  const old = rr('printer', 'A', '192.0.2.10')
  const next = rr('printer', 'A', '192.0.2.11')
  assert.deepEqual(mergeBindRecords([old], [next, next], true), { records: [next], added: 1, skipped: 1 })
})

test('BIND merge updates apex SOA in place for the same view set', () => {
  const soa = (serial: number, views: string[], ttl = 300) => rr('@', 'SOA', `ns hostmaster ${serial} 3600 600 86400 300`, views, ttl)
  const original = soa(1, ['lan', 'tailnet'])
  const updated = soa(2, ['tailnet', 'lan'])
  const newTTL = soa(2, ['lan', 'tailnet'], 60)
  const guest = soa(1, ['guest'])
  const printer = rr('printer', 'A', '192.0.2.10')
  assert.deepEqual(mergeBindRecords([original, printer], [updated, updated, guest, newTTL]),
    { records: [newTTL, printer, guest], added: 3, skipped: 1 })
  assert.deepEqual(mergeBindRecords([original], [updated, newTTL, guest], true),
    { records: [newTTL, guest], added: 3, skipped: 0 })
})

test('BIND export writes a zone header, aligned rows and relative, apex and external targets', () => {
  assert.equal(formatBindZone({ name: ' Lab.Example. ', records: [
    rr('lab.example.', ' ns ', 'ns'),
    rr('ns.LAB.EXAMPLE.', 'A', ' 192.0.2.10 '),
    rr('alias', 'CNAME', 'Lab.Example.', null, 60),
    rr('ptr', 'PTR', 'target.other.net.'),
    rr(' ', 'TXT', '"v=spf1 -all"', null, 0),
  ] }), [
    '$ORIGIN Lab.Example.',
    '$TTL 300',
    '@       300 IN NS     ns',
    'ns      300 IN A      192.0.2.10',
    'alias    60 IN CNAME  Lab.Example.',
    'ptr     300 IN PTR    target.other.net.',
    '@       300 IN TXT    "v=spf1 -all"',
    '',
  ].join('\n'))
})

test('BIND export adds view comments for all records and omits them for a specific view', () => {
  const zone = { name: 'lab.example', records: [
    rr('a', 'A', '192.0.2.1'),
    rr('b', 'A', '192.0.2.2', ['lan', 'tailnet']),
    rr('c', 'A', '192.0.2.3', ['guest']),
  ] }
  const header = '$ORIGIN lab.example.\n$TTL 300\n'
  const a = 'a   300 IN A      192.0.2.1\n'
  assert.equal(formatBindZone(zone), header + a + 'b   300 IN A      192.0.2.2 ; views: lan, tailnet\nc   300 IN A      192.0.2.3 ; views: guest\n')
  assert.equal(formatBindZone(zone, 'lan'), header + a + 'b   300 IN A      192.0.2.2\n')
  assert.equal(formatBindZone({ ...zone, records: zone.records.slice(1) }, 'other'), header + '; No records\n')
  assert.equal(formatBindZone({ ...zone, records: null }), header + '; No records\n')
})
