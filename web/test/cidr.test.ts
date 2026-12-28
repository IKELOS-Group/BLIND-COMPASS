import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { Listener, View } from '../src/api.ts'
import { buildViewPresets, compareSimResults, ipInCidr, matchView, parseCidr, parseIp, parseRrLine } from '../src/logic/cidr.ts'

const view = (name: string, client_cidrs: string[] | null = null, listeners: string[] | null = null): View =>
  ({ name, client_cidrs, listeners, action: 'allow', no_blocking: false, no_upstream: false })
const listener = (name: string): Listener => ({ name, protocol: 'dns', address: '127.0.0.1:53' })

test('masks IPv4 host bits and matches /0, /24, /31, and /32', () => {
  assert.deepEqual(parseCidr('10.110.20.55/24'), parseCidr('10.110.20.0/24'))
  assert.equal(ipInCidr('255.255.255.255', '10.110.20.55/0'), true)
  assert.equal(ipInCidr('10.110.20.0', '10.110.20.55/24'), true)
  assert.equal(ipInCidr('10.110.21.0', '10.110.20.55/24'), false)
  assert.equal(ipInCidr('192.0.2.4', '192.0.2.5/31'), true)
  assert.equal(ipInCidr('192.0.2.5', '192.0.2.5/31'), true)
  assert.equal(ipInCidr('192.0.2.6', '192.0.2.5/31'), false)
  assert.equal(ipInCidr('192.0.2.5', '192.0.2.5/32'), true)
  assert.equal(ipInCidr('192.0.2.4', '192.0.2.5/32'), false)
})

test('parses compressed IPv6, masks host bits, and matches scoped and mapped clients as the daemon does', () => {
  assert.deepEqual(parseIp('2001:db8::'), parseIp('2001:0DB8:0:0:0:0:0:0'))
  assert.deepEqual(parseIp('::ffff:192.0.2.1'), parseIp('0:0:0:0:0:ffff:c000:201'))
  assert.deepEqual(parseIp('fe80::1%eth0'), parseIp('fe80::1'))
  assert.deepEqual(parseCidr('2001:db8:f00::1/32'), parseCidr('2001:db8::/32'))
  assert.equal(ipInCidr('ffff::1', '::/0'), true)
  assert.equal(ipInCidr('192.0.2.1', '::/0'), false)
  assert.equal(ipInCidr('::1', '::1/128'), true)
  assert.equal(ipInCidr('::', '::1/128'), false)
  assert.equal(ipInCidr('2001:db8:9::1', '2001:db8::/32'), true)
  assert.equal(ipInCidr('2001:db9::1', '2001:db8::/32'), false)
  assert.equal(ipInCidr('::ffff:192.0.2.1', '192.0.2.0/24'), true)
  assert.equal(ipInCidr('::ffff:192.0.2.1', '::/0'), false)
  assert.equal(ipInCidr('192.0.2.1', '::ffff:192.0.2.23/120'), true)
  assert.equal(ipInCidr('198.51.100.1', '::ffff:192.0.2.23/120'), false)
  assert.equal(ipInCidr('192.0.2.1', '::ffff:0:0/96'), true)
})

test('rejects invalid IPv4, IPv6, and CIDR input', () => {
  for (const ip of ['', '1.2.3', '1.2.3.4.5', '256.0.0.1', '01.2.3.4', '1.2.3.-1', '1.2.3.4%eth0', '[::1]', '1::2::3', ':::1', '1:2:3:4:5:6:7:8::', '12345::', '::ffff:192.0.2.256', '::ffff:192.0.2.1:0', '::1%']) {
    assert.equal(parseIp(ip), null, ip)
  }
  for (const cidr of ['1.2.3.4', '1.2.3.4/33', '1.2.3.4/-1', '1.2.3.4/00', '1.2.3.4/2.5', '::/129', '::/0/1', 'fe80::1%eth0/64', '::1/']) {
    assert.equal(parseCidr(cidr), null, cidr)
  }
  assert.equal(ipInCidr('invalid', '0.0.0.0/0'), false)
  assert.equal(ipInCidr('192.0.2.1', 'invalid'), false)
})

test('uses the exact address for host routes and tries both IPs on two-address CIDRs', () => {
  const views = [view('v4-host', ['192.0.2.4/32']), view('v4-pair', ['192.0.2.5/31']), view('v6-host', ['2001:db8::/128']), view('v6-pair', ['2001:db8::1/127'])]
  const presets = buildViewPresets(views, [])
  assert.deepEqual(presets.map((p) => p.clientIp), ['192.0.2.4', '192.0.2.5', '2001:db8::', '2001:db8::1'])
  assert.deepEqual(presets.map((p) => matchView(views, p.clientIp, p.listener)), [0, 1, 2, 3])
})

test('skips a preferred IP intercepted by a narrower earlier CIDR', () => {
  const views = [view('host', ['10.110.20.1/32']), view('subnet', ['10.110.20.55/24'])]
  const presets = buildViewPresets(views, [listener('lan')])
  assert.equal(presets[1].clientIp, '10.110.20.2')
  assert.equal(presets[1].shadowedBy, undefined)
  assert.equal(matchView(views, presets[1].clientIp, presets[1].listener, [listener('lan')]), 1)
})

test('checks range boundaries before marking a view shadowed', () => {
  const views = [view('cover most', ['2001:db8::/125', '2001:db8::8/126', '2001:db8::c/127', '2001:db8::e/128']), view('last IP', ['2001:db8::/124'])]
  const preset = buildViewPresets(views, [])[1]
  assert.equal(preset.clientIp, '2001:db8::f')
  assert.equal(preset.shadowedBy, undefined)
  assert.equal(matchView(views, preset.clientIp, preset.listener), 1)
})

test('checks listener scope and picks the first admitting listener in auto mode', () => {
  const listeners = [listener('lan'), listener('tail')]
  const views = [view('lan-only', ['192.0.2.0/24'], ['lan']), view('everywhere', ['192.0.2.0/24']), view('tail-only', ['198.51.100.0/24'], ['tail'])]
  const presets = buildViewPresets(views, listeners)
  assert.deepEqual(presets.map((p) => p.listener), ['lan', 'tail', 'tail'])
  assert.deepEqual(presets.map((p) => p.shadowedBy), [undefined, undefined, undefined])
  assert.equal(matchView(views, '192.0.2.1', '', listeners), 0)
  assert.equal(matchView(views, '192.0.2.1', 'tail', listeners), 1)
  assert.equal(matchView(views, '198.51.100.1', '', listeners), 2)
  assert.equal(matchView(views, '198.51.100.1', 'lan', listeners), -1)
  assert.equal(matchView(views, '203.0.113.1', '', listeners), -1)
})

test('keeps a representative preset and names the earlier view when fully shadowed', () => {
  const listeners = [listener('lan')]
  const views = [view('catch-all'), view('subnet', ['192.0.2.0/24'], ['lan'])]
  assert.deepEqual(buildViewPresets(views, listeners)[1], {
    name: 'subnet', index: 1, clientIp: '192.0.2.1', listener: 'lan', shadowedBy: 'catch-all',
  })
  const covered = [view('first half', ['192.0.2.0/25']), view('second half', ['192.0.2.128/25']), view('whole', ['192.0.2.0/24'])]
  assert.equal(buildViewPresets(covered, [])[2].shadowedBy, 'first half')
})

test('parses tab and space separated records, preserves TXT data and falls back to malformed raw lines', () => {
  const txt = 'note.example.\t60\tIN\tTXT\t"two  spaces" "tail"'
  assert.deepEqual(parseRrLine(txt), { name: 'note.example.', ttl: '60', cls: 'IN', type: 'TXT', data: '"two  spaces" "tail"', raw: txt })
  assert.equal(parseRrLine('example. 86400 IN MX 10 mail.example.').data, '10 mail.example.')
  assert.equal(parseRrLine('with\\ space.example. 60 IN A 192.0.2.1').name, 'with\\ space.example.')
  assert.deepEqual(parseRrLine('invalid record'), { name: '', ttl: '', cls: '', type: '', data: '', raw: 'invalid record' })
})

test('compares answer records regardless of order or TTL and reports different views and sources', () => {
  const a = {
    dropped: false,
    event: { rcode: 'NOERROR', view: 'lan', source: 'authoritative' },
    answer: ['zone.example. 60 IN A 192.0.2.1', 'zone.example. 30 IN A 192.0.2.2'],
  }
  const reordered = { ...a, answer: ['zone.example.\t300\tIN\tA\t192.0.2.2', 'zone.example. 1 IN A 192.0.2.1'] }
  assert.deepEqual(compareSimResults(a, reordered), { sameAnswer: true, summary: 'Same answer' })
  assert.deepEqual(compareSimResults(a, { ...reordered, event: { ...a.event, view: 'tailnet' } }),
    { sameAnswer: true, summary: 'Same answer via different views' })
  assert.deepEqual(compareSimResults(a, { ...a, answer: [], event: { ...a.event, view: 'tailnet' } }),
    { sameAnswer: false, summary: 'Different views matched (lan vs tailnet) and answers differ' })
  assert.deepEqual(compareSimResults(a, { ...a, event: { ...a.event, source: 'upstream' } }),
    { sameAnswer: true, summary: 'Same answer via different sources (authoritative vs upstream)' })
})

test('distinguishes dropped queries, refusal, and different response codes with empty records', () => {
  const a = { dropped: false, event: { rcode: 'NOERROR', view: 'lan', source: 'authoritative' }, answer: [] }
  assert.deepEqual(compareSimResults(a, { ...a, event: { ...a.event, rcode: 'REFUSED' } }),
    { sameAnswer: false, summary: 'Client B was refused while Client A resolved NOERROR' })
  assert.deepEqual(compareSimResults(a, { ...a, dropped: true }),
    { sameAnswer: false, summary: 'Client B was dropped while Client A resolved NOERROR' })
  assert.equal(compareSimResults(a, { ...a, event: { ...a.event, rcode: 'NXDOMAIN' } }).sameAnswer, false)
})
