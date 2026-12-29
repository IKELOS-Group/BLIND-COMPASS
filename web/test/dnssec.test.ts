import assert from 'node:assert/strict'
import { test } from 'node:test'
import { attemptsByName, bogusErrors, dnssecStatus, dnssecTooltip, edeLabel, type DNSSECAttempt } from '../src/logic/dnssec.ts'

test('only a local verdict drives the DNSSEC badge', () => {
  assert.equal(dnssecStatus({ verdict: 'secure' }), 'secure')
  assert.equal(dnssecStatus({ verdict: 'insecure' }), 'insecure')
  assert.equal(dnssecStatus({ verdict: 'bogus', ad: true }), 'bogus')
  assert.equal(dnssecStatus({ ad: true, ede: [6] }), null)
  assert.equal(bogusErrors({ verdict: 'bogus', ede: [7, 999] }), 'signature expired, code 999')
  assert.equal(bogusErrors({ verdict: 'insecure', ede: [6] }), '')
})

test('every extended error code can be rendered', () => {
  assert.equal(edeLabel(15), '15: blocked')
  assert.equal(edeLabel(999), '999: other extended error')
  assert.equal(dnssecTooltip({}), '')
  assert.equal(dnssecTooltip({ do: true, ede: [3] }), 'DO yes · CD no · AD no\nExtended error 3: stale answer')
})

test('attemptsByName groups attempts, names the leaking route and never counts a missing reply as a pass', () => {
  const route = { tunnel_name: 'se-sto', relay: 'relay-one', resolver: 'res-one' }
  const bogus = (rcode: string, extra: Partial<DNSSECAttempt> = {}): DNSSECAttempt =>
    ({ name: 'bogus.test', expected_rcode: 'SERVFAIL', rcode, ad: false, route, ...extra })
  const [leak] = attemptsByName([bogus('SERVFAIL', { ede: [6] }), bogus('NOERROR'), bogus('NOERROR')])
  assert.deepEqual(leak, {
    name: 'bogus.test', expected: 'SERVFAIL', got: 'SERVFAIL, NOERROR ×2', attempts: 3, verdict: 'leaked',
    leaks: ['se-sto → relay-one → res-one ×2'], codes: [6],
  })
  const silent = attemptsByName([bogus('SERVFAIL', { route: undefined })])[0]
  assert.equal(silent.verdict, 'no reply')
  assert.equal(silent.got, 'no reply')
  assert.equal(attemptsByName([bogus('NXDOMAIN')])[0].verdict, 'unexpected')
  assert.equal(attemptsByName([bogus('SERVFAIL')])[0].verdict, 'ok')
})
