// Pure helpers that word the DNSSEC fields of a lookup and of the self-test.

export const dnssecVerdicts = ['secure', 'insecure', 'bogus'] as const
export type DNSSECVerdict = typeof dnssecVerdicts[number]

/** The query flags and the local DNSSEC verdict on the reply. */
export interface DNSSECOutcome { do?: boolean; cd?: boolean; ad?: boolean; verdict?: DNSSECVerdict; ede?: number[] }

// Extended DNS Error codes from RFC 8914 and subsequent registrations.
const edeLabels: Record<number, string> = {
  0: 'other extended error',
  1: 'unsupported DNSKEY algorithm',
  2: 'unsupported DS digest type',
  3: 'stale answer',
  4: 'forged answer',
  5: 'DNSSEC indeterminate',
  6: 'DNSSEC bogus',
  7: 'signature expired',
  8: 'signature not yet valid',
  9: 'DNSKEY missing',
  10: 'RRSIGs missing',
  11: 'no zone signing key bit set',
  12: 'NSEC missing',
  13: 'cached error',
  14: 'not ready',
  15: 'blocked',
  16: 'censored',
  17: 'filtered',
  18: 'prohibited',
  19: 'stale NXDOMAIN answer',
  20: 'not authoritative',
  21: 'not supported',
  22: 'no reachable authority',
  23: 'network error',
  24: 'invalid data',
  25: 'signature expired before becoming valid',
  26: 'too early',
  27: 'unsupported NSEC3 iterations',
}

export const edeLabel = (code: number): string => edeLabels[code] ? `${code}: ${edeLabels[code]}` : `${code}: other extended error`

export function dnssecStatus({ verdict }: DNSSECOutcome): DNSSECVerdict | null {
  return verdict && dnssecVerdicts.includes(verdict) ? verdict : null
}

export function bogusErrors({ verdict, ede }: DNSSECOutcome): string {
  return verdict === 'bogus' ? (ede ?? []).map((code) => edeLabels[code] ?? `code ${code}`).join(', ') : ''
}

/** Flags and every extended error, one per line, for a tooltip; empty when the event carries none. */
export function dnssecTooltip({ do: dnssecOK, cd, ad, ede }: DNSSECOutcome): string {
  if (!dnssecOK && !cd && !ad && !ede?.length) return ''
  return [dnssecFlags({ do: dnssecOK, cd, ad }), ...(ede ?? []).map((c) => `Extended error ${edeLabel(c)}`)].join('\n')
}

const yes = (v?: boolean) => (v ? 'yes' : 'no')
export const dnssecFlags = (o: DNSSECOutcome): string => `DO ${yes(o.do)} · CD ${yes(o.cd)} · AD ${yes(o.ad)}`

export interface DNSSECAttempt {
  name: string; expected_rcode: string; rcode: string; ad: boolean; ede?: number[]
  route?: { tunnel_name: string; relay: string; resolver: string }; error?: string
}
export interface DNSSECTestResult { status: 'ok' | 'bad' | 'incomplete' | 'could_not_run'; summary: string; leaked: number; attempts: DNSSECAttempt[] | null }

export interface NameOutcome {
  name: string; expected: string; got: string; attempts: number
  verdict: 'ok' | 'leaked' | 'unexpected' | 'no reply'
  /** Routes that returned a bogus answer, and how often. */
  leaks: string[]
  codes: number[]
}

const counted = (values: string[]) =>
  [...new Set(values)].map((v) => {
    const n = values.filter((x) => x === v).length
    return n > 1 ? `${v} ×${n}` : v
  })

/**
 * The self-test by name. An attempt without a route got no upstream reply: the
 * daemon makes up its SERVFAIL, which must not read as a rejected bogus answer.
 */
export function attemptsByName(attempts: readonly DNSSECAttempt[]): NameOutcome[] {
  return [...new Set(attempts.map((a) => a.name))].map((name) => {
    const mine = attempts.filter((a) => a.name === name)
    const expected = mine[0].expected_rcode
    const leaked = mine.filter((a) => a.route && expected === 'SERVFAIL' && a.rcode === 'NOERROR')
    return {
      name,
      expected,
      got: counted(mine.map((a) => (a.route ? a.rcode : 'no reply'))).join(', '),
      attempts: mine.length,
      verdict: leaked.length ? 'leaked'
        : mine.some((a) => a.route && a.rcode !== expected) ? 'unexpected'
          : mine.some((a) => !a.route) ? 'no reply' : 'ok',
      leaks: counted(leaked.map((a) => [a.route!.tunnel_name, a.route!.relay, a.route!.resolver].filter(Boolean).join(' → '))),
      codes: [...new Set(mine.flatMap((a) => a.ede ?? []))],
    }
  })
}
