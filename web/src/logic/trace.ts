export interface Attempt { route: { relay: string; resolver: string }; ms: number; won: boolean; error?: string }

const via = (a: Attempt) => [a.route.relay, a.route.resolver].filter(Boolean).join(' → ')

/** What the retry did, in one line. attempts[0] is the first route, [1] the retry. */
export function retryLine([first, retry]: Attempt[]): string {
  if (!first || !retry) return ''
  if (first.won) return `The first route answered; a retry through ${via(retry)} was also started.`
  // A route the retry overtook is cancelled; any other error is a failure of its own.
  const how = /deadline|timeout|timed out|canceled/i.test(first.error ?? 'canceled') ? 'did not answer in time' : 'failed'
  return retry.won
    ? `The first route (${via(first)}) ${how}; the retry took ${Math.round(retry.ms)} ms.`
    : `The first route (${via(first)}) ${how}, and so did the retry through ${via(retry)}.`
}

/** Why a traced lookup was asked again elsewhere, and how that ended. */
export interface Retry {
  first: Attempt['route']; first_verdict?: string; reason: string
  route?: Attempt['route']; verdict?: string; error?: string
}

export function retrySteps(r: Retry, final?: string): string[] {
  const name = (route: Attempt['route']) => [route.relay, route.resolver].filter(Boolean).join(' → ')
  const second = r.route
    ? `Retry through ${name(r.route)}${r.verdict ? `: ${r.verdict}` : ' answered'}.`
    : `No retry answer: ${r.error}.`
  return [
    `First route ${name(r.first)}: ${r.first_verdict ? `${r.first_verdict}, ` : ''}${r.reason}.`,
    second,
    ...(final ? [`Final verdict: ${final}.`] : []),
  ]
}

/** How a traced verdict was reached: the zones validated, then where it ended. */
export interface Chain {
  links: { zone: string; key_tag: number; algorithm: string }[]
  signatures?: { name: string; type: string; signer: string; key_tag: number; algorithm: string }[]
  end?: { zone: string; step: string; reason: string }
}

export function chainLines(c: Chain): string[] {
  return [
    ...c.links.map((l) => `${l.zone} validated: key ${l.key_tag}, ${l.algorithm}`),
    ...(c.signatures ?? []).map((s) => `${s.name} ${s.type} signed by ${s.signer}: key ${s.key_tag}, ${s.algorithm}`),
    ...(c.end ? [`Ends at ${c.end.zone || 'the response'} (${c.end.step}): ${c.end.reason}`] : []),
  ]
}
