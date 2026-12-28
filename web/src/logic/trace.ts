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
