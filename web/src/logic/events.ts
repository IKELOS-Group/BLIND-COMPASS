import type { Event } from '../vpn/events'

// Benchmark verdicts from upstream.routeEvent. Live lookup failures still need attention.
const slow = [' is over the latency limit.', 'are over the latency limit.'] as const
const verdicts = [
  [' passed its tests and is ready for lookups.', 'passed their tests and are ready for lookups.'],
  slow,
  [' lost one or more test lookups.', 'lost one or more test lookups.'],
  [' did not validate a signed test name.', 'did not validate a signed test name.'],
  [' could not complete its tests.', 'could not complete their tests.'],
] as const

type DigestedEvent = Event & { routine?: true }

// Go timestamps can differ within the same JavaScript millisecond.
const fraction = (time: string) => time.match(/\.\d+/)?.[0] ?? ''
const earlier = (a: string, b: string) => {
  const delta = Date.parse(a) - Date.parse(b)
  return delta < 0 || (delta === 0 && fraction(a) < fraction(b))
}

export function digest(events: readonly Event[]) {
  const rows: DigestedEvent[] = []
  const groups = new Map<string, { row: DigestedEvent; routes: Set<string> }>()
  let needsAttention = false
  for (const event of events) {
    // Latency messages carry measurements that can change between probes.
    const measured = event.kind === 'route' && event.code === 'slow' && event.subject
    const verdict = measured ? slow : verdicts.find(([suffix]) => event.message.length > suffix.length && event.message.endsWith(suffix))
    if (!verdict) {
      rows.push(event)
      if (event.level !== 'info') needsAttention = true
      continue
    }

    const [suffix, plural] = verdict
    const route = measured || event.message.slice(0, -suffix.length)
    let group = groups.get(suffix)
    if (!group) {
      const row: DigestedEvent = { ...event, routine: true, level: 'info', count: 1 }
      group = { row, routes: new Set([route]) }
      groups.set(suffix, group)
      rows.push(row)
      continue
    }

    const { row, routes } = group
    routes.add(route)
    row.count = routes.size
    if (row.count > 1) row.message = `${row.count} routes ${plural}`
    if (earlier(event.first, row.first)) row.first = event.first
    if (earlier(row.last, event.last)) row.last = event.last
  }
  return { rows, needsAttention }
}
