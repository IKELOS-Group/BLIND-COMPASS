import { useState } from 'preact/hooks'

export interface Event { kind?: string; code?: string; subject?: string; id: number; first: string; last: string; count: number; level: 'info' | 'warn' | 'error'; message: string }

export const eventTime = (t: string, seconds = true) =>
  new Date(t).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: seconds ? '2-digit' : undefined, hourCycle: 'h23' })
const marks = { info: ['·', 'text-muted', ''], warn: ['!', 'text-warn', 'Warning: '], error: ['✕', 'text-bad', 'Error: '] } as const

export function EventRow({ event: e, class: cls = '', suffix }: { event: Event; class?: string; suffix?: string }) {
  const [mark, colour, spoken] = marks[e.level]
  const detail = suffix ?? (e.count > 1 ? ` · ${e.count} times since ${eventTime(e.first, false)}` : '')
  return (
    <li class={`flex gap-2.5 px-3.5 py-0.5 ${cls}`}>
      <time class="text-muted flex-none font-mono text-[12.5px] leading-5" dateTime={e.last}>
        {eventTime(e.last)}
      </time>
      <span aria-hidden="true" class={`w-2.5 flex-none text-center font-semibold ${colour}`}>
        {mark}
      </span>
      <span class="min-w-0 [overflow-wrap:anywhere]">
        <span class="sr-only">{spoken}</span>
        <span class={e.level === 'info' ? '' : colour}>{e.message}</span>
        {detail && <span class="text-muted text-xs">{detail}</span>}
      </span>
    </li>
  )
}

/** Events as given. Past `phoneLimit` rows are left out on a phone. */
export function EventList({ events, phoneLimit = Infinity }: { events: Event[]; phoneLimit?: number }) {
  return (
    <ol>
      {events.map((e, i) => <EventRow key={e.id} event={e} class={i >= phoneLimit ? 'max-rail:hidden' : ''} />)}
    </ol>
  )
}

const ON_PHONE = 20

export function Events({ events, error }: { events: Event[]; error: string }) {
  const [all, setAll] = useState(false)
  return (
    <section class="pane area-events" aria-label="Events" id="panel-events">
      <header class="pane-head">
        <h2>Events</h2>
        <span class="text-muted text-xs">newest first</span>
      </header>
      <div class="relative min-h-0 flex-1 overflow-auto py-1" tabIndex={0} role="region" aria-label="Event list">
        {error && <p class="text-bad px-3.5">{error}</p>}
        {!events.length && !error && <p class="text-muted px-3.5 py-1">Nothing has happened yet.</p>}
        <EventList events={events} phoneLimit={all ? undefined : ON_PHONE} />
        {!all && events.length > ON_PHONE && (
          <button type="button" class="btn btn-quiet rail:hidden! w-full" onClick={() => setAll(true)}>
            Show all {events.length} events
          </button>
        )}
      </div>
    </section>
  )
}
