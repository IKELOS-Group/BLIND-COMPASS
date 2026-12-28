import { digest } from '../logic/events'
import { useFeed } from '../ui'
import { EventRow, eventTime, type Event } from '../vpn/events'

export function RecentEvents({ class: cls }: { class?: string }) {
  const events = useFeed<Event[]>('/events?limit=100', 4000)
  const { rows, needsAttention } = digest(events.data ?? [])
  return (
    <section class={`card ${cls ?? ''}`} aria-label="Recent events">
      <header class="pane-head justify-between">
        <h2>Recent events</h2>
        <a href="#/routes" class="touch inline-flex items-center text-[13px]">All events →</a>
      </header>
      <div class="py-1">
        {events.error && <p class="text-bad px-3.5">{events.error}</p>}
        {events.data && !events.data.length && <p class="text-muted px-3.5 py-1">Nothing has happened yet.</p>}
        {rows.length > 0 && (
          <ol>
            {!needsAttention && !events.error && (
              <li class="text-ok flex gap-2.5 px-3.5 py-0.5">
                <span aria-hidden="true">✓</span> Nothing needs attention
              </li>
            )}
            {rows.slice(0, 6).map((e) => (
              <EventRow key={e.id} event={e} suffix={e.routine ? (e.first !== e.last ? ` · since ${eventTime(e.first, false)}` : '') : undefined} />
            ))}
          </ol>
        )}
      </div>
    </section>
  )
}
