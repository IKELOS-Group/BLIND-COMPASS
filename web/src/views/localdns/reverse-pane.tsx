import type { ReverseResolver, ReverseResolverStatus } from '../../api'
import { usePair } from '../../pair'
import { Field, ListInput, Loading, RemoveButton, replaced, State, Text, useFeed } from '../../ui'
import type { DnsDraft } from '../dnsdraft'
import { pillClass } from './pills'

function canonEndpoint(raw: string): string {
  const s = raw.trim().toLowerCase()
  if (!s) return ''
  if (s.startsWith('[')) return s.endsWith(']') ? `${s}:53` : s
  const colons = s.split(':').length - 1
  if (colons === 0) return `${s}:53`
  if (colons > 1) return `[${s}]:53`
  return s
}

export function ReversePane({ d, active }: { d: DnsDraft; active: boolean }) {
  const { pair, paired } = usePair()
  const peerUp = paired && !!pair?.peer?.reachable
  const here = useFeed<ReverseResolverStatus[]>('/reverse-resolvers', 10000, 'this', active)
  const there = useFeed<ReverseResolverStatus[]>('/reverse-resolvers', 10000, 'peer', active && peerUp)
  const nodes = [{ name: 'This Node', feed: here }, ...(peerUp ? [{ name: 'Peer', feed: there }] : [])]
  const loaded = !!d.draft
  const rules = d.draft?.reverse_resolvers ?? []

  const move = (i: number, by: -1 | 1) => {
    const next = [...rules]
    next[i] = rules[i + by]
    next[i + by] = rules[i]
    d.set({ reverse_resolvers: next })
  }

  return (
    <section class="card @container" aria-label="Reverse resolvers">
      <header class="pane-head justify-between py-3">
        <div class="min-w-0">
          <h2>Reverse resolvers</h2>
          <p class="text-muted text-xs">The first matching rule wins</p>
        </div>
        <button type="button" class="btn btn-sm" disabled={!loaded || d.sharedReadOnly} onClick={() => d.set({ reverse_resolvers: [...rules, { address: '', cidrs: [] }] })}>
          Add Reverse Resolver
        </button>
      </header>
      <p class="text-muted border-line border-b px-3.5 py-2.5 text-xs">
        Local zones (<code>auto_ptr</code>, <code>.in-addr.arpa</code> and <code>.ip6.arpa</code>) answer from memory first. A <strong>Reverse Resolver</strong> is a DNS server
        on your network, such as a LAN DHCP router or Tailscale’s <code>100.100.100.100</code>. A Node asks it over the host network, only about private, local or CGNAT
        client addresses, to put a hostname on recorded lookups. DNS replies never wait for it.
      </p>
      {!loaded && <div class="p-4"><Loading error={d.loadError} /></div>}
      {nodes.map(({ name, feed }) => feed.error && (
        <p key={name} class="text-warn px-3.5 py-2 text-xs" role="status">{name}: runtime status unavailable ({feed.error})</p>
      ))}
      {loaded && rules.length === 0 && <p class="text-muted px-3.5 py-3">No Reverse Resolvers. Only local zones name client addresses.</p>}
      <ol aria-label="Reverse Resolver priority">
        {rules.map((rule, i) => {
          const prefix = `reverse_resolvers[${i}]`
          const errors = d.fields.filter((f) => f.path.startsWith(prefix))
          const addressErrors = errors.filter((f) => f.path === `${prefix}.address`)
          const cidrErrors = errors.filter((f) => f.path.startsWith(`${prefix}.cidrs`))
          const otherErrors = errors.filter((f) => !addressErrors.includes(f) && !cidrErrors.includes(f))
          const set = (part: Partial<ReverseResolver>) => d.set({ reverse_resolvers: replaced(rules, i, { ...rule, ...part }) })
          const canon = canonEndpoint(rule.address)
          const skipped = canon ? nodes.flatMap(({ name, feed }) => {
            const reason = feed.data?.find((s) => canonEndpoint(s.address) === canon && s.skipped)?.skipped
            return reason ? [{ name, reason }] : []
          }) : []
          return (
            <li key={i} class={`border-b border-l-2 border-line p-3.5 last:border-b-0 ${errors.length ? 'border-l-bad' : 'border-l-transparent'}`}>
              <div class="mb-2 flex flex-wrap items-center justify-between gap-2">
                <span class={`${pillClass} border-line bg-elevated font-mono text-muted`}>#{i + 1}</span>
                <div class="flex items-center gap-0.5">
                  {rules.length > 1 && (
                    <>
                      <button type="button" class="btn btn-quiet px-2!" aria-label={`Move Reverse Resolver ${i + 1} up`} disabled={d.sharedReadOnly || i === 0} onClick={() => move(i, -1)}>↑</button>
                      <button type="button" class="btn btn-quiet px-2!" aria-label={`Move Reverse Resolver ${i + 1} down`} disabled={d.sharedReadOnly || i === rules.length - 1} onClick={() => move(i, 1)}>↓</button>
                    </>
                  )}
                  <RemoveButton quiet what={`Reverse Resolver ${rule.address || `#${i + 1}`}`} disabled={d.sharedReadOnly} onClick={() => d.set({ reverse_resolvers: replaced(rules, i) })} />
                </div>
              </div>
              <fieldset class="grid min-w-0 gap-3 @[36rem]:grid-cols-2" disabled={d.sharedReadOnly}>
                <div class="min-w-0">
                  <Field label="Address">
                    <Text value={rule.address} onChange={(address) => set({ address })} placeholder="10.110.20.1:53 or 100.100.100.100" class="font-mono" aria-invalid={addressErrors.length > 0} />
                  </Field>
                  {addressErrors.map((f, j) => <p key={j} class="text-bad text-xs [overflow-wrap:anywhere]">{f.message}</p>)}
                </div>
                <div class="min-w-0 [&_input]:font-mono">
                  <Field label="Client CIDRs" hint="Leave blank to match all private/local/Tailnet client addresses, or limit e.g. 10.110.20.0/24 or 100.64.0.0/10">
                    <ListInput value={rule.cidrs} onChange={(cidrs) => set({ cidrs })} placeholder="all private & Tailnet clients" />
                  </Field>
                  {cidrErrors.map((f, j) => <p key={j} class="text-bad text-xs [overflow-wrap:anywhere]">{f.message}</p>)}
                </div>
              </fieldset>
              {otherErrors.map((f, j) => <p key={j} class="text-bad mt-2 text-xs [overflow-wrap:anywhere]">{f.message}</p>)}
              {skipped.length > 0 && (
                <ul class="mt-2 space-y-1 text-xs">
                  {skipped.map(({ name, reason }) => (
                    <li key={name} class="flex flex-wrap items-center gap-2">
                      <State tone="busy">skipped</State>
                      <span class="[overflow-wrap:anywhere]">{name}: {reason}</span>
                    </li>
                  ))}
                </ul>
              )}
            </li>
          )
        })}
      </ol>
    </section>
  )
}
