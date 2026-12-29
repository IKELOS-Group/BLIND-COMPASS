import type { ComponentChildren } from 'preact'
import { useMemo, useState } from 'preact/hooks'
import { defaultODoHShare, duration, seconds } from '../logic/changes'
import { newMullvad } from '../logic/diagnose'
import type { Location, Settings, Upstream, VPN } from '../logic/types'
import { Check, Field, ListInput, Num, SecretInput, Select } from '../ui'
import { ProfileList, StampsDialog } from './profiles'

type Mullvad = NonNullable<VPN['mullvad']>
interface Place { key: string; also?: string; label: string; count: number; kind: 'countries' | 'cities'; code: string; search: string }

const names = (p: Place, saved: string) => [p.code, p.also].includes(saved.toLowerCase())

/** Any of the ticked cities and countries. */
function Places({ m, saved, locations, set }: { m: Mullvad; saved: Mullvad | null; locations: Location[]; set: (x: Partial<Mullvad>) => void }) {
  const [find, setFind] = useState('')
  const [open, setOpen] = useState(false)
  const count = (l: Location) => (m.owned_only ? l.owned : l.relays)
  const all: Place[] = [
    ...locations.map((l): Place => ({ key: l.country + l.city, label: l.city_name, count: count(l), kind: 'cities', code: l.city, also: `${l.country}-${l.city}`, search: `${l.city_name} ${l.country_name} ${l.city}` })),
    ...[...new Map(locations.map((l) => [l.country, l.country_name]))].map(([code, name]): Place => ({
      key: code, label: `All of ${name}`, count: locations.filter((l) => l.country === code).reduce((a, l) => a + count(l), 0),
      kind: 'countries', code, search: `${name} ${code}`,
    })),
  ]
  const ticked = (p: Place, of: Mullvad | null) => !!of?.[p.kind]?.some((x) => names(p, x))
  // Saved picks come first. Ticking does not reorder, so nothing jumps away.
  const order = useMemo(
    () => (a: Place, b: Place) =>
      Number(ticked(b, saved)) - Number(ticked(a, saved)) || Number(a.kind === 'countries') - Number(b.kind === 'countries') || a.label.localeCompare(b.label),
    [saved],
  )
  const q = find.trim().toLowerCase()
  const shown = all.filter((p) => !q || p.search.toLowerCase().includes(q)).sort(order)
  const picked = (['cities', 'countries'] as const).flatMap((kind) =>
    (m[kind] ?? []).map((value) => {
      const p = all.find((x) => x.kind === kind && names(x, value))
      return { kind, value, label: p?.label ?? value, count: p?.count ?? 0 }
    }),
  )
  const listed = open || !!q
  const close = () => (setOpen(false), setFind(''))
  return (
    // Focusable, so a click anywhere inside keeps focus here and the list open.
    <fieldset
      id="f-places"
      class="min-w-0 outline-none"
      tabIndex={-1}
      onKeyDown={(e) => e.key === 'Escape' && listed && (e.preventDefault(), close())}
      onFocusOut={(e) => !find && !e.currentTarget.contains(e.relatedTarget as Node | null) && setOpen(false)}
    >
      <legend class="sr-only">Places</legend>
      <div class="mb-1 flex items-center justify-between gap-2">
        <span>Locations</span>
        <span class="flex items-center gap-1">
          <span class="text-muted text-xs">{picked.length ? `${picked.length} picked` : 'Anywhere'}</span>
          <button type="button" class="btn btn-sm btn-quiet touch" aria-expanded={listed} onClick={() => (listed ? close() : setOpen(true))}>
            {listed ? 'Done' : 'Browse'}
          </button>
        </span>
      </div>
      {picked.length > 0 && (
        <ul class="mb-1.5 flex flex-wrap gap-1" aria-label="Picked locations">
          {picked.map((p) => (
            <li key={p.kind + p.value}>
              <button
                type="button"
                class={`btn btn-sm touch ${p.count ? '' : 'border-warn text-warn'}`}
                aria-label={`Remove ${p.label}, ${p.count} servers`}
                onClick={() => set({ [p.kind]: (m[p.kind] ?? []).filter((x) => x !== p.value) })}
              >
                {p.label} <span class="font-mono text-[12.5px]">{p.count}</span> <span aria-hidden="true">×</span>
              </button>
            </li>
          ))}
        </ul>
      )}
      <input
        type="search"
        value={find}
        placeholder="Add or find a city or country…"
        aria-label="Find a city or country"
        autocomplete="off"
        spellcheck={false}
        onFocus={() => setOpen(true)}
        onInput={(e) => setFind(e.currentTarget.value)}
      />
      {listed && (
        <ul class="border-line mt-1.5 max-h-44 overflow-auto rounded-md border">
          {shown.map((p) => (
            <li key={p.key}>
              <label class="touch hover:bg-elevated flex min-h-7 cursor-pointer items-center gap-2.5 px-2.5">
                <input
                  type="checkbox"
                  checked={ticked(p, m)}
                  onChange={(e) => set({ [p.kind]: e.currentTarget.checked ? [...(m[p.kind] ?? []), p.code] : (m[p.kind] ?? []).filter((x) => !names(p, x)) })}
                />
                <span class="min-w-0 flex-1 truncate">{p.label}</span>
                <span class={`font-mono text-[12.5px] ${ticked(p, m) && !p.count ? 'text-warn' : 'text-muted'}`}>{p.count}</span>
              </label>
            </li>
          ))}
          {!shown.length && <li class="text-muted px-2.5 py-1">No city or country matches.</li>}
        </ul>
      )}
    </fieldset>
  )
}

const Inline = ({ children, id }: { children: ComponentChildren; id?: string }) => (
  <div id={id} class="flex flex-wrap items-center gap-x-1.5 gap-y-1">
    {children}
  </div>
)
const Group = ({ title, note, children }: { title: string; note?: string; children: ComponentChildren }) => (
  <div class="border-line space-y-2.5 border-t pt-3">
    <div class="flex items-center justify-between gap-2">
      <h3>{title}</h3>
      {note && <span class="text-muted text-xs">{note}</span>}
    </div>
    {children}
  </div>
)
/** A Go duration edited as a number of some unit. */
const Span = ({ value, unit, onChange, label }: { value: string; unit: number; onChange: (v: string) => void; label: string }) => (
  <input
    type="number"
    min={0}
    step="any"
    class="w-12! [appearance:textfield] text-center [&::-webkit-inner-spin-button]:appearance-none"
    aria-label={label}
    value={+(seconds(value) / unit).toFixed(3)}
    onChange={(e) => onChange(duration(Number(e.currentTarget.value) * unit))}
  />
)

export function SettingsForm(p: {
  draft: Settings
  saved: Settings
  locations: Location[]
  advanced: boolean
  onAdvanced: (open: boolean) => void
  onChange: (s: Settings) => void
  onImport: () => void
}) {
  const { vpn, upstream: u } = p.draft
  const m = vpn.mullvad
  const [stamps, setStamps] = useState<'relays' | 'resolvers'>()
  const setVPN = (x: Partial<VPN>) => p.onChange({ ...p.draft, vpn: { ...vpn, ...x } })
  const setM = (x: Partial<Mullvad>) => m && setVPN({ mullvad: { ...m, ...x } })
  const setU = (x: Partial<Upstream>) => p.onChange({ ...p.draft, upstream: { ...u, ...x } })
  const protocol = (name: string, on: boolean) => setU({ protocols: on ? [...u.protocols, name] : u.protocols.filter((x) => x !== name) })
  return (
    <div class="space-y-3 p-3.5">
      <div id="f-sources">
        {m ? (
          <>
            {m.disabled && <p class="text-warn mb-2">Mullvad is turned off. Turn it on under Advanced.</p>}
            <Places m={m} saved={p.saved.vpn.mullvad} locations={p.locations} set={setM} />
            <Check label="Mullvad-owned servers only" value={m.owned_only} onChange={(owned_only) => setM({ owned_only })} />
          </>
        ) : (
          <div class="space-y-2">
            <p class="text-muted">Mullvad is not set up.</p>
            <button type="button" class="btn" onClick={() => setVPN({ mullvad: newMullvad() })}>Set up Mullvad</button>
          </div>
        )}
      </div>

      <div class="flex flex-wrap items-center justify-between gap-2">
        <span>Rotate every</span>
        <Inline>
          <Span label="Rotate at the earliest after (minutes)" value={vpn.min_interval} unit={60} onChange={(min_interval) => setVPN({ min_interval })} />
          <span>to</span>
          <Span label="Rotate at the latest after (minutes)" value={vpn.max_interval} unit={60} onChange={(max_interval) => setVPN({ max_interval })} />
          <span>min</span>
        </Inline>
      </div>
      <label id="f-max_rtt" class="flex items-center justify-between gap-2">
        <span>Latency limit</span>
        <span class="flex items-center gap-1.5">
          <Num class="w-18! font-mono" value={u.max_rtt_ms} onChange={(max_rtt_ms) => setU({ max_rtt_ms })} />
          ms
        </span>
      </label>
      <div id="f-backup_max_rtt">
        <label class="flex items-center justify-between gap-2">
          <span>Backup latency limit</span>
          <span class="flex items-center gap-1.5">
            <Num class="w-18! font-mono" value={u.backup_max_rtt_ms} onChange={(backup_max_rtt_ms) => setU({ backup_max_rtt_ms })} />
            ms
          </span>
        </label>
        <p class="text-muted text-xs">Slower routes up to this are kept only to retry failed lookups.</p>
      </div>

      {m && (
        <Group title="Mullvad account">
          <div id="f-mullvad_key">
            <span class="text-muted mb-0.5 block">WireGuard private key (write-only)</span>
            <SecretInput label="Mullvad key" value={m.private_key} onChange={(private_key) => setM({ private_key })} />
          </div>
          <div id="f-mullvad_addresses">
            <Field label="Address Mullvad gave this key"><ListInput value={m.addresses} onChange={(addresses) => setM({ addresses })} placeholder="10.64.0.2/32" /></Field>
          </div>
        </Group>
      )}

      <Group title="Own WireGuard profiles" note={vpn.profiles?.length ? undefined : 'None'}>
        <div id="f-profiles">
          <ProfileList vpn={vpn} stored={p.saved.vpn} onChange={(profiles) => setVPN({ profiles })} onImport={p.onImport} />
        </div>
      </Group>

      <details class="border-line border-t pt-1" open={p.advanced} onToggle={(e) => p.onAdvanced(e.currentTarget.open)}>
        <summary class="touch flex min-h-9 cursor-pointer items-center gap-2 font-semibold">
          <span aria-hidden="true" class="text-muted w-2.5">{p.advanced ? '▾' : '▸'}</span>
          Advanced
        </summary>
        <div class="space-y-3 pt-1">
          {m && (
            <>
              <Check label="Use Mullvad" value={!m.disabled} onChange={(v) => setM({ disabled: !v })} />
              <div class="grid grid-cols-2 gap-2.5">
                <div id="f-port"><Field label="Port"><Num value={m.port} onChange={(port) => setM({ port })} /></Field></div>
                <Field label="Distance limit (km)"><Num value={m.max_distance_km} onChange={(max_distance_km) => setM({ max_distance_km })} /></Field>
                <Field label="Your latitude"><Num min={-90} step="any" value={m.latitude} onChange={(latitude) => setM({ latitude })} /></Field>
                <Field label="Your longitude"><Num min={-180} step="any" value={m.longitude} onChange={(longitude) => setM({ longitude })} /></Field>
              </div>
              <p class="text-muted text-xs">0 km means no distance limit.</p>
            </>
          )}
          <Group title="Exits">
            <Field label="Mode">
              <Select value={vpn.mode} onChange={(mode) => setVPN({ mode })} options={[['rotate', 'Rotate: one exit at a time'], ['scatter', 'Scatter: several tunnels']]} />
            </Field>
            <Inline>
              <span>Drain time</span>
              <Span label="Drain time (seconds)" value={vpn.drain_grace} unit={1} onChange={(drain_grace) => setVPN({ drain_grace })} />
              <span>s</span>
            </Inline>
            {vpn.mode === 'scatter' && <Field label="Scatter tunnels"><Num value={vpn.scatter_tunnels} onChange={(scatter_tunnels) => setVPN({ scatter_tunnels })} /></Field>}
          </Group>
          <div id="f-hops">
            <Group title="Routes and hop rules">
              <Field label="Path">
                <Select
                  value={u.hops}
                  options={[['3-hop', '3-hop: VPN, relay, resolver'], ['2-hop', '2-hop: VPN, resolver (weaker)']]}
                  onChange={(hops) => setU({ hops, protocols: hops === '3-hop' ? u.protocols.filter((x) => x !== 'doh') : u.protocols })}
                />
              </Field>
              {u.hops === '2-hop' && <p class="text-warn text-xs">With 2 hops the resolver sees your VPN exit directly; no relay is in between.</p>}
              <div>
                <Check label="DNSCrypt" value={u.protocols.includes('dnscrypt')} onChange={(on) => protocol('dnscrypt', on)} />
                <Check label="ODoH" value={u.protocols.includes('odoh')} onChange={(on) => protocol('odoh', on)} />
                {u.hops === '2-hop' && <Check label="DoH" value={u.protocols.includes('doh')} onChange={(on) => protocol('doh', on)} />}
              </div>
              <Field label="ODoH share (%)" hint="Target percentage of routes per tunnel that use ODoH. 0 turns it off. Before ODoH starts, two VPN exits in different networks must confirm the same resolver key. Direct egress never uses ODoH.">
                <Num min={0} max={100} step={1} value={u.odoh_share ?? defaultODoHShare} onChange={(odoh_share) => setU({ odoh_share })} />
              </Field>
              <div class="grid grid-cols-2 gap-2.5">
                <Field label="Routes per tunnel" hint="A tunnel needs two routes to serve lookups, and no operator may appear in both of them in any role.">
                  <Num min={2} max={64} step={1} value={u.pool_size} onChange={(pool_size) => setU({ pool_size })} />
                </Field>
                <Field label="Retry after (ms)"><Span label="Retry after (ms)" value={u.retry_after} unit={0.001} onChange={(retry_after) => setU({ retry_after })} /></Field>
              </div>
              <Field label="Excluded operators"><ListInput value={u.exclude_operators} onChange={(exclude_operators) => setU({ exclude_operators })} /></Field>
              <div>
                <Check label="Distinct jurisdictions per hop" value={u.require_distinct_jurisdictions} onChange={(v) => setU({ require_distinct_jurisdictions: v })} />
                <Check label="Use only my stamps" value={u.exclusive} onChange={(exclusive) => setU({ exclusive })} />
              </div>
              <p class="text-muted text-xs">The VPN, relay and resolver operators always differ.</p>
              <div class="flex flex-wrap gap-2">
                <button type="button" class="btn" onClick={() => setStamps('relays')}>Extra relays ({u.relays?.length ?? 0})</button>
                <button type="button" class="btn" onClick={() => setStamps('resolvers')}>Extra resolvers ({u.resolvers?.length ?? 0})</button>
              </div>
            </Group>
          </div>
          {m && (
            <button type="button" class="btn" onClick={() => setVPN({ mullvad: null })}>
              Remove Mullvad
            </button>
          )}
        </div>
      </details>
      {stamps && (
        <StampsDialog
          title={stamps === 'relays' ? 'Extra relays' : 'Extra resolvers'}
          value={u[stamps]}
          onChange={(v) => setU({ [stamps]: v })}
          onClose={() => setStamps(undefined)}
        />
      )}
    </div>
  )
}
