import { useMemo, useState } from 'preact/hooks'
import { call, type Protections } from '../../api'
import { DnssecDetail } from '../../dnssec'
import { protectionName } from '../../logic/blocking'
import { buildViewPresets, compareSimResults, matchView, parseRrLine, type SimResult } from '../../logic/cidr'
import { Check, ErrorNote, Field, Select, Text, useAction, useFeed } from '../../ui'
import type { DnsDraft } from '../dnsdraft'
import { pillClass } from './pills'

const types = ['A', 'AAAA', 'CNAME', 'PTR', 'TXT', 'MX', 'SRV', 'NS', 'CAA', 'SOA', 'HTTPS', 'SVCB', 'DS', 'DNSKEY', 'RRSIG']
const modes = [['single', 'Single lookup'], ['compare', 'Compare 2 clients']] as const
const formats = [['structured', 'Structured'], ['raw', 'Raw BIND']] as const
const toggleClass = (pressed: boolean) => `${pillClass} touch min-h-7 hover:border-accent ${pressed ? 'border-accent bg-accent/15 text-accent' : 'border-line bg-elevated text-muted'}`

interface Client { client: string; listener: string }
interface Form { name: string; type: string; do: boolean; cd: boolean; clients: Client[] }

function defaults(d: DnsDraft, presets: ReturnType<typeof buildViewPresets>): Form {
  const zone = d.savedConfig?.zones.find((z) => z.records?.length)
  const record = zone?.records?.[0]
  const origin = zone?.name.replace(/\.+$/, '') ?? ''
  const owner = record?.name.replace(/\.+$/, '') ?? ''
  const fqdn = !owner || owner === '@' || owner.toLowerCase() === origin.toLowerCase() ? origin
    : !origin || owner.toLowerCase().endsWith(`.${origin.toLowerCase()}`) ? owner : `${owner}.${origin}`
  const reachable = presets.filter((preset) => !preset.shadowedBy)
  return {
    name: record ? fqdn || '.' : 'example.com',
    type: record?.type.toUpperCase() || 'A',
    do: false,
    cd: false,
    clients: ['192.0.2.10', '198.51.100.10'].map((fallback, i) => ({
      client: reachable[i]?.clientIp ?? fallback,
      listener: reachable[i]?.listener ?? '',
    })),
  }
}

const stepClass = 'border-line bg-bg min-w-0 rounded-md border p-2 [overflow-wrap:anywhere]'

function Resolution({ result: r, client }: { result: SimResult; client: string }) {
  const [format, setFormat] = useState<'structured' | 'raw'>('structured')
  const { event } = r
  const protections = useFeed<Protections>('/protections', 60000).data?.protections
  const verdict = r.dropped ? 'DROPPED' : event.rcode
  const tone = verdict === 'NOERROR' ? 'text-ok' : verdict === 'NXDOMAIN' ? 'text-warn'
    : ['SERVFAIL', 'REFUSED', 'DROPPED'].includes(verdict) ? 'text-bad' : 'text-fg'
  const route = event.source === 'upstream' && event.route
    ? [event.route.tunnel_name, event.route.relay, event.route.resolver].filter(Boolean).join(' → ')
    : ''
  const records = [...r.answer, ...r.authority]
  return (
    <>
      <ol class="mt-3 grid grid-cols-2 gap-2 text-xs sm:grid-cols-4" aria-label={`${client} resolution trace`}>
        <li class={stepClass}>
          <div class="text-muted">1. Listener</div>
          <div class="font-mono">{event.listener || 'auto'}</div>
        </li>
        <li class={stepClass}>
          <div class="text-muted">2. View</div>
          <div class={`font-mono ${event.view ? '' : 'text-bad'}`}>{event.view || 'unmatched'}</div>
        </li>
        <li class={stepClass}>
          <div class="text-muted">3. Source</div>
          <div class="font-mono">{event.source}</div>
          {(event.rule || event.list) && <div class="text-muted mt-0.5 font-mono">{[event.rule, event.list].filter(Boolean).join(' · ')}</div>}
          {event.protection && <div class="mt-0.5">Protection: {protectionName(protections, event.protection)}</div>}
          {route && <div class="text-muted mt-0.5 font-mono">{route}</div>}
        </li>
        <li class={stepClass}>
          <div class="text-muted">4. Verdict</div>
          <div class={`font-mono font-bold ${tone}`}>{verdict}</div>
          <div class="text-muted font-mono">{event.ms.toFixed(1)} ms</div>
        </li>
      </ol>
      <div class="mt-3">
        <DnssecDetail outcome={event} />
      </div>
      <div class="mt-3 flex flex-wrap items-center justify-between gap-2">
        <h4 class="text-muted text-xs">{r.answer.length} answer · {r.authority.length} authority</h4>
        <div class="flex flex-wrap gap-1" role="group" aria-label={`${client} record format`}>
          {formats.map(([value, label]) => (
            <button key={value} type="button" class={toggleClass(format === value)} aria-pressed={format === value} onClick={() => setFormat(value)}>
              {label}
            </button>
          ))}
        </div>
      </div>
      {!records.length ? <p class="text-muted mt-1.5 text-xs">No DNS records returned.</p> : format === 'raw' ? (
        <pre class="bg-bg border-line mt-1.5 max-h-48 overflow-auto rounded-md border p-2.5 font-mono text-xs whitespace-pre-wrap">{records.join('\n')}</pre>
      ) : (
        <ul class="border-line bg-bg divide-line mt-1.5 max-h-48 divide-y overflow-auto rounded-md border font-mono text-xs">
          {records.map((line, i) => {
            const rr = parseRrLine(line)
            return (
              <li key={i} class="flex flex-wrap items-baseline gap-x-2 gap-y-1 px-2.5 py-1.5 [overflow-wrap:anywhere]">
                <span class="text-muted" aria-label={i < r.answer.length ? 'Answer' : 'Authority'}>{i < r.answer.length ? 'ANS' : 'AUTH'}</span>
                {rr.name ? (
                  <>
                    <span class="min-w-0">{rr.name}</span>
                    <span class={`${pillClass} border-line bg-elevated text-accent`}>{rr.type}</span>
                    <span class="text-muted" title="TTL">{rr.ttl}s</span>
                    <span class="min-w-0 basis-full whitespace-pre-wrap sm:basis-auto">{rr.data}</span>
                  </>
                ) : <span class="min-w-0 whitespace-pre-wrap">{rr.raw}</span>}
              </li>
            )
          })}
        </ul>
      )}
    </>
  )
}

export function QuerySimulator({ d }: { d: DnsDraft }) {
  const [mode, setMode] = useState<'single' | 'compare'>('single')
  const [edited, setEdited] = useState<Form>()
  const [results, setResults] = useState<SimResult[]>([])
  const a = useAction()
  const views = d.savedConfig?.views
  const presets = useMemo(() => buildViewPresets(views ?? [], d.listeners), [views, d.listeners])
  const form = edited ?? defaults(d, presets)
  const clients = mode === 'single' ? form.clients.slice(0, 1) : form.clients
  const listenerOptions: (string | [string, string])[] = [['', 'auto'], ...d.listeners.map((l) => l.name)]
  const comparison = mode === 'compare' && results[0] && results[1] ? compareSimResults(results[0], results[1]) : undefined
  const edit = (change: Partial<Form>) => {
    setEdited({ ...form, ...change })
    setResults([])
  }
  const editClient = (index: number, change: Partial<Client>) => {
    edit({ clients: form.clients.map((client, i) => i === index ? { ...client, ...change } : client) })
  }

  return (
    <section class="card" aria-label="Query simulator">
      <header class="pane-head justify-between gap-y-2 py-2.5">
        <div>
          <h2>Query simulator</h2>
          <p class="text-muted text-xs">Dry-run a query through listener, view, blocking, local zones, and upstream — without caching or logging</p>
        </div>
        <div class="flex flex-wrap gap-1" role="group" aria-label="Simulator mode">
          {modes.map(([value, label]) => (
            <button
              key={value}
              type="button"
              class={toggleClass(mode === value)}
              aria-pressed={mode === value}
              disabled={a.busy}
              onClick={() => {
                if (mode === value) return
                setMode(value)
                setResults([])
              }}
            >
              {label}
            </button>
          ))}
        </div>
      </header>
      <form
        class="space-y-3 p-3.5"
        onSubmit={(e) => {
          e.preventDefault()
          if (a.busy) return
          setEdited(form)
          setResults([])
          void a.run(async () => setResults(await Promise.all(clients.map(({ client, listener }) =>
            call<SimResult>('POST', '/simulate', { body: { name: form.name.trim(), type: form.type, client: client.trim(), listener, do: form.do, cd: form.cd } }),
          ))))
        }}
      >
        {d.dirty && (
          <div class="border-warn/40 bg-warn/10 flex flex-wrap items-center justify-between gap-2 rounded-md border px-3.5 py-2.5 text-xs" role="status">
            <span>You have unsaved changes. Simulation tests the <strong>saved</strong> daemon configuration.</span>
            <button type="button" class="btn btn-sm" disabled={d.busy || d.sharedReadOnly} onClick={() => void d.save()}>Save changes now</button>
          </div>
        )}
        <fieldset disabled={a.busy} class="min-w-0 space-y-3">
          <div class="flex flex-wrap items-end gap-2">
            <div class="min-w-36 flex-1">
              <Field label="Name"><Text value={form.name} onChange={(name) => edit({ name })} class="font-mono" required /></Field>
            </div>
            <div class="w-24">
              <Field label="Type"><Select value={form.type} onChange={(type) => edit({ type })} options={types.includes(form.type) ? types : [...types, form.type]} /></Field>
            </div>
            <button type="submit" class="btn btn-primary" disabled={a.busy}>
              {a.busy ? 'Resolving…' : mode === 'single' ? 'Simulate' : 'Compare'}
            </button>
          </div>
          <details>
            <summary class="touch text-muted cursor-pointer text-xs">Advanced</summary>
            <div class="flex flex-wrap gap-x-4">
              <Check label="Request DNSSEC records (DO)" value={form.do} onChange={(value) => edit({ do: value })} />
              <Check label="Disable checking (CD)" value={form.cd} onChange={(cd) => edit({ cd })} />
            </div>
          </details>
          <ErrorNote error={a.error} />
          {comparison && (
            <p role="status" class={`rounded-md border px-3.5 py-2 text-xs font-medium ${comparison.sameAnswer ? 'border-ok/35 bg-ok/10 text-ok' : 'border-accent/40 bg-accent/10 text-fg'}`}>
              {comparison.summary}
            </p>
          )}
          <div class={`grid grid-cols-1 gap-4 ${mode === 'compare' ? 'lg:grid-cols-2' : ''}`}>
            {clients.map(({ client, listener }, i) => {
              const label = i === 0 ? 'Client A' : 'Client B'
              const matched = views?.length ? matchView(views, client, listener, d.listeners) : -1
              return (
                <section key={label} class="border-line min-w-0 rounded-md border p-3" aria-label={label}>
                  <h3 class="text-sm font-semibold">{label}</h3>
                  {presets.length > 0 && (
                    <div class="mt-2 flex flex-wrap gap-1.5" role="group" aria-label={`${label} view presets`}>
                      {presets.map((p) => {
                        const pressed = (client.trim() === p.clientIp && listener === p.listener) || matched === p.index
                        return (
                          <button
                            key={p.index}
                            type="button"
                            class={toggleClass(pressed)}
                            aria-pressed={pressed}
                            onClick={() => editClient(i, { client: p.clientIp, listener: p.listener })}
                          >
                            View: {p.name}
                            {p.shadowedBy && <span class="text-warn" title={`Unreachable: shadowed by earlier view "${p.shadowedBy}"`}>⚠ shadowed</span>}
                          </button>
                        )
                      })}
                    </div>
                  )}
                  <div class="mt-2 grid grid-cols-1 gap-2 sm:grid-cols-2">
                    <Field label="Client IP"><Text value={client} onChange={(value) => editClient(i, { client: value })} class="font-mono" aria-label={`${label} IP`} required /></Field>
                    <Field label="Listener"><Select value={listener} onChange={(value) => editClient(i, { listener: value })} label={`${label} listener`} options={listenerOptions} /></Field>
                  </div>
                  {results[i] && <Resolution result={results[i]} client={label} />}
                </section>
              )
            })}
          </div>
        </fieldset>
      </form>
    </section>
  )
}
