import { useEffect, useRef, useState } from 'preact/hooks'
import { call, type DNSRecord, type FieldError, type Zone } from '../../api'
import { formatBindZone, fromBindRecords, mergeBindRecords } from '../../logic/bind'
import { Check, Dialog, ErrorNote, Field, Loading, Note, Num, readFile, RemoveButton, replaced, Select, Text, useAction } from '../../ui'
import type { DnsDraft } from '../dnsdraft'
import { PillPicker, ScopePills, pillClass } from './pills'

const types = ['A', 'AAAA', 'CNAME', 'PTR', 'TXT', 'MX', 'SRV', 'NS', 'CAA', 'SOA', 'HTTPS', 'SVCB']
const policies: [string, string][] = [
  ['authoritative', 'Authoritative · NXDOMAIN'],
  ['fallthrough', 'Fall through to upstream'],
  ['nxdomain', 'Block subtree'],
]

type ZoneEdit = { z: Zone; set: (p: Partial<Zone>) => void }

const checkBind = (name: string, text: string) =>
  call<{ valid: boolean; error?: string; records: DNSRecord[] }>('POST', '/zones/check', { body: { name, text } })

function LegacyBindNotice({ z, set, readOnly }: ZoneEdit & { readOnly: boolean }) {
  const a = useAction()
  const latest = useRef({ z, set })
  latest.current = { z, set }
  return (
    <div class="border-b border-line bg-warn/10 px-3.5 py-2 flex flex-wrap items-center justify-between gap-2 text-xs">
      <span class="text-warn">This zone has raw BIND text stored outside the record list.</span>
      <button type="button" class="btn btn-sm" disabled={readOnly || a.busy || !z.name.trim()} onClick={(e) => {
        const button = e.currentTarget
        void a.run(async () => {
          const res = await checkBind(z.name, z.raw)
          if (!res.valid) throw new Error(res.error || 'Invalid BIND zone text')
          const current = latest.current
          if (!button.isConnected || current.z.name !== z.name || current.z.raw !== z.raw) return
          const merged = mergeBindRecords(current.z.records ?? [], fromBindRecords(z.name, res.records))
          current.set({ records: merged.records, raw: '' })
        })
      }}>
        {a.busy ? 'Converting…' : 'Convert to records'}
      </button>
      {a.error && <div class="w-full"><ErrorNote error={a.error} /></div>}
    </div>
  )
}

function ImportBindDialog({ z, set, options, onClose }: ZoneEdit & { options: string[]; onClose: () => void }) {
  const records = z.records ?? []
  const [text, setText] = useState('')
  const [views, setViews] = useState<string[]>([])
  const [replace, setReplace] = useState(false)
  const [result, setResult] = useState<{ tone: 'bad' | 'warn'; message: string }>()
  const a = useAction()
  const latest = useRef({ z, set })
  latest.current = { z, set }
  return (
    <Dialog title={`Import BIND into ${z.name || 'zone'}`} onClose={onClose}>
      <form onSubmit={(e) => {
        e.preventDefault()
        if (a.busy) return
        const form = e.currentTarget
        setResult(undefined)
        void a.run(async () => {
          const res = await checkBind(z.name, text)
          if (!form.isConnected) return
          if (!res.valid) {
            setResult({ tone: 'bad', message: res.error || 'Invalid BIND zone text' })
            return
          }
          if (!res.records.length) {
            setResult({ tone: 'warn', message: 'No DNS records were found in that text.' })
            return
          }
          const current = latest.current
          const merged = mergeBindRecords(current.z.records ?? [], fromBindRecords(z.name, res.records, views), replace)
          current.set({ records: merged.records, ...(replace ? { raw: '' } : {}) })
          onClose()
        })
      }}>
        <fieldset class="space-y-3" disabled={a.busy}>
          <Field label="Load from zone file (optional)">
            <input type="file" class="touch max-[899px]:file:min-h-11" accept=".zone,.db,.txt,text/plain" onChange={(e) => readFile(e, setText)} />
          </Field>
          <textarea
            rows={8}
            class="font-mono text-xs"
            aria-label="BIND zone text"
            placeholder={'$TTL 300\nprinter IN A 192.0.2.10\nprint IN CNAME printer'}
            spellcheck={false}
            value={text}
            onInput={(e) => setText(e.currentTarget.value)}
            required
          />
          <PillPicker label="Views for imported records" all="All views" value={views} options={options} onChange={setViews} />
          {records.length > 0 && <Check label={`Replace existing ${records.length} record${records.length === 1 ? '' : 's'}`} value={replace} onChange={setReplace} />}
          <p class="text-muted text-xs">Parses BIND records through the server validator and adds them as individual records in this zone. Nothing is saved until you press Save on the page.</p>
          <ErrorNote error={a.error} />
          {result && <Note tone={result.tone}>{result.message}</Note>}
          <button class="btn btn-primary">{a.busy ? 'Importing…' : 'Import'}</button>
        </fieldset>
      </form>
    </Dialog>
  )
}

function ExportBindDialog({ z, onClose }: { z: Zone; onClose: () => void }) {
  const [scope, setScope] = useState('')
  const [copied, setCopied] = useState(false)
  const [manual, setManual] = useState(false)
  const box = useRef<HTMLTextAreaElement>(null)
  const timer = useRef<ReturnType<typeof setTimeout>>()
  useEffect(() => () => clearTimeout(timer.current), [])
  const views = [...new Set((z.records ?? []).flatMap((r) => r.views ?? []).filter(Boolean))]
  const text = formatBindZone(z, scope)

  const copy = async () => {
    try {
      if (!navigator.clipboard) throw new Error('Clipboard unavailable')
      await navigator.clipboard.writeText(text)
      if (!box.current) return
      setManual(false)
      setCopied(true)
      clearTimeout(timer.current)
      timer.current = setTimeout(() => setCopied(false), 2000)
    } catch {
      box.current?.focus()
      box.current?.select()
      setManual(true)
    }
  }
  const download = () => {
    const url = URL.createObjectURL(new Blob([text], { type: 'text/plain' }))
    const link = document.createElement('a')
    link.href = url
    link.download = `${(z.name || 'zone').replace(/\.+$/, '')}.zone`
    link.click()
    setTimeout(() => URL.revokeObjectURL(url), 0)
  }
  return (
    <Dialog title={`Export ${z.name} (BIND)`} onClose={onClose}>
      {views.length > 0 && (
        <div class="mb-3">
          <Field label="Scope">
            <Select value={scope} onChange={(v) => { setScope(v); setCopied(false); setManual(false) }} options={[[ '', 'All records (with view comments)'], ...views.map((v): [string, string] => [v, `View: ${v}`])]} />
          </Field>
        </div>
      )}
      <textarea ref={box} rows={12} readOnly class="font-mono text-xs" aria-label="Exported BIND zone text" value={text} onFocus={(e) => e.currentTarget.select()} />
      <div class="mt-3 flex flex-wrap items-center justify-end gap-2">
        {manual && <span class="text-muted text-xs" role="status">Text selected. Press Ctrl+C or ⌘C to copy.</span>}
        <button type="button" class="btn" onClick={() => void copy()} aria-live="polite">{copied ? 'Copied' : 'Copy'}</button>
        <button type="button" class="btn" onClick={download}>Download .zone</button>
        <button type="button" class="btn btn-primary" onClick={onClose}>Done</button>
      </div>
    </Dialog>
  )
}

function FieldMessages({ fields }: { fields: FieldError[] }) {
  return fields.length ? (
    <ul class="space-y-1 text-xs text-bad [overflow-wrap:anywhere]">
      {fields.map((f, i) => <li key={i}>{f.message}</li>)}
    </ul>
  ) : null
}

function RecordEditor({ r, errors, options, set, onDone, onRemove, readOnly }: {
  r: DNSRecord
  errors: FieldError[]
  options: string[]
  set: (part: Partial<DNSRecord>) => void
  onDone: () => void
  onRemove: () => void
  readOnly: boolean
}) {
  const invalid = (field: string) => errors.some((f) => f.path.endsWith(`.${field}`))
  return (
    <>
      <fieldset class="min-w-0 space-y-3" disabled={readOnly}>
      <div class="grid grid-cols-1 gap-3 @[26rem]:grid-cols-[minmax(0,1fr)_minmax(5rem,.65fr)_minmax(4rem,.5fr)]">
        <Field label="Name">
          <Text value={r.name} onChange={(name) => set({ name })} aria-invalid={invalid('name')} class="font-mono" />
        </Field>
        <Field label="Type">
          <Select value={r.type} options={types.includes(r.type) ? types : [r.type, ...types]} onChange={(type) => set({ type })} />
        </Field>
        <Field label="TTL">
          <Num value={r.ttl} onChange={(ttl) => set({ ttl })} aria-invalid={invalid('ttl')} class="font-mono" />
        </Field>
        <div class="@[26rem]:col-span-3">
          <Field label="Value">
            <Text value={r.value} onChange={(value) => set({ value })} aria-invalid={invalid('value')} class="font-mono" />
          </Field>
        </div>
      </div>
      <PillPicker label="Views" all="All views" value={r.views} options={options} onChange={(views) => set({ views })} />
      <FieldMessages fields={errors} />
      </fieldset>
      <div class="flex flex-wrap justify-end gap-2">
        <RemoveButton what={`record ${r.name}`} onClick={onRemove} disabled={readOnly}>Remove record</RemoveButton>
        <button type="button" class="btn" onClick={onDone}>Done</button>
      </div>
    </>
  )
}

function ZoneDetail({ z, set, i, options, fields, initiallyEditing, onRemove, readOnly }: ZoneEdit & {
  i: number
  options: string[]
  fields: FieldError[]
  initiallyEditing: boolean
  onRemove: () => void
  readOnly: boolean
}) {
  const [settingsOpen, setSettingsOpen] = useState(initiallyEditing)
  const [openRecord, setOpenRecord] = useState(-1)
  const [filter, setFilter] = useState('')
  const [bindDialog, setBindDialog] = useState<'import' | 'export'>()
  const recordList = useRef<HTMLUListElement>(null)
  const filterInput = useRef<HTMLDivElement>(null)
  const records = z.records ?? []
  const prefix = `zones[${i}]`
  const settingsErrors = fields.filter((f) => f.path.startsWith(prefix) && !f.path.startsWith(`${prefix}.records[`))
  const recordErrors = (j: number) => fields.filter((f) => f.path.startsWith(`${prefix}.records[${j}]`))
  const hasRecordError = (j: number) => recordErrors(j).length > 0

  useEffect(() => {
    if (settingsErrors.length) setSettingsOpen(true)
    const first = records.findIndex((_, j) => hasRecordError(j))
    if (first !== -1) setOpenRecord((open) => hasRecordError(open) ? open : first)
  }, [fields, i])

  const editRecord = (j: number) => {
    setOpenRecord(j)
    requestAnimationFrame(() => recordList.current?.querySelector<HTMLInputElement>(`[data-record="${j}"] input`)?.focus())
  }
  const closeRecord = (j: number) => {
    setOpenRecord(-1)
    requestAnimationFrame(() => {
      const target = recordList.current?.querySelector<HTMLButtonElement>(`[data-record="${j}"] button`)
        ?? filterInput.current?.querySelector('input')
      target?.focus()
    })
  }
  const addRecord = () => {
    set({ records: [...records, { name: '@', type: 'A', ttl: 300, value: '', views: [] }] })
    editRecord(records.length)
  }
  const removeRecord = (j: number) => {
    set({ records: replaced(records, j) })
    setOpenRecord((open) => open === j ? -1 : open > j ? open - 1 : open)
  }
  const closeBind = () => setBindDialog(undefined)
  const query = filter.trim().toLowerCase()
  // Keep the draft index in the filtered list for edits, removals and validation paths.
  const visibleRecords = records.map((r, j) => ({ r, j })).filter(({ r, j }) =>
    !query || j === openRecord || hasRecordError(j) ||
    [r.name, r.type, r.value, `${r.ttl}s`, ...(r.views?.length ? r.views : ['all views'])].join(' ').toLowerCase().includes(query),
  )
  const policyLabel = policies.find(([policy]) => policy === z.policy)?.[1] ?? z.policy

  return (
    <>
      <header class="pane-head justify-between gap-y-2 py-3">
        <div class="min-w-0 space-y-1.5">
          <h2 class="font-mono text-[15px] [overflow-wrap:anywhere]">{z.name || '(unnamed)'}</h2>
          <div class="flex flex-wrap items-center gap-1.5">
            <span class={`${pillClass} border-accent/30 bg-accent/10 text-accent`}>{policyLabel}</span>
            <ScopePills value={z.views} options={options} empty="All views" emptyBadge />
            {z.auto_ptr && <span class={`${pillClass} border-line text-muted`}>Auto-PTR</span>}
            {z.file?.trim() && <span class={`${pillClass} border-line text-muted`}>Server file</span>}
          </div>
        </div>
        <div class="flex flex-wrap items-center gap-2">
          <button type="button" class="btn btn-sm" aria-expanded={settingsOpen} onClick={() => setSettingsOpen(!settingsOpen)}>
            {readOnly ? 'View zone settings' : 'Edit zone settings'}
          </button>
          <RemoveButton what={`zone ${z.name}`} onClick={onRemove} disabled={readOnly}>Remove zone</RemoveButton>
        </div>
      </header>
      {settingsOpen && (
        <div class="border-b border-line bg-elevated/35 p-4">
          <fieldset class="min-w-0 space-y-3" disabled={readOnly}>
          <div class="grid gap-3 @[26rem]:grid-cols-2">
            <Field label="Zone name">
              <Text value={z.name} onChange={(name) => set({ name })} aria-invalid={settingsErrors.some((f) => f.path === `${prefix}.name`)} class="font-mono" />
            </Field>
            <Field label="Missing names">
              <Select value={z.policy} onChange={(policy) => set({ policy })} options={policies} />
            </Field>
          </div>
          <Check label="Synthesize PTR records" value={z.auto_ptr} onChange={(auto_ptr) => set({ auto_ptr })} />
          <PillPicker label="Views" all="All views" value={z.views} options={options} onChange={(views) => set({ views })} />
          <Field label="Server zone file (optional)">
            <Text value={z.file} onChange={(file) => set({ file })} class="font-mono" />
          </Field>
          <FieldMessages fields={settingsErrors} />
          </fieldset>
          <div class="mt-3 flex justify-end">
            <button type="button" class="btn" onClick={() => setSettingsOpen(false)}>Done</button>
          </div>
        </div>
      )}
      {z.raw?.trim() && <LegacyBindNotice z={z} set={set} readOnly={readOnly} />}
      <div class="flex flex-wrap items-center justify-between gap-2 border-b border-line px-3.5 py-2">
        <h3>Records ({records.length})</h3>
        {(records.length >= 5 || filter) && (
          <div ref={filterInput} class="min-w-36 flex-1">
            <Text type="search" value={filter} onChange={setFilter} placeholder="Filter records…" aria-label="Filter records" />
          </div>
        )}
        <div class="ml-auto flex flex-wrap items-center gap-1.5">
          <button type="button" class="btn btn-sm" disabled={readOnly || !z.name.trim()} onClick={() => setBindDialog('import')}>Import BIND</button>
          <button type="button" class="btn btn-sm" disabled={!records.length} onClick={() => setBindDialog('export')}>Export BIND</button>
          <button type="button" class="btn btn-sm btn-primary" disabled={readOnly} onClick={addRecord}>+ Record</button>
        </div>
      </div>
      {visibleRecords.length ? (
        <ul ref={recordList} class="grid" aria-label="Records">
          {visibleRecords.map(({ r, j }) => {
            const errors = recordErrors(j)
            if (openRecord === j) return (
              <li
                key={j}
                data-record={j}
                class={`space-y-3 border-b border-line border-l-2 bg-elevated/45 p-3.5 last:border-b-0 ${errors.length ? 'border-l-bad' : 'border-l-accent'}`}
              >
                <RecordEditor
                  r={r}
                  readOnly={readOnly}
                  errors={errors}
                  options={options}
                  set={(part) => set({ records: replaced(records, j, { ...r, ...part }) })}
                  onDone={() => closeRecord(j)}
                  onRemove={() => removeRecord(j)}
                />
              </li>
            )
            return (
              <li
                key={j}
                data-record={j}
                class={`flex min-w-0 items-center border-b border-line border-l-2 pr-3.5 last:border-b-0 hover:bg-elevated/60 ${errors.length ? 'border-l-bad' : 'border-l-transparent'}`}
              >
                <button
                  type="button"
                  class="flex min-h-11 min-w-0 flex-1 flex-wrap items-center gap-x-3 gap-y-1 px-3.5 py-2 text-left -outline-offset-2"
                  aria-expanded={false}
                  onClick={() => editRecord(j)}
                >
                  <span class="min-w-28 max-w-full font-mono font-medium [overflow-wrap:anywhere]">{r.name || '(blank)'}</span>
                  <span class="rounded border border-accent/30 bg-accent/10 px-1.5 py-0.5 font-mono text-xs text-accent">{r.type}</span>
                  <span class="min-w-0 flex-1 basis-24 truncate font-mono" title={r.value}>
                    {r.value || <span class="text-warn italic">enter value…</span>}
                  </span>
                  <span class="font-mono text-xs text-muted">{r.ttl}s</span>
                  <ScopePills value={r.views} options={options} empty="all views" />
                  {errors.length > 0 && (
                    <span class="basis-full text-xs text-bad [overflow-wrap:anywhere]">
                      {errors.map((f, k) => <span key={k} class="block">{f.message}</span>)}
                    </span>
                  )}
                </button>
                <RemoveButton quiet what={`record ${r.name}`} disabled={readOnly} onClick={() => removeRecord(j)} />
              </li>
            )
          })}
        </ul>
      ) : (
        <p class="text-muted px-3.5 py-3">{records.length ? 'No records match the filter.' : 'No records in this zone yet.'}</p>
      )}
      {bindDialog === 'import' && !readOnly && (
        <ImportBindDialog key={z.name} z={z} set={set} options={options} onClose={closeBind} />
      )}
      {bindDialog === 'export' && <ExportBindDialog key={z.name} z={z} onClose={closeBind} />}
    </>
  )
}

export function ZonesPane({ d, sel, setSel }: { d: DnsDraft; sel: number; setSel: (i: number) => void }) {
  const [newZone, setNewZone] = useState<Zone>()
  const loaded = !!d.draft
  const zones = d.draft?.zones ?? []
  const options = (d.draft?.views ?? []).map((v) => v.name).filter(Boolean)
  const i = Math.min(sel, Math.max(0, zones.length - 1))
  const z = zones[i]
  const addZone = () => {
    const zone: Zone = { name: 'new.internal', views: [], policy: 'authoritative', file: '', raw: '', records: [], auto_ptr: false }
    d.set({ zones: [...zones, zone] })
    setNewZone(zone)
    setSel(zones.length)
  }

  return (
    <div class="@container">
      <div class="grid grid-cols-1 items-start gap-4 @[54rem]:grid-cols-[17.5rem_minmax(0,1fr)]">
        <section class="card" aria-label="Zones">
          <header class="pane-head justify-between">
            <div class="flex items-center gap-2">
              <h2>Zones</h2>
              {loaded && <span class={`${pillClass} border-line text-muted`}>{zones.length}</span>}
            </div>
            <button type="button" class="btn btn-sm" disabled={!loaded || d.sharedReadOnly} onClick={addZone}>+ Zone</button>
          </header>
          {zones.length > 0 && (
            <ul class="max-h-72 overflow-auto @[54rem]:max-h-[65vh]">
              {zones.map((x, j) => {
                const selected = j === i
                const bad = d.fields.some((f) => f.path.startsWith(`zones[${j}]`))
                const invalidViews = x.views?.some((v) => !options.includes(v))
                const source = x.raw?.trim() ? 'raw' : x.file?.trim() ? 'file' : ''
                return (
                  <li key={j} class="border-b border-line last:border-b-0">
                    <button
                      type="button"
                      class={`flex min-h-12 w-full items-center gap-2 border-l-2 px-3 py-1.5 text-left -outline-offset-2 ${selected ? 'border-accent bg-elevated' : 'border-transparent hover:bg-elevated/60'}`}
                      aria-pressed={selected}
                      onClick={() => {
                        if (j !== i) setNewZone(undefined)
                        setSel(j)
                      }}
                    >
                      <span class="min-w-0 flex-1">
                        <span class={`block truncate font-mono text-[13px] ${selected ? 'text-accent' : ''}`}>{x.name || '(unnamed)'}</span>
                        <span class="text-muted block truncate text-xs">
                          {x.policy === 'nxdomain' ? 'block subtree' : x.policy} ·{' '}
                          <span class={invalidViews ? 'text-bad' : ''}>{x.views?.length ? x.views.join(', ') : 'all views'}</span>
                        </span>
                      </span>
                      <span class={`${pillClass} shrink-0 border-line font-mono text-muted`}>
                        {x.records?.length ?? 0}{source && ` · ${source}`}
                      </span>
                      {bad && (
                        <>
                          <span class="h-2 w-2 shrink-0 rounded-full bg-bad" aria-hidden="true" />
                          <span class="sr-only">has validation errors</span>
                        </>
                      )}
                    </button>
                  </li>
                )
              })}
            </ul>
          )}
        </section>
        <section class="card @container" aria-label="Selected zone">
          {!loaded ? (
            <div class="p-4"><Loading error={d.loadError} /></div>
          ) : !z ? (
            <div class="space-y-3 p-4">
              <h2>No local zones</h2>
              <p class="text-muted">Create a zone to answer DNS queries for a domain with local records.</p>
              <button type="button" class="btn btn-primary" disabled={d.sharedReadOnly} onClick={addZone}>+ Create zone</button>
            </div>
          ) : (
            <ZoneDetail
              key={`${i}/${zones.length}`}
              z={z}
              readOnly={d.sharedReadOnly}
              i={i}
              options={options}
              fields={d.fields}
              initiallyEditing={z === newZone}
              set={(part) => d.set({ zones: replaced(zones, i, { ...z, ...part }) })}
              onRemove={() => {
                d.set({ zones: replaced(zones, i) })
                setNewZone(undefined)
                setSel(Math.max(0, i - 1))
              }}
            />
          )}
        </section>
      </div>
    </div>
  )
}
