import type { ComponentChildren, JSX } from 'preact'
import { useCallback, useEffect, useLayoutEffect, useRef, useState } from 'preact/hooks'
import { APIError, call, describe, type Config, type FieldError, type NodeSelection } from './api'
import { sameProtections } from './logic/blocking'
import { apiPath } from './logic/pair'
import { usePair } from './pair'

// ---- data ----

/** Fetch with optional polling. Polls are marked background so they do not keep a session alive. */
export function useData<T>(path: string, every = 0, node: NodeSelection = 'this', enabled = true) {
  const [data, setData] = useState<T>()
  const [error, setError] = useState('')
  const load = useCallback(
    async (background = false) => {
      try {
        setData(await call<T>('GET', path, { background, node }))
        setError('')
      } catch (e) {
        setError(describe(e))
      }
    },
    [path, node],
  )
  useEffect(() => {
    if (!enabled) return
    void load()
    if (!every) return
    const t = setInterval(() => void load(true), every)
    return () => clearInterval(t)
  }, [load, every, enabled])
  return { data, error, reload: load, setData }
}

interface Feed {
  data?: unknown
  error: string
  subs: Set<() => void>
  timer?: ReturnType<typeof setInterval>
  pending?: Promise<void>
  /** Bumped by `put`, so that a poll already under way does not undo it. */
  gen: number
  load: (background: boolean) => Promise<void>
}
const feeds = new Map<string, Feed>()
addEventListener('config-changed', () => feeds.forEach((f) => void f.load(true)))

/** Like useData with polling, but every view of the same path shares one poll. */
export function useFeed<T>(path: string, every: number, node: NodeSelection = 'this', enabled = true) {
  const [, redraw] = useState(0)
  const key = apiPath('GET', path, node)
  let feed = enabled ? feeds.get(key) : undefined
  if (enabled && !feed) {
    const made: Feed = {
      error: '',
      subs: new Set(),
      gen: 0,
      load: (background) => made.pending ??= ((gen) => call<T>('GET', path, { background, node }).then((data) => {
        if (gen !== made.gen) return
        made.data = data
        made.error = ''
      }, (e) => {
        made.error = describe(e)
      }))(made.gen).finally(() => {
        made.pending = undefined
        made.subs.forEach((f) => f())
      }),
    }
    feeds.set(key, (feed = made))
  }
  useEffect(() => {
    if (!feed) return
    const f = feeds.get(key) ?? feed
    feeds.set(key, f)
    const notify = () => redraw((n) => n + 1)
    f.subs.add(notify)
    if (!f.timer) {
      void f.load(false)
      f.timer = setInterval(() => void f.load(true), every)
    } else notify()
    return () => {
      f.subs.delete(notify)
      if (f.subs.size) return
      clearInterval(f.timer)
      feeds.delete(key)
    }
  }, [key, enabled])
  const reload = useCallback(() => enabled ? feeds.get(key)?.load(true) : undefined, [key, enabled])
  /** Show a value the server has just returned from a write. */
  const put = useCallback((data: T) => {
    const f = feeds.get(key)
    if (!f) return
    f.gen++
    f.data = data
    f.error = ''
    f.subs.forEach((fn) => fn())
  }, [key])
  return { data: feed?.data as T | undefined, error: feed?.error ?? '', reload, put }
}

export function useNodeFeed<T>(path: string, every: number, enabled = true) {
  const { node, peerUnavailable } = usePair()
  return useFeed<T>(path, every, node, enabled && !peerUnavailable)
}

export function useNow() {
  const [now, setNow] = useState(Date.now())
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), 1000)
    return () => clearInterval(t)
  }, [])
  return now
}

/** Unsaved drafts, so navigation can warn before dropping them and nav items can show dirty dots. */
const dirtyListeners = new Set<() => void>()
const notifyDirty = () => dirtyListeners.forEach((fn) => fn())

class DirtyStore extends Set<string> {
  override add(value: string): this {
    const had = this.has(value)
    super.add(value)
    if (!had) notifyDirty()
    return this
  }
  override delete(value: string): boolean {
    const removed = super.delete(value)
    if (removed) notifyDirty()
    return removed
  }
  override clear(): void {
    if (!this.size) return
    super.clear()
    notifyDirty()
  }
}

export const dirtyDrafts = new DirtyStore()
addEventListener('beforeunload', (e) => {
  if (dirtyDrafts.size) e.preventDefault()
})

export function useDirty(): ReadonlySet<string> {
  const [, redraw] = useState(0)
  useEffect(() => {
    const onChange = () => redraw((n) => n + 1)
    dirtyListeners.add(onChange)
    return () => void dirtyListeners.delete(onChange)
  }, [])
  return dirtyDrafts
}

export interface Editor<T> {
  draft: T
  set: (next: T) => void
  dirty: boolean
  busy: boolean
  conflict: boolean
  error: string
  fields: FieldError[]
  saved: boolean
  save: (override?: boolean) => Promise<boolean>
  reset: () => void
}

type Section = keyof Config

const sameSection = (name: Section, a: unknown, b: unknown) =>
  name === 'protections' ? sameProtections(a as Config['protections'], b as Config['protections']) : JSON.stringify(a) === JSON.stringify(b)

/** One config section edited as a draft and saved against the revision it was read at. */
export function useSection<K extends Section>(name: K, node: NodeSelection = 'this', enabled = true): { ed?: Editor<Config[K]>; error: string } {
  const [base, setBase] = useState<{ revision: number; value: Config[K] }>()
  const [draft, setDraft] = useState<Config[K]>()
  const [loadError, setLoadError] = useState('')
  const [state, setState] = useState({ busy: false, conflict: false, error: '', fields: [] as FieldError[], saved: false })
  const dirty = !!base && !sameSection(name, draft, base.value)

  const fetchConfig = useCallback(() => call<{ revision: number; config: Config }>('GET', '/config', { node }), [node])
  const load = useCallback(async () => {
    try {
      const r = await fetchConfig()
      setBase({ revision: r.revision, value: r.config[name] })
      setDraft(r.config[name])
      setState((s) => ({ ...s, conflict: false, error: '', fields: [] }))
      setLoadError('')
    } catch (e) {
      setLoadError(describe(e))
    }
  }, [name, fetchConfig])
  const dirtyRef = useRef(dirty)
  dirtyRef.current = dirty
  const baseRef = useRef(base)
  baseRef.current = base
  useEffect(() => { if (enabled && !baseRef.current) void load() }, [load, enabled])

  // Other sections saving bumps the revision; follow it when this section is unchanged.
  useEffect(() => {
    if (!enabled) return
    const follow = async () => {
      const r = await fetchConfig().catch(() => undefined)
      const b = baseRef.current
      if (!r || !b || r.revision === b.revision) return
      const same = sameSection(name, r.config[name], b.value)
      if (same) setBase({ revision: r.revision, value: b.value })
      else if (!dirtyRef.current) void load()
    }
    addEventListener('config-changed', follow)
    return () => removeEventListener('config-changed', follow)
  }, [name, load, fetchConfig, enabled])

  useEffect(() => {
    if (dirty) dirtyDrafts.add(name)
    else dirtyDrafts.delete(name)
    return () => void dirtyDrafts.delete(name)
  }, [dirty, name])

  if (!base || draft === undefined) return { error: loadError }
  const ed: Editor<Config[K]> = {
    draft,
    dirty,
    ...state,
    set: (v) => {
      setDraft(() => v)
      setState((s) => ({ ...s, saved: false }))
    },
    reset: () => void load(),
    save: async (override = false) => {
      setState((s) => ({ ...s, busy: true, error: '', fields: [] }))
      try {
        const revision = override ? (await fetchConfig()).revision : base.revision
        await call('PUT', `/config/${name}`, { body: draft, revision, node })
        await load()
        setState({ busy: false, conflict: false, error: '', fields: [], saved: true })
        dispatchEvent(new Event('config-changed'))
        return true
      } catch (e) {
        const conflict = e instanceof APIError && e.status === 409
        setState({ busy: false, conflict, error: describe(e), fields: e instanceof APIError ? e.fields : [], saved: false })
        return false
      }
    },
  }
  return { ed, error: loadError }
}

/** Run an action with busy and error state. */
export function useAction() {
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const run = async (fn: () => Promise<unknown>) => {
    setBusy(true)
    setError('')
    try {
      await fn()
      return true
    } catch (e) {
      setError(describe(e))
      return false
    } finally {
      setBusy(false)
    }
  }
  return { busy, error, run }
}

// ---- components ----

export function Card(p: { title: string; actions?: ComponentChildren; children: ComponentChildren }) {
  return (
    <section class="pane border-line mb-3 rounded-lg border" aria-label={p.title}>
      <header class="pane-head justify-between">
        <h2>{p.title}</h2>
        <div class="flex flex-wrap items-center gap-2">{p.actions}</div>
      </header>
      <div class="p-3.5">{p.children}</div>
    </section>
  )
}

export type Tone = 'ok' | 'busy' | 'bad' | 'idle'
/** A state: a shape, a colour and always the word. */
export const State = (p: { tone: Tone; children: ComponentChildren }) => <span class={`state state-${p.tone}`}>{p.children}</span>

/** A modal dialog; Escape, the close button and `onClose` all end it. */
export function Dialog(p: { title: string; onClose: () => void; children: ComponentChildren }) {
  const ref = useRef<HTMLDialogElement>(null)
  useEffect(() => {
    const d = ref.current!
    d.showModal()
    return () => d.close()
  }, [])
  return (
    <dialog ref={ref} aria-label={p.title} onCancel={(e) => (e.preventDefault(), p.onClose())}>
      <header class="pane-head justify-between">
        <h2>{p.title}</h2>
        <button type="button" class="btn btn-quiet" onClick={p.onClose}>
          Close
        </button>
      </header>
      <div class="min-h-0 overflow-auto p-4">{p.children}</div>
    </dialog>
  )
}

/** Tab buttons; arrow keys move between them. Panels are the caller's. */
export function Tabs<T extends string>(p: { tabs: [T, string][]; current: T; onSelect: (t: T) => void; label: string; class?: string }) {
  const move = (e: KeyboardEvent) => {
    const by = e.key === 'ArrowRight' ? 1 : e.key === 'ArrowLeft' ? -1 : 0
    if (!by) return
    e.preventDefault()
    const i = (p.tabs.findIndex(([id]) => id === p.current) + by + p.tabs.length) % p.tabs.length
    p.onSelect(p.tabs[i][0])
    ;((e.currentTarget as HTMLElement).children[i] as HTMLElement).focus()
  }
  return (
    <div role="tablist" aria-label={p.label} class={`tabs ${p.class ?? ''}`} onKeyDown={move}>
      {p.tabs.map(([id, label]) => (
        <button type="button" role="tab" class="tab" aria-selected={id === p.current} tabIndex={id === p.current ? 0 : -1} onClick={() => p.onSelect(id)}>
          {label}
        </button>
      ))}
    </div>
  )
}

export const Note = (p: { tone?: 'warn' | 'bad' | 'ok'; children: ComponentChildren }) => (
  <p
    role={p.tone === 'bad' ? 'alert' : 'status'}
    class={`my-2 rounded-md border px-3 py-2 whitespace-pre-line ${
      { warn: 'border-warn text-warn', bad: 'border-bad text-bad', ok: 'border-ok text-ok', none: 'border-line-strong text-muted' }[p.tone ?? 'none']
    }`}
  >
    {p.children}
  </p>
)

export const Empty = (p: { children: ComponentChildren }) => <p class="text-muted py-3 text-center">{p.children}</p>
export const ErrorNote = (p: { error: string }) => (p.error ? <Note tone="bad">{p.error}</Note> : null)
export const Loading = (p: { error?: string }) => (p.error ? <ErrorNote error={p.error} /> : <Empty>Loading…</Empty>)

export function Field(p: { label: string; hint?: string; children: ComponentChildren }) {
  return (
    <label class="block min-w-0">
      <span class="text-muted mb-0.5 block">{p.label}</span>
      {p.children}
      {p.hint && <span class="text-muted mt-0.5 block text-xs">{p.hint}</span>}
    </label>
  )
}

export const Grid = (p: { children: ComponentChildren }) => <div class="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-3">{p.children}</div>
/** In a narrow container each row stacks, so no column is ever out of view (see index.css). */
export function Table(p: { head: string[]; children: ComponentChildren; class?: string }) {
  const body = useRef<HTMLTableSectionElement>(null)
  // Stacked cells name themselves from the header.
  useLayoutEffect(() => {
    for (const row of body.current?.rows ?? []) [...row.cells].forEach((cell, i) => (cell.dataset.label = p.head[i] ?? ''))
  })
  return (
    <div class="table-box">
      <table class={`w-full border-collapse ${p.class ?? 'stack'}`}>
        <thead>
          <tr>
            {p.head.map((h) => (
              <th scope="col">{h}</th>
            ))}
          </tr>
        </thead>
        <tbody ref={body}>{p.children}</tbody>
      </table>
    </div>
  )
}

type InputProps = Omit<JSX.InputHTMLAttributes<HTMLInputElement>, 'value' | 'onChange'>

export const Text = ({ value, onChange, ...rest }: InputProps & { value: string | undefined; onChange: (v: string) => void }) => (
  <input autocomplete="off" spellcheck={false} {...rest} value={value ?? ''} onInput={(e) => onChange(e.currentTarget.value)} />
)

export const Num = ({ value, onChange, ...rest }: InputProps & { value: number; onChange: (v: number) => void }) => (
  <input type="number" min={0} {...rest} value={value} onInput={(e) => onChange(Number(e.currentTarget.value))} />
)

export function Check(p: { label: string; value: boolean; onChange: (v: boolean) => void; disabled?: boolean }) {
  return (
    <label class="touch flex min-h-7 items-center gap-2">
      <input type="checkbox" checked={p.value} disabled={p.disabled} onChange={(e) => p.onChange(e.currentTarget.checked)} />
      {p.label}
    </label>
  )
}

/** An on/off switch. The state is read from the thumb's side and the text beside it. */
export function Switch(p: { label: string; value: boolean; onChange: (v: boolean) => void }) {
  return (
    <label class="touch flex min-h-7 flex-none cursor-pointer items-center gap-2">
      <input type="checkbox" role="switch" class="switch" aria-label={p.label} checked={p.value} onChange={(e) => p.onChange(e.currentTarget.checked)} />
      <span aria-hidden="true" class="text-muted w-6 text-xs">{p.value ? 'On' : 'Off'}</span>
    </label>
  )
}

export function Select(p: { value: string; options: (string | [string, string])[]; onChange: (v: string) => void; label?: string }) {
  return (
    <select value={p.value} aria-label={p.label} onChange={(e) => p.onChange(e.currentTarget.value)}>
      {p.options.map((o) => {
        const [v, text] = typeof o === 'string' ? [o, o] : o
        return <option value={v}>{text}</option>
      })}
    </select>
  )
}

const parseList = (s: string) => s.split(/[\s,]+/).filter(Boolean)

/** Comma separated list. Keeps the typed text so separators are not eaten. */
export function ListInput(p: { value: string[] | null; onChange: (v: string[]) => void; placeholder?: string; label?: string }) {
  const [text, setText] = useState((p.value ?? []).join(', '))
  useEffect(() => {
    if (JSON.stringify(parseList(text)) !== JSON.stringify(p.value ?? [])) setText((p.value ?? []).join(', '))
  }, [p.value])
  return (
    <input
      value={text}
      placeholder={p.placeholder}
      aria-label={p.label}
      spellcheck={false}
      onInput={(e) => {
        setText(e.currentTarget.value)
        p.onChange(parseList(e.currentTarget.value))
      }}
    />
  )
}

/** Write-only secret: the stored value is never shown, only kept, replaced or removed. */
export function SecretInput(p: { value: string; onChange: (v: string) => void; label: string }) {
  const stored = p.value === '<redacted>'
  return (
    <span class="flex gap-2">
      <input
        type="password"
        autocomplete="new-password"
        aria-label={p.label}
        value={stored ? '' : p.value}
        placeholder={stored ? 'stored — type to replace' : 'not set'}
        onInput={(e) => p.onChange(e.currentTarget.value)}
      />
      {stored && (
        <button type="button" class="btn" onClick={() => confirm(`Remove the stored ${p.label}?`) && p.onChange('')}>
          Remove
        </button>
      )}
    </span>
  )
}

export function SaveBar<T>({ ed }: { ed: Editor<T> }) {
  return (
    <div class="mt-3">
      {ed.conflict ? (
        <Note tone="warn">
          Someone else changed the configuration since you loaded it.
          <span class="mt-2 flex flex-wrap gap-2">
            <button class="btn" onClick={ed.reset}>
              Discard mine and reload
            </button>
            <button class="btn" onClick={() => confirm('Overwrite their version of this section with yours?') && void ed.save(true)}>
              Overwrite with mine
            </button>
          </span>
        </Note>
      ) : (
        <ErrorNote error={ed.error} />
      )}
      <div class="flex items-center gap-2">
        <button class="btn btn-primary" disabled={!ed.dirty || ed.busy} onClick={() => void ed.save()}>
          {ed.busy ? 'Saving…' : 'Save'}
        </button>
        <button class="btn" disabled={!ed.dirty || ed.busy} onClick={ed.reset}>
          Revert
        </button>
        <span class="text-muted" role="status">
          {ed.dirty ? 'Unsaved changes' : ed.saved ? 'Saved' : ''}
        </span>
      </div>
    </div>
  )
}

/** Replace, or with no value remove, the item at i. */
export const replaced = <T,>(list: T[], i: number, v?: T) => (v === undefined ? list.filter((_, j) => j !== i) : list.map((x, j) => (j === i ? v : x)))

export const RemoveButton = (p: { what: string; onClick: () => void; children?: ComponentChildren; quiet?: boolean; disabled?: boolean }) => (
  <button type="button" class={p.quiet ? 'btn btn-quiet px-2!' : 'btn'} disabled={p.disabled} aria-label={`Remove ${p.what}`} onClick={() => confirm(`Remove ${p.what}?`) && p.onClick()}>
    {p.children ?? '✕'}
  </button>
)

export const clock = (ms: number) => {
  const s = Math.max(0, Math.round(ms / 1000))
  const h = Math.floor(s / 3600)
  return `${h ? h + ':' : ''}${String(Math.floor(s / 60) % 60).padStart(2, '0')}:${String(s % 60).padStart(2, '0')}`
}
export const when = (t: string) => (t && !t.startsWith('0001') ? new Date(t).toLocaleString() : '—')
export const readFile = (e: JSX.TargetedEvent<HTMLInputElement>, then: (text: string) => void) => {
  const f = e.currentTarget.files?.[0]
  if (f) void f.text().then(then)
  e.currentTarget.value = ''
}
