// Views, zones and Reverse Resolvers edited as one draft and saved as one revision.
import { useEffect, useState } from 'preact/hooks'
import { APIError, call, describe, type Config, type FieldError, type Listener, type ReverseResolver, type View, type Zone } from '../api'
import { dirtyDrafts, ErrorNote, Note, useFeed } from '../ui'
import { usePair } from '../pair'

export interface DNS { views: View[]; zones: Zone[]; reverse_resolvers: ReverseResolver[] }
interface Snapshot { revision: number; config: Config }
interface Base extends Snapshot { value: DNS }

const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b)
const dnsOf = (c: Config): DNS => ({ views: c.views ?? [], zones: c.zones ?? [], reverse_resolvers: c.reverse_resolvers ?? [] })
const baseOf = (s: Snapshot): Base => ({ ...s, value: dnsOf(s.config) })

function normalizeFieldPath(path: string, scope?: keyof DNS): string {
  if (!path) return path
  if (scope && path.startsWith('[')) return `${scope}${path}`
  return path
}

export function useDnsDraft() {
  const { sharedReadOnly } = usePair()
  const feed = useFeed<Snapshot>('/config', 5000)
  const [base, setBase] = useState<Base>()
  const [draft, setDraft] = useState<DNS>()
  const [state, setState] = useState({ busy: false, conflict: false, saved: false, error: '', fields: [] as FieldError[] })

  const viewsDirty = !!base && !!draft && !same(draft.views, base.value.views)
  const zonesDirty = !!base && !!draft && !same(draft.zones, base.value.zones)
  const reverseDirty = !!base && !!draft && !same(draft.reverse_resolvers, base.value.reverse_resolvers)
  const dirty = viewsDirty || zonesDirty || reverseDirty
  const adopt = (s: Snapshot) => {
    const next = baseOf(s)
    setBase(next)
    setDraft(next.value)
    setState((x) => ({ ...x, conflict: false, error: '', fields: [] }))
  }

  // A refresh never touches a draft that has edits.
  useEffect(() => {
    const s = feed.data
    if (!s || (base && s.revision <= base.revision)) return
    const incoming = dnsOf(s.config)
    if (!base || !dirty || same(incoming, draft)) adopt(s)
    else if (same(incoming, base.value)) setBase(baseOf(s))
    else setState((x) => ({ ...x, conflict: true }))
  }, [feed.data])

  useEffect(() => {
    if (zonesDirty) dirtyDrafts.add('local-dns/zones')
    else dirtyDrafts.delete('local-dns/zones')
    if (viewsDirty) dirtyDrafts.add('local-dns/views')
    else dirtyDrafts.delete('local-dns/views')
    if (reverseDirty) dirtyDrafts.add('local-dns/reverse')
    else dirtyDrafts.delete('local-dns/reverse')
    return () => {
      dirtyDrafts.delete('local-dns/zones')
      dirtyDrafts.delete('local-dns/views')
      dirtyDrafts.delete('local-dns/reverse')
    }
  }, [zonesDirty, viewsDirty, reverseDirty])

  const fail = (e: unknown, scope?: keyof DNS) => {
    const conflict = e instanceof APIError && e.status === 409
    const fields = e instanceof APIError ? e.fields.map((f) => ({ ...f, path: normalizeFieldPath(f.path, scope) })) : []
    const error =
      conflict ? ''
      : e instanceof APIError ? [e.message, ...fields.map((f) => `${f.path}: ${f.message}`)].join('\n')
      : describe(e)
    setState({ busy: false, saved: false, conflict, error, fields })
  }

  /** `override` writes the edited sections over whatever is stored now. */
  const save = async (override = false) => {
    if (sharedReadOnly) return
    if (!base || !draft) return
    setState((x) => ({ ...x, busy: true, error: '', fields: [] }))
    const changed = ([['views', viewsDirty], ['zones', zonesDirty], ['reverse_resolvers', reverseDirty]] as const)
      .filter(([, isDirty]) => isDirty)
      .map(([name]) => name)
    const scope = changed.length === 1 ? changed[0] : undefined
    try {
      const from = override ? await call<Snapshot>('GET', '/config') : base
      if (scope) await call('PUT', `/config/${scope}`, { body: draft[scope], revision: from.revision })
      else {
        // JSON is YAML, so the apply endpoint takes the configuration as it came.
        const edited = Object.fromEntries(changed.map((name) => [name, draft[name]]))
        await call('POST', '/config/apply', { yaml: JSON.stringify({ ...from.config, ...edited }), revision: from.revision })
      }
      adopt(await call<Snapshot>('GET', '/config'))
      setState({ busy: false, saved: true, conflict: false, error: '', fields: [] })
      dispatchEvent(new Event('config-changed'))
    } catch (e) {
      fail(e, scope)
    }
  }

  const savedConfig: DNS | undefined = base?.value
  const listeners: Listener[] = base?.config.listeners ?? []

  return {
    sharedReadOnly,
    draft,
    savedConfig,
    listeners,
    dirty,
    viewsDirty,
    zonesDirty,
    reverseDirty,
    ...state,
    loadError: feed.error,
    set: (part: Partial<DNS>) => {
      if (sharedReadOnly) return
      setDraft((d) => ({ ...d!, ...part }))
      setState((x) => ({ ...x, saved: false }))
    },
    undo: async () => {
      try {
        adopt(await call<Snapshot>('GET', '/config'))
        setState((x) => ({ ...x, saved: false }))
      } catch (e) {
        fail(e)
      }
    },
    save,
  }
}

export type DnsDraft = ReturnType<typeof useDnsDraft>

/** Shown only while there is something to save or to say. */
export function DnsSaveBar({
  d,
  currentSub,
  selectedZone,
  onJumpZone,
}: {
  d: DnsDraft
  currentSub?: string
  selectedZone?: number
  onJumpZone?: (index: number) => void
}) {
  if (!d.dirty && !d.busy && !d.conflict && !d.error && !d.saved) return null

  const hasViewsError = d.fields.some((f) => f.path.startsWith('views'))
  const hasReverseError = d.fields.some((f) => f.path.startsWith('reverse_resolvers'))
  const changed = [d.zonesDirty && 'zones', d.viewsDirty && 'views', d.reverseDirty && 'Reverse Resolvers'].filter(Boolean)
  const changedWords = changed.length > 2 ? `${changed.slice(0, -1).join(', ')} and ${changed.at(-1)}` : changed.join(' and ')
  const badZoneIndices = [...new Set(d.fields.map((f) => /^zones\[(\d+)\]/.exec(f.path)?.[1]).filter((x): x is string => x !== undefined).map(Number))]
  const jumpZones = badZoneIndices.filter((idx) => currentSub !== 'zones' || idx !== selectedZone)

  return (
    <div class="savebar border-line sticky bottom-0 z-10 mt-auto rounded-lg border shadow-lg">
      {d.conflict ? (
        <Note tone="warn">
          Someone else changed views, zones, or Reverse Resolvers since you loaded them.
          <span class="mt-2 flex flex-wrap gap-2">
            <button type="button" class="btn" onClick={() => void d.undo()}>
              Discard mine and reload
            </button>
            <button type="button" class="btn" disabled={d.sharedReadOnly} onClick={() => confirm('Overwrite their version with yours?') && void d.save(true)}>
              Overwrite with mine
            </button>
          </span>
        </Note>
      ) : (
        <>
          <ErrorNote error={d.error} />
          {(hasViewsError && currentSub !== 'views') || (hasReverseError && currentSub !== 'reverse') || jumpZones.length > 0 ? (
            <div class="mb-2 flex flex-wrap items-center gap-2 text-xs">
              {hasViewsError && currentSub !== 'views' && (
                <a href="#/local-dns/views" class="btn btn-sm">
                  Go to Client views error →
                </a>
              )}
              {hasReverseError && currentSub !== 'reverse' && (
                <a href="#/local-dns/reverse" class="btn btn-sm">
                  Go to Reverse resolvers error →
                </a>
              )}
              {jumpZones.map((idx) => {
                const name = d.draft?.zones[idx]?.name || `zone #${idx + 1}`
                return (
                  <button
                    key={idx}
                    type="button"
                    class="btn btn-sm"
                    onClick={() => {
                      onJumpZone?.(idx)
                      location.hash = '#/local-dns/zones'
                    }}
                  >
                    Go to {name} error →
                  </button>
                )
              })}
            </div>
          ) : null}
        </>
      )}
      <div class="flex flex-wrap items-center justify-end gap-2">
        <span class="text-muted mr-auto" role="status">
          {d.dirty ? `Unsaved changes to ${changedWords}` : d.saved ? 'Saved' : ''}
        </span>
        <button type="button" class="btn" disabled={!d.dirty || d.busy} onClick={() => void d.undo()}>
          Undo
        </button>
        <button type="button" class="btn btn-primary" disabled={!d.dirty || d.busy || d.sharedReadOnly} onClick={() => void d.save()}>
          {d.busy ? 'Saving…' : 'Save'}
        </button>
      </div>
    </div>
  )
}
