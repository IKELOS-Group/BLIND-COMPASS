import type { ComponentChildren } from 'preact'
import { useCallback, useEffect, useRef, useState } from 'preact/hooks'
import { APIError, auth, call, describe, type FieldError } from '../api'
import {
  defaultArchiveConfig,
  formatBytes,
  formatLag,
  type ArchiveConfig,
  type ArchiveStatus,
} from '../logic/archive'
import { hrefFor } from '../logic/nav'
import { usePair } from '../pair'
import { PeerAge, SharedReadOnly } from '../pair-status'
import {
  Card,
  Check,
  dirtyDrafts,
  ErrorNote,
  Field,
  Grid,
  Loading,
  Note,
  Num,
  readFile,
  SaveBar,
  SecretInput,
  State,
  Text,
  when,
  type Editor,
} from '../ui'

function normalizeArchiveConfig(raw?: Partial<ArchiveConfig>): ArchiveConfig {
  return {
    ...defaultArchiveConfig,
    ...raw,
    retention_days: raw?.retention_days ?? defaultArchiveConfig.retention_days,
  }
}

/** Edit the shared `archive` config section without modifying api.ts. */
function useArchiveSection(): { ed?: Editor<ArchiveConfig>; error: string } {
  const [base, setBase] = useState<{ revision: number; value: ArchiveConfig }>()
  const [draft, setDraft] = useState<ArchiveConfig>()
  const [loadError, setLoadError] = useState('')
  const [state, setState] = useState({ busy: false, conflict: false, error: '', fields: [] as FieldError[], saved: false })
  const dirty = !!base && JSON.stringify(draft) !== JSON.stringify(base.value)

  const fetchConfig = useCallback(() => call<{ revision: number; config: { archive?: ArchiveConfig } }>('GET', '/config'), [])
  const load = useCallback(async () => {
    try {
      const r = await fetchConfig()
      const value = normalizeArchiveConfig(r.config.archive)
      setBase({ revision: r.revision, value })
      setDraft(value)
      setState((s) => ({ ...s, conflict: false, error: '', fields: [] }))
      setLoadError('')
    } catch (e) {
      setLoadError(describe(e))
    }
  }, [fetchConfig])

  useEffect(() => {
    void load()
  }, [load])

  const dirtyRef = useRef(dirty)
  dirtyRef.current = dirty
  const baseRef = useRef(base)
  baseRef.current = base
  useEffect(() => {
    const follow = async () => {
      const r = await fetchConfig().catch(() => undefined)
      const b = baseRef.current
      if (!r || !b || r.revision === b.revision) return
      const next = normalizeArchiveConfig(r.config.archive)
      if (JSON.stringify(next) === JSON.stringify(b.value)) setBase({ revision: r.revision, value: b.value })
      else if (!dirtyRef.current) void load()
    }
    addEventListener('config-changed', follow)
    return () => removeEventListener('config-changed', follow)
  }, [load, fetchConfig])

  useEffect(() => {
    if (dirty) dirtyDrafts.add('archive')
    else dirtyDrafts.delete('archive')
    return () => void dirtyDrafts.delete('archive')
  }, [dirty])

  if (!base || !draft) return { error: loadError }

  const ed: Editor<ArchiveConfig> = {
    draft,
    dirty,
    ...state,
    set: (next) => {
      setDraft(next)
      setState((s) => ({ ...s, saved: false }))
    },
    reset: () => void load(),
    save: async (override = false) => {
      setState((s) => ({ ...s, busy: true, error: '', fields: [] }))
      try {
        const revision = override ? (await fetchConfig()).revision : base.revision
        await call('PUT', '/config/archive', { body: draft, revision })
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

type StatusResult =
  | { kind: 'loading' }
  | { kind: 'disabled'; message: string }
  | { kind: 'ok'; status: ArchiveStatus }
  | { kind: 'unreachable'; status?: ArchiveStatus; message: string }
  | { kind: 'error'; message: string }

async function fetchArchiveStatus(background: boolean, peer: boolean): Promise<StatusResult> {
  const headers: Record<string, string> = {}
  if (auth.csrf) headers['X-CSRF-Token'] = auth.csrf
  if (background) headers['X-Background'] = '1'
  let res: Response
  try {
    res = await fetch(peer ? '/api/v1/peer/archive/status' : '/api/v1/archive/status', { method: 'GET', headers })
  } catch {
    return { kind: 'error', message: 'Cannot reach the server' }
  }
  const data = (await res.json().catch(() => ({}))) as Partial<ArchiveStatus> & { error?: string }
  if (res.status === 401) {
    auth.onExpired()
    return { kind: 'error', message: data.error ?? 'Session expired' }
  }
  if (res.status === 409) {
    return { kind: 'disabled', message: data.error ?? 'Lookup Archive is not enabled.' }
  }
  if (res.status === 503) {
    const hasLocal = typeof data.queued === 'number' && typeof data.spooled_batches === 'number'
    return {
      kind: 'unreachable',
      status: hasLocal ? (data as ArchiveStatus) : undefined,
      message: data.error ?? 'Lookup Archive is unreachable.',
    }
  }
  if (!res.ok) {
    return { kind: 'error', message: data.error ?? res.statusText }
  }
  return { kind: 'ok', status: data as ArchiveStatus }
}

function StatusRow({ label, value, detail }: { label: string; value: ComponentChildren; detail?: string }) {
  return (
    <div class="border-line bg-bg/60 rounded-md border px-3 py-2">
      <dt class="text-muted text-xs">{label}</dt>
      <dd class="mt-0.5 font-mono text-[14px] font-medium [overflow-wrap:anywhere]">{value}</dd>
      {detail && <div class="text-muted mt-0.5 text-xs [overflow-wrap:anywhere]">{detail}</div>}
    </div>
  )
}

function ArchiveStatusCard({ peer = false, name }: { peer?: boolean; name?: string }) {
  const [result, setResult] = useState<StatusResult>({ kind: 'loading' })
  const [busy, setBusy] = useState(false)
  const { pair } = usePair()
  const down = peer && !pair?.peer?.reachable

  const reload = useCallback(async (background = false) => {
    if (!background) setBusy(true)
    const next = await fetchArchiveStatus(background, peer)
    setResult(next)
    if (!background) setBusy(false)
  }, [peer])

  useEffect(() => {
    if (down) return
    void reload(false)
    const timer = setInterval(() => void reload(true), 5000)
    const onConfigChanged = () => void reload(true)
    addEventListener('config-changed', onConfigChanged)
    return () => {
      clearInterval(timer)
      removeEventListener('config-changed', onConfigChanged)
    }
  }, [reload, down])

  if (down) {
    return (
      <Card title={`Lookup Archive status of ${name}`} actions={<button type="button" class="btn btn-sm" disabled title="Peer is unreachable">Refresh</button>}>
        <Note tone="warn">Peer is unreachable, so its Lookup Archive status cannot be read. {pair?.peer ? <PeerAge peer={pair.peer} /> : 'No status has been received yet.'}</Note>
      </Card>
    )
  }

  return (
    <Card
      title={name ? `Lookup Archive status of ${name}` : "This Node's Lookup Archive status"}
      actions={
        <button type="button" class="btn btn-sm" disabled={busy} onClick={() => void reload(false)}>
          {busy ? 'Checking…' : 'Refresh'}
        </button>
      }
    >
      {result.kind === 'loading' && <Loading />}
      {result.kind === 'error' && <ErrorNote error={result.message} />}
      {result.kind === 'disabled' && (
        <div class="space-y-1.5">
          <p>
            <State tone="idle">Disabled</State>
          </p>
          <p class="text-muted">The Lookup Archive is off. Enable it above and save to start shipping lookups from both Nodes.</p>
        </div>
      )}
      {(result.kind === 'ok' || result.kind === 'unreachable') && (() => {
        const s = result.status
        const reachable = result.kind === 'ok' && !!s?.reachable
        const pending = !!s && (s.queued > 0 || s.spooled_batches > 0)
        const lagText = s ? formatLag(s.lag_seconds, pending) : 'Unknown'
        const lagTone = !s ? 'idle' : s.lag_seconds >= 60 ? 'bad' : s.lag_seconds >= 5 || pending ? 'busy' : 'ok'
        const lastError = s?.last_error || (result.kind === 'unreachable' ? result.message : '')
        const hasDiskSpool = !!s && (s.spooled_batches > 0 || s.spooled_bytes > 0)
        return (
          <div class="space-y-3">
            <div class="flex flex-wrap items-center gap-x-4 gap-y-1">
              <State tone={reachable ? 'ok' : 'bad'}>{reachable ? 'Reachable' : 'Unreachable'}</State>
              {s && <State tone={lagTone}>{lagText}</State>}
              {s?.last_ok && <span class="text-muted text-xs">Last successful contact: {when(s.last_ok)}</span>}
            </div>

            {lastError && <Note tone={reachable ? 'warn' : 'bad'}>Last error: {lastError}</Note>}

            {s && (
              <dl class="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
                <StatusRow
                  label="Shipping lag"
                  value={lagText}
                  detail={s.queued > 0 ? `${s.queued.toLocaleString()} lookups queued in memory` : 'Memory queue is empty'}
                />
                <StatusRow
                  label="Waiting on disk"
                  value={hasDiskSpool ? `${s.spooled_batches.toLocaleString()} ${s.spooled_batches === 1 ? 'batch' : 'batches'} (${formatBytes(s.spooled_bytes)})` : 'Nothing spooled (0 B)'}
                  detail={hasDiskSpool ? 'Retrying automatically with backoff' : 'All batches delivered'}
                />
                <StatusRow
                  label="Shipped by this Node"
                  value={`${s.sent.toLocaleString()} sent`}
                  detail={s.dropped > 0 ? `${s.dropped.toLocaleString()} records dropped` : '0 records dropped'}
                />
                <StatusRow
                  label="Dropped records"
                  value={<span class={s.dropped > 0 ? 'text-bad' : 'text-ok'}>{s.dropped.toLocaleString()}</span>}
                  detail={s.dropped > 0 ? 'Queue or on-disk spool reached its limit' : 'No records lost since restart'}
                />
                <StatusRow
                  label="Total archived rows"
                  value={reachable ? s.rows.toLocaleString() : 'Unavailable'}
                  detail={reachable ? 'Shared across the Pair in the configured table' : 'Cannot query table while unreachable'}
                />
                <StatusRow
                  label="Archive coverage"
                  value={
                    reachable
                      ? s.oldest || s.newest
                        ? `${s.oldest ? when(s.oldest) : '—'} to ${s.newest ? when(s.newest) : '—'}`
                        : 'No records yet'
                      : 'Unavailable'
                  }
                  detail={reachable ? 'Oldest to newest stored lookup' : 'Cannot query table while unreachable'}
                />
              </dl>
            )}
          </div>
        )
      })()}
    </Card>
  )
}

export function LookupArchive() {
  const { ed, error } = useArchiveSection()
  const { pair, paired, sharedReadOnly } = usePair()

  return (
    <>
      <Card
        title="Lookup Archive settings"
        actions={
          <a href={hrefFor('search')} class="btn btn-sm no-underline">
            Open Search
          </a>
        }
      >
        {!ed ? (
          <Loading error={error} />
        ) : (
          <>
            <SharedReadOnly />
            <fieldset disabled={sharedReadOnly} class="min-w-0">
            <p class="text-muted mb-3">
              Shared setting for both Nodes in the Pair. Each Node ships every lookup directly over the host network to ClickHouse (never through a Tunnel).
              The Primary creates the table and maintains its retention policy.
            </p>
            <div class="mb-3">
              <Check label="Enable Lookup Archive" value={ed.draft.enabled} onChange={(enabled) => ed.set({ ...ed.draft, enabled })} />
            </div>
            <Grid>
              <Field label="ClickHouse HTTP URL" hint="HTTP or HTTPS URL with an IP literal and port, e.g. https://192.0.2.10:8443">
                <Text
                  value={ed.draft.url}
                  onChange={(url) => ed.set({ ...ed.draft, url })}
                  placeholder="https://192.0.2.10:8443"
                  class="font-mono"
                />
              </Field>
              <Field label="Database" hint="Letters, digits or underscores (default blind_compass).">
                <Text value={ed.draft.database} onChange={(database) => ed.set({ ...ed.draft, database })} class="font-mono" />
              </Field>
              <Field label="Table" hint="Letters, digits or underscores (default lookups).">
                <Text value={ed.draft.table} onChange={(table) => ed.set({ ...ed.draft, table })} class="font-mono" />
              </Field>
              <Field label="Retention (days)" hint="1 to 3,650 days (default 90).">
                <Num
                  min={1}
                  max={3650}
                  value={ed.draft.retention_days}
                  onChange={(retention_days) => ed.set({ ...ed.draft, retention_days })}
                />
              </Field>
              <Field label="Write user (write-only)" hint="May INSERT, CREATE TABLE and ALTER TABLE; no SELECT.">
                <SecretInput
                  label="write user"
                  value={ed.draft.write_user}
                  onChange={(write_user) => ed.set({ ...ed.draft, write_user })}
                />
              </Field>
              <Field label="Write password (write-only)">
                <SecretInput
                  label="write password"
                  value={ed.draft.write_password}
                  onChange={(write_password) => ed.set({ ...ed.draft, write_password })}
                />
              </Field>
              <Field label="Read user (write-only)" hint="SELECT only; used for Search queries.">
                <SecretInput
                  label="read user"
                  value={ed.draft.read_user}
                  onChange={(read_user) => ed.set({ ...ed.draft, read_user })}
                />
              </Field>
              <Field label="Read password (write-only)">
                <SecretInput
                  label="read password"
                  value={ed.draft.read_password}
                  onChange={(read_password) => ed.set({ ...ed.draft, read_password })}
                />
              </Field>
            </Grid>
            <div class="mt-3">
              <Field label="CA certificate (PEM, optional)" hint="Trust this certificate when connecting over HTTPS. Public certificate only, never a private key.">
                <textarea
                  class="font-mono"
                  rows={5}
                  spellcheck={false}
                  placeholder="-----BEGIN CERTIFICATE-----"
                  value={ed.draft.ca_pem}
                  onInput={(e) => ed.set({ ...ed.draft, ca_pem: e.currentTarget.value })}
                />
              </Field>
              <div class="mt-1">
                <input type="file" accept=".pem,.crt,.cer" aria-label="Upload CA certificate PEM file" onChange={(e) => readFile(e, (ca_pem) => ed.set({ ...ed.draft, ca_pem }))} />
              </div>
            </div>
            <SaveBar ed={ed} />
            </fieldset>
          </>
        )}
      </Card>
      <ArchiveStatusCard name={paired ? `${pair?.self.node} (this Node)` : undefined} />
      {paired && pair?.peer && <ArchiveStatusCard peer name={pair.peer.node} />}
    </>
  )
}
