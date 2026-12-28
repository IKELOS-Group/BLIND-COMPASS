// The unsaved VPN and upstream settings, saving them, and following what the
// daemon did with them.
import { useEffect, useRef, useState } from 'preact/hooks'
import { APIError, call, describe, type Config, type FieldError, type NodeSelection } from '../api'
import { outcome, type Outcome } from '../logic/changes'
import { diagnose, latestFault } from '../logic/diagnose'
import { onRefresh } from '../logic/refresh'
import type { DaemonStatus, EgressStatus, Location, Preview, Route, RouteReport, Server, Settings, VPN } from '../logic/types'
import { usePair } from '../pair'
import { dirtyDrafts, useFeed } from '../ui'

interface Snapshot { revision: number; config: Config }
interface Base { revision: number; config: Config; value: Settings }

const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b)
const settingsOf = (c: Config): Settings => ({ vpn: c.vpn, upstream: c.upstream })
const baseOf = (s: Snapshot): Base => ({ ...s, value: settingsOf(s.config) })

/** A preview needs no keys, so none leave the page for it. */
export const previewBody = (vpn: VPN): VPN => ({
  ...vpn,
  profiles: vpn.profiles?.map((p) => ({ ...p, private_key: '', preshared_key: '' })) ?? null,
  mullvad: vpn.mullvad && { ...vpn.mullvad, private_key: '' },
})
export const fetchPreview = (vpn: VPN, node: NodeSelection = 'this') => call<Preview>('POST', '/servers/preview', { body: previewBody(vpn), node })

export function useVpnDraft() {
  const { sharedReadOnly } = usePair()
  const feed = useFeed<Snapshot>('/config', 5000)
  const [base, setBase] = useState<Base>()
  const [draft, setDraft] = useState<Settings>()
  const [conflict, setConflict] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [fields, setFields] = useState<FieldError[]>([])
  const [result, setResult] = useState<Outcome>()
  const following = useRef(0)
  useEffect(() => () => void following.current++, [])

  const dirty = !!base && !same(draft, base.value)
  const adopt = (s: Snapshot) => {
    const next = baseOf(s)
    setBase(next)
    setDraft(next.value)
    setConflict(false)
  }

  // A refresh never touches a draft that has edits.
  useEffect(() => {
    const s = feed.data
    if (!s || (base && s.revision <= base.revision)) return
    const next = base ? onRefresh(base.value, draft!, settingsOf(s.config)) : 'adopt'
    if (next === 'adopt') adopt(s)
    else if (next === 'rebase') setBase(baseOf(s))
    else setConflict(true)
  }, [feed.data])

  useEffect(() => {
    if (dirty) dirtyDrafts.add('vpn')
    else dirtyDrafts.delete('vpn')
    return () => void dirtyDrafts.delete('vpn')
  }, [dirty])

  const follow = async (revision: number, saved: Settings, locations: Location[]) => {
    const turn = ++following.current
    const start = performance.now()
    const get = <T,>(path: string) => call<T>('GET', path, { background: true })
    while (turn === following.current) {
      await new Promise((r) => setTimeout(r, 400))
      try {
        const [status, egress, servers, upstream, preview] = await Promise.all([
          get<DaemonStatus>('/status'), get<EgressStatus>('/egress'), get<Server[]>('/servers'),
          get<{ routes: Route[]; stranded?: Record<string, RouteReport> }>('/upstream'), fetchPreview(saved.vpn).catch(() => undefined),
        ])
        if (turn !== following.current) return
        const diagnosis = diagnose({ settings: saved, status, egress, servers, preview, locations, routes: upstream.routes, stranded: upstream.stranded, now: Date.now() })
        const live = egress.tunnels.filter((t) => t.state === 'active')
        const next = outcome({
          revision, activeRevision: status.active_revision, configError: status.config_error, healthy: egress.healthy,
          exit: live[0]?.name, replacing: live.some((t) => t.replacing),
          failure: latestFault(egress, servers)?.fault.detail, diagnosis, elapsedMs: performance.now() - start,
        })
        setResult(next)
        if (next.done) return dispatchEvent(new Event('config-changed'))
      } catch (e) {
        if (turn === following.current) setResult({ done: true, ok: false, text: `Saved, but its effect is unknown: ${describe(e)}` })
        return
      }
    }
  }

  /**
   * Saves the draft as one revision: one section by its own endpoint, both
   * together by applying the whole configuration. Redacted secrets keep what is
   * stored.
   */
  const save = async (locations: Location[], override = false) => {
    if (!base || !draft || sharedReadOnly) return
    setBusy(true)
    setError('')
    setFields([])
    setResult(undefined)
    try {
      const from = override ? baseOf(await call<Snapshot>('GET', '/config')) : base
      const vpn = !same(draft.vpn, base.value.vpn)
      const upstream = !same(draft.upstream, base.value.upstream)
      // JSON is YAML, so the apply endpoint takes the configuration as it came.
      const r =
        vpn && upstream
          ? await call<{ revision: number }>('POST', '/config/apply', { yaml: JSON.stringify({ ...from.config, ...draft }), revision: from.revision })
          : await call<{ revision: number }>('PUT', `/config/${vpn ? 'vpn' : 'upstream'}`, { body: vpn ? draft.vpn : draft.upstream, revision: from.revision })
      const now = await call<Snapshot>('GET', '/config')
      adopt(now)
      setResult({ done: false, ok: false, text: 'Saved. Applying…' })
      dispatchEvent(new Event('config-changed'))
      void follow(r.revision, settingsOf(now.config), locations)
    } catch (e) {
      if (e instanceof APIError && e.status === 409) setConflict(true)
      else {
        setError(e instanceof APIError ? e.message : describe(e))
        setFields(e instanceof APIError ? e.fields : [])
      }
    } finally {
      setBusy(false)
    }
  }

  return {
    saved: base?.value,
    revision: base?.revision ?? 0,
    draft,
    dirty,
    conflict,
    busy,
    sharedReadOnly,
    error,
    fields,
    result,
    loadError: feed.error,
    set: (next: Settings) => {
      following.current++
      setResult(undefined)
      setDraft(next)
    },
    undo: async () => {
      setError('')
      setFields([])
      adopt(await call<Snapshot>('GET', '/config'))
    },
    save,
    reload: feed.reload,
  }
}
export type VpnDraft = ReturnType<typeof useVpnDraft>
