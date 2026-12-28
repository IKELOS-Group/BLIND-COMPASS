import { useEffect, useRef } from 'preact/hooks'
import type { Preview } from '../logic/types'
import { changes } from '../logic/changes'
import type { Location } from '../logic/types'
import type { VpnDraft } from './draft'

/** One bar for both sections: what will change, then what came of it. */
export function SaveBar({ d, locations, preview, peer, peerUnavailable }: { d: VpnDraft; locations: Location[]; preview?: Preview; peer: boolean; peerUnavailable: boolean }) {
  const list = d.dirty && d.saved && d.draft ? changes(d.saved, d.draft, locations) : []
  const r = d.result
  const active = d.dirty || d.conflict || !!d.error || !!r
  // The pressed button is disabled, then gone: keep keyboard focus in the bar.
  const bar = useRef<HTMLDivElement>(null)
  const saving = useRef(false)
  useEffect(() => {
    if (saving.current && !d.busy && (document.activeElement === document.body || bar.current!.contains(document.activeElement))) bar.current!.focus()
    saving.current = d.busy
  }, [d.busy])
  return (
    <div ref={bar} tabIndex={-1} class={`savebar ${active ? '' : 'savebar-idle'}`}>
      {d.conflict && (
        <div class="text-warn mb-2">
          Someone else changed these settings since you loaded them.
          <span class="mt-2 flex flex-wrap gap-2">
            <button type="button" class="btn" onClick={() => void d.undo()}>Discard mine</button>
            <button type="button" class="btn" disabled={d.sharedReadOnly} onClick={() => confirm('Overwrite their VPN and route settings with yours?') && void d.save(locations, true)}>
              Overwrite with mine
            </button>
          </span>
        </div>
      )}
      {d.error && (
        <div role="alert" class="text-bad mb-2 max-h-32 overflow-auto">
          {d.error}
          {d.fields.map((f) => (
            <p class="text-xs">
              <span class="font-mono">{f.path}</span> {f.message}
            </p>
          ))}
        </div>
      )}
      {d.dirty ? (
        <>
          <ul class="mb-2 max-h-28 overflow-auto" aria-label="Unsaved changes">
            {list.map((c) => (
              <li class="flex gap-2">
                <span aria-hidden="true" class="text-accent">•</span>
                <span class="min-w-0 break-words">{c}</span>
              </li>
            ))}
          </ul>
          <div class="flex items-center gap-2">
            <p class={`min-w-0 flex-1 text-xs ${preview && !preview.servers ? 'text-warn' : 'text-muted'}`} role="status">
              {peerUnavailable ? 'Peer server count unavailable.' : !preview ? 'Counting servers…' : preview.servers ? `${preview.servers} ${preview.servers === 1 ? 'server matches' : 'servers match'}` : '⚠ 0 servers match: DNS would stay down'}
            </p>
            <button type="button" class="btn" disabled={d.busy} onClick={() => void d.undo()}>Undo</button>
            <button type="button" class="btn btn-primary" disabled={d.busy || d.sharedReadOnly} onClick={() => void d.save(locations)}>
              {d.busy ? 'Saving…' : 'Save'}
            </button>
          </div>
        </>
      ) : (
        <p role="status" class={r ? (r.ok ? 'text-ok' : r.done ? 'text-bad' : 'text-warn') : 'text-muted'}>
          {r ? <>{peer && 'This Node · '}{r.text}</> : 'No unsaved changes'}
        </p>
      )}
    </div>
  )
}
