import { useState } from 'preact/hooks'
import { call, type Protection, type Protections } from '../../api'
import { pending, stateWords, toggleProtection } from '../../logic/blocking'
import { usePair } from '../../pair'
import { ErrorNote, Loading, Note, SaveBar, State, Switch, useAction, when, type Editor } from '../../ui'

function Entries({ id }: { id: string }) {
  const { node } = usePair()
  const [text, setText] = useState<string>()
  const a = useAction()
  return (
    <details
      class="mt-1"
      onToggle={(e) => {
        if (e.currentTarget.open && text === undefined && !a.busy)
          void a.run(async () => setText(await call<string>('GET', `/protections/${encodeURIComponent(id)}/entries`, { text: true, node })))
      }}
    >
      <summary class="text-accent touch flex min-h-7 cursor-pointer items-center">View entries</summary>
      <ErrorNote error={a.error} />
      {text === undefined ? (
        !a.error && <p class="text-muted">Loading…</p>
      ) : (
        <pre tabIndex={0} class="bg-bg border-line mt-1 max-h-60 overflow-auto rounded-md border p-2.5 font-mono text-xs [overflow-wrap:anywhere] whitespace-pre-wrap">{text}</pre>
      )}
    </details>
  )
}

function Sources({ p }: { p: Protection }) {
  return (
    <ul class="mt-1.5 space-y-0.5 text-xs" aria-label={`Sources of ${p.name}`}>
      {(p.sources ?? []).map((s) => (
        <li key={s.name} class="[overflow-wrap:anywhere]">
          {s.name}
          {p.state !== 'off' && (
            <>
              {s.last_error ? (
                // With a cached copy the source still blocks: degraded, not broken.
                <span class={s.rules > 0 ? 'text-warn' : 'text-bad'}>
                  {' '}
                  · {s.rules > 0 ? `Refresh failed, using the copy from ${when(s.updated_at)}` : 'Failed'}: {s.last_error}
                </span>
              ) : (
                <span class="text-muted"> · {s.updated_at && !s.updated_at.startsWith('0001') ? `updated ${when(s.updated_at)}` : 'not downloaded yet'}</span>
              )}
            </>
          )}
        </li>
      ))}
    </ul>
  )
}

export function ProtectionsPane({ ed, data, definitions, error, blockingOff }: { ed: Editor<{ enabled: string[] | null }>; data?: Protections; definitions?: Protections; error: string; blockingOff: boolean }) {
  const { node, sharedReadOnly } = usePair()
  const protections = (data ?? definitions)?.protections
  if (!protections) return <Loading error={error} />
  const enabled = ed.draft.enabled ?? []
  return (
    <>
      <ErrorNote error={error} />
      {blockingOff && <Note tone="warn">Blocking is turned off, so no Protection is applied. Turn it on under <a href="#/blocking/settings">Settings</a>.</Note>}
      <ul class="divide-line divide-y">
        {protections.map((p) => {
          const on = enabled.includes(p.id)
          const state = stateWords[p.state]
          // Only while unsaved: just after a save the polled status may still be the old one.
          const change = ed.dirty ? pending(p.enabled, on) : ''
          return (
            <li key={p.id} class="py-3 first:pt-0">
              <div class="flex items-start justify-between gap-3">
                <div class="min-w-0">
                  <h3 class="text-fg! flex flex-wrap items-center gap-x-2 gap-y-1">
                    {p.name}
                    {p.recommended && <span class="border-accent text-accent rounded-md border px-1.5 text-xs font-normal">Recommended</span>}
                  </h3>
                  <p class="text-muted mt-0.5">{p.description}</p>
                </div>
                <fieldset disabled={sharedReadOnly}><Switch label={p.name} value={on} onChange={(v) => ed.set({ enabled: toggleProtection(ed.draft.enabled, p.id, v) })} /></fieldset>
              </div>
              {p.warning && <p class="mt-1"><strong>Warning:</strong> {p.warning}</p>}
              {data && <><div class="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1">
                <State tone={state.tone}>{state.word}</State>
                {p.state !== 'off' && (
                  <span class="text-muted text-xs">{p.kind === 'check' ? 'Checked on each lookup' : `${p.rules.toLocaleString()} rules`}</span>
                )}
                {change && <span class="text-warn text-xs">{change}</span>}
              </div>
              {p.state === 'failed' && p.last_error && <p class="text-bad mt-1 text-xs [overflow-wrap:anywhere]">{p.last_error}</p>}
              {p.kind === 'lists' && <Sources p={p} />}
              {p.kind === 'embedded' && <Entries key={node} id={p.id} />}</>}
            </li>
          )
        })}
      </ul>
      <fieldset disabled={sharedReadOnly}><SaveBar ed={ed} /></fieldset>
    </>
  )
}
