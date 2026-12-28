import { useState } from 'preact/hooks'
import { call } from '../api'
import { retryLine, type Attempt } from '../logic/trace'
import type { EgressStatus } from '../logic/types'
import { usePair } from '../pair'
import { Dialog, ErrorNote, Field, Select, Text, useAction, useNodeFeed } from '../ui'

interface Trace {
  name: string; type: string; rcode?: string; answer: string[]; total_ms: number; error?: string
  hops: { kind: string; name: string; operator: string; ms: number; estimated: boolean }[]
  attempts: Attempt[]
}

const hopName: Record<string, string> = { vpn: 'VPN exit', relay: 'Relay', resolver: 'Resolver' }

function TraceDialog({ onClose }: { onClose: () => void }) {
  const { node, peerUnavailable } = usePair()
  const [name, setName] = useState('example.com')
  const [type, setType] = useState('A')
  const [t, setTrace] = useState<Trace>()
  const a = useAction()
  return (
    <Dialog title="Trace a lookup" onClose={onClose}>
      <form
        class="flex flex-wrap items-end gap-2"
        onSubmit={(e) => {
          e.preventDefault()
          if (peerUnavailable) return
          setTrace(undefined)
          void a.run(async () => setTrace(await call<Trace>('POST', '/trace', { body: { name, type }, node })))
        }}
      >
        <div class="min-w-48 flex-1">
          <Field label="Name">
            <Text value={name} onChange={setName} class="font-mono" autofocus />
          </Field>
        </div>
        <div class="w-24">
          <Field label="Type">
            <Select value={type} options={['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'HTTPS']} onChange={setType} />
          </Field>
        </div>
        <button class="btn btn-primary" disabled={a.busy || peerUnavailable}>
          {a.busy ? 'Tracing…' : 'Trace'}
        </button>
      </form>
      {peerUnavailable && <p class="text-warn">Peer is unreachable.</p>}
      <p class="text-muted mt-2 text-xs">One real lookup that skips the filter and the cache and is not logged. Local names are refused.</p>
      <ErrorNote error={a.error} />
      <div role="status">
        {t && t.error && <p class="text-bad mt-3">The lookup failed: {t.error}</p>}
        {t && !t.error && (
          <>
            <p class="mt-3">
              <b class="font-mono">{t.total_ms.toFixed(1)} ms</b> in total, as measured · <span class="font-mono">{t.rcode}</span>
            </p>
            <ol class="mt-2">
              {t.hops.map((h) => (
                <li class="border-accent grid grid-cols-[6rem_minmax(0,1fr)_auto] gap-2 border-l-2 py-1.5 pl-3">
                  <span class="text-muted">{hopName[h.kind] ?? h.kind}</span>
                  <span class="font-mono break-all">
                    {h.name} <span class="text-muted">{h.operator}</span>
                  </span>
                  <span class="text-right font-mono whitespace-nowrap">
                    {h.estimated ? '≈ ' : ''}
                    {h.ms.toFixed(0)} ms{h.estimated && <span class="text-muted block font-sans text-xs">estimate</span>}
                  </span>
                </li>
              ))}
            </ol>
            <pre class="bg-bg mt-3 rounded-md p-2 font-mono text-xs break-all whitespace-pre-wrap">{t.answer.join('\n') || '(no records)'}</pre>
            {t.attempts.length > 1 && <p class="text-muted mt-2 text-xs">{retryLine(t.attempts)}</p>}
          </>
        )}
      </div>
    </Dialog>
  )
}

/** Rotate and trace, shown in the status strip on the VPN page. */
export function Actions() {
  const { node, peerUnavailable } = usePair()
  const egress = useNodeFeed<EgressStatus>('/egress', 3000)
  const [tracing, setTracing] = useState(false)
  const rotate = useAction()
  const up = !!egress.data?.healthy
  const unavailable = peerUnavailable ? 'Peer is unreachable' : 'Needs a working tunnel'
  return (
    <>
      {rotate.error && (
        <span role="alert" class="text-bad text-xs">
          {rotate.error}
        </span>
      )}
      <button
        type="button"
        class="btn"
        disabled={!up || rotate.busy}
        title={up ? 'Move to a new exit now; the current tunnel drains first' : unavailable}
        onClick={() => void rotate.run(async () => (await call('POST', '/egress/rotate', { node }), dispatchEvent(new Event('config-changed'))))}
      >
        {rotate.busy ? 'Rotating…' : 'Rotate'}
      </button>
      <button type="button" class="btn" disabled={!up} title={up ? undefined : unavailable} onClick={() => setTracing(true)}>
        Trace
      </button>
      {tracing && <TraceDialog onClose={() => setTracing(false)} />}
    </>
  )
}
