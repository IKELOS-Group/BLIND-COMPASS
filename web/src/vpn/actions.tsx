import { useState } from 'preact/hooks'
import { call } from '../api'
import { DnssecDetail } from '../dnssec'
import type { DNSSECOutcome } from '../logic/dnssec'
import { chainLines, retryLine, retrySteps, type Attempt, type Chain, type Retry } from '../logic/trace'
import type { EgressStatus } from '../logic/types'
import { usePair } from '../pair'
import { Check, Dialog, ErrorNote, Field, Select, Text, useAction, useNodeFeed } from '../ui'

interface Trace extends DNSSECOutcome {
  name: string; type: string; rcode?: string; answer: string[]; total_ms: number; error?: string
  hops: { kind: string; name: string; operator: string; ms: number; estimated: boolean }[]
  attempts: Attempt[]
  retry?: Retry
  chain?: Chain
}

const hopName: Record<string, string> = { vpn: 'VPN exit', relay: 'Relay', resolver: 'Resolver' }

function TraceDialog({ onClose }: { onClose: () => void }) {
  const { node, peerUnavailable } = usePair()
  const [name, setName] = useState('example.com')
  const [type, setType] = useState('A')
  const [dnssecOK, setDnssecOK] = useState(false)
  const [cd, setCD] = useState(false)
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
          void a.run(async () => setTrace(await call<Trace>('POST', '/trace', { body: { name, type, do: dnssecOK, cd }, node })))
        }}
      >
        <div class="min-w-48 flex-1">
          <Field label="Name">
            <Text value={name} onChange={setName} class="font-mono" autofocus />
          </Field>
        </div>
        <div class="w-24">
          <Field label="Type">
            <Select value={type} options={['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'HTTPS', 'DS', 'DNSKEY', 'RRSIG']} onChange={setType} />
          </Field>
        </div>
        <button class="btn btn-primary" disabled={a.busy || peerUnavailable}>
          {a.busy ? 'Tracing…' : 'Trace'}
        </button>
        <details class="basis-full">
          <summary class="touch text-muted cursor-pointer text-xs">Advanced</summary>
          <div class="flex flex-wrap gap-x-4">
            <Check label="Request DNSSEC records (DO)" value={dnssecOK} onChange={setDnssecOK} />
            <Check label="Disable checking (CD)" value={cd} onChange={setCD} />
          </div>
        </details>
      </form>
      {peerUnavailable && <p class="text-warn">Peer is unreachable.</p>}
      <p class="text-muted mt-2 text-xs">One real lookup that skips the filter and the cache and is not logged. Local names are refused.</p>
      <ErrorNote error={a.error} />
      <div role="status">
        {t && t.error && <p class="text-bad mt-3">The lookup failed: {t.error}</p>}
        {t && (
          <div class="mt-3">
            <DnssecDetail outcome={t} />
          </div>
        )}
        {t?.chain && (
          <ul class="mt-2 font-mono text-xs break-all">
            {chainLines(t.chain).map((line) => (
              <li>{line}</li>
            ))}
          </ul>
        )}
        {t?.retry && (
          <ol class="text-muted mt-2 text-xs break-words">
            {retrySteps(t.retry, t.verdict).map((step) => (
              <li>{step}</li>
            ))}
          </ol>
        )}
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
          </>
        )}
        {t && (t.attempts?.length ?? 0) > 1 && (
          <section class="mt-3" aria-label="Retried on a different route">
            <h3>Retried on a different route</h3>
            <p class="text-muted text-xs">{retryLine(t.attempts)}</p>
          </section>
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
