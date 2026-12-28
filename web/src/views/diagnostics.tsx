import { useState } from 'preact/hooks'
import { call, type CheckStatus, type DiagnosticsReport, type SupportReport } from '../api'
import { CopyButton, download } from '../copy'
import { Card, ErrorNote, Loading, State, useAction, useData, when, type Tone } from '../ui'

export const checkTone: Record<CheckStatus, Tone> = { ok: 'ok', warn: 'busy', bad: 'bad' }
export const checkWord: Record<CheckStatus, string> = { ok: 'OK', warn: 'Warning', bad: 'Problem' }

function Health() {
  const report = useData<DiagnosticsReport>('/diagnostics', 30000)
  const a = useAction()
  const r = report.data
  return (
    <Card title="Health checks" actions={<button type="button" class="btn" disabled={a.busy} onClick={() => void a.run(async () => report.reload())}>{a.busy ? 'Checking…' : 'Refresh'}</button>}>
      <ErrorNote error={r ? report.error : ''} />
      {!r ? <Loading error={report.error} /> : (
        <>
          <p class="mb-2 flex flex-wrap items-center gap-2"><State tone={checkTone[r.overall]}>{checkWord[r.overall]}</State><span class="text-muted">checked {when(r.generated_at)}</span></p>
          <ul class="divide-line divide-y">
            {(r.checks ?? []).map((c) => (
              <li key={c.id} class="py-2">
                <div class="flex flex-wrap items-center justify-between gap-2"><h3 class="text-fg!">{c.title}</h3><State tone={checkTone[c.status]}>{checkWord[c.status]}</State></div>
                <p>{c.summary}</p>
                {c.detail && <p class="text-muted text-xs [overflow-wrap:anywhere] whitespace-pre-line">{c.detail}</p>}
                {c.remediation && c.status !== 'ok' && <p class="text-warn mt-1">{c.remediation}</p>}
              </li>
            ))}
          </ul>
        </>
      )}
    </Card>
  )
}

function Support() {
  const [report, setReport] = useState<SupportReport>()
  const a = useAction()
  return (
    <Card title="Sanitized support report">
      <p class="text-muted mb-2">The report is generated on this Node with secrets, tokens, queries and IP addresses removed. It is never uploaded automatically: read it, then share it yourself if you want to.</p>
      <button type="button" class="btn btn-primary" disabled={a.busy} onClick={() => void a.run(async () => setReport(await call<SupportReport>('GET', '/support-report')))}>
        {a.busy ? 'Generating…' : 'Generate support report'}
      </button>
      <ErrorNote error={a.error} />
      {report && (
        <div class="mt-3 space-y-3">
          <div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
            {([['Included', report.included], ['Redacted', report.redacted]] as const).map(([title, items]) => (
              <div key={title}><h3>{title}</h3><ul class="list-disc pl-5">{(items ?? []).map((x) => <li>{x}</li>)}</ul></div>
            ))}
          </div>
          <textarea class="font-mono text-xs" rows={16} readOnly aria-label="Support report preview" value={report.text} />
          <div class="flex flex-wrap gap-2">
            <CopyButton text={report.text} />
            <button type="button" class="btn" onClick={() => download((report.filename || 'blind-compass-support').replace(/(\.txt)?$/, '.txt'), report.text, 'text/plain')}>Download .txt</button>
          </div>
        </div>
      )}
    </Card>
  )
}

export function Diagnostics() {
  return <><Health /><Support /></>
}
