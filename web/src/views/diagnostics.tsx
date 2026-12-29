import { useState } from 'preact/hooks'
import { APIError, call, testDNSSEC, type CheckStatus, type DiagnosticsReport, type SupportReport } from '../api'
import { CopyButton, download } from '../copy'
import { attemptsByName, edeLabel, type DNSSECTestResult, type NameOutcome } from '../logic/dnssec'
import { Card, ErrorNote, Loading, State, Table, useAction, useData, when, type Tone } from '../ui'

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

const testWord: Record<DNSSECTestResult['status'], [Tone, string]> = {
  ok: ['ok', 'Working'], bad: ['bad', 'Problem'], incomplete: ['busy', 'Incomplete'], could_not_run: ['busy', 'Could not run'],
}
const testHint: Partial<Record<DNSSECTestResult['status'], string>> = {
  incomplete: 'Some lookups got no reply, so this is not a full pass. Test again.',
  could_not_run: 'Nothing was proven either way. Check that a tunnel is up and routes are usable, then test again.',
}
const nameWord: Record<NameOutcome['verdict'], [Tone, string]> = {
  ok: ['ok', 'as expected'], leaked: ['bad', 'leaked'], unexpected: ['bad', 'unexpected'], 'no reply': ['busy', 'no reply'],
}

function Dnssec() {
  const [result, setResult] = useState<DNSSECTestResult>()
  const a = useAction()
  const test = () => {
    setResult(undefined)
    void a.run(async () => {
      try {
        setResult(await testDNSSEC())
      } catch (e) {
        // 409: a trace or the health checks' own run of this test holds the slot.
        if (e instanceof APIError && e.status === 409) throw new Error('Another test or trace is still running. Wait a few seconds and test again.')
        throw e
      }
    })
  }
  return (
    <Card title="DNSSEC" actions={<button type="button" class="btn" disabled={a.busy} onClick={test}>{a.busy ? 'Testing…' : 'Test DNSSEC'}</button>}>
      <p class="text-muted">Looks up signed names, which should resolve, and deliberately broken ones, which should be refused with SERVFAIL. A broken name that resolves has leaked.</p>
      <ErrorNote error={a.error.replace(/^Error: /, '')} />
      <div role="status">
        {result && (
          <div class="mt-3 space-y-2">
            <p class="flex flex-wrap items-center gap-2">
              <State tone={testWord[result.status][0]}>{testWord[result.status][1]}</State>
              <span class={result.leaked ? 'text-bad' : 'text-muted'}>Leaked attempts: {result.leaked}</span>
            </p>
            <p>{result.summary}</p>
            {/* With nothing sent, the summary says why and no hint applies. */}
            {testHint[result.status] && (result.status !== 'could_not_run' || !!result.attempts?.length) && <p class="text-warn">{testHint[result.status]}</p>}
            {!!result.attempts?.length && (
              <Table class="stack" head={['Name', 'Expected', 'Got', 'Attempts', 'Outcome']}>
                {attemptsByName(result.attempts).map((n) => (
                  <tr key={n.name}>
                    <td data-label="Name" class="font-mono [overflow-wrap:anywhere]">{n.name}</td>
                    <td data-label="Expected" class="font-mono">{n.expected}</td>
                    <td data-label="Got" class="font-mono">{n.got}</td>
                    <td data-label="Attempts" class="font-mono">{n.attempts}</td>
                    <td data-label="Outcome">
                      <div>
                        <State tone={nameWord[n.verdict][0]}>{nameWord[n.verdict][1]}</State>
                        {n.leaks.map((route) => <span class="text-bad block font-mono text-xs [overflow-wrap:anywhere]">via {route}</span>)}
                        {n.codes.map((code) => <span class="text-muted block text-xs">Extended error {edeLabel(code)}</span>)}
                      </div>
                    </td>
                  </tr>
                ))}
              </Table>
            )}
          </div>
        )}
      </div>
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
  return <><Health /><Dnssec /><Support /></>
}
