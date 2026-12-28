import { useState } from 'preact/hooks'
import { call } from '../api'
import type { AssistantStatus } from '../logic/assistant'
import { usePair } from '../pair'
import { SharedReadOnly } from '../pair-status'
import { Card, Check, ErrorNote, Field, Grid, Loading, Note, Num, SaveBar, SecretInput, State, Text, useAction, useFeed, useSection, when } from '../ui'

interface TestResult { ok: boolean; error: string }

function AssistantStatusCard() {
  const { data: status, error, reload } = useFeed<AssistantStatus>('/assistant/status', 5000)
  const [test, setTest] = useState<TestResult>()
  const action = useAction()
  const testSaved = async () => {
    setTest(undefined)
    await action.run(async () => setTest(await call<TestResult>('POST', '/assistant/test')))
    void reload()
  }

  return (
    <Card title="This Node's Assistant status" actions={
      <button type="button" class="btn btn-sm" disabled={action.busy} onClick={() => void testSaved()}>
        {action.busy ? 'Testing…' : 'Test'}
      </button>
    }>
      <div class="space-y-2 [overflow-wrap:anywhere]">
        {error || !status ? <Loading error={error} /> : (
          <>
            <div class="flex flex-wrap items-center gap-x-4 gap-y-1" role="status">
              <State tone={status.enabled ? 'ok' : 'idle'}>{status.enabled ? 'Enabled' : 'Disabled'}</State>
              {status.busy && <State tone="busy">Another ask is running</State>}
              {status.model && <span class="text-muted">Model <span class="font-mono">{status.model}</span></span>}
            </div>
            {status.last_ok && <p class="text-muted">Last successful contact {when(status.last_ok)}</p>}
            {status.last_error && <Note tone="bad">Last model error: {status.last_error}</Note>}
            {status.enabled && !status.last_ok && !status.last_error && <p class="text-muted">No successful model contact yet.</p>}
          </>
        )}
        <p class="text-muted">Test uses the saved settings on this Node.</p>
        <ErrorNote error={action.error} />
        {test && <Note tone={test.ok ? 'ok' : 'bad'}>{test.ok ? 'The model responded successfully.' : test.error || 'The model test failed.'}</Note>}
      </div>
    </Card>
  )
}

export function Assistant() {
  const { ed, error } = useSection('assistant')
  const { sharedReadOnly } = usePair()

  return (
    <>
      <Card title="Assistant settings">
        {!ed ? <Loading error={error} /> : (
          <>
            <SharedReadOnly />
            <fieldset disabled={sharedReadOnly} class="min-w-0">
              <p class="text-muted mb-3">
                Shared setting for both Nodes in the Pair. The Assistant uses your self-hosted model to answer questions about the Lookup Archive.
              </p>
              <div class="mb-3">
                <Check label="Enable Assistant" value={ed.draft.enabled} onChange={(enabled) => ed.set({ ...ed.draft, enabled })} />
              </div>
              <Grid>
                <Field label="Model API URL" hint="Base URL of the model API, usually ending in /v1. HTTP is allowed for loopback hosts only.">
                  <Text class="font-mono" placeholder="https://model.example/v1" value={ed.draft.url} onChange={(url) => ed.set({ ...ed.draft, url })} />
                </Field>
                <Field label="Connect address (optional)" hint="IP address or IP:port. When blank, the Node resolves hostnames using its local zones.">
                  <Text class="font-mono" value={ed.draft.address} onChange={(address) => ed.set({ ...ed.draft, address })} />
                </Field>
                <Field label="Model">
                  <Text class="font-mono" value={ed.draft.model} onChange={(model) => ed.set({ ...ed.draft, model })} />
                </Field>
                <Field label="API key (write-only)">
                  <SecretInput label="API key" value={ed.draft.api_key} onChange={(api_key) => ed.set({ ...ed.draft, api_key })} />
                </Field>
                <Field label="Maximum answer tokens" hint="100 to 8,000 tokens (default 1,500).">
                  <Num min={100} max={8000} value={ed.draft.max_answer_tokens} onChange={(max_answer_tokens) => ed.set({ ...ed.draft, max_answer_tokens })} />
                </Field>
              </Grid>
              <div class="mt-3">
                <Field label="CA certificate (PEM, optional)" hint="Adds a trusted CA for HTTPS. Leave blank to use the system roots.">
                  <textarea
                    class="font-mono"
                    rows={5}
                    spellcheck={false}
                    placeholder="-----BEGIN CERTIFICATE-----"
                    value={ed.draft.ca_pem}
                    onInput={(e) => ed.set({ ...ed.draft, ca_pem: e.currentTarget.value })}
                  />
                </Field>
              </div>
              <SaveBar ed={ed} />
            </fieldset>
          </>
        )}
      </Card>
      <AssistantStatusCard />
    </>
  )
}
