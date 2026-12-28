import { useRef, useState } from 'preact/hooks'
import { call, type Config } from '../api'
import { authHref } from '../logic/nav'
import { usePair } from '../pair'
import { SharedReadOnly } from '../pair-status'
import {
  Card, Empty, ErrorNote, Field, Grid, Loading, Note, readFile, SaveBar, SecretInput, Select, Table, Text, useAction, useData, useSection,
  when, type Editor,
} from '../ui'

interface HAStatus { ca_pem?: string; mode: string; connected: boolean; primary_revision: number; last_sync: string; last_error?: string; peers: { address: string; revision: number; last_seen: string }[] }

const newToken = () => btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32))))

function Pairing({ ed }: { ed: Editor<Config['ha']> }) {
  const h = ed.draft
  const set = (x: Partial<Config['ha']>) => ed.set({ ...h, ...x })
  const [generated, setGenerated] = useState('')
  return (
    <>
      <p class="text-muted mb-2">To form a Pair, set the Primary's listen address and generate a cluster token there, then enter the same token on the Secondary.</p>
      <Grid>
        <Field label="Mode"><Select value={h.mode} options={['standalone', ['primary', 'Primary'], ['secondary', 'Secondary']]} onChange={(mode) => set({ mode })} /></Field>
        <Field label="Node name" hint="Leave blank to use the hostname."><Text value={h.node_name} onChange={(node_name) => set({ node_name })} /></Field>
        {h.mode === 'primary' && <Field label="Replication listen address (ip:port)"><Text value={h.listen_address} onChange={(listen_address) => set({ listen_address })} /></Field>}
        {h.mode === 'secondary' && (
          <>
            <Field label="Primary URL (https://ip:port)"><Text value={h.primary_url} onChange={(primary_url) => set({ primary_url })} /></Field>
            <Field label="Expected TLS name"><Text value={h.server_name} onChange={(server_name) => set({ server_name })} /></Field>
          </>
        )}
        {h.mode !== 'standalone' && (
          <Field label="Cluster token (write-only)"><SecretInput label="cluster token" value={h.token} onChange={(token) => (setGenerated(''), set({ token }))} /></Field>
        )}
      </Grid>
      {h.mode === 'secondary' && (
        <textarea class="mt-2 font-mono" rows={4} aria-label="Primary CA certificate (PEM)" placeholder="Primary CA certificate (PEM)" value={h.ca_pem} onInput={(e) => set({ ca_pem: e.currentTarget.value })} />
      )}
      {h.mode === 'primary' && (
        <button class="btn mt-2" onClick={() => { const t = newToken(); setGenerated(t); set({ token: t }) }}>Generate token</button>
      )}
      {generated && ed.dirty && <Note tone="warn">{`Copy this now for the Secondary. It is shown once.\n${generated}`}</Note>}
      <SaveBar ed={ed} />
    </>
  )
}

function CACert({ pem }: { pem: string }) {
  const [copied, setCopied] = useState('')
  const box = useRef<HTMLTextAreaElement>(null)
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(pem)
      setCopied('Copied.')
    } catch {
      // No clipboard over plain HTTP off localhost: select it for a manual copy.
      box.current?.select()
      setCopied('Selected. Press Ctrl+C or ⌘C to copy.')
    }
  }
  return (
    <div class="mt-3">
      <h2 class="mb-1">Primary CA certificate</h2>
      <p class="text-muted mb-1">Paste this into the Secondary's “Primary CA certificate (PEM)” field.</p>
      <textarea ref={box} class="font-mono" rows={6} readOnly spellcheck={false} aria-label="Primary CA certificate to copy" value={pem} />
      <div class="flex flex-wrap items-center gap-2">
        <button class="btn" onClick={() => void copy()}>Copy certificate</button>
        <span class="text-muted" role="status">{copied}</span>
      </div>
    </div>
  )
}

function HAStatusCard() {
  const status = useData<HAStatus>('/ha', 5000)
  const s = status.data
  if (!s) return <Loading error={status.error} />
  return (
    <>
      <p>
        Running as <b>{s.mode || 'standalone'}</b>
        {s.mode === 'secondary' && (
          <> · <span class={s.connected ? 'text-ok' : 'text-bad'}>{s.connected ? 'connected' : 'disconnected'}</span> · applied revision {s.primary_revision} · last sync {when(s.last_sync)}</>
        )}
      </p>
      {s.last_error && <Note tone="bad">{s.last_error}</Note>}
      {s.mode === 'primary' && s.ca_pem && <CACert pem={s.ca_pem} />}
      {s.mode === 'primary' &&
        (s.peers.length === 0 ? (
          <Empty>No Secondary connected.</Empty>
        ) : (
          <Table head={['Peer', 'Revision', 'Last seen']}>
            {s.peers.map((p) => (
              <tr><td>{p.address}</td><td>{p.revision}</td><td>{when(p.last_seen)}</td></tr>
            ))}
          </Table>
        ))}
    </>
  )
}

function GitOps() {
  const { sharedReadOnly } = usePair()
  const [yaml, setYaml] = useState('')
  const [preview, setPreview] = useState<{ revision: number; changes: string[] | null; applied?: boolean }>()
  const a = useAction()
  const apply = (dry: boolean) =>
    void a.run(async () => {
      const r = await call<{ revision: number; changes: string[] }>('POST', '/config/apply' + (dry ? '?dry_run=1' : ''), { yaml, revision: dry ? undefined : preview?.revision })
      setPreview({ ...r, applied: !dry })
      if (!dry) dispatchEvent(new Event('config-changed'))
    })
  return (
    <>
      <div class="mb-3 flex flex-wrap gap-2">
        <a class="btn no-underline" href="/api/v1/config/export" download>Export YAML (redacted)</a>
        <a class="btn no-underline" href="/api/v1/config/export?secrets=sealed" download>Export with sealed secrets</a>
      </div>
      <p class="text-muted mb-1">Redacted values keep what is stored. Sealed exports open only with this Node's vault key.</p>
      <SharedReadOnly />
      <fieldset class="min-w-0" disabled={sharedReadOnly}>
      <input type="file" accept=".yml,.yaml" aria-label="YAML file" onChange={(e) => readFile(e, (t) => (setYaml(t), setPreview(undefined)))} />
      <textarea class="mt-2 font-mono" rows={10} aria-label="Configuration YAML" spellcheck={false} placeholder="Paste a configuration to apply" value={yaml} onInput={(e) => (setYaml(e.currentTarget.value), setPreview(undefined))} />
      <ErrorNote error={a.error} />
      {preview && (
        <Note tone={preview.applied ? 'ok' : 'warn'}>
          {(preview.applied ? `Applied as revision ${preview.revision}:\n` : 'Would change:\n') + (preview.changes?.join('\n') || 'nothing')}
        </Note>
      )}
      <div class="mt-2 flex gap-2">
        <button class="btn" disabled={!yaml || a.busy} onClick={() => apply(true)}>Dry run</button>
        <button
          class="btn btn-primary"
          disabled={!preview || preview.applied || !preview.changes?.length || a.busy}
          onClick={() => confirm('Replace the running configuration with this file?') && apply(false)}
        >
          Apply
        </button>
      </div>
      </fieldset>
    </>
  )
}

export function Replication() {
  const ha = useSection('ha')
  const { paired } = usePair()
  return (
    <>
      <Card title="Replication status">{paired && <p class="text-muted mb-2">Replication is managed on This Node.</p>}<HAStatusCard /></Card>
      <Card title="High availability">{ha.ed ? <Pairing ed={ha.ed} /> : <Loading error={ha.error} />}</Card>
    </>
  )
}

export function Configuration() {
  return (
    <>
      <Card title="Configuration as YAML"><GitOps /></Card>
      <Card title="Metrics">
        <a href="/api/v1/metrics" target="_blank" rel="noopener">Prometheus metrics</a>
        <p class="text-muted">Scrapers send a read-scoped <a href={authHref('tokens')}>API token</a> as a Bearer header.</p>
      </Card>
    </>
  )
}
