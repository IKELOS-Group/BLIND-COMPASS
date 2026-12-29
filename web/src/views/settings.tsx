import { useState } from 'preact/hooks'
import { call, type Config, type Listener } from '../api'
import { hrefFor } from '../logic/nav'
import { historyMode, historyModes, withHistoryMode } from '../logic/privacy'
import { usePair } from '../pair'
import { SharedReadOnly } from '../pair-status'
import { useTheme } from '../theme-toggle'
import {
  Card, Check, ErrorNote, Field, Grid, ListInput, Loading, Note, Num, readFile, RemoveButton, replaced, SaveBar, SecretInput, Select, Table,
  Text, useAction, useData, useNodeFeed, useSection, when, type Editor,
} from '../ui'

interface TLSStatus { mode: string; ready: boolean; subject?: string; names?: string[]; issuer?: string; not_after: string; next_renewal: string; last_error?: string }
interface CacheStats { entries: number; hits: number; stale_hits: number; misses: number; refreshes: number }

function Listeners({ ed }: { ed: Editor<Listener[]> }) {
  const list = ed.draft ?? []
  return (
    <>
      <Table head={['Name', 'Protocol', 'Address (ip:port)', '']}>
        {list.map((l, i) => {
          const set = (x: Partial<Listener>) => ed.set(replaced(list, i, { ...l, ...x }))
          return (
            <tr>
              <td class="min-w-24"><Text value={l.name} onChange={(name) => set({ name })} aria-label="Listener name" /></td>
              <td class="min-w-20"><Select label="Protocol" value={l.protocol} options={['dns', 'dot', 'doh']} onChange={(protocol) => set({ protocol })} /></td>
              <td class="min-w-40"><Text value={l.address} onChange={(address) => set({ address })} aria-label="Address" class="font-mono" /></td>
              <td><RemoveButton what={`listener ${l.name}`} onClick={() => ed.set(replaced(list, i))} /></td>
            </tr>
          )
        })}
      </Table>
      <button class="btn mt-1" onClick={() => ed.set([...list, { name: `listener-${list.length + 1}`, protocol: 'dns', address: '127.0.0.1:5353' }])}>Add listener</button>
      <SaveBar ed={ed} />
    </>
  )
}

function TLS({ ed }: { ed: Editor<Config['tls']> }) {
  const status = useNodeFeed<TLSStatus>('/tls', 10000)
  const t = ed.draft
  const set = (x: Partial<Config['tls']>) => ed.set({ ...t, ...x })
  const acme = t.acme ?? { email: '', directory_url: '', provider: 'cloudflare', credentials: {} }
  const setACME = (x: Partial<typeof acme>) => set({ acme: { ...acme, ...x } })
  const creds = acme.credentials ?? {}
  const [key, setKey] = useState('')
  const s = status.data
  return (
    <>
      <p class="mb-2">
        Status:{' '}
        {s ? <span class={s.ready ? 'text-ok' : 'text-warn'}>{s.ready ? `ready · ${s.subject} · issued by ${s.issuer} · expires ${when(s.not_after)}` : 'no certificate loaded'}</span> : '…'}
      </p>
      {s?.last_error && <Note tone="bad">{s.last_error}</Note>}
      <Grid>
        <Field label="Certificate source">
          <Select value={t.mode} onChange={(mode) => set(mode === 'acme' ? { mode, acme } : { mode })} options={[['', 'none'], ['pem', 'PEM upload or files'], ['tailscale', 'Tailscale'], ['acme', 'ACME DNS-01']]} />
        </Field>
        <Field label="Domains"><ListInput value={t.domains} onChange={(domains) => set({ domains })} /></Field>
        {t.mode === 'tailscale' && <Field label="tailscaled socket (blank = default)"><Text value={t.tailscale_socket} onChange={(tailscale_socket) => set({ tailscale_socket })} /></Field>}
        {t.mode === 'pem' && (
          <>
            <Field label="Certificate file on the server"><Text value={t.cert_file} onChange={(cert_file) => set({ cert_file })} /></Field>
            <Field label="Key file on the server"><Text value={t.key_file} onChange={(key_file) => set({ key_file })} /></Field>
          </>
        )}
        {t.mode === 'acme' && (
          <>
            <Field label="Account email"><Text value={acme.email} onChange={(email) => setACME({ email })} /></Field>
            <Field label="Directory URL (blank = default)"><Text value={acme.directory_url} onChange={(directory_url) => setACME({ directory_url })} /></Field>
            <Field label="DNS provider"><Select value={acme.provider} options={['cloudflare', 'route53', 'rfc2136']} onChange={(provider) => setACME({ provider })} /></Field>
          </>
        )}
      </Grid>
      {t.mode === 'pem' && (
        <div class="mt-3 grid grid-cols-1 gap-3 md:grid-cols-2">
          <div>
            <Field label="Certificate chain (PEM)"><textarea class="font-mono" rows={6} value={t.cert_pem} onInput={(e) => set({ cert_pem: e.currentTarget.value })} /></Field>
            <input type="file" aria-label="Certificate PEM file" onChange={(e) => readFile(e, (cert_pem) => set({ cert_pem }))} />
          </div>
          <div>
            <Field label="Private key (write-only)">
              <textarea class="font-mono" rows={6} spellcheck={false} value={t.key_pem === '<redacted>' ? '' : t.key_pem} placeholder={t.key_pem === '<redacted>' ? 'stored — paste to replace' : 'PEM key'} onInput={(e) => set({ key_pem: e.currentTarget.value })} />
            </Field>
            <input type="file" aria-label="Private key PEM file" onChange={(e) => readFile(e, (key_pem) => set({ key_pem }))} />
          </div>
        </div>
      )}
      {t.mode === 'acme' && (
        <>
          <h2 class="mt-3 mb-1">DNS credentials (write-only)</h2>
          {Object.entries(creds).map(([k, v]) => (
            <div class="mb-1 flex flex-wrap items-center gap-2">
              <span class="w-48 font-mono">{k}</span>
              <div class="max-w-sm flex-1"><SecretInput label={k} value={v} onChange={(x) => setACME({ credentials: { ...creds, [k]: x } })} /></div>
              <RemoveButton what={`credential ${k}`} onClick={() => setACME({ credentials: Object.fromEntries(Object.entries(creds).filter(([n]) => n !== k)) })} />
            </div>
          ))}
          <div class="flex max-w-sm gap-2">
            <Text value={key} onChange={setKey} placeholder="credential name" aria-label="Credential name" />
            <button class="btn" disabled={!key} onClick={() => (setACME({ credentials: { ...creds, [key]: '' } }), setKey(''))}>Add</button>
          </div>
        </>
      )}
      <SaveBar ed={ed} />
    </>
  )
}

function CacheStatus() {
  const { node, peerUnavailable } = usePair()
  const stats = useData<CacheStats>('/cache', 5000, node, !peerUnavailable)
  const [name, setName] = useState('')
  const a = useAction()
  const s = stats.data
  return (
    <>
      {!peerUnavailable && s && <p class="mb-2">{s.entries.toLocaleString()} entries · {s.hits.toLocaleString()} hits · {s.stale_hits.toLocaleString()} stale · {s.misses.toLocaleString()} misses · {s.refreshes.toLocaleString()} refreshes</p>}
      <div class="mb-3 flex flex-wrap gap-2">
        <fieldset class="flex min-w-0 flex-wrap gap-2" disabled={peerUnavailable}>
          <div class="max-w-64"><Text value={name} onChange={setName} placeholder="name (blank = everything)" aria-label="Name to flush" /></div>
          <button class="btn" disabled={a.busy} onClick={() => confirm(`Flush ${name || 'the entire cache'}?`) && void a.run(async () => {
            stats.setData(await call('POST', '/cache/flush', { body: { name }, node }))
          })}>
            Flush
          </button>
        </fieldset>
      </div>
      <ErrorNote error={a.error || stats.error} />
    </>
  )
}

function Cache({ ed }: { ed: Editor<Config['cache']> }) {
  const c = ed.draft
  const set = (x: Partial<Config['cache']>) => ed.set({ ...c, ...x })
  return (
    <>
      <Grid>
        <div>
          <Check label="Cache enabled" value={!c.disabled} onChange={(v) => set({ disabled: !v })} />
          <Check label="Serve stale while refreshing" value={!c.disable_optimistic} onChange={(v) => set({ disable_optimistic: !v })} />
        </div>
        <Field label="Max entries"><Num value={c.max_entries} onChange={(max_entries) => set({ max_entries })} /></Field>
        <Field label="Stale max age" hint="How long after expiry an answer may still be served."><Text value={c.stale_max_age} onChange={(stale_max_age) => set({ stale_max_age })} /></Field>
        <Field label="Stale TTL (s)" hint="The lifetime told to the device with a stale answer, so it asks again soon."><Num value={c.stale_ttl} onChange={(stale_ttl) => set({ stale_ttl })} /></Field>
        <Field label="Min TTL (s)"><Num value={c.min_ttl} onChange={(min_ttl) => set({ min_ttl })} /></Field>
        <Field label="Max TTL (s)"><Num value={c.max_ttl} onChange={(max_ttl) => set({ max_ttl })} /></Field>
      </Grid>
      <p class="text-muted mt-2 text-xs">Serving stale while refreshing (optimistic cache) answers at once with an expired entry and fetches a fresh one in the background.</p>
      <SaveBar ed={ed} />
    </>
  )
}

function DNSSEC() {
  const { sharedReadOnly } = usePair()
  const { ed, error } = useSection('dnssec')
  const config = useData<{ dnssec_trust_anchors?: string[] }>('/config')
  const enabled = ed?.draft.validate !== false
  const anchors = ed?.draft.trust_anchors?.length ? ed.draft.trust_anchors : config.data?.dnssec_trust_anchors
  return (
    <Card title="DNSSEC">
      {!ed ? <Loading error={error} /> : (
        <>
          <SharedReadOnly />
          <fieldset class="min-w-0 space-y-2" disabled={sharedReadOnly}>
            <Check label="Validate DNSSEC" value={enabled} onChange={(validate) => ed.set({ ...ed.draft, validate })} />
            {!enabled && <Note tone="warn">With validation off, this resolver can accept DNS answers with missing or invalid signatures.</Note>}
            <Field label="Negative trust anchors" hint="Names under these are not validated. Use this for a domain whose DNSSEC is broken and that you still need.">
              <ListInput value={ed.draft.negative_trust_anchors ?? []} placeholder="broken.example" label="Negative trust anchors"
                onChange={(negative_trust_anchors) => ed.set({ ...ed.draft, negative_trust_anchors })} />
            </Field>
            <h3>Trust anchors used for validation</h3>
            {anchors ? <ul class="text-muted font-mono text-xs wrap-anywhere">{anchors.map((anchor) => <li key={anchor}>{anchor}</li>)}</ul>
              : <Loading error={config.error} />}
            <p class="text-muted text-xs">Older releases reject configurations with a DNSSEC section. Upgrade both nodes of an HA pair together.</p>
            <SaveBar ed={ed} />
          </fieldset>
        </>
      )}
    </Card>
  )
}

function Appearance() {
  const [theme, choose] = useTheme()
  return (
    <Card title="Setup & appearance">
      <Grid>
        <Field label="Theme" hint="Remembered in this browser.">
          <Select value={theme} options={[['dark', 'Dark (cyan)'], ['light', 'Light']]} onChange={(v) => choose(v === 'light' ? 'light' : 'dark')} />
        </Field>
        <div class="flex items-end"><a class="btn" href={hrefFor('setup')}>Open setup wizard</a></div>
      </Grid>
    </Card>
  )
}

export function General() {
  const site = useSection('site')
  const s = site.ed
  const { sharedReadOnly } = usePair()
  return (
    <><Appearance /><SharedReadOnly /><fieldset disabled={sharedReadOnly} class="min-w-0">
      <Card title="Site">
        {!s ? <Loading error={site.error} /> : (
          <>
            <Grid>
              <Field label="Site name"><Text value={s.draft.name} onChange={(name) => s.set({ ...s.draft, name })} /></Field>
              <Field label="Base domain" hint="Your home network’s DNS suffix, such as home.arpa. The console is also served at compass.<base domain>.">
                <Text value={s.draft.base_domain} onChange={(base_domain) => s.set({ ...s.draft, base_domain })} />
              </Field>
            </Grid>
            <SaveBar ed={s} />
          </>
        )}
      </Card>
    </fieldset></>
  )
}

export function Network() {
  const { node, peerUnavailable } = usePair()
  const listeners = useSection('listeners', node, !peerUnavailable)
  const tls = useSection('tls', node, !peerUnavailable)
  if (peerUnavailable && !listeners.ed && !tls.ed) return null
  return (
    <fieldset disabled={peerUnavailable} class="min-w-0">
      <Card title="DNS listeners">{listeners.ed ? <Listeners ed={listeners.ed} /> : <Loading error={listeners.error} />}</Card>
      <Card title="TLS">{tls.ed ? <TLS ed={tls.ed} /> : <Loading error={tls.error} />}</Card>
    </fieldset>
  )
}

export function Storage() {
  const { node, paired, sharedReadOnly } = usePair()
  const cache = useSection('cache')
  return (
    <>
      <Card title="Cache">
        {cache.ed ? (
          <>
            <CacheStatus key={node} />
            {paired && <h3 class="mb-2">Shared cache settings</h3>}
            <SharedReadOnly />
            <fieldset class="min-w-0" disabled={sharedReadOnly}><Cache ed={cache.ed} /></fieldset>
          </>
        ) : <Loading error={cache.error} />}
      </Card>
      <DNSSEC />
      <Telemetry key={node} />
    </>
  )
}

function Telemetry() {
  const { node, peerUnavailable } = usePair()
  const telemetry = useSection('telemetry', node, !peerUnavailable)
  const t = telemetry.ed
  if (peerUnavailable && !t) return null
  const mode = t && historyMode(t.draft)
  return (
    <fieldset disabled={peerUnavailable} class="min-w-0">
      <Card title="Query history">
        {!t ? <Loading error={telemetry.error} /> : (
          <>
            <fieldset class="mb-3 space-y-1">
              <legend class="sr-only">Query history mode</legend>
              {historyModes.map((m) => (
                <label key={m.id} class="touch flex min-h-7 items-start gap-2">
                  <input type="radio" class="mt-1" name={`history-${node}`} checked={mode === m.id} onChange={() => t.set(withHistoryMode(t.draft, m.id))} />
                  <span><b class="font-medium">{m.name}</b> <span class="text-muted block">{m.description}</span></span>
                </label>
              ))}
            </fieldset>
            {mode !== 'max_privacy' && (
              <Grid>
                <Field label="Queries kept in memory" hint="Ring size: once full, the newest query replaces the oldest.">
                  <Num value={t.draft.ring_size} onChange={(ring_size) => t.set({ ...t.draft, ring_size })} />
                </Field>
                {mode === 'persistent' && (
                  <>
                    <Field label="Retention (days)"><Num min={1} value={t.draft.retention_days} onChange={(retention_days) => t.set({ ...t.draft, retention_days })} /></Field>
                    <Field label="Log file (JSONL)"><Text value={t.draft.persist_path} onChange={(persist_path) => t.set({ ...t.draft, persist_path })} /></Field>
                  </>
                )}
              </Grid>
            )}
            {mode === 'persistent' && <Note tone="warn">Every query name and client address will be written to disk, where it can be recovered later. This removes the memory-only guarantee.</Note>}
            <SaveBar ed={t} />
          </>
        )}
      </Card>
    </fieldset>
  )
}
