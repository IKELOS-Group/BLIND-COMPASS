import { useEffect, useState } from 'preact/hooks'
import { auth, call, type BackupExportResult, type BackupLocalCreateResult, type BackupRestoreResult, type BackupScheduleStatus, type BackupsOverview, type BackupSummary } from '../api'
import { Command, download } from '../copy'
import { cliPreUpgrade, fileSize, intervalChoice, intervalChoices, minBackupPassword, passwordProblem, summaryRows } from '../logic/backups'
import { Card, Check, Empty, ErrorNote, Field, Grid, Loading, Note, Num, RemoveButton, Select, Table, Text, useAction, useData, when } from '../ui'

function Export() {
  const [password, setPassword] = useState('')
  const [again, setAgain] = useState('')
  const [history, setHistory] = useState(false)
  const [done, setDone] = useState('')
  const a = useAction()
  const problem = passwordProblem(password, again)
  return (
    <Card title="Download portable encrypted backup">
      <p class="text-muted mb-2">Restores on any replacement machine with only the file and its password; this machine’s <code class="font-mono">vault.key</code> is not needed. Keep both safe: a lost password cannot be recovered.</p>
      <form onSubmit={(e) => {
        e.preventDefault()
        if (problem) return
        void a.run(async () => {
          setDone('')
          const r = await call<BackupExportResult>('POST', '/backups/export', { body: { password, include_query_history: history } })
          const name = r.filename.replace(/(\.bcbak)?$/, '.bcbak')
          download(name, r.backup)
          setPassword('')
          setAgain('')
          setDone(`Downloaded ${name}.`)
        })
      }}>
        <Grid>
          <Field label="Backup password" hint={`At least ${minBackupPassword} characters.`}><Text type="password" autocomplete="new-password" value={password} onChange={setPassword} /></Field>
          <Field label="Repeat password" hint={again && password !== again ? 'Passwords differ.' : undefined}><Text type="password" autocomplete="new-password" value={again} onChange={setAgain} /></Field>
        </Grid>
        <Check label="Include persistent query history (excluded by default)" value={history} onChange={setHistory} />
        <ErrorNote error={a.error} />
        {done && <Note tone="ok">{done}</Note>}
        <button class="btn btn-primary mt-2" disabled={a.busy || !!problem}>{a.busy ? 'Encrypting…' : 'Download backup'}</button>
      </form>
    </Card>
  )
}

function Stored({ data, reload }: { data: BackupsOverview; reload: () => Promise<void> }) {
  const [password, setPassword] = useState('')
  const a = useAction()
  const files = data.files ?? []
  const usable = password ? password.length >= minBackupPassword : data.schedule.has_password
  const path = (name: string) => `/backups/files/${encodeURIComponent(name)}`
  return (
    <Card title="Pre-upgrade & local stored backups">
      <form class="flex flex-wrap items-end gap-2" onSubmit={(e) => {
        e.preventDefault()
        if (!usable) return
        void a.run(async () => {
          await call<BackupLocalCreateResult>('POST', '/backups/create-local', { body: { kind: 'pre-upgrade', password } })
          setPassword('')
          await reload()
        })
      }}>
        <div class="w-64 max-w-full">
          <Field label="Password" hint={data.schedule.has_password ? 'Blank uses the schedule password.' : `At least ${minBackupPassword} characters.`}>
            <Text type="password" autocomplete="new-password" value={password} onChange={setPassword} />
          </Field>
        </div>
        <button class="btn" disabled={a.busy || !usable}>{a.busy ? 'Working…' : 'Create pre-upgrade backup'}</button>
      </form>
      <ErrorNote error={a.error} />
      <p class="text-muted mt-3 mb-1">Or from the Compose project directory on the Docker host:</p>
      <Command command={cliPreUpgrade} />
      <div class="mt-3">
        {!files.length ? <Empty>No backups are stored on this Node.</Empty> : (
          <Table head={['File', 'Kind', 'Size', 'Created', '']}>
            {files.map((f) => (
              <tr key={f.filename}>
                <td class="font-mono [overflow-wrap:anywhere]">{f.filename}</td>
                <td>{f.kind}</td>
                <td>{fileSize(f.size_bytes)}</td>
                <td>{when(f.created_at)}</td>
                <td>
                  <span class="flex flex-wrap justify-end gap-2">
                    <button type="button" class="btn" aria-label={`Download ${f.filename}`} disabled={a.busy} onClick={() => void a.run(async () => download(f.filename, await call<string>('GET', path(f.filename), { text: true })))}>Download</button>
                    <RemoveButton what={`backup ${f.filename}`} disabled={a.busy} onClick={() => void a.run(async () => {
                      await call('DELETE', path(f.filename))
                      await reload()
                    })}>Remove</RemoveButton>
                  </span>
                </td>
              </tr>
            ))}
          </Table>
        )}
      </div>
    </Card>
  )
}

function Schedule({ saved, reload }: { saved: BackupScheduleStatus; reload: () => Promise<void> }) {
  const fromSaved = () => ({ enabled: saved.enabled, interval: saved.interval || '24h', retention: saved.retention_count || 7 })
  const [form, setForm] = useState(fromSaved)
  const [custom, setCustom] = useState(() => intervalChoice(saved.interval || '24h') === 'custom')
  const [password, setPassword] = useState('')
  const [done, setDone] = useState(false)
  const a = useAction()
  // Follow the server only when what it has stored changes, not on each reload.
  useEffect(() => {
    setForm(fromSaved())
    setCustom(intervalChoice(saved.interval || '24h') === 'custom')
  }, [saved.enabled, saved.interval, saved.retention_count])
  const choice = custom ? 'custom' : intervalChoice(form.interval)
  const problem =
    password && password.length < minBackupPassword ? `The password needs at least ${minBackupPassword} characters.`
    : form.enabled && !password && !saved.has_password ? 'Set a password to enable the schedule.'
    : form.enabled && (!form.interval || form.retention < 1) ? 'Set an interval and keep at least one backup.'
    : ''
  return (
    <Card title="Local backup schedule">
      <form onSubmit={(e) => {
        e.preventDefault()
        if (problem) return
        void a.run(async () => {
          setDone(false)
          await call<BackupScheduleStatus>('PUT', '/backups/schedule', { body: { enabled: form.enabled, interval: form.interval, retention_count: form.retention, password: password || undefined } })
          setPassword('')
          setDone(true)
          await reload()
        })
      }}>
        <Check label="Back up on a schedule" value={form.enabled} onChange={(enabled) => setForm({ ...form, enabled })} />
        <Grid>
          <Field label="Interval">
            <Select value={choice} options={[...intervalChoices]} onChange={(v) => (setCustom(v === 'custom'), v !== 'custom' && setForm({ ...form, interval: v }))} />
          </Field>
          {choice === 'custom' && <Field label="Custom interval" hint="Hours, e.g. 72h."><Text value={form.interval} onChange={(interval) => setForm({ ...form, interval })} /></Field>}
          <Field label="Backups to keep"><Num min={1} value={form.retention} onChange={(retention) => setForm({ ...form, retention })} /></Field>
          <Field label="Schedule encryption password" hint={saved.has_password ? 'Stored. Type to replace; it is never shown.' : 'Write-only; it is never shown.'}>
            <Text type="password" autocomplete="new-password" value={password} onChange={setPassword} />
          </Field>
        </Grid>
        <dl class="my-2 grid grid-cols-[auto_1fr] gap-x-4">
          <dt class="text-muted">Last run</dt><dd>{when(saved.last_run_at ?? '')}{saved.last_file && ` · ${saved.last_file}`}</dd>
          <dt class="text-muted">Next run</dt><dd>{saved.enabled ? when(saved.next_run_at ?? '') : 'Off'}</dd>
        </dl>
        {saved.last_error && <Note tone="bad">Last error: {saved.last_error}</Note>}
        {problem && <p class="text-warn">{problem}</p>}
        <ErrorNote error={a.error} />
        {done && <p role="status" class="text-ok">Saved.</p>}
        <button class="btn btn-primary mt-2" disabled={a.busy || !!problem}>Save schedule</button>
      </form>
    </Card>
  )
}

function Restore() {
  const [file, setFile] = useState<{ name: string; text: string }>()
  const [password, setPassword] = useState('')
  const [summary, setSummary] = useState<BackupSummary>()
  const a = useAction()
  return (
    <Card title="Verify integrity & restore">
      <form onSubmit={(e) => {
        e.preventDefault()
        if (!file) return
        void a.run(async () => {
          setSummary(undefined)
          setSummary(await call<BackupSummary>('POST', '/backups/verify', { body: { backup: file.text, password } }))
        })
      }}>
        <Grid>
          <Field label="Backup file (.bcbak)">
            <input type="file" accept=".bcbak" disabled={a.busy} onChange={(e) => {
              const f = e.currentTarget.files?.[0]
              setFile(undefined)
              setSummary(undefined)
              if (f) void f.text().then((text) => setFile({ name: f.name, text }))
            }} />
          </Field>
          <Field label="Backup password"><Text type="password" autocomplete="off" disabled={a.busy} value={password} onChange={(v) => (setPassword(v), setSummary(undefined))} /></Field>
        </Grid>
        <button class="btn mt-2" disabled={a.busy || !file || !password}>Verify integrity</button>
      </form>
      <ErrorNote error={a.error} />
      {summary && file && (
        <div class="mt-3">
          <Note tone="ok">{file.name} is intact.</Note>
          <dl class="grid grid-cols-[auto_1fr] gap-x-4">
            {summaryRows(summary).map(([k, v]) => <><dt class="text-muted">{k}</dt><dd>{v}</dd></>)}
          </dl>
          <Note tone="warn">Restoring replaces the active configuration and accounts. You will sign in again with an account from the backup.</Note>
          <button type="button" class="btn btn-primary" disabled={a.busy} onClick={() => confirm(`Replace the active configuration and accounts with ${file.name}?`) && void a.run(async () => {
            const r = await call<BackupRestoreResult>('POST', '/backups/restore', { body: { backup: file.text, password } })
            alert(['Backup restored. Sign in with the restored account.', ...(r.warnings ?? [])].join('\n'))
            auth.onExpired()
          })}>
            {a.busy ? 'Restoring…' : 'Restore this backup'}
          </button>
        </div>
      )}
    </Card>
  )
}

export function Backups() {
  const overview = useData<BackupsOverview>('/backups')
  const d = overview.data
  return (
    <>
      <Export />
      {!d ? <Loading error={overview.error} /> : (
        <>
          <ErrorNote error={overview.error} />
          <Stored data={d} reload={() => overview.reload()} />
          <Schedule saved={d.schedule} reload={() => overview.reload()} />
        </>
      )}
      <Restore />
    </>
  )
}
