// Own WireGuard profiles, the .conf import and the extra stamps: the parts of
// the settings that need a dialog's room.
import { useState } from 'preact/hooks'
import { call, type Profile, type Stamp } from '../api'
import type { VPN } from '../logic/types'
import { usePair } from '../pair'
import { Check, Dialog, ErrorNote, Field, Grid, ListInput, Note, Num, readFile, replaced, SecretInput, State, Table, Text, useAction } from '../ui'

export const blankProfile = (n: number): Profile => ({
  name: `profile-${n}`, operator: '', jurisdiction: '', private_key: '', preshared_key: '', public_key: '', endpoint: '',
  addresses: [], allowed_ips: [], mtu: 1420, persistent_keepalive: 25, disabled: false,
})

export function ProfileDialog({ profile, stored, onChange, onRemove, onClose }: {
  profile: Profile; stored: boolean; onChange: (p: Profile) => void; onRemove: () => void; onClose: () => void
}) {
  const p = profile
  const set = (x: Partial<Profile>) => onChange({ ...p, ...x })
  return (
    <Dialog title={`Profile ${p.name}`} onClose={onClose}>
      <div class="grid grid-cols-1 gap-3 sm:grid-cols-2">
        <Field label="Name" hint={stored ? 'Fixed: stored keys are tied to the name.' : undefined}>
          <Text value={p.name} onChange={(name) => set({ name })} disabled={stored} />
        </Field>
        <Field label="Operator" hint="Required, so no one operator sees two hops.">
          <Text value={p.operator} onChange={(operator) => set({ operator })} />
        </Field>
        <Field label="Jurisdiction"><Text value={p.jurisdiction} onChange={(jurisdiction) => set({ jurisdiction })} /></Field>
        <Field label="Endpoint" hint="IP:port; hostnames are not allowed."><Text value={p.endpoint} onChange={(endpoint) => set({ endpoint })} class="font-mono" /></Field>
        <Field label="Private key (write-only)"><SecretInput label="private key" value={p.private_key} onChange={(private_key) => set({ private_key })} /></Field>
        <Field label="Preshared key (write-only)"><SecretInput label="preshared key" value={p.preshared_key} onChange={(preshared_key) => set({ preshared_key })} /></Field>
        <Field label="Peer public key"><Text value={p.public_key} onChange={(public_key) => set({ public_key })} class="font-mono" /></Field>
        <Field label="Interface addresses"><ListInput value={p.addresses} onChange={(addresses) => set({ addresses })} /></Field>
        <Field label="Allowed IPs"><ListInput value={p.allowed_ips} onChange={(allowed_ips) => set({ allowed_ips })} /></Field>
        <Field label="MTU"><Num value={p.mtu} onChange={(mtu) => set({ mtu })} /></Field>
        <Field label="Persistent keepalive (s)"><Num value={p.persistent_keepalive} onChange={(persistent_keepalive) => set({ persistent_keepalive })} /></Field>
        <div class="flex items-end"><Check label="Enabled" value={!p.disabled} onChange={(v) => set({ disabled: !v })} /></div>
      </div>
      <div class="mt-4 flex justify-between gap-2">
        <button type="button" class="btn" onClick={onRemove}>Remove profile</button>
        <button type="button" class="btn btn-primary" onClick={onClose}>Done</button>
      </div>
      <p class="text-muted mt-2 text-xs">Nothing is saved until you press Save on the page.</p>
    </Dialog>
  )
}

export function ProfileList({ vpn, stored, onChange, onImport }: { vpn: VPN; stored: VPN; onChange: (profiles: Profile[]) => void; onImport: () => void }) {
  const profiles = vpn.profiles ?? []
  const [open, setOpen] = useState(-1)
  const isStored = (p: Profile) => !!stored.profiles?.some((x) => x.name === p.name)
  return (
    <>
      {profiles.length > 0 && (
        <ul class="border-line rounded-md border">
          {profiles.map((p, i) => (
            <li class="border-line flex items-center gap-2 border-b py-1 pr-1 pl-2.5 last:border-b-0">
              <span class="min-w-0 flex-1">
                <span class="block truncate font-mono text-[13px]">{p.name}</span>
                <span class="text-muted block truncate text-xs">{p.operator} · {p.endpoint}</span>
              </span>
              <State tone={p.disabled ? 'idle' : 'ok'}>{p.disabled ? 'off' : 'on'}</State>
              <button type="button" class="btn btn-sm touch" aria-label={`Edit profile ${p.name}`} onClick={() => setOpen(i)}>Edit</button>
            </li>
          ))}
        </ul>
      )}
      <div class={`flex flex-wrap gap-1.5 ${profiles.length ? 'mt-2' : ''}`}>
        <button type="button" class="btn" onClick={() => (onChange([...profiles, blankProfile(profiles.length + 1)]), setOpen(profiles.length))}>
          Add profile
        </button>
        <button type="button" class="btn" onClick={onImport}>Import .conf</button>
      </div>
      {profiles[open] && (
        <ProfileDialog
          profile={profiles[open]}
          stored={isStored(profiles[open])}
          onChange={(p) => onChange(replaced(profiles, open, p))}
          onRemove={() => (onChange(replaced(profiles, open)), setOpen(-1))}
          onClose={() => setOpen(-1)}
        />
      )}
    </>
  )
}

export function ImportDialog({ dirty, onClose }: { dirty: boolean; onClose: () => void }) {
  const { pair, sharedReadOnly } = usePair()
  const [text, setText] = useState('')
  const [name, setName] = useState('')
  const [operator, setOperator] = useState('')
  const [done, setDone] = useState('')
  const a = useAction()
  return (
    <Dialog title="Import a .conf file" onClose={onClose}>
      <form
        class="space-y-3"
        onSubmit={(e) => {
          e.preventDefault()
          if (sharedReadOnly) return
          void a.run(async () => {
            const { revision } = await call<{ revision: number }>('GET', '/config')
            const r = await call<{ profile: Profile; warnings: string[] | null }>('POST', '/wireguard/import', { body: { text, name, operator }, revision })
            setDone([`Imported and saved ${r.profile.name}.`, ...(r.warnings ?? [])].join('\n'))
            setText('')
            setName('')
            dispatchEvent(new Event('config-changed'))
          })
        }}
      >
        <Grid>
          <Field label="Profile name"><Text value={name} onChange={setName} required /></Field>
          <Field label="Operator"><Text value={operator} onChange={setOperator} required placeholder="proton" /></Field>
          <Field label=".conf file"><input type="file" accept=".conf,text/plain" onChange={(e) => readFile(e, setText)} /></Field>
        </Grid>
        <textarea class="font-mono text-xs" rows={8} aria-label="wg-quick configuration" placeholder="…or paste the wg-quick file here" spellcheck={false} value={text} onInput={(e) => setText(e.currentTarget.value)} required />
        <p class="text-muted text-xs">Importing saves at once. Keys are sent once, stored encrypted and never shown again.</p>
        {dirty && <Note tone="warn">Save or undo your changes before importing.</Note>}
        {sharedReadOnly && <Note tone="warn">{pair?.shared_settings.reason}</Note>}
        <ErrorNote error={a.error} />
        {done && <Note tone="ok">{done}</Note>}
        <button class="btn btn-primary" disabled={a.busy || dirty || sharedReadOnly}>Import</button>
      </form>
    </Dialog>
  )
}

export function StampsDialog({ title, value, onChange, onClose }: { title: string; value: Stamp[] | null; onChange: (v: Stamp[]) => void; onClose: () => void }) {
  const stamps = value ?? []
  return (
    <Dialog title={title} onClose={onClose}>
      {stamps.length > 0 && (
        <Table head={['Name', 'sdns:// stamp', 'Operator', 'Jurisdiction', '']}>
          {stamps.map((s, i) => {
            const set = (x: Partial<Stamp>) => onChange(replaced(stamps, i, { ...s, ...x }))
            return (
              <tr>
                <td><Text value={s.name} onChange={(name) => set({ name })} aria-label="Name" /></td>
                <td><Text value={s.stamp} onChange={(stamp) => set({ stamp })} aria-label="Stamp" class="font-mono" /></td>
                <td><Text value={s.operator} onChange={(operator) => set({ operator })} aria-label="Operator" /></td>
                <td><Text value={s.jurisdiction} onChange={(jurisdiction) => set({ jurisdiction })} aria-label="Jurisdiction" /></td>
                <td><button type="button" class="btn" aria-label={`Remove stamp ${s.name}`} onClick={() => onChange(replaced(stamps, i))}>✕</button></td>
              </tr>
            )
          })}
        </Table>
      )}
      <div class="mt-3 flex justify-between gap-2">
        <button type="button" class="btn" onClick={() => onChange([...stamps, { name: '', stamp: 'sdns://', operator: '', jurisdiction: '', asn: 0 }])}>Add</button>
        <button type="button" class="btn btn-primary" onClick={onClose}>Done</button>
      </div>
      <p class="text-muted mt-2 text-xs">Nothing is saved until you press Save on the page.</p>
    </Dialog>
  )
}
