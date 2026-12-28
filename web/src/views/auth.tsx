import { useCallback, useEffect, useRef, useState } from 'preact/hooks'
import { APIError, auth, call, describe, type AuthConfig, type Config, type FieldError, type RealmConfig } from '../api'
import {
  canRemoveUser, localToggleBlocked, newRealm, newSCIMToken, normalizeRealm, realmEndpoints, sameRealms, validRealmID,
  type SCIMDirectoryView,
} from '../logic/auth'
import { authHref, type AuthTab } from '../logic/nav'
import { usePair } from '../pair'
import { SharedReadOnly } from '../pair-status'
import { useSession } from '../session'
import {
  Card, Check, dirtyDrafts, Empty, ErrorNote, Field, Grid, ListInput, Loading, Note, RemoveButton, replaced, SaveBar, SecretInput, Select,
  State, Table, Tabs, Text, useAction, useData, when, type Editor,
} from '../ui'

const fetchConfig = () => call<{ revision: number; config: Config }>('GET', '/config')
const configChanged = () => dispatchEvent(new Event('config-changed'))

// ---- Realms ----

/** A Realm being edited. `key` follows it through reorders; `saved*` describe what the server holds. */
interface Row { key: number; savedId?: string; savedSCIM?: boolean; realm: RealmConfig }

let lastKey = 0

function toRows(realms: RealmConfig[] | null | undefined, previous: Row[]): Row[] {
  return (realms ?? []).map((r) => {
    const realm = normalizeRealm(r)
    const key = previous.find((p) => p.realm.id === realm.id)?.key ?? ++lastKey
    return { key, savedId: realm.id, savedSCIM: realm.scim_enabled, realm }
  })
}

const realmsOf = (rows: Row[]) => rows.map((r) => r.realm)

/** Like useSection, for the Realm list, which has its own endpoint. */
function useRealms(): { ed?: Editor<Row[]>; error: string } {
  const [base, setBase] = useState<{ revision: number; rows: Row[] }>()
  const [draft, setDraft] = useState<Row[]>([])
  const [loadError, setLoadError] = useState('')
  const [state, setState] = useState({ busy: false, conflict: false, error: '', fields: [] as FieldError[], saved: false })
  const dirty = !!base && !sameRealms(realmsOf(draft), realmsOf(base.rows))
  const draftRef = useRef(draft)
  draftRef.current = draft
  const baseRef = useRef(base)
  baseRef.current = base
  const dirtyRef = useRef(dirty)
  dirtyRef.current = dirty

  const load = useCallback(async () => {
    try {
      const r = await fetchConfig()
      const rows = toRows(r.config.auth?.realms, draftRef.current)
      setBase({ revision: r.revision, rows })
      setDraft(rows)
      setState((s) => ({ ...s, conflict: false, error: '', fields: [] }))
      setLoadError('')
    } catch (e) {
      setLoadError(describe(e))
    }
  }, [])

  useEffect(() => {
    void load()
    // Other saves bump the revision; follow it when the Realms are unchanged.
    const follow = async () => {
      const r = await fetchConfig().catch(() => undefined)
      const b = baseRef.current
      if (!r || !b || r.revision === b.revision) return
      if (sameRealms(r.config.auth?.realms, realmsOf(b.rows))) setBase({ revision: r.revision, rows: b.rows })
      else if (!dirtyRef.current) void load()
    }
    addEventListener('config-changed', follow)
    return () => removeEventListener('config-changed', follow)
  }, [load])

  useEffect(() => {
    if (dirty) dirtyDrafts.add('auth-realms')
    else dirtyDrafts.delete('auth-realms')
    return () => void dirtyDrafts.delete('auth-realms')
  }, [dirty])

  if (!base) return { error: loadError }
  const ed: Editor<Row[]> = {
    draft,
    dirty,
    ...state,
    set: (next) => {
      setDraft(next)
      setState((s) => ({ ...s, saved: false }))
    },
    reset: () => void load(),
    save: async (override = false) => {
      setState((s) => ({ ...s, busy: true, error: '', fields: [] }))
      try {
        const revision = override ? (await fetchConfig()).revision : base.revision
        await call('PUT', '/auth/realms', { body: realmsOf(draft), revision })
        await load()
        setState({ busy: false, conflict: false, error: '', fields: [], saved: true })
        configChanged()
        return true
      } catch (e) {
        const conflict = e instanceof APIError && e.status === 409
        setState({ busy: false, conflict, error: describe(e), fields: e instanceof APIError ? e.fields : [], saved: false })
        return false
      }
    },
  }
  return { ed, error: loadError }
}

function CopyURL({ label, value }: { label: string; value: string }) {
  const [copied, setCopied] = useState('')
  const box = useRef<HTMLInputElement>(null)
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value)
      setCopied('Copied.')
    } catch {
      // No clipboard over plain HTTP off localhost: select it for a manual copy.
      box.current?.select()
      setCopied('Selected. Press Ctrl+C or ⌘C to copy.')
    }
  }
  return (
    <div>
      <span class="text-muted block">{label}</span>
      <div class="flex gap-2">
        <input ref={box} class="min-w-0 flex-1 font-mono" readOnly aria-label={label} value={value} />
        <button type="button" class="btn" aria-label={`Copy ${label}`} onClick={() => void copy()}>Copy</button>
      </div>
      <span class="text-muted text-xs" role="status">{copied}</span>
    </div>
  )
}

function Directory({ id }: { id: string }) {
  const { sharedReadOnly } = usePair()
  const [open, setOpen] = useState(false)
  const path = `/auth/realms/${encodeURIComponent(id)}/scim`
  const dir = useData<SCIMDirectoryView>(path, 0, 'this', open)
  const a = useAction()
  const users = dir.data?.users ?? []
  const groups = dir.data?.groups ?? []
  return (
    <details class="mt-2" onToggle={(e) => setOpen(e.currentTarget.open)}>
      <summary class="cursor-pointer">Synced SCIM directory</summary>
      <div class="mt-2 space-y-2">
        <div class="flex flex-wrap gap-2">
          <button type="button" class="btn" onClick={() => void dir.reload()}>Refresh</button>
          <button
            type="button"
            class="btn"
            disabled={a.busy || sharedReadOnly}
            onClick={() => confirm(`Clear all synced SCIM data for ${id}? Users cannot sign in until they are synced again.`) && void a.run(async () => {
              await call('DELETE', path)
              await dir.reload()
              configChanged()
            })}
          >
            Clear synced SCIM data
          </button>
        </div>
        <ErrorNote error={a.error} />
        {!dir.data ? <Loading error={dir.error} /> : (
          <>
            <ErrorNote error={dir.error} />
            <h3>Groups</h3>
            {groups.length > 0 && !groups.some((g) => g.matches_allowed) && (
              <Note tone="warn">No synced group matches the allowed groups, so nobody from this directory can sign in.</Note>
            )}
            {!groups.length ? <Empty>No groups synced.</Empty> : (
              <Table head={['Display name', 'External ID', 'Members', 'Allowed']}>
                {groups.map((g) => (
                  <tr key={g.id}>
                    <td class="[overflow-wrap:anywhere]">{g.display_name}</td>
                    <td class="font-mono [overflow-wrap:anywhere]">{g.external_id}</td>
                    <td>{g.member_count}</td>
                    <td><State tone={g.matches_allowed ? 'ok' : 'idle'}>{g.matches_allowed ? 'Allowed' : 'Not allowed'}</State></td>
                  </tr>
                ))}
              </Table>
            )}
            <h3>Users</h3>
            {!users.length ? <Empty>No users synced.</Empty> : (
              <Table head={['Username', 'Display name', 'Status', 'Groups', 'Updated']}>
                {users.map((u) => (
                  <tr key={u.id}>
                    <td class="[overflow-wrap:anywhere]">{u.user_name}</td>
                    <td class="[overflow-wrap:anywhere]">{u.display_name}</td>
                    <td><State tone={u.active ? 'ok' : 'idle'}>{u.active ? 'Active' : 'Inactive'}</State></td>
                    <td class="[overflow-wrap:anywhere]">{u.groups?.join(', ')}</td>
                    <td>{when(u.updated_at)}</td>
                  </tr>
                ))}
              </Table>
            )}
          </>
        )}
      </div>
    </details>
  )
}

interface DiscoveryResult { ok: boolean; issuer?: string; jwks_keys?: number; backchannel_logout_supported?: boolean; error?: string }

function RealmCard({ row, dirty, set, onMove, onRemove }: {
  row: Row; dirty: boolean; set: (realm: RealmConfig) => void; onMove?: (by: -1 | 1) => void; onRemove: () => void
}) {
  const r = row.realm
  const { paired, sharedReadOnly } = usePair()
  const patch = (x: Partial<RealmConfig>) => set({ ...r, ...x })
  const [generated, setGenerated] = useState('')
  // A result only applies to the settings it tested.
  const [tested, setTested] = useState<{ of: string; result: DiscoveryResult }>()
  const a = useAction()
  const title = r.name || r.id || 'New realm'
  const urls = realmEndpoints(location.origin, r.id)
  const result = tested?.of === JSON.stringify(r) ? tested.result : undefined
  return (
    <Card
      title={title}
      actions={
        <>
          <State tone={r.enabled ? 'ok' : 'idle'}>{r.enabled ? 'Enabled' : 'Disabled'}</State>
          {onMove && (
            <>
              <button type="button" class="btn" disabled={sharedReadOnly} aria-label={`Move ${title} up`} onClick={() => onMove(-1)}>↑</button>
              <button type="button" class="btn" disabled={sharedReadOnly} aria-label={`Move ${title} down`} onClick={() => onMove(1)}>↓</button>
            </>
          )}
          <RemoveButton what={`realm ${title}`} disabled={sharedReadOnly} onClick={onRemove} />
        </>
      }
    >
      <div class="space-y-3">
        <fieldset disabled={sharedReadOnly} class="min-w-0 space-y-3">
          <Check label="Enable realm" value={r.enabled} onChange={(enabled) => patch({ enabled })} />
          <Grid>
            <Field label="Realm ID (slug)" hint="Used in callback and SCIM URLs. Immutable once saved.">
              <Text class="font-mono" value={r.id} readOnly={row.savedId !== undefined} maxLength={32} aria-invalid={!validRealmID(r.id)} onChange={(id) => patch({ id })} />
            </Field>
            <Field label="Display name" hint="Shown on the sign-in button.">
              <Text placeholder="Home SSO" value={r.name} onChange={(name) => patch({ name })} />
            </Field>
            <Field label="Issuer URL">
              <Text class="font-mono" placeholder="https://id.example.test" value={r.issuer} onChange={(issuer) => patch({ issuer })} />
            </Field>
            <Field label="Client ID">
              <Text class="font-mono" placeholder="blind-compass" value={r.client_id} onChange={(client_id) => patch({ client_id })} />
            </Field>
            <Field label="Client secret (optional, write-only)" hint="Leave blank for public PKCE clients.">
              <SecretInput label="client secret" value={r.client_secret} onChange={(client_secret) => patch({ client_secret })} />
            </Field>
            <Field label="Allowed groups" hint="Members receive administrator access. At least one group is required.">
              <ListInput placeholder="dns_admins" value={r.allowed_groups} onChange={(allowed_groups) => patch({ allowed_groups })} />
            </Field>
          </Grid>
          {!validRealmID(r.id) && <Note tone="warn">The Realm ID must be 1 to 32 lowercase letters, digits or hyphens, and cannot start with a hyphen.</Note>}
        </fieldset>

        {urls && (
          <div class="border-line space-y-1 rounded-md border p-3">
            <CopyURL label="OIDC Callback URL" value={urls.callback} />
            <CopyURL label="Backchannel Logout URL" value={urls.backchannelLogout} />
            {r.scim_enabled && <CopyURL label="SCIM 2.0 Base URL" value={urls.scim} />}
            {paired && <p class="text-muted text-xs">Signing in directly on the Peer uses the Peer's origin, so register its URLs with your identity provider too.</p>}
          </div>
        )}

        <section aria-label={`SCIM 2.0 provisioning for ${title}`}>
          <h3 class="mb-1">SCIM 2.0 Provisioning</h3>
          <fieldset disabled={sharedReadOnly} class="min-w-0">
            <Check label="Enable SCIM 2.0 push provisioning" value={r.scim_enabled} onChange={(scim_enabled) => patch({ scim_enabled })} />
            <p class="text-muted text-xs">Only active SCIM-synced users in an allowed group can sign in. Deactivation or group removal revokes sessions immediately.</p>
            {r.scim_enabled && (
              <div class="mt-2 flex max-w-xl flex-wrap items-center gap-2">
                <div class="min-w-48 flex-1">
                  <SecretInput label="SCIM token" value={r.scim_token} onChange={(scim_token) => (setGenerated(''), patch({ scim_token }))} />
                </div>
                <button type="button" class="btn" onClick={() => { const t = newSCIMToken(); setGenerated(t); patch({ scim_token: t }) }}>Generate token</button>
              </div>
            )}
          </fieldset>
          {generated && generated === r.scim_token && dirty && <Note tone="warn">{`Copy this now for your identity provider, then click Save. It is shown once.\n${generated}`}</Note>}
          {r.scim_enabled && row.savedSCIM && row.savedId && <Directory id={row.savedId} />}
        </section>

        <details>
          <summary class="cursor-pointer">Advanced connection &amp; claims</summary>
          <fieldset disabled={sharedReadOnly} class="mt-2 min-w-0 space-y-3">
            <Grid>
              <Field label="Connect address (optional)" hint="IP or IP:port override. Leave blank if the Issuer hostname is in an unrestricted Local DNS zone present on both Nodes.">
                <Text class="font-mono" value={r.address} onChange={(address) => patch({ address })} />
              </Field>
              <Field label="Scopes">
                <ListInput placeholder="openid, profile, email, groups" value={r.scopes} onChange={(scopes) => patch({ scopes })} />
              </Field>
              <Field label="Username claim">
                <Text class="font-mono" placeholder="preferred_username" value={r.username_claim} onChange={(username_claim) => patch({ username_claim })} />
              </Field>
              <Field label="Groups claim" hint="Use groups or client_groups.">
                <Text class="font-mono" placeholder="groups" value={r.groups_claim} onChange={(groups_claim) => patch({ groups_claim })} />
              </Field>
            </Grid>
            <Field label="CA certificate (PEM, optional)" hint="When set, trusts only this CA for HTTPS to the Issuer.">
              <textarea class="font-mono" rows={5} spellcheck={false} placeholder="-----BEGIN CERTIFICATE-----" value={r.ca_pem} onInput={(e) => patch({ ca_pem: e.currentTarget.value })} />
            </Field>
          </fieldset>
        </details>

        <div>
          <button
            type="button"
            class="btn"
            disabled={a.busy}
            onClick={() => {
              setTested(undefined)
              void a.run(async () => setTested({ of: JSON.stringify(r), result: await call<DiscoveryResult>('POST', '/auth/realms/test', { body: r }) }))
            }}
          >
            {a.busy ? 'Testing…' : 'Test discovery'}
          </button>
          <ErrorNote error={a.error} />
          {result && (
            <Note tone={result.ok ? 'ok' : 'bad'}>
              {result.ok
                ? `Discovery & JWKS verified (${result.jwks_keys ?? 0} keys, issuer ${result.issuer ?? r.issuer}, backchannel logout ${result.backchannel_logout_supported ? 'supported' : 'not supported'}).`
                : result.error || 'Discovery failed.'}
            </Note>
          )}
        </div>
      </div>
    </Card>
  )
}

function Realms() {
  const { ed, error } = useRealms()
  const { sharedReadOnly } = usePair()
  if (!ed) return <Loading error={error} />
  const rows = ed.draft
  const move = (i: number, by: -1 | 1) => {
    const j = i + by
    if (j < 0 || j >= rows.length) return
    ed.set(replaced(replaced(rows, i, rows[j]), j, rows[i]))
  }
  return (
    <>
      <SharedReadOnly />
      <ErrorNote error={error} />
      {!rows.length && <Empty>No Realms. Add one to sign in with single sign-on.</Empty>}
      {rows.map((row, i) => (
        <RealmCard
          key={row.key}
          row={row}
          dirty={ed.dirty}
          set={(realm) => ed.set(replaced(rows, i, { ...row, realm }))}
          onMove={rows.length > 1 ? (by) => move(i, by) : undefined}
          onRemove={() => ed.set(replaced(rows, i))}
        />
      ))}
      <button type="button" class="btn" disabled={sharedReadOnly} onClick={() => ed.set([...rows, { key: ++lastKey, realm: newRealm(rows.map((x) => x.realm.id)) }])}>
        Add realm
      </button>
      <fieldset disabled={sharedReadOnly} class="min-w-0"><SaveBar ed={ed} /></fieldset>
    </>
  )
}

// ---- Local accounts ----

function AddAdministrator({ revision, onDone }: { revision: number; onDone: () => Promise<void> }) {
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [again, setAgain] = useState('')
  const a = useAction()
  const mismatch = again !== '' && again !== password
  return (
    <form
      class="mt-3"
      onSubmit={(e) => {
        e.preventDefault()
        if (mismatch) return
        void a.run(async () => {
          await call('POST', '/auth/users', { body: { username, password }, revision })
          setUsername('')
          setPassword('')
          setAgain('')
          await onDone()
        })
      }}
    >
      <Grid>
        <Field label="Username"><Text value={username} onChange={setUsername} required /></Field>
        <Field label="Password" hint="At least 10 characters."><Text type="password" value={password} onChange={setPassword} autocomplete="new-password" minLength={10} required /></Field>
        <Field label="Repeat password" hint={mismatch ? 'Passwords differ.' : undefined}>
          <Text type="password" value={again} onChange={setAgain} autocomplete="new-password" aria-invalid={mismatch} required />
        </Field>
      </Grid>
      <ErrorNote error={a.error} />
      <button class="btn mt-2" disabled={a.busy || mismatch}>Add administrator</button>
    </form>
  )
}

function Password() {
  const [current, setCurrent] = useState('')
  const [next, setNext] = useState('')
  const [done, setDone] = useState(false)
  const a = useAction()
  return (
    <form
      class="max-w-sm space-y-2"
      onSubmit={(e) => {
        e.preventDefault()
        setDone(false)
        void a.run(async () => {
          const r = await call<{ csrf: string }>('POST', '/auth/password', { body: { current, new: next } })
          auth.csrf = r.csrf
          setCurrent('')
          setNext('')
          setDone(true)
          configChanged()
        })
      }}
    >
      <Field label="Current password"><Text type="password" value={current} onChange={setCurrent} autocomplete="current-password" required /></Field>
      <Field label="New password" hint="At least 10 characters. Other sessions are signed out."><Text type="password" value={next} onChange={setNext} autocomplete="new-password" minLength={10} required /></Field>
      <ErrorNote error={a.error} />
      {done && <Note tone="ok">Password changed.</Note>}
      <button class="btn" disabled={a.busy}>Change password</button>
    </form>
  )
}

function LocalAccounts() {
  const session = useSession()
  const { sharedReadOnly } = usePair()
  const [data, setData] = useState<{ revision: number; auth: AuthConfig }>()
  const [loadError, setLoadError] = useState('')
  const toggle = useAction()
  const remove = useAction()
  const load = useCallback(async () => {
    try {
      const r = await fetchConfig()
      setData({ revision: r.revision, auth: r.config.auth })
      setLoadError('')
    } catch (e) {
      setLoadError(describe(e))
    }
  }, [])
  useEffect(() => {
    void load()
    addEventListener('config-changed', load)
    return () => removeEventListener('config-changed', load)
  }, [load])
  if (!data) return <Loading error={loadError} />

  const localDisabled = !!data.auth.local_disabled
  const users = data.auth.users ?? []
  const blocked = localToggleBlocked(localDisabled, session.auth_kind)
  const removable = canRemoveUser(users.length, data.auth.realms ?? [])
  const changed = async () => {
    await load()
    configChanged()
  }
  // Reload after a failure too, so a stale revision does not fail twice.
  const mutate = (fn: () => Promise<unknown>) => async () => {
    try {
      await fn()
    } catch (e) {
      await load()
      throw e
    }
    await changed()
  }
  return (
    <>
      <SharedReadOnly />
      <ErrorNote error={loadError} />
      <fieldset disabled={sharedReadOnly} class="min-w-0">
        <Card title="Local password sign-in (break-glass)">
          <p class="text-muted mb-2">
            Browsers resolve your Realm's hostname through DNS. Keep a local break-glass password enabled if this appliance answers DNS for your
            workstations, or recover on the Primary with <code class="font-mono">--config</code> and <code class="font-mono">blind-compassctl hash-password</code>.
          </p>
          <Check
            label="Allow local password sign-in"
            value={!localDisabled}
            disabled={blocked || toggle.busy}
            onChange={(allow) => void toggle.run(mutate(() => call('PUT', '/auth/local', { body: { local_disabled: !allow }, revision: data.revision })))}
          />
          {blocked && <p class="text-muted text-xs">Sign in through an enabled Realm first to turn off local password sign-in.</p>}
          <ErrorNote error={toggle.error} />
        </Card>
        <Card title="Local administrators">
          {!users.length ? <Empty>No local administrators.</Empty> : (
            <Table head={['Username', '']}>
              {users.map((u) => (
                <tr key={u.username}>
                  <td class="[overflow-wrap:anywhere]">{u.username}</td>
                  <td class="text-right">
                    <RemoveButton
                      what={`administrator ${u.username}`}
                      disabled={!removable || remove.busy}
                      onClick={() => void remove.run(mutate(() => call('DELETE', `/auth/users/${encodeURIComponent(u.username)}`, { revision: data.revision })))}
                    >
                      Remove
                    </RemoveButton>
                  </td>
                </tr>
              ))}
            </Table>
          )}
          {!removable && users.length > 0 && <p class="text-muted text-xs">The only local administrator cannot be removed while no Realm is enabled.</p>}
          <ErrorNote error={remove.error} />
          <AddAdministrator revision={data.revision} onDone={changed} />
        </Card>
        <Card title="Change your password">
          {session.auth_kind === 'oidc'
            ? <p class="text-muted">Signed in via Realm {session.auth_realm}. Password changes apply only to local accounts.</p>
            : <Password />}
        </Card>
      </fieldset>
    </>
  )
}

// ---- API tokens ----

interface Token { id: string; name: string; scope: string; created: string; last_used?: string; owner?: string; owner_realm?: string }

function Tokens() {
  const tokens = useData<Token[]>('/tokens', 15000)
  const [name, setName] = useState('')
  const [scope, setScope] = useState('read')
  const [secret, setSecret] = useState('')
  const a = useAction()
  return (
    <>
      <form
        class="flex flex-wrap items-end gap-2"
        onSubmit={(e) => {
          e.preventDefault()
          void a.run(async () => {
            const r = await call<{ token: string }>('POST', '/tokens', { body: { name, scope } })
            setSecret(r.token)
            setName('')
            await tokens.reload()
          })
        }}
      >
        <div class="w-48"><Field label="Token name"><Text value={name} onChange={setName} required maxLength={64} /></Field></div>
        <div class="w-32"><Field label="Scope"><Select value={scope} options={['read', 'apply', 'admin']} onChange={setScope} /></Field></div>
        <button class="btn" disabled={a.busy}>Create token</button>
      </form>
      {secret && (
        <Note tone="warn">
          {`Copy this token now; it is shown once:\n${secret}\n`}
          <button class="btn" onClick={() => setSecret('')}>I have saved it</button>
        </Note>
      )}
      <ErrorNote error={a.error || tokens.error} />
      {tokens.data?.length === 0 ? (
        <Empty>No API tokens.</Empty>
      ) : (
        <Table head={['Name', 'Scope', 'Owner', 'Created', 'Last used', '']}>
          {tokens.data?.map((t) => (
            <tr key={t.id}>
              <td>{t.name}</td>
              <td>{t.scope}</td>
              <td class="[overflow-wrap:anywhere]">{t.owner || 'local'}</td>
              <td>{when(t.created)}</td>
              <td>{t.last_used ? when(t.last_used) : 'not since restart'}</td>
              <td>
                <button class="btn" onClick={() => confirm(`Revoke token ${t.name}? Anything using it stops working.`) && void a.run(async () => { await call('DELETE', '/tokens/' + t.id); await tokens.reload() })}>
                  Revoke
                </button>
              </td>
            </tr>
          ))}
        </Table>
      )}
    </>
  )
}

function APITokens() {
  const { paired } = usePair()
  return (
    <Card title="API tokens">
      {paired && <p class="text-muted mb-2">API tokens are managed on This Node.</p>}
      <p class="text-muted mb-2">Tokens created while signed into a Realm stop working if that account is deactivated or removed from allowed groups.</p>
      <Tokens />
    </Card>
  )
}

// ---- page ----

const tabs: [AuthTab, string][] = [['realms', 'Realms'], ['local', 'Local accounts'], ['tokens', 'API tokens']]
const panels = { realms: Realms, local: LocalAccounts, tokens: APITokens }

export function Authentication({ authTab = 'realms' }: { authTab?: AuthTab }) {
  // A tab stays mounted once opened, so switching does not drop Realm drafts.
  const [seen, setSeen] = useState<Set<AuthTab>>(() => new Set([authTab]))
  useEffect(() => setSeen((s) => (s.has(authTab) ? s : new Set([...s, authTab]))), [authTab])
  return (
    <>
      <Tabs tabs={tabs} current={authTab} label="Authentication" class="mb-3" onSelect={(t) => (location.hash = authHref(t))} />
      {tabs.map(([id, label]) => {
        const Panel = panels[id]
        return (
          <div key={id} role="tabpanel" aria-label={label} hidden={id !== authTab}>
            {seen.has(id) && <Panel />}
          </div>
        )
      })}
    </>
  )
}
