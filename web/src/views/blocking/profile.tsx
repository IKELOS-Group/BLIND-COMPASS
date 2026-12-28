import { useState } from 'preact/hooks'
import { call, type OnboardingStatus, type PrivacyApplyResult, type ProtectionProfileSpec } from '../../api'
import { parseHistoryMode, profileLabel, profilesOf, strictWarning } from '../../logic/privacy'
import { usePair } from '../../pair'
import { Card, ErrorNote, Loading, Note, State, useAction, useFeed } from '../../ui'

export function ListReadiness({ status }: { status: OnboardingStatus }) {
  const r = status.list_readiness
  const a = useAction()
  return (
    <div class="flex flex-wrap items-center gap-2">
      <span class="text-muted">List downloads</span>
      <State tone={r.failed ? 'bad' : r.ready ? 'ok' : 'busy'}>{r.summary || (r.ready ? 'Ready' : `${r.active} of ${r.total} ready`)}</State>
      <button type="button" class="btn btn-sm touch" disabled={a.busy} onClick={() => void a.run(async () => {
        await call('POST', '/lists/refresh')
        dispatchEvent(new Event('config-changed'))
      })}>
        {a.busy ? 'Refreshing…' : 'Refresh lists'}
      </button>
      <ErrorNote error={a.error} />
    </div>
  )
}

export function ProfilePicker({ profiles, value, onSelect, disabled, name }: {
  profiles: readonly ProtectionProfileSpec[]; value: string; onSelect: (id: string) => void; disabled?: boolean; name: string
}) {
  return (
    <fieldset class="grid grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-3" disabled={disabled}>
      <legend class="sr-only">Protection profile</legend>
      {profiles.map((p) => (
        <label key={p.id} class={`flex cursor-pointer items-start gap-2 rounded-md border p-2.5 ${value === p.id ? 'border-accent bg-elevated' : 'border-line-strong'}`}>
          <input type="radio" class="mt-1" name={name} checked={value === p.id} onChange={() => onSelect(p.id)} />
          <span class="min-w-0">
            <b class="font-medium">{profileLabel(p)}</b>
            <span class="text-muted block text-xs">{p.description}</span>
          </span>
        </label>
      ))}
    </fieldset>
  )
}

export function ProtectionProfileCard({ unsaved }: { unsaved: boolean }) {
  const { sharedReadOnly } = usePair()
  const feed = useFeed<OnboardingStatus>('/onboarding', 10000)
  const [changes, setChanges] = useState<string[]>()
  const a = useAction()
  const o = feed.data
  const apply = (id: string) => {
    if (!o) return
    if (id === 'disabled' && !confirm('Turn off all filtering?')) return
    void a.run(async () => {
      setChanges(undefined)
      const r = await call<PrivacyApplyResult>('POST', '/onboarding/apply-privacy', {
        body: { protection_profile: id, query_history_mode: parseHistoryMode(o.current_history_mode), retention_days: o.current_retention_days },
      })
      setChanges(r.changes ?? [])
      dispatchEvent(new Event('config-changed'))
    })
  }
  return (
    <Card title="Protection profile">
      {!o ? <Loading error={feed.error} /> : (
        <div class="space-y-2">
          <ProfilePicker name="blocking-profile" profiles={profilesOf(o.profiles)} value={o.current_profile} onSelect={apply} disabled={a.busy || unsaved || sharedReadOnly} />
          {unsaved && <Note tone="warn">Save or revert your changes before choosing a profile.</Note>}
          {o.current_profile === 'strict' && <Note tone="warn">{profilesOf(o.profiles).find((p) => p.id === 'strict')?.warning || strictWarning}</Note>}
          <ErrorNote error={a.error} />
          {changes && <Note tone="ok">{changes.length ? changes.join('\n') : 'No changes were needed.'}</Note>}
          <ListReadiness status={o} />
        </div>
      )}
    </Card>
  )
}
