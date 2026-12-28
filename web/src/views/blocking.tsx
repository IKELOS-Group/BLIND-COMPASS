import { useState } from 'preact/hooks'
import { call, type Config, type Protections, type Rule } from '../api'
import { getNavItem, hrefFor, type BlockingSub } from '../logic/nav'
import { pauseResultWords, type Pause, type PauseResponse } from '../logic/pair'
import { usePair } from '../pair'
import { NodeSwitcher, PeerUnavailable, SharedReadOnly } from '../pair-status'
import {
  Card, Check, clock, Empty, ErrorNote, Field, Grid, ListInput, Loading, Num, RemoveButton, replaced, SaveBar, Select, Table, Tabs, Text,
  Note, useAction, useData, useFeed, useNodeFeed, useNow, useSection, type Editor,
} from '../ui'
import { Lists } from './blocking/lists'
import { ProtectionProfileCard } from './blocking/profile'
import { ProtectionsPane } from './blocking/protections'

function Pauses() {
  const { pair, paired } = usePair()
  const pauses = useData<Pause[]>('/pauses', 5000)
  const config = useData<{ config: Config }>('/config')
  const [view, setView] = useState('')
  const [target, setTarget] = useState('both')
  const [result, setResult] = useState<{ response: PauseResponse; action: 'pause' | 'resume' }>()
  const both = paired && target === 'both'
  const peerPauses = useFeed<Pause[]>('/pauses', 5000, 'peer', both && !!pair?.peer?.reachable)
  const now = useNow()
  const a = useAction()
  const currentPauses = (data: Pause[] | undefined) => (data ?? []).filter((p) => Date.parse(p.until) > now)
  const active = currentPauses(pauses.data)
  const peerActive = currentPauses(peerPauses.data)
  const run = (action: 'pause' | 'resume', body: { view?: string; client?: string; seconds?: number }) => void a.run(async () => {
    setResult(undefined)
    const response = await call<PauseResponse>(action === 'pause' ? 'POST' : 'DELETE', '/pauses', { body: { ...body, nodes: both ? 'both' : 'this' } })
    pauses.setData(response.pauses)
    setResult({ response, action })
    if (both) void peerPauses.reload()
  })
  const rows = (entries: Pause[], label?: string) => entries.map((p) => (
    <li class="text-warn flex flex-wrap items-center gap-2" key={`${label}/${p.view}/${p.client}`}>
      {label && `${label} · `}Paused for {p.client ? `client ${p.client}` : p.view ? `view ${p.view}` : 'everyone'} — {clock(Date.parse(p.until) - now)}
      <button class="btn" disabled={a.busy} onClick={() => run('resume', { view: p.view, client: p.client })}>Resume</button>
    </li>
  ))
  return (
    <Card title="Pause blocking">
      <div class="flex flex-wrap items-center gap-2">
        {paired && <div class="w-40"><Select label="Pause Nodes" value={target} onChange={setTarget} options={ [['both', 'Both Nodes'], ['this', 'This Node only']] } /></div>}
        <div class="w-44">
          <Select label="Pause scope" value={view} onChange={setView} options={[['', 'everyone (global)'], ...(config.data?.config.views ?? []).map((v): [string, string] => [v.name, `view ${v.name}`])]} />
        </div>
        {[5, 10, 15, 60].map((m) => (
          <button class="btn" disabled={a.busy} onClick={() => run('pause', { view, seconds: m * 60 })}>
            {m === 60 ? '1h' : m + 'm'}
          </button>
        ))}
      </div>
      <ErrorNote error={a.error || pauses.error || peerPauses.error} />
      {paired && result && <Note tone={result.response.this.ok && result.response.peer?.ok !== false ? 'ok' : 'warn'}>{pauseResultWords(result.response, result.action).join('\n')}</Note>}
      {both && !pair?.peer?.reachable && <p class="text-warn mt-2">Peer is unreachable. Pause and resume can still apply to This Node.</p>}
      {active.length === 0 && peerActive.length === 0 ? (
        <p class="text-muted mt-2">{paired && (!both || !peerPauses.data) ? 'Blocking is not paused on This Node.' : 'Blocking is not paused.'}</p>
      ) : (
        <ul class="mt-2 space-y-1">
          {rows(active, paired ? 'This Node' : undefined)}
          {rows(peerActive, 'Peer')}
        </ul>
      )}
    </Card>
  )
}

function Rules({ ed }: { ed: Editor<Rule[]> }) {
  const rules = ed.draft ?? []
  return (
    <>
      <p class="text-muted mb-2">Adblock syntax, e.g. ||ads.example^ to block and @@||ok.example^ to allow. Custom rules outrank lists.</p>
      {rules.length === 0 ? (
        <Empty>No custom rules.</Empty>
      ) : (
        <Table head={['Rule', 'Views', 'Comment', '']}>
          {rules.map((r, i) => {
            const set = (p: Partial<Rule>) => ed.set(replaced(rules, i, { ...r, ...p }))
            return (
              <tr>
                <td class="min-w-52"><Text value={r.rule} onChange={(rule) => set({ rule })} aria-label="Rule" class="font-mono" /></td>
                <td class="min-w-24"><ListInput value={r.views} onChange={(views) => set({ views })} label="Rule views" /></td>
                <td class="min-w-32"><Text value={r.comment} onChange={(comment) => set({ comment })} aria-label="Comment" /></td>
                <td><RemoveButton what={`rule ${r.rule}`} onClick={() => ed.set(replaced(rules, i))} /></td>
              </tr>
            )
          })}
        </Table>
      )}
      <button class="btn mt-1" onClick={() => ed.set([...rules, { rule: '', views: [], comment: '' }])}>Add rule</button>
      <SaveBar ed={ed} />
    </>
  )
}

const tabs: [BlockingSub, string][] = getNavItem('blocking').children!.map((c) => [c.id as BlockingSub, c.title])

export function Blocking({ sub }: { sub?: string }) {
  const { node, sharedReadOnly } = usePair()
  const tab = tabs.find(([id]) => id === sub)?.[0] ?? 'protections'
  // The drafts live here, so they survive a change of tab.
  const protections = useSection('protections')
  const lists = useSection('blocklists')
  const rules = useSection('rules')
  const blocking = useSection('blocking')
  const showStatus = tab === 'protections' || tab === 'blocklists'
  const status = useNodeFeed<Protections>('/protections', 10000, showStatus)
  const definitions = useFeed<Protections>('/protections', 10000, 'this', tab === 'protections' && node === 'peer')
  const b = blocking.ed
  return (
    <>
      <Pauses />
      <Tabs label="Blocking sections" class="mb-3 max-sm:grid max-sm:grid-cols-2" tabs={tabs} current={tab} onSelect={(t) => (location.hash = hrefFor('blocking', t))} />
      {showStatus && <><NodeSwitcher /><PeerUnavailable /></>}
      <SharedReadOnly />
      {/* Inert while saving: the reload after a save would replace any edit made meanwhile. */}
      <div role="tabpanel" aria-label={tabs.find(([id]) => id === tab)![1]} inert={{ protections, blocklists: lists, rules, settings: blocking }[tab].ed?.busy}>
        {tab === 'protections' && <ProtectionProfileCard unsaved={!!(protections.ed?.dirty || lists.ed?.dirty || blocking.ed?.dirty)} />}
        {tab === 'protections' && (
          <Card title="Protections">
            {protections.ed ? (
              <ProtectionsPane ed={protections.ed} data={status.data} definitions={definitions.data} error={status.error || definitions.error} blockingOff={!!blocking.ed?.draft.disabled && !blocking.ed.dirty} />
            ) : (
              <Loading error={protections.error} />
            )}
          </Card>
        )}
        {tab === 'blocklists' && (
          <Card title="Blocklists">
            {lists.ed ? <Lists key={node} ed={lists.ed} budget={status.data?.budget} onRefreshed={() => void status.reload()} /> : <Loading error={lists.error} />}
          </Card>
        )}
        {tab === 'rules' && <Card title="Custom rules"><fieldset class="min-w-0" disabled={sharedReadOnly}>{rules.ed ? <Rules ed={rules.ed} /> : <Loading error={rules.error} />}</fieldset></Card>}
        {tab === 'settings' && (
          <Card title="Settings">
            {!b ? (
              <Loading error={blocking.error} />
            ) : (
              <fieldset class="min-w-0" disabled={sharedReadOnly}>
                <Grid>
                  <Check label="Blocking enabled" value={!b.draft.disabled} onChange={(v) => b.set({ ...b.draft, disabled: !v })} />
                  <Field label="Blocked answer"><Select value={b.draft.mode} options={['zero-ip', 'nxdomain', 'refused']} onChange={(mode) => b.set({ ...b.draft, mode })} /></Field>
                  <Field label="Blocked TTL (seconds)"><Num value={b.draft.ttl} onChange={(ttl) => b.set({ ...b.draft, ttl })} /></Field>
                  <Field label="List refresh interval" hint="e.g. 24h0m0s; 0s = default">
                    <Text value={b.draft.refresh_interval} onChange={(refresh_interval) => b.set({ ...b.draft, refresh_interval })} />
                  </Field>
                </Grid>
                <SaveBar ed={b} />
              </fieldset>
            )}
          </Card>
        )}
      </div>
    </>
  )
}
