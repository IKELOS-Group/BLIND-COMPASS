import { useState } from 'preact/hooks'
import { call, type Blocklist, type Catalog, type ListStatus, type Protections } from '../../api'
import { budgetUse, catalogList, listKind, searchCatalog, subscription, urlList } from '../../logic/blocking'
import { usePair } from '../../pair'
import {
  Check, Dialog, Empty, ErrorNote, Field, Grid, ListInput, Loading, RemoveButton, replaced, SaveBar, Select, Text,
  useAction, useData, when, type Editor,
} from '../../ui'

function Budget({ budget }: { budget: Protections['budget'] }) {
  const b = budgetUse(budget)
  return (
    <div class="min-w-48 flex-1 sm:max-w-80">
      <div class={b.nearlyFull ? 'text-warn' : ''}>
        {b.text}
        {b.nearlyFull && ' · nearly full'}
      </div>
      <div
        role="meter"
        aria-label="Rule budget"
        aria-valuemin={0}
        aria-valuemax={budget.limit}
        aria-valuenow={budget.used}
        aria-valuetext={b.text}
        class="border-line-strong bg-bg mt-1 h-2 overflow-hidden rounded-sm border"
      >
        <div class={`h-full ${b.nearlyFull ? 'bg-warn' : 'bg-accent'}`} style={{ width: `${b.fraction * 100}%` }} />
      </div>
    </div>
  )
}

function CatalogDialog({ ed, catalog, error, onClose }: { ed: Editor<Blocklist[]>; catalog?: Catalog; error: string; onClose: () => void }) {
  const { sharedReadOnly } = usePair()
  const [query, setQuery] = useState('')
  const lists = ed.draft ?? []
  const groups = catalog ? searchCatalog(catalog, query) : []
  return (
    <Dialog title="Add from Catalog" onClose={onClose}>
      {!catalog ? (
        <Loading error={error} />
      ) : (
        <>
          <Text type="search" value={query} onChange={setQuery} placeholder="Search name or description" aria-label="Search the Blocklist Catalog" />
          <p class="text-muted mt-1 text-xs">A list you add is subscribed once you press Save on the page.</p>
          {groups.length === 0 && <Empty>Nothing in the Catalog matches.</Empty>}
          {groups.map((g) => (
            <section key={g.id} class="mt-4" aria-label={g.name}>
              <h3 class="text-fg!">{g.name}</h3>
              <p class="text-muted text-xs">{g.description}</p>
              <ul class="divide-line divide-y">
                {g.lists.map((e) => {
                  const state = subscription(lists, e)
                  return (
                    <li key={e.id} class="flex items-start justify-between gap-3 py-2">
                      <div class="min-w-0 [overflow-wrap:anywhere]">
                        <div class="flex flex-wrap items-center gap-x-2">
                          <b class="font-semibold">{e.name}</b>
                          {e.allow && <span class="border-line-strong rounded-md border px-1.5 text-xs">Allowlist</span>}
                        </div>
                        <p class="text-muted">{e.description}</p>
                        <a href={e.homepage} target="_blank" rel="noopener noreferrer" class="text-xs">{e.homepage}</a>
                        {state === 'name-taken' && <p class="text-warn text-xs">Another list is already named “{e.name}”. Rename or remove it first.</p>}
                      </div>
                      <button type="button" class="btn flex-none" disabled={sharedReadOnly || state !== 'available'} aria-label={`${state === 'added' ? 'Added' : 'Add'} ${e.name}`} onClick={() => ed.set([...lists, catalogList(e)])}>
                        {state === 'added' ? 'Added' : 'Add'}
                      </button>
                    </li>
                  )
                })}
              </ul>
            </section>
          ))}
        </>
      )}
    </Dialog>
  )
}

function loaded(s: ListStatus | undefined) {
  if (!s) return 'not loaded'
  return s.last_error || `${s.rules.toLocaleString()} rules, ${s.skipped} skipped · ${when(s.updated_at)}`
}

export function Lists({ ed, budget, onRefreshed }: { ed: Editor<Blocklist[]>; budget?: Protections['budget']; onRefreshed: () => void }) {
  const { node, peerUnavailable, sharedReadOnly } = usePair()
  const status = useData<ListStatus[]>('/lists', 10000, node, !peerUnavailable)
  const catalog = useData<Catalog>('/catalog')
  const [adding, setAdding] = useState(false)
  const a = useAction()
  const lists = ed.draft ?? []
  return (
    <>
      <div class="mb-3 flex flex-wrap items-center justify-between gap-3">
        {budget ? <Budget budget={budget} /> : <span />}
        <div class="flex flex-wrap gap-2">
          <button class="btn" disabled={sharedReadOnly} onClick={() => setAdding(true)}>Add from Catalog</button>
          <button class="btn" disabled={sharedReadOnly} onClick={() => ed.set([...lists, urlList(lists)])}>Add by URL</button>
          <button
            class="btn"
            disabled={a.busy || peerUnavailable}
            onClick={() => void a.run(async () => (status.setData(await call('POST', '/lists/refresh', { node })), onRefreshed()))}
          >
            {a.busy ? 'Refreshing…' : 'Refresh all now'}
          </button>
        </div>
      </div>
      <ErrorNote error={a.error || status.error || catalog.error} />
      <fieldset class="min-w-0" disabled={sharedReadOnly}>
      {lists.length === 0 && <Empty>No lists. Protections and custom rules still apply.</Empty>}
      {lists.map((l, i) => {
        const set = (p: Partial<Blocklist>) => ed.set(replaced(lists, i, { ...l, ...p }))
        const s = status.data?.find((x) => x.name === l.name)
        const kind = listKind(l, catalog.data, s?.orphaned)
        const views = (
          <Field label="Views (empty = all)"><ListInput value={l.views} onChange={(views) => set({ views })} /></Field>
        )
        const enabled = <Check label="Enabled" value={!l.disabled} onChange={(v) => set({ disabled: !v })} />
        const foot = (
          <div class="flex items-end justify-between gap-2">
            <span class={`min-w-0 [overflow-wrap:anywhere] ${s?.last_error ? 'text-bad' : 'text-muted'}`}>{peerUnavailable ? 'Status unavailable' : loaded(s)}</span>
            <RemoveButton what={`list ${l.name}`} onClick={() => ed.set(replaced(lists, i))} />
          </div>
        )
        return (
          <div key={i} class="border-line mb-2 rounded-md border p-2">
            {kind.kind === 'catalog' ? (
              <>
                <div class="mb-2">
                  <div class="flex flex-wrap items-center gap-x-2">
                    <b class="font-semibold">{kind.entry?.name ?? l.name}</b>
                    <span class="text-muted text-xs">from the Catalog</span>
                    {l.allow && <span class="border-line-strong rounded-md border px-1.5 text-xs">Allowlist</span>}
                  </div>
                  <p class="text-muted">{kind.entry?.description}</p>
                </div>
                <Grid>
                  {views}
                  <div>{enabled}</div>
                  {foot}
                </Grid>
              </>
            ) : (
              <>
                {kind.kind === 'orphaned' && <p class="text-warn mb-2">No longer in the Catalog. It is used as a list added by URL.</p>}
                <Grid>
                  <Field label="Name"><Text value={l.name} onChange={(name) => set({ name })} /></Field>
                  <Field label="URL (https or file)"><Text value={l.url} onChange={(url) => set({ url })} /></Field>
                  <Field label="Format"><Select value={l.format} options={['auto', 'adblock', 'hosts', 'domains']} onChange={(format) => set({ format })} /></Field>
                  {views}
                  <div>
                    {enabled}
                    <Check label="Allowlist" value={l.allow} onChange={(allow) => set({ allow })} />
                  </div>
                  {foot}
                </Grid>
              </>
            )}
          </div>
        )
      })}
      <SaveBar ed={ed} />
      </fieldset>
      {adding && <CatalogDialog ed={ed} catalog={catalog.data} error={catalog.error} onClose={() => setAdding(false)} />}
    </>
  )
}
