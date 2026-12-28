import { useEffect, useRef, useState } from 'preact/hooks'
import type { View } from '../../api'
import { renameViewReferences, viewReferenceCounts } from '../../logic/localdns'
import { Check, Field, ListInput, Loading, replaced, Select, State, Text } from '../../ui'
import type { DnsDraft } from '../dnsdraft'
import { PillPicker, ScopePills, pillClass } from './pills'

function ViewName({ name, invalid, onRename }: { name: string; invalid: boolean; onRename: (name: string) => void }) {
  const [text, setText] = useState(name)
  useEffect(() => setText(name), [name])
  return (
    <Field label="View name">
      <Text
        value={text}
        onChange={setText}
        onBlur={() => { if (text !== name) onRename(text) }}
        onKeyDown={(e) => { if (e.key === 'Enter') e.currentTarget.blur() }}
        aria-invalid={invalid}
        class="font-mono"
      />
    </Field>
  )
}

export function ViewsPane({ d }: { d: DnsDraft }) {
  const [openView, setOpenView] = useState(-1)
  const list = useRef<HTMLUListElement>(null)
  const loaded = !!d.draft
  const views = d.draft?.views ?? []
  const zones = d.draft?.zones ?? []
  const options = d.listeners.map((l) => l.name).filter(Boolean)
  const referenceCounts = viewReferenceCounts(zones)
  const viewErrors = (i: number) => d.fields.filter((f) => f.path.startsWith(`views[${i}]`))

  useEffect(() => {
    const first = views.findIndex((_, i) => viewErrors(i).length > 0)
    if (first !== -1) setOpenView((open) => viewErrors(open).length > 0 ? open : first)
  }, [d.fields])
  useEffect(() => {
    if (openView >= views.length) setOpenView(-1)
  }, [openView, views.length])

  const addView = () => {
    let n = views.length + 1
    while (views.some((v) => v.name === `view-${n}`)) n++
    const view: View = { name: `view-${n}`, listeners: [], client_cidrs: [], action: 'allow', no_blocking: false, no_upstream: false }
    d.set({ views: [...views, view] })
    setOpenView(views.length)
  }

  const move = (i: number, by: -1 | 1) => {
    const to = i + by
    const next = [...views]
    next[i] = views[to]
    next[to] = views[i]
    d.set({ views: next })
    setOpenView((open) => open === i ? to : open === to ? i : open)
    requestAnimationFrame(() => {
      const row = list.current?.children.item(to)
      const arrow = row?.querySelector<HTMLButtonElement>(`[data-move="${by}"]:enabled`)
        ?? row?.querySelector<HTMLButtonElement>('[data-move]:enabled')
      arrow?.focus()
    })
  }

  const remove = (i: number, refs: number) => {
    const name = views[i].name
    const warning = refs ? ` ${refs} zone/record reference${refs === 1 ? '' : 's'} in Local DNS still name "${name}".` : ''
    if (!confirm(`Remove view "${name}"?${warning}`)) return
    d.set({ views: replaced(views, i) })
    setOpenView((open) => open === i ? -1 : open > i ? open - 1 : open)
  }

  return (
    <section class="card @container" aria-label="Client views">
      <header class="pane-head justify-between py-3">
        <div class="min-w-0">
          <h2>Client views</h2>
          <p class="text-muted text-xs">First matching view handles the query; unmatched clients are refused</p>
        </div>
        <button type="button" class="btn btn-sm" disabled={!loaded || d.sharedReadOnly} onClick={addView}>+ View</button>
      </header>
      {!loaded && <div class="p-4"><Loading error={d.loadError} /></div>}
      <ul ref={list} aria-label="View priority">
        {views.map((v, i) => {
          const open = i === openView
          const refs = referenceCounts.get(v.name) ?? 0
          const errors = viewErrors(i)
          const set = (part: Partial<View>) => d.set({ views: replaced(views, i, { ...v, ...part }) })
          const rename = (name: string) => {
            const nextViews = replaced(views, i, { ...v, name })
            if (refs > 0) d.set({ views: nextViews, zones: renameViewReferences(zones, v.name, name) })
            else d.set({ views: nextViews })
          }
          const messages = errors.length > 0 && (
            <ul class="space-y-1 text-xs text-bad [overflow-wrap:anywhere]">
              {errors.map((f, j) => <li key={j}>{f.message}</li>)}
            </ul>
          )
          return (
            <li key={i} class={`border-l-2 border-b border-line last:border-b-0 ${errors.length ? 'border-l-bad' : open ? 'border-l-accent' : 'border-l-transparent'}`}>
              <div class={`flex flex-wrap items-center gap-x-2 pr-3.5 ${open ? 'bg-elevated/45' : 'hover:bg-elevated/60'}`}>
                <button
                  type="button"
                  class="flex min-h-11 min-w-0 flex-1 flex-wrap items-center gap-x-3 gap-y-1 px-3.5 py-2 text-left -outline-offset-2"
                  aria-expanded={open}
                  onClick={() => setOpenView(open ? -1 : i)}
                >
                  <span class={`${pillClass} border-line bg-elevated font-mono text-muted`}>#{i + 1}</span>
                  <span class="font-mono font-medium [overflow-wrap:anywhere]">{v.name || '(unnamed)'}</span>
                  <ScopePills value={v.client_cidrs} empty="any CIDR" />
                  <ScopePills value={v.listeners} options={options} empty="any listener" />
                  <State tone={v.action === 'allow' ? 'ok' : 'bad'}>{v.action}</State>
                  {v.no_blocking && <span class={`${pillClass} border-warn/30 bg-warn/10 text-warn`}>No blocking</span>}
                  {v.no_upstream && <span class={`${pillClass} border-line bg-elevated text-muted`}>Local data only</span>}
                  {refs > 0 && <span class="text-muted text-xs">{refs} ref{refs === 1 ? '' : 's'}</span>}
                </button>
                <div class="ml-auto flex shrink-0 items-center gap-0.5">
                  <button type="button" class="btn btn-quiet px-2!" aria-label={`Move ${v.name} up`} data-move={-1} disabled={d.sharedReadOnly || i === 0} onClick={() => move(i, -1)}>↑</button>
                  <button type="button" class="btn btn-quiet px-2!" aria-label={`Move ${v.name} down`} data-move={1} disabled={d.sharedReadOnly || i === views.length - 1} onClick={() => move(i, 1)}>↓</button>
                  {!open && (
                    <button type="button" class="btn btn-quiet px-2!" disabled={d.sharedReadOnly} aria-label={`Remove view ${v.name}`} onClick={() => remove(i, refs)}>Remove</button>
                  )}
                </div>
              </div>
              {open ? (
                <div class="bg-elevated/45 p-3.5">
                  <fieldset class="min-w-0 space-y-3" disabled={d.sharedReadOnly}>
                  <div class="grid gap-3 @[26rem]:grid-cols-[minmax(0,1fr)_minmax(7rem,.5fr)]">
                    <ViewName name={v.name} invalid={errors.some((f) => f.path === `views[${i}].name`)} onRename={rename} />
                    <Field label="Action">
                      <Select value={v.action} options={['allow', 'refuse', 'drop']} onChange={(action) => set({ action })} />
                    </Field>
                  </div>
                  <p class="text-muted text-xs">Blocking lists and rules may also reference this view by name.</p>
                  <div class="[&_input]:font-mono">
                    <Field label="Client CIDRs">
                      <ListInput value={v.client_cidrs} onChange={(client_cidrs) => set({ client_cidrs })} placeholder="any (e.g. 10.110.20.0/24, 100.64.0.0/10)" />
                    </Field>
                  </div>
                  <PillPicker label="Listeners" all="All listeners" value={v.listeners} options={options} onChange={(listeners) => set({ listeners })} />
                  <div class="flex flex-wrap gap-x-6 gap-y-1">
                    <Check label="Skip blocking (blocklists & custom rules)" value={v.no_blocking} onChange={(no_blocking) => set({ no_blocking })} />
                    <Check label="Local zones only (never query upstream)" value={v.no_upstream} onChange={(no_upstream) => set({ no_upstream })} />
                  </div>
                  {messages}
                  </fieldset>
                  <div class="mt-3 flex flex-wrap justify-end gap-2">
                    <button type="button" class="btn" disabled={d.sharedReadOnly} onClick={() => remove(i, refs)}>Remove view</button>
                    <button type="button" class="btn" onClick={() => {
                      setOpenView(-1)
                      list.current?.children.item(i)?.querySelector('button')?.focus()
                    }}>Done</button>
                  </div>
                </div>
              ) : errors.length > 0 && <div class="px-3.5 pb-2">{messages}</div>}
            </li>
          )
        })}
        <li class="flex flex-wrap items-center justify-between gap-2 border-t border-line bg-bg/45 px-3.5 py-2.5 text-xs text-muted">
          <span>Fallback · Unmatched clients (any CIDR, any listener)</span>
          <State tone="bad">refuse</State>
        </li>
      </ul>
    </section>
  )
}
