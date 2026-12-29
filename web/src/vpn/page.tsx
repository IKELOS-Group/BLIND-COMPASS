import { useEffect, useRef, useState } from 'preact/hooks'
import { call, describe } from '../api'
import { diagnose, newMullvad, type Fix } from '../logic/diagnose'
import { effectiveRouteFilter, filterRoutes, liveRoutes, routeKey, routeState, sortRoutes, usableRoutes, type RouteFilter } from '../logic/routes'
import type { DaemonStatus, EgressStatus, Location, Preview, Route, RouteReport, Server, Settings } from '../logic/types'
import { usePair } from '../pair'
import { NodeSwitcher, PeerUnavailable, SharedReadOnly } from '../pair-status'
import { Loading, Tabs, useAction, useFeed, useNodeFeed, useNow } from '../ui'
import { Chain } from './chain'
import { fetchPreview, previewBody, useVpnDraft } from './draft'
import { Events, type Event } from './events'
import { Paths, Routes, type History } from './paths'
import { ImportDialog } from './profiles'
import { SaveBar } from './savebar'
import { Servers, type TestResult, type Tests } from './servers'
import { SettingsForm } from './settings'

type Tab = 'servers' | 'paths' | 'settings' | 'events'
const advancedFields = ['port', 'hops']

/** The preview of some settings, fetched when they or `again` change, and retried until it answers. */
function usePreview(settings: Settings | undefined, again: unknown, delay: number) {
  const { node, peerUnavailable } = usePair()
  const [preview, setPreview] = useState<{ key: string; value: Preview }>()
  const [attempt, setAttempt] = useState(0)
  const key = settings ? node + JSON.stringify(previewBody(settings.vpn)) : ''
  useEffect(() => {
    if (!settings || peerUnavailable) return
    let stale = false
    let t = setTimeout(() => {
      fetchPreview(settings.vpn, node).then(
        (value) => !stale && setPreview({ key, value }),
        () => !stale && (t = setTimeout(() => setAttempt((n) => n + 1), 3000)),
      )
    }, delay)
    return () => ((stale = true), clearTimeout(t))
  }, [key, again, attempt, peerUnavailable])
  return !peerUnavailable && preview?.key === key ? preview.value : undefined
}

export function VPN() {
  const { node, paired, peerUnavailable, sharedReadOnly } = usePair()
  const d = useVpnDraft()
  const status = useNodeFeed<DaemonStatus>('/status', 5000)
  const egress = useNodeFeed<EgressStatus>('/egress', 3000)
  const upstream = useNodeFeed<{ routes: Route[]; stranded?: Record<string, RouteReport>; backup_disjoint?: Record<string, boolean> }>('/upstream', 5000)
  const servers = useNodeFeed<Server[]>('/servers', 4000)
  const events = useNodeFeed<Event[]>('/events?limit=100', 4000)
  const history = useNodeFeed<History[]>('/upstream/history', 10000)
  const locations = useNodeFeed<Location[]>('/mullvad/locations', 60000)
  const localLocations = useFeed<Location[]>('/mullvad/locations', 60000, 'this', peerUnavailable)
  const now = useNow()
  const savedPreview = usePreview(d.saved, `${d.revision} ${servers.data?.length}`, 0)
  const draftPreview = usePreview(d.dirty && !sharedReadOnly ? d.draft : undefined, d.dirty, 300)

  const [tab, setTab] = useState<Tab>('paths')
  const [selected, setSelected] = useState('')
  const [chosen, setRouteFilter] = useState<RouteFilter>('active')
  const [tests, setTests] = useState<Record<typeof node, Tests>>({ this: {}, peer: {} })
  const [advanced, setAdvanced] = useState(false)
  const [importing, setImporting] = useState(false)
  const retest = useAction()
  const focus = useRef('')

  // Move to a field once it is on screen.
  useEffect(() => {
    if (!focus.current) return
    const box = document.getElementById('f-' + focus.current)
    const target = box?.matches('input') ? box : box?.querySelector<HTMLElement>('input[type="search"]') ?? box?.querySelector<HTMLElement>('input, select, button')
    target?.scrollIntoView({ block: 'center' })
    target?.focus()
    focus.current = ''
  })

  const switcher = paired && <div class="px-4 pt-3"><NodeSwitcher /><PeerUnavailable /><SharedReadOnly /></div>
  const ready = !!(egress.data && status.data && servers.data && locations.data)
  if (!d.saved || !d.draft || (!ready && !peerUnavailable))
    return (
      <>
        {switcher}
        <div class="p-4">
        <Loading error={d.loadError || egress.error || status.error || servers.error || locations.error} />
        </div>
      </>
    )

  const routes = liveRoutes(upstream.data?.routes, egress.data?.tunnels)
  const keyStates = routes.filter((r) => routeState(r).keyStatus)
  const pathRoutes = routes.filter((r) => !routeState(r).keyStatus)
  const activeRoutes = sortRoutes(usableRoutes(pathRoutes))
  const effectiveFilter = effectiveRouteFilter(chosen, activeRoutes.length, pathRoutes.length - activeRoutes.length)
  const visibleRoutes = sortRoutes(filterRoutes(pathRoutes, effectiveFilter))
  const isVisible = (key: string) => visibleRoutes.some((r) => routeKey(r) === key)
  const firstActiveKey = activeRoutes[0] ? routeKey(activeRoutes[0]) : ''
  const shownTableRoute = isVisible(selected) ? selected : isVisible(firstActiveKey) ? firstActiveKey : visibleRoutes[0] ? routeKey(visibleRoutes[0]) : ''
  const shownPathRoute = activeRoutes.some((r) => routeKey(r) === shownTableRoute) ? shownTableRoute : ''
  const diagnosis = ready ? diagnose({
    settings: d.saved, status: status.data!, egress: egress.data!, servers: servers.data!, preview: savedPreview,
    locations: locations.data!, routes, stranded: upstream.data?.stranded, now,
  }) : undefined
  const count = d.dirty ? draftPreview : savedPreview
  const savedCount = savedPreview
  const places = locations.data ?? localLocations.data ?? []

  // The empty panes must not promise routes the chain says will not come.
  const tested = diagnosis?.steps.find((s) => s.id === 'routes')?.state
  const noRoutes =
    peerUnavailable ? 'Peer Route details are unavailable.'
    : tested === 'bad' ? 'No usable route. The reason is above.'
    : tested === 'busy' ? 'Routes are being tested.'
    : tested === 'ok' ? 'No routes are listed.'
    : 'No routes yet. They are tested once a tunnel is up.'

  const test = async (name: string) => {
    if (peerUnavailable) return
    const record = (result: Tests[string]) => setTests((t) => ({ ...t, [node]: { ...t[node], [name]: result } }))
    record('running')
    setTab('servers')
    try {
      record(await call<TestResult>('POST', '/servers/test', { body: { name }, node }))
    } catch (e) {
      record({ error: describe(e) })
    }
    void servers.reload()
    void events.reload()
  }

  const goto = (field: string) => {
    if (field.startsWith('mullvad') && !d.draft!.vpn.mullvad) d.set({ ...d.draft!, vpn: { ...d.draft!.vpn, mullvad: newMullvad() } })
    if (advancedFields.includes(field)) setAdvanced(true)
    focus.current = field
    setTab('settings')
  }

  const fix = (f: Fix) => {
    if (peerUnavailable || (sharedReadOnly && (f.kind === 'draft' || f.kind === 'goto' || f.kind === 'import'))) return
    if (f.kind === 'draft') {
      d.set(f.apply(d.draft!))
      setTab('settings')
    } else if (f.kind === 'goto') goto(f.field)
    else if (f.kind === 'import') setImporting(true)
    else if (f.kind === 'test') void test(f.server)
    else void retest.run(async () => (await call('POST', '/upstream/rebenchmark', { node }), dispatchEvent(new CustomEvent('config-changed'))))
  }

  return (
    <div class="console" data-tab={tab}>
      <div class="area-chain">
        {switcher}
        <div inert={d.busy}>
        {diagnosis && <Chain d={diagnosis} onFix={fix} busy={retest.busy} sharedReadOnly={sharedReadOnly} />}
        {savedCount?.mullvad_total !== undefined && !(savedCount.mullvad_no_match && diagnosis?.problem?.step === 'servers') && (
          <p class="text-muted px-4 py-1 text-xs">
            {savedCount.mullvad_no_match ?? `The selected Node uses ${savedCount.servers - savedCount.profiles} of the ${savedCount.mullvad_total} matching Mullvad servers. The other Node uses the rest.`}
          </p>
        )}
        {retest.error && <p role="alert" class="text-bad px-4 py-1">{retest.error}</p>}
        </div>
      </div>
      <Tabs
        label="Panes"
        class="area-tabs"
        current={tab}
        onSelect={setTab}
        tabs={[['servers', 'Servers'], ['paths', 'Paths'], ['settings', d.dirty ? 'Settings •' : 'Settings'], ['events', 'Events']]}
      />
      {peerUnavailable ? <section class="pane area-servers p-3 text-muted">Peer Server details are unavailable.</section>
        : <Servers key={node} servers={servers.data!} tests={tests[node]} onTest={(n) => void test(n)} error={servers.error} />}
      <section class="pane area-paths" aria-label="Paths and routes">
        <Paths routes={activeRoutes} empty={noRoutes} selected={shownPathRoute} onSelect={setSelected} />
        <Routes
          routes={pathRoutes} keyStates={keyStates} visible={visibleRoutes} activeCount={activeRoutes.length}
          chosen={chosen} effectiveFilter={effectiveFilter} onFilter={setRouteFilter}
          empty={noRoutes} history={history.data ?? []} selected={shownTableRoute} onSelect={setSelected}
          tunnels={new Set(routes.map((r) => r.tunnel_id)).size} error={upstream.error}
          backupDisjoint={upstream.data?.backup_disjoint} stranded={upstream.data?.stranded}
        />
      </section>
      <section class="pane area-settings" aria-label="Settings">
        <header class="pane-head">
          <h2>{paired ? 'Shared settings' : 'Settings'}</h2>
        </header>
        {/* Edits made while a save is under way would be lost by the reload after it. */}
        <div class="settings-scroll" inert={d.busy}>
          <fieldset disabled={sharedReadOnly} class="min-w-0">
          <SettingsForm
            draft={d.draft}
            saved={d.saved}
            locations={places}
            advanced={advanced}
            onAdvanced={setAdvanced}
            onChange={d.set}
            onImport={() => setImporting(true)}
          />
          </fieldset>
        </div>
        <div class="area-save">
          <SaveBar d={d} locations={places} preview={count} peer={node === 'peer'} peerUnavailable={peerUnavailable} />
        </div>
      </section>
      <Events events={events.data ?? []} error={peerUnavailable ? 'Peer Events are unavailable.' : events.error} />
      {importing && <ImportDialog dirty={d.dirty} onClose={() => setImporting(false)} />}
    </div>
  )
}
