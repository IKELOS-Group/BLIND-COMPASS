import type { FunctionComponent } from 'preact'
import { render } from 'preact'
import { useCallback, useEffect, useRef, useState } from 'preact/hooks'
import { auth, call, type NodeSelection, type OnboardingStatus } from './api'
import './index.css'
import { hrefFor, parseAuthTab, parseHash, titleFor, type AuthTab, type PageID, type ParsedRoute } from './logic/nav'
import { applyTheme, loadTheme } from './logic/theme'
import { shouldAutoResume } from './logic/wizard'
import type { PairStatus } from './logic/pair'
import { PairContext } from './pair'
import { SessionContext } from './session'
import { Rail, SignIn, Strip, Warnings, type SessionInfo } from './shell'
import { dirtyDrafts, Loading, useFeed } from './ui'
import { Blocking } from './views/blocking'
import { Overview } from './views/overview'
import { Queries } from './views/queries'
import { Search } from './views/search'
import { System } from './views/system'
import { Wizard } from './views/wizard'
import { Zones } from './views/zones'
import { Actions } from './vpn/actions'
import { VPN } from './vpn/page'

const views: Record<PageID, FunctionComponent<{ sub?: string; authTab?: AuthTab }>> = {
  overview: Overview,
  queries: Queries,
  search: Search,
  blocking: Blocking,
  'local-dns': Zones,
  routes: VPN,
  system: System,
  setup: Wizard,
}

function readRoute(): ParsedRoute {
  const parsed = parseHash(location.hash)
  if (parsed.redirected) history.replaceState(null, '', parsed.canonical)
  return parsed
}

const readNode = (): NodeSelection => new URLSearchParams(location.search).get('node') === 'peer' ? 'peer' : 'this'

function writeNode(node: NodeSelection) {
  const url = new URL(location.href)
  url.searchParams.set('node', node)
  history.replaceState(null, '', url)
}

const nodeDrafts = ['listeners', 'tls', 'telemetry']
const maySwitchNode = () => !nodeDrafts.some((name) => dirtyDrafts.has(name)) || confirm('Switch Nodes and discard unsaved Node settings?')

function Shell({ session, onSignOut }: { session: SessionInfo; onSignOut: () => void }) {
  const user = session.username ?? ''
  const [current, setCurrent] = useState(readRoute)
  const [initialHash] = useState(() => location.hash)
  const onboarding = useFeed<OnboardingStatus>('/onboarding', 10000)
  const resumed = useRef(false)
  useEffect(() => {
    if (resumed.current || !onboarding.data) return
    resumed.current = true
    // Only if the operator has not moved on while the status was loading.
    if (location.hash === initialHash && shouldAutoResume(initialHash, onboarding.data.active)) location.hash = hrefFor('setup')
  }, [onboarding.data])
  const [requestedNode, setRequestedNode] = useState(readNode)
  const selection = useRef(requestedNode)
  const { data: pair, error: pairError } = useFeed<PairStatus>('/pair', 5000)
  const node = pair && pair.mode !== 'standalone' ? requestedNode : 'this'
  const waitingForPair = requestedNode === 'peer' && !pair
  const selectNode = (next: NodeSelection) => {
    if (next === selection.current) return true
    if (!maySwitchNode()) return false
    writeNode(next)
    selection.current = next
    setRequestedNode(next)
    return true
  }
  useEffect(() => {
    let last = readRoute()
    const change = () => {
      const next = parseHash(location.hash)
      const nextNode = readNode()
      const leaving = next.page !== last.page
      // Leaving a top-level page drops its draft; sub-routes within a page keep the draft mounted.
      if (leaving && dirtyDrafts.size && !confirm('Leave this page and discard unsaved changes?')) {
        if (nextNode !== selection.current) writeNode(selection.current)
        location.hash = last.canonical
        return
      }
      if (nextNode !== selection.current) {
        if (leaving || maySwitchNode()) {
          selection.current = nextNode
          setRequestedNode(nextNode)
        } else writeNode(selection.current)
      }
      if (next.redirected) history.replaceState(null, '', next.canonical)
      if (next.canonical !== last.canonical) {
        last = next
        setCurrent(next)
      }
    }
    addEventListener('hashchange', change)
    addEventListener('popstate', change)
    return () => {
      removeEventListener('hashchange', change)
      removeEventListener('popstate', change)
    }
  }, [])

  const titles = titleFor(current.page, current.sub)
  useEffect(() => void (document.title = `${titles.fullTitle} · IKELOS Blind Compass`), [titles.fullTitle])
  const View = views[current.page]
  const authTab = parseAuthTab(current.canonical)
  const heading = titles.subTitle ? `${titles.pageTitle}: ${titles.subTitle}` : titles.pageTitle
  // These own their full-bleed or wide-card padding; the others are a centred max-w-7xl column of cards.
  const bleed = current.page === 'overview' || current.page === 'local-dns' || current.page === 'routes'
  return (
    <SessionContext.Provider value={session}>
    <PairContext.Provider value={{ pair, node, selectNode }}>
    <div class="rail:h-dvh side:flex-row rail:overflow-hidden flex min-h-dvh flex-col">
      <a href="#content" class="btn sr-only focus:not-sr-only focus:absolute focus:z-20" onClick={(e) => (e.preventDefault(), document.getElementById('content')?.focus())}>
        Skip to content
      </a>
      <Rail current={current.page} sub={current.sub} user={user} onSignOut={onSignOut} />
      <div class="flex min-h-0 min-w-0 flex-1 flex-col">
        <Strip actions={current.page === 'routes' && !waitingForPair ? <Actions key={node} /> : undefined} />
        <Warnings current={current.page} />
        <main id="content" tabIndex={-1} class={`rail:overflow-auto relative min-h-0 min-w-0 flex-1 outline-none ${bleed ? '' : 'rail:p-4 p-3'}`}>
          {waitingForPair ? <Loading error={pairError} /> : bleed ? (
            <>
              <h1 class="sr-only">{heading}</h1>
              <View sub={current.sub} authTab={authTab} />
            </>
          ) : (
            <div class="mx-auto max-w-7xl">
              <h1 class="mb-3">{heading}</h1>
              <View sub={current.sub} authTab={authTab} />
            </div>
          )}
        </main>
      </div>
    </div>
    </PairContext.Provider>
    </SessionContext.Provider>
  )
}

function App() {
  const [session, setSession] = useState<SessionInfo>()
  const [error, setError] = useState('')
  const accept = useCallback((s: SessionInfo) => {
    auth.csrf = s.csrf ?? ''
    setSession(s)
  }, [])
  const check = useCallback(() => {
    setError('')
    call<SessionInfo>('GET', '/auth/session').then(accept, (e) => setError(e.message))
  }, [accept])
  useEffect(() => {
    auth.onExpired = () => {
      dirtyDrafts.clear()
      check()
    }
    check()
  }, [check])
  if (!session)
    return (
      <main class="p-4">
        <Loading error={error} />
        {error && (
          <button class="btn" onClick={check}>
            Retry
          </button>
        )}
      </main>
    )
  if (!session.authenticated) return <SignIn session={session} onDone={accept} />
  return (
    <Shell
      session={session}
      onSignOut={() => {
        if (dirtyDrafts.size && !confirm('Sign out and discard unsaved changes?')) return
        dirtyDrafts.clear()
        void call('POST', '/auth/logout').finally(check)
      }}
    />
  )
}

// Before the first paint of the app; the CSP allows no inline script in index.html.
applyTheme(loadTheme())
render(<App />, document.getElementById('app')!)
