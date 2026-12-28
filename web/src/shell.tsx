import { Fragment, type ComponentChildren, type JSX } from 'preact'
import { useEffect, useLayoutEffect, useRef, useState } from 'preact/hooks'
import { call, describe, type BackupRestoreResult, type OnboardingStatus } from './api'
import { Command } from './copy'
import { resumeText } from './logic/wizard'
import { ThemeToggle } from './theme-toggle'
import { Block, ChevronDown, ChevronRight, Close, Compass, Exit, Gauge, Gear, House, Lines, Menu, PanelLeftClose, PanelLeftOpen, Route, Search } from './icons'
import { getNavItem, hrefFor, isPageDirty, isSubDirty, navTree, titleFor, type NavItem, type PageID } from './logic/nav'
import { roleName } from './logic/pair'
import { authErrorMessage, signInForm, stripAuthError, type SessionInfo } from './logic/auth'
import { liveRoutes, usableRoutes } from './logic/routes'
import type { DaemonStatus, EgressStatus, Route as RouteInfo } from './logic/types'
import { usePair } from './pair'
import { PeerAge, SummaryEgress } from './pair-status'
import { clock, ErrorNote, Field, State, Text, useAction, useDirty, useFeed, useNow } from './ui'

export type { PageID } from './logic/nav'

const pageIcons = {
  overview: Gauge,
  queries: Lines,
  search: Search,
  blocking: Block,
  'local-dns': House,
  routes: Route,
  system: Gear,
  setup: Compass,
}
export const pages = navTree.map((item) => ({ ...item, Icon: pageIcons[item.id] }))

const setupTokenCommand = 'docker compose exec blind-compass blind-compassctl setup-token'

const inactiveRow = 'text-muted hover:text-fg hover:bg-surface'
const activeRow = 'bg-surface text-accent font-medium ring-1 ring-inset ring-accent/30'
const iconButton = `flex shrink-0 items-center justify-center rounded-md ${inactiveRow}`
const sidebarKey = 'bc.sidebar.collapsed'

interface NavState {
  current: PageID
  sub?: string
  dirty: ReadonlySet<string>
}

function DirtyDot({ descriptionId }: { descriptionId?: string }) {
  return (
    <>
      <span aria-hidden="true" class={`bg-warn inline-block h-1.5 w-1.5 shrink-0 rounded-full ${descriptionId ? 'absolute top-2 right-2' : ''}`} />
      <span id={descriptionId} class="sr-only"> (unsaved changes)</span>
    </>
  )
}

function ChildLinks({ item, current, sub, dirty, touch, onLinkClick }: NavState & {
  item: NavItem; touch?: boolean; onLinkClick?: JSX.MouseEventHandler<HTMLAnchorElement>
}) {
  return item.children?.map((child) => {
    const active = current === item.id && sub === child.id
    return (
      <Fragment key={child.id}>
        {child.group && <div class="text-muted px-2.5 pt-2 pb-0.5 text-[11px] font-semibold tracking-wider uppercase">{child.group}</div>}
        <a
          href={hrefFor(item.id, child.id)}
          aria-current={active ? 'page' : undefined}
          class={`flex items-center justify-between gap-2 rounded-md px-2.5 text-[13px] no-underline ${touch ? 'min-h-11' : 'min-h-9'} ${active ? 'bg-elevated text-accent font-medium' : inactiveRow}`}
          onClick={onLinkClick}
        >
          {child.title}
          {isSubDirty(dirty, item.id, child.id) && <DirtyDot />}
        </a>
      </Fragment>
    )
  })
}

function TreeNav({ current, sub, dirty, openGroups, toggleGroup, touch, onLinkClick }: NavState & {
  openGroups: Record<string, boolean>; toggleGroup: (id: PageID) => void; touch?: boolean; onLinkClick?: JSX.MouseEventHandler<HTMLAnchorElement>
}) {
  return (
    <nav aria-label="Main" class="min-h-0 flex-1 space-y-0.5 overflow-y-auto px-2 py-2">
      {pages.map((item) => {
        const active = current === item.id
        const isOpen = !!openGroups[item.id]
        const row = `flex items-center gap-2.5 rounded-md px-2.5 text-[13.5px] no-underline ${touch ? 'min-h-11' : 'min-h-10'} ${active ? activeRow : inactiveRow}`
        const label = <><item.Icon /><span class="flex-1">{item.title}</span></>
        if (!item.children?.length) {
          return (
            <a key={item.id} href={hrefFor(item.id)} aria-current={active ? 'page' : undefined} class={row} onClick={onLinkClick}>
              {label}
              {isPageDirty(dirty, item.id) && <DirtyDot />}
            </a>
          )
        }
        const parentTone = active ? (isOpen ? 'text-fg font-medium hover:bg-surface' : activeRow) : inactiveRow
        return (
          <div key={item.id}>
            <button type="button" class={`flex items-center gap-2.5 rounded-md px-2.5 text-[13.5px] no-underline ${touch ? 'min-h-11' : 'min-h-10'} ${parentTone} w-full text-left`} aria-expanded={isOpen} onClick={() => toggleGroup(item.id)}>
              {label}
              {!isOpen && isPageDirty(dirty, item.id) && <DirtyDot />}
              {isOpen ? <ChevronDown /> : <ChevronRight />}
            </button>
            {isOpen && (
              <div class="border-line ml-4 space-y-0.5 border-l pt-0.5 pb-1 pl-2.5">
                <ChildLinks item={item} current={current} sub={sub} dirty={dirty} touch={touch} onLinkClick={onLinkClick} />
              </div>
            )}
          </div>
        )
      })}
    </nav>
  )
}

function IconRail({ current, sub, dirty }: NavState) {
  const [flyout, setFlyout] = useState<{ id: PageID; trigger: HTMLButtonElement; clicked: boolean }>()
  const panelRef = useRef<HTMLDivElement>(null)
  const leave = useRef<ReturnType<typeof setTimeout>>()
  const trigger = flyout?.trigger

  useLayoutEffect(() => {
    const panel = panelRef.current
    const wrapper = trigger?.parentElement
    if (!panel || !trigger || !wrapper) return
    const nav = wrapper.parentElement
    const position = () => {
      const rect = wrapper.getBoundingClientRect()
      const bounds = nav?.getBoundingClientRect()
      if (!rect.width || (bounds && (rect.bottom <= bounds.top || rect.top >= bounds.bottom))) {
        setFlyout(undefined)
        return
      }
      panel.style.left = `${rect.right}px`
      panel.style.top = `${Math.max(8, Math.min(rect.top, window.innerHeight - panel.offsetHeight - 12))}px`
    }
    const outside = (e: MouseEvent) => {
      if (!wrapper.contains(e.target as Node)) setFlyout(undefined)
    }
    const escape = (e: KeyboardEvent) => {
      if (e.key !== 'Escape' || e.defaultPrevented) return
      e.preventDefault()
      if (panel.contains(document.activeElement)) trigger.focus()
      setFlyout(undefined)
    }
    position()
    window.addEventListener('resize', position)
    nav?.addEventListener('scroll', position)
    document.addEventListener('click', outside)
    document.addEventListener('keydown', escape)
    return () => {
      clearTimeout(leave.current)
      window.removeEventListener('resize', position)
      nav?.removeEventListener('scroll', position)
      document.removeEventListener('click', outside)
      document.removeEventListener('keydown', escape)
    }
  }, [trigger])

  const dismiss = (id: PageID) => setFlyout((open) => open?.id === id ? undefined : open)

  return (
    <nav aria-label="Main" class="min-h-0 flex-1 space-y-0.5 overflow-y-auto py-2">
      {pages.map((item) => {
        const active = current === item.id
        const expanded = flyout?.id === item.id
        const row = `relative mx-auto flex min-h-11 w-11 items-center justify-center rounded-md no-underline ${active ? activeRow : inactiveRow}`
        const descriptionId = isPageDirty(dirty, item.id) ? `rail-dirty-${item.id}` : undefined
        const label = <><item.Icon />{descriptionId && <DirtyDot descriptionId={descriptionId} />}</>
        if (!item.children?.length) {
          return (
            <a key={item.id} href={hrefFor(item.id)} aria-current={active ? 'page' : undefined} aria-label={item.title} aria-describedby={descriptionId} title={item.title} class={row}>
              {label}
            </a>
          )
        }
        return (
          <div
            key={item.id}
            onPointerEnter={() => { if (expanded) clearTimeout(leave.current) }}
            onPointerLeave={(e) => {
              if (e.pointerType !== 'mouse' || !expanded) return
              // Give diagonal pointer movement toward the flyout time to reach it.
              leave.current = setTimeout(() => dismiss(item.id), 150)
            }}
            onFocusOut={(e) => {
              if (!e.currentTarget.contains(e.relatedTarget as Node | null)) dismiss(item.id)
            }}
          >
            <button
              type="button"
              class={row}
              aria-expanded={expanded}
              aria-label={item.title}
              aria-describedby={descriptionId}
              onPointerEnter={(e) => {
                if (e.pointerType === 'mouse' && !expanded) setFlyout({ id: item.id, trigger: e.currentTarget, clicked: false })
              }}
              onClick={(e) => {
                if (expanded && flyout.clicked) dismiss(item.id)
                else setFlyout({ id: item.id, trigger: e.currentTarget, clicked: true })
              }}
            >
              {label}
            </button>
            {expanded && (
              <div ref={panelRef} class="bg-surface border-line-strong fixed z-30 max-h-[calc(100dvh-20px)] min-w-52 space-y-0.5 overflow-y-auto rounded-lg border p-1.5 shadow-xl">
                <div class="px-2.5 py-1.5 text-[13.5px] font-semibold">{item.title}</div>
                <ChildLinks item={item} current={current} sub={sub} dirty={dirty} onLinkClick={() => dismiss(item.id)} />
              </div>
            )}
          </div>
        )
      })}
    </nav>
  )
}

function Brand({ size }: { size?: number }) {
  return (
    <div class="text-accent flex min-w-0 items-center gap-2 whitespace-nowrap">
      <Compass size={size ?? 24} />
      <span class="flex flex-col leading-tight">
        <span class="text-muted text-[10px] font-semibold tracking-[0.25em]">IKELOS</span>
        <span class="font-semibold">Blind Compass</span>
      </span>
    </div>
  )
}

function SignOut({ user, onSignOut, collapsed }: { user: string; onSignOut: () => void; collapsed?: boolean }) {
  return (
    <div class={`border-line mt-auto flex flex-none items-center gap-1 border-t p-2 ${collapsed ? 'flex-col' : ''}`}>
      <ThemeToggle class={collapsed ? '' : 'order-last'} />
      <button
        type="button"
        class={`flex min-h-11 items-center gap-2.5 rounded-md ${inactiveRow} ${collapsed ? 'w-11 justify-center' : 'min-w-0 flex-1 px-2.5 text-left'}`}
        title={`Sign out (${user})`}
        aria-label={collapsed ? `Sign out ${user}` : undefined}
        onClick={onSignOut}
      >
        <Exit />
        {!collapsed && <span class="min-w-0">Sign out <span class="text-muted block truncate text-xs">{user}</span></span>}
      </button>
    </div>
  )
}

export function Rail({ current, sub, user, onSignOut }: { current: PageID; sub?: string; user: string; onSignOut: () => void }) {
  const dirty = useDirty()
  const [collapsed, setCollapsed] = useState(() => {
    try { return localStorage.getItem(sidebarKey) === 'true' } catch { return false }
  })
  const [openGroups, setOpenGroups] = useState<Record<string, boolean>>({ 'local-dns': true, [current]: true })
  useEffect(() => {
    if (getNavItem(current).children?.length) setOpenGroups((groups) => groups[current] ? groups : { ...groups, [current]: true })
  }, [current, sub])

  const [drawerOpen, setDrawerOpen] = useState(false)
  const dialogRef = useRef<HTMLDialogElement>(null)
  const closeDrawer = (focusContent = false) => {
    dialogRef.current?.close()
    setDrawerOpen(false)
    if (focusContent) document.getElementById('content')?.focus()
  }
  useLayoutEffect(() => {
    if (dialogRef.current?.open) closeDrawer(true)
  }, [current, sub])
  useLayoutEffect(() => {
    if (drawerOpen && !dialogRef.current?.open) dialogRef.current?.showModal()
  }, [drawerOpen])
  useEffect(() => {
    const desktop = window.matchMedia('(min-width: 1100px)')
    const onResize = () => { if (desktop.matches) closeDrawer() }
    desktop.addEventListener('change', onResize)
    return () => desktop.removeEventListener('change', onResize)
  }, [])

  const toggleSidebar = () => {
    setCollapsed(!collapsed)
    try { localStorage.setItem(sidebarKey, String(!collapsed)) } catch { /* Storage can be unavailable. */ }
  }
  const toggleGroup = (id: PageID) => setOpenGroups((groups) => ({ ...groups, [id]: !groups[id] }))
  const onDrawerLink: JSX.MouseEventHandler<HTMLAnchorElement> = (e) => {
    if (e.currentTarget.getAttribute('aria-current') === 'page' && !e.metaKey && !e.ctrlKey && !e.shiftKey && !e.altKey) {
      e.preventDefault()
      closeDrawer(true)
    }
  }
  const { pageTitle, subTitle } = titleFor(current, sub)
  const sidebarLabel = collapsed ? 'Expand sidebar' : 'Collapse sidebar'
  return (
    <>
      <aside class={`side:flex side:flex-none side:flex-col border-line bg-bg hidden border-r ${collapsed ? 'w-16' : 'w-56'}`}>
        <div class={`border-line flex min-h-14 flex-none items-center border-b ${collapsed ? 'flex-col justify-center gap-1 py-2' : 'justify-between gap-2 px-3'}`}>
          {collapsed
            ? <span class="text-accent" role="img" aria-label="IKELOS Blind Compass" title="IKELOS Blind Compass"><Compass size={24} /></span>
            : <Brand />}
          <button type="button" aria-label={sidebarLabel} title={sidebarLabel} class={`${iconButton} ${collapsed ? 'size-11' : 'size-8'}`} onClick={toggleSidebar}>
            {collapsed ? <PanelLeftOpen /> : <PanelLeftClose />}
          </button>
        </div>
        {collapsed ? <IconRail current={current} sub={sub} dirty={dirty} /> : <TreeNav current={current} sub={sub} dirty={dirty} openGroups={openGroups} toggleGroup={toggleGroup} />}
        <SignOut user={user} onSignOut={onSignOut} collapsed={collapsed} />
      </aside>
      <header class="side:hidden border-line bg-bg flex min-h-12 flex-none items-center justify-between gap-2 border-b px-3">
        <div class="flex min-w-0 items-center gap-2">
          <button type="button" class={`${iconButton} min-h-11 min-w-11`} aria-label="Open navigation menu" aria-expanded={drawerOpen} onClick={() => setDrawerOpen(true)}>
            <Menu />
          </button>
          <span class="text-accent shrink-0" title="IKELOS Blind Compass"><Compass /></span>
          <div class="min-w-0 leading-tight">
            <div class="text-muted truncate text-[10px] font-semibold tracking-wider"><span class="text-accent">IKELOS</span> Blind Compass</div>
            <div class="truncate font-medium" title={subTitle ? `${pageTitle} / ${subTitle}` : pageTitle}>
              {pageTitle}{subTitle && <span class="text-muted"> / {subTitle}</span>}
            </div>
          </div>
        </div>
        <div class="flex shrink-0 items-center gap-1">
          {dirty.size > 0 && <span class="bg-warn/10 text-warn shrink-0 rounded-full px-2 py-0.5 text-xs font-medium">Unsaved</span>}
          <ThemeToggle />
        </div>
      </header>
      <dialog
        ref={dialogRef}
        class="nav-drawer"
        aria-label="Navigation menu"
        onCancel={(e) => { e.preventDefault(); closeDrawer() }}
        onClick={(e) => { if (e.target === dialogRef.current) closeDrawer() }}
      >
        <header class="border-line flex h-14 flex-none items-center justify-between border-b px-3">
          <Brand />
          <button type="button" class={`${iconButton} min-h-11 min-w-11`} aria-label="Close navigation menu" onClick={() => closeDrawer()}><Close /></button>
        </header>
        <TreeNav current={current} sub={sub} dirty={dirty} openGroups={openGroups} toggleGroup={toggleGroup} touch onLinkClick={onDrawerLink} />
        <SignOut user={user} onSignOut={onSignOut} />
      </dialog>
    </>
  )
}

interface Cache { hits: number; stale_hits: number; misses: number }

export function egressWord(e: EgressStatus): { text: string; tone: string } {
  if (e.healthy) return e.tunnels.some((t) => t.state === 'active' && t.id !== 'direct') ? { text: 'UP', tone: 'text-ok' } : { text: 'DIRECT', tone: 'text-warn' }
  const trying = e.tunnels.some((t) => t.state === 'connecting' || t.state === 'verifying')
  return trying ? { text: 'CONNECTING', tone: 'text-warn' } : { text: 'DOWN', tone: 'text-bad' }
}

export function Strip({ actions }: { actions?: ComponentChildren }) {
  const { pair, paired } = usePair()
  const egress = useFeed<EgressStatus>('/egress', 3000)
  const upstream = useFeed<{ routes: RouteInfo[] }>('/upstream', 5000)
  const status = useFeed<DaemonStatus>('/status', 5000)
  const cache = useFeed<Cache>('/cache', 10000)
  const now = useNow()
  const e = egress.data
  const word = e ? egressWord(e) : { text: '…', tone: 'text-muted' }
  const active = e?.tunnels.filter((t) => t.state === 'active') ?? []
  const live = liveRoutes(upstream.data?.routes, e?.tunnels)
  const usable = usableRoutes(live).length
  const c = cache.data
  const asked = c ? c.hits + c.stale_hits + c.misses : 0
  const next = e ? Date.parse(e.next_rotation) - now : 0
  const metrics: [string, string, string?, string?][] = [
    ['Egress', word.text, word.tone],
    ['Exit', !active.length ? 'none' : active.length > 1 ? `${active.length} exits` : active[0].name, '', 'col-span-2'],
    ['Handshake', active.length ? `${Math.round(active[0].rtt_ms)} ms` : '–'],
    ['Routes', live.length || active.length ? `${usable}/${live.length}` : '–', active.length && upstream.data && !usable ? 'text-bad' : ''],
    ['Lookups/min', status.data ? String(Math.round(status.data.lookups_per_minute * 10) / 10) : '–'],
    ['Cache hits', asked ? `${Math.round(((c!.hits + c!.stale_hits) / asked) * 100)}%` : '–'],
    ['Next exit', e?.healthy && next > 0 ? clock(next) : '–'],
  ]
  if (paired && pair) {
    const peer = pair.peer
    return (
      <header class="border-line rail:flex flex-none flex-wrap border-b">
        <div class="rail:flex-1 min-w-0 px-3 py-1.5">
          <p class="[overflow-wrap:anywhere]"><b>{pair.self.node}</b> <span class="text-muted">· {roleName(pair.self.role)} · This Node</span></p>
          <dl class="flex flex-wrap gap-x-4 gap-y-1">
            {metrics.map(([label, value, tone]) => (
              <div key={label} class="min-w-0">
                <dt class="text-muted text-[12.5px]">{label}</dt>
                <dd class={`font-mono [overflow-wrap:anywhere] ${tone ?? ''}`}>
                  {label === 'Egress' && !e ? <SummaryEgress summary={pair.self.summary} />
                    : label === 'Lookups/min' && !status.data ? Math.round(pair.self.summary.lookups_per_minute * 10) / 10 : value}
                </dd>
              </div>
            ))}
          </dl>
        </div>
        <div class="border-line rail:border-t-0 rail:border-l min-w-0 border-t px-3 py-1.5">
          <p class="[overflow-wrap:anywhere]"><b>{peer?.node ?? 'Peer'}</b> <span class="text-muted">· {roleName(peer?.role ?? (pair.mode === 'primary' ? 'secondary' : 'primary'))}{peer && ' · Peer'}</span></p>
          <div class="flex flex-wrap items-center gap-x-3 gap-y-1">
            {!peer?.reachable && <State tone="bad">Unreachable</State>}
            {peer && <><SummaryEgress summary={peer.summary} /><span class="font-mono">{Math.round(peer.summary.lookups_per_minute * 10) / 10} lookups/min</span></>}
          </div>
          {peer && !peer.reachable && <p class="text-muted text-[12.5px]"><PeerAge peer={peer} /></p>}
          {!peer && <p class="text-muted text-[12.5px]">No status received yet.</p>}
        </div>
        <div class="border-line rail:border-t-0 flex flex-wrap items-center justify-end gap-2 border-t px-2 py-1.5 empty:hidden">{actions}</div>
      </header>
    )
  }
  return (
    <header class="border-line rail:flex rail:items-stretch flex-none border-b">
      <dl class="rail:flex rail:min-w-0 rail:flex-1 rail:flex-wrap grid grid-cols-4">
        {metrics.map(([k, v, tone, span]) => (
          <div class={`border-line rail:px-4 min-w-0 border-r px-3 py-1.5 whitespace-nowrap ${span ?? ''}`}>
            <dt class="text-muted text-[12.5px] leading-tight">{k}</dt>
            <dd class={`font-mono text-[15px] font-medium ${tone ?? ''}`}>{v}</dd>
          </div>
        ))}
      </dl>
      <div class="rail:border-t-0 border-line rail:px-3 flex items-center justify-end gap-2 border-t px-2 py-1.5 empty:hidden">
        {actions}
      </div>
    </header>
  )
}

export function Warnings({ current }: { current: PageID }) {
  const onboarding = useFeed<OnboardingStatus>('/onboarding', 10000)
  const dismiss = useAction()
  const o = onboarding.data
  const remaining = o?.remaining_steps?.length ?? 0
  const egress = useFeed<EgressStatus>('/egress', 3000)
  const status = useFeed<DaemonStatus>('/status', 5000)
  const s = status.data
  const bar = 'border-b px-4 py-1.5'
  return (
    <div class="flex-none">
      {egress.error && <div role="alert" class={`${bar} border-warn text-warn bg-warn/10`}>Status unavailable: {egress.error}</div>}
      {egress.data?.direct_egress_allowed && (
        <div role="alert" class={`${bar} border-warn text-warn bg-warn/10 font-semibold`}>
          ⚠ Direct egress is allowed. The daemon was started with --allow-direct-egress, so lookups can leave without a VPN.
        </div>
      )}
      {s?.config_error && (
        <div role="alert" class={`${bar} border-bad bg-bad/10`}>
          <b class="text-bad">Settings not applied:</b> {s.config_error}
        </div>
      )}
      {s?.persisting_queries && <div class={`${bar} border-warn text-warn bg-warn/10`}>⚠ Query logging to disk is on.</div>}
      {o?.active && current !== 'setup' && (
        <div class={`${bar} border-accent bg-accent/10 flex flex-wrap items-center gap-x-3 gap-y-1`}>
          <span>{resumeText(remaining)}</span>
          <a href={hrefFor('setup')}>Resume setup →</a>
          <button type="button" class="btn btn-quiet btn-sm touch" disabled={dismiss.busy} onClick={() => void dismiss.run(async () => onboarding.put(await call<OnboardingStatus>('PUT', '/onboarding', { body: { dismissed: true } })))}>
            Dismiss
          </button>
          {dismiss.error && <span role="alert" class="text-bad">{dismiss.error}</span>}
        </div>
      )}
    </div>
  )
}

export type { SessionInfo }

/** Runtime fields a first-run console adds to the session. */
type Session = SessionInfo & {
  home_lan?: boolean; console_url?: string; setup_token_command?: string; cert_self_signed?: boolean; onboarding_active?: boolean
}

function BeforeYouStart({ session }: { session: Session }) {
  return (
    <div class="border-line min-w-0 space-y-5 border-b pb-4 md:border-r md:border-b-0 md:pr-6 md:pb-0">
      {session.home_lan && session.cert_self_signed !== false && (
        <div>
          <h2 class="mb-1">Check the certificate first</h2>
          <p class="text-muted">
            Your browser will warn about the self-signed certificate. Compare its SHA-256 fingerprint with the one in the installer or the startup logs. <b class="text-warn">Stop if they differ.</b>
          </p>
        </div>
      )}
      <div>
        <h2 class="mb-1">Get the setup token</h2>
        <p class="text-muted mb-1.5">{session.home_lan
          ? 'Use the code from the installer. To see it again, run this in the project directory on your Docker host.'
          : 'Run this on the host with access to the daemon’s data directory.'}</p>
        <Command command={session.home_lan ? session.setup_token_command || setupTokenCommand : 'blind-compassctl setup-token'} />
      </div>
      <div>
        <h2 class="mb-1">Have your VPN details ready</h2>
        <p class="text-muted">The next step uses your Mullvad key and tunnel addresses or a WireGuard profile. By default, new external lookups need a working VPN.</p>
      </div>
    </div>
  )
}

function RestoreOnSetup({ onRestored }: { onRestored: (result: BackupRestoreResult) => Promise<void> }) {
  const [token, setToken] = useState('')
  const [file, setFile] = useState<{ name: string; text: string }>()
  const [password, setPassword] = useState('')
  const a = useAction()
  return (
    <details class="border-line border-t pt-2">
      <summary class="touch min-h-9 cursor-pointer font-semibold">Restore from a portable encrypted backup</summary>
      <form
        class="space-y-3 pt-2"
        onSubmit={(e) => {
          e.preventDefault()
          if (!file) return
          void a.run(async () => onRestored(await call<BackupRestoreResult>('POST', '/auth/restore', { body: { token, backup: file.text, password } })))
        }}
      >
        <p class="text-muted">For a replacement machine. You need the setup token, the .bcbak file and its password.</p>
        <Field label="Setup token"><Text value={token} onChange={setToken} required /></Field>
        <Field label="Backup file (.bcbak)">
          <input type="file" accept=".bcbak" required onChange={(e) => {
            const f = e.currentTarget.files?.[0]
            setFile(undefined)
            if (f) void f.text().then((text) => setFile({ name: f.name, text }))
          }} />
        </Field>
        <Field label="Backup password"><Text type="password" value={password} onChange={setPassword} autocomplete="off" required /></Field>
        <ErrorNote error={a.error} />
        <button class="btn w-full" disabled={a.busy || !file}>{a.busy ? 'Restoring…' : 'Restore backup'}</button>
      </form>
    </details>
  )
}

export function SignIn({ session, onDone }: { session: Session; onDone: (s: SessionInfo) => void }) {
  const setup = session.setup_required
  const [token, setToken] = useState('')
  const [username, setUsername] = useState(setup ? 'admin' : '')
  const [password, setPassword] = useState('')
  const [again, setAgain] = useState('')
  const [open, setOpen] = useState(false)
  const [authError, setAuthError] = useState(() => authErrorMessage(location.hash, location.search))
  const a = useAction()
  const [restored, setRestored] = useState<string[]>()
  const mismatch = setup && again !== '' && again !== password
  const realms = setup ? [] : session.realms ?? []
  const local = setup ? 'direct' : signInForm(realms.length, session.local_enabled)
  const expanded = local === 'direct' || (local === 'collapsible' && (open || !!username || !!password || !!a.error))
  const clearAuthError = () => {
    setAuthError('')
    history.replaceState(null, '', stripAuthError(location.href))
  }
  useEffect(() => void (document.title = `${setup ? 'Setup' : 'Sign in'} · IKELOS Blind Compass`), [setup])
  const afterRestore = async (result: BackupRestoreResult) => {
    setRestored(result.warnings ?? [])
    setUsername('')
    setPassword('')
    try {
      onDone(await call<SessionInfo>('GET', '/auth/session'))
    } catch (e) {
      throw new Error(`Restored. Reload this page to sign in (${describe(e)}).`)
    }
  }
  return (
    <main class={`mx-auto flex min-h-dvh flex-col justify-center px-4 py-8 ${setup ? 'max-w-3xl' : 'max-w-sm'}`}>
      <div class="mb-5 flex justify-center text-[17px]">
        <Brand size={32} />
      </div>
      <div class="pane border-line space-y-3 rounded-lg border p-5">
        <div class="flex items-center justify-between gap-2">
          <h1>{setup ? 'First-run setup' : 'Sign in'}</h1>
          <ThemeToggle />
        </div>
        <div class={setup ? 'grid gap-5 md:grid-cols-2 md:gap-6' : ''}>
          {setup && <BeforeYouStart session={session} />}
          <div class="min-w-0 space-y-3">
            {restored && !setup && (
              <div role="status" class="border-ok text-ok rounded-md border px-3 py-2 whitespace-pre-line">
                {['Backup restored. Sign in with the restored account.', ...restored].join('\n')}
              </div>
            )}
            {authError && (
              <div role="alert" class="border-bad text-bad flex items-start justify-between gap-2 rounded-md border px-3 py-2">
                <span>{authError}</span>
                <button type="button" class="btn btn-quiet px-2!" aria-label="Dismiss sign-in error" onClick={clearAuthError}>✕</button>
              </div>
            )}
            {realms.map((r) => (
              <a key={r.id} class="btn btn-primary flex w-full items-center justify-center text-center no-underline" href={`/api/v1/auth/oidc/${encodeURIComponent(r.id)}/start`} onClick={clearAuthError}>
                Continue with {r.name || r.id}
              </a>
            ))}
            {local === 'disabled' && <p class="text-muted text-center text-xs">Local password sign-in is disabled.</p>}
            {local === 'collapsible' && (
              <button type="button" class="btn btn-quiet w-full" aria-expanded={expanded} onClick={() => setOpen(!open)}>
                Sign in with local password
              </button>
            )}
            {expanded && (
              <form
                class="space-y-3"
                onSubmit={(e) => {
                  e.preventDefault()
                  if (mismatch) return
                  clearAuthError()
                  void a.run(async () => {
                    const body = setup ? { token, username, password } : { username, password }
                    const next = await call<SessionInfo>('POST', setup ? '/auth/setup' : '/auth/login', { body })
                    if (setup) location.hash = hrefFor('setup')
                    onDone(next)
                  })
                }}
              >
                {setup && (
                  <Field label="Setup token" hint="Enter your one-time code. There is no default password.">
                    <Text value={token} onChange={setToken} required />
                  </Field>
                )}
                <Field label="Username">
                  <Text value={username} onChange={setUsername} autocomplete="username" required />
                </Field>
                <Field label="Password" hint={setup ? 'At least 10 characters.' : undefined}>
                  <Text type="password" value={password} onChange={setPassword} autocomplete={setup ? 'new-password' : 'current-password'} minLength={setup ? 10 : 1} required />
                </Field>
                {setup && (
                  <Field label="Repeat password" hint={mismatch ? 'Passwords differ.' : undefined}>
                    <Text type="password" value={again} onChange={setAgain} autocomplete="new-password" aria-invalid={mismatch} required />
                  </Field>
                )}
                <ErrorNote error={a.error} />
                <button class={`btn w-full ${local === 'direct' ? 'btn-primary' : ''}`} disabled={a.busy}>
                  {setup ? 'Create administrator' : 'Sign in'}
                </button>
              </form>
            )}
            {setup && <RestoreOnSetup onRestored={afterRestore} />}
          </div>
        </div>
      </div>
    </main>
  )
}
