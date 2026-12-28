export type PageID = 'overview' | 'queries' | 'search' | 'blocking' | 'local-dns' | 'routes' | 'system' | 'setup'
export type LocalDnsSub = 'zones' | 'views' | 'reverse' | 'simulator'
export type BlockingSub = 'protections' | 'blocklists' | 'rules' | 'settings'
export type SystemSub = 'general' | 'authentication' | 'network' | 'storage' | 'archive' | 'assistant' | 'replication' | 'backups' | 'diagnostics' | 'config'

export type AuthTab = 'realms' | 'local' | 'tokens'

const authTabs: readonly AuthTab[] = ['realms', 'local', 'tokens']
const authTabOf = (segment: string | undefined): AuthTab => authTabs.find((t) => t === segment) ?? 'realms'
export const authHref = (tab: AuthTab) => `#/system/authentication/${tab}`

export interface NavSubItem {
  id: string
  title: string
  group?: string
  dirtyKeys: readonly string[]
}

export interface NavItem {
  id: PageID
  title: string
  short: string
  defaultSub?: string
  dirtyKeys: readonly string[]
  children?: readonly NavSubItem[]
}

export const navTree: readonly NavItem[] = [
  { id: 'overview', title: 'Overview', short: 'Overview', dirtyKeys: [] },
  { id: 'queries', title: 'Queries', short: 'Queries', dirtyKeys: [] },
  { id: 'search', title: 'Search', short: 'Search', dirtyKeys: [] },
  {
    id: 'blocking',
    title: 'Blocking',
    short: 'Blocking',
    defaultSub: 'protections',
    dirtyKeys: ['protections', 'blocklists', 'rules', 'blocking'],
    children: [
      { id: 'protections', title: 'Protections', dirtyKeys: ['protections'] },
      { id: 'blocklists', title: 'Blocklists', dirtyKeys: ['blocklists'] },
      { id: 'rules', title: 'Custom rules', dirtyKeys: ['rules'] },
      { id: 'settings', title: 'Settings', dirtyKeys: ['blocking'] },
    ],
  },
  {
    id: 'local-dns',
    title: 'Local DNS',
    short: 'Local DNS',
    defaultSub: 'zones',
    dirtyKeys: ['local-dns/zones', 'local-dns/views', 'local-dns/reverse'],
    children: [
      { id: 'zones', title: 'Zones', dirtyKeys: ['local-dns/zones'] },
      { id: 'views', title: 'Client views', dirtyKeys: ['local-dns/views'] },
      { id: 'reverse', title: 'Reverse resolvers', dirtyKeys: ['local-dns/reverse'] },
      { id: 'simulator', title: 'Query simulator', group: 'Diagnostics', dirtyKeys: [] },
    ],
  },
  { id: 'routes', title: 'VPN & Routes', short: 'VPN', dirtyKeys: ['vpn'] },
  {
    id: 'system',
    title: 'System',
    short: 'System',
    defaultSub: 'general',
    dirtyKeys: ['site', 'auth-realms', 'listeners', 'tls', 'cache', 'telemetry', 'archive', 'assistant', 'ha'],
    children: [
      { id: 'general', title: 'General', dirtyKeys: ['site'] },
      { id: 'authentication', title: 'Authentication', dirtyKeys: ['auth-realms'] },
      { id: 'network', title: 'Listeners & TLS', dirtyKeys: ['listeners', 'tls'] },
      { id: 'storage', title: 'Cache & logging', dirtyKeys: ['cache', 'telemetry'] },
      { id: 'archive', title: 'Lookup Archive', dirtyKeys: ['archive'] },
      { id: 'assistant', title: 'Assistant', dirtyKeys: ['assistant'] },
      { id: 'replication', title: 'Replication', dirtyKeys: ['ha'] },
      { id: 'backups', title: 'Backups & recovery', dirtyKeys: [] },
      { id: 'diagnostics', title: 'Diagnostics & support', dirtyKeys: [] },
      { id: 'config', title: 'Configuration', dirtyKeys: [] },
    ],
  },
]

/** Pages with a route and a title that are not listed in the sidebar. */
const unlisted: readonly NavItem[] = [{ id: 'setup', title: 'Setup wizard', short: 'Setup', dirtyKeys: [] }]
const findPage = (id: string) => navTree.find((p) => p.id === id) ?? unlisted.find((p) => p.id === id)

const legacyPages: Record<string, string> = {
  zones: 'local-dns',
  vpn: 'routes',
  ha: 'system/replication',
  settings: 'system',
}

const legacySubs: Record<string, Record<string, string>> = {
  'local-dns': { sim: 'simulator' },
}

export function getNavItem(page: PageID): NavItem {
  return findPage(page) ?? navTree[0]
}

export function hrefFor(page: PageID, sub?: string): string {
  const item = getNavItem(page)
  if (!item.children?.length) return `#/${item.id}`
  const validSub = item.children.find((c) => c.id === sub)?.id ?? item.defaultSub ?? item.children[0].id
  if (item.id === 'system' && validSub === 'authentication') return authHref('realms')
  return `#/${item.id}/${validSub}`
}

export interface ParsedRoute {
  page: PageID
  sub: string
  canonical: string
  redirected: boolean
}

export function parseHash(rawHash: string): ParsedRoute {
  const qIndex = rawHash.indexOf('?')
  const pathRaw = qIndex >= 0 ? rawHash.slice(0, qIndex) : rawHash
  const query = qIndex >= 0 ? rawHash.slice(qIndex) : ''
  const trimmed = pathRaw.startsWith('#/') ? pathRaw.slice(2) : pathRaw.startsWith('#') ? pathRaw.slice(1).replace(/^\/+/, '') : pathRaw.replace(/^\/+/, '')
  if (!trimmed) {
    return { page: 'overview', sub: '', canonical: '#/overview', redirected: false }
  }
  let parts = trimmed.split('/').filter(Boolean)
  const mapped = legacyPages[parts[0]]
  if (mapped) {
    parts = [...mapped.split('/'), ...parts.slice(1)]
  }
  if (parts[0] === 'system' && (parts[1] === 'realms' || parts[1] === 'tokens')) {
    parts = ['system', 'authentication', parts[1]]
  }
  const item = findPage(parts[0])
  if (!item) {
    return { page: 'overview', sub: '', canonical: '#/overview', redirected: true }
  }
  if (!item.children?.length) {
    const canonical = `#/${item.id}${query}`
    return { page: item.id, sub: '', canonical, redirected: rawHash !== canonical }
  }
  const rawSub = parts[1] ?? ''
  const aliasedSub = legacySubs[item.id]?.[rawSub] ?? rawSub
  const matched = item.children.find((c) => c.id === aliasedSub)
  const sub = matched?.id ?? item.defaultSub ?? item.children[0].id
  const tab = item.id === 'system' && sub === 'authentication' ? `/${authTabOf(parts[2])}` : ''
  const canonical = `#/${item.id}/${sub}${tab}${query}`
  return { page: item.id, sub, canonical, redirected: rawHash !== canonical }
}

/** The Authentication tab a hash points at; `realms` for any other route. */
export function parseAuthTab(rawHash: string): AuthTab {
  const { sub, canonical } = parseHash(rawHash)
  return authTabOf(sub === 'authentication' ? canonical.split('?')[0].split('/')[3] : undefined)
}

export function titleFor(page: PageID, sub?: string): { pageTitle: string; subTitle: string; fullTitle: string } {
  const item = getNavItem(page)
  const child = item.children?.find((c) => c.id === sub)
  if (!child) return { pageTitle: item.title, subTitle: '', fullTitle: item.title }
  return { pageTitle: item.title, subTitle: child.title, fullTitle: `${child.title} · ${item.title}` }
}

export function isPageDirty(dirty: ReadonlySet<string>, page: PageID): boolean {
  return getNavItem(page).dirtyKeys.some((k) => dirty.has(k))
}

export function isSubDirty(dirty: ReadonlySet<string>, page: PageID, sub: string): boolean {
  const child = getNavItem(page).children?.find((c) => c.id === sub)
  return !!child && child.dirtyKeys.some((k) => dirty.has(k))
}
