// The Blocking page's rules that need no browser: the Catalog, Protections and the rule budget.
import type { Blocklist, Catalog, CatalogEntry, Protection } from '../api.ts'

/** The Catalog's groups in its own order, narrowed to entries whose name or description has every word. */
export function searchCatalog(catalog: Catalog, query: string) {
  const words = query.toLowerCase().split(/\s+/).filter(Boolean)
  const matches = (e: CatalogEntry) => {
    const text = `${e.name} ${e.description}`.toLowerCase()
    return words.every((w) => text.includes(w))
  }
  return catalog.groups
    .map((group) => ({ ...group, lists: catalog.lists.filter((e) => e.group === group.id && matches(e)) }))
    .filter((group) => group.lists.length > 0)
}

/** Whether an entry can be added, is already subscribed, or has its name taken by another list. */
export function subscription(lists: readonly Blocklist[], entry: CatalogEntry): 'available' | 'added' | 'name-taken' {
  if (lists.some((l) => l.catalog === entry.id)) return 'added'
  return lists.some((l) => l.name === entry.name) ? 'name-taken' : 'available'
}

export function catalogList(e: CatalogEntry): Blocklist {
  return { catalog: e.id, name: e.name, url: e.url, format: e.format, allow: e.allow, views: [], disabled: false }
}

export function urlList(lists: readonly Blocklist[]): Blocklist {
  let n = lists.length + 1
  while (lists.some((l) => l.name === `list-${n}`)) n++
  return { catalog: '', name: `list-${n}`, url: 'https://', format: 'auto', views: [], disabled: false, allow: false }
}

export type ListKind = { kind: 'url' } | { kind: 'catalog'; entry?: CatalogEntry } | { kind: 'orphaned' }

/** The loaded Catalog decides; until it arrives, the daemon's `orphaned` does. */
export function listKind(list: Blocklist, catalog: Catalog | undefined, orphaned = false): ListKind {
  if (!list.catalog) return { kind: 'url' }
  const entry = catalog?.lists.find((e) => e.id === list.catalog)
  if (entry) return { kind: 'catalog', entry }
  return catalog || orphaned ? { kind: 'orphaned' } : { kind: 'catalog' }
}

export const stateWords = {
  off: { tone: 'idle', word: 'Off' },
  active: { tone: 'ok', word: 'Active' },
  waiting: { tone: 'busy', word: 'Waiting for download' },
  failed: { tone: 'bad', word: 'Failed' },
} as const

/** What saving will change, when the switch differs from what is running. */
export const pending = (saved: boolean, draft: boolean) => (saved === draft ? '' : draft ? 'Turns on when saved' : 'Turns off when saved')

/**
 * The enabled IDs after one switch moves. Every other ID stays, including those this daemon does
 * not list: the stored config may hold a newer peer's. Empty is null, as the daemon sends it.
 */
export function toggleProtection(enabled: readonly string[] | null, id: string, on: boolean): string[] | null {
  const next = (enabled ?? []).filter((x) => x !== id)
  if (on) next.push(id)
  return next.length ? next : null
}

/** Whether two `protections` sections switch on the same IDs; order, null and [] make no difference. */
export function sameProtections(a: { enabled: readonly string[] | null }, b: { enabled: readonly string[] | null }) {
  const ids = (s: typeof a) => JSON.stringify([...(s.enabled ?? [])].sort())
  return ids(a) === ids(b)
}

export const protectionName = (protections: readonly Pick<Protection, 'id' | 'name'>[] | undefined, id: string) =>
  protections?.find((p) => p.id === id)?.name ?? id

const compact = new Intl.NumberFormat('en-US', { notation: 'compact', maximumFractionDigits: 2 })

export function budgetUse({ used, limit }: { used: number; limit: number }) {
  return {
    text: `${compact.format(used)} of ${compact.format(limit)} rules`,
    fraction: limit > 0 ? Math.min(1, used / limit) : 0,
    nearlyFull: limit > 0 && used >= limit * 0.9,
  }
}
