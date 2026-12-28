import type { Zone } from '../api'

export function viewReferenceCounts(zones: Zone[]): Map<string, number> {
  const counts = new Map<string, number>()
  const count = (views: string[] | null) => {
    for (const name of new Set(views)) counts.set(name, (counts.get(name) ?? 0) + 1)
  }
  for (const z of zones) {
    count(z.views)
    for (const r of z.records ?? []) count(r.views)
  }
  return counts
}

export function renameViewReferences(zones: Zone[], oldName: string, name: string): Zone[] {
  if (oldName === name) return zones
  const rename = (views: string[] | null) => views?.includes(oldName)
    ? views.map((v) => v === oldName ? name : v)
    : views
  return zones.map((z) => ({
    ...z,
    views: rename(z.views),
    records: z.records?.map((r) => {
      const views = rename(r.views)
      return views === r.views ? r : { ...r, views }
    }) ?? z.records,
  }))
}
