// Pure helpers for the Queries page.
import type { QueryEvent } from '../api.ts'
import { knownSources } from './archive.ts'

/** Read the filters of a `#/queries?q=...&source=...&node=...` link; unknown values are ignored. */
export function parseQueriesHash(hash: string): { q: string; source: string; node?: 'this' | 'peer' } {
  const start = hash.indexOf('?')
  const p = new URLSearchParams(start === -1 ? '' : hash.slice(start + 1))
  const source = p.get('source') ?? ''
  const n = p.get('node')
  return {
    q: p.get('q') ?? '',
    source: knownSources.includes(source) ? source : '',
    ...(n === 'this' || n === 'peer' ? { node: n } : {}),
  }
}

export function matchesQueryFilter(e: QueryEvent, q: string, source: string): boolean {
  if (source && e.source !== source) return false
  const term = q.trim().toLowerCase()
  if (!term) return true
  return [e.name, e.client, e.client_name, e.view, e.route?.resolver].some((v) => v?.toLowerCase().includes(term))
}
