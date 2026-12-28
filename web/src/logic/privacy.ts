// Protection profiles and query history modes, in the wizard's and the console's words.
import type { Config, HistoryMode, ProfileID, ProtectionProfileSpec } from '../api.ts'

export const standardRingSize = 2000
export const defaultRetentionDays = 7

export const historyModes: readonly { id: HistoryMode; name: string; description: string }[] = [
  { id: 'max_privacy', name: 'Maximum privacy', description: 'No individual query history.' },
  { id: 'standard', name: 'Standard (recommended)', description: 'The most recent 2,000 queries, in memory only.' },
  { id: 'persistent', name: 'Persistent', description: 'Queries are stored on disk for the number of days you choose.' },
]

type Telemetry = Config['telemetry']

export function historyMode(t: Pick<Telemetry, 'disable_history' | 'persist_queries'>): HistoryMode {
  if (t.disable_history) return 'max_privacy'
  return t.persist_queries ? 'persistent' : 'standard'
}

export function withHistoryMode(t: Telemetry, mode: HistoryMode): Telemetry {
  if (mode === 'max_privacy') return { ...t, disable_history: true, persist_queries: false }
  if (mode === 'standard') return { ...t, disable_history: false, persist_queries: false, ring_size: standardRingSize }
  return { ...t, disable_history: false, persist_queries: true, retention_days: t.retention_days || defaultRetentionDays }
}

export const parseHistoryMode = (value: string | undefined): HistoryMode =>
  historyModes.find((m) => m.id === value)?.id ?? 'standard'

const spec = (id: ProfileID, name: string, description: string, more: Partial<ProtectionProfileSpec> = {}): ProtectionProfileSpec =>
  ({ id, name, description, blocking_disabled: false, protections: [], catalog_lists: [], ...more })

/** Used until the daemon sends its own profile list. */
export const fallbackProfiles: readonly ProtectionProfileSpec[] = [
  spec('essential', 'Essential', 'Blocks known malware and phishing.'),
  spec('balanced', 'Balanced', 'Also blocks ads and common trackers.', { recommended: true }),
  spec('strict', 'Strict', 'Broader filtering.', { warning: 'Strict filtering is more likely to break sites and apps.' }),
  spec('custom', 'Custom', 'Keep your own selection of Protections and Blocklists.'),
  spec('disabled', 'Disabled', 'No filtering.', { blocking_disabled: true }),
]

export const profilesOf = (sent: ProtectionProfileSpec[] | null | undefined): readonly ProtectionProfileSpec[] =>
  sent?.length ? sent : fallbackProfiles

export const profileLabel = (p: Pick<ProtectionProfileSpec, 'name' | 'recommended'>) =>
  p.recommended && !/recommended/i.test(p.name) ? `${p.name} (Recommended)` : p.name

export const strictWarning = 'Strict filtering has a higher risk of broken sites and apps. You can return to Balanced at any time.'
