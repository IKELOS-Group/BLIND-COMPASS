// What a background refresh of a newer revision may do to the draft.
import type { Settings } from './types.ts'

const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b)
const typed = (secret: string | undefined) => !!secret && secret !== '<redacted>'

/** Whether the draft holds a key that was typed here and is not stored yet. */
export const hasNewSecret = ({ vpn }: Settings) =>
  typed(vpn.mullvad?.private_key) || !!vpn.profiles?.some((p) => typed(p.private_key) || typed(p.preshared_key))

export function onRefresh(saved: Settings, draft: Settings, incoming: Settings): 'adopt' | 'rebase' | 'conflict' {
  if (same(draft, saved)) return 'adopt'
  // Redacted, a key someone else replaced looks like the one we started from,
  // so saving over it must be asked for.
  if (hasNewSecret(draft)) return 'conflict'
  return same(incoming, saved) ? 'rebase' : 'conflict'
}
