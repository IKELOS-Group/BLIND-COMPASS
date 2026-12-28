import type { BackupSummary } from '../api.ts'

export const minBackupPassword = 10
export const cliPreUpgrade = 'docker compose exec blind-compass blind-compassctl backup create --pre-upgrade --password-stdin'

export function passwordProblem(password: string, again: string): string {
  if (password.length < minBackupPassword) return `Use at least ${minBackupPassword} characters.`
  return password === again ? '' : 'Passwords differ.'
}

export const intervalChoices: readonly [string, string][] = [['24h', 'Daily'], ['168h', 'Weekly'], ['custom', 'Custom']]

/** The daemon prints durations as Go does ("24h0m0s"); match them to the choices. */
export function intervalChoice(interval: string): string {
  const short = interval.replace(/(?<=h)0m0s$/, '')
  return short === '24h' || short === '168h' ? short : 'custom'
}

export function fileSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / 1024 / 1024).toFixed(1)} MB`
}

export function summaryRows(s: BackupSummary): [string, string][] {
  return [
    ['Created', new Date(s.created_at).toLocaleString()],
    ['Version', s.app_version],
    ['Site', s.site_name || '—'],
    ['Accounts', String(s.users_count)],
    ['Realms', String(s.realms_count)],
    ['VPN profiles', String(s.vpn_profiles_count)],
    ['Mullvad', s.mullvad_enabled ? 'Yes' : 'No'],
    ['Zones', String(s.zones_count)],
    ['Custom Rules', String(s.rules_count)],
    ['Blocklists', String(s.blocklists_count)],
    ['Query history', s.includes_query_history ? 'Included' : 'Not included'],
  ]
}
