import type { RealmConfig } from '../api'

export interface PublicRealm {
  id: string
  name: string
}
export interface SessionInfo {
  authenticated: boolean
  setup_required: boolean
  local_enabled?: boolean // defaults to true if omitted
  realms?: PublicRealm[]
  username?: string
  auth_kind?: 'local' | 'oidc'
  auth_realm?: string
  csrf?: string
}

export interface SCIMUserView {
  id: string
  external_id: string
  user_name: string
  display_name: string
  active: boolean
  groups: string[]
  updated_at: string
}
export interface SCIMGroupView {
  id: string
  external_id: string
  display_name: string
  member_count: number
  matches_allowed: boolean
  updated_at: string
}
export interface SCIMDirectoryView {
  revision: number
  users: SCIMUserView[]
  groups: SCIMGroupView[]
}

// ---- sign-in ----

const authErrors: Record<string, string> = {
  access_denied: 'Sign-in was cancelled or refused by the identity provider.',
  not_provisioned: 'Your account has not been provisioned for this appliance.',
  not_authorized: 'Your account is not in a group that is allowed to administer this appliance.',
  invalid_state: 'The sign-in attempt expired or was not recognised. Try again.',
  idp_unreachable: 'The identity provider could not be reached.',
  token_invalid: 'The identity provider returned a token that could not be verified.',
  idp_error: 'The identity provider reported an error.',
}
const unknownAuthError = 'Single sign-on failed. Try again.'

/** A fixed message for `auth_error` in the hash or query string. Query text is never returned. */
export function authErrorMessage(hash: string, search: string): string {
  const q = hash.indexOf('?')
  const code = new URLSearchParams(q >= 0 ? hash.slice(q + 1) : '').get('auth_error') ?? new URLSearchParams(search).get('auth_error')
  if (code === null) return ''
  return Object.hasOwn(authErrors, code) ? authErrors[code] : unknownAuthError
}

/** The URL without `auth_error`, keeping everything else. */
export function stripAuthError(href: string): string {
  const url = new URL(href)
  url.searchParams.delete('auth_error')
  const q = url.hash.indexOf('?')
  if (q >= 0) {
    const params = new URLSearchParams(url.hash.slice(q + 1))
    if (params.has('auth_error')) {
      params.delete('auth_error')
      const rest = params.toString()
      url.hash = url.hash.slice(0, q) + (rest ? `?${rest}` : '')
    }
  }
  return url.pathname + url.search + url.hash
}

/** How the local password form shows beside the Realm buttons. */
export function signInForm(realmCount: number, localEnabled: boolean | undefined): 'direct' | 'collapsible' | 'disabled' {
  if (!realmCount) return 'direct'
  return localEnabled === false ? 'disabled' : 'collapsible'
}

// ---- lockout guards ----

/** Local sign-in can only be turned off from a Realm session, which proves a Realm works. */
export const localToggleBlocked = (localDisabled: boolean, authKind: SessionInfo['auth_kind']) => !localDisabled && authKind !== 'oidc'

export const canRemoveUser = (userCount: number, realms: readonly { enabled: boolean }[]) => userCount > 1 || realms.some((r) => r.enabled)

// ---- realms ----

export const validRealmID = (id: string) => /^[a-z0-9][a-z0-9-]{0,31}$/.test(id)

export interface RealmEndpoints {
  callback: string
  backchannelLogout: string
  scim: string
}

export function realmEndpoints(origin: string, id: string): RealmEndpoints | undefined {
  if (!validRealmID(id)) return undefined
  return {
    callback: `${origin}/api/v1/auth/oidc/${id}/callback`,
    backchannelLogout: `${origin}/api/v1/auth/oidc/${id}/backchannel-logout`,
    scim: `${origin}/api/v1/scim/v2/${id}`,
  }
}

/** Every field present in one order, so a null or omitted value compares equal to an empty one. */
export function normalizeRealm(r: Partial<RealmConfig>): RealmConfig {
  return {
    id: r.id ?? '',
    name: r.name ?? '',
    enabled: r.enabled ?? false,
    issuer: r.issuer ?? '',
    address: r.address ?? '',
    ca_pem: r.ca_pem ?? '',
    client_id: r.client_id ?? '',
    client_secret: r.client_secret ?? '',
    scopes: r.scopes ?? [],
    username_claim: r.username_claim ?? '',
    groups_claim: r.groups_claim ?? '',
    allowed_groups: r.allowed_groups ?? [],
    scim_enabled: r.scim_enabled ?? false,
    scim_token: r.scim_token ?? '',
  }
}

export const sameRealms = (a: readonly RealmConfig[] | null | undefined, b: readonly RealmConfig[] | null | undefined) =>
  JSON.stringify((a ?? []).map(normalizeRealm)) === JSON.stringify((b ?? []).map(normalizeRealm))

export function newRealm(taken: readonly string[]): RealmConfig {
  let id = 'home'
  for (let n = 1; taken.includes(id); n++) id = `realm-${n}`
  return normalizeRealm({
    id,
    enabled: true,
    scopes: ['openid', 'profile', 'email', 'groups'],
    username_claim: 'preferred_username',
    groups_claim: 'groups',
  })
}

/** 32 random bytes, base64url without padding. */
export const newSCIMToken = () =>
  btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32)))).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '')
