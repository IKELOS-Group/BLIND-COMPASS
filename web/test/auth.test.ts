import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  authErrorMessage, canRemoveUser, localToggleBlocked, newRealm, newSCIMToken, normalizeRealm, realmEndpoints, sameRealms, signInForm,
  stripAuthError, validRealmID,
} from '../src/logic/auth.ts'

test('auth_error maps a fixed vocabulary and never reflects the input', () => {
  const codes = ['access_denied', 'not_provisioned', 'not_authorized', 'invalid_state', 'idp_unreachable', 'token_invalid', 'idp_error']
  const messages = codes.map((c) => authErrorMessage(`#/?auth_error=${c}`, ''))
  assert.equal(new Set(messages).size, codes.length)
  assert.equal(authErrorMessage('#/overview', '?auth_error=idp_error'), messages[6])
  const generic = authErrorMessage('#/?auth_error=%3Cscript%3Ealert(1)%3C%2Fscript%3E', '')
  assert.ok(generic && !generic.includes('script'))
  for (const code of ['', 'constructor', '__proto__', 'toString']) assert.equal(authErrorMessage(`#/?auth_error=${code}`, ''), generic)
  assert.equal(authErrorMessage('#/overview', ''), '')
})

test('stripAuthError removes only auth_error', () => {
  assert.equal(stripAuthError('https://c.test/#/?auth_error=not_provisioned'), '/#/')
  assert.equal(stripAuthError('https://c.test/?auth_error=x&node=peer#/system/general'), '/?node=peer#/system/general')
  assert.equal(stripAuthError('https://c.test/#/search?range=7d&auth_error=x'), '/#/search?range=7d')
  assert.equal(stripAuthError('https://c.test/#/search?name=a%20b'), '/#/search?name=a%20b')
})

test('sign-in form and lockout guards', () => {
  assert.equal(signInForm(0, undefined), 'direct')
  assert.equal(signInForm(0, false), 'direct')
  assert.equal(signInForm(1, undefined), 'collapsible')
  assert.equal(signInForm(2, true), 'collapsible')
  assert.equal(signInForm(1, false), 'disabled')
  assert.equal(localToggleBlocked(false, 'local'), true)
  assert.equal(localToggleBlocked(false, undefined), true)
  assert.equal(localToggleBlocked(false, 'oidc'), false)
  assert.equal(localToggleBlocked(true, 'local'), false)
  assert.equal(canRemoveUser(1, []), false)
  assert.equal(canRemoveUser(1, [{ enabled: false }]), false)
  assert.equal(canRemoveUser(1, [{ enabled: true }]), true)
  assert.equal(canRemoveUser(2, []), true)
})

test('realm slugs and endpoint URLs', () => {
  for (const id of ['a', 'home', 'realm-1', '1x', 'a'.repeat(32)]) assert.equal(validRealmID(id), true, id)
  for (const id of ['', '-a', 'A', 'a_b', 'a/b', '..', 'a'.repeat(33)]) assert.equal(validRealmID(id), false, id)
  assert.deepEqual(realmEndpoints('https://c.test', 'home'), {
    callback: 'https://c.test/api/v1/auth/oidc/home/callback',
    backchannelLogout: 'https://c.test/api/v1/auth/oidc/home/backchannel-logout',
    scim: 'https://c.test/api/v1/scim/v2/home',
  })
  assert.equal(realmEndpoints('https://c.test', '../x'), undefined)
})

test('realm drafts compare by value, treating null lists as empty', () => {
  const realm = newRealm([])
  assert.equal(sameRealms(null, []), true)
  assert.equal(sameRealms([{ ...realm, allowed_groups: null }], [realm]), true)
  assert.equal(sameRealms([realm], [{ ...realm, issuer: 'https://id.test' }]), false)
  const other = newRealm([realm.id])
  assert.equal(sameRealms([realm, other], [other, realm]), false)
  assert.equal(normalizeRealm({}).scopes?.length, 0)
})

test('new realms avoid taken IDs and SCIM tokens are 32 base64url bytes', () => {
  assert.equal(newRealm([]).id, 'home')
  assert.equal(newRealm(['home']).id, 'realm-1')
  assert.equal(newRealm(['home', 'realm-1']).id, 'realm-2')
  assert.deepEqual(newRealm([]).scopes, ['openid', 'profile', 'email', 'groups'])
  const token = newSCIMToken()
  assert.match(token, /^[A-Za-z0-9_-]{43}$/)
  assert.notEqual(token, newSCIMToken())
})
