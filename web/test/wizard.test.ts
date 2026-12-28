import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import type { LANConfirmRequest, OnboardingState } from '../src/api.ts'
import { intervalChoice, passwordProblem } from '../src/logic/backups.ts'
import { hrefFor, parseHash, titleFor } from '../src/logic/nav.ts'
import { historyMode, withHistoryMode } from '../src/logic/privacy.ts'
import { applyTheme, loadTheme, otherTheme, parseTheme, themeKey } from '../src/logic/theme.ts'
import {
  completing, currentStep, describeCidr, deviceSteps, isEndpoint, lanProblem, nextStep, platforms, resumeText, shouldAutoResume,
  splitAddress, stepBlocked, stepDone,
} from '../src/logic/wizard.ts'

const state = (more: Partial<OnboardingState> = {}): OnboardingState => ({
  started: false, completed: false, dismissed: false, current_step: '', completed_steps: null,
  vpn_verified: false, lan_dns_confirmed: false, device_verified: false, ...more,
})

test('the router step stays gated until one device is verified', () => {
  const almost = state({ vpn_verified: true, lan_dns_confirmed: true, current_step: 'router', completed_steps: ['router', 'device_test'] })
  assert.notEqual(stepBlocked(almost, 'router'), '')
  assert.equal(currentStep(almost, 'router'), 'device_test')
  assert.equal(stepDone(almost, 'device_test'), false)
  const verified = { ...almost, device_verified: true }
  assert.equal(stepBlocked(verified, 'router'), '')
  assert.equal(currentStep(verified), 'router')
  assert.equal(stepDone(verified, 'router'), false)
  assert.equal(stepDone({ ...verified, completed: true }, 'router'), true)
})

test('steps resume where they were left and never skip the VPN test', () => {
  assert.equal(currentStep(state()), 'welcome')
  assert.equal(currentStep(state({ current_step: 'vpn' })), 'vpn')
  assert.equal(currentStep(state({ current_step: 'dns_privacy' })), 'vpn')
  assert.equal(currentStep(state({ completed_steps: ['welcome'] })), 'vpn')
  assert.equal(currentStep(state({ vpn_verified: true })), 'dns_privacy')
  assert.equal(currentStep(state({ vpn_verified: true, current_step: 'dns_privacy' }), 'welcome'), 'welcome')
  assert.equal(nextStep('welcome'), 'vpn')
  assert.equal(nextStep('router'), 'router')
  assert.deepEqual(completing(state({ completed_steps: ['welcome'] }), 'welcome'), ['welcome'])
  assert.deepEqual(completing(state(), 'vpn'), ['vpn'])
})

test('resume wording and automatic resume', () => {
  assert.equal(resumeText(1), 'Setup wizard in progress (1 step remaining)')
  assert.equal(resumeText(3), 'Setup wizard in progress (3 steps remaining)')
  assert.equal(shouldAutoResume('', true), true)
  assert.equal(shouldAutoResume('#/overview', true), true)
  assert.equal(shouldAutoResume('#/system/backups', true), false)
  assert.equal(shouldAutoResume('', false), false)
})

test('addresses, networks and the LAN confirmation', () => {
  assert.deepEqual(splitAddress('192.168.1.5:53'), { ip: '192.168.1.5', port: 53 })
  assert.deepEqual(splitAddress('[fd00::5]:53'), { ip: 'fd00::5', port: 53 })
  assert.deepEqual(splitAddress('fd00::5'), { ip: 'fd00::5' })
  assert.equal(isEndpoint('203.0.113.5:51820'), true)
  assert.equal(isEndpoint('vpn.example.com:51820'), false)
  assert.equal(isEndpoint('203.0.113.5'), false)
  assert.equal(describeCidr('192.168.1.0/24'), '192.168.1.0/24: 256 addresses, 192.168.1.0 to 192.168.1.255')
  assert.match(describeCidr('192.168.1.7'), /one device, 192\.168\.1\.7$/)
  assert.match(describeCidr('0.0.0.0/0'), /whole internet/)
  assert.match(describeCidr('nonsense'), /not a valid/)
  const ok: LANConfirmRequest = { confirmed: true, listen_ip: '192.168.1.5', port: 53, allowed_cidrs: ['192.168.1.0/24'], protection_profile: 'balanced', query_history_mode: 'standard' }
  assert.equal(lanProblem(ok), '')
  for (const bad of [{ confirmed: false }, { listen_ip: '0.0.0.0' }, { port: 0 }, { allowed_cidrs: [] }, { query_history_mode: 'persistent', retention_days: 0 }])
    assert.notEqual(lanProblem({ ...ok, ...bad }), '', JSON.stringify(bad))
})

test('every platform has instructions and a way back', () => {
  for (const [id] of platforms) {
    const steps = deviceSteps(id, '192.168.1.5', 'Automatic (DHCP)')
    assert.ok(steps.use.join(' ').includes('192.168.1.5'), id)
    assert.ok(steps.undo.join(' ').includes('Automatic (DHCP)'), id)
  }
})

test('history modes map to telemetry settings and back', () => {
  const base = { disable_history: false, ring_size: 500, persist_queries: false, persist_path: '', retention_days: 0 }
  for (const mode of ['max_privacy', 'standard', 'persistent'] as const) assert.equal(historyMode(withHistoryMode(base, mode)), mode)
  assert.equal(withHistoryMode(base, 'standard').ring_size, 2000)
  assert.equal(withHistoryMode(base, 'persistent').retention_days, 7)
  assert.equal(withHistoryMode(withHistoryMode(base, 'persistent'), 'max_privacy').persist_queries, false)
})

test('backup password and interval helpers', () => {
  assert.notEqual(passwordProblem('short', 'short'), '')
  assert.notEqual(passwordProblem('long enough!', 'different!!!'), '')
  assert.equal(passwordProblem('long enough!', 'long enough!'), '')
  assert.equal(intervalChoice('24h0m0s'), '24h')
  assert.equal(intervalChoice('168h'), '168h')
  assert.equal(intervalChoice('72h'), 'custom')
})

test('theme defaults to dark and is applied to the document', () => {
  assert.equal(parseTheme(null), 'dark')
  assert.equal(parseTheme('solar'), 'dark')
  assert.equal(parseTheme('light'), 'light')
  assert.equal(otherTheme('dark'), 'light')
  assert.equal(loadTheme({ getItem: (k) => (k === themeKey ? 'light' : null), setItem: () => {} }), 'light')
  assert.equal(loadTheme({ getItem: () => { throw new Error('blocked') }, setItem: () => {} }), 'dark')
  const meta: string[] = []
  const doc = { documentElement: { dataset: {} as Record<string, string | undefined> }, querySelector: () => ({ setAttribute: (_: string, v: string) => void meta.push(v) }) }
  applyTheme('light', doc)
  assert.equal(doc.documentElement.dataset.theme, 'light')
  assert.deepEqual(meta, ['light'])
})

test('light theme text colours keep 4.5:1 contrast', () => {
  const css = readFileSync(new URL('../src/index.css', import.meta.url), 'utf8')
  const block = /html\[data-theme='light'\] \{([^}]*)\}/.exec(css)![1]
  const colour = Object.fromEntries([...block.matchAll(/--color-([\w-]+): #([0-9a-f]{6})/g)].map((m) => [m[1], m[2]]))
  const luminance = (hex: string) => [0, 2, 4].reduce((sum, i, n) => {
    const c = parseInt(hex.slice(i, i + 2), 16) / 255
    return sum + [0.2126, 0.7152, 0.0722][n] * (c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4)
  }, 0)
  const contrast = (a: string, b: string) => {
    const [hi, lo] = [luminance(colour[a]), luminance(colour[b])].sort((x, y) => y - x)
    return (hi + 0.05) / (lo + 0.05)
  }
  for (const text of ['fg', 'muted', 'accent', 'ok', 'warn', 'bad'])
    for (const ground of ['bg', 'surface', 'elevated']) assert.ok(contrast(text, ground) >= 4.5, `${text} on ${ground}: ${contrast(text, ground).toFixed(2)}`)
  assert.ok(contrast('on-accent', 'accent') >= 4.5)
})

test('setup, backups and diagnostics routes', () => {
  assert.deepEqual(parseHash('#/setup'), { page: 'setup', sub: '', canonical: '#/setup', redirected: false })
  assert.equal(hrefFor('setup'), '#/setup')
  assert.equal(titleFor('setup').fullTitle, 'Setup wizard')
  for (const sub of ['backups', 'diagnostics']) assert.deepEqual(parseHash(`#/system/${sub}`), { page: 'system', sub, canonical: `#/system/${sub}`, redirected: false })
  assert.equal(titleFor('system', 'backups').subTitle, 'Backups & recovery')
  assert.equal(titleFor('system', 'diagnostics').subTitle, 'Diagnostics & support')
})
