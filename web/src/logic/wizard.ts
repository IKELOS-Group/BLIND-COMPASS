// The setup wizard's state, gating and wording. No browser needed.
import type { LANConfirmRequest, OnboardingState, OnboardingStepID } from '../api.ts'
import { parseCidr, parseIp } from './cidr.ts'

export const wizardSteps: readonly { id: OnboardingStepID; title: string }[] = [
  { id: 'welcome', title: 'Welcome & preflight' },
  { id: 'vpn', title: 'VPN' },
  { id: 'dns_privacy', title: 'LAN DNS & privacy' },
  { id: 'device_test', title: 'Test one device' },
  { id: 'router', title: 'Whole network' },
]

const indexOf = (id: string | undefined) => wizardSteps.findIndex((s) => s.id === id)

export function stepDone(state: OnboardingState, id: OnboardingStepID): boolean {
  const listed = !!state.completed_steps?.includes(id)
  switch (id) {
    case 'welcome': return listed || state.vpn_verified || state.lan_dns_confirmed || state.completed
    case 'vpn': return state.vpn_verified
    case 'dns_privacy': return state.lan_dns_confirmed
    case 'device_test': return state.device_verified
    case 'router': return state.completed && state.device_verified
  }
}

/** Why a step cannot be opened yet; empty when it can. */
export function stepBlocked(state: OnboardingState, id: OnboardingStepID): string {
  switch (id) {
    case 'welcome':
    case 'vpn': return ''
    case 'dns_privacy': return state.vpn_verified ? '' : 'Verify a lookup through the VPN first.'
    case 'device_test': return state.lan_dns_confirmed ? stepBlocked(state, 'dns_privacy') : 'Confirm and enable LAN DNS first.'
    case 'router': return state.device_verified ? '' : 'Verify one device before changing your router.'
  }
}

/** The step to show: the one asked for, else the saved one, falling back to the latest that is open. */
export function currentStep(state: OnboardingState, asked?: string): OnboardingStepID {
  let i = indexOf(asked)
  if (i < 0) i = indexOf(state.current_step)
  if (i < 0) i = wizardSteps.findIndex((s) => !stepDone(state, s.id))
  if (i < 0) i = wizardSteps.length - 1
  while (i > 0 && stepBlocked(state, wizardSteps[i].id)) i--
  return wizardSteps[i].id
}

export const nextStep = (id: OnboardingStepID): OnboardingStepID => wizardSteps[Math.min(indexOf(id) + 1, wizardSteps.length - 1)].id

export const completing = (state: OnboardingState, id: OnboardingStepID): string[] => [...new Set([...(state.completed_steps ?? []), id])]

export const resumeText = (remaining: number) => `Setup wizard in progress (${remaining} step${remaining === 1 ? '' : 's'} remaining)`

/** Only a landing on the default page is redirected; a link to anywhere else is followed. */
export const shouldAutoResume = (initialHash: string, active: boolean) => active && ['', '#', '#/', '#/overview'].includes(initialHash)

/** "ip:port" or "[v6]:port" split apart; a bare address has no port. */
export function splitAddress(address: string): { ip: string; port?: number } {
  const m = /^\[(.+)\]:(\d+)$/.exec(address) ?? /^([^:]+):(\d+)$/.exec(address)
  return m ? { ip: m[1], port: Number(m[2]) } : { ip: address.replace(/^\[|\]$/g, '') }
}

export const validPort = (port: number) => Number.isInteger(port) && port > 0 && port < 65536

/** WireGuard endpoints must be a literal address and a port. */
export function isEndpoint(value: string): boolean {
  const { ip, port } = splitAddress(value.trim())
  return port !== undefined && validPort(port) && !!parseIp(ip)
}

const text = (value: bigint, family: 4 | 6) => {
  if (family === 4) return [24n, 16n, 8n, 0n].map((s) => String((value >> s) & 255n)).join('.')
  const groups = Array.from({ length: 8 }, (_, i) => ((value >> BigInt((7 - i) * 16)) & 0xffffn).toString(16))
  return groups.join(':').replace(/\b0(:0)+\b/, ':').replace(/:{3,}/, '::')
}

/** A single device given as a bare address, written as a network. */
export function asCidr(input: string): string {
  const ip = input.includes('/') ? null : parseIp(input)
  return ip ? `${input}/${ip.family === 4 ? 32 : 128}` : input
}

/** A network in words: which addresses it lets ask. */
export function describeCidr(input: string): string {
  const cidr = parseCidr(asCidr(input))
  if (!cidr) return `${input}: not a valid address or network`
  if (cidr.prefix === 0) return `${input}: every IPv${cidr.family} address, including the whole internet`
  const count = 1n << BigInt((cidr.family === 4 ? 32 : 128) - cidr.prefix)
  if (count === 1n) return `${input}: one device, ${text(cidr.value, cidr.family)}`
  const range = `${text(cidr.value, cidr.family)} to ${text(cidr.value + count - 1n, cidr.family)}`
  return cidr.family === 4 ? `${input}: ${count.toLocaleString('en-US')} addresses, ${range}` : `${input}: ${range}`
}

/** What stops the LAN DNS choice from being sent; empty when nothing does. */
export function lanProblem(r: LANConfirmRequest): string {
  if (!parseIp(r.listen_ip)) return 'Enter the IP address of this machine on your home network.'
  if (['0.0.0.0', '::'].includes(r.listen_ip)) return 'Use one explicit address, not a wildcard.'
  if (!validPort(r.port)) return 'The port must be between 1 and 65535.'
  if (!r.allowed_cidrs.length) return 'Allow at least one network or device.'
  const bad = r.allowed_cidrs.find((c) => !parseCidr(asCidr(c)))
  if (bad) return `${bad} is not a valid address or network.`
  if (r.query_history_mode === 'persistent' && !(Number.isInteger(r.retention_days) && r.retention_days! >= 1)) return 'Retention must be at least one day.'
  return r.confirmed ? '' : 'Tick the confirmation box.'
}

export type Platform = 'windows' | 'macos' | 'linux' | 'android' | 'ios'
export const platforms: readonly [Platform, string][] = [['windows', 'Windows'], ['macos', 'macOS'], ['linux', 'Linux'], ['android', 'Android'], ['ios', 'iPhone / iPad']]
export const parsePlatform = (value: string | undefined): Platform => platforms.find(([id]) => id === value)?.[0] ?? 'windows'

/** How to point one device at Blind Compass, and how to put it back. */
export function deviceSteps(platform: Platform, ip: string, previous: string): { use: string[]; undo: string[] } {
  const was = previous.trim() || 'the setting you wrote down'
  switch (platform) {
    case 'windows': return {
      use: ['Open Settings, then Network & internet, then Wi-Fi or Ethernet, then your connection.', 'Next to “DNS server assignment” choose Edit, then Manual, and turn on IPv4.', `Enter ${ip} as the preferred DNS server, leave the alternate empty, and save.`, 'If IPv6 is on for this connection, set it so lookups cannot go around Blind Compass.'],
      undo: ['Open the same “DNS server assignment” setting and choose Edit.', `Restore: ${was}. For automatic settings, choose “Automatic (DHCP)”.`, 'Save, then turn Wi-Fi off and on.'],
    }
    case 'macos': return {
      use: ['Open System Settings, then Network, then your connection, then Details.', 'Choose DNS. Note any listed servers first.', `Add ${ip} and remove the other servers, then choose OK.`],
      undo: ['Open the same DNS list.', `Remove ${ip}, then restore: ${was}. For automatic settings, leave the list empty.`, 'Choose OK, then turn Wi-Fi off and on.'],
    }
    case 'linux': return {
      use: ['In your desktop network settings, open the connection and its IPv4 tab.', `Turn off automatic DNS, enter ${ip}, and apply.`, 'Reconnect. With NetworkManager on the command line, use nmcli to set ipv4.dns and ipv4.ignore-auto-dns on the connection.'],
      undo: ['Open the same IPv4 tab.', `Restore: ${was}. For automatic settings, turn automatic DNS back on.`, 'Apply, then reconnect.'],
    }
    case 'android': return {
      use: ['Turn “Private DNS” off or to Automatic for this test (Settings, Network & internet).', 'Open Settings, then Wi-Fi, then your network’s details, then edit.', `Change IP settings to Static, keep the current address and gateway, and set DNS 1 and DNS 2 to ${ip}.`],
      undo: ['Edit the same network and set IP settings back to DHCP (or forget the network and join again).', `Restore: ${was}.`, 'Turn “Private DNS” back to what it was.'],
    }
    case 'ios': return {
      use: ['Open Settings, then Wi-Fi, then the (i) next to your network.', 'Choose Configure DNS, then Manual.', `Delete the listed servers, add ${ip}, and save.`, 'iCloud Private Relay or another VPN on the device can bypass this setting; turn it off for the test.'],
      undo: ['Open the same Configure DNS screen.', `Restore: ${was}. For automatic settings, choose Automatic.`, 'Save, and turn Private Relay back on if you use it.'],
    }
  }
}
