import type { Listener, QueryEvent, Route, View } from '../api'

interface IpAddress { family: 4 | 6; value: bigint }
interface Cidr extends IpAddress { prefix: number }

const width = (family: IpAddress['family']) => family === 4 ? 32 : 128
const size = (cidr: Cidr) => 1n << BigInt(width(cidr.family) - cidr.prefix)
const end = (cidr: Cidr) => cidr.value + size(cidr)
const mapped = 0xffffn << 32n
const endMapped = mapped + (1n << 32n)
const isMapped = (ip: IpAddress) => ip.family === 6 && ip.value >= mapped && ip.value < endMapped

function ipv4(input: string): bigint | null {
  const octets = input.split('.')
  if (octets.length !== 4 || octets.some((octet) => !/^(0|[1-9]\d{0,2})$/.test(octet) || Number(octet) > 255)) return null
  return octets.reduce((value, octet) => (value << 8n) + BigInt(octet), 0n)
}

export function parseIp(input: string): IpAddress | null {
  if (typeof input !== 'string') return null
  const zone = input.indexOf('%')
  let address = zone === -1 ? input : input.slice(0, zone)
  if (!address.includes(':')) {
    const value = zone === -1 ? ipv4(address) : null
    return value === null ? null : { family: 4, value }
  }
  if (zone === input.length - 1) return null

  if (address.includes('.')) {
    const tail = address.lastIndexOf(':') + 1
    const value = ipv4(address.slice(tail))
    if (value === null) return null
    address = `${address.slice(0, tail)}${(value >> 16n).toString(16)}:${(value & 0xffffn).toString(16)}`
  }
  const halves = address.split('::')
  const groups = halves.flatMap((half) => half ? half.split(':') : [])
  if (halves.length > 2 || groups.some((group) => !/^[\da-f]{1,4}$/i.test(group))) return null
  if (halves.length === 1 ? groups.length !== 8 : groups.length >= 8) return null
  if (halves.length === 2) {
    const left = halves[0] ? halves[0].split(':').length : 0
    groups.splice(left, 0, ...Array<string>(8 - groups.length).fill('0'))
  }
  return { family: 6, value: groups.reduce((value, group) => (value << 16n) + BigInt(`0x${group}`), 0n) }
}

export function parseCidr(input: string): Cidr | null {
  if (typeof input !== 'string' || input.includes('%')) return null
  const [address, bits, extra] = input.split('/')
  if (extra !== undefined || !/^(0|[1-9]\d{0,2})$/.test(bits ?? '')) return null
  const ip = parseIp(address)
  const prefix = Number(bits)
  if (!ip || prefix > width(ip.family)) return null
  const cidr = { ...ip, prefix }
  const block = size(cidr)
  return { ...cidr, value: ip.value - ip.value % block }
}

// The daemon unmaps clients and IPv4-mapped prefixes of /96 or longer.
const unmap = (ip: IpAddress): IpAddress => isMapped(ip) ? { family: 4, value: ip.value - mapped } : ip
const viewCidr = (cidr: Cidr): Cidr => isMapped(cidr) && cidr.prefix >= 96
  ? { ...unmap(cidr), prefix: cidr.prefix - 96 }
  : cidr
const contains = (ip: IpAddress, cidr: Cidr) => ip.family === cidr.family && ip.value >= cidr.value && ip.value < end(cidr)

export function ipInCidr(clientIp: string, network: string): boolean {
  const ip = parseIp(clientIp)
  const cidr = parseCidr(network)
  return !!ip && !!cidr && contains(unmap(ip), viewCidr(cidr))
}

const viewRules = (views: readonly View[]) => views.map((view) => ({
  name: view.name,
  listeners: view.listeners ?? [],
  cidrs: view.client_cidrs?.length ? view.client_cidrs.flatMap((input) => {
    const cidr = parseCidr(input)
    return cidr ? [viewCidr(cidr)] : []
  }) : null,
}))

type Rule = ReturnType<typeof viewRules>[number]

function matchingView(rules: readonly Rule[], ip: IpAddress, listener: string): number {
  return rules.findIndex((v) => (!v.listeners.length || v.listeners.includes(listener)) &&
    (v.cidrs === null || v.cidrs.some((cidr) => contains(ip, cidr))))
}

function matchClient(rules: readonly Rule[], ip: IpAddress, listener: string, listeners: readonly Listener[]): number {
  if (listener) return matchingView(rules, ip, listener)
  // /simulate uses the first listener whose views admit the client, or the first listener if none do.
  for (const { name } of listeners) {
    const index = matchingView(rules, ip, name)
    if (index !== -1) return index
  }
  return listeners.length ? -1 : matchingView(rules, ip, '')
}

/** Return the first matching view index, or -1 if the client is unmatched. */
export function matchView(views: readonly View[], clientIp: string, listener: string, listeners: readonly Listener[] = []): number {
  const ip = parseIp(clientIp.trim())
  return ip ? matchClient(viewRules(views), unmap(ip), listener.trim(), listeners) : -1
}

function formatIp({ family, value }: IpAddress): string {
  if (family === 4) return [24n, 16n, 8n, 0n].map((shift) => String((value >> shift) & 255n)).join('.')
  const groups = Array.from({ length: 8 }, (_, i) => ((value >> BigInt(112 - i * 16)) & 0xffffn).toString(16))
  const address = groups.join(':')
  const runs = [...address.matchAll(/(?:^|(?<=:))0(?::0)+(?=:|$)/g)]
  const run = runs.reduce<RegExpMatchArray | undefined>((longest, next) => !longest || next[0].length > longest[0].length ? next : longest, undefined)
  if (run?.index === undefined) return address
  const left = address.slice(0, run.index).replace(/:$/, '')
  const right = address.slice(run.index + run[0].length).replace(/^:/, '')
  return `${left}::${right}`
}

const anyClientIps = ['192.0.2.10', '198.51.100.10', '203.0.113.10', '10.240.0.10', '172.30.0.10', '2001:db8::10']
const allNetworks: Cidr[] = [{ family: 4, value: 0n, prefix: 0 }, { family: 6, value: 0n, prefix: 0 }]

function sampleClients(cidr: Cidr): string[] {
  const count = size(cidr)
  const offsets = count <= 2n ? [0n, 1n] : [1n, 2n, 10n, count / 2n, count - 2n]
  return [...new Set(offsets)].filter((offset) => offset < count)
    .map((offset) => formatIp({ family: cidr.family, value: cidr.value + offset }))
}

// A free range can start at the target's base or directly after an earlier range.
function boundaryClients(networks: readonly Cidr[], earlier: readonly Rule[]): string[] {
  const boundaries = [
    { family: 6 as const, value: endMapped },
    ...earlier.flatMap((rule) => (rule.cidrs ?? []).map((cidr) => ({ family: cidr.family, value: end(cidr) }))),
  ]
  return networks.flatMap((cidr) => [cidr, ...boundaries.filter((ip) => contains(ip, cidr))])
    .filter((ip) => !isMapped(ip)).map(formatIp)
}

export interface ViewPreset { name: string; index: number; clientIp: string; listener: string; shadowedBy?: string }

export function buildViewPresets(views: readonly View[], listeners: readonly Listener[]): ViewPreset[] {
  const rules = viewRules(views)
  return rules.map(({ name, listeners: names, cidrs }, index) => {
    const choices = names.length ? names : ['', ...listeners.map((listener) => listener.name)]
    const samples = cidrs?.flatMap(sampleClients) ?? anyClientIps
    let shadowed: ViewPreset | undefined
    function tryClients(clients: readonly string[]): ViewPreset | undefined {
      for (const clientIp of new Set(clients)) {
        const ip = parseIp(clientIp)
        if (!ip || isMapped(ip)) continue
        for (const listener of choices) {
          const preset = { name, index, clientIp, listener }
          const first = matchClient(rules, ip, listener.trim(), listeners)
          if (first === index) return preset
          if (!shadowed && first >= 0 && first < index) shadowed = { ...preset, shadowedBy: rules[first].name }
        }
      }
    }
    return tryClients(samples) ?? tryClients(boundaryClients(cidrs ?? allNetworks, rules.slice(0, index))) ?? shadowed ??
      { name, index, clientIp: samples[0] ?? anyClientIps[0], listener: choices[0] }
  })
}

export function parseRrLine(raw: string) {
  const match = /^((?:\\.|[^\s\\])+)\s+(\d+)\s+([a-z][a-z\d]*)\s+([a-z][a-z\d]*)\s+(.+)$/i.exec(raw.trim())
  const [, name = '', ttl = '', cls = '', type = '', data = ''] = match ?? []
  return { name, ttl, cls, type, data, raw }
}

export interface SimResult {
  event: Pick<QueryEvent, 'view' | 'listener' | 'rcode' | 'source' | 'rule' | 'list' | 'protection' | 'ms' | 'do' | 'cd' | 'ad' | 'ede'> & {
    route?: Pick<Route, 'tunnel_name' | 'relay' | 'resolver'>
  }
  dropped: boolean
  answer: string[]
  authority: string[]
}

type Answer = Pick<SimResult, 'dropped' | 'answer'> & { event: Pick<QueryEvent, 'rcode' | 'view' | 'source'> }

const normalized = (answer: readonly string[]) => answer.map((line) => {
  const { name, cls, type, data, raw } = parseRrLine(line)
  return name ? [name, cls, type, data].join(' ') : raw.trim()
}).sort()

function outcome(code: string) {
  switch (code) {
    case 'DROPPED': return 'was dropped'
    case 'REFUSED': return 'was refused'
    case 'NOERROR': return 'resolved NOERROR'
    default: return `returned ${code}`
  }
}

export function compareSimResults(a: Answer, b: Answer): { sameAnswer: boolean; summary: string } {
  const codeA = a.dropped ? 'DROPPED' : a.event.rcode
  const codeB = b.dropped ? 'DROPPED' : b.event.rcode
  const sameVerdict = a.dropped === b.dropped && a.event.rcode === b.event.rcode
  const sameAnswer = sameVerdict && JSON.stringify(normalized(a.answer)) === JSON.stringify(normalized(b.answer))
  if (!sameVerdict) return { sameAnswer, summary: `Client B ${outcome(codeB)} while Client A ${outcome(codeA)}` }

  const same = codeA === 'NOERROR' ? 'Same answer' : `Same result (${codeA})`
  if (a.event.view !== b.event.view) {
    const views = `${a.event.view || 'unmatched'} vs ${b.event.view || 'unmatched'}`
    return { sameAnswer, summary: sameAnswer ? `${same} via different views` : `Different views matched (${views}) and answers differ` }
  }
  if (a.event.source !== b.event.source) {
    const sources = `${a.event.source || 'unknown'} vs ${b.event.source || 'unknown'}`
    return { sameAnswer, summary: sameAnswer ? `${same} via different sources (${sources})` : `Different sources (${sources}) and answers differ` }
  }
  return { sameAnswer, summary: sameAnswer ? same : 'Answers differ' }
}
