import type { DNSRecord, Zone } from '../api'

export function fromBindRecords(zoneName: string, parsed: DNSRecord[], views: string[] = []): DNSRecord[] {
  const origin = zoneName.trim().replace(/\.+$/, '').toLowerCase()
  const suffix = '.' + origin
  return parsed.map((r) => {
    const owner = r.name.trim().replace(/\.+$/, '')
    const type = r.type.trim().toUpperCase()
    let value = r.value.trim()
    if (type === 'CNAME' || type === 'NS' || type === 'PTR') {
      const target = value.replace(/\.$/, '')
      if (target.toLowerCase().endsWith(suffix)) value = target.slice(0, -suffix.length)
    }
    const name = owner.toLowerCase() === origin ? '@' : owner.toLowerCase().endsWith(suffix) ? owner.slice(0, -suffix.length) : r.name.trim()
    return { name, type, ttl: r.ttl || 300, value, views: [...views] }
  })
}

function recordKey(r: DNSRecord) {
  const owner = (r.name.trim() || '@').toLowerCase()
  const type = r.type.trim().toUpperCase()
  const value = owner === '@' && type === 'SOA' ? '' : r.value.trim()
  const views = (r.views ?? []).slice().sort().join(',')
  return JSON.stringify([owner, type, value, views])
}

export function mergeBindRecords(existing: DNSRecord[], incoming: DNSRecord[], replace = false): { records: DNSRecord[]; added: number; skipped: number } {
  const records = replace ? [] : [...existing]
  const indexes = new Map<string, number>()
  records.forEach((r, i) => {
    const key = recordKey(r)
    if (!indexes.has(key)) indexes.set(key, i)
  })
  let added = 0
  let skipped = 0
  for (const r of incoming) {
    const key = recordKey(r)
    const i = indexes.get(key)
    if (i === undefined) {
      indexes.set(key, records.length)
      records.push(r)
      added++
    } else if (r.type.trim().toUpperCase() === 'SOA' && (r.name.trim() || '@') === '@' &&
      (records[i].value.trim() !== r.value.trim() || records[i].ttl !== r.ttl)) {
      records[i] = r
      added++
    } else {
      skipped++
    }
  }
  return { records, added, skipped }
}

export function formatBindZone(zone: Pick<Zone, 'name' | 'records'>, filterView = ''): string {
  const origin = zone.name.trim().replace(/\.+$/, '')
  const suffix = `.${origin.toLowerCase()}.`
  const records = (zone.records ?? []).filter((r) => !filterView || !r.views?.length || r.views.includes(filterView))
  const header = `$ORIGIN ${origin}.\n$TTL 300\n`
  if (!records.length) return header + '; No records\n'

  const owners = records.map((r) => {
    const owner = r.name.trim()
    if (!owner || owner.toLowerCase().replace(/\.+$/, '') === origin.toLowerCase()) return '@'
    return owner.toLowerCase().endsWith(suffix) ? owner.slice(0, -suffix.length) : owner
  })
  const ownerWidth = owners.reduce((width, name) => Math.max(width, name.length), 0)
  const lines = records.map((r, i) => {
    const type = r.type.trim().toUpperCase()
    const comment = !filterView && r.views?.length ? ` ; views: ${r.views.join(', ')}` : ''
    return `${owners[i].padEnd(ownerWidth)} ${String(r.ttl || 300).padStart(5)} IN ${type.padEnd(6)} ${r.value.trim()}${comment}`
  })
  return header + lines.join('\n') + '\n'
}
