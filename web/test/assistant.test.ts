import assert from 'node:assert/strict'
import { test } from 'node:test'
import { buildArchiveFilter, parseSearchURL, resolveNewSince } from '../src/logic/archive.ts'
import {
  askIsOpen,
  createAskParser,
  describeQuery,
  querySearchHash,
  trimHistory,
  withAskOpen,
  type AssistantQuery,
  type AssistantTurn,
} from '../src/logic/assistant.ts'

const query: AssistantQuery = {
  type: 'query', n: 1, tool: 'search', request: { filter: { nodes: null, name: 'example.com', name_match: 'suffix' }, limit: 5 }, rows: 0,
}

test('Ask NDJSON parses split lines, blank lines, CRLF, and a final line without a newline', () => {
  const parser = createAskParser()
  const line = JSON.stringify(query)
  const answer = { type: 'answer', text: 'First line\nSecond line: <b>plain text</b>', rounds: 2, queries: 1 }
  assert.deepEqual([...parser.push(`\n${line.slice(0, 16)}`)], [])
  assert.deepEqual([...parser.push(`${line.slice(16)}\r\n\n${JSON.stringify(answer)}`)], [query])
  assert.deepEqual([...parser.finish()], [answer])
  assert.deepEqual([...parser.finish()], [])
})

test('Ask NDJSON preserves tool failures and the terminal error', () => {
  const parser = createAskParser()
  const failed = { type: 'query', n: 1, tool: 'series', request: { step_seconds: 0 }, error: 'step_seconds must be at least 60' }
  const terminal = { type: 'error', error: 'unreachable' }
  assert.deepEqual([...parser.push(`${JSON.stringify(failed)}\n${JSON.stringify(terminal)}\n`)], [failed, terminal])
  assert.throws(() => [...parser.push('{invalid json}\n')], SyntaxError)
  assert.throws(() => [...parser.push('{"type":"answer"}\n')], /Invalid Assistant response line/)
})

test('query descriptions include the time window, matching mode, filters, and supported grouping in words', () => {
  assert.equal(describeQuery(query), 'Last 24 hours · Name (suffix): example.com')
  const description = describeQuery({
    ...query, tool: 'new', request: {
      by: 'registered_domain', since: '2026-12-27T00:00:00Z', filter: {
        from: '0001-01-01T00:00:00Z', to: '2026-12-28T00:00:00Z', sources: ['blocked'], view: 'Office',
      },
    },
  })
  assert.equal(description, '24 hours ending 2026-12-28 00:00:00 UTC · View: Office · Result: Blocked · Grouped by registered domain · First seen since 2026-12-27 00:00:00 UTC')
})

test('Open in Search round-trips archive filters through the Search URL serializer', () => {
  const filter = {
    from: '2026-12-27T01:30:00Z', to: '2026-12-28T08:00:00Z', nodes: ['Primary Node', 'Secondary Node'],
    client: '192.0.2.4', client_cidr: '192.0.2.0/24', view: 'Office', name: 'a[&?]b', name_match: 'regex',
    types: ['A', 'AAAA'], rcodes: ['NOERROR', 'NXDOMAIN'], sources: ['blocked', 'local'],
    rule: 'rule', list: 'list', protection: 'protect', answer: '2001:db8::1', route: 'example.net',
  } as const
  const requestFilter = { ...filter, nodes: [...filter.nodes], types: [...filter.types], rcodes: [...filter.rcodes], sources: [...filter.sources] }
  const hash = querySearchHash({ ...query, request: { filter: requestFilter } })
  assert.match(hash, /^#\/search\?range=custom&/)
  assert.match(hash, /(?:\?|&)name=a%5B%26%3F%5Db(?:&|$)/)
  assert.deepEqual(buildArchiveFilter(parseSearchURL(hash)), {
    ...requestFilter, from: '2026-12-27T01:30:00.000Z', to: '2026-12-28T08:00:00.000Z',
  })
  const cidrOnly = querySearchHash({ ...query, request: { filter: { client_cidr: '2001:db8::/32' } } })
  assert.equal(parseSearchURL(cidrOnly).client, '2001:db8::/32')
})

test('query URLs select a matching Search view when one exists', () => {
  const since = '2026-12-27T00:00:00Z'
  const newState = parseSearchURL(querySearchHash({ ...query, tool: 'new', request: { by: 'client', since } }))
  assert.equal(newState.tab, 'new')
  assert.equal(newState.newBy, 'client')
  assert.equal(newState.newSince, 'custom')
  assert.equal(newState.newSinceAt, since)
  const top = parseSearchURL(querySearchHash({ ...query, tool: 'top', request: { by: 'protection' } }))
  assert.equal(top.tab, 'decided')
  assert.equal(top.decidedBy, 'protection')
  assert.equal(parseSearchURL(querySearchHash({ ...query, tool: 'series', request: { by: 'view' } })).seriesBy, 'view')
  assert.equal(querySearchHash({ ...query, tool: 'top', request: { by: 'rcode' } }), '#/search')
})

test('replayed query bounds round up to archive milliseconds before Search parses them', () => {
  const filter = { from: '2026-12-27T23:59:59.999000001Z', to: '2026-12-28T02:00:00.000123+01:00' }
  const state = parseSearchURL(querySearchHash({
    ...query, tool: 'new', request: { filter, by: 'client', since: '2026-12-28T00:30:00.54321Z' },
  }))
  assert.deepEqual(buildArchiveFilter(state), { from: '2026-12-28T00:00:00.000Z', to: '2026-12-28T01:00:00.001Z' })
  assert.equal(resolveNewSince(state).sinceISO, '2026-12-28T00:30:00.544Z')

  const aligned = parseSearchURL(querySearchHash({ ...query, request: {
    filter: { from: '2026-12-28T00:00:00.001000Z', to: '2026-12-28T00:01:00.002Z' },
  } }))
  assert.equal(aligned.from, '2026-12-28T00:00:00.001Z')
  assert.equal(aligned.to, '2026-12-28T00:01:00.002Z')
})

test('replayed bounds preserve an empty millisecond interval', () => {
  const state = parseSearchURL(querySearchHash({ ...query, request: {
    filter: { from: '2026-12-28T00:00:00.000123Z', to: '2026-12-28T00:00:00.000456Z' },
  } }))
  assert.equal(state.from, '2026-12-28T00:00:00.001Z')
  assert.equal(state.from, state.to)
})

test('Ask keeps only the disclosure state in the URL and preserves Search filters', () => {
  const hash = querySearchHash(query)
  assert.equal(askIsOpen(hash), false)
  const opened = withAskOpen(hash, true)
  assert.equal(opened, `${hash}&ask=1`)
  assert.equal(askIsOpen(opened), true)
  assert.equal(askIsOpen('#/search?ask=0'), false)
  assert.deepEqual(parseSearchURL(opened), parseSearchURL(hash))
  assert.equal(withAskOpen(opened, false), hash)
  assert.equal(withAskOpen('#/search?ask=1', false), '#/search')
})

test('history preserves the newest ten messages and caps each at 8,000 Unicode characters', () => {
  const history: AssistantTurn[] = Array.from({ length: 12 }, (_, i) => ({
    role: i % 2 === 0 ? 'user' : 'assistant', content: i === 11 ? '🍊'.repeat(8001) : `Turn ${i}`,
  }))
  const trimmed = trimHistory(history)
  assert.equal(trimmed.length, 10)
  assert.deepEqual(trimmed.slice(0, -1), history.slice(2, -1))
  assert.deepEqual(trimmed.at(-1), { role: 'assistant', content: '🍊'.repeat(8000) })
  assert.equal([...history[11].content].length, 8001)
  assert.deepEqual(trimHistory([]), [])
})

test('history trims before truncating and drops blank turns without using a history slot', () => {
  const earlier: AssistantTurn[] = Array.from({ length: 9 }, (_, i) => ({ role: 'user', content: `Turn ${i}` }))
  const history: AssistantTurn[] = [
    ...earlier,
    { role: 'assistant', content: ' '.repeat(8_000) + 'OK  \n' },
    { role: 'assistant', content: '\n \u0085\t' },
  ]
  assert.deepEqual(trimHistory(history), [...earlier, { role: 'assistant', content: 'OK' }])
})

test('client hostname filters and groupings replay in Search', () => {
  const filter = { client_name: 'laptop.lan' }
  const found: AssistantQuery = { type: 'query', n: 1, tool: 'search', request: { filter }, rows: 1 }
  assert.equal(parseSearchURL(querySearchHash(found)).clientName, 'laptop.lan')
  assert.equal(describeQuery(found), 'Last 24 hours · Client hostname: laptop.lan')

  for (const [by, words] of [['client', 'client'], ['client_name', 'client hostname'], ['client_identity', 'client']] as const) {
    const top: AssistantQuery = { type: 'query', n: 1, tool: 'top', request: { by }, rows: 1 }
    const parsed = parseSearchURL(querySearchHash(top))
    assert.equal(parsed.tab, 'top-clients')
    assert.equal(parsed.clientsBy, by)
    assert.equal(describeQuery(top), `Last 24 hours · Grouped by ${words}`)
  }

  const fresh: AssistantQuery = { type: 'query', n: 1, tool: 'new', request: { by: 'client_name', since: '2026-12-27T00:00:00Z' }, rows: 1 }
  const state = parseSearchURL(querySearchHash(fresh))
  assert.equal(state.tab, 'new')
  assert.equal(state.newBy, 'client_name')
})
