import { useEffect, useRef, useState } from 'preact/hooks'
import { APIError, auth, call } from '../api'
import type { ArchiveFilter, ArchiveStatus } from '../logic/archive'
import {
  askIsOpen,
  createAskParser,
  describeQuery,
  querySearchHash,
  questionLimit,
  toolLabels,
  trimAssistantText,
  trimHistory,
  withAskOpen,
  type AssistantQuery,
  type AssistantStatus,
  type AssistantTurn,
} from '../logic/assistant'
import { hrefFor } from '../logic/nav'
import { Field, Note } from '../ui'

type AskNotice = {
  kind: 'error' | 'notice'
  text: string
  settings?: 'assistant' | 'archive'
}
type AskResult = { kind: 'answer'; text: string } | AskNotice

interface Exchange {
  question: string
  queries: AssistantQuery[]
  result?: AskResult
}

const assistantDisabled: AskNotice = { kind: 'notice', text: 'The Assistant is not enabled.', settings: 'assistant' }
const archiveDisabled: AskNotice = { kind: 'notice', text: 'The Lookup Archive is not enabled.', settings: 'archive' }
const archiveUnreachable: AskNotice = { kind: 'error', text: 'The Lookup Archive is unreachable.' }
const incomplete: AskResult = { kind: 'error', text: 'The Assistant connection ended before it sent an answer or an error.' }

async function rejectedAsk(response: Response, signal: AbortSignal): Promise<AskResult> {
  if (response.status === 401) {
    auth.onExpired()
    return { kind: 'error', text: 'Your session has expired.' }
  }
  if (response.status === 429) return { kind: 'notice', text: 'Another ask is running on this Node.' }
  if (response.status !== 400 && response.status !== 409 && response.status !== 503) {
    return { kind: 'error', text: `The Node could not start the ask (HTTP ${response.status}).` }
  }
  const data = await response.json().catch(() => null)
  const error = typeof data?.error === 'string' ? data.error : ''
  if (response.status === 400) return { kind: 'error', text: `The Node rejected the ask as invalid. ${error}`.trim() }
  if (response.status === 503) return /^Assistant\b/i.test(error) ? { kind: 'error', text: error } : archiveUnreachable
  if (/\barchive\b/i.test(error)) return archiveDisabled
  if (/\bassistant\b/i.test(error)) return assistantDisabled

  const assistant = await call<AssistantStatus>('GET', '/assistant/status', { signal }).catch(() => undefined)
  if (assistant?.enabled === false) return assistantDisabled
  const disabled = await call<ArchiveStatus>('GET', '/archive/status', { signal }).then(
    (status) => !status.enabled,
    (e: unknown) => e instanceof APIError && e.status === 409,
  )
  if (disabled) return archiveDisabled
  return { kind: 'notice', text: error || 'The Node could not start the ask. Check whether the Assistant and Lookup Archive are enabled.' }
}

async function readAsk(response: Response, onQuery: (query: AssistantQuery) => void): Promise<AskResult> {
  const reader = response.body?.getReader()
  if (!reader) return incomplete
  const parser = createAskParser()
  const decoder = new TextDecoder()
  try {
    while (true) {
      const { done, value } = await reader.read()
      try {
        const part = done ? parser.finish(decoder.decode()) : parser.push(decoder.decode(value, { stream: true }))
        for (const event of part) {
          if (event.type === 'answer') return { kind: 'answer', text: event.text }
          if (event.type === 'error') {
            const text = /^(?:model )?unreachable[.!]?$/i.test(event.error.trim())
              ? 'The Assistant could not reach the model.'
              : `The Assistant could not answer. ${event.error}`.trim()
            return { kind: 'error', text }
          }
          onQuery(event)
        }
      } catch {
        return { kind: 'error', text: 'The Assistant sent an invalid response.' }
      }
      if (done) return incomplete
    }
  } finally {
    void reader.cancel().catch(() => {})
    reader.releaseLock()
  }
}

function QueryRun({ query }: { query: AssistantQuery }) {
  return (
    <li class="border-line rounded-md border p-2">
      <p class="font-medium">{toolLabels[query.tool]}</p>
      <p class="text-muted">{describeQuery(query)}</p>
      <div class="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1">
        {query.error !== undefined
          ? <span class="text-bad">Query failed. {query.error}</span>
          : <span>{query.rows.toLocaleString()} {query.rows === 1 ? 'row' : 'rows'}</span>}
        <a class="btn btn-sm no-underline" href={withAskOpen(querySearchHash(query), true)}>Open in Search</a>
      </div>
    </li>
  )
}

function AskNoticeMessage({ notice }: { notice: AskNotice }) {
  return (
    <Note tone={notice.kind === 'error' ? 'bad' : 'warn'}>
      {notice.text}
      {notice.settings && (
        <a class="mt-1 block underline" href={hrefFor('system', notice.settings)}>
          Open System → {notice.settings === 'assistant' ? 'Assistant' : 'Lookup Archive'}
        </a>
      )}
    </Note>
  )
}

function QuestionResult({ exchange }: { exchange: Exchange }) {
  const { question, queries, result } = exchange
  return (
    <li class="border-line space-y-2 border-b pb-3 [overflow-wrap:anywhere]">
      <p class="whitespace-pre-wrap"><b>Question</b>{'\n'}{question}</p>
      {queries.length > 0 && (
        <ol class="space-y-1.5" aria-label="Queries run">
          {queries.map((query) => <QueryRun key={query.n} query={query} />)}
        </ol>
      )}
      {!result ? <p class="text-muted">Waiting for the Assistant…</p> : result.kind === 'answer' ? (
        <p class="whitespace-pre-wrap"><b>Answer</b>{'\n'}{result.text}</p>
      ) : <AskNoticeMessage notice={result} />}
    </li>
  )
}

export function AskPanel({ filter, archiveProblem }: {
  filter: () => ArchiveFilter | undefined
  archiveProblem?: 'disabled' | 'unreachable'
}) {
  const [open, setOpen] = useState(() => askIsOpen(location.hash))
  const [availability, setAvailability] = useState<'checking' | 'enabled' | 'disabled' | 'unknown'>('checking')
  const [question, setQuestion] = useState('')
  const [exchanges, setExchanges] = useState<Exchange[]>([])
  const active = useRef<AbortController | null>(null)
  const running = exchanges.length > 0 && !exchanges.at(-1)?.result
  const text = trimAssistantText(question)
  const tooLong = [...text].length > questionLimit
  const notice = availability === 'disabled' ? assistantDisabled
    : archiveProblem === 'disabled' ? archiveDisabled
    : archiveProblem === 'unreachable' ? archiveUnreachable : undefined
  const blocked = availability === 'checking' || !!notice

  useEffect(() => {
    if (!open) {
      setAvailability('checking')
      return
    }
    let pending: AbortController | undefined
    const load = async (background: boolean) => {
      pending?.abort()
      const controller = new AbortController()
      pending = controller
      setAvailability('checking')
      try {
        const status = await call<AssistantStatus>('GET', '/assistant/status', { background, signal: controller.signal })
        if (!controller.signal.aborted) setAvailability(status.enabled ? 'enabled' : 'disabled')
      } catch {
        if (!controller.signal.aborted) setAvailability('unknown')
      }
    }
    const refresh = () => {
      if (askIsOpen(location.hash)) void load(true)
    }
    void load(false)
    addEventListener('config-changed', refresh)
    return () => {
      pending?.abort()
      removeEventListener('config-changed', refresh)
    }
  }, [open])

  useEffect(() => {
    const onHash = () => setOpen(askIsOpen(location.hash))
    addEventListener('hashchange', onHash)
    return () => {
      removeEventListener('hashchange', onHash)
      active.current?.abort()
      active.current = null
    }
  }, [])

  const toggle = () => {
    history.replaceState(null, '', withAskOpen(location.hash, !open))
    setOpen(!open)
  }

  const reset = () => {
    active.current?.abort()
    active.current = null
    setExchanges([])
    setQuestion('')
  }

  const ask = async () => {
    if (blocked || !text || tooLong || active.current) return
    const previous = exchanges.filter(({ result }) => result?.kind === 'answer')
    const history = trimHistory(previous.flatMap(({ question, result }): AssistantTurn[] => result?.kind === 'answer'
      ? [{ role: 'user', content: question }, { role: 'assistant', content: result.text }]
      : []))
    const controller = new AbortController()
    active.current = controller
    const updateExchange = (update: (exchange: Exchange) => Exchange) => {
      if (active.current === controller) setExchanges((all) => [...all.slice(0, -1), update(all[all.length - 1])])
    }
    setExchanges([...previous, { question: text, queries: [] }])
    setQuestion('')

    let result: AskResult
    try {
      const headers: Record<string, string> = { 'Content-Type': 'application/json', Accept: 'application/x-ndjson' }
      if (auth.csrf) headers['X-CSRF-Token'] = auth.csrf
      const response = await fetch('/api/v1/assistant/ask', {
        method: 'POST', headers, body: JSON.stringify({ question: text, filter: filter(), history }), signal: controller.signal,
      })
      result = response.ok
        ? await readAsk(response, (query) => updateExchange((exchange) => ({ ...exchange, queries: [...exchange.queries, query] })))
        : await rejectedAsk(response, controller.signal)
    } catch {
      result = { kind: 'error', text: 'A network error interrupted the ask. Check your connection to this Node and try again.' }
    }
    if (active.current !== controller) return
    if (controller.signal.aborted) result = { kind: 'notice', text: 'Ask stopped.' }
    updateExchange((exchange) => ({ ...exchange, result }))
    active.current = null
    if (result.kind !== 'answer') setQuestion(text)
  }

  return (
    <section class="pane border-line mb-3 min-w-0 rounded-lg border" aria-label="Ask">
      <header class="pane-head justify-between">
        <h2>Ask</h2>
        <button type="button" class="btn btn-sm" aria-expanded={open} aria-controls="search-ask-panel" onClick={toggle}>
          {open ? 'Hide Ask' : 'Ask the Assistant'}
        </button>
      </header>
      <div id="search-ask-panel" hidden={!open}>
        {open && (
          <div class="space-y-3 p-3.5">
            <ol class="space-y-3 empty:hidden" aria-label="Conversation" aria-live="polite">
              {exchanges.map((exchange, index) => <QuestionResult key={index} exchange={exchange} />)}
            </ol>
            {notice && <AskNoticeMessage notice={notice} />}
            {availability === 'checking' && !notice && <p class="text-muted" role="status">Checking Assistant status…</p>}
            {availability === 'unknown' && !notice && <Note tone="warn">Could not check whether the Assistant is enabled.</Note>}
            <form class="space-y-2" onSubmit={(e) => { e.preventDefault(); void ask() }}>
              <Field label="Question for the Assistant" hint="The current Search filters are given to the Assistant as context.">
                <textarea rows={3} value={question} disabled={running || blocked} onInput={(e) => setQuestion(e.currentTarget.value)} />
              </Field>
              {tooLong && <Note tone="warn">Enter a question of 2,000 characters or fewer.</Note>}
              <div class="flex flex-wrap gap-2">
                <button class="btn btn-primary" type="submit" disabled={running || blocked || tooLong || !text}>Ask</button>
                {running && <button class="btn" type="button" onClick={() => active.current?.abort()}>Stop</button>}
                <button class="btn" type="button" disabled={!exchanges.length && !question} onClick={reset}>New conversation</button>
              </div>
            </form>
          </div>
        )}
      </div>
    </section>
  )
}
