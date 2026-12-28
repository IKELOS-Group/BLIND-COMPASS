import { useState } from 'preact/hooks'
import { Copy } from './icons'

export function CopyButton({ text, label = 'Copy' }: { text: string; label?: string }) {
  const [state, setState] = useState('')
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text)
      setState('Copied')
    } catch {
      setState('Copy failed: select the text')
    }
  }
  return (
    <span class="inline-flex flex-wrap items-center gap-2">
      <button type="button" class="btn" onClick={() => void copy()}><Copy /> {label}</button>
      <span role="status" class="text-muted text-xs">{state}</span>
    </span>
  )
}

export const Command = ({ command }: { command: string }) => (
  <div class="space-y-1.5">
    <code class="bg-bg border-line-strong block rounded-md border px-2 py-1.5 font-mono text-xs [overflow-wrap:anywhere]">{command}</code>
    <CopyButton text={command} label="Copy command" />
  </div>
)

export function download(filename: string, content: string, type = 'application/octet-stream') {
  const url = URL.createObjectURL(new Blob([content], { type }))
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.append(a)
  a.click()
  a.remove()
  setTimeout(() => URL.revokeObjectURL(url), 10_000)
}
