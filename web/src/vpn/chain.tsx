import { useState } from 'preact/hooks'
import { broken, type Diagnosis, type Fix, type StepState } from '../logic/diagnose'

const tone: Record<StepState, string> = {
  ok: 'border-ok', bad: 'border-bad bg-bad/10', busy: 'border-warn bg-warn/10', wait: 'border-line-strong',
}
const word: Record<StepState, string> = { ok: 'working', bad: 'failed', busy: 'in progress', wait: 'waiting' }
const mark: Record<StepState, string> = { ok: '✓', bad: '✕', busy: '…', wait: '·' }
const colour: Record<StepState, string> = { ok: 'text-ok', bad: 'text-bad', busy: 'text-warn', wait: 'text-muted' }

export function Chain({ d, onFix, busy, sharedReadOnly }: { d: Diagnosis; onFix: (f: Fix) => void; busy: boolean; sharedReadOnly: boolean }) {
  const p = d.problem
  const [open, setOpen] = useState(false)
  const fine = !p && d.steps.every((s) => s.state === 'ok')
  return (
    <div class="chain-area">
      {fine && (
        <button type="button" class="border-ok bg-bg rail:hidden flex min-h-11 w-full cursor-pointer items-center gap-2 border-b border-l-3 px-3 text-left font-semibold -outline-offset-2" aria-expanded={open} onClick={() => setOpen(!open)}>
          <span aria-hidden="true" class="text-ok w-3 text-center">✓</span>
          DNS working · {d.steps.length} of {d.steps.length}
          <span aria-hidden="true" class="text-muted ml-auto">{open ? '▾' : '▸'}</span>
        </button>
      )}
      <ol class={`chain ${fine && !open ? 'chain-folded' : ''}`} aria-label="Chain">
        {d.steps.map((s) => (
          <li class={`chain-step ${tone[s.state]}`}>
            <span class="flex items-center gap-2 font-semibold">
              <span aria-hidden="true" class={`w-3 text-center ${colour[s.state]}`}>
                {mark[s.state]}
              </span>
              {s.label}
              <span class="sr-only">: {word[s.state]}</span>
            </span>
            <span class={`chain-value ${s.state === 'bad' || s.state === 'busy' ? colour[s.state] : 'text-muted'}`} title={s.value}>
              {s.value}
            </span>
          </li>
        ))}
      </ol>
      <p class="sr-only" role="status">
        {p ? (p.title ?? broken[p.step]) : ''}
      </p>
      {p && (
        <div class="border-bad bg-bad/10 flex flex-wrap items-center gap-x-4 gap-y-2 border-b border-l-3 px-4 py-2.5">
          <p class="min-w-64 flex-1">
            <b class="text-bad">{p.title ?? broken[p.step]}.</b> {p.sentence}
          </p>
          <div class="flex flex-wrap gap-2">
            {p.fixes.map((f) => (
              <button type="button" class="btn" disabled={f.kind === 'retest' || f.kind === 'test' ? busy : sharedReadOnly} onClick={() => onFix(f)}>
                {f.label}
              </button>
            ))}
          </div>
        </div>
      )}
    </div>
  )
}
