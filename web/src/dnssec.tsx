// How a lookup's DNSSEC outcome is shown.
import { bogusErrors, dnssecFlags, dnssecStatus, edeLabel, type DNSSECOutcome } from './logic/dnssec'
import { State } from './ui'

export function DnssecState({ outcome }: { outcome: DNSSECOutcome }) {
  const s = dnssecStatus(outcome)
  if (!s) return null
  return <State tone={s === 'secure' ? 'ok' : s === 'bogus' ? 'bad' : 'idle'}>DNSSEC {s}</State>
}

export function DnssecVerdict({ outcome }: { outcome: DNSSECOutcome }) {
  const errors = bogusErrors(outcome)
  return (
    <>
      <DnssecState outcome={outcome} />
      {errors && <span class="text-bad block text-xs">{errors}</span>}
    </>
  )
}

/** The expansion under a badge, and the DNSSEC block in Trace and Simulator. */
export function DnssecDetail({ outcome }: { outcome: DNSSECOutcome }) {
  return (
    <div class="space-y-1 text-xs">
      <DnssecState outcome={outcome} />
      <p class="text-muted font-mono">{dnssecFlags(outcome)}</p>
      {!!outcome.ede?.length && (
        <ul class="text-muted">
          {outcome.ede.map((code) => <li>Extended error {edeLabel(code)}</li>)}
        </ul>
      )}
    </div>
  )
}
