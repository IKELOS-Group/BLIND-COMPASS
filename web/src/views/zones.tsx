import { useEffect, useState } from 'preact/hooks'
import { SharedReadOnly } from '../pair-status'
import { DnsSaveBar, useDnsDraft } from './dnsdraft'
import { ReversePane } from './localdns/reverse-pane'
import { QuerySimulator } from './localdns/simulator'
import { ViewsPane } from './localdns/views-pane'
import { ZonesPane } from './localdns/zones-pane'

export function Zones({ sub }: { sub?: string } = {}) {
  const d = useDnsDraft()
  const [sel, setSel] = useState(0)
  const activeSub = sub === 'views' || sub === 'reverse' || sub === 'simulator' ? sub : 'zones'
  const zoneCount = d.draft?.zones.length
  useEffect(() => {
    if (zoneCount !== undefined && sel >= zoneCount) setSel(Math.max(0, zoneCount - 1))
  }, [sel, zoneCount])

  return (
    <div class="mx-auto flex min-h-full max-w-[96rem] flex-col gap-4 p-4 scroll-pb-28">
      <SharedReadOnly />
      <div hidden={activeSub !== 'zones'} inert={d.busy}>
        <ZonesPane d={d} sel={sel} setSel={setSel} />
      </div>
      <div hidden={activeSub !== 'views'} inert={d.busy}>
        <ViewsPane d={d} />
      </div>
      <div hidden={activeSub !== 'reverse'} inert={d.busy}>
        <ReversePane d={d} active={activeSub === 'reverse'} />
      </div>
      <div hidden={activeSub !== 'simulator'}>
        <QuerySimulator d={d} />
      </div>
      <DnsSaveBar d={d} currentSub={activeSub} selectedZone={sel} onJumpZone={setSel} />
    </div>
  )
}
