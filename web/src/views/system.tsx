import type { FunctionComponent } from 'preact'
import { useEffect, useState } from 'preact/hooks'
import type { AuthTab, SystemSub } from '../logic/nav'
import { usePair } from '../pair'
import { NodeSwitcher, PeerUnavailable } from '../pair-status'
import { LookupArchive } from './archive'
import { Assistant } from './assistant'
import { Authentication } from './auth'
import { Backups } from './backups'
import { Diagnostics } from './diagnostics'
import { Configuration, Replication } from './ha'
import { General, Network, Storage } from './settings'

type SectionView = FunctionComponent<{ authTab?: AuthTab }>
const tabs: [SystemSub, SectionView][] = [
  ['general', General],
  ['authentication', Authentication],
  ['network', Network],
  ['storage', Storage],
  ['archive', LookupArchive],
  ['assistant', Assistant],
  ['replication', Replication],
  ['backups', Backups],
  ['diagnostics', Diagnostics],
  ['config', Configuration],
]

export function System({ sub, authTab }: { sub?: string; authTab?: AuthTab }) {
  const tab: SystemSub = tabs.find(([id]) => id === sub)?.[0] ?? 'general'
  // A section stays mounted once opened, so switching does not drop its drafts.
  const [seen, setSeen] = useState<Set<SystemSub>>(() => new Set([tab]))
  useEffect(() => setSeen((s) => (s.has(tab) ? s : new Set([...s, tab]))), [tab])
  const { node } = usePair()
  const nodePage = tab === 'network' || tab === 'storage'
  return (
    <>
      {nodePage && <><NodeSwitcher /><PeerUnavailable /></>}
      {tabs.map(([id, View]) => (
        <div key={id} hidden={id !== tab}>
          {seen.has(id) && <View key={id === 'network' ? node : id} authTab={authTab} />}
        </div>
      ))}
    </>
  )
}
