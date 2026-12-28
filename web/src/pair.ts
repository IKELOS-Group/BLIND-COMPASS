import { createContext } from 'preact'
import { useContext } from 'preact/hooks'
import type { NodeSelection } from './api'
import type { PairStatus } from './logic/pair'

export const PairContext = createContext<{
  pair?: PairStatus
  node: NodeSelection
  selectNode: (node: NodeSelection) => boolean
}>({ node: 'this', selectNode: () => false })

export function usePair() {
  const { pair, node, selectNode } = useContext(PairContext)
  const paired = !!pair && pair.mode !== 'standalone'
  const peerUnavailable = node === 'peer' && !pair?.peer?.reachable
  const sharedReadOnly = pair?.shared_settings.writable === false
  return { pair, paired, node, selectNode, peerUnavailable, sharedReadOnly }
}
