import { createContext } from 'preact'
import { useContext } from 'preact/hooks'
import type { SessionInfo } from './logic/auth'

export const SessionContext = createContext<SessionInfo>({ authenticated: false, setup_required: false })
export const useSession = () => useContext(SessionContext)
