import { useCallback, useEffect, useMemo, useState } from 'react'
import type { ReactNode } from 'react'
import {
  fetchMe,
  fetchSetupState,
  isServerUnavailable,
  login,
  readToken,
  setPasswordChangeRequiredHandler,
  setUnauthorizedHandler,
  writeToken,
} from '../api/client'
import { forgetInvestigations } from '../lib/investigations'
import { isMFAChallenge } from '../lib/mfa'
import type { User } from '../api/types'
import { invalidateQueries } from '../lib/query'
import { AuthContext } from './auth-context'
import type { AuthState } from './auth-context'

/** How often a session is asked for again while the server is not answering. */
const RESTORE_RETRY_MS = 3000

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null)
  const [loading, setLoading] = useState(true)
  const [serverUnavailable, setServerUnavailable] = useState(false)

  // Whether this server has been through first-run setup. It is asked once, on
  // load, and unauthenticated — the sign-in page says so before anybody has a
  // session, and the console redirects an administrator into the wizard the
  // moment they have one.
  const [setupRequired, setSetupRequired] = useState(false)
  const [setupLoading, setSetupLoading] = useState(true)

  const refreshSetupState = useCallback(async () => {
    const state = await fetchSetupState()
    setSetupRequired(state.required)
    setSetupLoading(false)
  }, [])

  useEffect(() => {
    void refreshSetupState()
  }, [refreshSetupState])

  const signOut = useCallback(() => {
    writeToken(null)
    setUser(null)
    // Cached reads belong to the identity that asked for them. The next person
    // at this browser is a different identity, so nothing is carried over.
    invalidateQueries()
    forgetInvestigations()
  }, [])

  // Restore the session from a stored token, dropping it if the server no
  // longer honours it. A server that did not answer, or answered that it is
  // unwell, has said nothing about the token: an upgrade is a minute of that,
  // and signing out over it would cost everybody who reloads their session.
  useEffect(() => {
    if (!readToken()) {
      setLoading(false)
      return
    }

    let active = true
    let retry: number | undefined
    const restore = () => {
      fetchMe()
        .then((me) => {
          if (!active) return
          setUser(me)
          setLoading(false)
        })
        .catch((error: unknown) => {
          if (!active) return
          if (isServerUnavailable(error)) {
            setServerUnavailable(true)
            retry = window.setTimeout(restore, RESTORE_RETRY_MS)
            return
          }
          signOut()
          setLoading(false)
        })
    }
    restore()

    return () => {
      active = false
      window.clearTimeout(retry)
    }
  }, [signOut])

  useEffect(() => {
    setUnauthorizedHandler(signOut)
    return () => setUnauthorizedHandler(null)
  }, [signOut])

  // A session held by the password gate mid-flight: re-read the account, whose
  // flag is what puts the change screen in front of the console.
  useEffect(() => {
    setPasswordChangeRequiredHandler(() => {
      void fetchMe()
        .then(setUser)
        .catch(() => undefined)
    })
    return () => setPasswordChangeRequiredHandler(null)
  }, [])

  const signIn = useCallback(async (username: string, password: string) => {
    const result = await login(username, password)
    if (isMFAChallenge(result)) return result
    writeToken(result.token)
    setUser(result.user)
    return null
  }, [])

  const adoptSession = useCallback(async (token: string, session?: User) => {
    writeToken(token)
    if (session) {
      setUser(session)
      return
    }
    // A token that arrived in a URL fragment says nothing trustworthy about who
    // it belongs to, so the account is read back from the server — which also
    // catches a token that is already expired or has been revoked.
    try {
      setUser(await fetchMe())
    } catch (err) {
      writeToken(null)
      throw err
    }
  }, [])

  const replaceUser = useCallback((next: User) => setUser(next), [])

  const value = useMemo<AuthState>(
    () => ({
      user,
      loading,
      serverUnavailable,
      signIn,
      adoptSession,
      signOut,
      replaceUser,
      setupRequired,
      setupLoading,
      refreshSetupState,
    }),
    [
      user,
      loading,
      serverUnavailable,
      signIn,
      adoptSession,
      signOut,
      replaceUser,
      setupRequired,
      setupLoading,
      refreshSetupState,
    ],
  )

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}
