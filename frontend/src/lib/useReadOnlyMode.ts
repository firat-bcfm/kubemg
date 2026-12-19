import { useCallback, useEffect } from 'react'

import { fetchReadOnlyMode } from '../api/client'
import type { ReadOnlyMode } from '../api/types'
import { useAuth } from '../state/auth-context'
import { useClusters } from '../state/clusters-context'
import { followWrite, useLiveTick } from './live'
import { invalidateQueries } from './query'
import { activeReadOnly, sameReadOnly } from './readOnly'

/** It can be turned on from a terminal, so the console asks. */
const POLL = 60_000

/**
 * The signed-in person's read-only mode, kept current while somebody is looking.
 *
 * A change of mode is a change of what every read on screen may show, so what
 * was cached is dropped, the cluster list (which carries the role the console
 * draws its controls from) is read again, and so is the page.
 */
export function useReadOnlyMode(): {
  mode: ReadOnlyMode | null
  adopt: (next: ReadOnlyMode | null) => void
} {
  const { user, replaceUser } = useAuth()
  const { reload } = useClusters()
  const held = user?.read_only

  const adopt = useCallback(
    (next: ReadOnlyMode | null) => {
      if (!user) return
      if (sameReadOnly(user.read_only, next)) return
      replaceUser({ ...user, read_only: next ?? undefined })
      invalidateQueries()
      void reload()
      followWrite()
    },
    [user, replaceUser, reload],
  )

  useLiveTick(
    async () => {
      try {
        adopt((await fetchReadOnlyMode()).read_only)
      } catch {
        // A failed check changes nothing on screen; the server decides each call.
      }
    },
    { interval: POLL, enabled: Boolean(user), follow: false },
  )

  const until = held?.until
  useEffect(() => {
    if (!until) return
    const timer = window.setTimeout(() => adopt(null), Math.max(0, new Date(until).getTime() - Date.now()))
    return () => window.clearTimeout(timer)
  }, [until, adopt])

  return { mode: activeReadOnly(held), adopt }
}
