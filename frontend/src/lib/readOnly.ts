import type { ReadOnlyMode, ReadOnlyScope } from '../api/types'
import { formatClock } from './time'

/** How long the mode may be asked for. `off` is until it is turned off. */
export const READ_ONLY_LENGTHS = ['1', '4', '8', 'off'] as const
export type ReadOnlyLength = (typeof READ_ONLY_LENGTHS)[number]

export const LENGTH_WORD: Record<ReadOnlyLength, string> = {
  '1': '1 hour',
  '4': '4 hours',
  '8': '8 hours',
  off: 'Until turned off',
}

export const SCOPE_WORD: Record<ReadOnlyScope, string> = {
  production: 'Production',
  all: 'All',
}

/** The mode while it is running. One whose end has passed is no mode. */
export function activeReadOnly(mode: ReadOnlyMode | undefined, now = Date.now()): ReadOnlyMode | null {
  if (!mode) return null
  return mode.until && new Date(mode.until).getTime() <= now ? null : mode
}

/** Whether two answers are one mode. Ends are compared as instants: the same one
    can be written in two zones. */
export function sameReadOnly(a: ReadOnlyMode | null | undefined, b: ReadOnlyMode | null | undefined): boolean {
  const end = (mode: ReadOnlyMode) => (mode.until ? new Date(mode.until).getTime() : null)
  return a && b ? a.scope === b.scope && end(a) === end(b) : !a && !b
}

/** What the top bar says, and what is reported once it is on. */
export function readOnlyLabel(mode: ReadOnlyMode): string {
  return mode.until ? `Read-only until ${formatClock(mode.until)}` : 'Read-only until turned off'
}

/**
 * The lengths and clusters a running mode can still be given. The server refuses
 * an earlier end or fewer clusters whoever asks, because that is ending the mode
 * by another name, so those are not offered.
 */
export function extensions(
  mode: ReadOnlyMode,
  now = Date.now(),
): { lengths: ReadOnlyLength[]; scopes: ReadOnlyScope[] } {
  const ends = mode.until ? new Date(mode.until).getTime() : Infinity
  return {
    lengths: READ_ONLY_LENGTHS.filter((length) => length === 'off' || now + Number(length) * 3_600_000 > ends),
    scopes: mode.scope === 'all' ? ['all'] : ['production', 'all'],
  }
}

/** Whether anything wider or longer is left to ask for. */
export function canExtend(mode: ReadOnlyMode): boolean {
  return Boolean(mode.until) || mode.scope !== 'all'
}

/**
 * The line that starts an assistant on a downloaded read-only file and nothing
 * else. The file's name carries a cluster's and a person's, neither of which is
 * ours to trust in a shell.
 */
export function assistantCommand(filename: string): string {
  const path = `./${filename}`
  const quoted = /^[\w./@%+=:,-]+$/.test(path) ? path : `'${path.replaceAll("'", `'\\''`)}'`
  return `KUBECONFIG=${quoted} claude`
}
