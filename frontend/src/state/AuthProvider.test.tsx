/**
 * @vitest-environment jsdom
 */
import { act, cleanup, render, screen } from '@testing-library/react'
import { AxiosError } from 'axios'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'

import type { User } from '../api/types'
import { AuthProvider } from './AuthProvider'
import { useAuth } from './auth-context'

const api = vi.hoisted(() => ({ token: null as string | null, me: vi.fn() }))
vi.mock('../api/client', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../api/client')>()),
  fetchMe: api.me,
  fetchSetupState: () => Promise.resolve({ required: false }),
  readToken: () => api.token,
  writeToken: (token: string | null) => {
    api.token = token
  },
}))

const answered = (status: number) =>
  new AxiosError('no', undefined, undefined, undefined, { status, data: '' } as never)

function Probe() {
  const { user, loading, serverUnavailable } = useAuth()
  return <p>{loading ? (serverUnavailable ? 'waiting' : 'restoring') : (user?.username ?? 'signed out')}</p>
}

beforeEach(() => {
  vi.useFakeTimers()
  api.token = 'kept'
  api.me.mockReset()
})
afterEach(() => {
  cleanup()
  vi.useRealTimers()
})

/*
 * A page loaded while the server restarts is answered by the proxy in front of
 * it, or by nothing. Neither has judged the session.
 */
it.each([
  ['a gateway error', answered(502)],
  ['no answer at all', new AxiosError('Network Error', 'ERR_NETWORK')],
])('keeps the session through %s and restores it once the server is back', async (_name, failure) => {
  api.me.mockRejectedValueOnce(failure).mockRejectedValueOnce(failure)
  api.me.mockResolvedValue({ id: 1, username: 'dana' } as User)
  render(<AuthProvider><Probe /></AuthProvider>)
  await act(async () => {})
  expect(screen.getByText('waiting')).toBeTruthy()
  expect(api.token).toBe('kept')

  await act(async () => vi.advanceTimersByTimeAsync(10_000))
  expect(screen.getByText('dana')).toBeTruthy()
  expect(api.token).toBe('kept')
  expect(api.me).toHaveBeenCalledTimes(3)
})

it('signs out when the server refuses the session', async () => {
  api.me.mockRejectedValue(answered(401))
  render(<AuthProvider><Probe /></AuthProvider>)
  await act(async () => {})
  expect(screen.getByText('signed out')).toBeTruthy()
  expect(api.token).toBeNull()
})
