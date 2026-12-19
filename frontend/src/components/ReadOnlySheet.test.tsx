/**
 * @vitest-environment jsdom
 */
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'

import type { ReadOnlyMode } from '../api/types'
import { ResultContext } from '../state/result-context'
import { ReadOnlySheet } from './ReadOnlySheet'

const client = vi.hoisted(() => ({
  setReadOnlyMode: vi.fn(),
  endReadOnlyMode: vi.fn(),
  fetchMFA: vi.fn(),
}))
vi.mock('../api/client', () => ({
  ...client,
  fetchServerVersion: async () => ({ version: '1', docs_url: 'https://docs.test/' }),
  errorMessage: (_e: unknown, f: string) => f,
}))

const status = (enrolled: boolean, applies = true) => ({
  applies,
  enrolled,
  required: false,
  factors: [],
  recovery_codes_remaining: 0,
})
const report = vi.fn()
const onChange = vi.fn()
const onClose = vi.fn()

async function draw(mode: ReadOnlyMode | null) {
  render(
    <ResultContext.Provider value={report}>
      <ReadOnlySheet mode={mode} onChange={onChange} onClose={onClose} />
    </ResultContext.Provider>,
  )
  await act(async () => {})
}
const press = (name: string) => act(async () => fireEvent.click(screen.getByRole('button', { name })))
const on: ReadOnlyMode = { scope: 'production', until: new Date(Date.now() + 3 * 3_600_000).toISOString() }

beforeEach(() => {
  for (const mock of [...Object.values(client), report, onChange, onClose]) mock.mockReset()
  client.fetchMFA.mockResolvedValue(status(false))
})
afterEach(cleanup)

it('turns it on for four hours on production unless told otherwise', async () => {
  client.setReadOnlyMode.mockResolvedValue({ read_only: on, open_sessions: 0 })
  await draw(null)
  expect(screen.getByText('Only the browser can end it early.')).toBeTruthy()
  await press('Turn on')
  expect(client.setReadOnlyMode).toHaveBeenCalledWith(4, 'production')
  expect(onChange).toHaveBeenCalledWith(on)
  expect(onClose).toHaveBeenCalled()
})

it('sends what was chosen, and says which sessions stay open', async () => {
  client.setReadOnlyMode.mockResolvedValue({ read_only: { scope: 'all' }, open_sessions: 2 })
  await draw(null)
  await press('Until turned off')
  await press('All')
  await press('Turn on')
  expect(client.setReadOnlyMode).toHaveBeenCalledWith(null, 'all')
  expect(report).toHaveBeenCalledWith(expect.objectContaining({ tone: 'warn', body: '2 open sessions stay open.' }))
})

it('stays open on a refusal', async () => {
  client.setReadOnlyMode.mockRejectedValue(new Error('no'))
  await draw(null)
  await press('Turn on')
  expect(screen.getByText('Could not turn read-only mode on.')).toBeTruthy()
  expect(onClose).not.toHaveBeenCalled()
})

it('asks for the second factor to end it, where the account has one', async () => {
  client.fetchMFA.mockResolvedValue(status(true))
  client.endReadOnlyMode.mockResolvedValue(undefined)
  await draw(on)
  const end = screen.getByRole('button', { name: 'End now' }) as HTMLButtonElement
  expect(end.disabled).toBe(true)
  fireEvent.change(screen.getByLabelText('Current code'), { target: { value: ' 123456 ' } })
  await press('End now')
  expect(client.endReadOnlyMode).toHaveBeenCalledWith({ code: '123456' })
  expect(onChange).toHaveBeenCalledWith(null)
})

it('ends it on a click where there is none', async () => {
  client.endReadOnlyMode.mockResolvedValue(undefined)
  await draw(on)
  expect(screen.queryByLabelText('Current code')).toBeNull()
  await press('End now')
  expect(client.endReadOnlyMode).toHaveBeenCalledWith({})
})

it('offers only longer when extending', async () => {
  client.setReadOnlyMode.mockResolvedValue({ read_only: on, open_sessions: 0 })
  await draw(on)
  await press('Extend')
  expect(screen.queryByRole('button', { name: '1 hour' })).toBeNull()
  await press('8 hours')
  await press('Extend')
  expect(client.setReadOnlyMode).toHaveBeenCalledWith(8, 'production')
})
