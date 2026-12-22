/**
 * @vitest-environment jsdom
 */
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import type { ReactElement } from 'react'
import { MemoryRouter } from 'react-router'
import { afterEach, expect, it, vi } from 'vitest'

import type { AuditEvent, TerminalSession } from '../api/types'
import { ConfirmProvider } from '../state/ConfirmProvider'
import { ResultProvider } from '../state/ResultProvider'
import { AuditTrail } from './AuditTrail'
import { SessionRecordings } from './SessionRecordings'

const api = vi.hoisted(() => ({ fetchAudit: vi.fn(), fetchTerminalSessions: vi.fn() }))
vi.mock('../api/client', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../api/client')>()),
  fetchAudit: api.fetchAudit,
  fetchTerminalSessions: api.fetchTerminalSessions,
  fetchAuditSummary: () => Promise.reject(new Error('not under test')),
  fetchUsers: () => Promise.resolve([]),
}))
vi.mock('../components/AppShell', () => ({
  AppShell: ({ children }: { children: ReactElement }) => children,
}))
vi.mock('../state/auth-context', () => ({ useAuth: () => ({ user: { id: 1, role: 'admin' } }) }))
vi.mock('../state/clusters-context', () => ({ useClusters: () => ({ clusters: [] }) }))
vi.mock('../state/timerange-context', () => ({ useTimeRange: () => ({ range: '7d' }) }))

afterEach(cleanup)

const event = (username: string) =>
  ({ id: 1, at: '2026-10-07T00:00:00Z', username, cluster: 'edge', verb: 'get', method: 'GET', path: '/x', status: 200, impersonated_groups: [] }) as unknown as AuditEvent
const session = (username: string) =>
  ({ id: 1, session_id: 's', started_at: '2026-10-07T00:00:00Z', username, cluster: 'edge', pod_name: 'web', duration_seconds: 1, byte_count: 1 }) as unknown as TerminalSession

/*
 * Both pages are read as evidence. A slow answer to an earlier keystroke must
 * not replace the answer to what the search box says now.
 */
it.each([
  ['the audit trail', <AuditTrail />, 'Search the audit trail', api.fetchAudit,
    (who: string) => ({ events: [event(who)], total: 1, scoped_to_self: false })],
  ['recorded sessions', <SessionRecordings />, 'Search recorded sessions', api.fetchTerminalSessions,
    (who: string) => ({ sessions: [session(who)], total: 1, recording_enabled: true, scoped_to_self: false })],
])('%s shows the answer to the latest search', async (_name, page, label, fetchPage, answer) => {
  const pending = new Map<string, { resolve: (v: unknown) => void; reject: (e: unknown) => void }>()
  fetchPage.mockImplementation(
    (query: { q?: string }) =>
      new Promise((resolve, reject) => pending.set(query.q ?? '', { resolve, reject })),
  )
  const settle = (work: () => void) => act(async () => work())

  const { container } = render(
    <MemoryRouter>
      <ConfirmProvider>
        <ResultProvider>{page}</ResultProvider>
      </ConfirmProvider>
    </MemoryRouter>,
  )
  const box = screen.getByLabelText(label)
  fireEvent.change(box, { target: { value: 'a' } })
  fireEvent.change(box, { target: { value: 'alice' } })

  await settle(() => pending.get('alice')!.resolve(answer('alice')))
  expect(container.textContent).toContain('alice')

  await settle(() => pending.get('a')!.resolve(answer('mallory')))
  await settle(() => pending.get('')!.reject(new Error('a late failure')))
  expect(container.textContent).toContain('alice')
  expect(container.textContent).not.toContain('mallory')
  expect(container.textContent).not.toContain('Could not read')
})
