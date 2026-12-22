/**
 * @vitest-environment jsdom
 */
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import type { ReactNode } from 'react'
import { MemoryRouter, Route, Routes, useNavigate } from 'react-router'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'

import type { Cluster } from '../api/types'
import { invalidateQueries } from '../lib/query'
import { ClusterSummary } from './ClusterSummary'

/*
 * "Run check" on the cluster page. What it finds must not outlive the next live
 * read, and must not follow the reader to another cluster's address.
 */

const api = vi.hoisted(() => ({ fetchCluster: vi.fn(), checkCluster: vi.fn() }))
vi.mock('../api/client', async (importOriginal) => {
  const real = await importOriginal<Record<string, unknown>>()
  const never = Object.fromEntries(
    Object.keys(real)
      .filter((name) => name.startsWith('fetch'))
      .map((name) => [name, () => new Promise(() => {})]),
  )
  return { ...real, ...never, ...api }
})
vi.mock('../components/AppShell', () => ({
  AppShell: ({ children }: { children: ReactNode }) => <div>{children}</div>,
}))
vi.mock('../components/ClusterWorkloadSummary', () => ({ ClusterWorkloadSummary: () => null }))
vi.mock('../components/MetricComparison', () => ({ MetricComparison: () => null }))
vi.mock('../state/auth-context', () => ({ useAuth: () => ({ user: { id: 1, role: 'admin', username: 'dana' } }) }))
vi.mock('../state/clusters-context', () => ({ useClusters: () => ({ clusters: [], loading: false }) }))
vi.mock('../state/confirm-context', () => ({ useConfirm: () => () => Promise.resolve(false) }))
vi.mock('../state/timerange-context', () => ({ useTimeRange: () => ({ range: '7d', setRange: () => {} }) }))

const cluster = (id: number, name: string) =>
  ({
    id, name, environment: 'prod', connection_mode: 'agent', status: 'healthy',
    agent_attached: true, namespaces: [],
  }) as unknown as Cluster

function Move() {
  const navigate = useNavigate()
  return <button onClick={() => void navigate('/clusters/2/dashboard')}>go to two</button>
}
const open = () =>
  render(
    <MemoryRouter initialEntries={['/clusters/1/dashboard']}>
      <Move />
      <Routes>
        <Route path="/clusters/:id/dashboard" element={<ClusterSummary />} />
      </Routes>
    </MemoryRouter>,
  )
const settle = () => act(async () => {})
async function runCheck() {
  fireEvent.click(screen.getByRole('button', { name: 'More' }))
  fireEvent.click(await screen.findByText('Run check'))
}

beforeEach(() => {
  invalidateQueries()
  api.fetchCluster.mockReset()
  api.checkCluster.mockReset()
})
afterEach(cleanup)

it('shows what the server recorded after a check, not a copy held over later reads', async () => {
  api.fetchCluster.mockResolvedValueOnce(cluster(1, 'one'))
  api.fetchCluster.mockResolvedValue(cluster(1, 'one-as-recorded'))
  api.checkCluster.mockResolvedValue(cluster(1, 'one-as-checked'))
  open()
  await settle()
  await runCheck()
  await settle()
  expect(screen.getByRole('heading', { name: 'one-as-recorded' })).toBeTruthy()
})

it('ignores a check that answers after the page moved to another cluster', async () => {
  let answer!: (result: Cluster) => void
  api.fetchCluster.mockImplementation((id: number) => Promise.resolve(cluster(id, id === 1 ? 'one' : 'two')))
  api.checkCluster.mockReturnValue(new Promise((resolve) => (answer = resolve)))
  open()
  await settle()
  await runCheck()

  fireEvent.click(screen.getByText('go to two'))
  await settle()
  await act(async () => answer(cluster(1, 'one')))
  expect(screen.getByRole('heading', { name: 'two' })).toBeTruthy()
  expect(screen.queryByRole('heading', { name: 'one' })).toBeNull()
})
