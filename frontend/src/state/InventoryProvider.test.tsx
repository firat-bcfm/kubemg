/**
 * @vitest-environment jsdom
 */
import { act, cleanup, render, screen } from '@testing-library/react'
import { MemoryRouter, useNavigate } from 'react-router'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'

import type { Cluster, CustomResourceDefinition } from '../api/types'
import { ClustersContext } from './clusters-context'
import { InventoryProvider } from './InventoryProvider'
import { useInventory } from './inventory-context'

/*
 * Explore sends an address it cannot resolve back to Pods once the inventory is
 * ready. So "ready" must never be said about a cluster that has not answered,
 * or reloading a custom resource's page leaves it.
 */

const fetchCRDs = vi.hoisted(() => vi.fn())
vi.mock('../api/client', () => ({ fetchCRDs }))

const widgets = {
  name: 'widgets.example.com', group: 'example.com', version: 'v1', versions: ['v1'],
  kind: 'Widget', plural: 'widgets', scope: 'Namespaced',
} as unknown as CustomResourceDefinition
const cluster = (id: number, attached = true) =>
  ({ id, name: `c${id}`, connection_mode: 'agent', agent_attached: attached }) as unknown as Cluster

let inventory: ReturnType<typeof useInventory>
function Probe() {
  inventory = useInventory()
  const navigate = useNavigate()
  return <button onClick={() => void navigate('/clusters/2/pods')}>other cluster</button>
}
function tree(clusters: Cluster[]) {
  return (
    <MemoryRouter initialEntries={['/clusters/1/crd:example.com/v1/widgets']}>
      <ClustersContext.Provider value={{ clusters, loading: clusters.length === 0, error: null, selected: null, select: () => {}, reload: async () => {} }}>
        <InventoryProvider><Probe /></InventoryProvider>
      </ClustersContext.Provider>
    </MemoryRouter>
  )
}

const answers = new Map<number, (crds: CustomResourceDefinition[]) => void>()
beforeEach(() => {
  answers.clear()
  fetchCRDs.mockReset()
  fetchCRDs.mockImplementation((id: number) => new Promise((resolve) => answers.set(id, resolve)))
})
afterEach(cleanup)

it('is not ready until the open cluster has answered', async () => {
  const view = render(tree([]))
  expect(inventory.ready).toBe(false)

  view.rerender(tree([cluster(1)]))
  expect(inventory.ready).toBe(false)

  await act(async () => answers.get(1)!([widgets]))
  expect(inventory.ready).toBe(true)
  expect(inventory.discovered).toHaveLength(1)
})

it('keeps an answer while the tunnel is down, and does not ask again for it', async () => {
  const view = render(tree([cluster(1)]))
  await act(async () => answers.get(1)!([widgets]))

  view.rerender(tree([cluster(1, false)]))
  expect(inventory.discovered).toHaveLength(1)
  view.rerender(tree([cluster(1)]))
  expect(inventory.discovered).toHaveLength(1)
  expect(fetchCRDs).toHaveBeenCalledTimes(1)
})

it('never offers one cluster what another answered', async () => {
  render(tree([cluster(1), cluster(2)]))
  await act(async () => answers.get(1)!([widgets]))

  await act(async () => screen.getByText('other cluster').click())
  expect(inventory.ready).toBe(false)
  expect(inventory.discovered).toHaveLength(0)
  await act(async () => answers.get(2)!([]))
  expect(inventory.ready).toBe(true)
})

it('reads the list again on refresh', async () => {
  render(tree([cluster(1)]))
  await act(async () => answers.get(1)!([widgets]))

  await act(async () => inventory.refresh())
  await act(async () => answers.get(1)!([]))
  expect(fetchCRDs).toHaveBeenCalledTimes(2)
  expect(inventory.discovered).toHaveLength(0)
})
