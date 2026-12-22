/**
 * @vitest-environment jsdom
 */
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { afterEach, expect, it, vi } from 'vitest'

import type { Cluster } from '../api/types'
import { ConfirmProvider } from '../state/ConfirmProvider'
import { ResourceDetailDrawer } from './ResourceDetailDrawer'

// Nothing answers: what is asserted is the frame, not a reading.
vi.mock('../api/client', async (original) => {
  const actual = await original<typeof import('../api/client')>()
  return Object.fromEntries(
    Object.entries(actual).map(([name, value]) => [
      name,
      name.startsWith('fetch') ? () => new Promise(() => {}) : value,
    ]),
  )
})

// A manifest editor that already holds a change nobody saved.
vi.mock('./YamlPanel', async () => {
  const { useEffect } = await import('react')
  return {
    YamlPanel: ({ onDirtyChange }: { onDirtyChange: (dirty: boolean) => void }) => {
      useEffect(() => {
        onDirtyChange(true)
        return () => onDirtyChange(false)
      }, [onDirtyChange])
      return <p>half-typed manifest</p>
    },
  }
})

afterEach(cleanup)

const on = (id: number) => ({ id, name: `cluster-${id}`, connection_mode: 'agent' }) as Cluster

it('closes when the cluster changes under it, so nothing is written to the next one', async () => {
  const onClose = vi.fn()
  const drawer = (cluster: Cluster) => (
    <MemoryRouter>
      <ConfirmProvider>
        <ResourceDetailDrawer
          cluster={cluster}
          target={{ kind: 'deployments', label: 'Deployment', name: 'api', namespace: 'shop' }}
          onClose={onClose}
        />
      </ConfirmProvider>
    </MemoryRouter>
  )
  const { rerender } = render(drawer(on(1)))
  expect(screen.getByRole('dialog')).toBeTruthy()

  rerender(drawer(on(2)))
  expect(screen.queryByRole('dialog')).toBeNull()
  await waitFor(() => expect(onClose).toHaveBeenCalled())
})

it('asks before another tab throws an edited manifest away', async () => {
  render(
    <MemoryRouter>
      <ConfirmProvider>
        <ResourceDetailDrawer
          cluster={on(1)}
          target={{ kind: 'deployments', label: 'Deployment', name: 'api', namespace: 'shop', tab: 'yaml' }}
          onClose={() => {}}
        />
      </ConfirmProvider>
    </MemoryRouter>,
  )
  const events = () => screen.getByRole('tab', { name: /events/i })
  await act(async () => fireEvent.click(events()))
  expect(screen.getByText('Discard your unsaved changes?')).toBeTruthy()
  expect(screen.getByText('half-typed manifest')).toBeTruthy()

  await act(async () => fireEvent.click(screen.getByRole('button', { name: 'Cancel' })))
  expect(screen.getByText('half-typed manifest')).toBeTruthy()

  await act(async () => fireEvent.click(events()))
  await act(async () => fireEvent.click(screen.getByRole('button', { name: 'Discard' })))
  expect(screen.queryByText('half-typed manifest')).toBeNull()

  // Nothing is unsaved any more, so nothing is asked.
  await act(async () => fireEvent.click(screen.getByRole('tab', { name: /overview/i })))
  expect(screen.queryByText('Discard your unsaved changes?')).toBeNull()
})
