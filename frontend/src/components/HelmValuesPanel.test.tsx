/**
 * @vitest-environment jsdom
 */
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'

import type { Cluster, HelmRelease } from '../api/types'
import { HelmValuesPanel } from './HelmValuesPanel'

vi.mock('../api/client', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../api/client')>()),
  fetchHelmValues: () => Promise.resolve({ yaml: 'replicas: 1\n', release: { revision: 3 } }),
}))

afterEach(cleanup)

// Outside the form the box is read, and copied, as what is deployed.
it('shows the release values again when an edit is cancelled', async () => {
  const { container } = render(
    <HelmValuesPanel
      cluster={{ id: 1, name: 'edge' } as unknown as Cluster}
      release={{ name: 'web', namespace: 'shop', revision: 3 } as unknown as HelmRelease}
    />,
  )
  await act(async () => {})
  fireEvent.click(screen.getByText('Edit values'))
  fireEvent.change(container.querySelector('textarea')!, { target: { value: 'replicas: 99\n' } })
  expect(container.textContent).toContain('replicas: 99')

  fireEvent.click(screen.getByText('Cancel'))
  expect(container.textContent).toContain('replicas: 1')
  expect(container.textContent).not.toContain('replicas: 99')
})
