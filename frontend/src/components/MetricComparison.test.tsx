/**
 * @vitest-environment jsdom
 */
import { act, cleanup, render } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'

import type { Cluster } from '../api/types'
import { MetricComparison } from './MetricComparison'

const page = vi.hoisted(() => ({
  range: '7d',
  answers: {} as Record<string, (name: string) => void>,
}))
vi.mock('../state/timerange-context', () => ({ useTimeRange: () => ({ range: page.range, setRange: () => {} }) }))
vi.mock('../lib/useSource', () => ({ useSource: () => 'on' }))
vi.mock('../api/client', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../api/client')>()),
  compareMetrics: (_id: number, _kind: string, { range }: { range: string }) =>
    new Promise((resolve) => {
      page.answers[range] = (name) =>
        resolve({ result: { topk: 5, unit: 'count', legend: 'Namespace', rows: [{ name, current: 1, previous: 1 }] } })
    }),
}))

afterEach(cleanup)

it('ranks the window that is selected, not the one that answered last', async () => {
  const cluster = { id: 1, name: 'edge' } as unknown as Cluster
  const view = () => <MetricComparison cluster={cluster} kinds={[{ kind: 'pod_restarts', label: 'Restarts' }]} />
  const { container, rerender } = render(view())
  await act(async () => {})
  page.range = '1h'
  rerender(view())
  await act(async () => {})

  await act(async () => page.answers['1h']('last-hour'))
  await act(async () => page.answers['7d']('last-week'))
  expect(container.textContent).toContain('last-hour')
  expect(container.textContent).not.toContain('last-week')
})
