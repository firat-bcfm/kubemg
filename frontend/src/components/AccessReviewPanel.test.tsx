/**
 * @vitest-environment jsdom
 */
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, expect, it, vi } from 'vitest'

import type { AccessReviewResult, Cluster } from '../api/types'
import { AccessReviewPanel } from './AccessReviewPanel'

const api = vi.hoisted(() => ({ ask: vi.fn() }))
vi.mock('../api/client', () => ({
  askAccessReview: api.ask,
  fetchGrantIdentity: () => Promise.resolve({ subject: 'dana', groups: [] }),
  fetchAccessReviewVerbs: () => Promise.resolve([]),
  errorMessage: (_cause: unknown, fallback: string) => fallback,
}))

afterEach(cleanup)

const cluster = (id: number) => ({ id, name: `c${id}` }) as unknown as Cluster
const allowed = {
  allowed: true, subject: 'dana', verb: 'get', resource: 'pods', namespace: 'dev',
} as unknown as AccessReviewResult

/*
 * The verdict is one cluster's. Read under another cluster's name it is a wrong
 * answer to who can do what there.
 */
it('drops the verdict when the cluster changes', async () => {
  api.ask.mockResolvedValue(allowed)
  const view = render(<AccessReviewPanel cluster={cluster(1)} namespace="dev" />)
  await act(async () => {})
  fireEvent.click(screen.getByText('Ask the cluster'))
  await act(async () => {})
  expect(view.container.textContent).toContain('Allowed.')

  view.rerender(<AccessReviewPanel cluster={cluster(2)} namespace="dev" />)
  await act(async () => {})
  expect(view.container.textContent).not.toContain('Allowed.')
})

it('ignores a verdict that arrives after the cluster changed', async () => {
  let answer!: (result: AccessReviewResult) => void
  api.ask.mockReturnValue(new Promise((resolve) => (answer = resolve)))
  const view = render(<AccessReviewPanel cluster={cluster(1)} namespace="dev" />)
  await act(async () => {})
  fireEvent.click(screen.getByText('Ask the cluster'))

  view.rerender(<AccessReviewPanel cluster={cluster(2)} namespace="dev" />)
  await act(async () => answer(allowed))
  expect(view.container.textContent).not.toContain('Allowed.')
  // And the new cluster can be asked straight away.
  expect((screen.getByText('Ask the cluster').closest('button') as HTMLButtonElement).disabled).toBe(false)
})
