/**
 * @vitest-environment jsdom
 */
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'

import type { Cluster, InvestigateOffer, Pod } from '../api/types'
import { forgetInvestigations } from '../lib/investigations'
import { invalidateQueries } from '../lib/query'
import { ConfirmProvider } from '../state/ConfirmProvider'
import { Answer } from './InvestigatePanel'
import { type DetailTarget, ResourceDetailDrawer } from './ResourceDetailDrawer'

let offer: InvestigateOffer = { available: false }
const stream = vi.fn()
const found = { name: 'api-2', namespace: 'shop', phase: 'Running', ready: 1, total: 1, containers: [] }

vi.mock('../api/client', async (original) => {
  const actual = await original<typeof import('../api/client')>()
  return {
    ...Object.fromEntries(
      Object.entries(actual).map(([name, value]) => [
        name,
        name.startsWith('fetch') ? () => new Promise(() => {}) : value,
      ]),
    ),
    fetchInvestigateOffer: async () => offer,
    fetchPod: async () => found,
    streamInvestigation: (...args: unknown[]) => stream(...args),
  }
})

beforeEach(() => {
  offer = { available: true, host: 'api.anthropic.com' }
  stream.mockReset()
  invalidateQueries()
  forgetInvestigations()
})
afterEach(cleanup)

const cluster = { id: 4, name: 'edge', connection_mode: 'agent' } as Cluster
const pod = (ready: number) =>
  ({ name: 'api-1', namespace: 'shop', phase: 'Running', ready, total: 1, restarts: 0, containers: [] }) as unknown as Pod

function open(target: Partial<DetailTarget> = {}, onOpen = vi.fn()) {
  render(
    <MemoryRouter>
      <ConfirmProvider>
        <ResourceDetailDrawer
          cluster={cluster}
          target={{ kind: 'pods', label: 'Pod', name: 'api-1', namespace: 'shop', pod: pod(0), ...target }}
          onClose={vi.fn()}
          onOpen={onOpen}
        />
      </ConfirmProvider>
    </MemoryRouter>,
  )
  return onOpen
}

it('is absent without a model, and on a pod that is well', async () => {
  offer = { available: false }
  open()
  await Promise.resolve()
  expect(screen.queryByText('Investigate')).toBeNull()
  cleanup()

  offer = { available: true, host: 'api.anthropic.com' }
  invalidateQueries()
  open({ pod: pod(1) })
  await new Promise((resolve) => setTimeout(resolve, 20))
  expect(screen.queryByText('Investigate')).toBeNull()
})

it('says where the logs go before the first question, and only then', async () => {
  stream.mockImplementation(async (_id, _body, _signal, onEvent) => {
    onEvent({ type: 'text', text: 'It is missing a key. [[pods/shop/api-2#logs]]' })
    onEvent({ type: 'done', outcome: 'answered' })
  })
  const onOpen = open()
  fireEvent.click(await screen.findByRole('button', { name: 'Investigate' }))
  expect(screen.getByText(/Logs and events of this object are sent to/).textContent).toContain('api.anthropic.com')
  expect(stream).not.toHaveBeenCalled()

  fireEvent.click(screen.getByRole('button', { name: 'Find the cause' }))
  await screen.findByText(/It is missing a key/)
  expect(screen.queryByText(/are sent to/)).toBeNull()

  // A reference opens the other pod, with the way back to the answer.
  fireEvent.click(screen.getByRole('button', { name: /Pod api-2 · Logs/ }))
  await waitFor(() => expect(onOpen).toHaveBeenCalled())
  expect(onOpen.mock.calls[0][0]).toMatchObject({
    name: 'api-2', tab: 'logs', pod: found, from: { name: 'api-1', tab: 'investigate' },
  })
  cleanup()
  const back = open(onOpen.mock.calls[0][0] as DetailTarget)
  fireEvent.click(screen.getByRole('button', { name: 'Back to the answer' }))
  expect(back.mock.calls[0][0]).toMatchObject({ name: 'api-1', tab: 'investigate' })
  cleanup()

  // Another object: it was said, so the button asks at once.
  open({ name: 'api-3', pod: { ...pod(0), name: 'api-3' } })
  fireEvent.click(await screen.findByRole('button', { name: 'Investigate' }))
  await waitFor(() => expect(stream).toHaveBeenCalledTimes(2))
})

it('draws what a hostile answer holds as characters', () => {
  const { container } = render(
    <Answer
      onOpen={vi.fn()}
      text={'<img src=x onerror=alert(1)> [click](https://evil.example) ![p](https://evil.example/p.png)\n- <script>x</script> [[https://evil.example]]'}
    />,
  )
  expect(container.querySelectorAll('img, a, script, button, iframe')).toHaveLength(0)
  expect(container.textContent).toContain('<img src=x onerror=alert(1)>')
  expect(container.textContent).toContain('[[https://evil.example]]')
})
