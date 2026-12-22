/**
 * @vitest-environment jsdom
 */
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import type { ReactElement } from 'react'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'

import type { Cluster, Pod } from '../api/types'
import { PodLogView } from './PodPanels'
import { WorkloadLogView } from './WorkloadLogView'

/*
 * What a log view says it is showing. A read for one container that lands after
 * another was picked must not be drawn under the new one's name, and a stream
 * that is over must not go on being called live.
 */

const api = vi.hoisted(() => ({ fetchPodLogs: vi.fn(), fetchWorkloadPods: vi.fn() }))
vi.mock('../api/client', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../api/client')>()),
  ...api,
  readToken: () => 'token',
}))

const cluster = { id: 1, name: 'edge' } as unknown as Cluster
const pod = {
  name: 'web-0', namespace: 'shop', phase: 'Running',
  containers: [{ name: 'app' }, { name: 'sidecar' }],
} as unknown as Pod

/** Each container's bounded read, answered when the test says so. */
let answers: Record<string, (text: string) => void>
const settle = () => act(async () => {})

beforeEach(() => {
  answers = {}
  Element.prototype.scrollIntoView = () => {}
  api.fetchPodLogs.mockImplementation(
    (_cluster: number, _namespace: string, _pod: string, container: string) =>
      new Promise((resolve) => (answers[container] = resolve)),
  )
  api.fetchWorkloadPods.mockResolvedValue({
    pods: [pod], namespace: 'shop', kind: 'deployments', selector: 'app=web',
    containers: ['app', 'sidecar'], truncated: false,
  })
})
afterEach(() => {
  cleanup()
  vi.unstubAllGlobals()
})

const stamped = (text: string) => `2026-03-01T10:00:00Z ${text}\n`

it('ignores a slow read for the container that was open before', async () => {
  const view = (container: string): ReactElement => <PodLogView cluster={cluster} pod={pod} container={container} />
  const { container, rerender } = render(view('app'))
  rerender(view('sidecar'))
  await act(async () => answers.sidecar(stamped('from the sidecar')))
  await act(async () => answers.app(stamped('from the app')))

  expect(container.textContent).toContain('from the sidecar')
  expect(container.textContent).not.toContain('from the app')
})

it('ignores it across a whole workload too', async () => {
  const { container } = render(
    <WorkloadLogView cluster={cluster} kind="deployments" name="web" namespace="shop" label="Deployment" />,
  )
  await settle()
  const [first] = Object.keys(answers)
  const other = first === 'app' ? 'sidecar' : 'app'
  fireEvent.change(container.querySelector('select')!, { target: { value: other } })
  await settle()
  await act(async () => answers[other](stamped(`from ${other}`)))
  await act(async () => answers[first](stamped(`from ${first}`)))

  expect(container.textContent).toContain(`from ${other}`)
  expect(container.textContent).not.toContain(`from ${first}`)
})

it('stops saying a finished stream is being followed', async () => {
  let end!: () => void
  vi.stubGlobal('fetch', () =>
    Promise.resolve(
      new Response(
        new ReadableStream({
          start(controller) {
            controller.enqueue(new TextEncoder().encode(stamped('last line')))
            end = () => controller.close()
          },
        }),
      ),
    ),
  )
  render(<PodLogView cluster={cluster} pod={pod} container="app" />)
  fireEvent.click(screen.getByRole('button', { name: /follow/i }))
  await act(async () => new Promise((resolve) => setTimeout(resolve, 20)))
  expect(screen.queryByRole('button', { name: /^follow/i })).toBeNull()

  end()
  await act(async () => new Promise((resolve) => setTimeout(resolve, 20)))
  expect(screen.getByRole('button', { name: /^follow/i })).toBeTruthy()
})
