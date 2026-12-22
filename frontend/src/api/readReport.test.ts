/**
 * @vitest-environment jsdom
 */
import type { AxiosAdapter } from 'axios'
import { expect, it, vi } from 'vitest'

/*
 * "Only the first 2000 are shown" belongs to the list it was said about. Two
 * views read at the same time all day long, one of them on a timer.
 */

const transport = vi.hoisted(() => ({ adapter: null as AxiosAdapter | null }))
vi.mock('axios', async (importOriginal) => {
  const real = await importOriginal<typeof import('axios')>()
  const create = real.default.create.bind(real.default)
  real.default.create = (config) =>
    create({ ...config, adapter: (request) => transport.adapter!(request) })
  return real
})

it('gives each read its own bound, however they overlap', async () => {
  const waiting: Record<string, (truncatedAt?: number) => void> = {}
  transport.adapter = (config) =>
    new Promise((resolve) => {
      waiting[config.url!.includes('/1/') ? 'first' : 'second'] = (at) =>
        resolve({
          data: { pods: [], ...(at ? { truncated: true, truncated_at: at } : {}) },
          status: 200, statusText: 'OK', headers: {}, config,
        })
    })
  const { fetchPods, withReadReport } = await import('./client')

  const first = withReadReport(() => fetchPods(1, 'shop'))
  const second = withReadReport(() => fetchPods(2, 'shop'))
  await vi.waitFor(() => expect(Object.keys(waiting)).toHaveLength(2))
  waiting.first(2000)
  expect((await first).report.truncatedAt).toBe(2000)
  waiting.second()
  expect((await second).report.truncatedAt).toBeUndefined()
})

it('reports the largest bound among the reads of one block', async () => {
  transport.adapter = (config) =>
    Promise.resolve({
      data: { pods: [], truncated: true, truncated_at: config.url!.includes('/1/') ? 500 : 2000 },
      status: 200, statusText: 'OK', headers: {}, config,
    })
  const { fetchPods, withReadReport } = await import('./client')
  const { report } = await withReadReport(() => Promise.all([fetchPods(1, 'a'), fetchPods(2, 'a')]))
  expect(report.truncatedAt).toBe(2000)
})
