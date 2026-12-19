/**
 * @vitest-environment jsdom
 */
import { afterEach, beforeEach, expect, it, vi } from 'vitest'

import type { InvestigateRequest } from '../api/types'
import { ask, clip, conversationOf, forgetInvestigations, isFull, retry, startOver, stop, wasTold } from './investigations'

const on = { clusterId: 4, kind: 'pods', namespace: 'shop', name: 'api-1' }
const HOST = 'api.anthropic.com'

let sent: InvestigateRequest[] = []
const answers = (...replies: Array<string | Response | ((init: RequestInit) => Promise<Response>)>) => {
  sent = []
  vi.stubGlobal('fetch', async (_url: string, init: RequestInit) => {
    sent.push(JSON.parse(String(init.body)) as InvestigateRequest)
    const reply = replies.shift() ?? ''
    if (typeof reply === 'function') return reply(init)
    return typeof reply === 'string' ? new Response(reply) : reply
  })
}
const lines = (...events: object[]) => events.map((event) => `${JSON.stringify(event)}\n`).join('')
const said = (text: string) => lines({ type: 'text', text }, { type: 'done', outcome: 'answered' })

beforeEach(() => forgetInvestigations())
afterEach(() => vi.unstubAllGlobals())

it('keeps the answer apart from what was read and remarked on the way to it', async () => {
  answers(
    lines(
      { type: 'tool', tool: 'diagnose', title: 'Diagnose', name: 'api-1' },
      { type: 'text', text: 'Reading ' },
      { type: 'text', text: 'the log.' },
      { type: 'note' },
      { type: 'tool', tool: 'pod_logs', title: 'Pod logs', name: 'api-1', error: 'refused' },
      { type: 'wait' },
      { type: 'text', text: 'DATABASE_URL is not set.' },
      { type: 'done', outcome: 'answered' },
    ),
  )
  expect(wasTold(HOST)).toBe(false)
  await ask(on, HOST, '')
  expect(wasTold(HOST)).toBe(true)
  expect(conversationOf(on)).toEqual([
    {
      question: '',
      steps: [
        { type: 'read', title: 'Diagnose', about: 'api-1' },
        { type: 'remark', text: 'Reading the log.' },
        { type: 'read', title: 'Pod logs', about: 'api-1', error: 'refused' },
      ],
      answer: 'DATABASE_URL is not set.',
      state: 'answered',
      reason: '',
    },
  ])
})

it('sends what was said before with a follow-up, and only to this object', async () => {
  answers(said('The key is missing.'), said('In the Deployment.'), said('Another.'))
  await ask(on, HOST, '')
  await ask(on, HOST, 'How do I set it?')
  expect(sent[1]).toMatchObject({ question: 'How do I set it?', earlier: [{ question: '', answer: 'The key is missing.' }] })
  await ask({ ...on, name: 'api-2' }, HOST, '')
  expect(sent[2].earlier).toEqual([])
})

it('says how it ended when it did not end with an answer', async () => {
  const last = () => conversationOf(on).at(-1)
  answers(
    new Response(JSON.stringify({ error: 'you have asked 50 questions today' }), { status: 429 }),
    lines({ type: 'text', text: 'It ran' }, { type: 'error', error: 'the model stopped before it had finished' }),
    lines({ type: 'text', text: 'It ran' }),
    async () => {
      throw new TypeError('Failed to fetch')
    },
    lines({ type: 'done', outcome: 'refused', text: 'Not this one.' }),
  )
  await ask(on, HOST, '')
  expect(last()).toMatchObject({ state: 'failed', reason: 'you have asked 50 questions today' })
  for (const reason of [/^the model stopped/, /closed before the answer was finished/, /connection to the kubemg server was lost/]) {
    startOver(on)
    await ask(on, HOST, '')
    expect(last()?.state).toBe('failed')
    expect(last()?.reason).toMatch(reason)
  }
  startOver(on)
  await ask(on, HOST, '')
  expect(last()).toMatchObject({ state: 'refused', reason: 'Not this one.' })
})

it('asks a failed question again in its own place', async () => {
  answers(said('First.'), new Response('{}', { status: 502 }), said('Second.'))
  await ask(on, HOST, '')
  await ask(on, HOST, 'And then?')
  retry(on, HOST)
  await vi.waitFor(() => expect(conversationOf(on).at(-1)?.state).toBe('answered'))
  expect(conversationOf(on).map((exchange) => exchange.answer)).toEqual(['First.', 'Second.'])
  expect(sent[2]).toEqual(sent[1])
})

it('stops, and is gone once signed out', async () => {
  const hang = (init: RequestInit) =>
    new Promise<Response>((_, reject) => {
      init.signal?.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError')))
    })
  answers(hang, hang)
  const first = ask(on, HOST, '')
  stop(on)
  await first
  expect(conversationOf(on).at(-1)?.state).toBe('stopped')

  const second = ask(on, HOST, 'again')
  forgetInvestigations()
  await second
  expect(conversationOf(on)).toEqual([])
  expect(wasTold(HOST)).toBe(false)
})

it('stays inside what the server accepts', () => {
  expect(clip('abc', 2)).toBe('ab')
  expect(clip('aş', 2)).toBe('a')
  const exchange = { question: '', steps: [], answer: 'a', state: 'answered' as const, reason: '' }
  expect(isFull(Array(10).fill(exchange))).toBe(false)
  expect(isFull(Array(11).fill(exchange))).toBe(true)
})
