/**
 * @vitest-environment jsdom
 */
import type { ReactNode } from 'react'
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'

import type { AIModel, AIModelInput } from '../../api/types'
import { AISettings } from './AISettings'

const EMPTY: AIModel = {
  configured: false,
  has_key: false,
  allow_http: false,
  questions_per_day: 50,
  max_rounds: 12,
  max_output_tokens: 16000,
}
const CLAUDE: AIModel = {
  ...EMPTY,
  configured: true,
  protocol: 'anthropic',
  base_url: 'https://api.anthropic.com',
  model: 'claude-opus-5-5',
  has_key: true,
}

let model: AIModel = EMPTY
let confirmed = true
const saves: AIModelInput[] = []

vi.mock('../../api/client', () => ({
  fetchAIModel: async () => model,
  saveAIModel: async (body: AIModelInput) => {
    saves.push(body)
    if (body.base_url.startsWith('http://') && !body.allow_http) throw new Error('plain')
    const { key, ...rest } = body
    model = { ...rest, configured: true, has_key: Boolean(key) || model.has_key }
    return model
  },
  deleteAIModel: vi.fn(),
  testAIModel: async () => {
    throw new Error('the model answered 401: bad key')
  },
  isPlainHTTPRefusal: (error: Error) => error.message === 'plain',
  errorMessage: (error: Error) => error.message,
}))
vi.mock('../../components/settings/SettingsLayout', () => ({
  SettingsLayout: ({ children, actions }: { children: ReactNode; actions?: ReactNode }) => (
    <main>
      {actions}
      {children}
    </main>
  ),
  SettingsGrid: ({ children }: { children: ReactNode }) => <div>{children}</div>,
}))
vi.mock('../../lib/unsavedGuard', () => ({ useUnsavedGuard: () => {} }))
vi.mock('../../state/confirm-context', () => ({ useConfirm: () => async () => confirmed }))

const type = (label: string, value: string) =>
  fireEvent.change(screen.getByLabelText(label), { target: { value } })
const save = () => fireEvent.submit(document.getElementById('ai-settings-form') as HTMLFormElement)

beforeEach(() => {
  model = EMPTY
  confirmed = true
  saves.length = 0
})
afterEach(cleanup)

it('fills the form from a provider and waits for the part that is yours', async () => {
  render(<AISettings />)
  type(await screen.findByLabelText('Provider').then(() => 'Provider'), 'claude-bedrock')
  expect(screen.getByText('Put your own region in place of {region}.')).toBeTruthy()
  type('Inference profile ID', 'global.anthropic.claude-opus-5-5')
  type('Key', 'bedrock-key')
  save()
  expect(saves).toHaveLength(0)

  type('Address', 'https://bedrock-runtime.eu-west-1.amazonaws.com/anthropic')
  save()
  await waitFor(() => expect(saves).toHaveLength(1))
  expect(saves[0]).toMatchObject({
    protocol: 'anthropic',
    model: 'global.anthropic.claude-opus-5-5',
    key: 'bedrock-key',
    allow_http: false,
  })
  expect(screen.queryByRole('button', { name: 'Test' })).toBeTruthy()
})

it('keeps the stored key by leaving it out, and asks for it at another address', async () => {
  model = CLAUDE
  render(<AISettings />)
  await screen.findByText('A key is stored. Type to replace it.')
  type('Model', 'claude-haiku-5-5')
  save()
  await waitFor(() => expect(saves).toHaveLength(1))
  expect(saves[0]).not.toHaveProperty('key')

  type('Address', 'https://elsewhere.example.com')
  expect(screen.getByText(/Enter the key again/)).toBeTruthy()
  save()
  expect(saves).toHaveLength(1)
})

it('sends an unencrypted address only once it is confirmed', async () => {
  confirmed = false
  render(<AISettings />)
  await screen.findByLabelText('Provider')
  type('Provider', 'other')
  type('Address', 'http://vllm.ai.svc:8000/v1')
  type('Model', 'qwen')
  save()
  await waitFor(() => expect(saves).toHaveLength(1))
  await waitFor(() => expect(screen.getByText('Save model')).toBeTruthy())
  expect(model.configured).toBe(false)

  confirmed = true
  save()
  await waitFor(() => expect(saves).toHaveLength(3))
  expect(saves.map((body) => body.allow_http)).toEqual([false, false, true])
})

it("shows the provider's own words when a test fails", async () => {
  model = CLAUDE
  render(<AISettings />)
  fireEvent.click(await screen.findByRole('button', { name: 'Test' }))
  expect((await screen.findByRole('alert')).textContent).toContain('401: bad key')
})
