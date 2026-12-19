/**
 * @vitest-environment jsdom
 */
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { Link, MemoryRouter, Route, Routes } from 'react-router'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'

import type { Cluster, ReadOnlyMode } from '../api/types'
import { exploreCategories } from '../lib/resources'
import { ResultContext } from '../state/result-context'
import { Deck } from './Deck'

/*
 * The deck is mounted once and only the page inside it changes. What is asserted
 * is that the sidebar a reader clicked in is the very same one afterwards.
 */

const cluster = {
  id: 1,
  name: 'prod-eu',
  environment: 'prod',
  connection_mode: 'agent',
  agent_attached: true,
  status: 'connected',
} as unknown as Cluster

const version = vi.fn(async () => ({ version: '1.2.3', docs_url: 'https://docs.test/' }))

const session = vi.hoisted(() => ({ readOnly: undefined as ReadOnlyMode | undefined }))

vi.mock('../api/client', () => ({
  fetchMFA: async () => ({ applies: true, enrolled: false, required: false, factors: [], recovery_codes_remaining: 0 }),
  fetchServerVersion: () => version(),
  errorMessage: (_err: unknown, fallback: string) => fallback,
}))
vi.mock('../lib/useVulnCounts', () => ({ useVulnCounts: () => new Map() }))
vi.mock('../pages/registry', () => ({ preloadPages: () => () => {} }))
vi.mock('../state/auth-context', () => ({
  useAuth: () => ({
    user: { id: 1, username: 'ada', role: 'admin', read_only: session.readOnly },
    signOut: () => {},
    replaceUser: () => {},
  }),
}))
vi.mock('../state/clusters-context', () => ({ useClusters: () => ({ clusters: [cluster], reload: async () => {} }) }))
vi.mock('../state/inventory-context', () => ({
  useInventory: () => ({ categories: exploreCategories([]) }),
}))
vi.mock('../state/shell-dock-context', () => ({
  useShellDock: () => ({ open: false, toggle: () => {} }),
}))
vi.mock('../state/branding-context', () => ({
  useBranding: () => ({ branding: null, loaded: true }),
}))

const scrollTo = vi.fn()

beforeEach(() => {
  version.mockClear()
  scrollTo.mockClear()
  vi.stubGlobal('scrollTo', scrollTo)
  vi.stubGlobal('matchMedia', () => ({ matches: false, addEventListener() {}, removeEventListener() {} }))
  vi.stubGlobal(
    'ResizeObserver',
    class {
      observe() {}
      disconnect() {}
    },
  )
})
afterEach(() => {
  cleanup()
  session.readOnly = undefined
  vi.unstubAllGlobals()
})

function draw() {
  return render(
    <ResultContext.Provider value={() => {}}>
      <MemoryRouter initialEntries={['/clusters/1/pods']}>
        <Deck>
          <Routes>
            <Route path="/clusters/1/pods" element={<h1>Pods page</h1>} />
            <Route path="/clusters/1/services" element={<Link to="/clusters/1/pods">back</Link>} />
            <Route path="*" element={<h1>Elsewhere</h1>} />
          </Routes>
        </Deck>
      </MemoryRouter>
    </ResultContext.Provider>,
  )
}

const tree = () => document.querySelector('aside') as HTMLElement
const row = (name: string) =>
  [...tree().querySelectorAll('a')].find((link) => link.textContent?.trim() === name) as HTMLElement

it('keeps its sidebar and footer from page to page', async () => {
  draw()
  await screen.findByText('1.2.3')
  const before = { tree: tree(), footer: document.querySelector('footer') }
  expect(row('Pods').getAttribute('aria-current')).toBe('page')

  fireEvent.click(row('Services'))

  expect(screen.queryByText('Pods page')).toBeNull()
  expect(row('Services').getAttribute('aria-current')).toBe('page')
  expect(tree()).toBe(before.tree)
  expect(document.querySelector('footer')).toBe(before.footer)
  expect(version).toHaveBeenCalledTimes(1)
})

it('starts a new page at its top', () => {
  draw()
  expect(scrollTo).not.toHaveBeenCalled()
  fireEvent.click(row('Services'))
  expect(scrollTo).toHaveBeenCalledWith(0, 0)
})

it('spends the tree filter on the row it found', () => {
  draw()
  const filter = () => tree().querySelector('input') as HTMLInputElement
  fireEvent.change(filter(), { target: { value: 'serv' } })
  expect(row('Pods')).toBeUndefined()

  fireEvent.click(row('Services'))
  expect(filter().value).toBe('')
  expect(row('Pods')).toBeTruthy()
})

it('says read-only mode is on from every page, and opens the way to end it', async () => {
  draw()
  expect(screen.queryByText(/^Read-only until/)).toBeNull()
  cleanup()

  const end = new Date()
  end.setDate(end.getDate() + 1)
  end.setHours(18, 0, 0, 0)
  session.readOnly = { scope: 'production', until: end.toISOString() }
  draw()
  fireEvent.click(screen.getByRole('button', { name: 'Read-only until 18:00' }))
  expect(await screen.findByRole('button', { name: 'End now' })).toBeTruthy()
})

it('stops saying so once the end has passed', () => {
  session.readOnly = { scope: 'all', until: new Date(Date.now() - 1000).toISOString() }
  draw()
  expect(screen.queryByText(/^Read-only until/)).toBeNull()
})
