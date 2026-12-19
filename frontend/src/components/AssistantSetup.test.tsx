/**
 * @vitest-environment jsdom
 */
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'

import type { CLIDownloads } from '../api/types'
import { AssistantSetup } from './AssistantSetup'

const none: CLIDownloads = { available: false, downloads: [], releases_url: '' }
let answer = none
vi.mock('../api/client', () => ({
  fetchCLIDownloads: () => Promise.resolve(answer),
  fetchServerVersion: () => Promise.resolve({ version: 'dev', docs_url: '' }),
}))

afterEach(cleanup)

async function open(tab: string) {
  render(<AssistantSetup serverURL="https://kubemg.example.com" />)
  await act(async () => {})
  fireEvent.click(screen.getByRole('tab', { name: tab }))
}

describe('connecting an assistant', () => {
  it('opens on Claude Code, with this server in the command', async () => {
    await open('Claude Code')
    expect(screen.getByText(/claude mcp add .* --server https:\/\/kubemg\.example\.com/)).toBeTruthy()
  })

  it('offers the extension only where this server carries it', async () => {
    answer = none
    await open('Claude Desktop')
    expect(screen.queryByRole('link', { name: /Extension/ })).toBeNull()
    cleanup()
    answer = { ...none, desktop_extension: { path: '/downloads/cli/kubemg.mcpb', size: 1, sha256: 'a'.repeat(64) } }
    await open('Claude Desktop')
    expect(screen.getByRole('link', { name: /Extension/ }).getAttribute('href')).toBe('/downloads/cli/kubemg.mcpb')
    expect(screen.getByText(/mcpServers/)).toBeTruthy()
  })

  it('hands Cursor its link and its file', async () => {
    await open('Cursor')
    expect(screen.getByRole('link', { name: 'Add to Cursor' }).getAttribute('href')).toMatch(/^cursor:\/\//)
    expect(screen.getByText(/"type": "stdio"/)).toBeTruthy()
  })
})
