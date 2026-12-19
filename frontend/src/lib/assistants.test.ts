import { describe, expect, it } from 'vitest'

import { claudeCodeCommand, configFile, cursorInstallLink } from './assistants'

const SERVER = 'https://kubemg.example.com'

describe('connecting an assistant', () => {
  it('starts the same bridge everywhere, for this server', () => {
    expect(claudeCodeCommand(SERVER)).toBe(
      'claude mcp add --scope user kubemg -- kubemg mcp --server https://kubemg.example.com',
    )
    const entry = { command: 'kubemg', args: ['mcp', '--server', SERVER] }
    expect(JSON.parse(configFile('claude-desktop', SERVER))).toEqual({ mcpServers: { kubemg: entry } })
    expect(JSON.parse(configFile('cursor', SERVER))).toEqual({ mcpServers: { kubemg: { type: 'stdio', ...entry } } })
  })

  it('keeps the address one word of the command', () => {
    expect(claudeCodeCommand('https://kubemg.example.com/;id')).toBe(
      "claude mcp add --scope user kubemg -- kubemg mcp --server 'https://kubemg.example.com/;id'",
    )
  })

  it('packs the same entry into the link Cursor opens', () => {
    const link = new URL(cursorInstallLink(SERVER))
    expect(link.protocol).toBe('cursor:')
    expect(link.searchParams.get('name')).toBe('kubemg')
    expect(JSON.parse(atob(link.searchParams.get('config') ?? ''))).toEqual({
      command: 'kubemg',
      args: ['mcp', '--server', SERVER],
    })
  })
})
