/**
 * What each AI assistant is told to run. All of them start the same thing, the
 * kubemg command line as a bridge to this server; only the form differs.
 */

import { shellQuote } from './shellQuote'

export type Assistant = 'claude-code' | 'claude-desktop' | 'cursor'

const NAME = 'kubemg'

function args(server: string): string[] {
  return ['mcp', '--server', server]
}

/** `--scope user` adds it for every project rather than the open folder. */
export function claudeCodeCommand(server: string): string {
  return `claude mcp add --scope user ${NAME} -- kubemg ${args(server).map(shellQuote).join(' ')}`
}

/** The block a client's own configuration file takes. */
export function configFile(assistant: 'claude-desktop' | 'cursor', server: string): string {
  const entry = { command: 'kubemg', args: args(server) }
  return JSON.stringify(
    { mcpServers: { [NAME]: assistant === 'cursor' ? { type: 'stdio', ...entry } : entry } },
    null,
    2,
  )
}

/** Opens Cursor and asks whether to add the server. */
export function cursorInstallLink(server: string): string {
  const config = btoa(JSON.stringify({ command: 'kubemg', args: args(server) }))
  return `cursor://anysphere.cursor-deeplink/mcp/install?name=${NAME}&config=${encodeURIComponent(config)}`
}
