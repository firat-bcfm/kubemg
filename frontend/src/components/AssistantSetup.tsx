import { useEffect, useState } from 'react'
import { Download, ExternalLink } from 'lucide-react'
import { fetchCLIDownloads } from '../api/client'
import type { CLIDownloads } from '../api/types'
import { claudeCodeCommand, configFile, cursorInstallLink, type Assistant } from '../lib/assistants'
import { DOCS } from '../lib/docs'
import { DocsLink } from './DocsLink'
import { CodeBlock, Panel, Tabs } from './primitives'

const LINK =
  'inline-flex items-center gap-1.5 self-start rounded-control border border-line bg-surface px-2.5 py-1.5 text-body text-fg transition-colors hover:border-accent-line'

/**
 * How to connect an AI assistant, with this server filled in. Each one starts
 * `kubemg mcp`, so the sign-in above is what it runs on: it reads as that
 * person and stops when that session ends.
 */
export function AssistantSetup({ serverURL }: { serverURL: string }) {
  const server = serverURL || window.location.origin
  const [assistant, setAssistant] = useState<Assistant>('claude-code')
  const [downloads, setDownloads] = useState<CLIDownloads | null>(null)

  useEffect(() => {
    let live = true
    fetchCLIDownloads()
      .then((answer) => {
        if (live) setDownloads(answer)
      })
      .catch(() => {})
    return () => {
      live = false
    }
  }, [])

  const extension = downloads?.desktop_extension

  return (
    <Panel
      title="Connect an AI assistant"
      actions={<DocsLink to={DOCS.access.assistants} />}
      bodyClassName="flex flex-col gap-3 p-4"
    >
      <Tabs
        ariaLabel="Assistant"
        value={assistant}
        onChange={setAssistant}
        options={[
          { value: 'claude-code', label: 'Claude Code' },
          { value: 'claude-desktop', label: 'Claude Desktop' },
          { value: 'cursor', label: 'Cursor' },
        ]}
      />
      {assistant === 'claude-code' ? (
        <CodeBlock label="Run once, after kubemg login" value={claudeCodeCommand(server)} wrap />
      ) : null}
      {assistant === 'claude-desktop' ? (
        <>
          {extension ? (
            <a href={extension.path} download title={`SHA-256 ${extension.sha256}`} className={LINK}>
              <Download aria-hidden="true" className="size-3.5" />
              Extension for macOS and Windows
            </a>
          ) : null}
          <CodeBlock
            label={extension ? 'Or in claude_desktop_config.json' : 'In claude_desktop_config.json'}
            value={configFile('claude-desktop', server)}
          />
        </>
      ) : null}
      {assistant === 'cursor' ? (
        <>
          <a href={cursorInstallLink(server)} className={LINK}>
            <ExternalLink aria-hidden="true" className="size-3.5" />
            Add to Cursor
          </a>
          <CodeBlock label="Or in ~/.cursor/mcp.json" value={configFile('cursor', server)} />
        </>
      ) : null}
    </Panel>
  )
}
