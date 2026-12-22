/**
 * @vitest-environment jsdom
 */
import { act, cleanup, render, screen } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'

import type { ShellState } from '../api/types'
import { ShellDockContext } from '../state/shell-dock-context'
import type { ShellDockState } from '../state/shell-dock-context'
import { ShellDock } from './ShellDock'

/*
 * #360: with agents given an address of their own, the shell's kubectl still
 * dials the public URL from inside the cluster. The dock says so, because a
 * prompt whose every kubectl hangs says nothing by itself.
 */

const shell = vi.hoisted(() => ({
  next: null as ShellState | null,
  start: null as null | (() => Promise<ShellState>),
  starts: 0,
}))
vi.mock('../api/client', () => ({
  startShell: () => {
    shell.starts += 1
    return shell.start ? shell.start() : Promise.resolve(shell.next)
  },
  fetchShell: () => Promise.resolve(shell.next),
  stopShell: () => Promise.resolve(),
  errorMessage: (_cause: unknown, fallback: string) => fallback,
}))

afterEach(() => {
  cleanup()
  shell.start = null
  shell.starts = 0
})

function starting(kubectl_url?: string): ShellState {
  return {
    enabled: true,
    available: true,
    idle_timeout_seconds: 900,
    max_lifetime_seconds: 3600,
    recorded: true,
    kubectl_url,
    status: { exists: true, ready: false, phase: 'Pending' },
  }
}

const dock: ShellDockState = {
  open: true,
  clusterId: 7,
  clusterName: 'edge',
  expanded: false,
  openOn: () => {},
  toggle: () => {},
  close: () => {},
  setExpanded: () => {},
}

function renderDock() {
  render(
    <ShellDockContext.Provider value={dock}>
      <ShellDock />
    </ShellDockContext.Provider>,
  )
}

describe('ShellDock', () => {
  it('says where kubectl dials when agents have their own address', async () => {
    shell.next = starting('https://kubemg.internal')
    renderDock()

    expect(await screen.findByText('https://kubemg.internal')).not.toBeNull()
    expect(screen.getByText(/kubectl here connects to/)).not.toBeNull()
  })

  it('says nothing of it when agents dial the public URL too', async () => {
    shell.next = starting()
    renderDock()

    expect(await screen.findByText(/The shell is starting/)).not.toBeNull()
    expect(screen.queryByText(/kubectl here connects to/)).toBeNull()
  })

  // Starting can take most of a minute, which is long enough to hide the dock
  // and come back. The answer to the hidden dock is dropped, so opening it again
  // has to ask again or it waits on nothing.
  it.each([
    ['was hidden before the shell answered', () => new Promise<ShellState>(() => {})],
    ['failed to start one', () => Promise.reject(new Error('no'))],
  ])('asks again when it is reopened after it %s', async (_case, first) => {
    const at = (open: boolean) => (
      <ShellDockContext.Provider value={{ ...dock, open }}>
        <ShellDock />
      </ShellDockContext.Provider>
    )
    shell.start = first
    const view = render(at(true))
    await act(async () => {})
    expect(shell.starts).toBe(1)

    view.rerender(at(false))
    shell.start = null
    shell.next = starting()
    view.rerender(at(true))
    expect(await screen.findByText(/The shell is starting/)).not.toBeNull()
    expect(shell.starts).toBe(2)
  })

  it('does not start a second shell when one that is coming up is hidden and reopened', async () => {
    const at = (open: boolean) => (
      <ShellDockContext.Provider value={{ ...dock, open }}>
        <ShellDock />
      </ShellDockContext.Provider>
    )
    shell.next = starting()
    const view = render(at(true))
    await screen.findByText(/The shell is starting/)
    view.rerender(at(false))
    view.rerender(at(true))
    await screen.findByText(/The shell is starting/)
    expect(shell.starts).toBe(1)
  })
})
