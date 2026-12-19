/**
 * @vitest-environment jsdom
 */
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import type { AgentInstall, AgentTeamGroups, Cluster } from '../api/types'
import { AgentInstallSheet } from './AgentInstallSheet'

/*
 * Re-opening the install package for a cluster that already exists. What is
 * asserted is that it renders what the server returns for this cluster, that
 * the single-use URL is said to be single-use, that a package a rotation
 * already answered with is shown rather than fetched again, and that a failed
 * render says so rather than showing an empty sheet.
 */

const calls: number[] = []
let answer: () => Promise<AgentInstall> = async () => install()
const confirmed: Array<{ id: number; teams: string[] }> = []
let confirmAnswer: () => Promise<AgentTeamGroups> = async () => ({
  team_groups: ['payments'],
  confirmed_team_groups: ['payments'],
  waiting_team_groups: [],
  read_only_group_confirmed: true,
})

vi.mock('../api/client', () => ({
  fetchAgentInstall: (id: number) => {
    calls.push(id)
    return answer()
  },
  confirmAgentTeamGroups: (id: number, teams: string[]) => {
    confirmed.push({ id, teams })
    return confirmAnswer()
  },
  errorMessage: (_err: unknown, fallback: string) => fallback,
}))

const cluster = { id: 7, name: 'prod' } as Cluster

function install(over: Partial<AgentInstall> = {}): AgentInstall {
  return {
    cluster_id: 7,
    cluster: 'prod',
    namespace: 'kubemg-system',
    image: 'ghcr.io/kubemg/kubemg-agent:test',
    bastion_url: 'https://kubemg.example.com',
    package_dir: 'kubemg-agent',
    agent_token: 'tok-secret',
    manifest_url: 'https://kubemg.example.com/install/kmgi_ticket/agent.yaml',
    archive_url: 'https://kubemg.example.com/install/kmgi_ticket/kustomize.tar.gz',
    download_expires_at: new Date(Date.now() + 15 * 60_000).toISOString(),
    apply_command: 'kubectl apply -f https://kubemg.example.com/install/kmgi_ticket/agent.yaml',
    kustomize_command: 'curl -sfL … | tar -xz\nkubectl apply -k kubemg-agent',
    manifest: 'apiVersion: v1\nkind: Namespace\n',
    files: {},
    team_groups: [],
    confirmed_team_groups: [],
    waiting_team_groups: [],
    read_only_group_confirmed: true,
    ...over,
  }
}

beforeEach(() => {
  calls.length = 0
  confirmed.length = 0
  answer = async () => install()
  confirmAnswer = async () => ({
    team_groups: ['payments'],
    confirmed_team_groups: ['payments'],
    waiting_team_groups: [],
    read_only_group_confirmed: true,
  })
})
afterEach(cleanup)

describe('AgentInstallSheet', () => {
  it('renders the package the server returns for this cluster', async () => {
    render(<AgentInstallSheet cluster={cluster} onClose={() => {}} />)

    expect(calls).toEqual([7])
    await waitFor(() =>
      expect(
        screen.getByText(
          'kubectl apply -f https://kubemg.example.com/install/kmgi_ticket/agent.yaml',
        ),
      ).toBeTruthy(),
    )
    // The upgrade path is the point of the sheet, so it is stated, not implied.
    expect(screen.getByText(/Run again to upgrade/)).toBeTruthy()
  })

  it('says the install URL works once, and offers a fresh one', async () => {
    render(<AgentInstallSheet cluster={cluster} onClose={() => {}} />)

    await waitFor(() => expect(screen.getByText(/works once/)).toBeTruthy())
    screen.getByRole('button', { name: 'New URL' }).click()
    await waitFor(() => expect(calls).toEqual([7, 7]))
  })

  it('never points a browser download at the single-use URL', async () => {
    const { container } = render(<AgentInstallSheet cluster={cluster} onClose={() => {}} />)

    await waitFor(() => expect(screen.getByText('Download YAML')).toBeTruthy())
    expect(container.ownerDocument.querySelector('a[href*="/install/"]')).toBeNull()
  })

  it('shows the package a rotation answered with, without fetching another', async () => {
    render(
      <AgentInstallSheet
        cluster={cluster}
        rotated={install({ apply_command: 'kubectl apply -f rotated' })}
        onClose={() => {}}
      />,
    )

    expect(screen.getByText('kubectl apply -f rotated')).toBeTruthy()
    expect(screen.getByText(/Token rotated/)).toBeTruthy()
    expect(calls).toEqual([])
  })

  it('masks the registration token until it is asked for', async () => {
    render(<AgentInstallSheet cluster={cluster} onClose={() => {}} />)

    await waitFor(() => expect(screen.getByText('Registration token')).toBeTruthy())
    expect(screen.queryByText('tok-secret')).toBeNull()
  })

  it('offers no pull secret step when none is configured', async () => {
    render(<AgentInstallSheet cluster={cluster} onClose={() => {}} />)

    await waitFor(() => expect(screen.getByText('Install command')).toBeTruthy())
    expect(screen.queryByText('First, the pull secret')).toBeNull()
  })

  it('puts the pull secret step before the install command when one is configured', async () => {
    const command =
      'kubectl -n kubemg-system create secret docker-registry mirror-pull --docker-server=registry.corp'
    answer = async () =>
      install({ image_pull_secret: 'mirror-pull', pull_secret_command: command })
    render(<AgentInstallSheet cluster={cluster} onClose={() => {}} />)

    await waitFor(() => expect(screen.getByText(command)).toBeTruthy())
    const step = screen.getByText('First, the pull secret')
    const installLabel = screen.getByText('Install command')
    // Order is the instruction: the Secret has to exist before the pod first pulls.
    expect(
      step.compareDocumentPosition(installLabel) & Node.DOCUMENT_POSITION_FOLLOWING,
    ).toBeTruthy()
  })

  it('explains a render that failed instead of showing an empty sheet', async () => {
    answer = async () => {
      throw new Error('nope')
    }
    render(<AgentInstallSheet cluster={cluster} onClose={() => {}} />)

    await waitFor(() =>
      expect(screen.getByText('Could not render the install package.')).toBeTruthy(),
    )
    expect(screen.queryByText('Registration token')).toBeNull()
  })

  it('shows no groups section when nothing waits and no group is granted', async () => {
    render(<AgentInstallSheet cluster={cluster} onClose={() => {}} />)

    await waitFor(() => expect(screen.getByText('Install command')).toBeTruthy())
    expect(screen.queryByText('Kubernetes groups')).toBeNull()
  })

  it('says a team group waits for the re-apply, and records it when confirmed', async () => {
    answer = async () =>
      install({ team_groups: ['payments'], confirmed_team_groups: [], waiting_team_groups: ['payments'] })
    render(<AgentInstallSheet cluster={cluster} onClose={() => {}} />)

    await waitFor(() => expect(screen.getByText(/Waiting for the agent re-apply/)).toBeTruthy())
    fireEvent.click(screen.getByRole('button', { name: 'I re-applied this package' }))

    // What is confirmed is exactly the list this package carries.
    await waitFor(() => expect(confirmed).toEqual([{ id: 7, teams: ['payments'] }]))
    await waitFor(() => expect(screen.getByText(/^Active:/).textContent).toBe('Active: kubemg:g:payments, kubemg:readonly'))
    expect(screen.queryByText(/Waiting for the agent re-apply/)).toBeNull()
    expect(screen.queryByRole('button', { name: 'I re-applied this package' })).toBeNull()
  })

  it('asks for the re-apply on a cluster with no teams while the read-only group waits', async () => {
    answer = async () => install({ read_only_group_confirmed: false })
    confirmAnswer = async () => ({
      team_groups: [],
      confirmed_team_groups: [],
      waiting_team_groups: [],
      read_only_group_confirmed: true,
    })
    render(<AgentInstallSheet cluster={cluster} onClose={() => {}} />)

    await waitFor(() =>
      expect(screen.getByText(/Waiting for the agent re-apply/).textContent).toContain(
        'kubemg:readonly. Apply this package, then confirm. Read-only mode hides nodes meanwhile.',
      ),
    )
    fireEvent.click(screen.getByRole('button', { name: 'I re-applied this package' }))
    await waitFor(() => expect(confirmed).toEqual([{ id: 7, teams: [] }]))
    await waitFor(() => expect(screen.queryByText('Kubernetes groups')).toBeNull())
  })

  it('keeps the team groups waiting when the confirmation fails', async () => {
    answer = async () =>
      install({ team_groups: ['payments'], confirmed_team_groups: [], waiting_team_groups: ['payments'] })
    confirmAnswer = async () => {
      throw new Error('nope')
    }
    render(<AgentInstallSheet cluster={cluster} onClose={() => {}} />)

    await waitFor(() => expect(screen.getByText(/Waiting for the agent re-apply/)).toBeTruthy())
    fireEvent.click(screen.getByRole('button', { name: 'I re-applied this package' }))
    await waitFor(() => expect(screen.getByText('Could not record the re-apply.')).toBeTruthy())
    expect(screen.getByText(/Waiting for the agent re-apply/)).toBeTruthy()
  })
})
