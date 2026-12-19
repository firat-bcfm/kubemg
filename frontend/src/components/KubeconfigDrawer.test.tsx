/**
 * @vitest-environment jsdom
 */
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'

import type { Cluster, Kubeconfig, KubeconfigPolicy } from '../api/types'
import { KubeconfigDrawer } from './KubeconfigDrawer'

let policy: KubeconfigPolicy = { min_ttl_seconds: 600, default_ttl_seconds: 3600, max_ttl_seconds: 86400 }

const generate = vi.hoisted(() => vi.fn())

vi.mock('../api/client', () => ({
  fetchKubeconfigPolicy: () => Promise.resolve(policy),
  generateKubeconfig: generate,
  fetchCLIDownloads: () => Promise.resolve({ available: false, downloads: [], releases_url: 'https://github.com/kubemg/kubemg/releases' }),
  errorMessage: (_e: unknown, f: string) => f,
}))

const agent = { id: 1, name: 'edge-us', connection_mode: 'agent', namespaces: [] } as unknown as Cluster
const direct = { id: 2, name: 'legacy', connection_mode: 'direct', namespaces: [] } as unknown as Cluster

async function draw(cluster: Cluster) {
  render(<KubeconfigDrawer cluster={cluster} onClose={() => {}} />)
  await act(async () => {})
}

afterEach(cleanup)

describe('the kubeconfig sheet under cli_only', () => {
  it('offers the CLI instead of a file for an agent-mode cluster', async () => {
    policy = { ...policy, issuance: 'cli_only', server_url: 'https://kubemg.example.com', cli_session_max_hours: 12 }
    await draw(agent)
    expect(screen.getByText('kubemg login --server https://kubemg.example.com')).toBeTruthy()
    expect(screen.getByText('kubemg update-kubeconfig edge-us')).toBeTruthy()
    expect(screen.queryByRole('button', { name: /generate kubeconfig/i })).toBeNull()
  })

  it('still generates for a direct-mode cluster, which no CLI session governs', async () => {
    policy = { ...policy, issuance: 'cli_only' }
    await draw(direct)
    expect(screen.getByRole('button', { name: /generate kubeconfig/i })).toBeTruthy()
  })

  it('generates as before when files are allowed', async () => {
    policy = { ...policy, issuance: 'allowed' }
    await draw(agent)
    expect(screen.getByRole('button', { name: /generate kubeconfig/i })).toBeTruthy()
  })
})

describe('the kubeconfig sheet when files are allowed', () => {
  it('offers the command line beside the file for an agent-mode cluster', async () => {
    policy = { ...policy, issuance: 'allowed', server_url: 'https://kubemg.example.com' }
    await draw(agent)
    expect(screen.getByText('Or skip the file: use the kubemg command line')).toBeTruthy()
    expect(screen.getByText('kubemg update-kubeconfig edge-us')).toBeTruthy()
  })

  it('offers no command line for a direct-mode cluster, which has no CLI path', async () => {
    policy = { ...policy, issuance: 'allowed' }
    await draw(direct)
    expect(screen.queryByText('Or skip the file: use the kubemg command line')).toBeNull()
  })
})

describe('the access a kubeconfig is given', () => {
  const sentence = 'Giving this to an AI assistant? Choose Read-only.'
  const prod = { ...agent, environment: 'prod' } as Cluster
  const answer = (readOnly: boolean): Kubeconfig => ({
    cluster: 'edge-us',
    context: readOnly ? 'dana@edge-us-readonly' : 'dana@edge-us',
    namespace: 'default',
    ttl_seconds: 3600,
    expires_at: '2099-01-01T00:00:00Z',
    filename: readOnly ? 'edge-us-dana-readonly.kubeconfig' : 'edge-us-dana.kubeconfig',
    kubeconfig: 'apiVersion: v1',
    k8s_role: readOnly ? 'view' : 'edit',
    service_account: '',
    connection_mode: 'agent',
    server: 'https://kubemg.example.com/api/v1/clusters/1/proxy',
    read_only: readOnly || undefined,
  })
  const choose = (name: string) => fireEvent.click(screen.getByRole('button', { name }))
  const submit = () => act(async () => fireEvent.click(screen.getByRole('button', { name: /generate/i })))

  it('follows the choice into the request, the commands and the line for an assistant', async () => {
    policy = { ...policy, issuance: 'allowed', server_url: 'https://kubemg.example.com' }
    generate.mockImplementation(async (_id, _ttl, _ns, readOnly: boolean) => answer(readOnly))
    await draw(prod)

    await submit()
    expect(generate).toHaveBeenLastCalledWith(1, 3600, '', false)
    expect(screen.getByText('kubemg update-kubeconfig edge-us')).toBeTruthy()
    expect(screen.queryByText(/claude/)).toBeNull()

    choose('Read-only')
    expect(screen.getByText('kubemg update-kubeconfig edge-us --read-only')).toBeTruthy()
    await submit()
    expect(generate).toHaveBeenLastCalledWith(1, 3600, '', true)
    expect(screen.getByText('dana@edge-us-readonly')).toBeTruthy()
    expect(screen.getByText('KUBECONFIG=./edge-us-dana-readonly.kubeconfig claude')).toBeTruthy()
  })

  it('mentions an assistant on production while Full is chosen, and nowhere else', async () => {
    policy = { ...policy, issuance: 'allowed' }
    await draw(prod)
    expect(screen.getByText(sentence)).toBeTruthy()
    choose('Read-only')
    expect(screen.queryByText(sentence)).toBeNull()
    cleanup()

    for (const environment of ['staging', 'dev']) {
      await draw({ ...agent, environment } as Cluster)
      expect(screen.queryByText(sentence)).toBeNull()
      cleanup()
    }
    await draw({ ...direct, environment: 'prod' } as Cluster)
    expect(screen.queryByText(sentence)).toBeNull()
  })

  it('is absent on a direct-mode cluster, and chooses the command under cli_only', async () => {
    policy = { ...policy, issuance: 'allowed' }
    await draw(direct)
    expect(screen.queryByRole('group', { name: 'Access' })).toBeNull()
    cleanup()

    policy = { ...policy, issuance: 'cli_only' }
    await draw(prod)
    choose('Read-only')
    expect(screen.getByText('kubemg update-kubeconfig edge-us --read-only')).toBeTruthy()
  })
})
