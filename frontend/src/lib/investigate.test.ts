import { describe, expect, it } from 'vitest'

import type { Pod, ResourceDescribeResult } from '../api/types'
import { canInvestigate, needsLook, parseAnswer, parseReference } from './investigate'

const opens = (raw: string) => {
  const found = parseReference(raw)
  return found && { ...found.target, view: found.view }
}

describe('a reference', () => {
  it('opens the object on the view it names', () => {
    expect(opens('pods/payments/api-7d9f#logs')).toMatchObject({
      kind: 'pods', label: 'Pod', namespace: 'payments', name: 'api-7d9f', tab: 'logs', view: 'Logs',
    })
    expect(opens('deployments/shop/api#events')).toMatchObject({ tab: 'describe', view: 'Events' })
    expect(opens('configmaps/shop/api-config')).toMatchObject({ kind: 'configmaps', view: '' })
    expect(opens('nodes/worker-2')).toMatchObject({ kind: 'nodes', namespace: undefined, name: 'worker-2' })
  })

  it('opens the form that does what was suggested, where the kind has one', () => {
    expect(opens('deployments/shop/api#scale')).toMatchObject({ action: 'scale', view: 'Scale' })
    expect(opens('deployments/shop/api#edit')).toMatchObject({ tab: 'yaml', editing: true, view: 'Edit' })
    // A DaemonSet has no replica count, and a pod is not restarted.
    for (const raw of ['daemonsets/shop/agent#scale', 'pods/shop/api-1#restart']) {
      expect(opens(raw)).toMatchObject({ view: '' })
      expect(opens(raw)).not.toHaveProperty('action')
    }
  })

  it('is nothing unless it names an object this console opens', () => {
    for (const raw of [
      'https://evil.example/x',
      '//evil.example/pods/x',
      'javascript:alert(1)',
      'widgets/shop/api',
      'pods/api-1',
      'nodes/shop/worker-2',
      'pods/shop/../../secrets',
      'pods/shop/API_1',
      'pods//api-1',
      'helmreleases/shop/api',
      'pods/shop/api-1#logs#x',
    ])
      expect(parseReference(raw), raw).toBeNull()
  })
})

describe('an answer', () => {
  it('is cut into headings, lists, text and code', () => {
    const blocks = parseAnswer(
      '## Likely cause\n`DATABASE_URL` is **not** set.\n\n## Evidence\n- exit code 1 [[pods/shop/api-1#logs]]\n1. second\n\n```bash\nkubectl get pods\n\n  -n shop\n```\ndone',
    )
    expect(blocks.map((block) => block.type)).toEqual(['heading', 'text', 'heading', 'list', 'code', 'text'])
    expect(blocks[1]).toEqual({
      type: 'text',
      spans: [
        { type: 'code', text: 'DATABASE_URL' },
        { type: 'text', text: ' is ' },
        { type: 'strong', text: 'not' },
        { type: 'text', text: ' set.' },
      ],
    })
    expect(blocks[3]).toMatchObject({ items: [[{ text: 'exit code 1 ' }, { type: 'ref', view: 'Logs' }], [{ text: 'second' }]] })
    expect(blocks[4]).toEqual({ type: 'code', text: 'kubectl get pods\n\n  -n shop' })
  })

  it('keeps links, images and HTML as the characters they are', () => {
    const hostile = '[here](https://evil.example) ![x](https://evil.example/p.png) <img src=x onerror=alert(1)> [[https://evil.example]]'
    expect(parseAnswer(hostile)).toEqual([{ type: 'text', spans: [{ type: 'text', text: hostile }] }])
  })

  it('can be read before it is finished', () => {
    expect(parseAnswer('Run:\n  ```\n  kubectl')).toEqual([
      { type: 'text', spans: [{ type: 'text', text: 'Run:' }] },
      { type: 'code', text: 'kubectl' },
    ])
    expect(parseAnswer('see [[pods/shop/ap')).toEqual([
      { type: 'text', spans: [{ type: 'text', text: 'see [[pods/shop/ap' }] },
    ])
  })
})

describe('what it is offered on', () => {
  const pod = (over: Partial<Pod>) => ({ phase: 'Running', ready: 1, total: 1, containers: [], ...over }) as unknown as Pod
  const described = (spec: string, status: string) =>
    ({
      conditions: [],
      spec_summary: [{ path: 'replicas', value: spec }],
      status_summary: [{ path: 'readyReplicas', value: status }],
    }) as unknown as ResourceDescribeResult

  it('is the kinds diagnose reads, in a namespace', () => {
    expect(canInvestigate('pods', 'shop')).toBe(true)
    expect(canInvestigate('pods', undefined)).toBe(false)
    expect(canInvestigate('services', 'shop')).toBe(false)
  })

  it('is an object that is not well', () => {
    expect(needsLook('pods', null, pod({}), false)).toBe(false)
    expect(needsLook('pods', null, pod({ ready: 0 }), false)).toBe(true)
    expect(needsLook('pods', null, pod({ phase: 'Pending', ready: 0 }), false)).toBe(true)
    expect(needsLook('pods', null, pod({ phase: 'Succeeded', ready: 0 }), false)).toBe(false)
    expect(needsLook('deployments', null, undefined, false)).toBe(false)
    expect(needsLook('deployments', described('2', '2'), undefined, true)).toBe(true)
    expect(needsLook('statefulsets', described('3', '3'), undefined, false)).toBe(false)
    expect(needsLook('statefulsets', described('3', '2'), undefined, false)).toBe(true)
    expect(needsLook('deployments', described('0', '0'), undefined, false)).toBe(false)
  })
})
