import { describe, expect, it } from 'vitest'

import { activeReadOnly, assistantCommand, canExtend, extensions, readOnlyLabel, sameReadOnly } from './readOnly'

const now = new Date(2026, 11, 19, 14, 0).getTime()
const until = (hours: number) => new Date(now + hours * 3_600_000).toISOString()

describe('read-only mode', () => {
  it('is over at its end, to the second', () => {
    const mode = { scope: 'all' as const, until: until(1) }
    expect(activeReadOnly(mode, now + 3_599_000)).toBe(mode)
    expect(activeReadOnly(mode, now + 3_600_000)).toBeNull()
    expect(activeReadOnly({ scope: 'all' }, now)).toBeTruthy()
    expect(activeReadOnly(undefined, now)).toBeNull()
  })

  it('says when it ends', () => {
    expect(readOnlyLabel({ scope: 'all', until: until(4) })).toBe('Read-only until 18:00')
    expect(readOnlyLabel({ scope: 'all' })).toBe('Read-only until turned off')
  })

  it('offers only what is longer or wider', () => {
    expect(extensions({ scope: 'production', until: until(3) }, now)).toEqual({
      lengths: ['4', '8', 'off'],
      scopes: ['production', 'all'],
    })
    expect(extensions({ scope: 'all', until: until(8) }, now)).toEqual({ lengths: ['off'], scopes: ['all'] })
    expect(extensions({ scope: 'production' }, now).lengths).toEqual(['off'])
    expect(canExtend({ scope: 'production' })).toBe(true)
    expect(canExtend({ scope: 'all', until: until(1) })).toBe(true)
    expect(canExtend({ scope: 'all' })).toBe(false)
  })

  it('knows one mode from two spellings of its end', () => {
    expect(
      sameReadOnly(
        { scope: 'all', until: '2026-12-19T18:00:00Z' },
        { scope: 'all', until: '2026-12-19T21:00:00+03:00' },
      ),
    ).toBe(true)
    expect(sameReadOnly({ scope: 'all' }, { scope: 'production' })).toBe(false)
    expect(sameReadOnly(undefined, null)).toBe(true)
    expect(sameReadOnly({ scope: 'all' }, null)).toBe(false)
  })
})

describe('the line that starts an assistant', () => {
  it('names the file, and quotes one a shell would read into', () => {
    expect(assistantCommand('prod-eu-dana-readonly.kubeconfig')).toBe(
      'KUBECONFIG=./prod-eu-dana-readonly.kubeconfig claude',
    )
    expect(assistantCommand("prod eu-$(id)'s.kubeconfig")).toBe(
      "KUBECONFIG='./prod eu-$(id)'\\''s.kubeconfig' claude",
    )
  })
})
