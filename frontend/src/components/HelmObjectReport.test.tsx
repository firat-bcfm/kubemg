// @vitest-environment jsdom
import { cleanup, render, screen } from '@testing-library/react'
import { afterEach, describe, expect, it } from 'vitest'
import { HelmObjectTable } from './HelmObjectReport'

afterEach(cleanup)

describe('HelmObjectTable', () => {
  // Every other message in this table is a refusal. A kept object is what the
  // chart asked for, and red would say something went wrong.
  it('explains a kept object without drawing it as a failure', () => {
    render(
      <HelmObjectTable
        objects={[
          { kind: 'PersistentVolumeClaim', name: 'data', action: 'kept', message: 'left in place' },
          { kind: 'Service', name: 'api', action: 'skipped', message: 'forbidden' },
        ]}
      />,
    )
    expect(screen.getByText('kept')).toBeTruthy()
    expect(screen.getByText('left in place').className).not.toContain('text-danger')
    expect(screen.getByText('forbidden').className).toContain('text-danger')
  })
})
