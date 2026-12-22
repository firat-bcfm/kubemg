/**
 * @vitest-environment jsdom
 */
import { cleanup, fireEvent, render, screen } from '@testing-library/react'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'

import { RowMenu, RowMenuItem } from './primitives'

/*
 * The menu is drawn at the end of the page. Without the focus going with it,
 * whoever opened it from the keyboard would tab through every row to reach it.
 */

const restart = vi.fn()
beforeEach(() => {
  restart.mockReset()
  render(
    <RowMenu label="Actions">
      <RowMenuItem onClick={() => {}}>Scale</RowMenuItem>
      <RowMenuItem onClick={restart}>Restart</RowMenuItem>
      <RowMenuItem onClick={() => {}}>Delete</RowMenuItem>
    </RowMenu>,
  )
  fireEvent.click(trigger())
})
afterEach(cleanup)

const trigger = () => screen.getByRole('button', { name: 'Actions' })
const press = (key: string) => fireEvent.keyDown(document.activeElement!, { key })
const focused = () => document.activeElement?.textContent

it('takes the focus to its first item and moves it with the arrows', () => {
  expect(focused()).toBe('Scale')
  press('ArrowDown')
  expect(focused()).toBe('Restart')
  press('End')
  expect(focused()).toBe('Delete')
  press('ArrowDown')
  expect(focused()).toBe('Scale')
  press('ArrowUp')
  expect(focused()).toBe('Delete')
  press('Home')
  expect(focused()).toBe('Scale')
})

it.each(['Escape', 'Tab'])('closes on %s and gives the focus back', (key) => {
  press(key)
  expect(screen.queryByRole('menu')).toBeNull()
  expect(document.activeElement).toBe(trigger())
})

it('gives the focus back once an action is taken', () => {
  fireEvent.click(screen.getByRole('menuitem', { name: 'Restart' }))
  expect(restart).toHaveBeenCalledOnce()
  expect(screen.queryByRole('menu')).toBeNull()
  expect(document.activeElement).toBe(trigger())
})
