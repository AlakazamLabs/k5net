// @vitest-environment jsdom
// "Show in the menu bar at login" on General: what the shell says, never what was pressed. The file itself
// is tested in src-tauri/src/login.rs.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, cleanup, fireEvent, render, screen } from '@testing-library/react'
import { status } from '@/lib/fixtures'
import { set } from '@/lib/store'
import { Main } from './Main'

const shell = vi.hoisted(() => ({ now: 'off' as string, asked: [] as (boolean | null)[], broken: false }))
vi.mock('@/lib/bridge', async (original) => ({
  ...(await original<typeof import('@/lib/bridge')>()),
  doctor: async () => '{}',
  openAtLogin: async (on: boolean | null = null) => {
    if (on !== null) {
      shell.asked.push(on)
      if (shell.broken) throw new Error('read-only')
      shell.now = on ? 'on' : 'off'
    }
    return shell.now
  },
}))

const flush = () => act(async () => {})
const sw = () => screen.getByRole('switch', { name: 'Show in the menu bar at login' }) as HTMLButtonElement
async function open(now: string, demo: string | null = null) {
  shell.now = now
  set({ reading: { kind: 'status', status: status() }, info: { version: '0.1.0', platform: 'macos', demo, vibrancy: 'native', rounded: true }, now: new Date(), at: null, doctor: null })
  const r = render(<Main />)
  await flush()
  return r.container
}

beforeEach(() => {
  localStorage.clear()
  shell.asked = []
  shell.broken = false
})
afterEach(cleanup)

describe('Show in the menu bar at login', () => {
  it('shows what the shell says, and its line follows the switch', async () => {
    const c = await open('off')
    expect(sw().getAttribute('aria-checked')).toBe('false')
    const says = () => c.querySelector('.row.set')?.textContent
    const OFF = 'Show in the menu bar at loginThe network still starts with this Mac, but you won’t see that it’s running until you open K5 Net.'
    expect(says()).toBe(OFF)
    // Opening the page asked, and changed nothing.
    expect(shell.asked).toEqual([])
    fireEvent.click(sw())
    await flush()
    expect(sw().getAttribute('aria-checked')).toBe('true')
    expect(says()).toBe('Show in the menu bar at loginThe network starts with this Mac either way. The icon lets you see that it’s running.')
    fireEvent.click(sw())
    await flush()
    expect(says()).toBe(OFF)
    expect([sw().getAttribute('aria-checked'), shell.asked]).toEqual(['false', [true, false]])
  })

  it('a file someone changed, or an app not installed: it can’t be pressed, and says what to do', async () => {
    for (const [now, words] of [
      ['changed', 'changed outside K5 Net'],
      ['not_installed', 'Move K5 Net to your Applications folder first'],
    ]) {
      const c = await open(now)
      expect([sw().getAttribute('aria-checked'), sw().disabled]).toEqual(['false', true])
      expect(c.querySelector('.row.set')?.textContent).toContain(words)
      cleanup()
    }
  })

  it('a change that failed says so, and the switch stays', async () => {
    const c = await open('off')
    shell.broken = true
    fireEvent.click(sw())
    await flush()
    expect([sw().getAttribute('aria-checked'), sw().disabled]).toEqual(['false', false])
    expect(c.querySelector('.row.set')?.textContent).toContain('Couldn’t change it. Nothing changed.')
  })

  it('looks again when the window comes back, and isn’t there where the system has none', async () => {
    await open('on')
    shell.now = 'off'
    act(() => void window.dispatchEvent(new FocusEvent('focus')))
    await flush()
    expect(sw().getAttribute('aria-checked')).toBe('false')
    cleanup()
    const c = await open('unavailable')
    expect(c.querySelector('.row.set')).toBeNull()
  })
})
