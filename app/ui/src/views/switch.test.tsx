// @vitest-environment jsdom
// The on/off switch in General and in the drop-down: when it shows,
// the question before turning off, and that it says what the daemon says.
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { act, cleanup, fireEvent, render, screen, within } from '@testing-library/react'
import type { Status } from '@/lib/contract'
import { status } from '@/lib/fixtures'
import { set } from '@/lib/store'
import { AGAIN_MS, resetSwitch, settle } from '@/lib/switch'
import type { Platform } from '@/lib/words'
import { Main } from './Main'
import { Popover } from './Popover'

const shell = vi.hoisted(() => ({ asked: [] as boolean[], answers: [] as string[], hidden: 0 }))
vi.mock('@/lib/bridge', async (original) => ({
  ...(await original<typeof import('@/lib/bridge')>()),
  doctor: async () => '{}',
  openAtLogin: async () => 'unavailable',
  hidePopover: async () => void shell.hidden++,
  daemonSwitch: async (on: boolean) => {
    shell.asked.push(on)
    return shell.answers.shift() ?? 'done'
  },
}))

const NOW = new Date(2026, 10, 29, 21, 12, 0)
const base = status()
const doc = (over: Partial<Status['this_machine']>, rest: Partial<Status> = {}): Status => ({ ...base, ...rest, this_machine: { ...base.this_machine, can_switch: true, ...over } })
const ON = doc({ on: true })
const OFF = doc({ on: false, up_seconds: 'unknown' })
/** On, and nothing answers yet. */
const JOINING = doc(
  { on: true, up_seconds: 1 },
  { hubs: base.hubs === 'unknown' ? 'unknown' : base.hubs.map((h) => ({ ...h, state: 'connecting' as const, session: 'none' as const })), peers: [] },
)

function say(s: Status, platform: Platform = 'macos'): void {
  set({ reading: { kind: 'status', status: s }, info: { version: '0.1.0', platform, demo: null, vibrancy: 'native', rounded: true }, now: NOW, at: NOW, doctor: null })
}
/** A new document, as boot.ts takes it. */
const comes = (s: Status) =>
  act(() => {
    say(s)
    settle(s)
  })
const sw = () => screen.getByRole('switch', { name: 'K5 Net on alpha' }) as HTMLButtonElement
const flush = () => act(async () => void (await vi.advanceTimersByTimeAsync(0)))
const line = (c: HTMLElement) => c.querySelector('.hero .st')?.textContent

beforeEach(() => {
  vi.useFakeTimers()
  localStorage.clear()
  shell.asked = []
  shell.answers = []
  shell.hidden = 0
  resetSwitch()
})
afterEach(() => {
  cleanup()
  vi.useRealTimers()
})

describe('when it shows', () => {
  it('only when the document says can_switch; else the word, and the command', () => {
    say(ON)
    const { container } = render(<Main />)
    expect(sw().getAttribute('aria-checked')).toBe('true')
    expect(container.querySelector('.onoff')?.textContent).toBe('On')
    expect(container.textContent).not.toContain('sudo k5net')
    comes(doc({ on: true, can_switch: false }))
    expect(screen.queryByRole('switch')).toBeNull()
    expect(container.querySelector('.onoff')?.textContent).toBe('On')
    expect(container.textContent).toContain('sudo k5net down')
  })
})

describe('turning it off', () => {
  it('asks first, Cancel has the focus, and Escape or Cancel changes nothing', () => {
    say(ON)
    render(<Main />)
    fireEvent.click(sw())
    const ask = screen.getByRole('alertdialog', { name: 'Turn off K5 Net on alpha?' })
    expect(Array.from(ask.querySelectorAll('p')).map((p) => p.textContent)).toEqual([
      'This Mac leaves the network, and anyone using it from another machine is disconnected, you included. Your other machines aren’t affected.',
      'It stays off until you turn it back on here, or this Mac restarts.',
    ])
    expect(document.activeElement?.textContent).toBe('Cancel')
    fireEvent.keyDown(document.activeElement!, { key: 'Escape' })
    expect(screen.queryByRole('alertdialog')).toBeNull()
    fireEvent.click(sw())
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }))
    expect(screen.queryByRole('alertdialog')).toBeNull()
    expect(shell.asked).toEqual([])
    expect(sw().getAttribute('aria-checked')).toBe('true')
  })

  it('the switch moves when the document says so, not when it is pressed', async () => {
    say(ON)
    const { container } = render(<Main />)
    fireEvent.click(sw())
    fireEvent.click(screen.getByRole('button', { name: 'Turn off' }))
    await flush()
    expect(shell.asked).toEqual([false])
    expect([sw().getAttribute('aria-checked'), sw().disabled]).toEqual(['true', true])
    comes(OFF)
    expect([sw().getAttribute('aria-checked'), sw().disabled]).toEqual(['false', false])
    expect(line(container)).toBe('Off until you turn it on, or this Mac restarts.')
  })

  it('refused, or failed: it stays as it was, with one line; the line goes when it no longer holds', async () => {
    for (const answer of ['refused', 'failed']) {
      resetSwitch()
      shell.answers = [answer]
      say(ON)
      const { container } = render(<Main />)
      fireEvent.click(sw())
      fireEvent.click(screen.getByRole('button', { name: 'Turn off' }))
      await flush()
      expect([sw().getAttribute('aria-checked'), sw().disabled]).toEqual(['true', false])
      expect(container.textContent).toContain('Couldn’t turn it off. Nothing changed.')
      // It went off after all (a down that left something behind is down).
      comes(OFF)
      expect(container.textContent).not.toContain('Nothing changed')
      cleanup()
    }
  })
})

describe('turning it on', () => {
  it('no question; “Connecting…” until the network answers, and no second press meanwhile', async () => {
    say(OFF)
    const { container } = render(<Main />)
    fireEvent.click(sw())
    await flush()
    expect(screen.queryByRole('alertdialog')).toBeNull()
    expect(shell.asked).toEqual([true])
    expect([line(container), sw().disabled]).toEqual(['Connecting…', true])
    // Up, but nobody answers yet: still connecting, however long the document takes.
    comes(JOINING)
    await act(async () => void (await vi.advanceTimersByTimeAsync(30_000)))
    expect([line(container), sw().disabled, sw().getAttribute('aria-checked')]).toEqual(['Connecting…', true, 'true'])
    comes(ON)
    expect([line(container), sw().disabled]).toEqual(['On the network', false])
  })

  it('busy reads as still connecting, and it asks again by itself', async () => {
    shell.answers = ['busy', 'busy', 'done']
    say(OFF)
    const { container } = render(<Main />)
    fireEvent.click(sw())
    await flush()
    expect([shell.asked.length, line(container)]).toEqual([1, 'Connecting…'])
    await act(async () => void (await vi.advanceTimersByTimeAsync(AGAIN_MS)))
    await act(async () => void (await vi.advanceTimersByTimeAsync(AGAIN_MS)))
    expect(shell.asked).toEqual([true, true, true])
    expect(container.textContent).not.toContain('Nothing changed')
    expect(AGAIN_MS).toBeGreaterThan(2000)
  })

  it('a daemon that said done and never shows it: the switch is free again', async () => {
    say(OFF)
    settle(OFF)
    render(<Main />)
    fireEvent.click(sw())
    await flush()
    expect(sw().disabled).toBe(true)
    await act(async () => void (await vi.advanceTimersByTimeAsync(16_000)))
    expect([sw().disabled, sw().getAttribute('aria-checked')]).toEqual([false, 'false'])
  })

  it('from Network too, beside its title, only where the app can', async () => {
    say(OFF)
    render(<Main />)
    fireEvent.click(screen.getByRole('button', { name: /^Network/ }))
    fireEvent.click(screen.getByRole('button', { name: 'Turn on' }))
    await flush()
    expect(shell.asked).toEqual([true])
    comes(doc({ on: false, can_switch: false }))
    expect(screen.queryByRole('button', { name: /^Turn/ })).toBeNull()
  })
})

describe('in the drop-down', () => {
  it('the same switch and the same question, in place of its content; Escape keeps it open', async () => {
    say(ON)
    const { container } = render(<Popover />)
    expect(sw().dataset.size).toBe('sm')
    fireEvent.click(sw())
    expect(screen.getByRole('alertdialog', { name: 'Turn off K5 Net on alpha?' })).toBeTruthy()
    expect(container.querySelector('.pop-list')).toBeNull()
    expect(document.activeElement?.textContent).toBe('Cancel')
    fireEvent.keyDown(document.activeElement!, { key: 'Escape' })
    expect(container.querySelector('.pop-list')).not.toBeNull()
    expect(shell.hidden).toBe(0)
    // Closed any other way, it is cancelled too, and opens again on the list.
    fireEvent.click(sw())
    act(() => void window.dispatchEvent(new FocusEvent('blur')))
    act(() => void window.dispatchEvent(new FocusEvent('focus')))
    expect(screen.queryByRole('alertdialog')).toBeNull()
    expect(container.querySelector('.pop-list')).not.toBeNull()
    expect(shell.asked).toEqual([])
    // Escape on the list still closes the drop-down.
    fireEvent.keyDown(container.querySelector('.pop')!, { key: 'Escape' })
    expect(shell.hidden).toBe(1)
    fireEvent.click(sw())
    fireEvent.click(within(screen.getByRole('alertdialog')).getByRole('button', { name: 'Turn off' }))
    await flush()
    expect(screen.queryByRole('alertdialog')).toBeNull()
    expect(shell.asked).toEqual([false])
    // Until the document says so: no second press.
    expect([container.querySelector('.status')?.textContent, sw().disabled]).toEqual(['Turning off…', true])
    comes(OFF)
    expect(container.querySelector('.status')?.textContent).toBe('Off until you turn it on, or this Mac restarts.')
  })
})

describe('on Linux', () => {
  it('“this Mac” is “this computer”', () => {
    say(OFF, 'linux')
    const { container } = render(<Main />)
    expect(line(container)).toBe('Off until you turn it on, or this computer restarts.')
  })
})
