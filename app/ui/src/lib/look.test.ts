// @vitest-environment jsdom
// The look at run time (glass-theme.md §5.3, §6.3): the main window resolves, saves and
// follows the Mac; the drop-down follows the main window and has its window's appearance
// set to the palette's scheme; and what the menu bar is told.
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { sayTray, stampDropDown } from '../boot'
import type { AppInfo } from './bridge'
import { DEMO } from './fixtures'
import { choose, resetLook, startDropDownLook, startMainLook } from './look'
import { DEFAULT_CHOICE, KEYS, writeResolved } from './theme'

const told = vi.hoisted(() => ({ appearance: [] as string[], tray: [] as string[][] }))
vi.mock('./bridge', async (original) => ({
  ...(await original<typeof import('./bridge')>()),
  popoverAppearance: async (s: string) => void told.appearance.push(s),
  traySet: async (...a: string[]) => void told.tray.push(a),
}))

const html = document.documentElement
const shown = () => [html.dataset.palette, html.dataset.scheme]
let listeners: (() => void)[] = []
let dark = false
const asked = vi.fn()

beforeEach(() => {
  localStorage.clear()
  told.appearance = []
  told.tray = []
  listeners = []
  dark = false
  asked.mockClear()
  window.matchMedia = ((q: string) => {
    asked(q)
    return { matches: dark, addEventListener: (_: string, f: () => void) => listeners.push(f) }
  }) as unknown as typeof window.matchMedia
})

describe('the main window', () => {
  it('shows and saves the look, follows the Mac in Auto, and takes a choice at once', () => {
    startMainLook()
    // Obsidian is the light palette by default, and still dark.
    expect(shown()).toEqual(['obsidian', 'dark'])
    expect(JSON.parse(localStorage.getItem(KEYS.resolved)!)).toEqual({ palette: 'obsidian', scheme: 'dark' })
    // The Mac turns dark.
    dark = true
    listeners.forEach((f) => f())
    expect(shown()).toEqual(['yellow', 'dark'])
    // Veil as the dark palette: a light page on a dark Mac.
    choose({ ...DEFAULT_CHOICE, dark: 'veil' })
    expect(shown()).toEqual(['veil', 'light'])
    // Light on a dark Mac stays the light palette when the Mac changes.
    choose({ ...DEFAULT_CHOICE, mode: 'light' })
    listeners.forEach((f) => f())
    expect(shown()).toEqual(['obsidian', 'dark'])
    expect(localStorage.getItem(KEYS.scheme)).toBe('light')
    resetLook()
    expect(shown()).toEqual(['yellow', 'dark'])
    expect(localStorage.getItem(KEYS.scheme)).toBeNull()
    // The drop-down's window got each palette's own scheme, never the side's.
    expect(told.appearance).toEqual(['dark', 'dark', 'light', 'dark', 'dark', 'dark'])
  })
})

describe('the drop-down', () => {
  it('takes what the main window resolved, on each change and each open, and never asks for the Mac’s scheme', () => {
    dark = true
    writeResolved(localStorage, { palette: 'veil', scheme: 'light' })
    startDropDownLook()
    expect(shown()).toEqual(['veil', 'light'])
    writeResolved(localStorage, { palette: 'yellow', scheme: 'dark' })
    window.dispatchEvent(new StorageEvent('storage', { key: 'k5net.scheme' }))
    expect(shown()).toEqual(['veil', 'light'])
    window.dispatchEvent(new StorageEvent('storage', { key: KEYS.resolved }))
    expect(shown()).toEqual(['yellow', 'dark'])
    writeResolved(localStorage, { palette: 'obsidian', scheme: 'dark' })
    window.dispatchEvent(new Event('focus'))
    expect(shown()).toEqual(['obsidian', 'dark'])
    expect(told.appearance).toEqual(['light', 'dark', 'dark'])
    expect(asked).not.toHaveBeenCalled()
  })

  it('is drawn native or solid, round or square, as the shell says', () => {
    const info: AppInfo = { version: '', platform: 'macos', demo: null, vibrancy: 'none', rounded: true }
    const h = document.createElement('html')
    stampDropDown(h, info)
    expect({ ...h.dataset }).toEqual({ vibrancy: 'none' })
    stampDropDown(h, { ...info, rounded: false })
    expect({ ...h.dataset }).toEqual({ vibrancy: 'none', dropShape: 'square' })
    stampDropDown(h, { ...info, vibrancy: 'native' })
    expect({ ...h.dataset }).toEqual({ vibrancy: 'native' })
  })
})

describe('the menu bar', () => {
  it('is told nothing while the app waits, then the glyph, the tooltip and Quit’s label', () => {
    const info: AppInfo = { version: '', platform: 'macos', demo: null, vibrancy: 'native', rounded: true }
    const now = new Date(2026, 10, 29, 21, 12, 0)
    sayTray({ kind: 'waiting', detail: 'not asked yet' }, info, now)
    expect(told.tray).toEqual([])
    for (const state of ['pop-on', 'pop-off', 'not-running']) sayTray(DEMO[state].reading, info, now)
    expect(told.tray).toEqual([
      ['on', 'K5 Net: on as alpha', 'Quit (the network stays on)'],
      ['off', 'K5 Net: off', 'Quit (the network stays off)'],
      ['off', 'K5 Net: off', 'Quit K5 Net'],
    ])
  })
})
