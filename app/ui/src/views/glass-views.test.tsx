// @vitest-environment jsdom
// K5's Glass in the two windows (k5net-app/glass-theme.md §4, §5.3, §6): the Theme page,
// the states, Health's banner, and the window's top strip, which drags in every state.
import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react'
import type { Reading } from '@/lib/contract'
import { DEMO, peers, status } from '@/lib/fixtures'
import { startMainLook } from '@/lib/look'
import { set } from '@/lib/store'
import { Main } from './Main'
import { Popover } from './Popover'

const NOW = new Date(2026, 10, 29, 21, 12, 0)
const WAITING: Reading = { kind: 'waiting', detail: 'not asked yet' }
const REFUSED: Reading = { kind: 'refused', detail: 'no' }
let macDark = true

function show(reading: Reading): void {
  // No demo page: the app opens on Machines; a demo's name keeps Health from asking.
  set({ reading, info: { version: '0.0.0', platform: 'macos', demo: 'pop-on', vibrancy: 'native', rounded: true }, now: NOW, at: null, doctor: null })
}

beforeEach(() => {
  localStorage.clear()
  macDark = true
  window.matchMedia = (() => ({ matches: macDark, addEventListener: () => {} })) as unknown as typeof window.matchMedia
  startMainLook()
})
afterEach(cleanup)

const html = document.documentElement
const row = () => screen.getByRole('button', { name: /^Theme/ })
const page = () => document.querySelector<HTMLElement>('.main .theme-page')
/** Each row of cards: its heading, its palettes, and the picked one marked with a *. */
const groups = () =>
  within(page()!)
    .getAllByRole('radiogroup')
    .slice(1)
    .map((g) => [
      g.getAttribute('aria-label'),
      ...within(g)
        .getAllByRole('radio')
        .map((c) => `${c.querySelector('.nm > span')?.firstChild?.textContent}${c.getAttribute('aria-checked') === 'true' && c.hasAttribute('data-checked') ? '*' : ''}`),
    ])

describe('the Theme page', () => {
  const inGroup = (label: string, name: string) => within(screen.getByRole('radiogroup', { name: label })).getByRole('radio', { name: new RegExp(`^${name},`) })
  const hint = () => page()?.querySelector('.theme-hint')?.textContent

  it('one question, then the light and the dark palette, each any of the three; Reset puts the default back', () => {
    show(DEMO['pop-on'].reading)
    render(<Main />)
    expect(row().textContent).toBe('Theme')
    expect(page()).toBeNull()
    fireEvent.click(row())
    expect(row().getAttribute('aria-current')).toBe('page')
    expect(page()?.querySelector('h1')?.textContent).toBe('Theme')
    const modes = within(page()!).getByRole('radiogroup', { name: 'Light or dark' })
    expect(within(modes).getAllByRole('radio').map((r) => [r.textContent, r.getAttribute('aria-checked')])).toEqual([
      ['Light', 'false'],
      ['Dark', 'false'],
      ['Auto', 'true'],
    ])
    const DEFAULT = [
      ['When your Mac is light', 'Obsidian*', 'Veil', 'Dusk'],
      ['When your Mac is dark', 'Obsidian', 'Veil', 'Dusk*'],
    ]
    expect(groups()).toEqual(DEFAULT)
    expect(hint()).toBe('Changes with your Mac, between the two palettes below.')
    // Veil on a dark Mac: the page is light, by its palette.
    fireEvent.click(inGroup('When your Mac is dark', 'Veil'))
    expect([html.dataset.palette, html.dataset.scheme]).toEqual(['veil', 'light'])
    expect(row().textContent).toBe('Theme')
    fireEvent.click(screen.getByRole('radio', { name: 'Light' }))
    expect(groups()).toEqual([['Palette for light', 'Obsidian*', 'Veil', 'Dusk']])
    expect(hint()).toBe('Always uses the palette you pick for light.')
    // Obsidian as the light palette is still dark.
    expect([html.dataset.palette, html.dataset.scheme]).toEqual(['obsidian', 'dark'])
    fireEvent.click(screen.getByRole('radio', { name: 'Dark' }))
    expect(groups()).toEqual([['Palette for dark', 'Obsidian', 'Veil*', 'Dusk']])
    expect(hint()).toBe('Always uses the palette you pick for dark.')
    // The picked card has a check mark; Reset sits beside the title.
    expect(document.querySelectorAll('.pcard .nm svg')).toHaveLength(1)
    expect(page()?.querySelector('.page-head .act')?.textContent).toBe('Reset to default')
    fireEvent.click(screen.getByRole('button', { name: 'Reset to default' }))
    expect(groups()).toEqual(DEFAULT)
    expect(row().textContent).toBe('Theme')
    expect(localStorage.getItem('k5net.palette.dark')).toBeNull()
  })

  it('arrows move within the question and within a row of cards; each takes one Tab stop and K5’s ring', () => {
    show(DEMO['pop-on'].reading)
    render(<Main />)
    fireEvent.click(row())
    const auto = screen.getByRole('radio', { name: 'Auto' })
    auto.focus()
    fireEvent.keyDown(auto, { key: 'ArrowLeft' })
    expect(document.activeElement).toBe(screen.getByRole('radio', { name: 'Dark' }))
    expect(localStorage.getItem('k5net.scheme')).toBe('dark')
    const [obsidian, veil, dusk] = ['Obsidian', 'Veil', 'Dusk'].map((n) => screen.getByRole('radio', { name: new RegExp(`^${n},`) }))
    expect([obsidian.tabIndex, veil.tabIndex, dusk.tabIndex]).toEqual([-1, -1, 0])
    dusk.focus()
    fireEvent.keyDown(dusk, { key: 'ArrowLeft' })
    expect(document.activeElement).toBe(veil)
    expect(html.dataset.palette).toBe('veil')
    expect([obsidian.tabIndex, veil.tabIndex, dusk.tabIndex]).toEqual([-1, 0, -1])
    for (const e of [obsidian, dusk, ...document.querySelectorAll('.side .nav')]) expect(e.classList.contains('k2-focus')).toBe(true)
  })

  it('each card’s preview carries its own palette, whatever the app shows', () => {
    show(DEMO['pop-on'].reading)
    render(<Main />)
    fireEvent.click(row())
    const looks = Array.from(document.querySelectorAll<HTMLElement>('.pcard')).map((c) => {
      const pv = c.querySelector<HTMLElement>('.pv')!
      expect(pv.dataset.palette).toBe(c.dataset.paletteCard)
      return [pv.dataset.style, pv.dataset.palette, pv.dataset.scheme].join(' ')
    })
    // Beside its name, which it is; the same to a screen reader.
    const kinds = Array.from(document.querySelectorAll('.pcard .kd')).map((k) => k.textContent)
    expect(kinds).toEqual(['Dark', 'Light', 'Dark', 'Dark', 'Light', 'Dark'])
    expect(document.querySelector('.pcard')?.getAttribute('aria-label')).toBe('Obsidian, dark')
    expect(page()?.querySelector('.theme-default')?.textContent).toBe('The default is Auto, with Obsidian for light and Dusk for dark. Both are dark; Veil is the light one.')
    const three = ['glass obsidian dark', 'glass veil light', 'glass yellow dark']
    expect(looks).toEqual([...three, ...three])
  })

  it('is a page, opened from the sidebar’s foot, there even while k5net isn’t running', () => {
    show(DEMO['not-running'].reading)
    const { container } = render(<Main />)
    expect(Array.from(container.querySelectorAll('.side .nav')).map((b) => b.textContent)).toEqual(['GeneralNot running', 'Network', 'Health', 'Theme'])
    // In the foot: the space above it takes the slack, and nothing is under it.
    expect(row().previousElementSibling?.className).toBe('grow')
    expect(row().nextElementSibling).toBeNull()
    fireEvent.click(row())
    expect(page()).not.toBeNull()
    fireEvent.click(screen.getByRole('button', { name: 'Health' }))
    expect(page()).toBeNull()
  })
})

describe('the first open, before the shell answers (§6.5)', () => {
  it('the drop-down: a spinner and what it waits for; no switch, no list, no error', () => {
    show(WAITING)
    const { container } = render(<Popover />)
    const line = container.querySelector('.status')!
    expect(line.textContent).toBe('Checking K5 Net on this Mac…')
    expect(line.querySelector('[data-k2-spinner]')).not.toBeNull()
    expect(screen.queryByRole('switch')).toBeNull()
    expect(container.querySelector('.pop-list, .tone-error')).toBeNull()
    expect(container.innerHTML).not.toMatch(/isn’t running|--color-status-error/)
    expect(screen.getByRole('button', { name: /^Quit/ }).textContent).toBe('Quit K5 Net⌘Q')
  })

  it('the main window: “Checking…” and one centred spinner; no error', () => {
    show(WAITING)
    const { container } = render(<Main />)
    expect(container.querySelector('.side .flag')?.textContent).toBe('Checking…')
    expect(container.querySelector('.main .centred')?.textContent).toBe('Checking K5 Net on this Mac…')
    expect(container.querySelector('.main .centred [data-k2-spinner]')).not.toBeNull()
    expect(container.innerHTML).not.toMatch(/running|tone-error|--color-status-error/)
  })
})

describe('the drop-down’s states (§6.5)', () => {
  /** The word at the top right; never a switch, which could do nothing. */
  const state = () => {
    expect(screen.queryByRole('switch')).toBeNull()
    return document.querySelector('.pop-head .onoff')?.textContent
  }
  const quit = () => screen.getByRole('button', { name: /^Quit/ }).textContent

  it('on: the word alone, and what quitting leaves', () => {
    show(DEMO['pop-on'].reading)
    const { container } = render(<Popover />)
    expect(state()).toBe('On')
    expect(quit()).toBe('Quit (the network stays on)⌘Q')
    // K5's menu separators between its sections: under the head and over the menu.
    expect(container.querySelectorAll('.pop > [data-menu-separator]')).toHaveLength(2)
    expect(container.querySelector('.pop')?.hasAttribute('data-material')).toBe(false)
  })

  it('off: the word, no machines', () => {
    show(DEMO['pop-off'].reading)
    const { container } = render(<Popover />)
    expect(state()).toBe('Off')
    expect(container.querySelector('.status')?.textContent).toBe('Off. Turn it on to reach the network.')
    expect(container.querySelector('.pop-list')).toBeNull()
    expect(quit()).toBe('Quit (the network stays off)⌘Q')
  })

  it('not running: Off, the error, and how it starts', () => {
    show(DEMO['not-running'].reading)
    const { container } = render(<Popover />)
    expect(state()).toBe('Off')
    expect(container.querySelector('.status.tone-error')?.textContent).toBe(
      'K5 Net isn’t running on this Mac.It starts by itself when the Mac starts. To start it now, run this in Terminal on this Mac: sudo launchctl kickstart -k system/dev.k5net.daemon',
    )
    expect(screen.getByText('sudo launchctl kickstart -k system/dev.k5net.daemon').className).toBe('mono')
    expect(quit()).toBe('Quit K5 Net⌘Q')
  })

  it('refused: said plainly, with no switch and no error', () => {
    show(REFUSED)
    const { container } = render(<Popover />)
    expect(screen.queryByRole('switch')).toBeNull()
    expect(container.querySelector('.tone-error')).toBeNull()
    expect(quit()).toBe('Quit K5 Net⌘Q')
  })
})

/** Whether a press on `el` drags the window: Tauri's own rule (its drag.js at the locked
 *  2.12.7), from the element up. A plain region acts on itself alone, "deep" on what is
 *  in it, "false" stops it, and a control without the attribute always does. */
function drags(el: Element): boolean {
  for (let e: Element | null = el; e; e = e.parentElement) {
    const region = e.getAttribute('data-tauri-drag-region')
    const control =
      ['A', 'BUTTON', 'INPUT', 'SELECT', 'TEXTAREA', 'LABEL', 'SUMMARY'].includes(e.tagName) ||
      (e.hasAttribute('tabindex') && e.getAttribute('tabindex') !== '-1') ||
      ['button', 'link', 'menuitem', 'tab', 'checkbox', 'radio', 'switch', 'option'].includes(e.getAttribute('role') ?? '')
    if (control && region === null) return false
    if (region === null) continue
    if (region === 'false') return false
    return region === 'deep' || e === el
  }
  return false
}

const MANY: Reading = {
  kind: 'status',
  status: status({ peers: [...peers(), ...peers().map((p, i) => ({ ...p, peer_id: `${i}`.repeat(32), name: `spare-${i}` }))] }),
}
const STATES: [string, Reading, RegExp | null][] = [
  ['General', DEMO['pop-on'].reading, null],
  ['Network', DEMO['pop-on'].reading, /^Network/],
  ['Network with its search field', MANY, /^Network/],
  ['Health', DEMO['pop-on'].reading, /^Health/],
  ['Theme', DEMO['pop-on'].reading, /^Theme/],
  ['waiting', WAITING, null],
  ['not running', DEMO['not-running'].reading, null],
  ['refused', REFUSED, null],
  ['an unreadable answer', { kind: 'error', detail: 'x' }, null],
  ['off', DEMO['pop-off'].reading, null],
]

describe('the window’s top strip (no title band: the whole window is canvas)', () => {
  it.each(STATES)('drags in every state, and no control does: %s', (_, reading, tab) => {
    show(reading)
    const { container } = render(<Main />)
    if (tab) fireEvent.click(screen.getByRole('button', { name: tab }))
    // A machine open too, where there is one.
    const entry = container.querySelectorAll<HTMLElement>('.mach > .line > button.row')[1]
    if (entry) fireEvent.click(entry)
    const strip = container.querySelector('.win > .win-drag')!
    expect(strip).toBe(container.querySelector('.win')!.firstElementChild)
    expect(strip.childElementCount).toBe(0)
    expect(drags(strip)).toBe(true)
    // Over it only the app's name, no region and no control of its own.
    const title = strip.nextElementSibling!
    expect([title.className, title.getAttribute('role'), title.getAttribute('aria-label')]).toEqual(['win-title', 'img', 'K5 Net'])
    // K5's mark, cropped to its drawing, a slash, then K5 Net's own: always the On glyph,
    // whatever the state. Both in the text's own colour.
    const [mark, slash, own] = Array.from(title.children)
    expect([mark.getAttribute('viewBox'), mark.querySelector('path')?.getAttribute('fill')]).toEqual(['216.95 368.93 1018.58 709.76', 'currentColor'])
    expect([title.childElementCount, slash.textContent, own.getAttribute('viewBox'), own.querySelectorAll('circle').length]).toEqual([3, '/', '0 0 18 18', 3])
    // The version is General's alone.
    expect(container.querySelector('.side')?.textContent).not.toMatch(/Version/)
    // Two panels under it, the sidebar and the page, and nothing else.
    const panels = Array.from(container.querySelector('.win > .win-body')!.children) as HTMLElement[]
    expect(panels.map((e) => [e.className, e.dataset.material])).toEqual([
      ['side', 'tile'],
      ['main steady-scroll', 'tile'],
    ])
    // The page's title and the gaps in its row drag too.
    const head = container.querySelector('.page-head')
    if (head) for (const e of [head, head.querySelector('h1')!]) expect(drags(e)).toBe(true)
    const controls = container.querySelectorAll('button, input, select, textarea, a, summary, [role="menu"], [role="dialog"], [data-k2-search-field]')
    // The sidebar's four rows at least.
    expect(controls.length).toBeGreaterThanOrEqual(4)
    // The cards inside the page's panel are raised, never tiles on a tile.
    for (const c of container.querySelectorAll('.main .card')) expect((c as HTMLElement).dataset.material).toBe('raised')
    for (const c of controls) {
      expect(c.hasAttribute('data-tauri-drag-region')).toBe(false)
      for (const e of [c, ...c.querySelectorAll('*')]) expect(drags(e), e.outerHTML.slice(0, 80)).toBe(false)
    }
  })

  it('the search field is there to be checked', () => {
    show(MANY)
    const { container } = render(<Main />)
    fireEvent.click(screen.getByRole('button', { name: /^Network/ }))
    expect(container.querySelector('.main [data-k2-search-field]')).not.toBeNull()
  })
})
