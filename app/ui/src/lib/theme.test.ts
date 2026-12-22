// @vitest-environment jsdom
// The theme model (k5net-app/glass-theme.md §1): each answer on each Mac lands on its
// palette and scheme, unknown keys read as the default, and the file that runs before
// the first paint (ui/public/theme-boot.js) gives the same answers as lib/theme.ts.
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { beforeEach, describe, expect, it } from 'vitest'
import {
  DEFAULT_CHOICE,
  KEYS,
  PALETTES,
  readChoice,
  readResolved,
  resetChoice,
  resolve,
  saveChoice,
  stamp,
  themeHint,
  writeResolved,
  type Choice,
  type PaletteId,
  type Scheme,
} from './theme'

const ui = join(__dirname, '..', '..')
const bootFile = readFileSync(join(ui, 'public', 'theme-boot.js'), 'utf8')

/** The Mac's appearance, as prefers-color-scheme gives it. */
function mac(light: boolean): void {
  window.matchMedia = ((q: string) => ({ matches: q.includes('dark') ? !light : light })) as unknown as typeof window.matchMedia
}

/** Runs theme-boot.js as the page does; what it stamped. */
function boot(attrs: Record<string, string> = {}): (string | null)[] {
  const h = document.documentElement
  for (const a of [...h.attributes]) h.removeAttribute(a.name)
  for (const [k, v] of Object.entries(attrs)) h.setAttribute(k, v)
  new Function(bootFile)()
  return ['data-style', 'data-palette', 'data-scheme'].map((a) => h.getAttribute(a))
}

const SCHEMES: Record<PaletteId, Scheme> = { obsidian: 'dark', veil: 'light', yellow: 'dark' }
const IDS = Object.keys(SCHEMES) as PaletteId[]

/** Every mode, on each Mac, with every pair of palettes: what must show. */
const LOOKS: [string, Choice, boolean, PaletteId][] = (['light', 'dark', 'auto'] as const).flatMap((mode) =>
  [true, false].flatMap((macLight) =>
    IDS.flatMap((light) =>
      IDS.map((dark): [string, Choice, boolean, PaletteId] => [
        `${mode} on a ${macLight ? 'light' : 'dark'} Mac, ${light} and ${dark}`,
        { mode, light, dark },
        macLight,
        mode === 'light' || (mode === 'auto' && macLight) ? light : dark,
      ]),
    ),
  ),
)

beforeEach(() => localStorage.clear())

describe('the resolver', () => {
  it.each(LOOKS)('%s', (_, choice, light, palette) => {
    // The palette's own scheme, never the side's: Obsidian for a light Mac is dark.
    const scheme = SCHEMES[palette]
    const r = resolve(choice, light)
    expect(r).toEqual({ palette, scheme })
    const h = document.createElement('html')
    stamp(h, r)
    expect({ ...h.dataset }).toEqual({ style: 'glass', palette, scheme })
    // Before the first paint: the same, from the saved keys.
    saveChoice(localStorage, choice)
    mac(light)
    expect(boot()).toEqual(['glass', palette, scheme])
  })

  it('the Theme row says what shows and the answer', () => {
    const c: Choice = { ...DEFAULT_CHOICE, dark: 'yellow' }
    expect(themeHint(c, resolve(c, false))).toBe('Dusk, Auto')
    expect(themeHint(c, resolve(c, true))).toBe('Obsidian, Auto')
  })
})

describe('the saved keys', () => {
  it('the default is Auto, with Obsidian and Dusk; a saved choice reads back; Reset clears it', () => {
    expect(readChoice(localStorage)).toEqual({ mode: 'auto', light: 'obsidian', dark: 'yellow' })
    const c: Choice = { mode: 'dark', light: 'veil', dark: 'obsidian' }
    saveChoice(localStorage, c)
    expect([KEYS.scheme, KEYS.light, KEYS.dark]).toEqual(['k5net.scheme', 'k5net.palette.light', 'k5net.palette.dark'])
    expect([KEYS.scheme, KEYS.light, KEYS.dark].map((k) => localStorage.getItem(k))).toEqual(['dark', 'veil', 'obsidian'])
    expect(readChoice(localStorage)).toEqual(c)
    resetChoice(localStorage)
    expect(localStorage.length).toBe(0)
    expect(readChoice(localStorage)).toEqual(DEFAULT_CHOICE)
  })

  it('a choice already made is kept; only a setting never set takes the new default', () => {
    // What the first build with a theme saved: Auto, with Veil and Obsidian.
    localStorage.setItem(KEYS.scheme, 'auto')
    localStorage.setItem(KEYS.light, 'veil')
    localStorage.setItem(KEYS.dark, 'obsidian')
    expect(readChoice(localStorage)).toEqual({ mode: 'auto', light: 'veil', dark: 'obsidian' })
    mac(true)
    expect(boot()).toEqual(['glass', 'veil', 'light'])
    localStorage.removeItem(KEYS.dark)
    expect(readChoice(localStorage)).toEqual({ mode: 'auto', light: 'veil', dark: 'yellow' })
    // Changing one setting saves that one alone.
    localStorage.clear()
    saveChoice(localStorage, { ...DEFAULT_CHOICE, mode: 'light' })
    expect([KEYS.scheme, KEYS.light, KEYS.dark].map((k) => localStorage.getItem(k))).toEqual(['light', null, null])
  })

  it('an unknown value reads as the default, in both', () => {
    for (const [scheme, light, dark] of [
      ['sepia', 'terminal', 'light'],
      ['', '', ''],
      ['Dark', 'Veil', 'dusk'],
    ]) {
      localStorage.setItem(KEYS.scheme, scheme)
      localStorage.setItem(KEYS.light, light)
      localStorage.setItem(KEYS.dark, dark)
      expect(readChoice(localStorage)).toEqual(DEFAULT_CHOICE)
      mac(false)
      expect(boot()).toEqual(['glass', 'yellow', 'dark'])
    }
  })
})

describe('what the drop-down follows', () => {
  it('k5net.resolved, never its own prefers-color-scheme', () => {
    writeResolved(localStorage, { palette: 'veil', scheme: 'light' })
    expect(readResolved(localStorage)).toEqual({ palette: 'veil', scheme: 'light' })
    // Its forced appearance says dark; it still shows Veil.
    mac(false)
    expect(boot({ 'data-window': 'drop-down' })).toEqual(['glass', 'veil', 'light'])
    // The main window resolves for itself.
    expect(boot()).toEqual(['glass', 'yellow', 'dark'])
  })

  it('something that is no resolved look is none', () => {
    mac(false)
    for (const bad of ['', 'veil', '{}', 'null', '{"palette":"toString"}', '{"palette":"sepia"}']) {
      localStorage.setItem(KEYS.resolved, bad)
      expect(readResolved(localStorage), bad).toBeNull()
      expect(boot({ 'data-window': 'drop-down' }), bad).toEqual(['glass', 'yellow', 'dark'])
    }
  })
})

describe('the pages', () => {
  it('load the look’s script in <head>, a plain same-origin file, before the page’s own', () => {
    for (const page of ['index.html', 'popover.html']) {
      const html = readFileSync(join(ui, page), 'utf8')
      const at = html.indexOf('<script src="/theme-boot.js"></script>')
      expect(at, page).toBeGreaterThan(0)
      expect(at, page).toBeLessThan(html.indexOf('</head>'))
      expect(at, page).toBeLessThan(html.indexOf('type="module"'))
    }
    expect(readFileSync(join(ui, 'popover.html'), 'utf8')).toContain('data-window="drop-down"')
    expect(readFileSync(join(ui, 'index.html'), 'utf8')).not.toContain('data-window')
  })

  it('leave room for the window buttons on a Mac only', () => {
    mac(true)
    const as = (userAgent: string) => Object.defineProperty(navigator, 'userAgent', { value: userAgent, configurable: true })
    as('Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15')
    boot()
    expect(document.documentElement.getAttribute('data-titlebar')).toBe('overlay')
    as('Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/605.1.15')
    boot()
    expect(document.documentElement.getAttribute('data-titlebar')).toBeNull()
  })
})

describe('the palettes', () => {
  it.each(Object.keys(PALETTES) as PaletteId[])('%s: its name, scheme and strip are its file’s', (id) => {
    const file = JSON.parse(readFileSync(join(ui, 'styles', 'glass', 'palettes', `${id}.json`), 'utf8'))
    const accent = /--glass-accent:\s*(#[0-9a-f]{6})/i.exec(readFileSync(join(ui, 'styles', 'glass', 'overrides.css'), 'utf8'))![1]
    const colour = (k: string) => (file.color[k].$value === 'var(--glass-accent)' ? accent : file.color[k].$value)
    expect(PALETTES[id].name).toBe(file.name)
    expect([PALETTES[id].scheme]).toEqual(file.schemes)
    expect(PALETTES[id].swatch).toEqual(['bg', 'bg-surface', 'bg-elevated', 'accent'].map(colour))
  })
})
