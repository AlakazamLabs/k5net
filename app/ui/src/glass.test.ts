// K5's Glass as built (ui/src/styles.generated.css, which `npm run styles` makes from
// ui/styles/): each palette's key colours are the ones the design's glass-theme.md §3
// lists, and the drop-down's words and switch hold their contrast floors on what the
// page itself paints. (What macOS's material adds is measured on a real Mac, §10.)
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'

const css = readFileSync(join(__dirname, 'styles.generated.css'), 'utf8').replace(/\/\*[\s\S]*?\*\//g, ' ')

/** Every declaration under exactly this selector, a later one over an earlier. */
function under(selector: string): Record<string, string> {
  const out: Record<string, string> = {}
  for (const m of css.matchAll(/([^{}]+)\{([^{}]*)\}/g)) {
    if (!m[1].split(',').some((s) => s.trim() === selector)) continue
    for (const d of m[2].matchAll(/([\w-]+)\s*:\s*([^;]+);/g)) out[d[1]] = d[2].trim()
  }
  return out
}

const GLASS = '[data-style="glass"]'
const of = (id: string) => `${GLASS}[data-palette="${id}"]`
const SLOTS = [
  'bg-canvas', 'bg-surface', 'bg-elevated', 'border', 'text-primary', 'text-secondary', 'text-muted', 'accent', 'on-accent',
  'status-ok', 'status-warn', 'status-error', 'status-warn-text', 'status-error-text', 'neutral', 'row-hover', 'frost-edge',
] as const

// glass-theme.md §3's table.
const TABLE: Record<string, string[]> = {
  obsidian: [
    '#0a0a0a', '#1c1c1e', '#2c2c2e', '#333333', '#ffffff', '#c7c7cc', '#a1a1a6', 'var(--glass-accent)', '#ffffff',
    '#30d158', '#ff9f0a', '#ff453a', '#ffc35c', '#ff6961', '#8e8e93', 'rgba(255, 255, 255, 0.10)', 'rgba(255, 255, 255, 0.22)',
  ],
  yellow: [
    '#100f0e', '#1b1a18', '#252320', '#33302b', '#eae6de', '#bab2a4', '#a09a8e', '#ffc700', '#1a1400',
    '#4fbf6f', '#e5b83c', '#ee5757', '#eec964', '#f07a7a', '#8a8275', 'rgba(255, 250, 235, 0.10)', 'rgba(255, 255, 255, 0.22)',
  ],
  veil: [
    '#fafafa', '#ffffff', '#f7f7f8', '#eaeaea', '#000000', '#58585d', '#6e6e73', 'var(--glass-accent)', '#ffffff',
    '#34c759', '#ff9500', '#ff3b30', '#a25400', '#d70015', '#6e6e73', 'rgba(60, 60, 67, 0.12)', 'rgba(0, 0, 0, 0.16)',
  ],
}
const TINT: Record<string, string> = {
  obsidian: 'rgba(28, 28, 30, 0.82)',
  yellow: 'rgba(27, 26, 24, 0.82)',
  veil: 'rgba(255, 255, 255, 0.85)',
}
/** The accent's fill (buttons, the segmented thumb) and the accent as text. */
const ACCENTS: Record<string, string[]> = {
  obsidian: ['color-mix(in srgb, var(--color-accent) 82%, black)', 'color-mix(in srgb, var(--color-accent) 78%, white)'],
  yellow: ['color-mix(in srgb, var(--color-accent) 82%, black)', 'var(--color-accent)'],
  veil: ['color-mix(in srgb, var(--color-accent) 78%, black)', 'color-mix(in srgb, var(--color-accent) 75%, black)'],
}
const IDS = Object.keys(TABLE)

type Rgb = number[]
const hex = (v: string): Rgb => {
  const m = /^#([0-9a-f]{6})$/i.exec(v)
  if (!m) throw new Error(`not a #rrggbb colour: ${v}`)
  return [0, 2, 4].map((i) => parseInt(m[1].slice(i, i + 2), 16))
}
const luminance = (c: Rgb): number =>
  c
    .map((v) => v / 255)
    .map((s) => (s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4))
    .reduce((sum, v, i) => sum + v * [0.2126, 0.7152, 0.0722][i], 0)
function contrast(a: Rgb, b: Rgb): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x)
  return (hi + 0.05) / (lo + 0.05)
}

/** The drop-down's colours: the palette's, under popover.html's data-window rules. */
function dropDown(id: string): Record<string, Rgb> {
  const p = { ...under(of(id)), ...under(`html${GLASS}[data-palette="${id}"][data-window="drop-down"]`) }
  const all = under(`html${GLASS}[data-window="drop-down"]`)
  expect(all['--color-text-muted']).toBe('var(--color-text-secondary)')
  expect(all['--color-status-error-text']).toBe('var(--drop-danger-text)')
  const accent = p['--color-accent'] === 'var(--glass-accent)' ? under(GLASS)['--glass-accent'] : p['--color-accent']
  return {
    primary: hex(p['--color-text-primary']),
    secondary: hex(p['--color-text-secondary']),
    warn: hex(p['--color-status-warn-text']),
    error: hex(p['--drop-danger-text']),
    edge: hex(p['--color-control-edge']),
    accent: hex(accent),
    raised: hex(p['--color-bg-elevated']),
  }
}

describe.each(IDS)('%s', (id) => {
  it('has the colours Design lists', () => {
    const p = under(of(id))
    expect(SLOTS.map((s) => p[`--color-${s}`])).toEqual(TABLE[id])
    expect(p['--k5n-drop-tint']).toBe(TINT[id])
    expect(p['color-scheme']).toBe(id === 'veil' ? 'light' : 'dark')
  })

  it('names its own accent fill and accent text (Dusk’s too, which K5 leaves to its fallback)', () => {
    const p = under(of(id))
    expect([p['--color-accent-fill'], p['--color-accent-text']]).toEqual(ACCENTS[id])
  })

  it('the solid drop-down: every word at 4.5:1, the On switch at 3:1', () => {
    expect(under(`html${GLASS}[data-vibrancy="none"]`)['--k5n-drop-tint']).toBe('var(--tile-raised)')
    expect(under(GLASS)['--tile-raised']).toBe('var(--color-bg-elevated)')
    const c = dropDown(id)
    for (const role of ['primary', 'secondary', 'warn', 'error']) {
      expect(contrast(c[role], c.raised), role).toBeGreaterThanOrEqual(4.5)
    }
    expect(contrast(c.accent, c.raised), 'the On switch').toBeGreaterThanOrEqual(3)
  })

  it('the see-through tint holds every word, red ones too, at 4.5:1 with no help from the material (§5.6)', () => {
    const [r, g, b, a] = [...TINT[id].matchAll(/[\d.]+/g)].map((m) => Number(m[0]))
    // The worst desktop: white behind the dark palettes, black behind Veil.
    const back = id === 'veil' ? 0 : 255
    const ground = [r, g, b].map((v) => v * a + back * (1 - a))
    const c = dropDown(id)
    for (const role of ['primary', 'secondary', 'warn', 'error']) {
      expect(contrast(c[role], ground), role).toBeGreaterThanOrEqual(4.5)
    }
  })

  it('the drop-down’s red is one token, for its words alone: the status mark keeps the palette’s', () => {
    expect(under(of(id))['--drop-danger-text']).toBe({ obsidian: '#ff9892', yellow: '#f39999', veil: '#bf0013' }[id])
    for (const sel of [`html${GLASS}[data-window="drop-down"]`, `html${GLASS}[data-palette="${id}"][data-window="drop-down"]`]) {
      expect(under(sel)['--color-status-error']).toBeUndefined()
    }
  })

  it('a lit row’s words, all in the primary text, hold 4.5:1 on the wash over the worst desktop', () => {
    const [r, g, b, a] = [...TINT[id].matchAll(/[\d.]+/g)].map((m) => Number(m[0]))
    const back = id === 'veil' ? 0 : 255
    const ground = [r, g, b].map((v) => v * a + back * (1 - a))
    const c = dropDown(id)
    // The wash (row-hover): white at 10%, or Veil's grey at 12%.
    const [wash, k] = id === 'veil' ? [[60, 60, 67], 0.12] : [[255, 255, 255], 0.1]
    expect(contrast(c.primary, ground.map((v, i) => wash[i] * k + v * (1 - k)))).toBeGreaterThanOrEqual(4.5)
  })

  it('in the main window, amber words on a lit row or tab, and red ones on a lit tab, hold 4.5:1', () => {
    const p = { ...under(of(id)) }
    const lit = { ...under(GLASS), ...p }['--k5n-lit-warn-text']
    const warn = hex(lit === 'var(--color-status-warn-text)' ? p['--color-status-warn-text'] : lit)
    const [raised, panel, text] = ['bg-elevated', 'bg-surface', 'text-primary'].map((s) => hex(p[`--color-${s}`]))
    const over = (wash: Rgb, k: number, ground: Rgb): Rgb => ground.map((v, i) => wash[i] * k + v * (1 - k))
    const [r, g, b, a] = [...p['--color-row-hover'].matchAll(/[\d.]+/g)].map((m) => Number(m[0]))
    // A row, and one that is open (its 4% wash), under the pointer.
    const rows = [over([r, g, b], a, raised), over([r, g, b], a, over(text, 0.04, raised))]
    // A tab under the pointer, and the one that is open (--k5n-lit-wash).
    const tabs = [over([r, g, b], a, panel), id === 'veil' ? over([0, 0, 0], 0.07, panel) : over(text, 0.12, panel)]
    for (const ground of [...rows, ...tabs]) expect(contrast(warn, ground)).toBeGreaterThanOrEqual(4.5)
    for (const ground of tabs) expect(contrast(hex(p['--drop-danger-text']), ground)).toBeGreaterThanOrEqual(4.5)
  })

  it('the switch’s track has the control edge, on and off, at 3:1 on the material and on the solid version', () => {
    expect(under(`${GLASS} .k2-switch[aria-checked]`)['box-shadow']).toBe('inset 0 0 0 1px var(--color-control-edge)')
    // Nothing takes it off one of the two states.
    expect(css).not.toMatch(/\[data-style="glass"\] \.k2-switch(\[aria-checked="(true|false)"\])? \{[^}]*box-shadow/)
    const [r, g, b, a] = [...TINT[id].matchAll(/[\d.]+/g)].map((m) => Number(m[0]))
    const back = id === 'veil' ? 0 : 255
    // Design's stand-in for macOS's popover material (glass-theme.md §5.6), over the worst desktop.
    const [m, k] = id === 'veil' ? [[246, 246, 248], 0.7] : [[36, 36, 40], 0.6]
    const ground = [r, g, b].map((v, i) => v * a + (m[i] * k + back * (1 - k)) * (1 - a))
    const c = dropDown(id)
    expect(contrast(c.edge, ground), 'on the material').toBeGreaterThanOrEqual(3)
    expect(contrast(c.edge, c.raised), 'solid').toBeGreaterThanOrEqual(3)
  })
})

describe('the drop-down’s shape', () => {
  it('is the menu’s 16 px, and square where its window is', () => {
    expect(under(GLASS)['--k5n-drop-radius']).toBe('var(--radius-menu)')
    expect(under(GLASS)['--radius-menu']).toBe('calc(var(--radius-base) * 1)')
    expect(under(GLASS)['--radius-base']).toBe('16px')
    expect(under(GLASS)['--corner-comp']).toBe('1')
    expect(under(`html${GLASS}[data-drop-shape="square"]`)['--k5n-drop-radius']).toBe('0px')
  })
})
