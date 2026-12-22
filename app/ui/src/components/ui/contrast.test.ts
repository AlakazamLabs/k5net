// Contrast floors for what k5net's screens draw, in the three looks it ships (Glass:
// Obsidian and Dusk dark, Veil light). Adapted from K2 (Alakazam Labs),
// src/renderer/components/ui/control-contrast.test.ts at tag v0.46.19 (cb8e62bb), MIT
// License (app/NOTICE-K2.md): its palette reader, its colour resolver and the WCAG
// formula are K2's; the floors are k5net's screens' (design.md §10): the text and the
// status words on cards, the control edge, the label on the accent fill. Colour is never
// the only sign (every status shape has its own form and words), so the shapes'
// colours carry no floor of their own here.
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'

const ui = join(__dirname, '..', '..', '..')
const LOOKS = [
  ['glass', 'obsidian'],
  ['glass', 'veil'],
  ['glass', 'yellow'],
] as const

type Rgb = [number, number, number]

/** A palette's colour slots: its file's, then overrides.css's lines for that palette
 *  (`[data-style="glass"][data-palette="<id>"] { --color-…: … }`), which come after the
 *  file's in the built CSS and so win (Obsidian's and Veil's accent text, Dusk's three
 *  accent tokens). */
function palette(style: string, id: string): Record<string, string> {
  const json = JSON.parse(readFileSync(join(ui, 'styles', style, 'palettes', `${id}.json`), 'utf8'))
  const out = Object.fromEntries(Object.entries(json.color as Record<string, { $value: string }>).map(([k, v]) => [k, v.$value]))
  const overrides = readFileSync(join(ui, 'styles', style, 'overrides.css'), 'utf8').replace(/\/\*[\s\S]*?\*\//g, ' ')
  const head = `[data-style="${style}"][data-palette="${id}"] {`
  for (let at = overrides.indexOf(head); at >= 0; at = overrides.indexOf(head, at + 1)) {
    const body = overrides.slice(at + head.length, overrides.indexOf('}', at))
    for (const m of body.matchAll(/--color-([a-z-]+):\s*([^;]+);/g)) out[m[1]] = m[2].trim()
  }
  return out
}

function hex(value: string): Rgb {
  const m = /^#([0-9a-f]{6})$/i.exec(value)
  if (!m) throw new Error(`not a #rrggbb colour: ${value}`)
  return [0, 2, 4].map((i) => parseInt(m[1].slice(i, i + 2), 16)) as Rgb
}

function luminance([r, g, b]: Rgb): number {
  const lin = (v: number): number => {
    const s = v / 255
    return s <= 0.04045 ? s / 12.92 : ((s + 0.055) / 1.055) ** 2.4
  }
  return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b)
}

function contrast(a: Rgb, b: Rgb): number {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x)
  return (hi + 0.05) / (lo + 0.05)
}

/** The colour a palette slot paints, for the forms the shipped palettes use: #rrggbb,
 *  var() of another slot or Glass's accent, and color-mix(in srgb, <colour> N%,
 *  black|white). */
function resolve(style: string, id: string, value: string): Rgb {
  const p = palette(style, id)
  const v = value.trim()
  if (v.startsWith('#')) return hex(v)
  if (v === 'black') return [0, 0, 0]
  if (v === 'white') return [255, 255, 255]
  if (v === 'var(--glass-accent)') {
    const overrides = readFileSync(join(ui, 'styles', style, 'overrides.css'), 'utf8')
    return hex(/--glass-accent:\s*(#[0-9a-f]{6})/i.exec(overrides)![1])
  }
  const ref = /^var\(--color-([a-z-]+)\)$/.exec(v)
  if (ref) return resolve(style, id, p[ref[1]])
  const m = /^color-mix\(in srgb, (.+) (\d+)%, (black|white)\)$/.exec(v)
  if (!m) throw new Error(`can't resolve ${value}`)
  const [a, b, t] = [resolve(style, id, m[1]), resolve(style, id, m[3]), Number(m[2]) / 100]
  return a.map((c, i) => c * t + b[i] * (1 - t)) as Rgb
}

const slot = (style: string, id: string, name: string): Rgb => resolve(style, id, palette(style, id)[name])

describe('the words on k5net’s cards', () => {
  it.each(LOOKS)('the three text colours read at 4.5:1 on a card, a raised card and the canvas (%s %s)', (style, id) => {
    for (const text of ['text-primary', 'text-secondary', 'text-muted']) {
      for (const ground of ['bg-surface', 'bg-elevated', 'bg-canvas']) {
        expect(contrast(slot(style, id, text), slot(style, id, ground)), `${id} ${text} on ${ground}`).toBeGreaterThanOrEqual(4.5)
      }
    }
  })

  it.each(LOOKS)('amber and red words (tone-warn, tone-error) read at 4.5:1 on a card (%s %s)', (style, id) => {
    for (const text of ['status-warn-text', 'status-error-text']) {
      for (const ground of ['bg-surface', 'bg-elevated']) {
        expect(contrast(slot(style, id, text), slot(style, id, ground)), `${id} ${text} on ${ground}`).toBeGreaterThanOrEqual(4.5)
      }
    }
  })
})

describe('controls', () => {
  it.each(LOOKS)('the control edge holds 3:1 on a card and a raised control (%s %s)', (style, id) => {
    for (const ground of ['bg-surface', 'bg-elevated', 'bg']) {
      expect(contrast(slot(style, id, 'control-edge'), slot(style, id, ground)), `${id} control-edge on ${ground}`).toBeGreaterThanOrEqual(3)
    }
  })

  it.each(LOOKS)('the label reads at 4.5:1 on the accent fill (%s %s)', (style, id) => {
    const fill = resolve(style, id, 'var(--color-accent-fill)')
    expect(contrast(slot(style, id, 'on-accent'), fill)).toBeGreaterThanOrEqual(4.5)
  })
})

describe('k5net paints with the palette’s slots only', () => {
  it('app.css names no colour of its own (design.md §10: semantic colours only)', () => {
    const css = readFileSync(join(ui, 'src', 'app.css'), 'utf8').replace(/\/\*[\s\S]*?\*\//g, ' ')
    expect(css).not.toMatch(/#[0-9a-f]{3,8}\b/i)
    expect(css).not.toMatch(/\brgba?\(/)
  })
})
