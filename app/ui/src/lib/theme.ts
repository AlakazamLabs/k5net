// The look (the design, 12-21): one question, Light, Dark
// or Auto, and two settings, the light palette and the dark palette. Glass only; its three
// palettes are K5's (ui/styles/glass/palettes/), and each may be either setting: Obsidian,
// Veil and Dusk (K5's id `yellow`).
//
// - **Light** shows the light palette, **Dark** the dark palette.
// - **Auto** shows the light palette while the Mac is light and the dark one while it is dark.
//
// The scheme is always the PALETTE's own, never the side's: Obsidian as the light palette
// is still a dark page, with a dark drop-down. The default is Auto, with Obsidian and Dusk.
// Saved in localStorage under `k5net.*` keys, only what the person changed, so a key never
// set takes the default of the day; anything unknown reads as the default. No plugin, no
// daemon, nothing of K5's at run time.
//
// `ui/public/theme-boot.js` stamps the same attributes before the first paint (the CSP
// allows no inline script); it is plain JS with the same rules, and theme.test.ts holds
// the two to the same answers.

export type Mode = 'light' | 'dark' | 'auto'
export type Scheme = 'light' | 'dark'
export type PaletteId = 'obsidian' | 'veil' | 'yellow'

/** What the person chose. */
export interface Choice {
  mode: Mode
  /** The light palette, and the dark one: any of the three. */
  light: PaletteId
  dark: PaletteId
}

/** What shows: a palette and its own scheme. */
export interface Resolved {
  palette: PaletteId
  scheme: Scheme
}

export interface PaletteInfo {
  /** The name shown. Dusk keeps K5's id, `yellow`. */
  name: string
  scheme: Scheme
  /** The card's strip: the canvas, a tile, a raised tile and the accent, from the
   *  palette's file (theme.test.ts checks them against it). */
  swatch: readonly [string, string, string, string]
}

export const PALETTES: Record<PaletteId, PaletteInfo> = {
  obsidian: { name: 'Obsidian', scheme: 'dark', swatch: ['#0a0a0a', '#1c1c1e', '#2c2c2e', '#0a84ff'] },
  veil: { name: 'Veil', scheme: 'light', swatch: ['#fafafa', '#ffffff', '#f7f7f8', '#0a84ff'] },
  yellow: { name: 'Dusk', scheme: 'dark', swatch: ['#100f0e', '#1b1a18', '#252320', '#ffc700'] },
}

/** The cards' order, in both settings. */
export const PALETTE_IDS: readonly PaletteId[] = ['obsidian', 'veil', 'yellow']
export const MODES: readonly Mode[] = ['light', 'dark', 'auto']
export const MODE_NAMES: Record<Mode, string> = { light: 'Light', dark: 'Dark', auto: 'Auto' }

export const DEFAULT_CHOICE: Choice = { mode: 'auto', light: 'obsidian', dark: 'yellow' }

export const KEYS = {
  scheme: 'k5net.scheme',
  light: 'k5net.palette.light',
  dark: 'k5net.palette.dark',
  /** What the main window resolved, `{"palette":…,"scheme":…}`: the drop-down follows it
   *  (§6.3), never its own prefers-color-scheme. */
  resolved: 'k5net.resolved',
} as const

/** The storage the keys live in (localStorage; a stand-in in tests). */
export type Store = Pick<Storage, 'getItem' | 'setItem' | 'removeItem'>

const oneOf = <T extends string>(v: string | null, of: readonly T[], or: T): T =>
  v !== null && (of as readonly string[]).includes(v) ? (v as T) : or

/** The saved choice; each key that is missing or unknown reads as its default. */
export function readChoice(s: Store): Choice {
  return {
    mode: oneOf(s.getItem(KEYS.scheme), MODES, DEFAULT_CHOICE.mode),
    light: oneOf(s.getItem(KEYS.light), PALETTE_IDS, DEFAULT_CHOICE.light),
    dark: oneOf(s.getItem(KEYS.dark), PALETTE_IDS, DEFAULT_CHOICE.dark),
  }
}

/** Saves what differs from what is read now: a setting never touched stays unset. */
export function saveChoice(s: Store, c: Choice): void {
  const had = readChoice(s)
  if (c.mode !== had.mode) s.setItem(KEYS.scheme, c.mode)
  if (c.light !== had.light) s.setItem(KEYS.light, c.light)
  if (c.dark !== had.dark) s.setItem(KEYS.dark, c.dark)
}

/** "Reset to default": the keys go, so the default shows. */
export function resetChoice(s: Store): void {
  s.removeItem(KEYS.scheme)
  s.removeItem(KEYS.light)
  s.removeItem(KEYS.dark)
}

/** What shows for a choice on a light (or dark) Mac. */
export function resolve(c: Choice, macIsLight: boolean): Resolved {
  const side: Scheme = c.mode === 'auto' ? (macIsLight ? 'light' : 'dark') : c.mode
  const palette = side === 'light' ? c.light : c.dark
  return { palette, scheme: PALETTES[palette].scheme }
}

export function writeResolved(s: Store, r: Resolved): void {
  s.setItem(KEYS.resolved, JSON.stringify(r))
}

/** What the main window last resolved, or null when there is none (or it isn't one). */
export function readResolved(s: Store): Resolved | null {
  const text = s.getItem(KEYS.resolved)
  if (text === null) return null
  try {
    const v = JSON.parse(text) as { palette?: unknown }
    if (typeof v?.palette === 'string' && Object.hasOwn(PALETTES, v.palette)) {
      const palette = v.palette as PaletteId
      return { palette, scheme: PALETTES[palette].scheme }
    }
  } catch {
    // not JSON: none
  }
  return null
}

/** Stamps what shows on `<html>`: the same attributes K5 uses. */
export function stamp(root: HTMLElement, r: Resolved): void {
  root.dataset.style = 'glass'
  root.dataset.palette = r.palette
  root.dataset.scheme = r.scheme
}

/** The Theme row's hint: what shows, and the answer ("Dusk, Auto"). */
export function themeHint(c: Choice, r: Resolved): string {
  return `${PALETTES[r.palette].name}, ${MODE_NAMES[c.mode]}`
}

/** Whether the Mac is light, from a window whose appearance nothing forces (the main
 *  window; §6.3). Light where the engine can't say (a test DOM). */
export const macIsLight = (w: Window): boolean =>
  typeof w.matchMedia !== 'function' || !w.matchMedia('(prefers-color-scheme: dark)').matches
