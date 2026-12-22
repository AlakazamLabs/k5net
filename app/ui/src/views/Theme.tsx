// The Theme page (the owner's pick, 12-20, over the menu of k5net-app/glass-theme.md §6): one
// question first (Light, Dark or Auto), then the light palette and the dark palette, each
// any of the three (the design, 12-21), each card a small live window in that palette. Every change shows at once; there is no Save. The
// drop-down has no theme controls: it follows (lib/look.ts).
//
// The words and the controls are adapted from K5 (Alakazam Labs),
// src/renderer/components/Settings/sections/StylesSection.tsx at tag v0.47.6
// (ec9795f80c), MIT License (app/NOTICE-K2.md): its Segmented, and palette cards drawn
// as K5's RadioTile (data-radio-tile: the control edge under the pointer, picked = the
// accent as text, 2px) with K5's swatch strip. the design's round 2 asks one question
// where K5 asks two.
import { useRef, type KeyboardEvent } from 'react'
import { choose, resetLook, useLook } from '@/lib/look'
import {
  MODE_NAMES,
  MODES,
  PALETTE_IDS,
  PALETTES,
  type Mode,
  type PaletteId,
} from '@/lib/theme'
import { thisComputer, type Platform } from '@/lib/words'
import { Segmented } from '@/components/ui'
import { CheckIcon } from '@/components/icons'
import { Btn, PageHead } from './pages'

const HINTS: Record<Mode, (mac: string) => string> = {
  auto: (mac) => `Changes with ${mac}, between the two palettes below.`,
  light: () => 'Always uses the palette you pick for light.',
  dark: () => 'Always uses the palette you pick for dark.',
}

/** The page. */
export function Theme({ platform }: { platform: Platform }) {
  const { choice } = useLook()
  const setLight = (id: PaletteId) => choose({ ...choice, light: id })
  const setDark = (id: PaletteId) => choose({ ...choice, dark: id })
  const mac = platform === 'macos' ? 'your Mac' : 'your computer'
  const groups =
    choice.mode === 'auto'
      ? { light: `When ${mac} is light`, dark: `When ${mac} is dark` }
      : choice.mode === 'light'
        ? { light: 'Palette for light' }
        : { dark: 'Palette for dark' }
  return (
    <div className="col theme-page">
      <PageHead title="Theme" state={{ words: `Saved on ${thisComputer(platform)}. The menu-bar drop-down follows it.`, tone: 'default' }}>
        <Btn onClick={() => resetLook()}>Reset to default</Btn>
      </PageHead>
      <Segmented<Mode>
        aria-label="Light or dark"
        value={choice.mode}
        options={MODES.map((m) => ({ value: m, label: MODE_NAMES[m] }))}
        onChange={(mode) => choose({ ...choice, mode })}
      />
      <div className="sec-foot type-hint t2 theme-hint">{HINTS[choice.mode](mac)}</div>
      {groups.light && (
        <section className="sec">
          <div className="sec-head">
            <span className="type-heading">{groups.light}</span>
          </div>
          <Cards label={groups.light} ids={PALETTE_IDS} picked={choice.light} onPick={setLight} />
        </section>
      )}
      {groups.dark && (
        <section className="sec">
          <div className="sec-head">
            <span className="type-heading">{groups.dark}</span>
          </div>
          <Cards label={groups.dark} ids={PALETTE_IDS} picked={choice.dark} onPick={setDark} />
        </section>
      )}
      <div className="sec-foot type-hint t2 theme-default">The default is Auto, with Obsidian for light and Dusk for dark. Both are dark; Veil is the light one.</div>
    </div>
  )
}

/** A small window in a palette's own tokens: the attributes `<html>` carries, on this
 *  element, so it is drawn by the same rules as the app and can't drift from them. */
function Preview({ id }: { id: PaletteId }) {
  const line = (kind: string, width: number) => <i className={`pv-${kind}`} style={{ width: `${width}%` }} />
  return (
    <span className="pv" aria-hidden="true" data-style="glass" data-palette={id} data-scheme={PALETTES[id].scheme}>
      {/* macOS's own window buttons, the same in every palette. */}
      <b style={{ left: 6, background: '#ff5f57' }} />
      <b style={{ left: 14, background: '#febc2e' }} />
      <b style={{ left: 22, background: '#28c840' }} />
      <span className="pv-a">
        {line('accent', 90)}
        {line('line', 70)}
        {line('line', 80)}
        {line('line', 60)}
      </span>
      <span className="pv-b">
        {line('title', 46)}
        <span className="pv-card">
          {line('line', 80)}
          {line('line', 64)}
          {line('line', 72)}
        </span>
      </span>
    </span>
  )
}

/** A row of palette cards: a radio group, arrows move the choice within it. */
function Cards<T extends PaletteId>({
  label,
  ids,
  picked,
  onPick,
}: {
  label: string
  ids: readonly T[]
  picked: T
  onPick: (id: T) => void
}) {
  const group = useRef<HTMLDivElement>(null)
  const step = (e: KeyboardEvent<HTMLButtonElement>, at: number) => {
    const by = e.key === 'ArrowRight' || e.key === 'ArrowDown' ? 1 : e.key === 'ArrowLeft' || e.key === 'ArrowUp' ? -1 : 0
    if (by === 0) return
    e.preventDefault()
    const next = ids[(at + by + ids.length) % ids.length]
    onPick(next)
    group.current?.querySelector<HTMLElement>(`[data-palette-card="${next}"]`)?.focus()
  }
  return (
    <div ref={group} className="cards" role="radiogroup" aria-label={label}>
      {ids.map((id, i) => {
        const p = PALETTES[id]
        const on = id === picked
        return (
          <button
            key={id}
            type="button"
            role="radio"
            aria-checked={on}
            aria-label={`${p.name}, ${p.scheme}`}
            tabIndex={on ? 0 : -1}
            className="pcard k2-focus"
            data-palette-card={id}
            data-radio-tile=""
            data-checked={on ? '' : undefined}
            data-material="raised"
            onClick={() => onPick(id)}
            onKeyDown={(e) => step(e, i)}
          >
            <Preview id={id} />
            <span className="nm">
              <span>
                {p.name}
                <span className="kd">{p.scheme === 'light' ? 'Light' : 'Dark'}</span>
              </span>
              {on && <CheckIcon />}
            </span>
          </button>
        )
      })}
    </div>
  )
}
