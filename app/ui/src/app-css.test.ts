// What app.css must hold for the design's build-1 review
// review.md, "Fix in the next build") and design.md's square popover. The sizes in
// pixels are the shot round's to measure; these pin the rules that make them.
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'

const css = '\n' + readFileSync(join(__dirname, 'app.css'), 'utf8').replace(/\/\*[\s\S]*?\*\//g, ' ')

/** The body of the one rule whose selector is exactly `sel` (each starts its line). */
function rule(sel: string): string {
  const head = `\n${sel} {`
  const at = css.indexOf(head)
  expect(at, `no rule for ${sel}`).toBeGreaterThanOrEqual(0)
  expect(css.indexOf(head, at + 1), `one rule for ${sel}`).toBe(-1)
  return css.slice(at, css.indexOf('}', at))
}

describe('app.css', () => {
  it('has no unlayered button reset, which beat the type roles and the kit’s sizes (items 3, 4)', () => {
    expect(css).not.toMatch(/(^|[\s,}])button\s*\{[^}]*font\s*:/)
  })

  it('draws the drop-down in K5’s Glass: the palette’s tint and rim on a see-through page, rounded as the native mask (glass-theme.md §5.3)', () => {
    const pop = rule('.pop')
    expect(pop).toMatch(/border-radius:\s*var\(--k5n-drop-radius\);/)
    expect(pop).toMatch(/background:\s*var\(--k5n-drop-tint\);/)
    expect(pop).toMatch(/box-shadow:\s*inset 0 0 0 0\.5px var\(--color-frost-edge\), var\(--material-sheen\);/)
    expect(pop).toMatch(/overflow:\s*hidden;/)
    expect(pop).toMatch(/height:\s*100%;/)
    // The page, body and root paint nothing: macOS's material is behind them.
    expect(rule("html[data-window='drop-down'], html[data-window='drop-down'] body, html[data-window='drop-down'] #root")).toMatch(
      /background:\s*transparent;/,
    )
    // No blur inside: the material already blurs, and a blur here only blurs the page.
    expect(css).not.toMatch(/\.pop[^{]*\{[^}]*backdrop-filter/)
    expect(css).not.toMatch(/\.popover-body[^{]*\{[^}]*background/)
  })

  it('the solid fallback (data-vibrancy="none") takes the tile’s edge and sheen (§5.4)', () => {
    expect(rule("html[data-vibrancy='none'] .pop")).toMatch(/box-shadow:\s*inset 0 0 0 1px var\(--tile-edge\), var\(--tile-sheen\);/)
  })

  it('sets the drop-down’s sections apart with K5’s menu separator, 14 px in, and lights its rows inside the inset (§5.3)', () => {
    const sep = rule('.pop-sep')
    expect(sep).toMatch(/margin:\s*0 14px;/)
    expect(sep).toMatch(/background:\s*var\(--k2-menu-separator\);/)
    expect(css).not.toMatch(/\.pop-sec \+ \.pop-sec/)
    expect(rule('.m-row')).toMatch(/border-radius:\s*calc\(var\(--radius-menu\) - var\(--inset-menu\)\);/)
    expect(rule('.pop-menu')).toMatch(/padding:\s*var\(--inset-menu\);/)
    // A lit row's words take the primary text; its mark is not in the list.
    expect(rule('.m-row:is(:hover, :focus-visible) :is(.t2, .tone-warn, .tone-error, .ms)')).toMatch(/color:\s*var\(--color-text-primary\);/)
    expect(rule(':is(.m-row, .mrow):focus-visible')).toMatch(/outline:\s*2px solid var\(--color-accent-text\);\s*outline-offset:\s*-2px;/)
  })

  it('draws no ring on the popover itself, which takes the focus when it opens (real-app review)', () => {
    expect(rule('.pop:focus')).toMatch(/outline:\s*none;/)
  })

  it('lets only the machines list scroll in the popover (item 1)', () => {
    expect(rule('.pop > .pop-list')).toMatch(/min-height:\s*0;/)
    expect(rule('.pop > .pop-sec')).toMatch(/flex:\s*none;/)
  })

  it('keeps the list header’s 22 px row without search (item 7)', () => {
    expect(rule('.list-head')).toMatch(/min-height:\s*22px;/)
  })

  it('sets menu rows at the line height the mock uses (item 6)', () => {
    expect(rule('.pop-menu .mrow')).toMatch(/line-height:\s*normal;/)
  })
})

// The owner's look at Health in a ~790 px window (12-20): the Checks heading sat close
// under the hubs card, the Machines card ran past the window's edge with its words cut,
// and doctor's long line ran on. jsdom lays nothing out, so these pin the rules that
// make the layout (views-live.test.tsx pins the page's structure that uses them).
describe('the pages at any width', () => {
  it('one section gap everywhere, 24 px: under the head, under a callout, between sections', () => {
    expect(rule('.sec')).toMatch(/margin-top:\s*24px;/)
    expect(rule('.page-head')).toMatch(/margin-bottom:\s*24px;/)
    expect(rule('.callout')).toMatch(/margin-bottom:\s*24px;/)
    expect(rule('.page-head + .sec, .callout + .sec')).toMatch(/margin-top:\s*0;/)
  })

  it('one centred column, at most 640 px, 28 px down and 24 px in: never wider than the page', () => {
    expect(rule('.col')).toMatch(/max-width:\s*640px;\s*margin:\s*0 auto;\s*padding:\s*28px 24px 24px;/)
    expect(rule('.main')).toMatch(/min-width:\s*0;/)
    expect(rule('.sec')).toMatch(/min-width:\s*0;/)
  })

  it('long words wrap in their column instead of being cut or pushing the card wider', () => {
    expect(rule('.wrap')).toMatch(/overflow-wrap:\s*anywhere;/)
    expect(rule('.wrap')).toMatch(/min-width:\s*0;/)
    expect(rule('.row .v')).toMatch(/min-width:\s*0;\s*overflow-wrap:\s*anywhere;/)
    expect(rule('.row.f')).toMatch(/112px minmax\(0, 1fr\);/)
    expect(rule('.row.c')).toMatch(/12px minmax\(0, 1fr\);/)
  })
})

// K5's Glass in the main window (glass-theme.md §4, §6).
describe('the main window in Glass', () => {
  it('the selected nav item takes the neutral lit wash and primary text, never the accent', () => {
    const lit = rule(".nav[aria-current='page']")
    expect(lit).toMatch(/background:\s*var\(--k5n-lit-wash\);/)
    expect(lit).toMatch(/color:\s*var\(--color-text-primary\);/)
    expect(css).not.toMatch(/\.nav\[aria-current[^{]*\{[^}]*--color-accent/)
  })

  it('K5’s shell: two panels 8 px apart on bare canvas, and above them on a Mac a 32 px strip between gaps of 8', () => {
    // 8 + 32 + 8: the window buttons' centres are at 24 (tauri.macos.conf.json), its middle.
    expect(rule('.win')).toMatch(/--k5n-strip:\s*0px;/)
    expect(rule("html[data-titlebar='overlay'] .win")).toMatch(/--k5n-strip:\s*calc\(32px \+ var\(--gap-pane\)\);/)
    const body = rule('.win-body')
    expect(body).toMatch(/gap:\s*var\(--gap-pane\);\s*padding:\s*var\(--inset-window\);/)
    expect(body).toMatch(/padding-top:\s*calc\(var\(--inset-window\) \+ var\(--k5n-strip\)\);/)
    expect(rule('.side')).toMatch(/width:\s*220px;\s*flex-shrink:\s*0;\s*padding:\s*8px;/)
    // The page scrolls inside its panel (.steady-scroll); the cards in it are flat.
    expect(rule('html[data-style][data-palette] .main :is(.card, .callout, .pcard:not([data-checked]))[data-material]')).toMatch(/box-shadow:\s*none;/)
    const strip = rule('.win-drag')
    expect(strip).toMatch(/top:\s*0;\s*left:\s*0;\s*right:\s*0;\s*height:\s*calc\(var\(--inset-window\) \+ var\(--k5n-strip\)\);/)
    expect(strip).not.toMatch(/border|background|box-shadow|outline/)
    expect(css).not.toMatch(/\.(win|win-body|page-head)\s*\{[^}]*border/)
  })

  it('the app’s name is centred on the window, level with the buttons, and lets the strip drag', () => {
    const t = rule("html[data-titlebar='overlay'] .win-title")
    expect(t).toMatch(/align-items:\s*center;\s*justify-content:\s*center;\s*gap:\s*7px;\s*pointer-events:\s*none;/)
    expect(t).toMatch(/top:\s*var\(--inset-window\);\s*left:\s*0;\s*right:\s*0;\s*height:\s*32px;/)
    expect(t).toMatch(/font-size:\s*12px;\s*font-weight:\s*600;\s*letter-spacing:\s*0\.04em;\s*color:\s*var\(--color-text-secondary\);/)
    expect(t).not.toMatch(/background|border/)
    // Where the system draws its own title bar there is no second name.
    expect(css).toMatch(/\n\.win-title \{ display: none; \}/)
  })

  it('controls are never drag regions (K5’s rule, globals.css), nor a region turned off', () => {
    const globals = readFileSync(join(__dirname, 'globals.css'), 'utf8').replace(/\/\*[\s\S]*?\*\//g, ' ')
    const m = /button,\s*input,\s*textarea,\s*select,\s*a,\s*\[role="button"\],\s*\[role="menuitem"\],\s*\[role="menu"\],\s*\.no-drag\s*\{([^}]*)\}/.exec(globals)
    expect(m?.[1]).toMatch(/-webkit-app-region:\s*no-drag !important;\s*app-region:\s*no-drag !important;/)
    expect(rule("[data-tauri-drag-region='false']")).toMatch(/app-region:\s*no-drag;/)
  })

  it('a machine opens in its row: a wash of the text at 4%, its details under the name, the arrow turned', () => {
    expect(rule('.row.m')).toMatch(/grid-template-columns:\s*12px 124px 80px minmax\(0, 1fr\) 48px 12px;/)
    expect(rule('.row')).toMatch(/column-gap:\s*12px;\s*width:\s*100%;\s*min-height:\s*40px;\s*padding:\s*8px 16px;/)
    // The row's 16 px, its 12 px mark and one 12 px gap.
    expect(rule('.panel')).toMatch(/padding:\s*2px 16px 16px 40px;/)
    expect(rule('.mach[data-open]')).toMatch(/background:\s*color-mix\(in srgb, var\(--color-text-primary\) 4%, transparent\);/)
    expect(rule('.mach .chev')).toMatch(/rotate\(90deg\)/)
    expect(rule('.mach[data-open] .chev')).toMatch(/rotate\(-90deg\)/)
    // A lit row's words take the primary text, but for amber ones, which stay amber.
    expect(rule('button.row:is(:hover, :focus-visible) :is(.v:not(.tone-warn), .ms, .kind)')).toMatch(/color:\s*var\(--color-text-primary\);/)
    expect(rule('button.row:is(:hover, :focus-visible) .v.tone-warn')).toMatch(/color:\s*var\(--k5n-lit-warn-text\);/)
    // The kind is the row's own size, and the search a full line over the list.
    expect(rule('.row .kind')).not.toMatch(/font-size/)
    expect(rule('.search')).toMatch(/width:\s*100%;/)
  })

  it('the name’s marks: K5’s 11 px tall, K5 Net’s 15 px, a quiet slash', () => {
    expect(rule('.k5-mark')).toMatch(/height:\s*11px;\s*width:\s*auto;/)
    expect(rule('.net-mark')).toMatch(/width:\s*15px;\s*height:\s*15px;\s*transform:\s*translateY\(0\.5px\);/)
    expect(rule('.slash')).toMatch(/font-weight:\s*400;\s*color:\s*var\(--color-text-muted\);/)
  })

  it('every scrolling area keeps its scroll bar’s lane, so nothing moves when a page grows', () => {
    const r = rule('.steady-scroll')
    expect(r).toMatch(/overflow-y:\s*scroll;/)
    expect(r).toMatch(/scrollbar-color:\s*auto;/)
    expect(rule('.steady-scroll::-webkit-scrollbar')).toMatch(/width:\s*8px;/)
    expect(rule('.main.steady-scroll')).toMatch(/padding-left:\s*8px;/)
    expect(rule('.pop > .pop-list.steady-scroll')).toMatch(/padding-right:\s*6px;/)
    // No area sets its own: an `auto` would win, and the lane would come and go again.
    expect(css.match(/overflow-y:\s*\w+/g)).toEqual(['overflow-y: scroll'])
  })

  it('the copy icon is hidden by opacity alone, and shows on its line’s hover and on keyboard focus', () => {
    expect(rule('.ci')).toMatch(/opacity:\s*0;/)
    expect(rule('.ci')).not.toMatch(/display:\s*none|visibility/)
    expect(rule('.ci:is(:focus-visible, [data-done]), :is(.row.f, .pv2, .cl, .line):hover .ci')).toMatch(/opacity:\s*1;/)
    // 6 px after the value, its ring inside its own circle; "Copied" is no taller than it.
    expect(rule('.ci')).toMatch(/height:\s*24px;\s*margin:\s*-4px 0 -4px 6px;/)
    expect(rule('.ci:focus-visible')).toMatch(/outline-offset:\s*-2px;/)
    expect(rule('.ci[data-done]')).not.toMatch(/height|margin-block/)
    expect(rule('.row.over')).toMatch(/pointer-events:\s*none;/)
    expect(rule('.row.over .ci')).toMatch(/pointer-events:\s*auto;/)
  })

  it('the banner is the warn Callout: a 45% warn edge, a 9% warn wash over the tile', () => {
    const b = rule("html[data-style][data-palette] .callout[data-tone='warn'][data-material]")
    expect(b).toMatch(/border-color:\s*color-mix\(in oklab, var\(--color-status-warn\) 45%, transparent\);/)
    expect(b).toMatch(/background:\s*color-mix\(in oklab, var\(--color-status-warn\) 9%, var\(--tile-fill\)\);/)
  })

  it('the Theme page’s previews paint from tokens alone, so each shows its own palette', () => {
    for (const m of css.matchAll(/\.pv[^{]*\{([^}]*)\}/g)) {
      for (const d of m[1].matchAll(/(?:background|border|color):\s*([^;]+);/g)) expect(d[1]).toMatch(/var\(--color-/)
    }
    expect(rule('.pv')).toMatch(/background:\s*var\(--color-bg-canvas\);/)
  })
})
