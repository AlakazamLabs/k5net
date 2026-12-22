// The look at run time (k5net-app/glass-theme.md §1, §6.3), over lib/theme.ts's rules.
//
// - **The main window** resolves the choice against the Mac's appearance (its own
//   prefers-color-scheme: the shell never sets the main window's theme), stamps
//   `<html>`, writes `k5net.resolved` for the drop-down, and asks the shell to set the
//   drop-down window's appearance to the palette's scheme. It follows the Mac live.
// - **The drop-down** follows `k5net.resolved`: both windows are one origin, so a
//   change in the main window fires its `storage` event (and it reads again each time it
//   opens). It never reads its own prefers-color-scheme for the Mac: once the shell has
//   set its appearance, WebKit answers that query with the forced value.
import { useSyncExternalStore } from 'react'
import { popoverAppearance } from './bridge'
import {
  KEYS,
  macIsLight,
  readChoice,
  readResolved,
  resetChoice,
  resolve,
  saveChoice,
  stamp,
  writeResolved,
  type Choice,
  type Resolved,
  type Scheme,
} from './theme'

export interface Look {
  choice: Choice
  resolved: Resolved
}

let look: Look | null = null
const listeners = new Set<() => void>()

function current(): Look {
  if (look === null) {
    const choice = readChoice(localStorage)
    look = { choice, resolved: resolve(choice, macIsLight(window)) }
  }
  return look
}

const appear = (scheme: Scheme): void => void popoverAppearance(scheme).catch(() => {})

/** The main window: what shows for `choice` on this Mac, on `<html>`, saved for the
 *  drop-down, and the drop-down's appearance set to its scheme. */
function apply(choice: Choice): void {
  const resolved = resolve(choice, macIsLight(window))
  stamp(document.documentElement, resolved)
  writeResolved(localStorage, resolved)
  look = { choice, resolved }
  appear(resolved.scheme)
  for (const l of listeners) l()
}

/** Starts the main window's look, and follows the Mac's appearance. */
export function startMainLook(): void {
  apply(readChoice(localStorage))
  if (typeof window.matchMedia === 'function') {
    window.matchMedia('(prefers-color-scheme: dark)').addEventListener('change', () => apply(current().choice))
  }
}

/** A change in the Theme menu: saved, and shown at once (no Save). */
export function choose(choice: Choice): void {
  saveChoice(localStorage, choice)
  apply(choice)
}

/** "Reset to default": Auto, with Obsidian and Dusk. */
export function resetLook(): void {
  resetChoice(localStorage)
  apply(readChoice(localStorage))
}

/** The main window's look, kept current. */
export function useLook(): Look {
  return useSyncExternalStore(
    (l) => {
      listeners.add(l)
      return () => listeners.delete(l)
    },
    current,
  )
}

/** The drop-down: takes what the main window resolved, now, on each change and each
 *  open, and sets its window's appearance to that scheme. */
export function startDropDownLook(): void {
  const follow = (): void => {
    const r = readResolved(localStorage)
    if (r) stamp(document.documentElement, r)
    appear(document.documentElement.dataset.scheme === 'light' ? 'light' : 'dark')
  }
  follow()
  window.addEventListener('storage', (e) => {
    if (e.key === null || e.key === KEYS.resolved) follow()
  })
  window.addEventListener('focus', follow)
}
