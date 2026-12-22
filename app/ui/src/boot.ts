// What both windows do first: the look (Glass, lib/look.ts), the watchdog's heartbeat,
// and the daemon's state (or a demo state), kept current.
import { appInfo, heartbeat, latest, onStatus, traySet, type AppInfo } from './lib/bridge'
import { readDocument, type Reading } from './lib/contract'
import { DEMO } from './lib/fixtures'
import { startDropDownLook, startMainLook } from './lib/look'
import { get, set } from './lib/store'
import { settle } from './lib/switch'
import { glyph, quitLabel } from './lib/words'

declare global {
  interface Window {
    __k5RendererAlive?: boolean
  }
}

/** The webview watchdog's heartbeat (src-tauri/src/webview_watchdog.rs). */
function beat(): void {
  window.__k5RendererAlive = true
  const send = () => void heartbeat(document.visibilityState === 'visible').catch(() => {})
  send()
  window.setInterval(send, 3000)
  document.addEventListener('visibilitychange', send)
}

/** The drop-down's material and shape, as the shell says (glass-theme.md §5.3, §5.4). */
export function stampDropDown(root: HTMLElement, info: AppInfo): void {
  root.dataset.vibrancy = info.vibrancy
  if (info.rounded) delete root.dataset.dropShape
  else root.dataset.dropShape = 'square'
}

/** The menu-bar glyph, tooltip and Quit label for a reading; nothing while the app
 *  waits for the shell's first answer (the icon keeps what it shows: no error on the
 *  first open, glass-theme.md §6.5). */
export function sayTray(reading: Reading, info: AppInfo, now: Date): void {
  const g = glyph(reading, info.platform, now)
  if (g === null) return
  void traySet(g.glyph, g.tooltip, quitLabel(reading)).catch(() => {})
}

/** Starts a window. `tray`: this window is the drop-down, which keeps the menu-bar glyph
 *  in step (it lives as long as the app) and follows the main window's look. */
export async function boot(opts: { tray: boolean }): Promise<void> {
  if (opts.tray) startDropDownLook()
  else startMainLook()
  beat()
  window.setInterval(() => set({ now: new Date() }), 15_000)
  const info = await appInfo()
  set({ info })
  if (opts.tray) stampDropDown(document.documentElement, info)
  const show = (text: string) => {
    const now = new Date()
    const reading = readDocument(text)
    set({ reading, now, at: now })
    if (reading.kind === 'status') settle(reading.status)
    if (opts.tray) sayTray(get().reading, info, get().now)
  }
  if (info.demo !== null) {
    const d = DEMO[info.demo]
    if (d) {
      set({ reading: d.reading })
      if (opts.tray) sayTray(d.reading, info, new Date())
    } else {
      set({ reading: { kind: 'error', detail: `no demo state "${info.demo}": ${Object.keys(DEMO).join(', ')}` } })
    }
    return
  }
  await onStatus(show)
  show(await latest())
}
