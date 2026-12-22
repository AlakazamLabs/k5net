// The page's only way out: the shell's commands (src-tauri/src/lib.rs), each allowed
// by capabilities/default.json, and the status event. No network, no global Tauri
// object (withGlobalTauri is off: these are the npm package's imports, bundled).
import { invoke } from '@tauri-apps/api/core'
import { listen } from '@tauri-apps/api/event'
import { writeText } from '@tauri-apps/plugin-clipboard-manager'
import type { Glyph, Platform } from './words'
import type { Scheme } from './theme'

export interface AppInfo {
  version: string
  platform: Platform
  demo: string | null
  /** The drop-down's material (src-tauri/src/lib.rs, DROP_DOWN_VIBRANCY): `native`,
   *  macOS's popover material behind a see-through page, or `none`, solid. */
  vibrancy: 'native' | 'none'
  /** Whether the drop-down's window is see-through, so the page draws its rounded
   *  corners; false: square, the page's edge on the window's. */
  rounded: boolean
}

export const STATUS_EVENT = 'k5net:status'

export const appInfo = (): Promise<AppInfo> => invoke<AppInfo>('app_info')
export const latest = (): Promise<string> => invoke<string>('daemon_latest')
/** Turns the tunnel on or off (only where the status says `can_switch`). `busy`: one
 *  switch in 2 s, nothing was done. */
export type Switched = 'done' | 'busy' | 'refused' | 'failed'
export const daemonSwitch = (on: boolean): Promise<Switched> => invoke<Switched>('daemon_switch', { on })
/** "Show in the menu bar at login" (src-tauri/src/login.rs): what it is, after turning it on or off. */
export type AtLogin = 'on' | 'off' | 'changed' | 'not_installed' | 'unavailable'
export const openAtLogin = (on: boolean | null = null): Promise<AtLogin> => invoke<AtLogin>('open_at_login', { on })
export const doctor = (): Promise<string> => invoke<string>('daemon_doctor')
/** The menu-bar glyph, its tooltip, and the Quit items' label (words.ts quitLabel). */
export const traySet = (glyph: Glyph, tooltip: string, quit: string): Promise<void> => invoke('tray_set', { glyph, tooltip, quit })
/** The drop-down window's appearance: the palette's scheme, so the material behind it
 *  is dark or light to match (glass-theme.md §5.3). The main window is never set. */
export const popoverAppearance = (scheme: Scheme): Promise<void> => invoke('popover_appearance', { scheme })
export const openMain = (): Promise<void> => invoke('open_main')
export const hidePopover = (): Promise<void> => invoke('hide_popover')
/** The popover's content height in CSS pixels (its window's points): the shell sizes
 *  the window to it, up to its cap. */
export const popoverFit = (height: number): Promise<void> => invoke('popover_fit', { height })
export const quitApp = (): Promise<void> => invoke('quit_app')
export const heartbeat = (visible: boolean): Promise<void> => invoke('renderer_heartbeat', { visible })
export const copy = (text: string): Promise<void> => writeText(text)

/** Each status document (or envelope) the shell's stream gives, as text. */
export function onStatus(f: (text: string) => void): Promise<() => void> {
  return listen<string>(STATUS_EVENT, (e) => f(e.payload))
}
