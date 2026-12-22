// What the drop-down asks the main window to show (the design: a
// machine, open and in view on Network, or a tab. The two windows are the same origin, so
// a saved key's `storage` event carries it; the shell only brings the window up.
import type { Tab } from './words'

export const OPEN_KEY = 'k5net.open'
const TABS: readonly string[] = ['general', 'network', 'health']

export type Ask = { machine: string } | { tab: Tab }

/** Asks: a new value each time, so asking for the same again is heard. */
export function askToOpen(a: Ask): void {
  localStorage.setItem(OPEN_KEY, JSON.stringify({ ...a, at: Date.now(), n: Math.random() }))
}

export function readAsk(text: string | null): Ask | null {
  try {
    const v = JSON.parse(text ?? 'null') as { machine?: unknown; tab?: unknown } | null
    if (typeof v?.machine === 'string' && /^[0-9a-f]{32}$/.test(v.machine)) return { machine: v.machine }
    if (typeof v?.tab === 'string' && TABS.includes(v.tab)) return { tab: v.tab as Tab }
  } catch {
    // Not one of ours.
  }
  return null
}
