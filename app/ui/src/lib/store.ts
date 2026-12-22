// What a window holds: the reading (the daemon's document, or why there is none), the
// app's facts, and the clock the words are made against. One small store, read with
// useSyncExternalStore (K2's windows used zustand; k5net needs one value).
import { useSyncExternalStore } from 'react'
import type { Doctor, Reading } from './contract'
import type { AppInfo } from './bridge'

export interface State {
  reading: Reading
  info: AppInfo
  now: Date
  /** When the last document (or envelope) came from the shell's stream: how fresh the
   *  reading is. Null before the first. */
  at: Date | null
  /** The daemon's doctor document, as Health last asked for it; null before then, or if
   *  the daemon gave none. */
  doctor: Doctor | null
}

let state: State = {
  // Nothing asked yet: Loading, not the error (glass-theme.md §6.5).
  reading: { kind: 'waiting', detail: 'not asked yet' },
  info: { version: '', platform: 'macos', demo: null, vibrancy: 'native', rounded: true },
  now: new Date(),
  at: null,
  doctor: null,
}
const listeners = new Set<() => void>()

export function set(patch: Partial<State>): void {
  state = { ...state, ...patch }
  for (const l of listeners) l()
}

export const get = (): State => state

export function useStore(): State {
  return useSyncExternalStore(
    (l) => {
      listeners.add(l)
      return () => listeners.delete(l)
    },
    () => state,
  )
}
