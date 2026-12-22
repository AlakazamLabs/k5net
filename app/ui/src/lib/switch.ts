// Turning K5 Net off and on on this machine
// (the daemon's side is STATUS-JSON.md, "The switch"). It is offered only where the status
// document says `can_switch`. What shows is what the daemon says, never what was pressed:
// a press asks, and the switch moves when the document does.
import { useSyncExternalStore } from 'react'
import { daemonSwitch } from './bridge'
import type { Status } from './contract'
import { cantReachHere, reaches } from './words'

export interface Switching {
  /** What was asked for and hasn't happened yet. */
  asked: 'on' | 'off' | null
  /** What was refused or failed last: shown while the document still says otherwise. */
  failed: 'on' | 'off' | null
}

/** "Busy": the daemon takes one switch in 2 s, and this asks again after that. */
export const AGAIN_MS = 2_100
/** How often it asks again before it says that it couldn't. */
const TRIES = 5
/** How long the document may take to say what the daemon said it did. */
const SETTLE_MS = 15_000

const REST: Switching = { asked: null, failed: null }
let state = REST
let turn = 0
/** What the last document said. */
let seenOn = false
const listeners = new Set<() => void>()
function put(next: Switching): void {
  state = next
  for (const l of listeners) l()
}

const wait = (ms: number) => new Promise((r) => window.setTimeout(r, ms))

/** Asks the daemon. One at a time: a second press while one is under way does nothing. */
export async function turnTo(to: 'on' | 'off'): Promise<void> {
  if (state.asked !== null) return
  const mine = ++turn
  put({ asked: to, failed: null })
  for (let n = 0; ; n++) {
    const got = await daemonSwitch(to === 'on').catch(() => 'failed' as const)
    if (mine !== turn) return
    if (got === 'busy' && n < TRIES) {
      await wait(AGAIN_MS)
      if (mine !== turn) return
      continue
    }
    if (got !== 'done') {
      put({ asked: null, failed: to })
      return
    }
    break
  }
  // Done: the document follows by itself (settle); if it never does, the switch is free
  // again and shows what the document says.
  await wait(SETTLE_MS)
  if (mine === turn && state.asked === to && seenOn !== (to === 'on')) put(REST)
}

/** A new document: what was asked is over once it says so. Turning on is over when the
 *  network answers, or when it can't be reached. */
export function settle(s: Status): void {
  const on = s.this_machine.on
  seenOn = on
  if (state.asked === 'off' && !on) put(REST)
  if (state.asked === 'on' && on && (reaches(s) || cantReachHere(s))) put(REST)
  if (state.failed !== null && (state.failed === 'on') === on) put(REST)
}

/** For tests: nothing asked. */
export function resetSwitch(): void {
  turn++
  put(REST)
}

export function useSwitching(): Switching {
  return useSyncExternalStore(
    (l) => {
      listeners.add(l)
      return () => listeners.delete(l)
    },
    () => state,
  )
}
