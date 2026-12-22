// The on/off switch, the same in General and in the drop-down: "On"
// or "Off" and the switch, the line under the state while it changes, and the question
// before turning off. No password: the person at the screen may switch it (K5net, 12-20).
import { useEffect, useRef, type KeyboardEvent } from 'react'
import type { Reading, Status } from '@/lib/contract'
import { turnTo, useSwitching } from '@/lib/switch'
import { cap, myName, statusWords, thisComputer, type Platform, type Said } from '@/lib/words'
import { DialogFrame, DialogScrim, Toggle } from '@/components/ui'
import { Btn } from './pages'

/** "On" or "Off" as the daemon says, and the switch where the app may use it. */
export function OnOff({ s, platform, size, onAskOff }: { s: Status; platform: Platform; size?: 'sm'; onAskOff: () => void }) {
  const { asked } = useSwitching()
  const on = s.this_machine.on
  return (
    <span className="onoff">
      <span>{on ? 'On' : 'Off'}</span>
      {s.this_machine.can_switch && (
        <Toggle
          size={size}
          checked={on}
          disabled={asked !== null}
          aria-label={`K5 Net on ${myName(s, platform)}`}
          onChange={() => (on ? onAskOff() : void turnTo('on'))}
        />
      )}
    </span>
  )
}

/** This machine's state while the switch is in use: "Connecting…" until the network
 *  answers, what Off means, and one line when a press changed nothing. */
export function useSwitchedWords(s: Status, platform: Platform, now: Date): Said {
  return useSwitchedWordsOf({ kind: 'status', status: s }, platform, now)
}

/** The same for any reading: without a document, the words as they are. */
export function useSwitchedWordsOf(r: Reading, platform: Platform, now: Date): Said {
  const { asked, failed } = useSwitching()
  const said = statusWords(r, platform, now)
  if (r.kind !== 'status') return said
  const s = r.status
  const t = s.this_machine
  if (asked === 'on') return { words: 'Connecting…', shape: 'connecting', tone: 'default' }
  if (asked === 'off') return { words: 'Turning off…', shape: 'connecting', tone: 'default' }
  const sub = failed !== null && (failed === 'on') !== t.on ? `Couldn’t turn it ${failed}. Nothing changed.` : said.sub
  const plainOff = !t.on && t.can_switch && t.cut_off !== true && t.removed !== true && s.daemon.control_plane !== 'stopped'
  return { ...said, words: plainOff ? `Off until you turn it on, or ${thisComputer(platform)} restarts.` : said.words, sub }
}

/** The question's words and its two buttons. Cancel has the focus. */
export function AskOff({ s, platform, onClose, titleId }: { s: Status; platform: Platform; onClose: () => void; titleId: string }) {
  const cancel = useRef<HTMLDivElement>(null)
  useEffect(() => cancel.current?.querySelector('button')?.focus(), [])
  const here = thisComputer(platform)
  return (
    <>
      <h2 id={titleId}>Turn off K5 Net on {myName(s, platform)}?</h2>
      <p>{cap(here)} leaves the network, and anyone using it from another machine is disconnected, you included. Your other machines aren’t affected.</p>
      <p>It stays off until you turn it back on here, or {here} restarts.</p>
      <div ref={cancel} className="ask-act">
        <Btn onClick={onClose}>Cancel</Btn>
        <Btn
          variant="accent"
          onClick={() => {
            onClose()
            void turnTo('off')
          }}
        >
          Turn off
        </Btn>
      </div>
    </>
  )
}

/** The question over the main window. */
export function AskOffDialog({ s, platform, onClose }: { s: Status; platform: Platform; onClose: () => void }) {
  return (
    <>
      <DialogScrim />
      <DialogFrame onCancel={onClose} closeButton="inline" className="ask" role="alertdialog" aria-modal="true" aria-labelledby="ask-off">
        <AskOff s={s} platform={platform} onClose={onClose} titleId="ask-off" />
      </DialogFrame>
    </>
  )
}

/** Escape in the drop-down's question cancels it, and leaves the drop-down open. */
export const cancelOnEscape = (onClose: () => void) => (e: KeyboardEvent) => {
  if (e.key !== 'Escape') return
  e.stopPropagation()
  onClose()
}
