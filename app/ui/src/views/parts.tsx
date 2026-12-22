// Pieces both windows use: a machine's row, the status line, the notes, the copy
// button and its "Copied" note.
import { useState } from 'react'
import { copy } from '@/lib/bridge'
import type { Peer, Status } from '@/lib/contract'
import { codeParts, machineName, rowWords, shortName, type Note, type Said, type Tone } from '@/lib/words'
import { CopyIcon, Dot, InfoIcon } from '@/components/icons'

export const toneClass = (t: Tone): string =>
  t === 'warn' ? 'tone-warn' : t === 'error' ? 'tone-error' : t === 'dim' ? 'tone-dim' : 't1'

/** A row's words: amber and red keep their tone; the rest are secondary (the mock's). */
export const wordTone = (t: Tone): string => (t === 'warn' ? 'tone-warn' : t === 'error' ? 'tone-error' : 't2')

/** A text whose commands (in backticks, words.ts) are set in mono. */
export function Words({ text }: { text: string }) {
  return (
    <>
      {codeParts(text).map((part, i) =>
        part.code ? (
          <span key={i} className="mono">
            {part.text}
          </span>
        ) : (
          part.text
        ),
      )}
    </>
  )
}

/** This machine's status: the row size (the popover, the main area), or the hint size
 *  in secondary text (the sidebar, design.md's `type-hint t2`; amber and red keep their
 *  tone). */
export function StatusLine({ said, size = 'row' }: { said: Said; size?: 'row' | 'hint' }) {
  const tone = size === 'hint' ? wordTone(said.tone) : toneClass(said.tone)
  return (
    <div className={`status ${size === 'hint' ? 'type-hint' : 'type-row'} ${tone}`} role="status">
      <Dot shape={said.shape} />
      <div>
        {said.words}
        {said.sub && (
          <div className="type-hint t2 sub">
            <Words text={said.sub} />
          </div>
        )}
      </div>
    </div>
  )
}

/** The notes, each with its ⓘ: the hint size under the popover's status, or the row
 *  size as Health's overall line, the size "All good. Nothing needs a look." has there
 *  (the build 2 check, new problem 1). */
export function Notes({ notes, size = 'hint' }: { notes: Note[]; size?: 'row' | 'hint' }) {
  return (
    <>
      {notes.map((n) => (
        <div key={n.text} className={`note ${size === 'row' ? 'type-row' : 'type-hint'} ${n.tone === 'warn' ? 'tone-warn' : 't1'}`}>
          <span className="t2">
            <InfoIcon />
          </span>
          <div>{n.text}</div>
        </div>
      ))}
    </>
  )
}

/** A copy button: writes the text to the clipboard and says "Copied" for a moment. */
export function CopyButton({ text, label }: { text: string; label: string }) {
  const [done, setDone] = useState(false)
  return (
    <button
      type="button"
      className="k2-icon-btn k2-focus"
      aria-label={label}
      title={done ? 'Copied' : label}
      onClick={() => {
        void copy(text).then(() => {
          setDone(true)
          window.setTimeout(() => setDone(false), 1500)
        })
      }}
    >
      <CopyIcon />
      {done && <span className="copied type-hint">Copied</span>}
    </button>
  )
}

/** A machine's row. `short`: the popover's narrow name column, where an unknown name
 *  shows as its eight hex digits only. */
export function MachineRow({ peer, s, now, onOpen, short }: { peer: Peer; s: Status; now: Date; onOpen?: () => void; short?: boolean }) {
  const r = rowWords(peer, s, now)
  return (
    <button type="button" className="m-row" onClick={onOpen} data-k2-list-row="">
      <Dot shape={r.shape} />
      <span className="type-name trunc">{short ? shortName(peer) : machineName(peer)}</span>
      <span className={`type-hint trunc ${wordTone(r.tone)}`}>{r.words}</span>
      <span className="type-hint ms num">{r.ms}</span>
    </button>
  )
}
