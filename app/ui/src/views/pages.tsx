// Pieces the pages share (the design, and its mock's sizes):
// the page's head, a callout, a section with its card, a card's row, and the buttons.
import { Fragment, useState, type ReactNode } from 'react'
import { copy } from '@/lib/bridge'
import { codeParts, type Shape, type Tone } from '@/lib/words'
import { Button } from '@/components/ui'
import { CheckIcon, CopyIcon, Dot } from '@/components/icons'
import { wordTone } from './parts'

/** Copies `text`: only an icon, right after the value (the owner, 12-20). It shows while the
 *  pointer is on its line or the keyboard is on it (app.css .ci: by opacity, so it keeps
 *  its place in the Tab order), and says "Copied" in its place for a moment. Its tip and its
 *  spoken name say what is copied. */
export function CopyIt({ text, label = `Copy ${text}` }: { text: string; label?: string }) {
  const [done, setDone] = useState(false)
  return (
    <button
      type="button"
      className="ci k2-focus"
      aria-label={label}
      title={done ? undefined : label}
      data-done={done ? '' : undefined}
      onClick={() => {
        void copy(text).then(() => {
          setDone(true)
          window.setTimeout(() => setDone(false), 1500)
        })
      }}
    >
      {done ? (
        <>
          <CheckIcon />
          <span role="status">Copied</span>
        </>
      ) : (
        <CopyIcon />
      )}
    </button>
  )
}

/** A line that is a command alone. */
const alone = (line: string | undefined): string | undefined => /^`([^`]+)`$/.exec(line ?? '')?.[1]

function Command({ text, on }: { text: string; on?: string }) {
  return (
    <span className="cl">
      <code className="mono">{text}</code>
      <CopyIt text={text} label={on ? `Copy the command for ${on}` : 'Copy the command'} />
    </span>
  )
}

/** A text whose commands (in backticks) sit on a wash, in mono, and never break. A line
 *  that is a command alone stands on its own, with its copy icon; after "On a Mac" or
 *  "On Linux" it stands beside that, the two in line. */
export function Say({ text }: { text: string }) {
  const lines = text.split('\n')
  const system = (n: number) => (alone(lines[n + 1]) !== undefined ? /^On (a Mac|Linux)$/.exec(lines[n] ?? '')?.[1] : undefined)
  const first = lines.findIndex((_, n) => system(n) !== undefined)
  return (
    <>
      {lines.map((line, n) => {
        if (system(n) || system(n - 1)) {
          if (n !== first) return null
          return (
            <span key={n} className="both">
              {lines.map((at, i) => {
                const on = system(i)
                return on ? (
                  <Fragment key={i}>
                    <span>{at}</span>
                    <Command text={alone(lines[i + 1])!} on={on} />
                  </Fragment>
                ) : null
              })}
            </span>
          )
        }
        const command = alone(line)
        if (command !== undefined) return <Command key={n} text={command} />
        return (
          <span key={n} className={n > 0 ? 'next' : undefined}>
            {codeParts(line).map((part, i) =>
              part.code ? (
                <code key={i} className="mono">
                  {part.text}
                </code>
              ) : (
                part.text
              ),
            )}
          </span>
        )
      })}
    </>
  )
}

/** The page's title, one line under it, and what sits on the right. The row drags the
 *  window, as the strip above does. */
export function PageHead({ title, state, children }: { title: string; state?: { shape?: Shape; words: string; tone: Tone }; children?: ReactNode }) {
  return (
    <header className="page-head" data-tauri-drag-region="deep">
      <div className="t">
        <h1 className="page-title">{title}</h1>
        {state && (
          <div className={`status ${wordTone(state.tone)}`} role="status">
            {state.shape && <Dot shape={state.shape} />}
            <span>{state.words}</span>
          </div>
        )}
      </div>
      {children && <div className="act">{children}</div>}
    </header>
  )
}

/** One callout, above everything on its page: amber, something needs a look; `plain`, a
 *  card like the others, when there is nothing to do. */
export function Callout({ head, text, plain, children }: { head: string; text?: string; plain?: boolean; children?: ReactNode }) {
  return (
    <div data-material="raised" className="callout" data-tone={plain ? undefined : 'warn'} role="status">
      <Dot shape="warn" />
      <div>
        <div className="hd">{head}</div>
        {text && (
          <div className="bd wrap">
            <Say text={text} />
          </div>
        )}
      </div>
      {children && <span className="go">{children}</span>}
    </div>
  )
}

export function Card({ children, className }: { children: ReactNode; className?: string }) {
  return (
    <div data-material="raised" data-settings-card="" className={`card ${className ?? ''}`.trim()}>
      {children}
    </div>
  )
}

export function Group({ label, right, note, children, className }: { label: string; right?: string; note?: string; children: ReactNode; className?: string }) {
  return (
    <section className={`sec ${className ?? ''}`.trim()} aria-label={label}>
      <div className="sec-head">
        <span className="type-heading">{label}</span>
        {right && <span className="type-hint t2">{right}</span>}
      </div>
      <Card>{children}</Card>
      {note && <div className="sec-foot type-hint t2">{note}</div>}
    </section>
  )
}

/** The page's button (28 px). */
export function Btn({ className, ...rest }: React.ComponentProps<typeof Button>) {
  return <Button size="sm" className={`btn ${className ?? ''}`.trim()} {...rest} />
}

/** A button that copies, for a page's own action. */
export function CopyBtn({ text, words, variant, icon }: { text: string; words: string; variant?: 'accent'; icon?: boolean }) {
  const [done, setDone] = useState(false)
  return (
    <Btn
      variant={variant}
      onClick={() => {
        void copy(text).then(() => {
          setDone(true)
          window.setTimeout(() => setDone(false), 1500)
        })
      }}
    >
      {done ? <CheckIcon /> : icon && <CopyIcon />}
      {done ? 'Copied' : words}
    </Btn>
  )
}

/** A card's row: a name, its value (an address or a name in mono, a command on its wash)
 *  with its copy icon, and a hint under the value. */
export function Row({ label, value, mono, command, hint, copied }: { label: string; value: string; mono?: boolean; command?: boolean; hint?: string | null; copied?: string }) {
  return (
    <div className="row f">
      <span className="l">{label}</span>
      <span className="v">
        <span className={mono ? 'mono' : undefined}>{command ? <code className="mono">{value}</code> : value}</span>
        {copied !== undefined && <CopyIt text={copied} label={command ? 'Copy the command' : undefined} />}
      </span>
      {hint && (
        <span className="why type-hint t2">
          <Say text={hint} />
        </span>
      )}
    </div>
  )
}
