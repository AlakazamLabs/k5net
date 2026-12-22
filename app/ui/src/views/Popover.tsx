// The menu-bar popover (design.md §2): this machine's name, On or Off, its address,
// the status words, at most two notes, the machines, and the menu. Read-only in this
// slice but for the on/off switch, where the daemon lets the app use it (`can_switch`;
// else On or Off is a word, never a switch that would do nothing), and there is no "Add a machine…" (approvals
// come later).
//
// In K5's Glass (k5net-app/glass-theme.md §5.3): a see-through window with macOS's
// popover material behind the page, rounded at 16 px, and the palette's tint, rim and
// sheen painted over it (data-vibrancy="native"); or, with the shell's one switch off
// (src-tauri/src/lib.rs, DROP_DOWN_VIBRANCY), K5's float, a raised tile, solid
// (data-vibrancy="none", §5.4). Its sections are set apart by K5's menu separator, its
// rows light inside the content inset. It is as tall as its content: the page measures
// what it holds and asks the shell for that height (`popoverFit`), up to a cap the shell
// keeps; past the cap the machines list scrolls.
import { useEffect, useLayoutEffect, useMemo, useRef, useState, type RefObject } from 'react'
import { hidePopover, openMain, popoverFit, quitApp } from '@/lib/bridge'
import { isKnown } from '@/lib/contract'
import { matches, myName, notes, notRunningMain, ordered, quitLabel } from '@/lib/words'
import { useStore } from '@/lib/store'
import { Spinner } from '@/components/ui'
import { SearchIcon } from '@/components/icons'
import { askToOpen, type Ask } from '@/lib/open'
import { AskOff, cancelOnEscape, OnOff, useSwitchedWordsOf } from './Switch'
import { CopyButton, MachineRow, Notes, StatusLine } from './parts'

/** The most rows the popover lists before "…". */
const ROWS = 8

/** The height the popover's content needs, in CSS pixels (the window's points): its
 *  edge, and each section whole, a scrolled list counted at its full height. */
export function naturalHeight(pop: HTMLElement): number {
  const cs = getComputedStyle(pop)
  let h = (parseFloat(cs.borderTopWidth) || 0) + (parseFloat(cs.borderBottomWidth) || 0)
  for (const c of Array.from(pop.children) as HTMLElement[]) {
    h += c.offsetHeight + Math.max(0, c.scrollHeight - c.clientHeight)
  }
  return Math.ceil(h)
}

/** Keeps the popover window as tall as its content. */
function useFitWindow(ref: RefObject<HTMLDivElement | null>, deps: unknown[]): void {
  const sent = useRef(0)
  useLayoutEffect(() => {
    const pop = ref.current
    if (!pop) return
    const fit = () => {
      const h = naturalHeight(pop)
      if (h > 0 && h !== sent.current) {
        sent.current = h
        void popoverFit(h).catch(() => {})
      }
    }
    fit()
    if (typeof ResizeObserver === 'undefined') return
    const ro = new ResizeObserver(fit)
    for (const c of Array.from(pop.children)) ro.observe(c)
    const list = pop.querySelector('.pop-list')
    if (list) for (const c of Array.from(list.children)) ro.observe(c)
    return () => ro.disconnect()
  }, deps)
}

/** The popover takes the keyboard itself when it opens (when its window gains focus),
 *  not its first control: WebKit drew the copy button's focus ring on a mouse-opened
 *  popover (the real-app review of build 2). The container is not in the Tab order
 *  (tabindex -1) and draws no ring (app.css), so Tab still reaches the copy button
 *  first, with its ring, and Escape works at once. */
function useFocusOnOpen(ref: RefObject<HTMLDivElement | null>): void {
  useEffect(() => {
    const take = () => ref.current?.focus({ preventScroll: true })
    take()
    window.addEventListener('focus', take)
    return () => window.removeEventListener('focus', take)
  }, [ref])
}

export function Popover() {
  const { reading, info, now } = useStore()
  const [query, setQuery] = useState('')
  const [searching, setSearching] = useState(false)
  const [asking, setAsking] = useState(false)
  // Closed any other way (a click elsewhere: the shell hides it) is Cancel, so it never
  // opens again on the question.
  useEffect(() => {
    const away = () => setAsking(false)
    window.addEventListener('blur', away)
    return () => window.removeEventListener('blur', away)
  }, [])
  const ask = asking && reading.kind === 'status' && reading.status.this_machine.on
  const ref = useRef<HTMLDivElement | null>(null)
  // Not running: the status words, and how it starts (glass-theme.md §6.5).
  const switched = useSwitchedWordsOf(reading, info.platform, now)
  const said = {
    ...switched,
    ...(reading.kind === 'not_running' ? { sub: `${notRunningMain(info.platform).hint} \`${notRunningMain(info.platform).command}\`` } : {}),
  }
  const s = reading.kind === 'status' ? reading.status : null
  const on = s?.this_machine.on === true
  const listed = useMemo(() => (s ? ordered(s, now).filter((p) => matches(p, query)) : []), [s, now, query])
  const showList = s !== null && on && s.this_machine.cut_off !== true && s.peers.length > 0
  // On or Off from the document; Off while k5net isn't running; nothing while the app waits.
  const state = reading.kind === 'not_running' ? 'Off' : null
  const name = s ? myName(s, info.platform) : 'K5 Net'
  const address = s && isKnown(s.this_machine.address) ? s.this_machine.address : null
  const dns = s && isKnown(s.this_machine.name) ? `${s.this_machine.name}.k5net` : null
  const shown = s ? notes(s, info.platform) : []
  useFitWindow(ref, [reading, now, query, searching, ask])
  useFocusOnOpen(ref)
  const open = () => {
    void openMain().catch(() => {})
  }
  // A machine opens Network with it open and in view; the notes open Network, where the
  // hubs are (lib/open.ts).
  const openAt = (a: Ask) => {
    askToOpen(a)
    void openMain().catch(() => {})
  }
  // The question takes the drop-down's whole content, in place: there is no room over it.
  if (ask && s) {
    return (
      <div ref={ref} className="pop" tabIndex={-1} onKeyDown={cancelOnEscape(() => setAsking(false))}>
        <div className="pop-sec ask" role="alertdialog" aria-labelledby="ask-off">
          <AskOff s={s} platform={info.platform} onClose={() => setAsking(false)} titleId="ask-off" />
        </div>
      </div>
    )
  }
  return (
    <div ref={ref} className="pop" tabIndex={-1} onKeyDown={(e) => e.key === 'Escape' && void hidePopover()}>
      <div className="pop-sec pop-head">
        <div className="l1">
          <span className="type-title name">{name}</span>
          {s !== null ? <OnOff s={s} platform={info.platform} size="sm" onAskOff={() => setAsking(true)} /> : state !== null && <span className="onoff">{state}</span>}
        </div>
        {address && (
          <div className="addr type-hint t2">
            <span className="mono">{dns ? `${address} · ${dns}` : address}</span>
            <CopyButton text={address} label="Copy address" />
          </div>
        )}
        {reading.kind === 'waiting' ? (
          <div className="status type-row t2" role="status">
            <Spinner className="status-spin" />
            <div>{said.words}</div>
          </div>
        ) : (
          <StatusLine said={said} />
        )}
      </div>
      {shown.length > 0 && (
        <>
          <div data-menu-separator="" className="pop-sep" />
          <div className="pop-sec">
            <button type="button" className="note-link k2-focus" onClick={() => openAt({ tab: 'network' })}>
              <Notes notes={shown} />
            </button>
          </div>
        </>
      )}
      {showList && s && <div data-menu-separator="" className="pop-sep" />}
      {showList && s && (
        <div className="pop-sec pop-list steady-scroll">
          <div className="list-head">
            <span className="type-section">Machines</span>
            <span className="type-section">{s.peers.length}</span>
            <span className="grow" />
            {s.peers.length > ROWS && (
              <button type="button" className="k2-icon-btn k2-focus" aria-label="Search" onClick={() => setSearching(!searching)}>
                <SearchIcon />
              </button>
            )}
          </div>
          {searching && (
            <input
              className="pop-search type-hint"
              placeholder="Name or address"
              aria-label="Search machines"
              value={query}
              autoFocus
              onChange={(e) => setQuery(e.target.value)}
            />
          )}
          {listed.slice(0, ROWS).map((p) => (
            <MachineRow key={p.peer_id} peer={p} s={s} now={now} onOpen={() => openAt({ machine: p.peer_id })} short />
          ))}
          {listed.length > ROWS && <div className="m-more type-hint">…</div>}
        </div>
      )}
      <div data-menu-separator="" className="pop-sep" />
      <div className="pop-sec pop-menu">
        <button type="button" className="mrow" onClick={open}>
          Open K5 Net<span className="k">{info.platform === 'macos' ? '⌘O' : 'Ctrl+O'}</span>
        </button>
        <button type="button" className="mrow" onClick={() => void quitApp()}>
          {quitLabel(reading)}
          <span className="k">{info.platform === 'macos' ? '⌘Q' : 'Ctrl+Q'}</span>
        </button>
      </div>
    </div>
  )
}
