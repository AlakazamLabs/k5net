// The main window (the design: General is this machine,
// Network is every machine (each opens in its row) and the hubs, Health is the rest; Theme sits in the
// sidebar's foot. Read-only: no admin actions and no approvals.
//
// In K5's shell: two panels side by side on the bare canvas, the sidebar and the page,
// and above them a strip of canvas with the window buttons (the title bar is an overlay:
// tauri.macos.conf.json; app.css .win-body). There is no title band: the strip drags the
// window in every state of the page (Tauri's data-tauri-drag-region: a plain one acts on
// the pressed element alone, "deep" on what is inside it too, but never on a control;
// "false" stops it), and so does the page's title row.
import { useCallback, useEffect, useState, type KeyboardEvent, type ReactNode } from 'react'
import { doctor } from '@/lib/bridge'
import { parseDoctor, type Doctor } from '@/lib/contract'
import { notRunningMain, statusWords, tabFlag, type Tab } from '@/lib/words'
import { OPEN_KEY, readAsk } from '@/lib/open'
import { set, useStore } from '@/lib/store'
import { DEMO } from '@/lib/fixtures'
import { Spinner } from '@/components/ui'
import { HealthIcon, K5Mark, MacIcon, NetworkIcon, ThemeIcon } from '@/components/icons'
import { StatusLine, wordTone } from './parts'
import { CopyBtn } from './pages'
import { General } from './General'
import { Health } from './Health'
import { Network } from './Network'
import { Theme } from './Theme'

type Page = Tab | 'theme'
const TABS: [Tab, string, ReactNode][] = [
  ['general', 'General', <MacIcon key="g" />],
  ['network', 'Network', <NetworkIcon key="n" />],
  ['health', 'Health', <HealthIcon key="h" />],
]

/** How often the daemon is asked for doctor again while the window is on screen. */
const DOCTOR_EVERY_MS = 30_000

/** Doctor's document, kept current while the window shows (a demo has none): Health lists
 *  its checks, and the sidebar and General say when one needs a look. */
function useDoctor(demo: boolean, running: boolean): Doctor | null {
  const { doctor: d } = useStore()
  useEffect(() => {
    if (demo || !running) return
    let open = true
    const ask = async () => {
      let got: Doctor | null = null
      try {
        got = parseDoctor(JSON.parse(await doctor()))
      } catch {
        got = null
      }
      if (open) set({ doctor: got })
    }
    void ask()
    const t = window.setInterval(() => document.visibilityState === 'visible' && void ask(), DOCTOR_EVERY_MS)
    return () => {
      open = false
      window.clearInterval(t)
    }
  }, [demo, running])
  return demo ? null : d
}

/** The tab the app was left on, so it opens there (not a demo's). */
const TAB_KEY = 'k5net.tab'
const savedTab = (): Tab => {
  const t = localStorage.getItem(TAB_KEY)
  return TABS.some(([id]) => id === t) ? (t as Tab) : 'general'
}

/** Up and Down move through the sidebar's items; Return or Space opens one. */
function arrows(e: KeyboardEvent<HTMLElement>): void {
  const by = e.key === 'ArrowDown' ? 1 : e.key === 'ArrowUp' ? -1 : 0
  if (by === 0) return
  const items = Array.from(e.currentTarget.querySelectorAll<HTMLElement>('.nav'))
  const at = items.indexOf(document.activeElement as HTMLElement)
  if (at < 0) return
  e.preventDefault()
  items[(at + by + items.length) % items.length].focus()
}

export function Main() {
  const { reading, info, now } = useStore()
  const real = info.demo === null
  const demo = info.demo !== null ? DEMO[info.demo] : undefined
  const [page, setPage] = useState<Page>(() => (real ? savedTab() : 'general'))
  const [open, setOpen] = useState<ReadonlySet<string>>(new Set())
  const [show, setShow] = useState<{ id: string } | null>(null)
  const s = reading.kind === 'status' ? reading.status : null
  const d = useDoctor(!real, s !== null)
  const go = useCallback(
    (to: Page) => {
      setPage(to)
      setShow(null)
      if (real && to !== 'theme') localStorage.setItem(TAB_KEY, to)
    },
    [real],
  )
  /** Network, with that machine open and in view. */
  const openMachine = useCallback(
    (id: string) => {
      go('network')
      setOpen((o) => new Set(o).add(id))
      setShow({ id })
    },
    [go],
  )
  const toggle = (id: string) =>
    setOpen((o) => {
      const n = new Set(o)
      if (!n.delete(id)) n.add(id)
      return n
    })
  useEffect(() => {
    if (demo?.page) setPage(demo.page)
    if (demo?.detail && reading.kind === 'status') {
      const p = reading.status.peers.find((x) => x.name === demo.detail)
      if (p) openMachine(p.peer_id)
    }
  }, [demo, reading, openMachine])
  // What the drop-down asks for (lib/open.ts).
  useEffect(() => {
    const heard = (e: StorageEvent) => {
      const a = e.key === OPEN_KEY ? readAsk(e.newValue) : null
      if (a === null) return
      if ('machine' in a) openMachine(a.machine)
      else go(a.tab)
    }
    window.addEventListener('storage', heard)
    return () => window.removeEventListener('storage', heard)
  }, [go, openMachine])
  return (
    <div className="win">
      <div className="win-drag" data-tauri-drag-region="" />
      {/* The app's name, over the strip; a press goes through it to the strip. */}
      <div className="win-title" role="img" aria-label="K5 Net">
        <K5Mark />
        <span className="slash">/</span>
        <NetworkIcon className="net-mark" />
      </div>
      <div className="win-body">
        <nav className="side" data-material="tile" aria-label="K5 Net" onKeyDown={arrows}>
          {TABS.map(([id, label, icon]) => {
            const flag = tabFlag(id, reading, d, now)
            return (
              <button key={id} type="button" className="nav k2-focus" aria-current={page === id ? 'page' : undefined} onClick={() => go(id)}>
                {icon}
                <span className="grow">{label}</span>
                {flag && <span className={`flag ${flag.tone === 'dim' ? 't3' : wordTone(flag.tone)}`}>{flag.words}</span>}
              </button>
            )
          })}
          <div className="grow" />
          <button type="button" className="nav k2-focus" aria-current={page === 'theme' ? 'page' : undefined} onClick={() => go('theme')}>
            <ThemeIcon />
            <span className="grow">Theme</span>
          </button>
        </nav>
        <main key={page} className="main steady-scroll" data-material="tile">
          {page === 'theme' ? (
            // The app's own look: there whatever the daemon says.
            <Theme platform={info.platform} />
          ) : reading.kind === 'waiting' ? (
            <Waiting />
          ) : reading.kind === 'not_running' ? (
            <NotRunning />
          ) : !s ? (
            <div className="empty">
              <StatusLine said={statusWords(reading, info.platform, now)} />
            </div>
          ) : page === 'general' ? (
            <General s={s} d={d} now={now} onGo={go} onMachine={openMachine} />
          ) : page === 'health' ? (
            <Health s={s} d={d} now={now} />
          ) : (
            <Network s={s} now={now} open={open} show={show} onToggle={toggle} onGeneral={() => go('general')} />
          )}
        </main>
      </div>
    </div>
  )
}

/** The page before the shell's first answer (glass-theme.md §6.5): a spinner and what it
 *  waits for; never the error. */
function Waiting() {
  const { reading, info, now } = useStore()
  return (
    <div className="centred" role="status">
      <Spinner className="centred-spin" />
      <p>{statusWords(reading, info.platform, now).words}</p>
    </div>
  )
}

/** The page while the daemon isn't running: how to start it. It changes by itself once it
 *  runs: the shell tries the socket again every 2 s (src-tauri/src/daemon.rs, RETRY). */
function NotRunning() {
  const { info } = useStore()
  const m = notRunningMain(info.platform)
  return (
    <div className="centred" role="status">
      <h1>{m.words.replace(/\.$/, '')}</h1>
      <p>{m.hint}</p>
      <div className="cmd">
        <code className="mono">{m.command}</code>
      </div>
      <CopyBtn variant="accent" icon text={m.command} words="Copy the command" />
      <p className="after">This page changes by itself once it’s running.</p>
    </div>
  )
}
