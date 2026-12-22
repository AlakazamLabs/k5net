// Network: the hubs, then every machine, this one first (the design,
// §4.3). Each machine opens in its own row: there is no machine page and no sheet. Several
// can be open, and they stay open while the app runs (Main.tsx holds which).
import { useEffect, useLayoutEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { doctor } from '@/lib/bridge'
import { isKnown, type Peer, type Status } from '@/lib/contract'
import {
  agoSeconds,
  checkAnswer,
  checkedJustNow,
  hubLine,
  hubName,
  hubsCallout,
  isConnected,
  lastContactAt,
  machineName,
  matches,
  myName,
  networkLine,
  openedWords,
  ordered,
  pathLine,
  roleWord,
  rowWords,
  statusWords,
  thisComputer,
  trafficLine,
  upFor,
  type Answer,
  type Shape,
  type Tone,
} from '@/lib/words'
import { reveal } from '@/lib/reveal'
import { useStore } from '@/lib/store'
import { turnTo, useSwitching } from '@/lib/switch'
import { SearchField, Spinner } from '@/components/ui'
import { ChevIcon, Dot } from '@/components/icons'
import { wordTone } from './parts'
import { Btn, Callout, Card, CopyIt, Group, PageHead, Say } from './pages'

export interface NetworkProps {
  s: Status
  now: Date
  /** The machines open now, by peer_id. */
  open: ReadonlySet<string>
  /** One to bring into view (General's callout, the drop-down); a new object each time. */
  show: { id: string } | null
  onToggle: (id: string) => void
  onGeneral: () => void
}

export function Network({ s, now, open, show, onToggle, onGeneral }: NetworkProps) {
  const { info, reading } = useStore()
  const { asked } = useSwitching()
  const [query, setQuery] = useState('')
  const [held, setHeld] = useState<string[] | null>(null)
  const list = useRef<HTMLDivElement>(null)
  useEffect(() => {
    const it = show && list.current?.querySelector<HTMLElement>(`[data-machine="${show.id}"]`)
    if (it) reveal(it, true)
  }, [show])
  const rows = useMemo(() => {
    const found = ordered(s, now).filter((p) => matches(p, query))
    if (held === null) return found
    // The order holds still while the pointer or the keyboard is in the list, so a row
    // never moves under a click; a machine new since then goes last.
    const at = (p: Peer) => (held.includes(p.peer_id) ? held.indexOf(p.peer_id) : held.length)
    return [...found].sort((a, b) => at(a) - at(b))
  }, [s, now, query, held])
  const hold = () => held === null && setHeld(rows.map((p) => p.peer_id))
  const me = statusWords(reading, info.platform, now)
  const here = thisComputer(info.platform).replace(/^t/, 'T')
  const mine = query.trim() === '' || myName(s, info.platform).toLowerCase().includes(query.trim().toLowerCase())
  const call = hubsCallout(s)
  const hubs = isKnown(s.hubs) ? s.hubs : []
  const mineWords = !s.this_machine.on ? `${here}, off` : me.shape === 'ok' ? here : `${here}. ${me.words}`
  return (
    <div className="col">
      <PageHead title="Network" state={{ words: networkLine(s, info.platform, now), tone: 'default' }}>
        {!s.this_machine.on && s.this_machine.can_switch && (
          <Btn variant="accent" disabled={asked !== null} onClick={() => void turnTo('on')}>
            {asked === 'on' ? 'Turning on…' : 'Turn on'}
          </Btn>
        )}
      </PageHead>
      {call && <Callout head={call.head} text={call.text} plain={call.plain} />}
      {hubs.length > 0 && (
        <Group
          className="hubs"
          label={hubs.length === 1 ? 'Hub' : 'Hubs'}
          note={
            hubs.length === 1
              ? 'The hub helps machines find each other, and carries traffic when there’s no direct path.'
              : 'Hubs help machines find each other, and carry traffic when there’s no direct path.'
          }
        >
          {hubs.map((h) => {
            const l = s.this_machine.on ? hubLine(h) : UNKNOWN
            return (
              <div key={h.peer_id} className="row m">
                <Dot shape={l.shape} />
                <span className="l trunc">{hubName(h, s.hubs)}</span>
                <span />
                <Said words={l.words} tone={l.tone} />
                <span className="ms num">{l.ms}</span>
                <span />
              </div>
            )
          })}
        </Group>
      )}
      <section className="sec" aria-label="Machines" onPointerEnter={hold} onPointerLeave={() => setHeld(null)} onFocus={hold} onBlur={() => setHeld(null)}>
        <div className="sec-head">
          <span className="type-heading">Machines</span>
        </div>
        {s.peers.length > 8 && <SearchField aria-label="Search machines" placeholder="Name or address" value={query} onChange={(e) => setQuery(e.target.value)} className="search" />}
        <div ref={list}>
          <Card>
            {mine && (
              // The document gives this machine no role, so its kind stays blank.
              <Entry
                id={s.this_machine.peer_id}
                open={open.has(s.this_machine.peer_id)}
                onToggle={onToggle}
                row={{ shape: me.shape, name: myName(s, info.platform), dns: isKnown(s.this_machine.name) ? `${s.this_machine.name}.k5net` : null, kind: '', words: mineWords, tone: me.tone, ms: '' }}
              >
                <Mine s={s} onGeneral={onGeneral} />
              </Entry>
            )}
            {rows.map((p) => {
              const r = s.this_machine.on ? rowWords(p, s, now) : UNKNOWN
              return (
                <Entry
                  key={p.peer_id}
                  id={p.peer_id}
                  open={open.has(p.peer_id)}
                  onToggle={onToggle}
                  row={{ shape: r.shape, name: machineName(p), dns: isKnown(p.name) ? `${p.name}.k5net` : null, kind: roleWord(p.role), words: r.words, tone: r.tone, ms: r.ms }}
                >
                  <Details peer={p} s={s} now={now} />
                </Entry>
              )
            })}
          </Card>
        </div>
      </section>
    </div>
  )
}

/** What a row says while K5 Net is off here: a dash, read aloud as "Not known", and the
 *  grey ring, whatever the document still holds. */
const NOT_KNOWN = '–'
const UNKNOWN: { shape: Shape; words: string; tone: Tone; ms: string } = { shape: 'absent', words: NOT_KNOWN, tone: 'dim', ms: '' }
function Said({ words, tone }: { words: string; tone: Tone }) {
  return (
    <span className={`v ${wordTone(tone)}`} role={words === NOT_KNOWN ? 'img' : undefined} aria-label={words === NOT_KNOWN ? 'Not known' : undefined}>
      {words}
    </span>
  )
}

/** A machine's row and, open under it, what it holds. */
function Entry({ id, open, onToggle, row, children }: {
  id: string
  open: boolean
  onToggle: (id: string) => void
  row: { shape: Shape; name: string; dns: string | null; kind: string; words: string; tone: Tone; ms: string }
  children: ReactNode
}) {
  // Just opened: all of it in view. One that was open already (another tab and back) isn't.
  const it = useRef<HTMLDivElement>(null)
  const was = useRef(open)
  useLayoutEffect(() => {
    if (open && !was.current && it.current) reveal(it.current)
    was.current = open
  }, [open])
  return (
    <div ref={it} className="mach" data-machine={id} data-open={open ? '' : undefined}>
      <div className="line">
        <button type="button" className="row m k2-focus" aria-expanded={open} aria-controls={open ? `m-${id}` : undefined} onClick={() => onToggle(id)}>
          <Dot shape={row.shape} />
          <span className="l trunc">{row.name}</span>
          <span className="kind trunc">{row.kind}</span>
          <Said words={row.words} tone={row.tone} />
          <span className="ms num">{row.ms}</span>
          <span className="chev">
            <ChevIcon />
          </span>
        </button>
        {row.dns !== null && (
          // The copy icon is the row button's sibling, laid over it on the same grid, right
          // after the name (an unseen copy of it holds the place): a button can't hold one.
          <div className="row m over">
            <span />
            <span className="l">
              <b className="trunc" aria-hidden="true">
                {row.name}
              </b>
              <CopyIt text={row.dns} />
            </span>
          </div>
        )}
      </div>
      {open && (
        <div id={`m-${id}`} role="region" aria-label={row.name} className="panel">
          {children}
        </div>
      )}
    </div>
  )
}

/** One fact in an opened row: its name, its value, and the copy icon for what can be copied. */
function Fact({ label, value, mono, copied }: { label: string; value: string; mono?: boolean; copied?: string }) {
  return (
    <>
      <span className="pl">{label}</span>
      <span className="pv2">
        <span className={mono ? 'mono' : undefined}>{value}</span>
        {copied !== undefined && <CopyIt text={copied} label={`Copy ${value}`} />}
      </span>
    </>
  )
}

/** This machine's: its name and addresses, how long it has been on, and the way to General. */
function Mine({ s, onGeneral }: { s: Status; onGeneral: () => void }) {
  const t = s.this_machine
  return (
    <>
      <div className="pf">
        {isKnown(t.name) && <Fact label="Name" value={`${t.name}.k5net`} mono copied={`${t.name}.k5net`} />}
        {isKnown(t.address) && <Fact label="IPv4" value={t.address} mono copied={t.address} />}
        {isKnown(t.address6) && <Fact label="IPv6" value={t.address6} mono copied={t.address6} />}
        {t.on && isKnown(t.up_seconds) && <Fact label="On for" value={upFor(t.up_seconds)} />}
      </div>
      <div className="pb">
        <Btn onClick={onGeneral}>Open General</Btn>
      </div>
    </>
  )
}

/** Another machine's (§4.3), in its order. */
function Details({ peer, s, now }: { peer: Peer; s: Status; now: Date }) {
  const { info } = useStore()
  const [answer, setAnswer] = useState<(Answer & { took: number }) | 'running' | null>(null)
  const alive = useRef(true)
  useEffect(() => {
    alive.current = true
    return () => void (alive.current = false)
  }, [])
  const check = async () => {
    setAnswer('running')
    const began = Date.now()
    // The app's socket offers no ping: the daemon is asked (so it is there), and its own
    // view of the machine is the answer.
    if (info.demo === null) await doctor().catch(() => '')
    if (alive.current) setAnswer({ ...checkAnswer(peer, s, info.platform, now), took: Math.round((Date.now() - began) / 1000) })
  }
  const on = s.this_machine.on
  const done = on && answer !== null && answer !== 'running' ? answer : null
  const first = openedWords(peer, s, info.platform, now)
  const path = pathLine(peer, s)
  const traffic = trafficLine(peer)
  return (
    <>
      {done?.shape === 'warn' ? (
        // The row has the amber mark already.
        <div className="say plain" role="status">
          <div className="hd">{done.headline}</div>
          <div className="bd wrap">
            <Say text={`${checkedJustNow(done.took)} ${done.next}`} />
          </div>
        </div>
      ) : done ? (
        <div className="say" role="status">
          <Dot shape={done.shape} />
          <div>
            <div className="hd">{done.headline}</div>
            <div className="bd wrap">
              <Say text={done.next} />
            </div>
          </div>
        </div>
      ) : (
        first && (
          <div className="say plain">
            {first.head && <div className="hd">{first.head}</div>}
            <div className="bd wrap">
              <Say text={first.text} />
            </div>
          </div>
        )
      )}
      <div className="pf">
        {isKnown(peer.name) && <Fact label="Name" value={`${peer.name}.k5net`} mono copied={`${peer.name}.k5net`} />}
        {on && isKnown(peer.name) && <Fact label="SSH" value={`ssh ${peer.name}.k5net`} mono copied={`ssh ${peer.name}.k5net`} />}
        {isKnown(peer.address) && <Fact label={peer.address6 === undefined ? 'Address' : 'IPv4'} value={peer.address} mono copied={peer.address} />}
        {peer.address6 !== undefined && <Fact label="IPv6" value={peer.address6} mono copied={peer.address6} />}
        {!on ? null : isConnected(peer) ? (
          <>
            <Fact label="Path" value={path.hint ? `${path.words}. ${path.hint}` : path.words} />
            {isKnown(peer.rtt_ms) && <Fact label="Reply time" value={`${peer.rtt_ms} ms`} />}
            {traffic && <Fact label="Traffic" value={traffic} />}
            {isKnown(peer.last_seen_s) && <Fact label="Last contact" value={agoSeconds(peer.last_seen_s, now)} />}
          </>
        ) : (
          <Fact label="Last contact" value={lastContactAt(peer, now)} />
        )}
        <Fact label="Machine ID" value={`${peer.peer_id.slice(0, 16)}…`} mono copied={peer.peer_id} />
      </div>
      {on && (
        <div className="pb">
          <Btn onClick={() => void check()} disabled={answer === 'running'}>
            {answer === 'running' && <Spinner className="btn-spin" />}
            {answer === 'running' ? 'Checking…' : done ? 'Check again' : 'Check the connection'}
          </Btn>
        </div>
      )}
    </>
  )
}
