// Every word the app shows about the network, in one place, from the daemon's status
// document (contract.ts). The words are design.md's (the design, round 1: §1, §2, §3,
// §5, §6), and they say only what the document says: where it says "unknown", the app
// says less, never a guess.
//
// Two rules the brief names, each with its own function and test:
// - "Adding machines waits until it's back" shows only when the roster says the signer
//   runs on the hub that is down (`hubDownNote`). Version 1 of the document never knows
//   where the signer runs, so the sentence never shows yet.
// - "should be back within" is said only for the times design.md §2.2 lists as measured
//   (`backWithin`).

import { isKnown, type Doctor, type DoctorCheck, type Hub, type Known, type Peer, type Reading, type Role, type Status } from './contract'

export type Shape = 'ok' | 'absent' | 'warn' | 'cut' | 'connecting'
export type Tone = 'default' | 'warn' | 'error' | 'dim'
export type Glyph = 'on' | 'note' | 'off'

/** The platform's word for this computer. */
export type Platform = 'macos' | 'linux'
export const thisComputer = (p: Platform): string => (p === 'macos' ? 'this Mac' : 'this computer')

// ── Names ──────────────────────────────────────────────────────────────────

/** A machine's name, or, while the roster's names don't reach the app (version 1 of
 *  the document), its id's first eight digits. */
export function machineName(m: { name: Known<string>; peer_id: string }): string {
  return isKnown(m.name) ? m.name : `machine ${m.peer_id.slice(0, 8)}`
}

/** A machine's name in the popover's narrow column: its name, or while names are unknown
 *  just the eight hex digits (build-1 review, item 17: "machine …" was cut to the column). */
export function shortName(m: { name: Known<string>; peer_id: string }): string {
  return isKnown(m.name) ? m.name : m.peer_id.slice(0, 8)
}

/** A hub's name: a hub has none in the roster (control §3.4), so "Hub", or "Hub 1",
 *  "Hub 2" in the order of their ids when there are more. A name the daemon sends wins. */
export function hubName(h: Pick<Hub, 'name' | 'peer_id'>, hubs: Known<readonly Pick<Hub, 'peer_id'>[]>): string {
  if (isKnown(h.name)) return h.name
  if (!isKnown(hubs) || hubs.length < 2) return 'Hub'
  const ids = hubs.map((x) => x.peer_id).sort()
  return `Hub ${ids.indexOf(h.peer_id) + 1}`
}

/** The same inside a sentence: "the hub" when it is the only one. */
export function theHub(h: Hub, hubs: Known<readonly Hub[]>): string {
  const n = hubName(h, hubs)
  return n === 'Hub' ? 'the hub' : n
}

/** This machine's name, or "This Mac" / "This computer". */
export function myName(s: Status, p: Platform): string {
  if (isKnown(s.this_machine.name)) return s.this_machine.name
  return p === 'macos' ? 'This Mac' : 'This computer'
}

/** design.md §4.1's role words; the roster's admin and signer roles keep their names. */
export function roleWord(r: Role): string {
  switch (r) {
    case 'server':
      return 'Server'
    case 'mini':
      return 'Mac mini'
    case 'laptop':
      return 'Laptop'
    case 'admin':
      return 'Admin'
    case 'signer':
      return 'Signer'
    default:
      return ''
  }
}

/** Always-on roles are expected to answer; roaming ones come and go (design.md §0.2). */
export function alwaysOn(r: Role): boolean | undefined {
  if (r === 'server' || r === 'mini' || r === 'signer') return true
  if (r === 'laptop' || r === 'admin') return false
  return undefined
}

// ── Commands ───────────────────────────────────────────────────────────────
// `k5net up` and `down` bring the tunnel up and down in a daemon that runs; they can't
// start one that doesn't. Starting it (and starting it again) is the system's.

/** The command that starts, or restarts, the daemon on a system. */
export const RESTART: Record<Platform, string> = {
  macos: 'sudo launchctl kickstart -k system/dev.k5net.daemon',
  linux: 'sudo systemctl restart k5net',
}

/** How to restart it on another machine: both systems' commands, each on a line of its own
 *  under its name, as the document doesn't say which one a machine runs. */
const restartThere = (peer: Peer): string =>
  `In Terminal on ${machineName(peer)}, run:\nOn a Mac\n\`${RESTART.macos}\`\nOn Linux\n\`${RESTART.linux}\``

// ── Times ──────────────────────────────────────────────────────────────────

const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']

/** Whether this machine's clock is a 12-hour one (its language and region say). */
const hour12 = (): boolean => new Intl.DateTimeFormat(undefined, { hour: 'numeric' }).resolvedOptions().hour12 === true

/** "9:07 AM", or "9:07" and "21:07" on a 24-hour clock. */
export function clock(d: Date, twelve = hour12()): string {
  const m = String(d.getMinutes()).padStart(2, '0')
  if (!twelve) return `${d.getHours()}:${m}`
  return `${d.getHours() % 12 || 12}:${m} ${d.getHours() < 12 ? 'AM' : 'PM'}`
}

/** "Nov 20". */
export const day = (d: Date): string => `${MONTHS[d.getMonth()]} ${d.getDate()}`

const sameDay = (a: Date, b: Date): boolean =>
  a.getFullYear() === b.getFullYear() && a.getMonth() === b.getMonth() && a.getDate() === b.getDate()

/** "2h ago", "yesterday", "Nov 20" (design.md §3.1), for `secondsAgo` before `now`. */
export function ago(secondsAgo: number, now: Date): string {
  if (secondsAgo < 60) return 'just now'
  if (secondsAgo < 3600) return `${Math.floor(secondsAgo / 60)} min ago`
  const then = new Date(now.getTime() - secondsAgo * 1000)
  if (secondsAgo < 86400 && sameDay(then, now)) return `${Math.floor(secondsAgo / 3600)}h ago`
  const yesterday = new Date(now.getTime() - 86400 * 1000)
  if (sameDay(then, yesterday)) return 'yesterday'
  return day(then)
}

/** "12 s ago" under a minute, then as `ago` (design.md §3.2: "Last handshake 12 s ago"). */
export function agoSeconds(secondsAgo: number, now: Date): string {
  if (secondsAgo < 60) return `${Math.max(0, Math.floor(secondsAgo))} s ago`
  return ago(secondsAgo, now)
}

export const at = (secondsAgo: number, now: Date): Date => new Date(now.getTime() - secondsAgo * 1000)

/** "1.2 GB", "340 MB". */
export function bytes(n: number): string {
  if (n < 1000) return `${n} B`
  const units = ['kB', 'MB', 'GB', 'TB']
  let v = n
  let u = -1
  while (v >= 1000 && u < units.length - 1) {
    v /= 1000
    u += 1
  }
  return `${v < 10 ? v.toFixed(1) : Math.round(v)} ${units[u]}`
}

// ── The measured times (design.md §2.2) ────────────────────────────────────

/** What can be "back within" a time, and the time, as K5net measured it. */
export type Recovery = 'failover' | 'suspension' | 'machine_restart' | 'hub_down' | 'hub_restart' | 'wake'

const MEASURED: Partial<Record<Recovery, string>> = {
  failover: 'about a second',
  suspension: 'seconds',
  machine_restart: '30 seconds',
  hub_down: 'about a second',
  hub_restart: '25 seconds',
}

/** The words "should be back within …" for a recovery, or null when its time was not
 *  measured (a laptop or phone waking): then the app says "Reconnecting…" and no time. */
export function backWithin(r: Recovery): string | null {
  const t = MEASURED[r]
  return t === undefined ? null : `should be back within ${t}`
}

/** design.md §2.2's hub_restarting note. No version 1 document says a hub restarted
 *  (the daemon can't tell a restart from a hub going down), so nothing calls this with
 *  live data yet; it is here so its words follow the rule above. */
export function hubRestartedNote(hub: string, other: string): string {
  return `${hub} restarted. Its connections ${backWithin('hub_restart')}; ${other} carries them meanwhile.`
}

// ── Notes (design.md §2.2) ─────────────────────────────────────────────────

export interface Note {
  text: string
  tone: 'default' | 'warn'
}

/** One hub down while another answers. "Adding machines waits until it’s back." is
 *  added only when the document says the signer runs on that hub. */
export function hubDownNote(down: Hub, up: Hub, signerOnHub: Known<string | null>, hubs: readonly Hub[] = [down, up]): Note {
  const waits = isKnown(signerOnHub) && signerOnHub === down.peer_id
  return {
    text: `${hubName(down, hubs)} isn’t answering, so ${hubName(up, hubs)} took over.${waits ? ' Adding machines waits until it’s back.' : ''}`,
    tone: 'default',
  }
}

/** The notes under the status, the most useful first, at most two. */
export function notes(s: Status, p: Platform): Note[] {
  const out: Note[] = []
  const t = s.this_machine
  if (!t.on || t.cut_off === true) return out
  if (isKnown(s.hubs) && s.hubs.length > 0) {
    const up = s.hubs.filter((h) => h.state === 'answering')
    const down = s.hubs.filter((h) => h.state === 'not_answering')
    if (up.length > 0 && down.length > 0) {
      out.push(hubDownNote(down[0], up[0], s.network.signer_on_hub, s.hubs))
    } else if (up.length === 0 && down.length === s.hubs.length && reaches(s)) {
      // Only while some machine still answers directly: with nothing answering, the
      // status line already says it can't reach the network (design.md, Build 1
      // decisions: never the both-hubs-down note while the status says it).
      out.push({
        text:
          (s.hubs.length === 1 ? 'The hub isn’t answering.' : 'Neither hub is answering.') +
          ' Direct connections keep working for now (laptops for up to 15 minutes, servers for up to a day).',
        tone: 'warn',
      })
    }
  }
  if (s.network.frozen === true) {
    out.push({
      text: 'Changes are paused: the network’s list of machines disagrees with itself. Everything else keeps working. The admin needs to fix it.',
      tone: 'default',
    })
  }
  if (s.network.clock_suspect === true) {
    const c = p === 'macos' ? 'This Mac’s clock' : 'This computer’s clock'
    out.push({
      text: `${c} looks wrong, so K5 Net is being careful with it. ${p === 'macos' ? 'Check Date & Time in Settings.' : 'Check the date and time settings.'}`,
      tone: 'default',
    })
  }
  return out.slice(0, 2)
}

// ── This machine's status (design.md §2.1) ─────────────────────────────────

export interface Said {
  words: string
  sub?: string
  shape: Shape
  tone: Tone
}

export const reaches = (s: Status): boolean =>
  (isKnown(s.hubs) && s.hubs.some((h) => h.state === 'answering')) ||
  s.peers.some((p) => p.state === 'connected')

/** Whether the daemon can tell why this machine can't reach the network: other apps'
 *  internet works (so the hubs may be down), or this machine is offline. Version 1 of
 *  the status document carries neither, so the app says `unknown` today. */
export type Why = 'unknown' | 'internet_works' | 'offline'

/** design.md, Build 1 decisions: "Can’t reach the network." and the second sentence
 *  only when the daemon can tell which. */
export function cantReachWords(why: Why, p: Platform): string {
  const first = 'Can’t reach the network.'
  if (why === 'internet_works') return `${first} Other apps’ internet seems to work, so the hubs may be down.`
  if (why === 'offline') return `${first} ${p === 'macos' ? 'This Mac' : 'This computer'} seems to be offline.`
  return first
}

/** This machine is on and can't reach the network: no hub and no peer answers, and it
 *  has been trying for two minutes or more (the "can't reach" status, §2.1). */
export function cantReachHere(s: Status): boolean {
  const t = s.this_machine
  if (!t.on || t.cut_off === true || t.removed === true || s.daemon.control_plane === 'stopped') return false
  if (reaches(s)) return false
  return (isKnown(t.up_seconds) ? t.up_seconds : 0) >= 120
}

/** The status words for what the app holds (a document, or why there is none). */
export function statusWords(r: Reading, p: Platform, now: Date): Said {
  if (r.kind === 'waiting') {
    // Before the shell's first answer: Loading, never the error (glass-theme.md §6.5).
    return { words: `Checking K5 Net on ${thisComputer(p)}…`, shape: 'connecting', tone: 'dim' }
  }
  if (r.kind === 'not_running') {
    return { words: `K5 Net isn’t running on ${thisComputer(p)}.`, shape: 'cut', tone: 'error' }
  }
  if (r.kind === 'refused') {
    return {
      words: 'K5 Net shows its state only to the person signed in at this screen.',
      shape: 'absent',
      tone: 'dim',
    }
  }
  if (r.kind === 'newer') {
    return {
      words: 'This app is older than the K5 Net daemon on this machine.',
      sub: 'Update the app to see the network.',
      shape: 'warn',
      tone: 'warn',
    }
  }
  if (r.kind === 'error') {
    return { words: 'The app can’t read K5 Net’s answer.', sub: r.detail, shape: 'warn', tone: 'warn' }
  }
  const s = r.status
  const name = myName(s, p)
  const t = s.this_machine
  if (t.cut_off === true) {
    return {
      words: `${name} has been cut off from the network.`,
      sub: 'If that’s a mistake, ask whoever manages the network.',
      shape: 'cut',
      tone: 'error',
    }
  }
  if (t.removed === true) {
    return {
      words: `${name} is no longer on the network.`,
      sub: 'To come back, it needs a new join line.',
      shape: 'cut',
      tone: 'error',
    }
  }
  if (s.daemon.control_plane === 'stopped') {
    return {
      words: `K5 Net stopped on ${name} to keep the network safe.`,
      sub: s.daemon.stopped_alarm ?? undefined,
      shape: 'cut',
      tone: 'error',
    }
  }
  if (!t.on) return { words: 'Off. Turn it on to reach the network.', shape: 'absent', tone: 'dim' }
  if (reaches(s)) {
    const restricted = isKnown(s.hubs) && s.hubs.some((h) => h.state === 'answering' && h.session === 'restricted')
    if (restricted) return { words: 'On the network, catching up…', shape: 'ok', tone: 'default' }
    const connected = s.peers.filter((x) => x.state === 'connected')
    const relayed = connected.filter((x) => x.path.kind === 'relayed')
    if (connected.length > 0 && relayed.length === connected.length) {
      const via = relayed[0].path.via_hub
      const hub = isKnown(s.hubs) && via !== null ? s.hubs.find((h) => h.peer_id === via) : undefined
      if (hub && relayed.every((x) => x.path.via_hub === via)) {
        return { words: `On the network, through ${theHub(hub, s.hubs)}`, shape: 'ok', tone: 'default' }
      }
    }
    return { words: 'On the network', shape: 'ok', tone: 'default' }
  }
  // On, and nothing answers yet: reconnecting for two minutes, then "can't reach".
  const up = isKnown(t.up_seconds) ? t.up_seconds : 0
  if (up < 120) {
    if (up >= 30) {
      return { words: `Reconnecting since ${clock(at(up, now))}…`, shape: 'connecting', tone: 'default' }
    }
    return { words: 'Reconnecting…', shape: 'connecting', tone: 'default' }
  }
  return { words: cantReachWords('unknown', p), shape: 'warn', tone: 'warn' }
}

/** The main window's sidebar status: the status words, short where the main area says
 *  the rest (design.md, Build 1 decisions: "Not running"). */
export function sideStatus(r: Reading, p: Platform, now: Date): Said {
  if (r.kind === 'waiting') return { words: 'Checking…', shape: 'connecting', tone: 'dim' }
  if (r.kind === 'not_running') return { words: 'Not running', shape: 'cut', tone: 'error' }
  return statusWords(r, p, now)
}

/** The main window while the daemon isn't running: one centred message and its hint
 *  (design.md, Build 1 decisions). A command is set in backticks (`Words` sets it in
 *  mono). [Start it] comes once the app can start the daemon. */
export function notRunningMain(p: Platform): { words: string; hint: string; command: string } {
  return {
    words: `K5 Net isn’t running on ${thisComputer(p)}.`,
    hint: `It starts by itself when the ${p === 'macos' ? 'Mac' : 'computer'} starts. To start it now, run this in Terminal on ${thisComputer(p)}:`,
    command: RESTART[p],
  }
}

/** The menu-bar glyph and its tooltip (design.md §1); null while the app waits for the
 *  shell's first answer: the icon keeps what it shows (§6.5: no error on first open). */
export function glyph(r: Reading, p: Platform, now: Date): { glyph: Glyph; tooltip: string } | null {
  if (r.kind === 'waiting') return null
  if (r.kind !== 'status') return { glyph: 'off', tooltip: 'K5 Net: off' }
  const said = statusWords(r, p, now)
  const s = r.status
  if (!s.this_machine.on || said.tone === 'error' || said.shape === 'warn') {
    return { glyph: 'off', tooltip: 'K5 Net: off' }
  }
  const n = notes(s, p).length
  if (n > 0) return { glyph: 'note', tooltip: `K5 Net: on, ${n} note${n === 1 ? '' : 's'}` }
  const name = s.this_machine.name
  return { glyph: 'on', tooltip: isKnown(name) ? `K5 Net: on as ${name}` : 'K5 Net: on' }
}

/** The Quit row's label (the drop-down's, and the app menu's: src-tauri/src/menu.rs
 *  holds the same three): it says what quitting leaves behind (glass-theme.md §6.5). */
export const QUIT_ON = 'Quit (the network stays on)'
export const QUIT_OFF = 'Quit (the network stays off)'
export const QUIT_PLAIN = 'Quit K5 Net'

export function quitLabel(r: Reading): string {
  if (r.kind !== 'status') return QUIT_PLAIN
  return r.status.this_machine.on ? QUIT_ON : QUIT_OFF
}

// ── A machine's row (design.md §3.1) ───────────────────────────────────────

export interface Row {
  shape: Shape
  words: string
  ms: string
  tone: Tone
  /** Rows needing a look sort first. */
  look: boolean
}

function pathWords(peer: Peer, s: Status): string {
  switch (peer.path.kind) {
    case 'direct_lan':
      return 'Direct, same network'
    case 'direct_public':
    case 'direct_punched':
      return 'Direct'
    case 'relayed': {
      const via = peer.path.via_hub
      const hub = isKnown(s.hubs) && via !== null ? s.hubs.find((h) => h.peer_id === via) : undefined
      return hub ? `Through ${theHub(hub, s.hubs)}` : 'Through a hub'
    }
    default:
      return 'Connected'
  }
}

/** Whether the daemon is one from before `idle`: it doesn't send this machine's own name
 *  (the names came from the hosts file, or not at all), which one that knows `idle` always
 *  does with a roster (both came in the same change). Its `cant_reach` says only that an always-on machine has no session, which
 *  is how a quiet, healthy one looks. The app then never calls it a problem. */
export function olderDaemon(s: Status): boolean {
  if (s.peers.some((p) => p.state === 'idle')) return false
  return s.names_from === 'hosts' || (!isKnown(s.this_machine.name) && s.daemon.control_plane === 'running')
}

/** Whether data can go to it now. */
export const isConnected = (p: Peer): boolean => p.state === 'connected' || p.state === 'lease_running_out'

/** The row's words, shape and round trip for a peer. */
export function rowWords(peer: Peer, s: Status, now: Date): Row {
  const ms = isKnown(peer.rtt_ms) ? `${peer.rtt_ms} ms` : ''
  const seen = peer.last_seen_s
  const quiet = (): Row => ({
    shape: 'absent',
    words: isKnown(seen) ? `Last seen ${ago(seen, now)}` : 'Not seen yet',
    ms: '',
    tone: 'dim',
    look: false,
  })
  // While this machine can't reach the network, every machine it doesn't reach reads
  // "Last seen …" in grey, always-on ones too: the fault is here, not theirs (design.md,
  // Build 1 decisions).
  const quietHere = ['connecting', 'last_seen', 'not_connected', 'cant_reach', 'idle'].includes(peer.state)
  if (quietHere && cantReachHere(s)) return quiet()
  switch (peer.state) {
    case 'connected':
      return { shape: 'ok', words: pathWords(peer, s), ms, tone: 'default', look: false }
    case 'connecting':
      return { shape: 'connecting', words: 'Connecting…', ms: '', tone: 'dim', look: false }
    case 'last_seen':
    case 'not_connected':
      return quiet()
    case 'idle':
      // Nothing on this machine has needed it lately: it has no session, and k5net
      // reaches it the moment something does. Neutral grey, nothing to look at.
      return { shape: 'absent', words: 'Idle, connects when needed', ms: '', tone: 'dim', look: false }
    case 'cant_reach':
      if (olderDaemon(s)) return { shape: 'absent', words: 'Not connected right now', ms: '', tone: 'dim', look: false }
      if (isKnown(seen) && seen < 120) {
        return { shape: 'connecting', words: 'Connecting…', ms: '', tone: 'dim', look: false }
      }
      return {
        shape: 'warn',
        words: isKnown(seen) ? `Not answering since ${clock(at(seen, now))}` : 'Not answering',
        ms: '',
        tone: 'warn',
        look: true,
      }
    case 'suspended':
      return { shape: 'cut', words: 'Cut off', ms: '', tone: 'error', look: false }
    case 'removed':
      return { shape: 'absent', words: 'No longer on the network', ms: '', tone: 'dim', look: false }
    case 'old_version':
      return { shape: 'warn', words: 'Needs a K5 Net update', ms: '', tone: 'warn', look: true }
    case 'lease_running_out':
      return { shape: 'warn', words: `${pathWords(peer, s)} · pauses soon`, ms, tone: 'warn', look: true }
    default:
      return { shape: 'absent', words: 'Not known', ms: '', tone: 'dim', look: false }
  }
}

/** The list's order (design.md §2): the ones needing a look, then those that answer
 *  (always-on roles first, then by name), then those that come and go, by last seen. */
export function ordered(s: Status, now: Date): Peer[] {
  const rank = (p: Peer): number => {
    const r = rowWords(p, s, now)
    if (r.look) return 0
    if (p.state === 'connected') return alwaysOn(p.role) ? 1 : 2
    return 3
  }
  return [...s.peers].sort((a, b) => {
    const d = rank(a) - rank(b)
    if (d !== 0) return d
    if (rank(a) === 3) {
      const sa = isKnown(a.last_seen_s) ? a.last_seen_s : Infinity
      const sb = isKnown(b.last_seen_s) ? b.last_seen_s : Infinity
      if (sa !== sb) return sa - sb
    }
    return machineName(a).localeCompare(machineName(b))
  })
}

/** Search (design.md §2: by name or address). */
export function matches(p: Peer, q: string): boolean {
  const t = q.trim().toLowerCase()
  if (t === '') return true
  return (
    machineName(p).toLowerCase().includes(t) ||
    (isKnown(p.address) && p.address.includes(t)) ||
    p.peer_id.startsWith(t)
  )
}

// ── Check the connection (design.md §5) ────────────────────────────────────

export interface Answer {
  shape: Shape
  headline: string
  next: string
}

/** The plain answer for one machine, from its status entry (the app's socket offers no
 *  ping: the daemon's own view of the peer is the answer). */
export function checkAnswer(peer: Peer, s: Status, p: Platform, now: Date): Answer {
  const n = machineName(peer)
  const me = myName(s, p)
  if (!s.this_machine.on) {
    return { shape: 'absent', headline: `K5 Net is off on ${me}.`, next: 'Turn it on to reach the network.' }
  }
  const seen = peer.last_seen_s
  const since = isKnown(seen) ? clock(at(seen, now)) : null
  switch (peer.state) {
    case 'connected': {
      const ms = isKnown(peer.rtt_ms) ? `, in ${peer.rtt_ms} ms` : ''
      const how = peer.path.kind === 'relayed' ? pathWords(peer, s).replace(/^Through/, 'through') : 'directly'
      return { shape: 'ok', headline: `${n} answers ${how}${ms}`, next: `If an app still can’t connect, it may not be running on ${n}.` }
    }
    case 'suspended':
      return {
        shape: 'cut',
        headline: `${n} has been cut off.`,
        next: 'If that’s a mistake, ask whoever manages the network.',
      }
    case 'removed':
      return { shape: 'absent', headline: `${n} was removed from the network.`, next: 'To come back, it needs a new join line.' }
    case 'old_version':
      return { shape: 'warn', headline: `${n} runs an older K5 Net that can’t talk to this one.`, next: `Update K5 Net on ${n}.` }
    case 'connecting':
      return { shape: 'connecting', headline: `${n} isn’t connected yet.`, next: 'K5 Net is reaching it now.' }
    case 'idle':
      return {
        shape: 'absent',
        headline: `${n} is idle, and connects when needed`,
        next: 'Nothing on this machine has needed it lately. K5 Net connects as soon as something does.',
      }
    default:
      break
  }
  const hubsDown = isKnown(s.hubs) && s.hubs.length > 0 && s.hubs.every((h) => h.state === 'not_answering')
  if (hubsDown && !isKnown(seen) && peer.session === 'none') {
    return {
      shape: 'absent',
      headline: `${me} and ${n} haven’t met before, and they find each other through a hub. ${s.hubs.length === 1 ? 'The hub isn’t' : 'Neither hub is'} answering.`,
      next: 'It works again when a hub is back.',
    }
  }
  if (olderDaemon(s) && peer.state === 'cant_reach') {
    return {
      shape: 'absent',
      headline: `${n} isn’t connected right now`,
      next: 'It may only be idle. K5 Net connects as soon as something on this machine needs it.',
    }
  }
  if (alwaysOn(peer.role) === true || peer.state === 'cant_reach') {
    return {
      shape: 'warn',
      headline: `${n} still isn’t answering`,
      next: `Check that it’s on and online. If it is, restart K5 Net there. ${restartThere(peer)}`,
    }
  }
  return {
    shape: 'absent',
    headline: since ? `${n} hasn’t been heard from since ${since}.` : `${n} hasn’t been heard from since K5 Net started here.`,
    next: 'It may be asleep, off or offline. It reconnects by itself when it’s back.',
  }
}

/** When a check was made: "Checked just now, in 4 s." (its time only from a second on). */
export const checkedJustNow = (seconds: number): string => `Checked just now${seconds >= 1 ? `, in ${seconds} s` : ''}.`

// ── Health (design.md §6) ──────────────────────────────────────────────────

/** A hub's row on Network, in the machines' columns. */
export function hubLine(h: Hub): { shape: Shape; words: string; tone: Tone; ms: string } {
  switch (h.state) {
    case 'answering':
      return { shape: 'ok', words: 'Answering', tone: 'default', ms: isKnown(h.rtt_ms) ? `${h.rtt_ms} ms` : '' }
    case 'connecting':
      return { shape: 'connecting', words: 'Connecting…', tone: 'dim', ms: '' }
    case 'not_answering':
      // Amber words beside the amber ◐, as every other ◐ row (build-1 review, item 13).
      return { shape: 'warn', words: 'Not answering', tone: 'warn', ms: '' }
    default:
      return { shape: 'absent', words: 'Not known', tone: 'dim', ms: '' }
  }
}

/** The signer's line in Health. Version 1 of the document never knows its heartbeat:
 *  "Not known yet. Nothing to do.", grey ○, and what the signer is (glass-theme.md §4). */
export function signerLine(s: Status): { shape: Shape; words: string; hint?: string } {
  const age = s.network.signer_heartbeat_age_s
  if (!isKnown(age)) {
    // (proposed, glass-theme.md §4; the authors' ruling c)
    return {
      shape: 'absent',
      words: 'Not known yet. Nothing to do.',
      hint: 'It approves changes to the network, and shows here once a hub reports it.',
    }
  }
  return { shape: 'absent', words: `Last heartbeat ${age} s ago` }
}

// ── The pages (the design) ───────────────────────────────

export type Tab = 'general' | 'network' | 'health'

/** The machines whose row needs a look. */
const looks = (s: Status, now: Date): Peer[] => ordered(s, now).filter((p) => rowWords(p, s, now).look)

/** The hubs that don't answer, while this machine is on. */
const hubsDown = (s: Status): Hub[] => (s.this_machine.on && isKnown(s.hubs) ? s.hubs.filter((h) => h.state === 'not_answering') : [])
const allHubsDown = (s: Status): boolean => isKnown(s.hubs) && s.hubs.length > 0 && hubsDown(s).length === s.hubs.length

/** How many of doctor's checks need a look, counted as Health lists them. */
const checksToLook = (d: Doctor | null, p: Platform, s: Status): number => (d ? plainChecks(d, p, s).filter((c) => c.look).length : 0)

/** What a tab says on its right in the sidebar, or nothing. */
export function tabFlag(tab: Tab, r: Reading, d: Doctor | null, now: Date): { words: string; tone: Tone } | null {
  if (tab === 'general') {
    if (r.kind === 'waiting') return { words: 'Checking…', tone: 'dim' }
    if (r.kind === 'not_running') return { words: 'Not running', tone: 'error' }
    if (r.kind !== 'status') return null
    if (r.status.this_machine.cut_off === true) return { words: 'Cut off', tone: 'error' }
    if (r.status.daemon.control_plane === 'stopped') return { words: 'Stopped', tone: 'error' }
    if (!r.status.this_machine.on) return { words: 'Off', tone: 'dim' }
    return cantReachHere(r.status) ? { words: 'Not connected', tone: 'warn' } : null
  }
  if (r.kind !== 'status') return null
  const s = r.status
  if (tab === 'health') {
    const n = checksToLook(d, 'macos', s)
    return n > 0 ? { words: `${n} check${n === 1 ? '' : 's'}`, tone: 'warn' } : null
  }
  const down = hubsDown(s).length
  if (down > 1 && allHubsDown(s)) return { words: `${down} hubs down`, tone: 'warn' }
  const need = looks(s, now)
  const silent = need.filter((p) => p.state === 'cant_reach').length
  if (silent > 0) return { words: `${silent} not answering`, tone: 'warn' }
  if (need.length > 0) return { words: `${need.length} to look at`, tone: 'warn' }
  return down > 0 ? { words: `${down} hub${down === 1 ? '' : 's'} down`, tone: 'warn' } : null
}

/** General's one callout, the most useful: this machine can't reach the network, every
 *  hub, changes on hold, machines, a failed check. One hub of two is not one: nothing
 *  stops working. */
export interface GoThere {
  head: string
  text: string
  /** The button's words (none: there is nothing there to do), and where it goes. */
  label?: string
  go: 'network' | 'health'
  machine?: string
}
export function generalCallout(s: Status, d: Doctor | null, p: Platform, now: Date): GoThere | null {
  if (!s.this_machine.on || s.this_machine.cut_off === true || s.daemon.control_plane === 'stopped') return null
  const here = thisComputer(p)
  if (cantReachHere(s)) {
    const hubs = hubsCallout(s)
    return { head: `${cap(here)} can’t reach the network`, text: `${hubs ? `${hubs.head}. ` : ''}Check that ${here} is online first. If it is, K5 Net reconnects by itself. If this stays, tell whoever manages the network.`, go: 'network' }
  }
  if (allHubsDown(s)) {
    const hubs = hubsCallout(s)!
    return { head: hubs.head, text: hubs.text ?? '', label: 'See Network', go: 'network' }
  }
  if (onHold(d)) return { head: ON_HOLD, text: ON_HOLD_TEXT, label: 'See Health', go: 'health' }
  const need = looks(s, now)
  if (need.length === 1) {
    const one = need[0]
    const n = machineName(one)
    const quiet = one.state === 'cant_reach'
    const since = isKnown(one.last_seen_s) ? `It went quiet at ${clock(at(one.last_seen_s, now))}. ` : ''
    return {
      head: quiet ? `${n} isn’t answering` : `${n} needs a look`,
      text: quiet ? `${since}Your other machines are fine.` : `${rowWords(one, s, now).words}. Your other machines are fine.`,
      label: `See ${n}`,
      go: 'network',
      machine: one.peer_id,
    }
  }
  if (need.length > 1) {
    const names = need.map(machineName)
    const list = names.length > 4 ? `${names.slice(0, 3).join(', ')} and ${names.length - 3} more` : `${names.slice(0, -1).join(', ')} and ${names[names.length - 1]}`
    return { head: `${need.length} machines need a look`, text: `${list}.`, label: 'See Network', go: 'network', machine: need[0].peer_id }
  }
  if (checksToLook(d, p, s) === 0) return null
  const checks = plainChecks(d!, p, s)
  return { head: healthLine(checks, p, false).words, text: `${checks[0].name}.`, label: 'See Health', go: 'health' }
}

/** Network's callout when a hub is down; `plain` when another took over, as there is
 *  nothing to do. */
export function hubsCallout(s: Status): { head: string; text?: string; plain?: boolean } | null {
  const down = hubsDown(s)
  if (down.length === 0 || !isKnown(s.hubs)) return null
  const hubs = s.hubs
  if (down.length === hubs.length) {
    return {
      head: hubs.length === 1 ? 'The hub isn’t answering' : hubs.length === 2 ? 'Neither hub is answering' : 'No hub is answering',
      text: reaches(s) ? 'Direct connections keep working for now (laptops for up to 15 minutes, servers for up to a day).' : undefined,
    }
  }
  const up = hubs.find((h) => h.state === 'answering')
  return {
    head: `${down.map((h) => hubName(h, hubs)).join(' and ')} ${down.length === 1 ? 'isn’t' : 'aren’t'} answering`,
    text: up ? `${hubName(up, hubs)} took over, so your machines keep working. There’s nothing you need to do.` : undefined,
    plain: up !== undefined,
  }
}

/** The line under Network's title, adding up: "6 machines. This Mac and 3 others are
 *  connected, 1 isn’t answering." */
export function networkLine(s: Status, p: Platform, now: Date): string {
  const here = thisComputer(p)
  const n = s.peers.length + 1
  if (n === 1) return `Only ${here} so far. To add a machine, ask whoever manages the network for its join command.`
  if (!s.this_machine.on) return `K5 Net is off on ${here}, so nothing here is known.`
  if (cantReachHere(s)) return `${n} machines. ${cap(here)} can’t reach the network.`
  const c = s.peers.filter(isConnected).length
  const silent = looks(s, now).filter((x) => x.state === 'cant_reach').length
  const who = c === 0 ? `${cap(here)} is connected` : `${cap(here)} and ${c} other${c === 1 ? '' : 's'} are connected`
  return `${n} machines. ${who}${silent > 0 ? `, ${silent} ${silent === 1 ? 'isn’t' : 'aren’t'} answering` : ''}.`
}

/** The path to a connected machine, and one sentence when it goes through a hub. */
export function pathLine(peer: Peer, s: Status): { words: string; hint?: string } {
  const words = pathWords(peer, s)
  return peer.path.kind === 'relayed'
    ? { words, hint: 'There’s no direct path from here, so the hub passes the traffic along. It can’t read it.' }
    : { words }
}

/** What an opened row says before its facts: what to try when it needs a look, or why a
 *  quiet one is fine. Nothing for one that answers. */
export function openedWords(peer: Peer, s: Status, p: Platform, now: Date): { head?: string; text: string } | null {
  const n = machineName(peer)
  if (!s.this_machine.on) return null
  if (rowWords(peer, s, now).look) return { head: 'What to try', text: checkAnswer(peer, s, p, now).next }
  if (isConnected(peer)) return null
  if (peer.state === 'last_seen') return { text: `${peer.role === 'laptop' ? 'Laptops come and go. ' : ''}${n} reconnects by itself when it’s awake and online.` }
  if (peer.state === 'idle' || peer.state === 'cant_reach') return { text: checkAnswer(peer, s, p, now).next }
  return null
}

/** When a machine that isn't connected was last heard from: "Today, 9:07". */
export function lastContactAt(peer: Peer, now: Date): string {
  if (!isKnown(peer.last_seen_s)) return 'Not since K5 Net started here'
  if (peer.last_seen_s < 60) return 'Just now'
  const then = at(peer.last_seen_s, now)
  return `${sameDay(then, now) ? 'Today' : day(then)}, ${clock(then)}`
}

/** "Sent 1.2 GB, received 340 MB since k5net started", when known (the counts begin when
 *  the tunnel comes up). */
export const trafficLine = (p: Peer): string | null =>
  isKnown(p.tx_bytes) && isKnown(p.rx_bytes) ? `Sent ${bytes(p.tx_bytes)}, received ${bytes(p.rx_bytes)} since K5 Net started` : null

// ── Doctor's checks in plain names (layout.md §4.4) ────────────────────────

// Doctor's own words are never shown: they are for whoever manages the network, and stay in
// "Copy results". The titles and the lines under them are the design's.
//

export const cap = (t: string): string => t.charAt(0).toUpperCase() + t.slice(1)

/** What to do about a check with no first fix of its own. */
export const SEND_RESULTS = 'Open Details, press Copy results, and send them to whoever manages the network.'

/** The network accepts no change until a person mends it: two co-signed entries on one
 *  parent (control §4.2). The list is loaded and what is connected stays so. Read from
 *  doctor's `node.frozen`: the status document's `network.frozen` is always "unknown". */
const onHold = (d: Doctor | null): boolean => d?.node?.frozen === true && d.node.ready && !d.node.stopped
const ON_HOLD = 'Changes to the network are on hold'
const ON_HOLD_TEXT = `Everything that’s connected keeps working. Do this today: ${SEND_RESULTS.charAt(0).toLowerCase()}${SEND_RESULTS.slice(1)}`

export interface PlainCheck {
  name: string
  shape: Shape
  tone: Tone
  look: boolean
  /** What to do, or what it means; only for one that needs a look. */
  detail: string
}

/** Each check's name when it passes and when it doesn't, and what to do then. The ones
 *  with a restart are those a restart mends. */
interface Plain {
  checks: string[]
  ok: string
  not: string
  fix: (wrong: DoctorCheck[]) => string
}

/** Whether a person can read doctor's reason: one short plain sentence, with no path, code
 *  or number of the system's in it. */
export const readable = (why: string): boolean =>
  why.length <= 120 && !/os error|::|\bENO|\bEPERM|\bEACCES/.test(why) && /^[A-Za-z][A-Za-z0-9 ,.’'()-]*$/.test(why)

/** Doctor's checks as Health lists them: in plain names, those that need a look first. A
 *  check this app doesn't know keeps its name, so none is ever left out. */
export function plainChecks(d: Doctor, p: Platform, s: Status): PlainCheck[] {
  const here = thisComputer(p)
  const restart = `restart K5 Net. In Terminal on ${here}, run:\n\`${RESTART[p]}\``
  const send = () => SEND_RESULTS
  const list: Plain[] = [
    { checks: ['daemon'], ok: 'K5 Net is running', not: 'K5 Net has a problem', fix: send },
    // A restart doesn't change whether it starts with the machine.
    { checks: ['unit'], ok: `K5 Net starts with ${here}`, not: `K5 Net may not start with ${here}`, fix: send },
    { checks: ['key file'], ok: `${cap(here)}’s key is private`, not: `${cap(here)}’s key may not be private`, fix: send },
    { checks: ['approver folder'], ok: 'Approval keys aren’t in backups', not: 'Approval keys may be in backups', fix: send },
    {
      checks: ['tunnel', 'interface'],
      ok: 'The connection is up',
      not: 'The connection has a problem',
      fix: () => {
        if (s.this_machine.on) return SEND_RESULTS
        // Only switched off: nothing to mend.
        return s.this_machine.can_switch ? 'K5 Net is off. Turn it on in General.' : `K5 Net is off. To turn it on, run this in Terminal on ${here}:\n\`sudo k5net up\``
      },
    },
    { checks: ['route'], ok: 'Traffic takes the right route', not: 'Some traffic doesn’t take the right route', fix: send },
    { checks: ['route clash'], ok: 'No other network is in the way', not: 'Another network is in the way', fix: send },
    {
      checks: ['names block'],
      ok: 'Machine names work',
      not: `Machine names don’t work on ${here}`,
      fix: (wrong) => {
        const why = wrong.map((c) => /^not written: (.+)$/s.exec(c.detail)?.[1]).find((w) => w !== undefined && readable(w))
        return `Use a machine’s address for now. To fix it, ${restart}${why ? `\nThe reason given: ${why}` : ''}`
      },
    },
    onHold(d)
      ? { checks: ['roster', 'peers'], ok: '', not: ON_HOLD, fix: () => ON_HOLD_TEXT }
      : { checks: ['roster', 'peers'], ok: 'The list of machines is loaded', not: 'The list of machines hasn’t loaded', fix: () => `To load it, ${restart}` },
    d.node === undefined && s.daemon.control_plane === 'none'
      ? // A development build enforces none: "nothing can connect" would be false there.
        { checks: ['access rules'], ok: 'The rules on who can connect are set', not: 'No rules on who can connect: this is a development build', fix: send }
      : {
          checks: ['access rules'],
          ok: 'The rules on who can connect are set',
          not: 'The rules on who can connect haven’t arrived',
          fix: () => `Nothing can connect to or from ${here} over K5 Net until they do. To ask for them again, ${restart}`,
        },
  ]
  const bad = (c: DoctorCheck) => c.state === 'warn' || c.state === 'fail'
  const row = (cs: DoctorCheck[], ok: string, not: string, fix: Plain['fix']): PlainCheck => {
    const wrong = cs.filter(bad)
    const worst = wrong.find((c) => c.state === 'fail') ?? wrong[0]
    if (worst) return { name: not, shape: checkShape(worst), tone: checkTone(worst), look: true, detail: fix(wrong) }
    return { name: ok, shape: 'ok', tone: 'default', look: false, detail: '' }
  }
  const asked = d.checks.filter((c) => c.state !== 'later')
  const out: PlainCheck[] = []
  for (const x of list) {
    const cs = asked.filter((c) => x.checks.includes(c.check))
    if (cs.length > 0) out.push(row(cs, x.ok, x.not, x.fix))
  }
  const traffic = asked.filter((c) => TRAFFIC.includes(c.check))
  const wrong = traffic.filter(bad)
  if (wrong.length > 0) out.push(...wrong.map((c) => row([c], '', `A traffic setting needs a look: ${c.check}`, send)))
  else if (traffic.length > 0) out.push(row(traffic, 'Traffic settings are normal', '', send))
  const known = [...list.flatMap((x) => x.checks), ...TRAFFIC]
  out.push(...asked.filter((c) => !known.includes(c.check)).map((c) => row([c], cap(c.check), `Another check needs a look: ${c.check}`, send)))
  return [...out.filter((c) => c.look), ...out.filter((c) => !c.look)]
}
/** Said in one line while all of them pass, and by their own names when one doesn't. */
const TRAFFIC = ['cipher provider', 'pacing', 'offloads', 'forwarding', 'randomness', 'sockets', 'metrics']

/** The line under Health's title: this machine's checks only. */
export function healthLine(checks: PlainCheck[] | null, p: Platform, demo: boolean): Said {
  const here = thisComputer(p)
  if (checks === null) return { words: demo ? 'Checks aren’t run in a demo.' : 'Checking…', shape: demo ? 'absent' : 'connecting', tone: 'dim' }
  const n = checks.filter((c) => c.look).length
  if (n === 0) return { words: `Every check on ${here} passed`, shape: 'ok', tone: 'default' }
  return { words: n === 1 ? `1 check on ${here} needs a look` : `${n} checks on ${here} need a look`, shape: 'warn', tone: 'warn' }
}

// ── This machine in Health: its facts, and doctor's checks ─────────────────

/** "2h 22m", "5 min", "40 s": how long something has run. */
export function upFor(seconds: number): string {
  const s = Math.max(0, Math.floor(seconds))
  if (s < 60) return `${s} s`
  if (s < 3600) return `${Math.floor(s / 60)} min`
  const d = Math.floor(s / 86400)
  const h = Math.floor((s % 86400) / 3600)
  const m = Math.floor((s % 3600) / 60)
  if (d > 0) return `${d}d ${h}h`
  return `${h}h ${m}m`
}

/** A reading older than this is stale: the daemon's stream sends one at least every
 *  10 s, and the shell gives up on it after 25 s. */
export const STALE_S = 30

export interface Fact {
  label: string
  value: string
  shape: Shape
  tone: Tone
  mono: boolean
}

/** The line under each fact Health keeps behind its "Details" disclosure (closed at
 *  first): the interface and its routes; null for the others (proposed,
 *  glass-theme.md §4; the authors' ruling c). */
export function detailHint(label: string, p: Platform): string | null {
  const here = thisComputer(p)
  if (label === 'Interface') return `The connection K5 Net adds to ${here}. MTU is the biggest packet it sends.`
  if (label === 'Route' || label === 'Routes') return `The addresses ${here} reaches through K5 Net.`
  return null
}

const checkShape = (c: DoctorCheck): Shape =>
  c.state === 'ok' ? 'ok' : c.state === 'warn' ? 'warn' : c.state === 'fail' ? 'cut' : 'absent'
const checkTone = (c: DoctorCheck): Tone =>
  c.state === 'ok' ? 'default' : c.state === 'warn' ? 'warn' : c.state === 'fail' ? 'error' : 'dim'

/** This machine's facts in Health: its addresses, how long it has been on, its
 *  interface and routes (doctor's `interface` and `route` checks: "Checking…" while
 *  Health waits for doctor, nothing when it doesn't ask, as in a demo), and how fresh the
 *  reading is. Only what the documents say. */
export function thisMachineFacts(s: Status, d: Doctor | null, at: Date | null, now: Date, asking = true): Fact[] {
  const t = s.this_machine
  const out: Fact[] = []
  const addrs = [t.address, t.address6].filter(isKnown)
  if (addrs.length > 0) out.push({ label: 'Address', value: addrs.join('  '), shape: 'ok', tone: 'default', mono: true })
  out.push(
    t.on
      ? {
          label: 'On for',
          value: isKnown(t.up_seconds) ? upFor(t.up_seconds) : 'Not known',
          shape: 'ok',
          tone: 'default',
          mono: false,
        }
      : { label: 'On for', value: 'Off', shape: 'absent', tone: 'dim', mono: false },
  )
  if (d === null) {
    if (asking) out.push({ label: 'Interface', value: 'Checking…', shape: 'connecting', tone: 'dim', mono: false })
  } else {
    const ifc = d.checks.find((c) => c.check === 'interface')
    if (ifc) {
      // "utun10 index Some(33), MTU 1400, drained off": its name and MTU.
      const name = ifc.detail.split(/\s+/)[0] ?? ''
      const mtu = /\bMTU (\d+)/.exec(ifc.detail)?.[1]
      const named = ifc.state === 'ok' && name !== ''
      const value = named ? `${name}${mtu ? ` · MTU ${mtu}` : ''}` : ifc.detail
      // Its name and MTU in mono, as an address is (glass-theme.md §4); doctor's own
      // words when it isn't ok.
      out.push({ label: 'Interface', value, shape: checkShape(ifc), tone: checkTone(ifc), mono: named })
    }
    const routes = d.checks.filter((c) => c.check === 'route')
    if (routes.length > 0) {
      const bad = routes.find((c) => c.state !== 'ok')
      out.push({
        label: routes.length === 1 ? 'Route' : 'Routes',
        value: bad ? bad.detail : routes.map((c) => c.detail.replace(/ through \S+$/, '')).join('  '),
        shape: bad ? checkShape(bad) : 'ok',
        tone: bad ? checkTone(bad) : 'default',
        mono: !bad,
      })
    }
  }
  if (at !== null) {
    const age = Math.max(0, (now.getTime() - at.getTime()) / 1000)
    out.push(
      age > STALE_S
        ? { label: 'Updated', value: `No update for ${upFor(age)}`, shape: 'warn', tone: 'warn', mono: false }
        : { label: 'Updated', value: age < 15 ? 'Just now' : `${Math.floor(age)} s ago`, shape: 'ok', tone: 'default', mono: false },
    )
  }
  return out
}

// ── Commands in words ──────────────────────────────────────────────────────

/** A text split at its backticks: the odd parts are commands, set in mono (design.md
 *  §10: "mono only for addresses, codes and commands"). */
export function codeParts(text: string): { text: string; code: boolean }[] {
  return text
    .split('`')
    .map((t, i) => ({ text: t, code: i % 2 === 1 }))
    .filter((part) => part.text !== '')
}
