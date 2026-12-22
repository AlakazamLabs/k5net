// The daemon's status document: contract `k5net.app.status`, version 1
// (crates/k5-net-ctl/STATUS-JSON.md). The types, and a parse that checks every field
// it reads, so the app never shows a value the daemon didn't send.
//
// "unknown" is a value: a field typed `Known<T>` is T or the string "unknown", and the
// app shows nothing for it, or says it doesn't know; never a guess.

export const CONTRACT = 'k5net.app.status'
export const DOCTOR_CONTRACT = 'k5net.app.doctor'
export const VERSION = 1

export type Unknown = 'unknown'
export type Known<T> = T | Unknown

export const isKnown = <T>(v: Known<T>): v is T => v !== 'unknown'

export type ControlPlane = 'none' | 'starting' | 'running' | 'stopped'
export type Role = 'admin' | 'server' | 'mini' | 'laptop' | 'signer' | 'unknown'
export type PeerState =
  | 'removed'
  | 'suspended'
  | 'connected'
  | 'connecting'
  | 'last_seen'
  | 'cant_reach'
  | 'idle'
  | 'not_connected'
  | 'unknown'
  | 'lease_running_out'
  | 'old_version'
export type HubState = 'answering' | 'connecting' | 'not_answering' | 'unknown'
export type Session = 'normal' | 'restricted' | 'control_only' | 'join' | 'none'
export type PathKind = 'direct_lan' | 'direct_public' | 'direct_punched' | 'relayed' | 'none'

export interface Path {
  kind: PathKind
  /** A hub's peer_id, null when not relayed, "unknown". */
  via_hub: string | null
}

interface Common {
  peer_id: string
  name: Known<string>
  session: Session
  path: Path
  rtt_ms: Known<number>
  last_seen_s: Known<number>
  last_handshake_s: Known<number>
  tx_bytes: Known<number>
  rx_bytes: Known<number>
}

export interface Hub extends Common {
  state: HubState
}

export interface Peer extends Common {
  address: Known<string>
  /** Its IPv6 address, when the shell found it beside its name in the hosts file: version
   *  1 of the document has none for a peer. */
  address6?: string
  role: Role
  state: PeerState
  lease: { direct: Known<boolean>; relayed: Known<boolean>; ends_in_s: Known<number> }
  version: Known<string>
}

export interface Status {
  /** The shell filled the names from the hosts file: the daemon is one from before it
   *  sent them, which also said `cant_reach` for a machine that is only idle. */
  names_from?: 'hosts'
  contract: typeof CONTRACT
  version: typeof VERSION
  daemon: { version: string; control_plane: ControlPlane; stopped_alarm: string | null }
  this_machine: {
    peer_id: string
    name: Known<string>
    address: Known<string>
    address6: Known<string>
    on: boolean
    up_seconds: Known<number>
    cut_off: Known<boolean>
    removed: Known<boolean>
    /** The person at the screen may turn the tunnel off and on from the app. A daemon that
     *  doesn't send it has no switch: false. */
    can_switch: boolean
  }
  network: {
    roster_epoch: Known<number>
    frozen: Known<boolean>
    reroot_conflict: Known<boolean>
    held_change_pending: Known<boolean>
    clock_suspect: Known<boolean>
    signer_heartbeat_age_s: Known<number>
    /** The hub the signer runs on, null if on none. */
    signer_on_hub: Known<string | null>
    alarms: Known<number>
  }
  hubs: Known<Hub[]>
  peers: Peer[]
}

export interface DoctorCheck {
  check: string
  state: 'ok' | 'warn' | 'fail' | 'later'
  detail: string
}

export interface Doctor {
  contract: typeof DOCTOR_CONTRACT
  version: typeof VERSION
  ok: boolean
  checks: DoctorCheck[]
  /** The control plane's own flags, when the daemon runs one: machine-readable, so no
   *  check's words are read for them. */
  node?: { ready: boolean; stopped: boolean; frozen: boolean }
}

/** What the app holds: the daemon's document, or why there is none. */
export type Reading =
  /** Before the shell's first answer (the first open): shown as Loading, never as an
   *  error (glass-theme.md §6.5). */
  | { kind: 'waiting'; detail: string }
  | { kind: 'status'; status: Status }
  | { kind: 'not_running'; detail: string }
  | { kind: 'refused'; detail: string }
  | { kind: 'newer'; detail: string }
  | { kind: 'error'; detail: string }

class Bad extends Error {}

const fail = (path: string, why: string): never => {
  throw new Bad(`${path}: ${why}`)
}

function obj(v: unknown, path: string): Record<string, unknown> {
  if (typeof v !== 'object' || v === null || Array.isArray(v)) fail(path, 'not an object')
  return v as Record<string, unknown>
}

function str(v: unknown, path: string): string {
  if (typeof v !== 'string') fail(path, 'not a string')
  return v as string
}

function num(v: unknown, path: string): number {
  if (typeof v !== 'number' || !Number.isFinite(v) || v < 0) fail(path, 'not a number')
  return v as number
}

function bool(v: unknown, path: string): boolean {
  if (typeof v !== 'boolean') fail(path, 'not a boolean')
  return v as boolean
}

function known<T>(v: unknown, path: string, read: (v: unknown, path: string) => T): Known<T> {
  return v === 'unknown' ? 'unknown' : read(v, path)
}

function oneOf<T extends string>(v: unknown, path: string, values: readonly T[]): T {
  if (typeof v !== 'string' || !(values as readonly string[]).includes(v)) fail(path, `not one of ${values.join(', ')}`)
  return v as T
}

const ID = /^[0-9a-f]{32}$/
function id(v: unknown, path: string): string {
  const s = str(v, path)
  if (!ID.test(s)) fail(path, 'not a peer_id')
  return s
}

const PEER_STATES = [
  'removed',
  'suspended',
  'connected',
  'connecting',
  'last_seen',
  'cant_reach',
  'idle',
  'not_connected',
  'unknown',
  'lease_running_out',
  'old_version',
] as const
const HUB_STATES = ['answering', 'connecting', 'not_answering', 'unknown'] as const
const SESSIONS = ['normal', 'restricted', 'control_only', 'join', 'none'] as const
const PATHS = ['direct_lan', 'direct_public', 'direct_punched', 'relayed', 'none'] as const
const ROLES = ['admin', 'server', 'mini', 'laptop', 'signer', 'unknown'] as const

/** A peer's state. One this app doesn't know reads as `idle` (STATUS-JSON.md, "One
 *  exception, a peer's state"): a state added later within version 1 shows quietly. A
 *  value that isn't a string is still an error. */
function peerState(v: unknown, path: string): PeerState {
  const s = str(v, path)
  return (PEER_STATES as readonly string[]).includes(s) ? (s as PeerState) : 'idle'
}

function common(o: Record<string, unknown>, p: string): Common {
  const path = obj(o.path, `${p}.path`)
  const via = path.via_hub
  return {
    peer_id: id(o.peer_id, `${p}.peer_id`),
    name: known(o.name, `${p}.name`, str),
    session: oneOf(o.session, `${p}.session`, SESSIONS),
    path: {
      kind: oneOf(path.kind, `${p}.path.kind`, PATHS),
      via_hub: via === null ? null : via === 'unknown' ? 'unknown' : id(via, `${p}.path.via_hub`),
    },
    rtt_ms: known(o.rtt_ms, `${p}.rtt_ms`, num),
    last_seen_s: known(o.last_seen_s, `${p}.last_seen_s`, num),
    last_handshake_s: known(o.last_handshake_s, `${p}.last_handshake_s`, num),
    tx_bytes: known(o.tx_bytes, `${p}.tx_bytes`, num),
    rx_bytes: known(o.rx_bytes, `${p}.rx_bytes`, num),
  }
}

/** A status document, checked field by field. Throws on anything else. */
export function parseStatus(v: unknown): Status {
  const o = obj(v, 'document')
  if (o.contract !== CONTRACT) fail('contract', `not ${CONTRACT}`)
  if (o.version !== VERSION) fail('version', `not ${VERSION}`)
  const d = obj(o.daemon, 'daemon')
  const t = obj(o.this_machine, 'this_machine')
  const n = obj(o.network, 'network')
  const peers = o.peers
  if (!Array.isArray(peers)) fail('peers', 'not an array')
  const hubs = o.hubs
  return {
    contract: CONTRACT,
    version: VERSION,
    ...(o.names_from === 'hosts' ? { names_from: 'hosts' as const } : {}),
    daemon: {
      version: str(d.version, 'daemon.version'),
      control_plane: oneOf(d.control_plane, 'daemon.control_plane', ['none', 'starting', 'running', 'stopped'] as const),
      stopped_alarm: d.stopped_alarm === null ? null : str(d.stopped_alarm, 'daemon.stopped_alarm'),
    },
    this_machine: {
      peer_id: id(t.peer_id, 'this_machine.peer_id'),
      name: known(t.name, 'this_machine.name', str),
      address: known(t.address, 'this_machine.address', str),
      address6: known(t.address6, 'this_machine.address6', str),
      on: bool(t.on, 'this_machine.on'),
      up_seconds: known(t.up_seconds, 'this_machine.up_seconds', num),
      cut_off: known(t.cut_off, 'this_machine.cut_off', bool),
      removed: known(t.removed, 'this_machine.removed', bool),
      can_switch: t.can_switch === undefined ? false : bool(t.can_switch, 'this_machine.can_switch'),
    },
    network: {
      roster_epoch: known(n.roster_epoch, 'network.roster_epoch', num),
      frozen: known(n.frozen, 'network.frozen', bool),
      reroot_conflict: known(n.reroot_conflict, 'network.reroot_conflict', bool),
      held_change_pending: known(n.held_change_pending, 'network.held_change_pending', bool),
      clock_suspect: known(n.clock_suspect, 'network.clock_suspect', bool),
      signer_heartbeat_age_s: known(n.signer_heartbeat_age_s, 'network.signer_heartbeat_age_s', num),
      signer_on_hub: known(n.signer_on_hub, 'network.signer_on_hub', (v, p) => (v === null ? null : id(v, p))),
      alarms: known(n.alarms, 'network.alarms', num),
    },
    hubs:
      hubs === 'unknown'
        ? 'unknown'
        : (Array.isArray(hubs) ? hubs : fail('hubs', 'not an array or unknown')).map((h, i) => {
            const ho = obj(h, `hubs[${i}]`)
            return { ...common(ho, `hubs[${i}]`), state: oneOf(ho.state, `hubs[${i}].state`, HUB_STATES) }
          }),
    peers: (peers as unknown[]).map((pv, i) => {
      const p = `peers[${i}]`
      const po = obj(pv, p)
      const lease = obj(po.lease, `${p}.lease`)
      return {
        ...common(po, p),
        address: known(po.address, `${p}.address`, str),
        ...(typeof po.address6 === 'string' && po.address6 !== 'unknown' ? { address6: po.address6 } : {}),
        role: oneOf(po.role, `${p}.role`, ROLES),
        state: peerState(po.state, `${p}.state`),
        lease: {
          direct: known(lease.direct, `${p}.lease.direct`, bool),
          relayed: known(lease.relayed, `${p}.lease.relayed`, bool),
          ends_in_s: known(lease.ends_in_s, `${p}.lease.ends_in_s`, num),
        },
        version: known(po.version, `${p}.version`, str),
      }
    }),
  }
}

/** A doctor document, checked. Throws on anything else. */
export function parseDoctor(v: unknown): Doctor {
  const o = obj(v, 'document')
  if (o.contract !== DOCTOR_CONTRACT) fail('contract', `not ${DOCTOR_CONTRACT}`)
  if (o.version !== VERSION) fail('version', `not ${VERSION}`)
  const checks = o.checks
  if (!Array.isArray(checks)) fail('checks', 'not an array')
  return {
    contract: DOCTOR_CONTRACT,
    version: VERSION,
    ok: bool(o.ok, 'ok'),
    checks: (checks as unknown[]).map((c, i) => {
      const co = obj(c, `checks[${i}]`)
      return {
        check: str(co.check, `checks[${i}].check`),
        state: oneOf(co.state, `checks[${i}].state`, ['ok', 'warn', 'fail', 'later'] as const),
        detail: str(co.detail, `checks[${i}].detail`),
      }
    }),
    ...nodeFlags(o.node),
  }
}

/** The doctor document's `node`: its three flags, or nothing without a control plane. */
function nodeFlags(v: unknown): Pick<Doctor, 'node'> {
  if (v === undefined) return {}
  const n = obj(v, 'node')
  return { node: { ready: bool(n.ready, 'node.ready'), stopped: bool(n.stopped, 'node.stopped'), frozen: bool(n.frozen, 'node.frozen') } }
}

/** What the shell hands the page (the stream's event, or `daemon_latest`), read. */
export function readDocument(text: string): Reading {
  let v: unknown
  try {
    v = JSON.parse(text)
  } catch {
    return { kind: 'error', detail: 'the daemon sent something that is not JSON' }
  }
  if (typeof v === 'object' && v !== null && 'app' in v) {
    const e = v as { app: unknown; detail: unknown }
    const detail = typeof e.detail === 'string' ? e.detail : ''
    if (e.app === 'waiting') return { kind: 'waiting', detail }
    if (e.app === 'daemon_not_running') return { kind: 'not_running', detail }
    if (e.app === 'refused') return { kind: 'refused', detail }
    return { kind: 'error', detail }
  }
  if (typeof v === 'object' && v !== null && (v as { contract?: unknown }).contract === CONTRACT) {
    const version = (v as { version?: unknown }).version
    if (typeof version === 'number' && version > VERSION) {
      return { kind: 'newer', detail: `the daemon speaks version ${version} of the status contract` }
    }
  }
  try {
    return { kind: 'status', status: parseStatus(v) }
  } catch (e) {
    return { kind: 'error', detail: e instanceof Error ? e.message : String(e) }
  }
}
