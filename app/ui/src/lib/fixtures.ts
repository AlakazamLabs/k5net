// Status documents for the demo (`--demo <state>`, for the design's shot round) and
// the tests: every one a valid version 1 document (contract.ts parses each in
// fixtures.test.ts). Placeholder names only; addresses from 198.18.0.0/15.
//
// These fixtures carry the roster's names, as a daemon that fills them sends them (and
// as the shell fills them for an older one, from the hosts file's names block), so the
// shots show the design's words. `nameless` drops them, to show what the app says when
// neither has a name.

import type { Hub, Peer, Reading, Status } from './contract'

const id = (b: string): string => b.repeat(16)

export const HUB1 = id('a1')
export const HUB2 = id('a2')
export const ME = id('01')

function hub(peer_id: string, name: string, over: Partial<Hub> = {}): Hub {
  return {
    peer_id,
    name,
    state: 'answering',
    session: 'normal',
    path: { kind: 'direct_public', via_hub: null },
    rtt_ms: 24,
    last_seen_s: 0,
    last_handshake_s: 61,
    tx_bytes: 120_000,
    rx_bytes: 340_000,
    ...over,
  }
}

function peer(n: number, name: string, role: Peer['role'], over: Partial<Peer> = {}): Peer {
  return {
    peer_id: id(n.toString(16).padStart(2, '0')),
    name,
    address: `198.18.0.${n}`,
    role,
    state: 'connected',
    session: 'normal',
    path: { kind: 'direct_public', via_hub: null },
    rtt_ms: 12,
    last_seen_s: 1,
    last_handshake_s: 12,
    tx_bytes: 1_200_000_000,
    rx_bytes: 340_000_000,
    lease: { direct: true, relayed: true, ends_in_s: 'unknown' },
    version: 'unknown',
    ...over,
  }
}

const quiet = (over: Partial<Peer>): Partial<Peer> => ({
  state: 'connecting',
  session: 'none',
  path: { kind: 'none', via_hub: null },
  rtt_ms: 'unknown',
  ...over,
})

export function peers(): Peer[] {
  return [
    peer(53, 'mini3', 'mini', quiet({ state: 'cant_reach', last_seen_s: 7500 })),
    peer(40, 'build1', 'server'),
    peer(50, 'mini1', 'mini', { path: { kind: 'direct_lan', via_hub: null }, rtt_ms: 3 }),
    peer(52, 'mini2', 'mini', { path: { kind: 'relayed', via_hub: HUB2 }, rtt_ms: 41 }),
    peer(31, 'phone-a', 'laptop', { rtt_ms: 38 }),
    peer(22, 'bravo', 'laptop', quiet({ state: 'last_seen', last_seen_s: 7200 })),
    peer(54, 'phone-b', 'laptop', quiet({ state: 'last_seen', last_seen_s: 100_000 })),
  ]
}

export function status(over: Partial<Status> = {}): Status {
  return {
    contract: 'k5net.app.status',
    version: 1,
    daemon: { version: '0.0.0', control_plane: 'running', stopped_alarm: null },
    this_machine: {
      peer_id: ME,
      name: 'alpha',
      address: '198.18.0.21',
      address6: '2001:2:0:5::21',
      on: true,
      up_seconds: 8000,
      cut_off: false,
      removed: 'unknown',
      can_switch: false,
    },
    network: {
      roster_epoch: 9,
      frozen: 'unknown',
      reroot_conflict: 'unknown',
      held_change_pending: 'unknown',
      clock_suspect: 'unknown',
      signer_heartbeat_age_s: 'unknown',
      signer_on_hub: 'unknown',
      alarms: 0,
    },
    hubs: [hub(HUB1, 'hub-1'), hub(HUB2, 'hub-2', { rtt_ms: 31 })],
    peers: peers(),
    ...over,
  }
}

const reading = (s: Status): Reading => ({ kind: 'status', status: s })

/** The document as a version 1 daemon sends it today: no names. */
export function nameless(s: Status): Status {
  return {
    ...s,
    this_machine: { ...s.this_machine, name: 'unknown' },
    hubs: s.hubs === 'unknown' ? 'unknown' : s.hubs.map((h) => ({ ...h, name: 'unknown' })),
    peers: s.peers.map((p) => ({ ...p, name: 'unknown' })),
  }
}

export interface DemoState {
  reading: Reading
  /** The main window's page. */
  page?: 'general' | 'network' | 'health'
  /** A machine open on Network, by name. */
  detail?: string
}

function hubDown(): Status {
  const s = status()
  if (s.hubs !== 'unknown') s.hubs[0] = { ...s.hubs[0], state: 'not_answering', session: 'none', rtt_ms: 'unknown' }
  return s
}

/** The demo states, named as the design's mock names them. */
export const DEMO: Record<string, DemoState> = {
  'pop-on': { reading: reading(status()) },
  'pop-note': { reading: reading(hubDown()) },
  'pop-recovering': {
    reading: reading(status({ this_machine: { ...status().this_machine, up_seconds: 12 }, hubs: [], peers: peers().map((p): Peer => ({ ...p, ...quiet({ last_seen_s: p.last_seen_s }) })) })),
  },
  'pop-cantreach': {
    reading: reading(
      status({
        hubs: status().hubs === 'unknown' ? 'unknown' : (status().hubs as Hub[]).map((h): Hub => ({ ...h, state: 'not_answering', session: 'none', rtt_ms: 'unknown' })),
        peers: peers().map((p): Peer => ({ ...p, ...quiet({ state: p.role === 'laptop' ? 'last_seen' : 'cant_reach', last_seen_s: 900 }) })),
      }),
    ),
  },
  'pop-off': { reading: reading(status({ this_machine: { ...status().this_machine, on: false, up_seconds: 'unknown' } })) },
  'pop-suspended': { reading: reading(status({ this_machine: { ...status().this_machine, cut_off: true } })) },
  'pop-nameless': { reading: reading(nameless(status())) },
  'not-running': { reading: { kind: 'not_running', detail: 'No such file or directory (os error 2)' } },
  'win-machines': { reading: reading(status()), page: 'network' },
  'win-detail': { reading: reading(status()), page: 'network', detail: 'mini1' },
  'win-check-relayed': { reading: reading(status()), page: 'network', detail: 'mini2' },
  'win-check-roaming': { reading: reading(status()), page: 'network', detail: 'bravo' },
  'win-check-always-on': { reading: reading(status()), page: 'network', detail: 'mini3' },
  'health-ok': {
    reading: reading(status({ peers: peers().filter((p) => p.name !== 'mini3') })),
    page: 'health',
  },
  'health-hub-down': { reading: reading(hubDown()), page: 'health' },
  // K5's Glass (k5net-app/glass-theme.md §4, §6.5): the banner with a machine that
  // needs a look, and the first open before the shell answers (Loading).
  'health-look': { reading: reading(status()), page: 'health' },
  'pop-loading': { reading: { kind: 'waiting', detail: 'not asked yet' } },
}
