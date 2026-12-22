// The live daemon's documents (testdata/: a Mac on the network, its status and doctor
// through the app socket, with placeholder ids, addresses and names; the shell's tests
// in src-tauri/src/daemon.rs serve the same files from a stand-in socket). The page must
// read them whole, and say only what they say.
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { parseDoctor, readDocument, type Status } from './contract'
import { checkAnswer, generalCallout, ordered, plainChecks, rowWords, statusWords, thisMachineFacts, upFor } from './words'
import statusLive from './testdata/status-live.json'
import doctorLive from './testdata/doctor-live.json'

const NOW = new Date(2026, 11, 20, 14, 30, 0)

function live(): Status {
  const r = readDocument(JSON.stringify(statusLive))
  if (r.kind !== 'status') throw new Error(`not read: ${JSON.stringify(r)}`)
  return r.status
}

/** The document as the shell hands it once the hosts file's names are in (daemon.rs's
 *  with_names): the same names the stand-in's hosts file gives. */
function named(): Status {
  const doc = JSON.parse(JSON.stringify(statusLive))
  const names: Record<string, string> = {
    '198.18.0.10': 'mac-1',
    '198.18.0.11': 'admin-1',
    '198.18.0.21': 'mini-1',
    '198.18.0.22': 'mini-2',
    '198.18.0.23': 'mini-3',
  }
  doc.this_machine.name = names[doc.this_machine.address]
  doc.names_from = 'hosts'
  for (const p of doc.peers) p.name = names[p.address]
  const r = readDocument(JSON.stringify(doc))
  if (r.kind !== 'status') throw new Error('not read')
  return r.status
}

describe('the live daemon’s status document', () => {
  it('is read whole: every field as sent, "unknown" kept', () => {
    const s = live()
    expect(s.daemon).toEqual({ version: '0.0.0', control_plane: 'running', stopped_alarm: null })
    expect(s.this_machine.on).toBe(true)
    expect(s.this_machine.name).toBe('unknown')
    expect(s.network.roster_epoch).toBe(0)
    expect(s.network.signer_on_hub).toBe('unknown')
    expect(s.hubs !== 'unknown' && s.hubs.map((h) => [h.state, h.path.kind])).toEqual([['answering', 'direct_public']])
    expect(s.peers.map((p) => [p.role, p.state, p.session, p.path.kind])).toEqual([
      ['mini', 'cant_reach', 'none', 'none'],
      ['admin', 'last_seen', 'none', 'none'],
      ['mini', 'connected', 'normal', 'direct_lan'],
      ['mini', 'cant_reach', 'none', 'none'],
    ])
    expect(statusWords({ kind: 'status', status: s }, 'macos', NOW).words).toBe('On the network')
  })

  it('with the hosts file’s names, as the shell hands it', () => {
    const s = named()
    expect(s.this_machine.name).toBe('mac-1')
    expect(s.peers.map((p) => p.name)).toEqual(['mini-1', 'admin-1', 'mini-2', 'mini-3'])
  })
})

describe('the contract’s own example (crates/k5-net-ctl/STATUS-JSON.md)', () => {
  const md = readFileSync(join(__dirname, '../../../../crates/k5-net-ctl/STATUS-JSON.md'), 'utf8')
  const doc = JSON.parse(/## The status document\n+```json\n([\s\S]*?)```/.exec(md)![1].replace(/"(\d\d)\1…\1"/g, (_, b: string) => `"${b.repeat(16)}"`))
  const read = (d: unknown): Status => {
    const r = readDocument(JSON.stringify(d))
    if (r.kind !== 'status') throw new Error(`not read: ${JSON.stringify(r)}`)
    return r.status
  }

  it('is read whole, and lets the app switch', () => {
    const s = read(doc)
    expect(s.this_machine).toMatchObject({ name: 'laptop-1', on: true, can_switch: true })
    expect(s.peers).toHaveLength(doc.peers.length)
  })

  it('a daemon that doesn’t send can_switch has no switch, and only true or false is one', () => {
    const { can_switch, ...older } = doc.this_machine
    expect(can_switch).toBe(true)
    expect(read({ ...doc, this_machine: older }).this_machine.can_switch).toBe(false)
    expect(readDocument(JSON.stringify({ ...doc, this_machine: { ...older, can_switch: 'unknown' } })).kind).toBe('error')
  })
})

/** The live document as a daemon with this branch's appsock sends it: the quiet
 *  minis `idle` (no session, nothing to send), and the roster's names in it. */
function current(): Status {
  const doc = JSON.parse(JSON.stringify(statusLive))
  const names: Record<string, string> = {
    '198.18.0.11': 'admin-1',
    '198.18.0.21': 'mini-1',
    '198.18.0.22': 'mini-2',
    '198.18.0.23': 'mini-3',
  }
  doc.this_machine.name = 'mac-1'
  for (const p of doc.peers) {
    p.name = names[p.address]
    if (p.state === 'cant_reach') p.state = 'idle'
  }
  const r = readDocument(JSON.stringify(doc))
  if (r.kind !== 'status') throw new Error(`not read: ${JSON.stringify(r)}`)
  return r.status
}

describe('an idle machine (no session, nothing to send)', () => {
  it('reads “Idle, connects when needed” in neutral grey, needing no look', () => {
    const s = current()
    const mini1 = s.peers.find((p) => p.name === 'mini-1')!
    expect(mini1.state).toBe('idle')
    expect(rowWords(mini1, s, NOW)).toEqual({
      shape: 'absent',
      words: 'Idle, connects when needed',
      ms: '',
      tone: 'dim',
      look: false,
    })
    expect(checkAnswer(mini1, s, 'macos', NOW)).toMatchObject({
      shape: 'absent',
      headline: 'mini-1 is idle, and connects when needed',
    })
    expect(generalCallout(s, null, 'macos', NOW)).toBeNull()
    // Idle machines sort after those that answer, never first.
    expect(ordered(s, NOW).map((p) => p.name)[0]).toBe('mini-2')
  })

  it('the live daemon before this change said cant_reach for the same minis: grey, no problem', () => {
    const s = named()
    const mini1 = s.peers.find((p) => p.name === 'mini-1')!
    expect(mini1.state).toBe('cant_reach')
    expect(rowWords(mini1, s, NOW)).toMatchObject({ shape: 'absent', words: 'Not connected right now', look: false })
    expect(generalCallout(s, null, 'macos', NOW)).toBeNull()
  })

  it('a peer state this app doesn’t know reads as idle', () => {
    const doc = JSON.parse(JSON.stringify(statusLive))
    doc.peers[0].state = 'resting'
    const r = readDocument(JSON.stringify(doc))
    expect(r.kind).toBe('status')
    if (r.kind === 'status') expect(r.status.peers[0].state).toBe('idle')
  })

  it('names the daemon sends are shown as they are', () => {
    const s = current()
    expect(s.this_machine.name).toBe('mac-1')
    expect(s.peers.map((p) => p.name)).toEqual(['mini-1', 'admin-1', 'mini-2', 'mini-3'])
  })
})

describe('this machine’s facts in Health', () => {
  const doctor = parseDoctor(doctorLive)

  it('addresses, time on, the interface and routes from doctor, and a fresh reading', () => {
    const facts = thisMachineFacts(live(), doctor, new Date(NOW.getTime() - 4000), NOW)
    expect(facts.map((f) => [f.label, f.value, f.shape])).toEqual([
      ['Address', '198.18.0.10  2001:2:0:5::10', 'ok'],
      ['On for', '2h 22m', 'ok'],
      ['Interface', 'utun10 · MTU 1400', 'ok'],
      ['Routes', '198.18.0.0/24  2001:2::/48', 'ok'],
      ['Updated', 'Just now', 'ok'],
    ])
  })

  it('before doctor answers, “Checking…”; a stale reading is amber', () => {
    const facts = thisMachineFacts(live(), null, new Date(NOW.getTime() - 45_000), NOW)
    expect(facts.find((f) => f.label === 'Interface')).toMatchObject({ value: 'Checking…', shape: 'connecting' })
    expect(facts.find((f) => f.label === 'Routes')).toBeUndefined()
    expect(facts.find((f) => f.label === 'Updated')).toMatchObject({ value: 'No update for 45 s', shape: 'warn', tone: 'warn' })
    expect(thisMachineFacts(live(), null, new Date(NOW.getTime() - 20_000), NOW).at(-1)?.value).toBe('20 s ago')
    // No reading yet: no "Updated" line at all.
    expect(thisMachineFacts(live(), null, null, NOW).find((f) => f.label === 'Updated')).toBeUndefined()
  })

  it('a route doctor warns about is shown as doctor says it, amber', () => {
    const d = parseDoctor({
      ...doctorLive,
      checks: doctorLive.checks.map((c) => (c.check === 'route' && c.detail.startsWith('2001') ? { ...c, state: 'warn', detail: '2001:2::/48 missing' } : c)),
    })
    expect(thisMachineFacts(live(), d, NOW, NOW).find((f) => f.label === 'Routes')).toMatchObject({
      value: '2001:2::/48 missing',
      shape: 'warn',
      tone: 'warn',
      mono: false,
    })
  })

  it('time on', () => {
    expect([upFor(40), upFor(300), upFor(8550), upFor(90_000)]).toEqual(['40 s', '5 min', '2h 22m', '1d 1h'])
  })
})

describe('doctor’s checks in Health', () => {
  it('the live document has the control plane’s flags', () => {
    expect(parseDoctor(doctorLive).node).toEqual({ ready: true, stopped: false, frozen: false })
  })

  it('the live document in plain names: every one passes, none unknown to the app', () => {
    expect(plainChecks(parseDoctor(doctorLive), 'macos', live()).map((c) => [c.name, c.shape])).toEqual(
      [
        'K5 Net is running',
        'K5 Net starts with this Mac',
        'This Mac’s key is private',
        'Approval keys aren’t in backups',
        'The connection is up',
        'Traffic takes the right route',
        'No other network is in the way',
        'Machine names work',
        'The list of machines is loaded',
        'The rules on who can connect are set',
        'Traffic settings are normal',
      ].map((n) => [n, 'ok']),
    )
  })
})
