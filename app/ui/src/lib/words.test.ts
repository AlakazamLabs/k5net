import { describe, expect, it } from 'vitest'
import { type Doctor, parseStatus, readDocument, type Peer, type Status } from './contract'
import { DEMO, HUB1, HUB2, nameless, peers, status } from './fixtures'
import {
  ago,
  agoSeconds,
  backWithin,
  cantReachHere,
  cantReachWords,
  checkAnswer,
  checkedJustNow,
  clock,
  codeParts,
  glyph,
  hubDownNote,
  generalCallout,
  healthLine,
  hubLine,
  hubsCallout,
  lastContactAt,
  networkLine,
  SEND_RESULTS,
  olderDaemon,
  pathLine,
  plainChecks,
  tabFlag,
  trafficLine,
  hubRestartedNote,
  machineName,
  notes,
  notRunningMain,
  ordered,
  rowWords,
  hubName,
  shortName,
  sideStatus,
  signerLine,
  statusWords,
  type Recovery,
} from './words'

const NOW = new Date(2026, 10, 29, 21, 12, 0)
const read = (s: Status) => ({ kind: 'status' as const, status: s })
const byName = (s: Status, n: string): Peer => s.peers.find((p) => p.name === n)!

describe('the fixtures are version 1 documents', () => {
  it.each(Object.keys(DEMO))('%s parses', (name) => {
    const r = DEMO[name].reading
    if (r.kind === 'status') expect(parseStatus(JSON.parse(JSON.stringify(r.status)))).toEqual(r.status)
  })
})

describe('reading what the shell hands the page', () => {
  it('a document, an envelope, a newer contract, and nonsense', () => {
    expect(readDocument(JSON.stringify(status())).kind).toBe('status')
    expect(readDocument('{"app":"daemon_not_running","detail":"gone"}')).toEqual({ kind: 'not_running', detail: 'gone' })
    // Before the shell's first answer: waiting, not an error (src-tauri/src/daemon.rs).
    expect(readDocument('{"app":"waiting","detail":"not asked yet"}')).toEqual({ kind: 'waiting', detail: 'not asked yet' })
    expect(readDocument('{"app":"refused","detail":"no"}')).toEqual({ kind: 'refused', detail: 'no' })
    expect(readDocument(JSON.stringify({ ...status(), version: 2 })).kind).toBe('newer')
    expect(readDocument('not json').kind).toBe('error')
    const bad = { ...status(), peers: [{ ...peers()[0], session: 'asleep' }] }
    const r = readDocument(JSON.stringify(bad))
    expect(r.kind).toBe('error')
    if (r.kind === 'error') expect(r.detail).toContain('peers[0].session')
    // A peer state that isn't a string is still an error.
    const notText = readDocument(JSON.stringify({ ...status(), peers: [{ ...peers()[0], state: 7 }] }))
    expect(notText.kind).toBe('error')
    if (notText.kind === 'error') expect(notText.detail).toContain('peers[0].state')
  })

  it('"unknown" is kept as unknown, never turned into a value', () => {
    const s = parseStatus(JSON.parse(JSON.stringify(nameless(status()))))
    expect(s.this_machine.name).toBe('unknown')
    expect(s.network.signer_heartbeat_age_s).toBe('unknown')
    expect(machineName(s.peers[0])).toBe(`machine ${s.peers[0].peer_id.slice(0, 8)}`)
  })
})

describe('a hub’s name (it has none in the roster)', () => {
  it('“Hub” alone, “Hub 1” and “Hub 2” by id, a sent name as it is; “the hub” in a sentence', () => {
    const s = nameless(status())
    if (s.hubs === 'unknown') throw new Error('no hubs')
    const [a, b] = s.hubs
    expect([hubName(a, s.hubs), hubName(b, s.hubs)]).toEqual(['Hub 1', 'Hub 2'])
    expect(hubName(a, [b, a])).toBe('Hub 1')
    expect(hubName(a, [a])).toBe('Hub')
    expect(hubName({ ...a, name: 'hub-1' }, s.hubs)).toBe('hub-1')
    const via = { ...s.peers[0], state: 'connected' as const, path: { kind: 'relayed' as const, via_hub: a.peer_id } }
    expect(rowWords(via, { ...s, hubs: [a] }, NOW).words).toBe('Through the hub')
    expect(rowWords(via, s, NOW).words).toBe('Through Hub 1')
  })
})

describe('the popover’s six states (design.md §2.1, mock.html)', () => {
  const said = (name: string) => statusWords(DEMO[name].reading, 'macos', NOW)
  it('on', () => expect(said('pop-on')).toMatchObject({ words: 'On the network', shape: 'ok' }))
  it('on with a note', () => {
    expect(said('pop-note').words).toBe('On the network')
    const r = DEMO['pop-note'].reading
    if (r.kind !== 'status') throw new Error('a document')
    expect(notes(r.status, 'macos').map((n) => n.text)).toEqual(['hub-1 isn’t answering, so hub-2 took over.'])
    expect(glyph(r, 'macos', NOW)).toEqual({ glyph: 'note', tooltip: 'K5 Net: on, 1 note' })
  })
  it('recovering', () => expect(said('pop-recovering')).toMatchObject({ words: 'Reconnecting…', shape: 'connecting' }))
  it('can’t reach', () => expect(said('pop-cantreach')).toMatchObject({ words: 'Can’t reach the network.', tone: 'warn' }))
  it('off', () => expect(said('pop-off')).toMatchObject({ words: 'Off. Turn it on to reach the network.', tone: 'dim' }))
  it('suspended', () =>
    expect(said('pop-suspended')).toMatchObject({
      words: 'alpha has been cut off from the network.',
      sub: 'If that’s a mistake, ask whoever manages the network.',
      tone: 'error',
    }))
  it('the daemon isn’t running', () => {
    expect(said('not-running')).toMatchObject({ words: 'K5 Net isn’t running on this Mac.', tone: 'error' })
    expect(statusWords(DEMO['not-running'].reading, 'linux', NOW).words).toBe('K5 Net isn’t running on this computer.')
  })
  it('the glyph and tooltip (design.md §1)', () => {
    // Before the shell's first answer the icon keeps what it shows (no error on first open).
    expect(glyph({ kind: 'waiting', detail: 'not asked yet' }, 'macos', NOW)).toBeNull()
    expect(glyph(DEMO['pop-on'].reading, 'macos', NOW)).toEqual({ glyph: 'on', tooltip: 'K5 Net: on as alpha' })
    for (const off of ['pop-off', 'pop-suspended', 'pop-cantreach', 'not-running']) {
      expect(glyph(DEMO[off].reading, 'macos', NOW)).toEqual({ glyph: 'off', tooltip: 'K5 Net: off' })
    }
    // While it reconnects the icon stays on (design.md §1).
    expect(glyph(DEMO['pop-recovering'].reading, 'macos', NOW)?.glyph).toBe('on')
  })
  it('reconnecting says since when after 30 s, and turns into can’t reach after 2 min', () => {
    const s = status({ hubs: [], peers: [] })
    const at = (up: number) => statusWords(read({ ...s, this_machine: { ...s.this_machine, up_seconds: up } }), 'macos', NOW).words
    expect(at(10)).toBe('Reconnecting…')
    expect(at(45)).toBe('Reconnecting since 9:11 PM…')
    expect(at(121)).toBe('Can’t reach the network.')
  })
  it('every path through one hub says so', () => {
    const s = status({ peers: peers().map((p): Peer => ({ ...p, path: { kind: 'relayed', via_hub: HUB2 } })) })
    expect(statusWords(read(s), 'macos', NOW).words).toBe('On the network, through hub-2')
  })
})

describe('the wording rules', () => {
  it('“Adding machines waits until it’s back” only when the signer runs on the hub that is down', () => {
    const s = status()
    if (s.hubs === 'unknown') throw new Error('hubs')
    const [h1, h2] = s.hubs
    expect(hubDownNote(h1, h2, 'unknown').text).toBe('hub-1 isn’t answering, so hub-2 took over.')
    expect(hubDownNote(h1, h2, null).text).not.toContain('Adding machines')
    expect(hubDownNote(h1, h2, HUB2).text).not.toContain('Adding machines')
    expect(hubDownNote(h1, h2, HUB1).text).toBe(
      'hub-1 isn’t answering, so hub-2 took over. Adding machines waits until it’s back.',
    )
  })

  it('“should be back within” only for the times design.md §2.2 lists as measured', () => {
    const all: Recovery[] = ['failover', 'suspension', 'machine_restart', 'hub_down', 'hub_restart', 'wake']
    expect(Object.fromEntries(all.map((r) => [r, backWithin(r)]))).toEqual({
      failover: 'should be back within about a second',
      suspension: 'should be back within seconds',
      machine_restart: 'should be back within 30 seconds',
      hub_down: 'should be back within about a second',
      hub_restart: 'should be back within 25 seconds',
      wake: null,
    })
    expect(hubRestartedNote('hub-1', 'hub-2')).toBe(
      'hub-1 restarted. Its connections should be back within 25 seconds; hub-2 carries them meanwhile.',
    )
  })

  it('no note claims a time the document doesn’t give', () => {
    for (const d of Object.values(DEMO)) {
      if (d.reading.kind !== 'status') continue
      for (const n of notes(d.reading.status, 'macos')) expect(n.text).not.toContain('should be back within')
    }
  })

  it('never the words design.md §9 rules out', () => {
    const said: string[] = []
    for (const d of Object.values(DEMO)) {
      said.push(statusWords(d.reading, 'macos', NOW).words)
      if (d.reading.kind !== 'status') continue
      const s = d.reading.status
      for (const p of s.peers) said.push(rowWords(p, s, NOW).words, checkAnswer(p, s, 'macos', NOW).headline)
    }
    for (const w of said) expect(w).not.toMatch(/FIPS|verified|formally proven|post-quantum secure|\bsecure\b|military-grade|unbreakable|RTT/)
  })
})

describe('rows (design.md §3.1)', () => {
  const s = status()
  const row = (n: string) => rowWords(byName(s, n), s, NOW)
  it('direct, same network; direct; through a hub; with their round trips', () => {
    expect(row('mini1')).toMatchObject({ shape: 'ok', words: 'Direct, same network', ms: '3 ms' })
    expect(row('build1')).toMatchObject({ shape: 'ok', words: 'Direct', ms: '12 ms' })
    expect(row('mini2')).toMatchObject({ shape: 'ok', words: 'Through hub-2', ms: '41 ms' })
  })
  it('a roaming machine not heard is grey; an always-on one is amber', () => {
    expect(row('bravo')).toMatchObject({ shape: 'absent', words: 'Last seen 2h ago', tone: 'dim' })
    expect(row('phone-b')).toMatchObject({ words: 'Last seen yesterday' })
    expect(row('mini3')).toMatchObject({ shape: 'warn', words: 'Not answering since 7:07 PM', tone: 'warn', look: true })
  })
  it('cut off, connecting, and unknown while off', () => {
    const cut = { ...byName(s, 'mini1'), state: 'suspended' as const }
    expect(rowWords(cut, s, NOW)).toMatchObject({ shape: 'cut', words: 'Cut off', tone: 'error' })
    expect(rowWords({ ...cut, state: 'connecting' }, s, NOW)).toMatchObject({ shape: 'connecting', words: 'Connecting…' })
    expect(rowWords({ ...cut, state: 'unknown' }, s, NOW).words).toBe('Not known')
  })
  it('the order: needing a look, answering always-on then by name, then roaming by last seen', () => {
    expect(ordered(s, NOW).map((p) => p.name)).toEqual(['mini3', 'build1', 'mini1', 'mini2', 'phone-a', 'bravo', 'phone-b'])
  })
  it('times', () => {
    expect(ago(30, NOW)).toBe('just now')
    expect(ago(120, NOW)).toBe('2 min ago')
    expect(ago(7200, NOW)).toBe('2h ago')
    expect(ago(86400 + 60, NOW)).toBe('yesterday')
    expect(ago(9 * 86400, NOW)).toBe('Nov 20')
  })
})

describe('check the connection (design.md §5)', () => {
  const s = status()
  const ans = (n: string) => checkAnswer(byName(s, n), s, 'macos', NOW)
  it('answers directly, and through a hub', () => {
    expect(ans('mini1').headline).toBe('mini1 answers directly, in 3 ms')
    expect(ans('mini2')).toEqual({
      shape: 'ok',
      headline: 'mini2 answers through hub-2, in 41 ms',
      next: 'If an app still can’t connect, it may not be running on mini2.',
    })
  })
  it('a roaming machine and an always-on one, quiet', () => {
    expect(ans('bravo')).toEqual({
      shape: 'absent',
      headline: 'bravo hasn’t been heard from since 7:12 PM.',
      next: 'It may be asleep, off or offline. It reconnects by itself when it’s back.',
    })
    expect(ans('mini3').headline).toBe('mini3 still isn’t answering')
  })
  it('says when: its time only from a second on', () => {
    expect([0, 1, 4].map(checkedJustNow)).toEqual(['Checked just now.', 'Checked just now, in 1 s.', 'Checked just now, in 4 s.'])
  })
  it('this machine off', () => {
    const off = status({ this_machine: { ...s.this_machine, on: false } })
    expect(checkAnswer(byName(off, 'mini1'), off, 'macos', NOW).headline).toBe('K5 Net is off on alpha.')
  })
})

describe('the clock', () => {
  it('AM and PM on a 12-hour clock, none on a 24-hour one', () => {
    const at = (h: number, m: number) => new Date(2026, 0, 1, h, m)
    expect([clock(at(9, 7), true), clock(at(0, 5), true), clock(at(12, 0), true), clock(at(21, 7), true)]).toEqual(['9:07 AM', '12:05 AM', '12:00 PM', '9:07 PM'])
    expect([clock(at(9, 7), false), clock(at(0, 5), false), clock(at(21, 7), false)]).toEqual(['9:07', '0:05', '21:07'])
  })
})

describe('the words a person reads', () => {
  it('say K5 Net; k5net is only in commands and addresses', () => {
    const said: string[] = []
    for (const d of Object.values(DEMO)) {
      const w = statusWords(d.reading, 'macos', NOW)
      said.push(w.words, w.sub ?? '', glyph(d.reading, 'macos', NOW)?.tooltip ?? '')
      if (d.reading.kind !== 'status') continue
      const s = d.reading.status
      for (const p of s.peers) said.push(rowWords(p, s, NOW).words, checkAnswer(p, s, 'macos', NOW).headline, checkAnswer(p, s, 'macos', NOW).next)
      said.push(networkLine(s, 'macos', NOW), generalCallout(s, null, 'macos', NOW)?.text ?? '')
    }
    for (const w of said) expect(w.replace(/`[^`]*`/g, '')).not.toMatch(/k5net/)
  })
})

describe('the pages’ words (layout.md)', () => {
  const at = { kind: 'status' as const }
  const all = (state: 'not_answering' | 'answering', s = status()): Status => ({ ...s, hubs: s.hubs === 'unknown' ? 'unknown' : s.hubs.map((h) => ({ ...h, state })) })

  it('Network’s line counts them all, this one too', () => {
    const s = status()
    expect(networkLine(s, 'macos', NOW)).toBe('8 machines. This Mac and 4 others are connected, 1 isn’t answering.')
    expect(networkLine({ ...s, peers: [byName(s, 'mini1')] }, 'macos', NOW)).toBe('2 machines. This Mac and 1 other are connected.')
    expect(networkLine({ ...s, peers: [byName(s, 'bravo')] }, 'linux', NOW)).toBe('2 machines. This computer is connected.')
    expect(networkLine({ ...s, peers: [] }, 'macos', NOW)).toBe('Only this Mac so far. To add a machine, ask whoever manages the network for its join command.')
    expect(networkLine({ ...s, this_machine: { ...s.this_machine, on: false } }, 'macos', NOW)).toBe('K5 Net is off on this Mac, so nothing here is known.')
  })

  it('a hub’s row; one hub down, all of them, and none', () => {
    const s = status()
    if (s.hubs === 'unknown') throw new Error('hubs')
    expect(hubLine(s.hubs[0])).toEqual({ shape: 'ok', words: 'Answering', tone: 'default', ms: '24 ms' })
    expect(hubsCallout(s)).toBeNull()
    expect(hubsCallout(hubDownStatus())).toEqual({ head: 'hub-1 isn’t answering', text: 'hub-2 took over, so your machines keep working. There’s nothing you need to do.', plain: true })
    // Every hub down stays amber.
    expect(hubsCallout(all('not_answering'))?.plain).toBeUndefined()
    expect(hubsCallout(all('not_answering'))?.head).toBe('Neither hub is answering')
    expect(hubsCallout(all('not_answering'))?.text).toContain('Direct connections keep working')
  })

  it('General’s one callout: every hub, then a machine by name, then several; one hub of two is none', () => {
    const s = status()
    expect(generalCallout(all('not_answering'), null, 'macos', NOW)).toMatchObject({ head: 'Neither hub is answering', label: 'See Network', go: 'network' })
    const mini3 = byName(s, 'mini3')
    expect(generalCallout(s, null, 'macos', NOW)).toEqual({
      head: 'mini3 isn’t answering',
      text: 'It went quiet at 7:07 PM. Your other machines are fine.',
      label: 'See mini3',
      go: 'network',
      machine: mini3.peer_id,
    })
    const two = { ...s, peers: s.peers.map((p) => (p.name === 'build1' ? { ...p, state: 'old_version' as const } : p)) }
    expect(generalCallout(two, null, 'macos', NOW)).toMatchObject({ head: '2 machines need a look', text: 'build1 and mini3.' })
    const quiet = { ...hubDownStatus(), peers: hubDownStatus().peers.filter((p) => p.name !== 'mini3') }
    expect(generalCallout(quiet, null, 'macos', NOW)).toBeNull()
    expect(generalCallout({ ...s, this_machine: { ...s.this_machine, on: false } }, null, 'macos', NOW)).toBeNull()
  })

  it('a tab says what needs a look, and nothing otherwise', () => {
    const s = status()
    const says = (tab: 'general' | 'network' | 'health', x: Status) => tabFlag(tab, { ...at, status: x }, null, NOW)?.words ?? null
    expect((['general', 'network', 'health'] as const).map((t) => says(t, s))).toEqual([null, '1 not answering', null])
    expect(says('network', all('not_answering'))).toBe('2 hubs down')
    expect(says('network', { ...hubDownStatus(), peers: [] })).toBe('1 hub down')
    expect(says('general', { ...s, this_machine: { ...s.this_machine, on: false } })).toBe('Off')
    expect(tabFlag('general', { kind: 'waiting', detail: '' }, null, NOW)?.words).toBe('Checking…')
    expect(tabFlag('general', { kind: 'not_running', detail: '' }, null, NOW)).toEqual({ words: 'Not running', tone: 'error' })
    expect(tabFlag('network', { kind: 'not_running', detail: '' }, null, NOW)).toBeNull()
  })

  it('a machine’s path, traffic and last contact', () => {
    const s = status()
    expect(pathLine(byName(s, 'mini1'), s)).toEqual({ words: 'Direct, same network' })
    expect(pathLine(byName(s, 'mini2'), s)).toMatchObject({ words: 'Through hub-2', hint: expect.stringContaining('no direct path') })
    expect(trafficLine(byName(s, 'mini1'))).toMatch(/^Sent .*, received .* since K5 Net started$/)
    const last = (seen: number | 'unknown') => lastContactAt({ ...byName(s, 'bravo'), last_seen_s: seen }, NOW)
    expect([last(30), last(7200), last(9 * 86400), last('unknown')]).toEqual(['Just now', 'Today, 7:12 PM', 'Nov 20, 9:12 PM', 'Not since K5 Net started here'])
  })

  it('the signer while its heartbeat is unknown: “Not known yet. Nothing to do.”, grey ○, and what it is', () => {
    expect(signerLine(status())).toEqual({
      shape: 'absent',
      words: 'Not known yet. Nothing to do.',
      hint: 'It approves changes to the network, and shows here once a hub reports it.',
    })
    const s = status()
    expect(signerLine({ ...s, network: { ...s.network, signer_heartbeat_age_s: 40 } }).words).toBe('Last heartbeat 40 s ago')
  })
})

describe('doctor’s checks in plain names', () => {
  const RESTART_MAC = '`sudo launchctl kickstart -k system/dev.k5net.daemon`'
  const RUN = 'restart K5 Net. In Terminal on this Mac, run:'
  const READY = { ready: true, stopped: false, frozen: false }
  type Over = Record<string, ['warn' | 'fail', string]>
  /** Doctor's document: every check passing but the ones named, with doctor's own words. */
  const doc = (over: Over = {}, node: Doctor['node'] = READY, extra: string[] = []): Doctor => ({
    contract: 'k5net.app.doctor',
    version: 1,
    ok: true,
    checks: ['daemon', 'unit', 'tunnel', 'interface', 'names block', 'peers', 'roster', 'access rules', 'pacing', 'sockets', ...extra].map((check) => ({
      check,
      state: over[check]?.[0] ?? 'ok',
      detail: over[check]?.[1] ?? 'utun10 index Some(33) (policy §3.3)',
    })),
    node,
  })
  const S = { ...status(), peers: [] }
  const first = (d: Doctor, s: Status = S, p: 'macos' | 'linux' = 'macos') => plainChecks(d, p, s)[0]

  it('all pass: one line for the traffic settings, and no count of doctor’s own', () => {
    const c = plainChecks(doc(), 'macos', S)
    expect(c.map((x) => x.name)).toEqual([
      'K5 Net is running',
      'K5 Net starts with this Mac',
      'The connection is up',
      'Machine names work',
      'The list of machines is loaded',
      'The rules on who can connect are set',
      'Traffic settings are normal',
    ])
    expect(healthLine(c, 'macos', false)).toMatchObject({ words: 'Every check on this Mac passed', shape: 'ok' })
    expect(tabFlag('health', { kind: 'status', status: S }, doc(), NOW)).toBeNull()
    expect(generalCallout(S, doc(), 'macos', NOW)).toBeNull()
  })

  it('never doctor’s own words: whatever fails, and in every line', () => {
    const own = 'utun10 index Some(33): run `k5net down` (control §7)'
    const more = ['route', 'route clash', 'key file', 'approver folder', 'relay hub']
    for (const check of doc({}, READY, more).checks.map((c) => c.check)) {
      const d = doc({ [check]: ['fail', own] }, READY, more)
      const c = plainChecks(d, 'macos', S).filter((x) => x.look)
      expect(c, check).toHaveLength(1)
      expect(`${c[0].name} ${c[0].detail}`, check).not.toMatch(/utun|Some\(|§|PRD/)
      expect(c[0].detail, check).not.toBe('')
    }
  })

  it('the default line, and no restart, for what a restart doesn’t mend: starting with the Mac is one', () => {
    for (const [check, name] of [
      ['unit', 'K5 Net may not start with this Mac'],
      ['daemon', 'K5 Net has a problem'],
      ['interface', 'The connection has a problem'],
      ['pacing', 'A traffic setting needs a look: pacing'],
    ]) {
      expect(first(doc({ [check]: ['warn', 'x'] }))).toMatchObject({ name, look: true, detail: SEND_RESULTS })
    }
    expect(first(doc({ 'moon phase': ['fail', 'x'] }, READY, ['moon phase']))).toMatchObject({ name: 'Another check needs a look: moon phase', detail: SEND_RESULTS })
    expect(plainChecks(doc({}, READY, ['moon phase']), 'macos', S).map((x) => x.name)).toContain('Moon phase')
    expect(SEND_RESULTS).toBe('Open Details, press Copy results, and send them to whoever manages the network.')
  })

  it('the list that hasn’t loaded, or whose control plane stopped: a restart', () => {
    for (const [over, node] of [
      [{ roster: ['warn', 'not ready'], peers: ['warn', 'none admitted yet'] }, { ready: false, stopped: false, frozen: false }],
      [{ roster: ['fail', 'the node stopped'] }, { ready: true, stopped: true, frozen: true }],
    ] as [Over, Doctor['node']][]) {
      expect(first(doc(over, node))).toMatchObject({ name: 'The list of machines hasn’t loaded', detail: `To load it, ${RUN}\n${RESTART_MAC}` })
    }
  })

  it('a frozen network is its own case: on hold, by doctor’s flag and not its words, and never a restart', () => {
    const d = doc({ roster: ['warn', 'any words at all'] }, { ready: true, stopped: false, frozen: true })
    expect(first(d)).toEqual({
      name: 'Changes to the network are on hold',
      shape: 'warn',
      tone: 'warn',
      look: true,
      detail: 'Everything that’s connected keeps working. Do this today: open Details, press Copy results, and send them to whoever manages the network.',
    })
    expect(tabFlag('health', { kind: 'status', status: S }, d, NOW)).toEqual({ words: '1 check', tone: 'warn' })
    // The same words with no such flag are a list that hasn't loaded.
    expect(first(doc({ roster: ['warn', 'any words at all'] })).name).toBe('The list of machines hasn’t loaded')
  })

  it('rules that haven’t arrived: what it means, then a restart; a development build says it has none', () => {
    expect(first(doc({ 'access rules': ['warn', 'x'] }))).toMatchObject({
      name: 'The rules on who can connect haven’t arrived',
      detail: `Nothing can connect to or from this Mac over K5 Net until they do. To ask for them again, ${RUN}\n${RESTART_MAC}`,
    })
    const dev: Status = { ...S, daemon: { ...S.daemon, control_plane: 'none' } }
    const c = first({ ...doc({ 'access rules': ['warn', 'x'] }), node: undefined }, dev)
    expect(`${c.name} ${c.detail}`).not.toMatch(/arrived|Nothing can connect/)
  })

  it('only switched off: how to turn it on, by the app’s switch or by the command, and never a restart', () => {
    const off = (can_switch: boolean): Status => ({ ...S, this_machine: { ...S.this_machine, on: false, can_switch } })
    const d = doc({ tunnel: ['warn', 'the tunnel is down: run `k5net up`'] })
    expect(first(d, off(true)).detail).toBe('K5 Net is off. Turn it on in General.')
    expect(first(d, off(false)).detail).toBe('K5 Net is off. To turn it on, run this in Terminal on this Mac:\n`sudo k5net up`')
    // On, and still wrong: not that.
    expect(first(d, S).detail).toBe(SEND_RESULTS)
  })

  it('names that don’t work: the restart, then doctor’s reason only when a person can read it', () => {
    const fix = `Use a machine’s address for now. To fix it, ${RUN}\n${RESTART_MAC}`
    const why = (detail: string) => first(doc({ 'names block': ['warn', detail] }))
    expect(why('not written: no root helper')).toMatchObject({ name: 'Machine names don’t work on this Mac', detail: `${fix}\nThe reason given: no root helper` })
    for (const raw of [
      'not written: /etc/hosts: Permission denied (os error 13)',
      'not written: the block’s line 3: `x` is not a name',
      'not written: two members are named `mini`',
      '6 name(s) given, but /etc/hosts does not hold that block yet',
    ]) {
      expect(why(raw).detail, raw).toBe(fix)
    }
  })

  it('on Linux: this computer, and its own command', () => {
    expect(first(doc({ roster: ['warn', 'x'] }), S, 'linux').detail).toBe('To load it, restart K5 Net. In Terminal on this computer, run:\n`sudo systemctl restart k5net`')
  })

  it('General’s callout, in order: can’t reach, every hub, on hold, machines, other checks', () => {
    const s = status()
    const frozen = doc({ roster: ['warn', 'x'], unit: ['warn', 'x'] }, { ready: true, stopped: false, frozen: true })
    // A frozen network and a machine that isn't answering: the frozen one.
    expect(generalCallout(s, null, 'macos', NOW)?.head).toBe('mini3 isn’t answering')
    expect(generalCallout(s, frozen, 'macos', NOW)).toEqual({
      head: 'Changes to the network are on hold',
      text: 'Everything that’s connected keeps working. Do this today: open Details, press Copy results, and send them to whoever manages the network.',
      label: 'See Health',
      go: 'health',
    })
    const hubless: Status = { ...s, hubs: s.hubs === 'unknown' ? 'unknown' : s.hubs.map((h) => ({ ...h, state: 'not_answering' as const })) }
    expect(generalCallout(hubless, frozen, 'macos', NOW)?.head).toBe('Neither hub is answering')
    // Nothing to press there, so no button.
    expect(generalCallout({ ...hubless, peers: [] }, frozen, 'macos', NOW)).toEqual({
      head: 'This Mac can’t reach the network',
      text: 'Neither hub is answering. Check that this Mac is online first. If it is, K5 Net reconnects by itself. If this stays, tell whoever manages the network.',
      go: 'network',
    })
    // A machine before any other check; the check when nothing else is wrong.
    const unit = doc({ unit: ['warn', 'x'] })
    expect(generalCallout(s, unit, 'macos', NOW)?.head).toBe('mini3 isn’t answering')
    expect(generalCallout(S, unit, 'macos', NOW)).toEqual({ head: '1 check on this Mac needs a look', text: 'K5 Net may not start with this Mac.', label: 'See Health', go: 'health' })
  })
})

describe('a daemon from before `idle`', () => {
  const NEW = status()
  const mini3 = byName(NEW, 'mini3')
  const OLD: [string, Status][] = [
    ['its names from the hosts file', { ...NEW, names_from: 'hosts' }],
    ['no names at all', { ...nameless(NEW) }],
  ]

  it.each(OLD)('says “Not connected right now” for cant_reach, in grey, and no problem anywhere: %s', (_, s) => {
    expect(olderDaemon(s)).toBe(true)
    const p = s.peers.find((x) => x.peer_id === mini3.peer_id)!
    expect(p.state).toBe('cant_reach')
    expect(rowWords(p, s, NOW)).toEqual({ shape: 'absent', words: 'Not connected right now', ms: '', tone: 'dim', look: false })
    expect(checkAnswer(p, s, 'macos', NOW)).toMatchObject({ shape: 'absent', next: 'It may only be idle. K5 Net connects as soon as something on this machine needs it.' })
    expect(networkLine(s, 'macos', NOW)).not.toMatch(/answering/)
    expect(tabFlag('network', { kind: 'status', status: s }, null, NOW)).toBeNull()
    expect(generalCallout(s, null, 'macos', NOW)).toBeNull()
  })

  it('a new daemon’s cant_reach is a problem, and its idle isn’t', () => {
    expect(olderDaemon(NEW)).toBe(false)
    expect(rowWords(mini3, NEW, NOW)).toMatchObject({ shape: 'warn', words: 'Not answering since 7:07 PM', look: true })
    expect(generalCallout(NEW, null, 'macos', NOW)?.head).toBe('mini3 isn’t answering')
    const idle = { ...mini3, state: 'idle' as const }
    expect(rowWords(idle, NEW, NOW)).toMatchObject({ shape: 'absent', words: 'Idle, connects when needed', look: false })
    // `idle` itself is proof of a new one, whatever its names say.
    expect(olderDaemon({ ...nameless(NEW), peers: [idle] })).toBe(false)
    // No control plane is a development build, not an old daemon.
    expect(olderDaemon({ ...nameless(NEW), daemon: { ...NEW.daemon, control_plane: 'none' } })).toBe(false)
  })
})

function hubDownStatus(): Status {
  const r = DEMO['health-hub-down'].reading
  if (r.kind !== 'status') throw new Error('a document')
  return r.status
}

describe('can’t reach the network (design.md, Build 1 decisions)', () => {
  const r = DEMO['pop-cantreach'].reading
  if (r.kind !== 'status') throw new Error('a document')
  const s = r.status
  it('the status, and the second sentence only when the daemon can tell which', () => {
    expect(cantReachWords('unknown', 'macos')).toBe('Can’t reach the network.')
    expect(cantReachWords('internet_works', 'macos')).toBe(
      'Can’t reach the network. Other apps’ internet seems to work, so the hubs may be down.',
    )
    expect(cantReachWords('offline', 'macos')).toBe('Can’t reach the network. This Mac seems to be offline.')
    expect(cantReachWords('offline', 'linux')).toBe('Can’t reach the network. This computer seems to be offline.')
    // Version 1 of the document can't tell, so the app says only the first.
    expect(statusWords(r, 'macos', NOW).words).toBe('Can’t reach the network.')
  })
  it('no both-hubs-down note while the status says it', () => {
    expect(cantReachHere(s)).toBe(true)
    expect(notes(s, 'macos')).toEqual([])
  })
  it('the both-hubs-down note while a machine still answers directly', () => {
    const one = { ...s, peers: s.peers.map((p): Peer => (p.name === 'mini1' ? { ...p, state: 'connected', path: { kind: 'direct_lan', via_hub: null }, rtt_ms: 3 } : p)) }
    expect(statusWords(read(one), 'macos', NOW).words).toBe('On the network')
    expect(notes(one, 'macos').map((n) => n.tone)).toEqual(['warn'])
    expect(notes(one, 'macos')[0].text).toMatch(/^Neither hub is answering\. Direct connections keep working/)
  })
  it('every row stays grey, “Last seen …”, always-on machines too', () => {
    for (const p of s.peers) {
      expect(rowWords(p, s, NOW), p.name as string).toMatchObject({ shape: 'absent', tone: 'dim', look: false, words: 'Last seen 15 min ago' })
    }
    // The same document while this machine still reaches a hub: the always-on ones are amber.
    const reached = { ...s, hubs: status().hubs }
    expect(rowWords(byName(reached, 'mini3'), reached, NOW)).toMatchObject({ shape: 'warn', look: true })
  })
})

describe('the main window while the daemon isn’t running (Build 1 decisions)', () => {
  const r = DEMO['not-running'].reading
  it('the sidebar says “Not running”', () => {
    expect(sideStatus(r, 'macos', NOW)).toMatchObject({ words: 'Not running', tone: 'error' })
    // Elsewhere the status is the whole sentence.
    expect(sideStatus(DEMO['pop-on'].reading, 'macos', NOW).words).toBe('On the network')
  })
  it('one centred message and its hint, the command in backticks', () => {
    expect(notRunningMain('macos')).toEqual({
      words: 'K5 Net isn’t running on this Mac.',
      hint: 'It starts by itself when the Mac starts. To start it now, run this in Terminal on this Mac:',
      command: 'sudo launchctl kickstart -k system/dev.k5net.daemon',
    })
    expect(notRunningMain('linux')).toEqual({
      words: 'K5 Net isn’t running on this computer.',
      hint: 'It starts by itself when the computer starts. To start it now, run this in Terminal on this computer:',
      command: 'sudo systemctl restart k5net',
    })
  })
})

describe('commands are set apart (design.md §10: mono for commands)', () => {
  it('a text splits at its backticks', () => {
    expect(codeParts('To turn it on: `sudo k5net up`')).toEqual([
      { text: 'To turn it on: ', code: false },
      { text: 'sudo k5net up', code: true },
    ])
    expect(codeParts('restart k5net on it: `sudo k5net up`.')).toEqual([
      { text: 'restart k5net on it: ', code: false },
      { text: 'sudo k5net up', code: true },
      { text: '.', code: false },
    ])
    expect(codeParts('no command')).toEqual([{ text: 'no command', code: false }])
  })
  it('one that doesn’t answer: both systems’ restart commands, named, each on its own line; never `k5net up`', () => {
    const s = status()
    // `k5net up` brings the tunnel up in a daemon that runs; it can't start one.
    expect(checkAnswer(byName(s, 'mini3'), s, 'macos', NOW).next.split('\n')).toEqual([
      'Check that it’s on and online. If it is, restart K5 Net there. In Terminal on mini3, run:',
      'On a Mac',
      '`sudo launchctl kickstart -k system/dev.k5net.daemon`',
      'On Linux',
      '`sudo systemctl restart k5net`',
    ])
  })
})

describe('names while the roster’s names are unknown', () => {
  it('the popover shows just the eight hex digits; elsewhere “machine …”', () => {
    const p = nameless(status()).peers[0]
    expect(shortName(p)).toBe(p.peer_id.slice(0, 8))
    expect(machineName(p)).toBe(`machine ${p.peer_id.slice(0, 8)}`)
    expect(shortName(status().peers[0])).toBe('mini3')
  })
})
