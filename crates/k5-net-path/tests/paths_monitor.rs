//! The real [`PathManager`] judged by the paths model's monitor
//! (`model/checker/paths_check.py`, its class `Monitor`).
//!
//! The checker writes random walks (`paths_check.py --walks FILE`): sequences of the
//! events a path manager is given, one line each, in the trace format of the checker's
//! header, each sequence after a `RESET` line. Its rule model's own outputs are kept in
//! the file as comments (`# > ...`). This test puts each walk's input lines through a
//! real `PathManager`, as the data loop would, and writes what the manager does as the
//! `>` lines of the same format, with the input lines it took, to a trace file;
//! `scripts/paths-monitor.sh` then runs `paths_check.py --monitor` on that trace, which
//! judges PA1 to PA4 and PA8 from the trace alone. Any violation is a finding against the
//! manager (or against this mapping), never something to tune away.
//!
//! **How each input line is mapped** onto the manager's alphabet:
//!
//! | Line | The manager is given |
//! |---|---|
//! | `IAMHUB` | a manager made with `Config { hub: true }` |
//! | `T <ms>` | [`PathManager::tick`] at each of its deadlines up to `<ms>` (each written as a `T` line of its own), then the clock at `<ms>`; then, for each peer with a normal session, an IP packet to send (`IPOUT`, [`PathManager::send_data`] on lane 0) |
//! | `LOCALS <addr> ...` | [`Input::Locals`]: each address on lane 0, a normal interface, a /24 |
//! | `HUB <peer> <addr>` | [`Input::PeerUp`] as a hub with that roster address |
//! | `PEERUP`, `PEERGONE` | [`Input::PeerUp`] as a member, [`Input::PeerGone`] |
//! | `SESSUP <peer> <sid> normal\|limited [resp=<addr>]` | [`Input::SessionUp`] (`Normal`, or `Restricted` for limited), one lane; with `resp=`, then [`Input::RespFrom`] from that address |
//! | `SESSDOWN` | [`Input::SessionDown`] |
//! | `RELAYUP`, `RELAYDOWN` | [`Input::RelayUp`] (lane 0, through the walk's hub, 1232 bytes), [`Input::RelayDown`] |
//! | `CAND <peer> <sid> <gen> <addr> ...` | [`Input::Control`] with a `CAND` of that generation, each address a host record of lane 0 |
//! | `REQ <peer> <sid> <from> <ctr> <token>` | [`Input::Probe`]: a smallest request with a token of its own, from `<from>` |
//! | `RESP <peer> <sid> <from> <token> <observed>` | [`Input::Probe`]: a response seeing `<observed>`. Its token is the rule model's (the walk was made against the model's requests, kept as comments), so it is matched to this manager's own: to its latest request on the same path (`<to>` of the model's request, in the table of `<sid>`) that is outstanding if the model's was, or one that is no longer outstanding if the model's was late; with none, or for a token the model never sent, a token nobody sent. A response to a request on the relayed path comes on the relayed path. |
//! | `PACKET <peer> <sid> <from>` | [`Input::Packet`]: an IP packet from `<from>` |
//! | `# > INIT <peer> ...` (the model began a handshake) | [`PathManager::init_targets`] once, its targets written as `> INIT` lines |
//!
//! **No `REFLEX`.** The trace format has no such line: the monitor works the hub-reported
//! address out from the hubs' responses in the trace, as the manager does (§7.1). A walk
//! that still has one fails the test.
//!
//! **What the manager does is written as:** a request `> REQ` (its plaintext size), a
//! response `> RESP` (with the request's counter and token), an IP packet `> DATA` (the
//! route's path and, during failover, its duplicate), a control frame `> CONTROL <to>`
//! and its own list `> CAND <to> <addr>...` (both sent through
//! [`PathManager::send_control`], each line once for the path it went on and once for its
//! duplicate during failover, after any request the silent-path rule sent with it; one
//! it refuses waits, as [`Input::ControlWaiting`] tells it, and is tried again after each
//! line), `> INIT`, `> HINT`, `> NOHINT`.
//!
//! **Liveness too.** After each tick the manager's next deadline must be later than the
//! one it acted on (the data loop would otherwise run it again at once, without end). A
//! walk that reaches one stops there; the test writes the trace of every walk, then
//! prints the shortest such walk it can find (cut after that line, then each line
//! dropped that keeps it) with what the manager did, and fails.
//!
//! Compiled only with the `paths-monitor` feature: a plain `cargo test` has no walks
//! file. With the feature, it needs `K5NET_PATHS_WALKS` (the walks) and
//! `K5NET_PATHS_TRACE` (where the trace goes); without them it fails, so it never passes
//! by not running.
#![cfg(feature = "paths-monitor")]

use std::collections::BTreeMap;
use std::fmt::Write as _;

use k5net_path::addr::Addr;
use k5net_path::model::Rng;
use k5net_path::wire::{self, Cand, Probe, Record};
use k5net_path::*;

/// A request is outstanding this long (§2), as the monitor's `TOKEN_MS`.
const TOKEN_MS: u64 = 3000;
/// The lane-0 relayed path's starting size (Relay §5).
const RELAY_SIZE: usize = 1232;
/// An IP packet's K5P length, for `send_data`.
const IP_LEN: usize = 132;

fn parse_addr(s: &str) -> Addr {
    let (ip, port) = s
        .rsplit_once(':')
        .unwrap_or_else(|| panic!("an address: {s}"));
    let o: Vec<u8> = ip
        .split('.')
        .map(|x| x.parse().unwrap_or_else(|_| panic!("an IPv4 address: {s}")))
        .collect();
    assert_eq!(o.len(), 4, "an IPv4 address: {s}");
    Addr::v4([o[0], o[1], o[2], o[3]], port.parse().expect("a port"))
}

fn show(a: &Addr) -> String {
    format!("{a:?}")
}

/// One request this manager sent.
#[derive(Clone, Debug)]
struct Sent {
    name: String,
    token: [u8; 8],
    tag: [u8; 4],
    len: usize,
    session: u32,
    to: String,
    at: u64,
}

/// One walk's machine and the names it uses.
struct Replay {
    pm: Option<PathManager>,
    hub: bool,
    rng: Rng,
    now: u64,
    trace: String,
    /// Peer names, sessions and relays.
    peers: BTreeMap<String, PeerId>,
    names: BTreeMap<PeerId, String>,
    sessions: BTreeMap<String, (u32, String, bool, u64)>,
    order: u64,
    sids: BTreeMap<u32, String>,
    relays: BTreeMap<String, RelayId>,
    hub_peer: Option<PeerId>,
    locals: Vec<(Addr, LocalId)>,
    next_local: u16,
    /// Requests received: token bytes to (counter, token) of the line.
    asked: BTreeMap<[u8; 8], (String, String)>,
    next_token: u64,
    /// This manager's requests, and the rule model's (from the comments).
    mine: Vec<Sent>,
    theirs: BTreeMap<String, (String, String, u64)>,
    /// Control frames waiting for a path: (peer, session, ctype, body, the manager was
    /// told it waits).
    waiting: Vec<(PeerId, u32, u8, Vec<u8>, bool)>,
    in_init: Option<String>,
    counts: BTreeMap<&'static str, u64>,
    /// A deadline that tick did not act on, if one came: the walk stops there.
    stuck: Option<u64>,
}

impl Replay {
    fn new(seed: u64) -> Replay {
        Replay {
            pm: None,
            hub: false,
            rng: Rng(seed),
            now: 0,
            trace: String::new(),
            peers: BTreeMap::new(),
            names: BTreeMap::new(),
            sessions: BTreeMap::new(),
            order: 0,
            sids: BTreeMap::new(),
            relays: BTreeMap::new(),
            hub_peer: None,
            locals: Vec::new(),
            next_local: 1,
            asked: BTreeMap::new(),
            next_token: 1,
            mine: Vec::new(),
            theirs: BTreeMap::new(),
            waiting: Vec::new(),
            in_init: None,
            counts: BTreeMap::new(),
            stuck: None,
        }
    }

    fn count(&mut self, k: &'static str) {
        *self.counts.entry(k).or_default() += 1;
    }

    fn line(&mut self, l: &str) {
        self.trace.push_str(l);
        self.trace.push('\n');
    }

    fn pm(&mut self) -> &mut PathManager {
        let hub = self.hub;
        self.pm.get_or_insert_with(|| {
            PathManager::new(Config {
                hub,
                ..Config::default()
            })
        })
    }

    fn peer(&mut self, name: &str) -> PeerId {
        if let Some(p) = self.peers.get(name) {
            return *p;
        }
        let mut id = [0u8; 16];
        id[0] = 0x50;
        id[1] = self.peers.len() as u8 + 1;
        id[2..2 + name.len().min(14)].copy_from_slice(&name.as_bytes()[..name.len().min(14)]);
        self.peers.insert(name.to_string(), id);
        self.names.insert(id, name.to_string());
        id
    }

    fn name_of(&self, p: &PeerId) -> String {
        self.names.get(p).cloned().unwrap_or_else(|| "?".into())
    }

    fn session(&mut self, sid: &str, peer: &str, normal: bool) -> u32 {
        if let Some(s) = self.sessions.get(sid) {
            return s.0;
        }
        let n = 0x100 + self.sids.len() as u32;
        self.order += 1;
        self.sessions
            .insert(sid.to_string(), (n, peer.to_string(), normal, self.order));
        self.sids.insert(n, sid.to_string());
        n
    }

    /// The number for a session name that is not up: the last one it had if it has
    /// ended, and one no session is ever given if it has not begun.
    fn number_not_up(&self, sid: &str) -> u32 {
        self.sids
            .iter()
            .filter(|(_, s)| s.as_str() == sid)
            .map(|(&n, _)| n)
            .max()
            .unwrap_or(0xdead_0000)
    }

    fn sid_name(&self, n: u32) -> String {
        self.sids
            .get(&n)
            .cloned()
            .unwrap_or_else(|| format!("s{n}"))
    }

    fn l0(&self) -> LocalId {
        self.locals.first().map_or(LocalId(1), |l| l.1)
    }

    fn via_of(&self, peer: &str, s: &str) -> Via {
        if s == "relay" {
            Via::Relayed(*self.relays.get(peer).unwrap_or(&RelayId(0)))
        } else {
            Via::Direct {
                local: self.l0(),
                remote: parse_addr(s),
            }
        }
    }

    fn to_of(via: &Via) -> String {
        match via {
            Via::Direct { remote, .. } => show(remote),
            Via::Relayed(_) => "relay".into(),
        }
    }

    /// The newest normal session of a peer that is up.
    fn normal_of(&self, peer: &str) -> Option<u32> {
        self.sessions
            .values()
            .filter(|s| s.1 == peer && s.2)
            .max_by_key(|s| s.3)
            .map(|s| s.0)
    }

    /// The table a session's packets belong to, by the monitor's rule.
    fn table_of(&self, sid: &str) -> Option<(String, Option<String>)> {
        let s = self.sessions.get(sid)?;
        Some((s.1.clone(), (!s.2).then(|| sid.to_string())))
    }

    fn handle(&mut self, i: Input<'_>) {
        let now = self.now;
        let mut out = Vec::new();
        let mut rng = self.rng.clone();
        self.pm().handle(i, now, &mut rng, &mut out);
        self.rng = rng;
        self.act(out);
    }

    /// Writes what the manager asked for, and does what the data loop would.
    fn act(&mut self, acts: Vec<Action>) {
        for a in acts {
            self.write_action(a);
        }
        self.flush_controls();
    }

    /// Writes one action; a control frame joins the frames waiting to be sent.
    fn write_action(&mut self, a: Action) {
        match a {
            Action::SendProbe {
                peer,
                session,
                via,
                probe,
                ..
            } => {
                let (p, s, to) = (
                    self.name_of(&peer),
                    self.sid_name(session),
                    Self::to_of(&via),
                );
                match probe {
                    Probe::Request { token, tag, len } => {
                        let name = format!("r{}", self.mine.len() + 1);
                        self.line(&format!("> REQ {p} {s} {to} {name} {len}"));
                        self.mine.push(Sent {
                            name,
                            token,
                            tag,
                            len,
                            session,
                            to,
                            at: self.now,
                        });
                        self.count("out REQ");
                    }
                    Probe::Response {
                        token, observed, ..
                    } => {
                        let (ctr, tok) = self
                            .asked
                            .get(&token)
                            .cloned()
                            .unwrap_or_else(|| ("?".into(), "unknown-token".into()));
                        self.line(&format!(
                            "> RESP {p} {s} {to} {ctr} {tok} {}",
                            show(&observed)
                        ));
                        self.count("out RESP");
                    }
                }
            }
            Action::SendControl {
                peer,
                session,
                ctype,
                body,
            } => self.waiting.push((peer, session, ctype, body, false)),
            Action::WriteHint { peer, hint } => {
                let p = self.name_of(&peer);
                self.line(&format!("> HINT {p} {}", show(&hint.addr)));
                self.count("out HINT");
            }
            Action::EraseHint { peer } => {
                let p = self.name_of(&peer);
                self.line(&format!("> NOHINT {p}"));
                self.count("out NOHINT");
            }
            Action::SmallPath { .. } | Action::Delivery { .. } | Action::LaneRecord { .. } => {}
        }
    }

    /// Sends each waiting control frame that now has a path (§3). One with none waits,
    /// and the manager is told so the first time ([`Input::ControlWaiting`]); one whose
    /// session is gone is dropped. What telling it does is written after the pass.
    fn flush_controls(&mut self) {
        let mut keep = Vec::new();
        let mut later = Vec::new();
        for (peer, session, ctype, body, told) in std::mem::take(&mut self.waiting) {
            let now = self.now;
            let mut sent = Vec::new();
            let mut rng = self.rng.clone();
            let r =
                self.pm()
                    .send_control(&peer, session, Sending::Control, now, &mut rng, &mut sent);
            self.rng = rng;
            // A request the silent-path rule sent (§4, d9) goes before the frame.
            for a in sent {
                self.write_action(a);
            }
            match r {
                Ok(route) => {
                    let (p, s) = (self.name_of(&peer), self.sid_name(session));
                    // During failover the frame goes on both paths (§5).
                    for send in std::iter::once(route.primary).chain(route.duplicate) {
                        let to = Self::to_of(&send.via);
                        if ctype == wire::CTYPE_CAND {
                            let c = Cand::parse(&body).expect("the manager's own CAND parses");
                            let mut l = format!("> CAND {p} {s} {to}");
                            for r in &c.records {
                                let _ = write!(l, " {}", show(&r.addr));
                            }
                            self.line(&l);
                            self.count("out CAND");
                        } else {
                            self.line(&format!("> CONTROL {p} {s} {to}"));
                            self.count("out CONTROL");
                        }
                    }
                }
                Err(Refused::Unknown) => self.count("control frames dropped: session gone"),
                Err(_) => {
                    if !told {
                        let mut out = Vec::new();
                        let mut rng = self.rng.clone();
                        self.pm().handle(
                            Input::ControlWaiting { peer, session },
                            now,
                            &mut rng,
                            &mut out,
                        );
                        self.rng = rng;
                        later.extend(out);
                        self.count("control frames that waited for a path");
                    }
                    keep.push((peer, session, ctype, body, true));
                }
            }
        }
        for a in later {
            self.write_action(a);
        }
        keep.append(&mut self.waiting);
        self.waiting = keep;
    }

    fn ipout(&mut self) {
        let peers: Vec<String> = self.peers.keys().cloned().collect();
        for p in peers {
            let Some(s) = self.normal_of(&p) else {
                continue;
            };
            let id = self.peers[&p];
            self.line(&format!("IPOUT {p}"));
            self.count("in IPOUT");
            let now = self.now;
            let mut out = Vec::new();
            let mut rng = self.rng.clone();
            let r = self.pm().send_data(&id, 0, IP_LEN, now, &mut rng, &mut out);
            self.rng = rng;
            if let Ok(route) = r {
                let sid = self.sid_name(s);
                for send in std::iter::once(route.primary).chain(route.duplicate) {
                    let to = Self::to_of(&send.via);
                    self.line(&format!("> DATA {p} {sid} {to}"));
                    self.count("out DATA");
                }
            }
            self.act(out);
        }
    }

    fn tick_to(&mut self, t: u64) {
        loop {
            let now = self.now;
            let Some(d) = self.pm().next_deadline(now) else {
                break;
            };
            if d > t {
                break;
            }
            let d = d.max(self.now);
            if d > self.now {
                self.now = d;
                self.line(&format!("T {d}"));
            }
            let mut out = Vec::new();
            let mut rng = self.rng.clone();
            self.pm().tick(d, &mut rng, &mut out);
            self.rng = rng;
            self.act(out);
            let next = self.pm().next_deadline(d);
            if next.is_some_and(|x| x <= d) {
                // A deadline that tick does not act on: the data loop would run tick again
                // at once, without end (a finding against the manager, reported; this walk
                // goes no further).
                self.stuck = Some(d);
                self.count("deadlines that tick does not act on (walk stopped)");
                return;
            }
        }
        if t > self.now {
            self.now = t;
        }
        self.line(&format!("T {t}"));
    }

    /// One response line of the walk, matched to this manager's own requests.
    fn response(&mut self, w: &[&str]) {
        let (p, sid, from, token, observed) = (w[1], w[2], w[3], w[4], w[5]);
        let Some(&(session, _, _, _)) = self.sessions.get(sid) else {
            self.count("RESP on no session: skipped");
            return;
        };
        let table = self.table_of(sid);
        let model = self.theirs.get(token).cloned();
        let pick = model.as_ref().and_then(|(msid, mto, mat)| {
            let live = self.now.saturating_sub(*mat) <= TOKEN_MS;
            let mtable = self.table_of(msid).or_else(|| table.clone());
            self.mine
                .iter()
                .rev()
                .find(|s| {
                    &s.to == mto
                        && self.table_of(&self.sid_name(s.session)) == mtable
                        && (self.now.saturating_sub(s.at) <= TOKEN_MS) == live
                })
                .cloned()
        });
        let via_relay = model.as_ref().is_some_and(|m| m.1 == "relay");
        let via = if via_relay {
            self.via_of(p, "relay")
        } else {
            self.via_of(p, from)
        };
        let (tok, tag, len, name) = match &pick {
            Some(s) => (s.token, s.tag, s.len, s.name.clone()),
            None => {
                let mut t = [0u8; 8];
                t[..8].copy_from_slice(&(0xDEAD_0000_0000_0000u64 + self.next_token).to_be_bytes());
                self.next_token += 1;
                (t, [0; 4], 48, format!("never-{}", self.next_token))
            }
        };
        self.count(if pick.is_some() {
            "RESP matched to a request of ours"
        } else {
            "RESP with a token nobody sent"
        });
        self.line(&format!("RESP {p} {sid} {from} {name} {observed}"));
        let pt = Probe::Response {
            token: tok,
            tag,
            observed: parse_addr(observed),
            req_len: (len + 32) as u16,
        }
        .to_vec();
        let peer = self.peer(p);
        self.handle(Input::Probe {
            peer,
            session,
            lane: 0,
            via,
            len: 80,
            plaintext: &pt,
        });
    }

    /// One line of the walk file.
    fn feed(&mut self, raw: &str) {
        let line = raw.trim();
        if line.is_empty() {
            return;
        }
        if let Some(c) = line.strip_prefix('#') {
            let c = c.trim();
            let w: Vec<&str> = c.split_whitespace().collect();
            match w.as_slice() {
                [">", "REQ", _p, sid, to, tok, _size] => {
                    self.theirs
                        .insert(tok.to_string(), (sid.to_string(), to.to_string(), self.now));
                    self.in_init = None;
                }
                [">", "INIT", p, ..] => {
                    if self.in_init.as_deref() != Some(*p) {
                        self.in_init = Some(p.to_string());
                        self.init(p);
                    }
                }
                _ => self.in_init = None,
            }
            return;
        }
        self.in_init = None;
        let w: Vec<&str> = line.split_whitespace().collect();
        match w[0] {
            "RESET" => unreachable!("handled by the caller"),
            "IAMHUB" => {
                assert!(self.pm.is_none(), "IAMHUB after the machine started");
                self.hub = true;
                self.line(line);
            }
            "T" => {
                let t: u64 = w[1].parse().expect("a time");
                self.tick_to(t);
                self.ipout();
                self.count("in T");
                return;
            }
            "LOCALS" => {
                let mut set = Vec::new();
                for a in &w[1..] {
                    let addr = parse_addr(a);
                    let id = match self.locals.iter().find(|l| l.0 == addr) {
                        Some(l) => l.1,
                        None => {
                            let id = LocalId(self.next_local);
                            self.next_local += 1;
                            id
                        }
                    };
                    set.push((addr, id));
                }
                self.locals = set.clone();
                let locals: Vec<Local> = set
                    .iter()
                    .map(|(addr, id)| Local {
                        id: *id,
                        lane: 0,
                        addr: *addr,
                        prefix: 120,
                        kind: IfaceKind::Normal,
                    })
                    .collect();
                self.line(line);
                self.handle(Input::Locals(&locals));
            }
            "REFLEX" => panic!(
                "a REFLEX line: the amended monitor has none (its walks predate 0b2ff78?): {line}"
            ),
            "HUB" => {
                let id = self.peer(w[1]);
                self.hub_peer = Some(id);
                let roster = [parse_addr(w[2])];
                self.line(line);
                self.handle(Input::PeerUp {
                    peer: id,
                    hub: true,
                    roster: &roster,
                    hint: None,
                });
            }
            "PEERUP" => {
                let id = self.peer(w[1]);
                self.line(line);
                self.handle(Input::PeerUp {
                    peer: id,
                    hub: false,
                    roster: &[],
                    hint: None,
                });
            }
            "PEERGONE" => {
                let id = self.peer(w[1]);
                self.line(line);
                let gone: Vec<String> = self
                    .sessions
                    .iter()
                    .filter(|(_, v)| v.1 == w[1])
                    .map(|(k, _)| k.clone())
                    .collect();
                for k in gone {
                    self.sessions.remove(&k);
                }
                self.relays.remove(w[1]);
                self.handle(Input::PeerGone { peer: id });
            }
            "SESSUP" => {
                let id = self.peer(w[1]);
                let normal = w[3] == "normal";
                let session = self.session(w[2], w[1], normal);
                self.line(line);
                self.handle(Input::SessionUp {
                    peer: id,
                    session,
                    kind: if normal {
                        SessionKind::Normal
                    } else {
                        SessionKind::Restricted
                    },
                    lanes: 1,
                });
                if let Some(r) = w.get(4).and_then(|x| x.strip_prefix("resp=")) {
                    let local = self.l0();
                    self.handle(Input::RespFrom {
                        peer: id,
                        session,
                        local,
                        from: parse_addr(r),
                    });
                }
            }
            "SESSDOWN" => {
                let id = self.peer(w[1]);
                let Some((session, ..)) = self.sessions.remove(w[2]) else {
                    self.count("SESSDOWN of no session: skipped");
                    return;
                };
                self.line(line);
                self.handle(Input::SessionDown { peer: id, session });
            }
            "RELAYUP" => {
                let id = self.peer(w[1]);
                let relay = RelayId(0x7000 + u32::from(id[1]));
                self.relays.insert(w[1].to_string(), relay);
                let hub = self.hub_peer.expect("a hub before a relayed path");
                self.line(line);
                self.handle(Input::RelayUp {
                    peer: id,
                    relay,
                    hub,
                    lane: 0,
                    size: RELAY_SIZE,
                });
            }
            "RELAYDOWN" => {
                let id = self.peer(w[1]);
                let Some(relay) = self.relays.remove(w[1]) else {
                    self.count("RELAYDOWN of no relay: skipped");
                    return;
                };
                self.line(line);
                self.handle(Input::RelayDown { peer: id, relay });
            }
            "CAND" => {
                let id = self.peer(w[1]);
                // A list on a session that is not up (paths spec section 12, PA6) is given
                // all the same, under the number that session last had (or one no session
                // has): what the manager does with it is the question.
                let session = match self.sessions.get(w[2]) {
                    Some(&(session, ..)) => session,
                    None => {
                        self.count("CAND on a session that is not up: given");
                        self.number_not_up(w[2])
                    }
                };
                let generation: u32 = w[3].parse().expect("a gen");
                let records = w[4..]
                    .iter()
                    .map(|a| Record {
                        kind: 1,
                        lane: 0,
                        addr: parse_addr(a),
                    })
                    .collect();
                let body = Cand {
                    generation,
                    records,
                }
                .to_bytes()
                .expect("at most 32 records");
                self.line(line);
                self.handle(Input::Control {
                    peer: id,
                    session,
                    ctype: wire::CTYPE_CAND,
                    body: &body,
                });
            }
            "REQ" => {
                let id = self.peer(w[1]);
                let Some(&(session, ..)) = self.sessions.get(w[2]) else {
                    self.count("REQ on no session: skipped");
                    return;
                };
                let mut token = [0u8; 8];
                token.copy_from_slice(&(0x5150_0000_0000_0000u64 + self.next_token).to_be_bytes());
                self.next_token += 1;
                self.asked
                    .insert(token, (w[4].to_string(), w[5].to_string()));
                let pt = Probe::Request {
                    token,
                    tag: [0; 4],
                    len: wire::PROBE_MIN,
                }
                .to_vec();
                let via = self.via_of(w[1], w[3]);
                self.line(line);
                self.handle(Input::Probe {
                    peer: id,
                    session,
                    lane: 0,
                    via,
                    len: 80,
                    plaintext: &pt,
                });
            }
            "RESP" => self.response(&w),
            "PACKET" => {
                let id = self.peer(w[1]);
                let Some(&(session, ..)) = self.sessions.get(w[2]) else {
                    self.count("PACKET on no session: skipped");
                    return;
                };
                let via = self.via_of(w[1], w[3]);
                self.line(line);
                self.handle(Input::Packet {
                    peer: id,
                    session,
                    lane: 0,
                    via,
                    len: IP_LEN,
                    what: Carried::Ip,
                });
            }
            "IPOUT" => {
                self.count("IPOUT in the walk: ignored (the test makes its own)");
                return;
            }
            k => panic!("a line kind this test does not know: {k} ({line})"),
        }
        self.count(match w[0] {
            "IAMHUB" => "in IAMHUB",
            "LOCALS" => "in LOCALS",
            "HUB" => "in HUB",
            "PEERUP" => "in PEERUP",
            "PEERGONE" => "in PEERGONE",
            "SESSUP" => "in SESSUP",
            "SESSDOWN" => "in SESSDOWN",
            "RELAYUP" => "in RELAYUP",
            "RELAYDOWN" => "in RELAYDOWN",
            "CAND" => "in CAND",
            "REQ" => "in REQ",
            "RESP" => "in RESP",
            "PACKET" => "in PACKET",
            _ => "in other",
        });
    }

    /// The model began a handshake to `p`: where this manager sends the INIT.
    fn init(&mut self, p: &str) {
        let Some(&id) = self.peers.get(p) else {
            return;
        };
        let now = self.now;
        let t = self.pm().init_targets(&id, now);
        self.count("handshakes begun (from the model's INITs)");
        if t.relayed.is_some() {
            self.line(&format!("> INIT {p} relay"));
            self.count("out INIT");
        }
        for (_, a) in &t.direct {
            self.line(&format!("> INIT {p} {}", show(a)));
            self.count("out INIT");
        }
    }
}

/// Replays one walk's lines (comments included) as a new machine; stops at a deadline
/// that tick does not act on.
fn replay(lines: &[String], seed: u64) -> Replay {
    let mut r = Replay::new(seed);
    for l in lines {
        r.feed(l);
        if r.stuck.is_some() {
            break;
        }
    }
    r
}

/// The shortest walk found that still reaches a deadline tick does not act on: cut after
/// the line it came at, then drop each line whose removal keeps it (one pass, so not
/// always the shortest possible).
fn shortest_stuck(lines: &[String], seed: u64) -> Vec<String> {
    let mut v: Vec<String> = lines.to_vec();
    // Cut after the line where it came.
    let mut r = Replay::new(seed);
    for (k, l) in v.iter().enumerate() {
        r.feed(l);
        if r.stuck.is_some() {
            v.truncate(k + 1);
            break;
        }
    }
    let mut i = 0;
    while i < v.len() {
        let mut w = v.clone();
        w.remove(i);
        if replay(&w, seed).stuck.is_some() {
            v = w;
        } else {
            i += 1;
        }
    }
    v
}

#[test]
fn the_path_manager_replays_the_checker_walks() {
    let walks = std::env::var("K5NET_PATHS_WALKS").expect(
        "K5NET_PATHS_WALKS must name the walks file written by model/checker/paths_check.py --walks",
    );
    let out = std::env::var("K5NET_PATHS_TRACE")
        .expect("K5NET_PATHS_TRACE must name the file the trace is written to");
    let text = std::fs::read_to_string(&walks).unwrap_or_else(|e| panic!("{walks}: {e}"));
    // The walks: each RESET starts one; the comment before it names its config and seed.
    let mut seqs: Vec<(String, Vec<String>)> = Vec::new();
    let mut name = String::new();
    for line in text.lines() {
        if line.trim() == "RESET" {
            seqs.push((std::mem::take(&mut name), Vec::new()));
            continue;
        }
        if let Some(n) = line.strip_prefix("# ---- ") {
            name = n.to_string();
            continue;
        }
        match seqs.last_mut() {
            Some((_, v)) => v.push(line.to_string()),
            None => assert!(
                line.trim().is_empty() || line.starts_with('#'),
                "an input line before the first RESET: {line}"
            ),
        }
    }
    let mut trace = String::from(
        "# The real PathManager's trace for paths_check.py --monitor (tests/paths_monitor.rs).\n",
    );
    let mut totals: BTreeMap<&'static str, u64> = BTreeMap::new();
    let mut stuck: Vec<(String, u64, usize)> = Vec::new();
    for (k, (name, lines)) in seqs.iter().enumerate() {
        let seed = k as u64 + 1;
        let r = replay(lines, seed);
        let _ = writeln!(trace, "# ---- {name}\nRESET");
        trace.push_str(&r.trace);
        for (key, v) in &r.counts {
            *totals.entry(key).or_default() += v;
        }
        if let Some(d) = r.stuck {
            stuck.push((name.clone(), d, k));
        }
    }
    std::fs::write(&out, &trace).unwrap_or_else(|e| panic!("{out}: {e}"));
    println!(
        "sequences {}; trace lines {}",
        seqs.len(),
        trace.lines().count()
    );
    for (k, v) in &totals {
        println!("  {k}: {v}");
    }
    assert!(!seqs.is_empty(), "the walks file held no sequence");
    for k in [
        "in T",
        "in SESSUP",
        "in REQ",
        "in RESP",
        "out REQ",
        "out RESP",
    ] {
        assert!(
            totals.get(k).copied().unwrap_or(0) > 0,
            "nothing of kind {k:?}: the replay did not exercise it"
        );
    }
    if !stuck.is_empty() {
        println!(
            "FINDING: {} walks reached a deadline that tick does not act on:",
            stuck.len()
        );
        for (name, d, _) in &stuck {
            println!("  {name}: a deadline at {d} ms");
        }
        // The shortest of them, made shorter.
        let (name, _, k) = stuck
            .iter()
            .min_by_key(|(_, _, k)| seqs[*k].1.len())
            .expect("one");
        let short = shortest_stuck(&seqs[*k].1, *k as u64 + 1);
        let r = replay(&short, *k as u64 + 1);
        println!(
            "SHORTEST ({name}, {} lines, a deadline at {} ms that tick does not act on):",
            short.len(),
            r.stuck.unwrap_or(0)
        );
        for l in &short {
            println!("    {l}");
        }
        println!("its trace (what the manager did):");
        for l in r.trace.lines() {
            println!("    {l}");
        }
        panic!(
            "{} walks reached a deadline that tick does not act on",
            stuck.len()
        );
    }
}
