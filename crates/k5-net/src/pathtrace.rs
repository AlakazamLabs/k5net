//! The path manager's trace, in the paths checker's format (development only, with
//! `dev-static-peers`): what the data loop gives the path manager of one machine and what
//! it does, one text line each, for `model/checker/paths_check.py --monitor` (branch
//! `p2-paths-model`; the format is in that file's header). The soak test
//! (`tests/soak.rs`) writes one for a run and has the monitor judge it.
//!
//! **What each call of [`Paths`](crate::paths::Paths) writes:**
//!
//! | The data loop | The line |
//! |---|---|
//! | `Input::Locals` | `LOCALS <addr> ...` |
//! | `Input::PeerUp` (a member) and `Input::RelayUp` (the stand-in relayed path) | `PEERUP <peer>`, `RELAYUP <peer>` |
//! | `Input::PeerGone`, `Input::RelayDown` | `PEERGONE <peer>`, `RELAYDOWN <peer>` |
//! | `Input::SessionUp`, `Input::SessionDown` | `SESSUP <peer> <sid> normal\|limited`, `SESSDOWN <peer> <sid>` (a session that is not normal is limited) |
//! | `Input::Control` of a `CAND` (the stand-in list; a peer's own is acknowledged and not given to the manager) | `CAND <peer> <sid> <gen> <addr> ...` |
//! | `Input::Probe`, a request or a response | `REQ <peer> <sid> <from> <ctr> <token>`, `RESP <peer> <sid> <from> <token> <observed>` (`ctr` numbers the requests received; tokens in hex) |
//! | a packet recorded (`packet`, `packets`) | `PACKET <peer> <sid> <from>` |
//! | `send_data` | `IPOUT <peer>`, and for each path the route names, `> DATA <peer> <sid> <to>` (`sid` the peer's newest normal session) |
//! | `send_control` that routed a frame | `> CAND <peer> <sid> <to> <addr> ...` for the first after the manager asked to send its own list on that session, else `> CONTROL <peer> <sid> <to>` |
//! | a handshake message to the peer's handshake address | `> INIT <peer> relay` (with static peers that is the stand-in relayed path's address) |
//! | a probe the manager asked for, once sealed | `> REQ <peer> <sid> <to> <token> <bytes>` or `> RESP <peer> <sid> <to> <ctr> <token> <observed>` |
//! | `WriteHint`, `EraseHint` | `> HINT <peer> <addr>`, `> NOHINT <peer>` |
//!
//! A `T <ms>` line comes before the first line of each new instant. A relayed path is
//! `relay`. Everything else the manager is given (leases, `ControlWaiting`, other
//! control messages) has no line: the monitor has none.
//!
//! **Repeats.** Data packets are many: a `PACKET` line, or an `IPOUT` line with its
//! `> DATA` lines, identical to one already written at the same instant with nothing but
//! such lines since, is not written again. That changes no verdict: the monitor's state
//! after the repeat is the same, and the repeat's own verdict is the first one's.

use std::collections::HashSet;
use std::fmt::Write as _;

use k5net_path::addr::Addr;
use k5net_path::wire::{self, Cand, Probe};
use k5net_path::{Input, PeerId, Route, SessionKind, Via};

/// The trace of one machine's path manager, as it is written. See the module
/// documentation.
#[derive(Default)]
pub struct Recorder {
    buf: String,
    t: Option<u64>,
    /// Requests received: their token, and the number they were given.
    asked: Vec<([u8; 8], u64)>,
    next_ctr: u64,
    /// Normal sessions up, oldest first.
    normal: Vec<(PeerId, u32)>,
    /// This machine's own lists, by session, waiting for their frame to be routed.
    cand: Vec<(PeerId, u32, String)>,
    /// The repeatable lines written at this instant with nothing else since.
    seen: HashSet<String>,
    /// Lines written, and repeats left out.
    pub lines: u64,
    /// See `lines`.
    pub repeats: u64,
}

fn peer_name(p: &PeerId) -> String {
    format!("p{:02x}{:02x}{:02x}", p[0], p[1], p[2])
}

fn show(a: &Addr) -> String {
    format!("{a:?}")
}

fn to_of(via: &Via) -> String {
    match via {
        Via::Direct { remote, .. } => show(remote),
        Via::Relayed(_) => "relay".into(),
    }
}

fn hex(t: &[u8]) -> String {
    t.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

impl Recorder {
    /// A recorder with nothing written.
    pub fn new() -> Recorder {
        Recorder::default()
    }

    /// What has been written since the last call, and forgets it.
    pub fn take(&mut self) -> String {
        std::mem::take(&mut self.buf)
    }

    fn time(&mut self, now: u64) {
        if self.t.is_none_or(|t| now > t) {
            self.t = Some(now);
            self.seen.clear();
            let _ = writeln!(self.buf, "T {now}");
            self.lines += 1;
        }
    }

    fn line(&mut self, now: u64, l: &str) {
        self.time(now);
        self.seen.clear();
        self.buf.push_str(l);
        self.buf.push('\n');
        self.lines += 1;
    }

    /// A block of repeatable lines (module documentation).
    fn repeatable(&mut self, now: u64, block: String) {
        self.time(now);
        if self.seen.contains(&block) {
            self.repeats += 1;
            return;
        }
        self.buf.push_str(&block);
        self.lines += block.lines().count() as u64;
        self.seen.insert(block);
    }

    fn sid(n: u32) -> String {
        format!("s{n}")
    }

    /// One input given to the manager.
    pub fn input(&mut self, input: &Input<'_>, now: u64) {
        match input {
            Input::Locals(locals) => {
                let mut l = String::from("LOCALS");
                for x in locals.iter() {
                    let _ = write!(l, " {}", show(&x.addr));
                }
                self.line(now, &l);
            }
            Input::PeerUp {
                peer, hub, roster, ..
            } => {
                if *hub {
                    for a in roster.iter() {
                        self.line(now, &format!("HUB {} {}", peer_name(peer), show(a)));
                    }
                } else {
                    self.line(now, &format!("PEERUP {}", peer_name(peer)));
                }
            }
            Input::PeerGone { peer } => self.line(now, &format!("PEERGONE {}", peer_name(peer))),
            Input::SessionUp {
                peer,
                session,
                kind,
                ..
            } => {
                let normal = matches!(kind, SessionKind::Normal);
                if normal {
                    self.normal.push((*peer, *session));
                }
                let k = if normal { "normal" } else { "limited" };
                self.line(
                    now,
                    &format!("SESSUP {} {} {k}", peer_name(peer), Self::sid(*session)),
                );
            }
            Input::SessionPromoted { peer, session, .. } => {
                // A limited session is normal from now (K5P draft 69).
                self.normal.push((*peer, *session));
                self.line(
                    now,
                    &format!("SESSPROMOTED {} {}", peer_name(peer), Self::sid(*session)),
                );
            }
            Input::SessionDown { peer, session } => {
                self.normal.retain(|x| x != &(*peer, *session));
                self.cand.retain(|x| (x.0, x.1) != (*peer, *session));
                self.line(
                    now,
                    &format!("SESSDOWN {} {}", peer_name(peer), Self::sid(*session)),
                );
            }
            Input::RelayUp { peer, .. } => self.line(now, &format!("RELAYUP {}", peer_name(peer))),
            Input::RelayDown { peer, .. } => {
                self.line(now, &format!("RELAYDOWN {}", peer_name(peer)));
            }
            Input::Control {
                peer,
                session,
                ctype,
                body,
            } if *ctype == wire::CTYPE_CAND => {
                if let Ok(c) = Cand::parse(body) {
                    let mut l = format!(
                        "CAND {} {} {}",
                        peer_name(peer),
                        Self::sid(*session),
                        c.generation
                    );
                    for r in &c.records {
                        let _ = write!(l, " {}", show(&r.addr));
                    }
                    self.line(now, &l);
                }
            }
            Input::Probe {
                peer,
                session,
                via,
                plaintext,
                ..
            } => match Probe::parse(plaintext) {
                Ok(Probe::Request { token, .. }) => {
                    self.next_ctr += 1;
                    let ctr = self.next_ctr;
                    self.asked.push((token, ctr));
                    if self.asked.len() > 4096 {
                        self.asked.drain(..2048);
                    }
                    self.line(
                        now,
                        &format!(
                            "REQ {} {} {} {ctr} {}",
                            peer_name(peer),
                            Self::sid(*session),
                            to_of(via),
                            hex(&token)
                        ),
                    );
                }
                Ok(Probe::Response {
                    token, observed, ..
                }) => self.line(
                    now,
                    &format!(
                        "RESP {} {} {} {} {}",
                        peer_name(peer),
                        Self::sid(*session),
                        to_of(via),
                        hex(&token),
                        show(&observed)
                    ),
                ),
                Err(_) => {}
            },
            _ => {}
        }
    }

    /// A packet that authenticated and is not a probe, recorded by the manager.
    pub fn packet(&mut self, peer: &PeerId, session: u32, via: &Via, now: u64) {
        let l = format!(
            "PACKET {} {} {}\n",
            peer_name(peer),
            Self::sid(session),
            to_of(via)
        );
        self.repeatable(now, l);
    }

    /// An IP packet handed to `send_data`, and where it was routed.
    pub fn ipout<E>(&mut self, peer: &PeerId, route: &Result<Route, E>, now: u64) {
        let p = peer_name(peer);
        let mut l = format!("IPOUT {p}\n");
        if let Ok(r) = route {
            let sid = self
                .normal
                .iter()
                .rev()
                .find(|x| x.0 == *peer)
                .map_or_else(|| "s?".to_string(), |x| Self::sid(x.1));
            for s in std::iter::once(&r.primary).chain(r.duplicate.iter()) {
                let _ = writeln!(l, "> DATA {p} {sid} {}", to_of(&s.via));
            }
        }
        self.repeatable(now, l);
    }

    /// A control frame or an empty packet of `session` routed by `send_control`.
    pub fn control(&mut self, peer: &PeerId, session: u32, route: &Route, now: u64) {
        let p = peer_name(peer);
        let s = Self::sid(session);
        let cand = self
            .cand
            .iter()
            .position(|x| (x.0, x.1) == (*peer, session))
            .map(|k| self.cand.remove(k).2);
        for send in std::iter::once(&route.primary).chain(route.duplicate.iter()) {
            let to = to_of(&send.via);
            match &cand {
                Some(addrs) => self.line(now, &format!("> CAND {p} {s} {to}{addrs}")),
                None => self.line(now, &format!("> CONTROL {p} {s} {to}")),
            }
        }
    }

    /// A handshake message sent to the peer's handshake address (the stand-in relayed
    /// path's).
    pub fn init(&mut self, peer: &PeerId, now: u64) {
        self.line(now, &format!("> INIT {} relay", peer_name(peer)));
    }

    /// The manager's timers run.
    pub fn tick(&mut self, now: u64) {
        self.time(now);
    }

    /// A probe the manager asked for, sealed and sent.
    pub fn probe_out(&mut self, peer: &PeerId, session: u32, via: &Via, probe: &Probe, now: u64) {
        let (p, s, to) = (peer_name(peer), Self::sid(session), to_of(via));
        match probe {
            Probe::Request { token, len, .. } => {
                self.line(now, &format!("> REQ {p} {s} {to} {} {len}", hex(token)));
            }
            Probe::Response {
                token, observed, ..
            } => {
                let ctr = self
                    .asked
                    .iter()
                    .rev()
                    .find(|x| x.0 == *token)
                    .map_or_else(|| "?".to_string(), |x| x.1.to_string());
                self.line(
                    now,
                    &format!(
                        "> RESP {p} {s} {to} {ctr} {} {}",
                        hex(token),
                        show(observed)
                    ),
                );
            }
        }
    }

    /// A control message the manager asked to send: its own list is remembered for the
    /// frame's route.
    pub fn control_out(&mut self, peer: &PeerId, session: u32, ctype: u8, body: &[u8]) {
        if ctype != wire::CTYPE_CAND {
            return;
        }
        let Ok(c) = Cand::parse(body) else {
            return;
        };
        let mut addrs = String::new();
        for r in &c.records {
            let _ = write!(addrs, " {}", show(&r.addr));
        }
        self.cand.retain(|x| (x.0, x.1) != (*peer, session));
        self.cand.push((*peer, session, addrs));
    }

    /// The hint written (`Some`) or erased.
    pub fn hint(&mut self, peer: &PeerId, addr: Option<&Addr>, now: u64) {
        match addr {
            Some(a) => self.line(now, &format!("> HINT {} {}", peer_name(peer), show(a))),
            None => self.line(now, &format!("> NOHINT {}", peer_name(peer))),
        }
    }
}
