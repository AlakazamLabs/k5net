//! The hub's door and the address list of the machine it is for (paths §7.1, paths draft
//! 32; K5P §2, draft 109): how a hub that holds a member suspended learns where to send
//! it the notice, `HEAD` and what follows.
//!
//! PN63 is a world of two path managers, a member M behind a NAT and its hub H, every
//! packet 1 ms on its way. K5P's handshakes and the roster's frames are events of the
//! row, given by hand at the instants the two specs give them; everything about paths (the
//! probes, the lists, what is Validated when, and when a frame that waited for a path
//! goes) is the managers'. The run is the record `spec/vectors/paths/pn63-the-door.json`.
//!
//! PN64 is the trimming of a list at the hub's end of the door, stepped.

mod common;

use std::collections::{BTreeSet, VecDeque};
use std::fmt::Write as _;

use common::*;
use k5net_path::addr::Addr;
use k5net_path::wire::{self, Cand, Record};
use k5net_path::*;

/// A hub with a normal session's peer and one control-only session with it: its end of
/// the door.
fn door(kind: SessionKind) -> M {
    let mut h = M::new(Config {
        hub: true,
        ..Config::default()
    });
    h.ev(Input::Locals(&[local(1, 0, me())]));
    h.peer(PEER, false, &[]);
    h.up(PEER, S, kind, 2);
    h
}

fn public(d: u8) -> Addr {
    Addr::v4([203, 0, 113, d], 6000)
}

fn acks(acts: &[Action]) -> Vec<u32> {
    acts.iter()
        .filter_map(|a| match a {
            Action::SendControl { ctype, body, .. } if *ctype == wire::CTYPE_CAND_ACK => {
                Some(wire::parse_cand_ack(body).unwrap())
            }
            _ => None,
        })
        .collect()
}

/// Where `h` holds a path to PEER, in the order the paths were made.
fn paths_to(h: &M) -> Vec<Addr> {
    let mut v: Vec<(PathId, Addr)> =
        h.pm.paths(&PEER, h.now)
            .into_iter()
            .filter_map(|p| match p.via {
                Via::Direct { remote, .. } => Some((p.id, remote)),
                Via::Relayed(_) => None,
            })
            .collect();
    v.sort_unstable_by_key(|(id, _)| *id);
    v.into_iter().map(|(_, a)| a).collect()
}

/// PN64 (a): a member that does not know of the suspension sends its normal session's
/// list: two lanes, six records, the reflexive one last. The hub acknowledges it and has
/// a path to that one, and to the three host addresses of lane 0 after it.
#[test]
fn pn64_a_a_normal_sessions_list_is_trimmed_at_the_door() {
    let mut h = door(SessionKind::ControlOnly);
    let six = [
        host(0, public(1)),
        host(1, public(2)),
        host(0, public(3)),
        host(1, public(4)),
        host(0, public(5)),
        reflexive(0, public(9)),
    ];
    let mut acts = h.cand(PEER, S, 1, &six);
    assert_eq!(acks(&acts), [1], "acknowledged");
    acts.extend(h.run(h.now + 100));
    assert_eq!(
        h.pm.list_in_force(&PEER, Table::Limited(S)),
        Some(vec![
            reflexive(0, public(9)),
            host(0, public(1)),
            host(0, public(3)),
            host(0, public(5)),
        ]),
        "the reflexive one first, then the host ones; lane 1's are nothing to it"
    );
    assert_eq!(
        paths_to(&h),
        [public(9), public(1), public(3), public(5)],
        "a path to each, in that order"
    );
    let asked = requests(&acts);
    assert!(!asked.is_empty() && asked.iter().all(|r| r.session == S && r.len <= 64));
    // Nothing of it in the pair table (§1).
    assert!(h.pm.list_in_force(&PEER, Table::Pair).is_none());
    assert_eq!(h.pm.counters().cand_refused, 0);
}

/// PN64 (b): more than four reflexive records of lane 0: the first four, and an address
/// listed twice counts once.
#[test]
fn pn64_b_the_first_four_reflexive_records_are_taken() {
    let mut h = door(SessionKind::ControlOnly);
    let list = [
        host(0, public(1)),
        reflexive(0, public(2)),
        reflexive(0, public(3)),
        reflexive(1, public(4)),
        reflexive(0, public(2)),
        reflexive(0, public(5)),
        reflexive(0, public(6)),
        reflexive(0, public(7)),
    ];
    assert_eq!(acks(&h.cand(PEER, S, 1, &list)), [1]);
    h.run(h.now + 100);
    assert_eq!(
        h.pm.list_in_force(&PEER, Table::Limited(S))
            .map(|l| l.len()),
        Some(4),
        "four kept, the rest not kept for later"
    );
    assert_eq!(
        paths_to(&h),
        [public(2), public(3), public(5), public(6)],
        "the first four of lane 0, one for the address listed twice"
    );
}

/// PN64 (c): a list with no record of lane 0 is acknowledged, its `gen` taken, and gives
/// no path.
#[test]
fn pn64_c_no_record_of_lane_0_gives_no_path() {
    let mut h = door(SessionKind::ControlOnly);
    assert_eq!(
        acks(&h.cand(PEER, S, 3, &[host(1, public(1)), reflexive(1, public(2))])),
        [3]
    );
    h.run(h.now + 6_000);
    assert!(paths_to(&h).is_empty(), "{:?}", paths_to(&h));
    // Its gen is taken: a good list with the same one is acknowledged and ignored.
    assert_eq!(acks(&h.cand(PEER, S, 3, &[reflexive(0, public(2))])), [3]);
    h.run(h.now + 6_000);
    assert!(paths_to(&h).is_empty(), "the gen was taken");
    // A list that is not well formed is dropped at the door as anywhere: no CAND_ACK.
    let mut cut = Cand {
        generation: 4,
        records: vec![reflexive(0, public(2))],
    }
    .to_bytes()
    .unwrap();
    cut.pop();
    let acts = h.ev(Input::Control {
        peer: PEER,
        session: S,
        ctype: wire::CTYPE_CAND,
        body: &cut,
    });
    assert!(acks(&acts).is_empty() && paths_to(&h).is_empty());
    assert_eq!(h.pm.counters().cand_refused, 1);
}

/// PN64 (d): a newer list is trimmed afresh and replaces the older one whole: what the
/// first trimming left out is not kept for later.
#[test]
fn pn64_d_a_second_list_replaces_the_first() {
    let mut h = door(SessionKind::ControlOnly);
    let first: Vec<Record> = (1..=6).map(|d| reflexive(0, public(d))).collect();
    h.cand(PEER, S, 1, &first);
    h.run(h.now + 6_000);
    assert_eq!(paths_to(&h).len(), 4);
    assert_eq!(
        acks(&h.cand(PEER, S, 2, &[host(1, public(6)), reflexive(0, public(8))])),
        [2]
    );
    h.run(h.now + 100);
    assert_eq!(paths_to(&h), [public(8)], "the second list's alone");
}

/// PN64 (e): the list of (a) on a restricted and on a join session of the hub's is
/// dropped whole, as before (PN39).
#[test]
fn pn64_e_every_other_limited_session_drops_it_whole() {
    for kind in [SessionKind::Restricted, SessionKind::Join] {
        let mut h = door(kind);
        let list: Vec<Record> = (1..=5).map(|d| host(0, public(d))).collect();
        assert!(acks(&h.cand(PEER, S, 1, &list)).is_empty(), "{kind:?}");
        assert!(
            acks(&h.cand(PEER, S, 1, &[reflexive(1, public(1))])).is_empty(),
            "{kind:?}"
        );
        h.run(h.now + 100);
        assert!(paths_to(&h).is_empty(), "{kind:?}");
        assert_eq!(h.pm.counters().cand_refused, 2, "{kind:?}");
    }
}

/// PN64 (f): the machine the suspension is against, once it is in force there: its list
/// for a hub is a limited session's, on the one session that carries its control frames
/// (K5P §5), whichever kind that is, and with the address that hub saw in it.
#[test]
fn pn64_f_a_member_that_knows_sends_a_limited_sessions_list() {
    let seen = public(77);
    let hub_at = Addr::v4([198, 18, 1, 1], 5000);
    let mut m = M::new(Config::default());
    // Two lanes, and more addresses than a limited list holds.
    let mut set = Vec::new();
    for k in 0..5u8 {
        set.push(local(u16::from(k) + 1, 0, Addr::v4([10, 0, k, 2], 5000)));
        set.push(local(u16::from(k) + 11, 1, Addr::v4([10, 0, k, 2], 5001)));
    }
    m.ev(Input::Locals(&set));
    m.peer(HUB, true, &[hub_at]);
    m.up(HUB, S, SessionKind::Normal, 2);
    let lists = |acts: &[Action]| -> Vec<(u32, Cand)> {
        acts.iter()
            .filter_map(|a| match a {
                Action::SendControl {
                    session,
                    ctype,
                    body,
                    ..
                } if *ctype == wire::CTYPE_CAND => {
                    Some((*session, Cand::parse(body).expect("a CAND")))
                }
                _ => None,
            })
            .collect()
    };
    let sent = lists(&m.run_live(2_000, |r| (r.peer == HUB).then_some(seen)));
    let (_, full) = sent.last().expect("a list on the normal session");
    assert!(full.records.len() > 4 && full.records.iter().any(|r| r.lane == 1));
    // The notice comes into force: the older normal session's list is a limited one's.
    m.now += 5_000;
    m.ev(Input::Suspended(true));
    let sent = lists(&m.run_live(m.now + 6_000, |r| (r.peer == HUB).then_some(seen)));
    let (on, short) = sent.last().expect("a new list");
    assert_eq!(*on, S);
    assert!(short.records.len() <= 4 && short.records.iter().all(|r| r.lane == 0));
    assert_eq!(short.records[0], reflexive(0, seen), "what that hub saw");
    // A session made behind the door: the list goes there, and on the older one no more.
    let t = m.now;
    m.up(HUB, S + 1, SessionKind::ControlOnly, 1);
    let sent = lists(&m.run_live(t + 20_000, |r| (r.peer == HUB).then_some(seen)));
    assert!(!sent.is_empty() && sent.iter().all(|(s, _)| *s == S + 1));
    assert!(sent.iter().all(|(_, c)| {
        c.records.len() <= 4
            && c.records.iter().all(|r| r.lane == 0)
            && c.records.contains(&reflexive(0, seen))
    }));
}

// ---------------------------------------------------------------------------------------
// PN63.

const MEMBER: PeerId = [2; 16];

fn hub_at() -> Addr {
    Addr::v4([198, 18, 1, 1], 51820)
}
fn behind_nat() -> Addr {
    Addr::v4([198, 19, 0, 5], 51820)
}
/// Where the NAT shows M: X:p1.
fn outside() -> Addr {
    Addr::v4([198, 18, 0, 10], 40001)
}

/// What is on its way.
enum Packet {
    Probe(Vec<u8>, usize),
    Control(u8, Vec<u8>, &'static str),
}

/// What the row has happen at an instant.
#[derive(Clone, Copy, Debug)]
enum Do {
    /// The hub's end of the sessions goes: the notice is in force there.
    SuspendedAtHub,
    /// M's own control frame, a non-empty packet.
    MemberSends,
    /// The hub's end of the door is Established: `HEAD` and the notice are made.
    DoorAtHub,
    /// M's end of that handshake is Established: a normal session, for M does not know.
    NormalAtMember,
    /// The older session's `KEEP_PREVIOUS` is over at M.
    OlderGoesAtMember,
    /// The hub applies the reinstate: `HEAD` on the door, then the session is erased.
    ReinstatedAtHub,
    /// The handshake M's rule 2 starts: normal at the hub, which sends its `HEAD`.
    BackAtHub,
    /// The same at M: control-only, under the door's limits.
    BackAtMember,
    /// The handshake M starts the first time it gives H the notice against itself
    /// (Control §7, draft 104): normal at the hub, which sends its `HEAD`.
    AgainAtHub,
    /// The same at M: control-only, in the place of the one before (K5P §5: one slot).
    AgainAtMember,
    /// The handshake the end of the suspension starts at M: normal at both ends.
    FreshAtHub,
    FreshAtMember,
}

/// A frame made and waiting for a path: when, at the hub, its session, `ctype`, body and
/// name.
type Waiting = (u64, bool, u32, u8, Vec<u8>, &'static str);

struct World {
    h: M,
    m: M,
    now: u64,
    /// (arrival, to the hub, packet, the sender's session)
    wire: VecDeque<(u64, bool, Packet, u32)>,
    wait: Vec<Waiting>,
    /// Which session of the other end's a session is one end of.
    ends: Vec<(u32, u32)>,
    /// The sessions each end holds: (at the hub, session).
    held: BTreeSet<(bool, u32)>,
    script: Vec<(u64, Do)>,
    lines: Vec<String>,
    zero: u64,
    /// The sessions in the order each end established them (K5P §5: a control frame
    /// goes on the one Established last, and is sealed there when it is made).
    order: Vec<(bool, u32)>,
    /// M has given H the notice against itself: the handshake for it is started once
    /// (Control §7, draft 104).
    told: bool,
    /// H holds the notice lifted (the reinstate is applied there).
    lifted: bool,
    /// The sessions at M a `GET_ENTRIES` has gone for (Control §7, "once on each such
    /// session").
    asked_on: BTreeSet<u32>,
}

fn at(ms: u64) -> String {
    format!("{}.{:03}", ms / 1000, ms % 1000)
}

impl World {
    fn new() -> World {
        let mut h = M::new(Config {
            hub: true,
            ..Config::default()
        });
        h.ev(Input::Locals(&[local(1, 0, hub_at())]));
        h.peer(MEMBER, false, &[]);
        let mut m = M::new(Config::default());
        m.ev(Input::Locals(&[local(1, 0, behind_nat())]));
        m.peer(HUB, true, &[hub_at()]);
        World {
            h,
            m,
            now: 0,
            wire: VecDeque::new(),
            wait: Vec::new(),
            ends: Vec::new(),
            held: BTreeSet::new(),
            script: Vec::new(),
            lines: Vec::new(),
            zero: 0,
            order: Vec::new(),
            told: false,
            lifted: false,
            asked_on: BTreeSet::new(),
        }
    }

    /// The session of `hub`'s end that became Established last of those it holds.
    fn newest(&self, hub: bool) -> u32 {
        let s = self
            .order
            .iter()
            .rev()
            .find(|e| e.0 == hub && self.held.contains(e));
        s.expect("a session").1
    }

    fn say(&mut self, what: impl AsRef<str>) {
        if self.zero > 0 && self.now >= self.zero {
            self.lines
                .push(format!("{} {}", at(self.now - self.zero), what.as_ref()));
        }
    }

    fn who(hub: bool) -> &'static str {
        if hub { "H" } else { "M" }
    }

    /// The other end of `session`, held at the hub (`hub`) or at M.
    fn other(&self, hub: bool, session: u32) -> Option<u32> {
        self.ends.iter().find_map(|(at_h, at_m)| match hub {
            true if *at_h == session => Some(*at_m),
            false if *at_m == session => Some(*at_h),
            _ => None,
        })
    }

    fn up(&mut self, hub: bool, session: u32, kind: SessionKind) {
        self.held.insert((hub, session));
        self.order.push((hub, session));
        self.say(format!(
            "{}: its end is Established, {}",
            Self::who(hub),
            match kind {
                SessionKind::Normal => "a normal session",
                _ => "a control-only session",
            }
        ));
        let acts = if hub {
            self.h.now = self.now;
            self.h.up(MEMBER, session, kind, 1)
        } else {
            self.m.now = self.now;
            self.m.up(HUB, session, kind, 1)
        };
        self.did(hub, acts);
    }

    fn down(&mut self, hub: bool, session: u32) {
        self.held.remove(&(hub, session));
        let (x, peer) = if hub {
            (&mut self.h, MEMBER)
        } else {
            (&mut self.m, HUB)
        };
        x.now = self.now;
        let acts = x.ev(Input::SessionDown { peer, session });
        self.wait.retain(|w| (w.1, w.2) != (hub, session));
        self.did(hub, acts);
    }

    /// A control frame of `hub`'s on `session`: it goes, or waits for a path (§3).
    fn frame(&mut self, hub: bool, session: u32, ctype: u8, body: Vec<u8>, name: &'static str) {
        self.wait.push((self.now, hub, session, ctype, body, name));
        let (x, peer) = if hub {
            (&mut self.h, MEMBER)
        } else {
            (&mut self.m, HUB)
        };
        x.now = self.now;
        let acts = x.ev(Input::ControlWaiting { peer, session });
        self.did(hub, acts);
        self.flush();
    }

    /// Sends every frame that waits and has a path; one that waited 2 seconds is gone, as
    /// the daemon's is.
    fn flush(&mut self) {
        for (made, hub, session, ctype, body, name) in std::mem::take(&mut self.wait) {
            if self.now >= made + 2_000 {
                self.say(format!("{}: {name} waited 2 s: gone", Self::who(hub)));
                continue;
            }
            let (x, peer) = if hub {
                (&mut self.h, MEMBER)
            } else {
                (&mut self.m, HUB)
            };
            let mut acts = Vec::new();
            let r = x.pm.send_control(
                &peer,
                session,
                Sending::Control,
                self.now,
                &mut x.rng,
                &mut acts,
            );
            match r {
                Ok(r) => {
                    let Via::Direct { remote, .. } = r.primary.via else {
                        panic!("a direct path");
                    };
                    self.say(format!(
                        "{} sends {name}{}{}",
                        Self::who(hub),
                        if hub {
                            format!(" to {}", shown(remote))
                        } else {
                            String::new()
                        },
                        if made < self.now {
                            format!(" (made at {})", at(made - self.zero))
                        } else {
                            String::new()
                        }
                    ));
                    self.wire.push_back((
                        self.now + 1,
                        !hub,
                        Packet::Control(ctype, body, name),
                        session,
                    ));
                }
                Err(_) => self.wait.push((made, hub, session, ctype, body, name)),
            }
            self.did(hub, acts);
        }
    }

    /// Carries out what a manager asked for.
    fn did(&mut self, hub: bool, acts: Vec<Action>) {
        for a in acts {
            match a {
                Action::SendProbe {
                    session,
                    via: Via::Direct { remote, .. },
                    probe,
                    ..
                } => {
                    let bytes = probe.to_vec();
                    if hub {
                        match probe {
                            wire::Probe::Request { .. } => {
                                self.say(format!("H probes {}", shown(remote)));
                            }
                            wire::Probe::Response { .. } => {}
                        }
                    }
                    // The NAT: only X:p1 leads to M.
                    if hub && remote != outside() {
                        continue;
                    }
                    let len = bytes.len() + 32;
                    self.wire
                        .push_back((self.now + 1, !hub, Packet::Probe(bytes, len), session));
                }
                Action::SendControl {
                    session,
                    ctype,
                    body,
                    ..
                } => {
                    let name = if ctype == wire::CTYPE_CAND {
                        "its CAND"
                    } else {
                        "the CAND_ACK"
                    };
                    if ctype == wire::CTYPE_CAND {
                        let c = Cand::parse(&body).expect("a CAND");
                        let mut l = format!("M's list, gen {}:", c.generation);
                        for r in &c.records {
                            let _ = write!(
                                l,
                                " {} {}",
                                if r.kind == 2 { "reflexive" } else { "host" },
                                shown(r.addr)
                            );
                        }
                        self.say(l);
                    }
                    self.wait.push((self.now, hub, session, ctype, body, name));
                }
                _ => {}
            }
        }
    }

    fn arrive(&mut self, to_hub: bool, packet: &Packet, sender_session: u32) {
        let via = Via::Direct {
            local: L0,
            remote: if to_hub { outside() } else { hub_at() },
        };
        let known = self.other(!to_hub, sender_session);
        let held = known.filter(|s| self.held.contains(&(to_hub, *s)));
        let Some(session) = held else {
            if let Packet::Control(_, _, name) = packet {
                self.say(format!(
                    "{name} reaches {}: no such session, dropped",
                    Self::who(to_hub)
                ));
            }
            return;
        };
        let (x, peer) = if to_hub {
            (&mut self.h, MEMBER)
        } else {
            (&mut self.m, HUB)
        };
        x.now = self.now;
        let mut said = None;
        let acts = match packet {
            Packet::Probe(bytes, len) => {
                let validated = |x: &M| {
                    let v = x.pm.paths(&peer, x.now);
                    v.iter().filter(|p| p.state == State::Validated).count()
                };
                let before = validated(x);
                let acts = x.ev(Input::Probe {
                    peer,
                    session,
                    lane: 0,
                    via,
                    len: *len,
                    plaintext: bytes,
                });
                if validated(x) > before {
                    said = Some(format!(
                        "{}'s path to {} is Validated",
                        Self::who(to_hub),
                        if to_hub {
                            shown(outside())
                        } else {
                            "H's roster address".into()
                        }
                    ));
                }
                acts
            }
            Packet::Control(ctype, body, name) => {
                said = Some(format!("{name} reaches {}", Self::who(to_hub)));
                let mut acts = x.ev(Input::Packet {
                    peer,
                    session,
                    lane: 0,
                    via,
                    len: body.len() + 40,
                    what: Carried::Control,
                });
                acts.extend(x.ev(Input::Control {
                    peer,
                    session,
                    ctype: *ctype,
                    body,
                }));
                acts
            }
        };
        if let Some(s) = said {
            self.say(s);
        }
        self.did(to_hub, acts);
        if let Packet::Control(ctype, ..) = packet {
            self.roster(to_hub, *ctype, session);
        }
    }

    /// What M does on a session with H made behind the door, once M knows (Control §7):
    /// it asks what is on hold, gives the notice against itself, and the first time it
    /// gives it, starts a handshake with H.
    fn behind_door(&mut self, session: u32) {
        self.frame(false, session, 0x25, vec![1; 8], "GET_HELD");
        self.frame(
            false,
            session,
            0x15,
            vec![0; 165],
            "the notice against M (SUSPENSION)",
        );
        if !self.told {
            self.told = true;
            self.say("M: it has given H the notice against itself, a first time: it starts a handshake with H");
            let t = self.now;
            self.script.push((t + 3, Do::AgainAtHub));
            self.script.push((t + 4, Do::AgainAtMember));
        }
    }

    /// The roster's half (Control §7), for the frames of the row.
    fn roster(&mut self, at_hub: bool, ctype: u8, on: u32) {
        let t = self.now;
        match (at_hub, ctype) {
            // The notice against M is in force at M from here (it came from that hub, so
            // it is not passed on), and M asks what is on hold (Control §7, draft 147).
            (false, 0x15) => {
                self.say("M: the notice against it is in force");
                self.m.now = t;
                let acts = self.m.ev(Input::Suspended(true));
                self.did(false, acts);
                let s = self.newest(false);
                self.frame(false, s, 0x25, vec![1; 8], "GET_HELD");
            }
            // Rule 2: a head M does not hold, a first time: a new handshake at once; on
            // each later session that shows it, one ask.
            (false, 0x10) if t < self.zero + 61_000 && t > self.zero + 60_000 => {
                if on == 0x12 {
                    self.say("M: a head it does not hold: it starts a handshake with H");
                    self.script.push((t + 3, Do::BackAtHub));
                    self.script.push((t + 4, Do::BackAtMember));
                } else if self.asked_on.insert(on) {
                    let s = self.newest(false);
                    self.frame(false, s, 0x11, vec![0; 42], "GET_ENTRIES");
                }
            }
            // What is on hold: nothing; then the head, and the end of the answer.
            (true, 0x25) => {
                let s = self.newest(true);
                self.frame(true, s, 0x10, vec![0; 89], "HEAD (the answer)");
                self.frame(true, s, 0x2B, vec![0; 41], "HELD_END");
            }
            (true, 0x15) if self.lifted => {
                self.say("H: it holds that notice lifted: refused");
            }
            (true, 0x11) => {
                let s = self.newest(true);
                self.frame(true, s, 0x12, vec![7; 300], "the reinstate (ENTRY)");
            }
            // The suspension ends at M: every session with H goes, and one handshake.
            (false, 0x12) => {
                self.say(
                    "M applies the reinstate: the suspension ends; it starts a handshake with H",
                );
                self.m.now = t;
                let acts = self.m.ev(Input::Suspended(false));
                self.did(false, acts);
                let mine: Vec<u32> = self.held.iter().filter(|e| !e.0).map(|e| e.1).collect();
                for s in mine {
                    self.down(false, s);
                }
                self.script.push((t + 3, Do::FreshAtHub));
                self.script.push((t + 4, Do::FreshAtMember));
            }
            _ => {}
        }
    }

    fn act(&mut self, what: Do) {
        match what {
            Do::SuspendedAtHub => {
                self.say("H: the notice against M is in force; its sessions with M are erased");
                self.down(true, 0x21);
            }
            Do::MemberSends => self.frame(false, 0x11, 0x10, vec![0; 89], "HEAD"),
            Do::DoorAtHub => {
                self.up(true, 0x22, SessionKind::ControlOnly);
                self.frame(true, 0x22, 0x10, vec![0; 89], "HEAD");
                self.frame(true, 0x22, 0x15, vec![0; 165], "the notice (SUSPENSION)");
            }
            Do::NormalAtMember => self.up(false, 0x12, SessionKind::Normal),
            Do::OlderGoesAtMember => self.down(false, 0x11),
            Do::ReinstatedAtHub => {
                self.say("H applies the reinstate");
                self.lifted = true;
                self.frame(true, 0x22, 0x10, vec![0; 89], "HEAD, the new head");
                self.down(true, 0x22);
            }
            Do::BackAtHub => {
                self.up(true, 0x23, SessionKind::Normal);
                self.frame(true, 0x23, 0x10, vec![0; 89], "HEAD, the new head");
            }
            Do::BackAtMember => {
                self.up(false, 0x13, SessionKind::ControlOnly);
                self.behind_door(0x13);
            }
            Do::AgainAtHub => {
                self.up(true, 0x25, SessionKind::Normal);
                self.frame(true, 0x25, 0x10, vec![0; 89], "HEAD, the new head");
            }
            Do::AgainAtMember => {
                self.say("M: the control-only session before it is erased (K5P §5: one slot)");
                self.down(false, 0x13);
                self.up(false, 0x15, SessionKind::ControlOnly);
                self.behind_door(0x15);
            }
            Do::FreshAtHub => self.up(true, 0x24, SessionKind::Normal),
            Do::FreshAtMember => self.up(false, 0x14, SessionKind::Normal),
        }
    }

    /// One millisecond at a time, to `end`.
    fn run(&mut self, end: u64) {
        while self.now < end {
            self.now += 1;
            // What arrives, in the order it was sent; then what the row has happen; then
            // what is due.
            while let Some(i) = self.wire.iter().position(|w| w.0 <= self.now) {
                let (_, to_hub, packet, session) = self.wire.remove(i).expect("there");
                self.arrive(to_hub, &packet, session);
                self.flush();
            }
            while let Some(i) = self.script.iter().position(|(t, _)| *t <= self.now) {
                let (_, what) = self.script.remove(i);
                self.act(what);
            }
            for hub in [false, true] {
                let x = if hub { &mut self.h } else { &mut self.m };
                let acts = x.run(self.now);
                self.did(hub, acts);
            }
            self.flush();
        }
    }
}

fn shown(a: Addr) -> String {
    if a == outside() {
        "X:p1".into()
    } else if a == behind_nat() {
        "M's own address behind the NAT".into()
    } else {
        format!("{a:?}")
    }
}

/// The row's run: its lines from 0 s on, and the world at its end.
fn pn63() -> World {
    let mut w = World::new();
    w.ends = vec![
        (0x21, 0x11),
        (0x22, 0x12),
        (0x23, 0x13),
        (0x24, 0x14),
        (0x25, 0x15),
    ];
    w.now = 1;
    w.up(false, 0x11, SessionKind::Normal);
    w.up(true, 0x21, SessionKind::Normal);
    w.run(10_000);
    assert_eq!(
        w.h.view(
            &MEMBER,
            Via::Direct {
                local: L0,
                remote: outside()
            }
        )
        .map(|p| p.state),
        Some(State::Validated),
        "H's path to M before the suspension"
    );
    let z = 10_000;
    w.zero = z;
    w.script = vec![
        (z + 1_000, Do::SuspendedAtHub),
        (z + 5_000, Do::MemberSends),
        // K5P: DEAD_AFTER at 20 s, 15 s after the frame nothing answered; the INIT takes
        // 1 ms, the RESP 1 ms, the CONF 1 ms and the ACK 1 ms.
        (z + 20_003, Do::DoorAtHub),
        (z + 20_004, Do::NormalAtMember),
        (z + 30_004, Do::OlderGoesAtMember),
        (z + 60_000, Do::ReinstatedAtHub),
    ];
    w.run(z + 61_000);
    w
}

/// PN63: a member behind a NAT, suspended at the hub only, has the notice against it 6 ms
/// after its next handshake with the hub is done, and is back 37 ms after the hub applied
/// the reinstate, with nothing carried to it by hand. Every line is the record's.
#[test]
fn pn63_a_member_behind_a_nat_is_told_at_the_door_and_let_back_in() {
    let w = pn63();
    let text = w.lines.join("\n");
    println!("PN63-BEGIN\n{text}\nPN63-END");
    for end in [(true, 0x24), (false, 0x14)] {
        assert!(w.held.contains(&end), "a normal session again");
    }
    assert!(w.wait.is_empty(), "nothing waits for a path");
    let record = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../spec/vectors/paths/pn63-the-door.json"
    ))
    .expect("the record");
    let lines: Vec<&str> = record
        .lines()
        .map(str::trim)
        .skip_while(|l| *l != "\"lines\": [")
        .skip(1)
        .take_while(|l| !l.starts_with(']'))
        .map(|l| l.trim_end_matches(',').trim_matches('"'))
        .collect();
    assert_eq!(lines, w.lines, "the record's lines");
}
