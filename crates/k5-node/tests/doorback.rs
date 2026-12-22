//! Control §7: "Back through the door" (draft 100, rules 1 to 3; row CN168), and a
//! suspended machine with the members that are not hubs (draft 103; row CN171).
//!
//! The reference's record `node-door-back` is replayed on two real nodes, a hub and a
//! member `M`, with the sessions between them played by the test as the record's
//! readings say: a handshake takes no time; `M` renews its newest session with the hub
//! `REKEY_AFTER` (120 s) after it was made; a frame goes on the sender's newest session
//! (K5P §5, draft 76) and is lost if that session has no other end; and the door's ends
//! carry what K5P §2 lets them (k5-p's own tests are where that is checked). What is
//! compared is what the NODE decides: every handshake `M` starts and why, every
//! session and its two ends, every `GET_ENTRIES` (its second, its session, which
//! repeat), what the hub's door dropped, and where `M` ends. **By outcome:** the world,
//! the entries and the frames' bytes are this harness's.

#[path = "../../k5-roster/tests/judge/mod.rs"]
mod judge;
mod sim;

use judge::json::{self, Json};
use judge::timecase::Kc;
use judge::{CoSigner, Token, signed_entry};
use k5control::apply::apply;
use k5control::entry::{Body, Change};
use k5control::file::Message;
use k5control::frames::Frame;
use k5control::objects::Notice;
use k5node::{Input, Lease, PeerId, Role, SessionKind};
use sim::setup::{disk, member, started, world};
use sim::{Host, P};

const HEAD: u8 = 0x10;
const GET_ENTRIES: u8 = 0x11;
const ENTRY: u8 = 0x12;
const HEARTBEAT: u8 = 0x13;
const SUSPENSION: u8 = 0x15;

/// K5P §5: a session with a hub is renewed as soon as this has passed.
const REKEY_AFTER: u64 = 120;

const RULE_1: &str = "rule 1 / K5P §2: the suspension ended at M";
const RULE_2: &str = "rule 2: a head first named";
const RENEWAL: &str = "REKEY_AFTER";
const OWN_NOTICE: &str = "draft 104: its own notice first sent to the hub";
const A_REPEAT: &str = "dropped as a repeat";
const LIFTED: &str = "refused: the hub holds it lifted (§3.6)";

/// A notice against `peer` by tokens A and B, stamped with epoch 0.
fn notice(kc: &Kc, peer: PeerId, id: u8) -> Vec<u8> {
    let mut notice = Notice {
        network_id: kc.world.chain[0].body.entry_id(&P),
        notice_id: [id; 8],
        peer_id: peer,
        epoch: 0,
        approvals: Vec::new(),
    };
    let object = notice.signed_part();
    let mut approvals: Vec<([u8; 34], [u8; 64])> = [Token::A, Token::B]
        .iter()
        .map(|t| (t.record(), t.sign(b"k5r suspend", &object)))
        .collect();
    approvals.sort();
    notice.approvals = approvals;
    notice.encode()
}

/// One more entry on the world's chain, approved by tokens A and B. Returns its bytes.
fn entry(kc: &mut Kc, change: &Change) -> Vec<u8> {
    let state = kc.world.state.clone();
    let after = apply(&P, &state, change).expect("the change applies");
    let last = kc.world.chain.last().expect("a chain");
    let (change_type, bytes) = change.encode();
    let body = Body {
        network_id: kc.world.chain[0].body.entry_id(&P),
        epoch: last.body.epoch + 1,
        prev: last.body.entry_id(&P),
        change_type,
        change: bytes,
        state_hash: after.hash(&P),
    };
    let signed = signed_entry(&state, body, &[Token::A, Token::B], None, CoSigner::Active);
    let bytes = signed.encode();
    kc.world.chain.push(signed);
    kc.world.state = after;
    bytes
}

/// A file with one frame in it, given to a machine.
fn import(host: &mut Host, ctype: u8, body: &[u8]) {
    let messages = [Message {
        ctype,
        body: body.to_vec(),
    }];
    host.give(Input::Imported {
        id: 77,
        messages: &messages,
    });
}

fn head_of(host: &Host) -> (u64, [u8; 32]) {
    let log = host.node.machine().expect("a running node").log();
    (log.head_epoch(), log.head())
}

/// What the head named by a `HEAD` frame's body is.
fn named(body: &[u8]) -> [u8; 32] {
    let Ok(Frame::Head { head, .. }) = Frame::decode(HEAD, body) else {
        panic!("a HEAD frame");
    };
    head
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    Door,
    Normal,
}

impl End {
    fn word(self) -> &'static str {
        match self {
            End::Door => "door",
            End::Normal => "normal",
        }
    }

    /// The kind k5-p gives the node for it: a door is made control-only.
    fn kind(self) -> SessionKind {
        match self {
            End::Door => SessionKind::ControlOnly,
            End::Normal => SessionKind::Normal,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct Session {
    id: u32,
    made: u64,
    hub: End,
    m: End,
    /// The hub still holds its end.
    at_hub: bool,
    /// `M` still holds its end.
    at_m: bool,
}

/// A hub and a member `M`, both real nodes, and the sessions between them.
struct Run {
    hub: Host,
    m: Host,
    hub_id: PeerId,
    m_id: PeerId,
    now: u64,
    sessions: Vec<Session>,
    /// Every handshake `M` started: the second, and why.
    handshakes: Vec<(u64, &'static str)>,
    /// Every `GET_ENTRIES` `M` sent: the second, the session, which repeat on it.
    asks: Vec<(u64, u32, u64)>,
    /// The hub's next `HEAD` is lost on the way.
    lose_a_head: bool,
    /// The hub held `M` suspended when last looked at.
    hub_held: bool,
    /// `M` was behind the door when last looked at.
    m_behind: bool,
    /// Every `HEAD` `M` was given: the second, the session, the head it named.
    heads: Vec<(u64, u32, [u8; 32])>,
    /// Every notice `M` gave the hub: the second, the session, what the hub did with it.
    notices: Vec<(u64, u32, &'static str)>,
    /// How many handshakes `M` had asked for because it first sent a hub the notice
    /// against itself, when last looked at.
    own_notice_handshakes: u64,
}

impl Run {
    /// The hub and `M`, a notice against `M` in force at both, and the session of 0 s,
    /// the door at both ends. On it `M` gives the hub the notice against itself, a first
    /// time, and so handshakes with the hub at once (control §7, draft 104): the run
    /// begins with two sessions, the second in the first's place.
    fn new(kc: &Kc) -> Run {
        let (hub_id, m_id) = (kc.hubs["ha"], member(kc, "alpha"));
        let mut hub = started(Role::Hub, hub_id, disk(kc, None));
        let mut m = started(Role::Member, m_id, disk(kc, None));
        assert!(hub.ready.is_some(), "{:?}", hub.alarms);
        assert!(m.ready.is_some(), "{:?}", m.alarms);
        let against_m = notice(kc, m_id, 7);
        import(&mut hub, SUSPENSION, &against_m);
        import(&mut m, SUSPENSION, &against_m);
        assert_eq!(hub.admits.get(&m_id).map(|a| a.0), Some(true), "the door");
        assert!(m.suspended, "M knows it is suspended");
        assert!(
            m.handshakes.is_empty(),
            "M holds no session: nothing is asked"
        );
        hub.sent.clear();
        m.sent.clear();
        let mut run = Run {
            hub,
            m,
            hub_id,
            m_id,
            now: 0,
            sessions: Vec::new(),
            handshakes: Vec::new(),
            asks: Vec::new(),
            lose_a_head: false,
            hub_held: true,
            m_behind: true,
            heads: Vec::new(),
            notices: Vec::new(),
            own_notice_handshakes: 0,
        };
        run.session();
        run.settle();
        run
    }

    /// A handshake: a session, Established at both ends at this instant. The hub's end
    /// is the door if the hub holds `M` suspended, and `M`'s if `M` is behind the door.
    fn session(&mut self) {
        let id = self.sessions.len() as u32 + 1;
        let hub = if self.hub.admits.get(&self.m_id).is_some_and(|a| a.0) {
            End::Door
        } else {
            End::Normal
        };
        let m = if self.m.suspended {
            End::Door
        } else {
            End::Normal
        };
        // K5P §5: a newer door replaces an older one in its slot, at each end. The end
        // that held the older one is told it is gone, before the new one is up.
        for at in 0..self.sessions.len() {
            let s = self.sessions[at];
            if hub == End::Door && s.at_hub && s.hub == End::Door {
                self.sessions[at].at_hub = false;
                self.hub.session_down(self.m_id, s.id);
            }
            if m == End::Door && s.at_m && s.m == End::Door {
                self.sessions[at].at_m = false;
                self.m.session_down(self.hub_id, s.id);
            }
        }
        self.sessions.push(Session {
            id,
            made: self.now,
            hub,
            m,
            at_hub: true,
            at_m: true,
        });
        // Each is told the other's epoch, as a handshake payload tells it.
        let (hub_epoch, m_epoch) = (head_of(&self.hub).0, head_of(&self.m).0);
        self.hub.give(Input::SessionUp {
            peer: self.m_id,
            session: id,
            kind: hub.kind(),
            roster: (m_epoch, [0; 8]),
            join: None,
        });
        self.m.give(Input::SessionUp {
            peer: self.hub_id,
            session: id,
            kind: m.kind(),
            roster: (hub_epoch, [0; 8]),
            join: None,
        });
    }

    fn handshake(&mut self, why: &'static str) {
        self.handshakes.push((self.now, why));
        self.session();
    }

    /// Carries what each machine has to send, and does what k5-p does when it is told:
    /// until nothing moves.
    fn settle(&mut self) {
        for _ in 0..1_000 {
            let mut moved = false;
            for (peer, ctype, body) in std::mem::take(&mut self.hub.sent) {
                moved = true;
                if peer != self.m_id {
                    continue;
                }
                // On the hub's newest session with M.
                let Some(on) = self.sessions.iter().rev().find(|s| s.at_hub).copied() else {
                    continue;
                };
                // K5P §2: what a hub's end of the door sends.
                if on.hub == End::Door && !matches!(ctype, 0x10 | 0x15 | 0x26 | 0x27 | 0x2B) {
                    continue;
                }
                if ctype == HEAD && self.lose_a_head {
                    self.lose_a_head = false;
                    continue;
                }
                if !on.at_m {
                    continue;
                }
                if ctype == HEAD {
                    self.heads.push((self.now, on.id, named(&body)));
                }
                self.m.frame(self.hub_id, on.id, ctype, &body);
            }
            // K5P §2: a hub that no longer holds the machine suspended erases its end of
            // the door, after what it sent in the same breath (rule 3).
            let held = self.hub.admits.get(&self.m_id).is_some_and(|a| a.0);
            if self.hub_held && !held {
                moved = true;
                for at in 0..self.sessions.len() {
                    let s = self.sessions[at];
                    if s.at_hub && s.hub == End::Door {
                        self.sessions[at].at_hub = false;
                        self.hub.session_down(self.m_id, s.id);
                    }
                }
            }
            self.hub_held = held;
            for (peer, ctype, body) in std::mem::take(&mut self.m.sent) {
                moved = true;
                if peer != self.hub_id {
                    continue;
                }
                // On M's newest session with the hub (K5P §5, draft 76).
                let Some(on) = self.sessions.iter().rev().find(|s| s.at_m).copied() else {
                    continue;
                };
                // K5P §2: what the member's end of the door sends.
                if on.m == End::Door && !matches!(ctype, 0x11 | 0x15 | 0x1A | 0x25 | 0x27) {
                    continue;
                }
                if ctype == GET_ENTRIES {
                    let again = self.asks.iter().filter(|a| a.1 == on.id).count() as u64;
                    self.asks.push((self.now, on.id, again));
                }
                if !on.at_hub {
                    continue;
                }
                let before = self.hub.node.counts();
                let (held, refused) = (before.notices_held, before.notices_refused);
                self.hub.frame(self.m_id, on.id, ctype, &body);
                if ctype == SUSPENSION {
                    // The one notice of this world: the one against M.
                    let after = self.hub.node.counts();
                    let did = match (after.notices_held - held, after.notices_refused - refused) {
                        (1, 0) => A_REPEAT,
                        (0, 1) => LIFTED,
                        other => panic!(
                            "at {} s the hub neither dropped M's notice on {} as a repeat \
                             nor refused it (held, refused): {other:?}",
                            self.now, on.id
                        ),
                    };
                    self.notices.push((self.now, on.id, did));
                }
            }
            // The node asks for a handshake: because it first sent this hub the notice
            // against itself (draft 104), or by rule 2.
            for peer in std::mem::take(&mut self.m.handshakes) {
                moved = true;
                assert_eq!(peer, self.hub_id, "with the hub");
                let own = self.m.node.counts().own_notice_handshakes;
                let why = if own > self.own_notice_handshakes {
                    OWN_NOTICE
                } else {
                    RULE_2
                };
                self.own_notice_handshakes = own;
                self.handshake(why);
            }
            // Rule 1 and K5P §2: the suspension has ended at M. It erases every session
            // it holds with the hub and starts one handshake.
            if self.m_behind && !self.m.suspended {
                moved = true;
                for at in 0..self.sessions.len() {
                    let s = self.sessions[at];
                    if s.at_m {
                        self.sessions[at].at_m = false;
                        self.m.session_down(self.hub_id, s.id);
                    }
                }
                self.handshake(RULE_1);
            }
            self.m_behind = self.m.suspended;
            if !moved {
                return;
            }
        }
        panic!("the machines never stop talking");
    }

    /// Seconds pass, one at a time, up to `until`.
    fn run_to(&mut self, until: u64) {
        while self.now < until {
            self.now += 1;
            self.hub.tick(1);
            self.m.tick(1);
            self.settle();
            let newest = self.sessions.iter().rev().find(|s| s.at_m).map(|s| s.made);
            if newest.is_some_and(|made| self.now >= made + REKEY_AFTER) {
                self.handshake(RENEWAL);
                self.settle();
            }
        }
    }

    /// The hub applies an entry, given to it as a file.
    fn hub_applies(&mut self, bytes: &[u8]) {
        let before = head_of(&self.hub).1;
        import(&mut self.hub, ENTRY, bytes);
        assert_ne!(head_of(&self.hub).1, before, "the hub applied it");
        self.settle();
    }

    /// Compares this run with the record's case, field by field.
    fn compare(&self, case: &Json, h0: [u8; 32], h1: [u8; 32], dropped_before: u64) {
        let want: Vec<(u64, String)> = case
            .get("handshakes by M (t, why)")
            .list()
            .iter()
            .map(|pair| (pair.list()[0].number(), pair.list()[1].text().to_string()))
            .collect();
        let got: Vec<(u64, String)> = self
            .handshakes
            .iter()
            .map(|(at, why)| (*at, why.to_string()))
            .collect();
        assert_eq!(got, want, "the handshakes M started, and why");
        let want: Vec<(u64, u64, String, String)> = case
            .get("sessions (id, made at, the hub's end, M's end)")
            .list()
            .iter()
            .map(|s| {
                let s = s.list();
                (
                    s[0].number(),
                    s[1].number(),
                    s[2].text().to_string(),
                    s[3].text().to_string(),
                )
            })
            .collect();
        let got: Vec<(u64, u64, String, String)> = self
            .sessions
            .iter()
            .map(|s| {
                (
                    u64::from(s.id),
                    s.made,
                    s.hub.word().to_string(),
                    s.m.word().to_string(),
                )
            })
            .collect();
        assert_eq!(got, want, "the sessions and their ends");
        let want: Vec<(u64, u32, u64)> = case
            .get("GET_ENTRIES sent (t, on session, n)")
            .list()
            .iter()
            .map(|a| {
                let a = a.list();
                (a[0].number(), a[1].number() as u32, a[2].number())
            })
            .collect();
        assert_eq!(self.asks, want, "every GET_ENTRIES of M");
        let want: Vec<(u64, u32, String)> = case
            .get("notices M gave on new sessions (t, on session, at the hub)")
            .list()
            .iter()
            .map(|n| {
                let n = n.list();
                (n[0].number(), n[1].number() as u32, n[2].text().to_string())
            })
            .collect();
        let got: Vec<(u64, u32, String)> = self
            .notices
            .iter()
            .map(|(at, on, did)| (*at, *on, did.to_string()))
            .collect();
        assert_eq!(
            got, want,
            "every notice M gave the hub, and what the hub did with it"
        );
        assert_eq!(
            self.hub.node.counts().door_dropped - dropped_before,
            case.get("dropped and counted at the hub").number(),
            "dropped at the hub's door"
        );
        let end = case.get("M at the end (holds, suspended)").list();
        let holds = match end[0].text() {
            "H0" => h0,
            "H1" => h1,
            other => panic!("a head named {other}"),
        };
        assert_eq!(head_of(&self.m).1, holds, "M's head at the end");
        assert!(
            matches!(end[1], Json::Bool(still) if still == self.m.suspended),
            "whether M is still suspended: {:?}, and here {}",
            end[1],
            self.m.suspended
        );
    }
}

/// The world, the run at 0 s, and `H0`.
fn at_0s() -> (Kc, Run, [u8; 32]) {
    let kc = world(&["HUBS 2"]);
    let run = Run::new(&kc);
    let h0 = head_of(&run.hub).1;
    assert_eq!(head_of(&run.m).1, h0, "both hold H0");
    // The session of 0 s, and the one M's first notice to the hub asked for.
    assert_eq!(run.sessions.len(), 2);
    for s in &run.sessions {
        assert_eq!((s.hub, s.m), (End::Door, End::Door));
    }
    assert_eq!(run.handshakes, [(0, OWN_NOTICE)]);
    assert_eq!(
        run.notices,
        [(0, 1, A_REPEAT), (0, 2, A_REPEAT)],
        "M gives its notice on each new session"
    );
    (kc, run, h0)
}

/// (a): at 30 s the hub applies a reinstate that lists the notice, and its `HEAD` of
/// that instant reaches `M`.
#[test]
fn the_references_record_of_the_way_back_through_the_door_a() {
    let record = json::vector("node/node-door-back");
    let (mut kc, mut run, h0) = at_0s();
    let dropped = run.hub.node.counts().door_dropped;
    run.run_to(29);
    run.now = 30;
    run.hub.tick(1);
    run.m.tick(1);
    run.settle();
    let reinstate = entry(&mut kc, &Change::Reinstate(vec![[7; 8]]));
    run.hub.trace.clear();
    run.hub_applies(&reinstate);
    let h1 = head_of(&run.hub).1;
    // Rule 3: the hub's HEAD naming H1 went on the session of 0 s before the hub was
    // told the suspension had ended (which is what erases its end).
    let head_at = run
        .hub
        .trace
        .iter()
        .position(|line| line.starts_with("Send {") && line.contains("ctype: 0x10"))
        .expect("the hub sent a HEAD");
    let admit_at = run
        .hub
        .trace
        .iter()
        .position(|line| line.starts_with("Admit {") && line.contains("suspended: false"))
        .expect("the hub said the suspension had ended");
    assert!(head_at < admit_at, "the HEAD first: {:?}", run.hub.trace);
    assert_eq!(run.heads.iter().find(|h| h.0 == 30), Some(&(30, 2, h1)));
    run.run_to(140);
    run.compare(record.get("(a)"), h0, h1, dropped);
    // On the session rule 2 made, the hub's HEAD named H1 before M asked.
    assert!(run.heads.contains(&(30, 3, h1)));
}

/// (b): the same, and the hub's `HEAD` at 30 s is lost.
#[test]
fn the_references_record_of_the_way_back_through_the_door_b() {
    let record = json::vector("node/node-door-back");
    let (mut kc, mut run, h0) = at_0s();
    let dropped = run.hub.node.counts().door_dropped;
    run.run_to(30);
    let reinstate = entry(&mut kc, &Change::Reinstate(vec![[7; 8]]));
    run.lose_a_head = true;
    run.hub_applies(&reinstate);
    assert!(!run.lose_a_head, "a HEAD was sent, and lost");
    let h1 = head_of(&run.hub).1;
    run.run_to(230);
    run.compare(
        record.get("(b) the hub's HEAD at 30 s lost"),
        h0,
        h1,
        dropped,
    );
    assert!(
        run.heads.iter().all(|h| h.0 == 0 || h.0 >= 120),
        "after the HEAD of 0 s M heard nothing before its own handshake: {:?}",
        run.heads
    );
}

/// (c): in place of the reinstate the hub applies an entry that adds another machine.
#[test]
fn the_references_record_of_the_way_back_through_the_door_c() {
    let record = json::vector("node/node-door-back");
    let (mut kc, mut run, h0) = at_0s();
    let dropped = run.hub.node.counts().door_dropped;
    run.run_to(30);
    let another = kc.world.member("delta", "kd");
    let added = entry(&mut kc, &Change::AddMember(Box::new(another)));
    run.hub_applies(&added);
    let h1 = head_of(&run.hub).1;
    run.run_to(410);
    run.compare(record.get("(c)"), h0, h1, dropped);
    assert_eq!(
        run.m.node.counts().door_first_heads,
        1,
        "one head, named once"
    );
    assert_eq!(
        run.m.node.counts().door_asks,
        3,
        "one ask for each session after it"
    );
}

/// (c), the second run: the hub's head never changes.
#[test]
fn the_references_record_of_the_way_back_through_the_door_c_with_no_new_head() {
    let record = json::vector("node/node-door-back");
    let (_kc, mut run, h0) = at_0s();
    let dropped = run.hub.node.counts().door_dropped;
    run.run_to(350);
    run.compare(
        record.get("(c) the hub's head never changes"),
        h0,
        h0,
        dropped,
    );
    assert_eq!(run.m.node.counts().door_first_heads, 0);
}

/// CN171 (control §7 and §6.4, draft 103): from the moment a notice against it is in
/// force at a machine, every member that is not a hub is gone there (forgotten in that
/// call, before the disk), and the hubs stay; nothing is said of those members while
/// it lasts, a restart included; when the notice ends each of them is back, said after
/// `Suspended(false)`.
#[test]
fn cn171_a_suspended_machine_and_the_members_that_are_not_hubs() {
    let mut kc = world(&["HUBS 2"]);
    let (alpha, bravo, charlie) = (
        member(&kc, "alpha"),
        member(&kc, "bravo"),
        member(&kc, "charlie"),
    );
    let (ha, hb) = (kc.hubs["ha"], kc.hubs["hb"]);
    let mut m = started(Role::Member, alpha, disk(&kc, None));
    assert!(m.ready.is_some(), "{:?}", m.alarms);
    m.session_up(ha, 10);
    m.session_up(bravo, 1);
    m.session_up(charlie, 2);
    for peer in [ha, hb, bravo, charlie] {
        assert!(m.admits.contains_key(&peer));
    }
    // The disk is slow: what follows is said before anything is saved.
    m.hold_writes = true;
    m.trace.clear();
    m.frame(ha, 10, SUSPENSION, &notice(&kc, alpha, 7));
    assert!(m.suspended);
    let mut gone = m.forgot.clone();
    gone.sort_unstable();
    let mut members = vec![bravo, charlie];
    members.sort_unstable();
    assert_eq!(gone, members, "each member that is no hub, once");
    assert!(m.admits.contains_key(&ha) && m.admits.contains_key(&hb));
    assert!(!m.admits.contains_key(&bravo) && !m.admits.contains_key(&charlie));
    let said = m
        .trace
        .iter()
        .position(|line| line == "Suspended(true)")
        .expect("said");
    let forgot = m
        .trace
        .iter()
        .position(|line| line.starts_with("Forget {"))
        .expect("forgotten");
    assert!(said < forgot, "{:?}", m.trace);
    assert!(!m.held.is_empty(), "the state write has not landed");
    m.hold_writes = false;
    m.land();
    m.session_down(bravo, 1);
    m.session_down(charlie, 2);
    // Nothing is said of them while it lasts: a heartbeat round, a session of theirs
    // that k5-p would not have made, a restart.
    m.tick(120);
    assert!(!m.admits.contains_key(&bravo) && !m.admits.contains_key(&charlie));
    m.crash();
    assert!(m.suspended, "still suspended after a restart");
    assert!(m.admits.contains_key(&ha) && m.admits.contains_key(&hb));
    assert!(!m.admits.contains_key(&bravo) && !m.admits.contains_key(&charlie));
    assert!(m.handshakes.is_empty());
    // The notice ends: a reinstate, carried to M as a file.
    let reinstate = entry(&mut kc, &Change::Reinstate(vec![[7; 8]]));
    m.trace.clear();
    import(&mut m, ENTRY, &reinstate);
    assert!(!m.suspended, "the notice has ended at M");
    assert!(m.admits.contains_key(&bravo) && m.admits.contains_key(&charlie));
    let over = m
        .trace
        .iter()
        .position(|line| line == "Suspended(false)")
        .expect("said");
    let back = m
        .trace
        .iter()
        .position(|line| line.starts_with("Admit {"))
        .expect("the members are back");
    assert!(over < back, "{:?}", m.trace);
    assert_eq!(
        m.trace
            .iter()
            .filter(|line| line.starts_with("Admit {"))
            .count(),
        2,
        "the two members and no hub: {:?}",
        m.trace
    );
    // A handshake with a member starts when M next has something for it (K5P §8.5):
    // the node asks for none.
    assert!(m.handshakes.is_empty());
}

/// Rule 2 at the node, away from the record: a `HEAD` that names a head `M` holds asks
/// nothing; the same new head again on the session it came on asks nothing; a session
/// that was there when the head was first named is never asked on; another new head is
/// a first time again; and after a restart the next is a first time.
#[test]
fn behind_the_door_a_head_is_a_first_time_once_and_an_ask_is_one_for_each_later_session() {
    let (mut kc, mut run, h0) = at_0s();
    // A second session beside the one M holds (2), made before any new head. It is
    // given to the node directly, so that M holds both: the run's own sessions are
    // doors, and a newer door replaces the older one.
    run.m.session_up(run.hub_id, 1);
    run.settle();
    assert!(run.m.handshakes.is_empty(), "its own notice asks once");
    let another = kc.world.member("delta", "kd");
    let added = entry(&mut kc, &Change::AddMember(Box::new(another)));
    run.hub_applies(&added);
    let h1 = head_of(&run.hub).1;
    assert_ne!(h0, h1);
    let head = |host: &Host| {
        let (epoch, head) = head_of(host);
        Frame::Head {
            epoch,
            head,
            reroot: [0; 32],
            est: 0,
            top: 0,
            frozen: false,
        }
        .encode()
        .1
    };
    let h1_frame = head(&run.hub);
    // The first time, on session 2: remembered, a handshake asked for, nothing asked.
    run.m.frame(run.hub_id, 2, HEAD, &h1_frame);
    assert_eq!(run.m.handshakes, [run.hub_id]);
    assert!(run.m.sent.is_empty(), "nothing is asked on that session");
    // Again on session 2 and on session 1, which were both there: nothing.
    run.m.handshakes.clear();
    run.m.frame(run.hub_id, 2, HEAD, &h1_frame);
    run.m.frame(run.hub_id, 1, HEAD, &h1_frame);
    assert!(run.m.handshakes.is_empty() && run.m.sent.is_empty());
    // A session made after it: its HEAD opens one ask, and a second HEAD there none.
    let asks = |host: &Host| host.sent.iter().filter(|s| s.1 == GET_ENTRIES).count();
    run.m.session_up(run.hub_id, 3);
    assert_eq!(asks(&run.m), 0, "nothing at Established: the HEAD opens it");
    run.m.frame(run.hub_id, 3, HEAD, &h1_frame);
    assert_eq!(asks(&run.m), 1);
    run.m.frame(run.hub_id, 3, HEAD, &h1_frame);
    assert_eq!(asks(&run.m), 1, "once on each such session");
    assert!(run.m.handshakes.is_empty());
    // A head M holds asks nothing and starts nothing.
    run.m.sent.clear();
    let h0_frame = head(&run.m);
    run.m.frame(run.hub_id, 3, HEAD, &h0_frame);
    assert!(run.m.handshakes.is_empty() && run.m.sent.is_empty());
    // A `HEAD` that names nothing is counted as any machine counts it, and that is all.
    let malformed = run.m.node.counts().malformed;
    let zeros = Frame::Head {
        epoch: 9,
        head: [0; 32],
        reroot: [0; 32],
        est: 0,
        top: 0,
        frozen: false,
    }
    .encode()
    .1;
    run.m.frame(run.hub_id, 3, HEAD, &zeros);
    assert_eq!(run.m.node.counts().malformed, malformed + 1);
    assert!(run.m.handshakes.is_empty() && run.m.sent.is_empty());
    // An ask goes with its session: when the hub's next session comes up, the repeats of
    // the one under way stop, and nothing is asked until that session's own HEAD. Then
    // one ask, sent again 1, 3 and 7 seconds later and no more.
    // (The hub's handshake payload shows its epoch, above M's: away from the door that
    // alone would open an ask at Established.)
    let hub_epoch = head_of(&run.hub).0;
    assert!(hub_epoch > head_of(&run.m).0);
    run.m.session_up_at(run.hub_id, 4, hub_epoch);
    assert_eq!(asks(&run.m), 0, "nothing at Established, whatever was open");
    run.m.tick(8);
    assert_eq!(
        asks(&run.m),
        0,
        "nothing on a session whose HEAD has not come"
    );
    run.m.frame(run.hub_id, 4, HEAD, &h1_frame);
    assert_eq!(asks(&run.m), 1);
    run.m.tick(20);
    assert_eq!(asks(&run.m), 4, "the ask, and again at 1, 3 and 7 s");
    // A later session of a number that was there when the head was first named is
    // another session: it is asked on. So is a later session of a number already asked
    // on.
    run.m.sent.clear();
    for number in [1, 3] {
        run.m.session_down(run.hub_id, number);
        run.m.session_up(run.hub_id, number);
        run.m.frame(run.hub_id, number, HEAD, &h1_frame);
    }
    assert_eq!(asks(&run.m), 2, "one for each");
    assert!(run.m.handshakes.is_empty());
    assert_eq!(run.m.node.counts().door_first_heads, 1);
    // After a restart the remembered head is gone: the next HEAD is a first time.
    run.m.crash();
    assert!(run.m.suspended);
    run.m.session_up(run.hub_id, 5);
    // (Its own notice, given to the hub a first time since the restart: draft 104.)
    assert_eq!(run.m.handshakes, [run.hub_id]);
    run.m.handshakes.clear();
    run.m.sent.clear();
    run.m.frame(run.hub_id, 5, HEAD, &h1_frame);
    assert_eq!(run.m.handshakes, [run.hub_id]);
    assert!(run.m.sent.is_empty());
}

/// A member with a session with each of two hubs, both the door; and a `HEAD` body that
/// names a head one epoch above the member's, which it does not hold.
fn behind_two_hubs() -> (Kc, Host, PeerId, PeerId, Vec<u8>) {
    let mut kc = world(&["HUBS 2"]);
    let (ha, hb) = (kc.hubs["ha"], kc.hubs["hb"]);
    let alpha = member(&kc, "alpha");
    let mut m = started(Role::Member, alpha, disk(&kc, None));
    assert!(m.ready.is_some(), "{:?}", m.alarms);
    m.session_up(ha, 1);
    m.session_up(hb, 1);
    import(&mut m, SUSPENSION, &notice(&kc, alpha, 7));
    assert!(m.suspended);
    // Its own notice went to both, and a handshake with each was asked for (draft 104).
    assert_eq!(m.handshakes, [ha, hb]);
    m.handshakes.clear();
    let another = kc.world.member("delta", "kd");
    entry(&mut kc, &Change::AddMember(Box::new(another)));
    let last = kc.world.chain.last().expect("a chain");
    let h1 = Frame::Head {
        epoch: last.body.epoch,
        head: last.body.entry_id(&P),
        reroot: [0; 32],
        est: 0,
        top: 0,
        frozen: false,
    }
    .encode()
    .1;
    m.sent.clear();
    (kc, m, ha, hb, h1)
}

fn asks_to(host: &Host, hub: PeerId) -> usize {
    host.sent
        .iter()
        .filter(|s| s.0 == hub && s.1 == GET_ENTRIES)
        .count()
}

/// Rule 2's cost: "at most four dropped frames for each session". Each hub is asked on
/// its own sessions, when its own `HEAD` says: an ask to one hub asks no other, though
/// an ask is open with it.
#[test]
fn behind_the_door_an_ask_to_one_hub_asks_no_other() {
    let (_kc, mut m, ha, hb, h1) = behind_two_hubs();
    // Each names the head a first time: a handshake with each, and nothing asked.
    m.frame(ha, 1, HEAD, &h1);
    m.frame(hb, 1, HEAD, &h1);
    assert_eq!(m.handshakes, [ha, hb]);
    assert!(m.sent.is_empty());
    m.session_up(ha, 2);
    m.session_up(hb, 2);
    // ha's HEAD on its new session: ha is asked, and again at 1, 3 and 7 s; hb never.
    m.frame(ha, 2, HEAD, &h1);
    m.tick(20);
    assert_eq!((asks_to(&m, ha), asks_to(&m, hb)), (4, 0));
    // hb's, later: hb is asked its four, and ha no fifth.
    m.frame(hb, 2, HEAD, &h1);
    m.tick(20);
    assert_eq!((asks_to(&m, ha), asks_to(&m, hb)), (4, 4));
    assert_eq!(m.node.counts().door_asks, 2);
}

/// A catch-up under way when the suspension begins is over: behind the door a hub is
/// asked when rule 2 says, and not before.
#[test]
fn a_catch_up_under_way_ends_when_the_suspension_begins() {
    let mut kc = world(&["HUBS 2"]);
    let (ha, alpha) = (kc.hubs["ha"], member(&kc, "alpha"));
    let mut m = started(Role::Member, alpha, disk(&kc, None));
    m.session_up(ha, 1);
    let against_m = notice(&kc, alpha, 7);
    let another = kc.world.member("delta", "kd");
    entry(&mut kc, &Change::AddMember(Box::new(another)));
    let last = kc.world.chain.last().expect("a chain");
    let h1 = Frame::Head {
        epoch: last.body.epoch,
        head: last.body.entry_id(&P),
        reroot: [0; 32],
        est: 0,
        top: 0,
        frozen: false,
    }
    .encode()
    .1;
    m.sent.clear();
    m.frame(ha, 1, HEAD, &h1);
    assert_eq!(asks_to(&m, ha), 1, "behind: it asks, as any machine");
    m.tick(1);
    assert_eq!(asks_to(&m, ha), 2, "and again a second later");
    m.frame(ha, 1, SUSPENSION, &against_m);
    assert!(m.suspended);
    m.sent.clear();
    m.tick(20);
    assert_eq!(asks_to(&m, ha), 0, "no repeat goes through the door");
}

/// What a machine remembered behind the door is gone when the notice ends: under a
/// second notice, a head named under the first is a first time again, and the hub is
/// sent the new notice a first time again.
#[test]
fn a_second_suspension_remembers_nothing_of_the_first() {
    let mut kc = world(&["HUBS 2"]);
    let (ha, alpha) = (kc.hubs["ha"], member(&kc, "alpha"));
    let mut m = started(Role::Member, alpha, disk(&kc, None));
    m.session_up(ha, 10);
    m.frame(ha, 10, SUSPENSION, &notice(&kc, alpha, 7));
    assert!(m.suspended);
    assert!(
        m.handshakes.is_empty(),
        "nothing goes back to the hub it came from"
    );
    // Its next session with the hub: its own notice, a first time, and one handshake;
    // the session after that, the notice and no handshake.
    m.session_up(ha, 11);
    assert_eq!(m.handshakes, [ha]);
    m.handshakes.clear();
    m.session_up(ha, 12);
    assert!(m.handshakes.is_empty(), "once for each hub");
    // A head M never comes to hold, at its own epoch.
    let unknown = Frame::Head {
        epoch: head_of(&m).0,
        head: [0xC7; 32],
        reroot: [0; 32],
        est: 0,
        top: 0,
        frozen: false,
    }
    .encode()
    .1;
    m.frame(ha, 12, HEAD, &unknown);
    assert_eq!(m.handshakes, [ha], "a first time");
    m.handshakes.clear();
    let reinstate = entry(&mut kc, &Change::Reinstate(vec![[7; 8]]));
    import(&mut m, ENTRY, &reinstate);
    assert!(!m.suspended);
    m.frame(ha, 12, SUSPENSION, &notice(&kc, alpha, 8));
    assert!(m.suspended, "suspended again, by another notice");
    assert!(m.handshakes.is_empty());
    m.session_up(ha, 13);
    assert_eq!(
        m.handshakes,
        [ha],
        "the new notice, a first time for this hub"
    );
    m.handshakes.clear();
    m.sent.clear();
    m.frame(ha, 13, HEAD, &unknown);
    assert_eq!(m.handshakes, [ha], "a first time again");
    assert_eq!(
        asks_to(&m, ha),
        0,
        "and so nothing is asked on that session"
    );
}

fn notices_to(host: &Host, peer: PeerId) -> Vec<Vec<u8>> {
    host.sent
        .iter()
        .filter(|s| s.0 == peer && s.1 == SUSPENSION)
        .map(|s| s.2.clone())
        .collect()
}

/// A hub that holds a notice against `alpha`, with `alpha`'s session 1 at its door.
fn hub_with_the_door(kc: &Kc, hub: PeerId, against_m: &[u8]) -> Host {
    let mut host = started(Role::Hub, hub, disk(kc, None));
    import(&mut host, SUSPENSION, against_m);
    host.give(Input::SessionUp {
        peer: member(kc, "alpha"),
        session: 1,
        kind: SessionKind::ControlOnly,
        roster: (0, [0; 8]),
        join: None,
    });
    host.sent.clear();
    host
}

/// CN172 (a) and (c) (control §7, draft 104), at `M`: the notice against `M` is given
/// to it as a file while it holds a session with `H1` and none with `H2`. It passes the
/// notice on to `H1` and asks for a handshake with `H1` at once; on its later session
/// with `H2` it gives the notice and asks for a handshake with `H2`; and on no later
/// session does it ask for another, though it gives the notice on each. Given the
/// notice again, it passes nothing on. Nothing goes to a member that is no hub. (`M`
/// cannot tell a hub that held the notice from one that lacked it: (c) is the same at
/// `M`.)
#[test]
fn cn172_a_its_own_notice_goes_to_each_hub_with_one_handshake_for_each() {
    let kc = world(&["HUBS 2"]);
    let (h1, h2) = (kc.hubs["ha"], kc.hubs["hb"]);
    let (alpha, bravo) = (member(&kc, "alpha"), member(&kc, "bravo"));
    let against_m = notice(&kc, alpha, 7);
    let mut m = started(Role::Member, alpha, disk(&kc, None));
    m.session_up(h1, 1);
    m.session_up(bravo, 1);
    m.sent.clear();
    m.trace.clear();
    import(&mut m, SUSPENSION, &against_m);
    assert!(m.suspended);
    assert_eq!(notices_to(&m, h1), std::slice::from_ref(&against_m));
    assert!(
        notices_to(&m, bravo).is_empty(),
        "a member that is no hub is gone"
    );
    assert_eq!(m.handshakes, [h1], "a handshake with H1 at once");
    // The notice first, then the handshake.
    let sent = m
        .trace
        .iter()
        .position(|line| line.starts_with("Send {") && line.contains("ctype: 0x15"))
        .expect("the notice");
    let asked = m
        .trace
        .iter()
        .position(|line| line.starts_with("Handshake {"))
        .expect("the handshake");
    assert!(sent < asked, "{:?}", m.trace);
    // Given again: held, and passed on to nobody.
    m.sent.clear();
    m.handshakes.clear();
    import(&mut m, SUSPENSION, &against_m);
    assert!(m.sent.is_empty() && m.handshakes.is_empty(), "once");
    // The session that handshake makes: the notice again, and no handshake.
    m.session_up(h1, 2);
    assert_eq!(notices_to(&m, h1), std::slice::from_ref(&against_m));
    assert!(m.handshakes.is_empty(), "once for each hub");
    // Its first session with H2: the notice as soon as it is Established, and a
    // handshake with H2; on the session after, the notice alone.
    m.sent.clear();
    m.session_up(h2, 1);
    assert_eq!(notices_to(&m, h2), std::slice::from_ref(&against_m));
    assert_eq!(m.handshakes, [h2]);
    m.handshakes.clear();
    m.sent.clear();
    m.session_up(h2, 2);
    assert_eq!(notices_to(&m, h2), std::slice::from_ref(&against_m));
    assert!(m.handshakes.is_empty());
    assert_eq!(m.node.counts().own_notice_handshakes, 2);
    // Given to M by one hub in a frame, another start: to the other hub only, with its
    // handshake; nothing back to where it came from.
    let mut m = started(Role::Member, alpha, disk(&kc, None));
    m.session_up(h1, 1);
    m.session_up(h2, 1);
    m.session_up(bravo, 1);
    m.sent.clear();
    m.frame(h1, 1, SUSPENSION, &against_m);
    assert!(m.suspended);
    assert!(
        notices_to(&m, h1).is_empty(),
        "not back to where it came from"
    );
    assert_eq!(notices_to(&m, h2), std::slice::from_ref(&against_m));
    assert!(notices_to(&m, bravo).is_empty());
    assert_eq!(m.handshakes, [h2]);
}

/// CN172 (a) and (c), at the hub: a hub that lacked the notice acts on it when `M`
/// sends it (and so holds `M` suspended: k5-p then erases the session it came on); a
/// hub that held it drops the repeat, and nothing is passed on.
#[test]
fn cn172_a_c_a_hub_that_lacked_the_notice_acts_on_it_and_one_that_held_it_drops_it() {
    let kc = world(&["HUBS 2"]);
    let (h1, h2) = (kc.hubs["ha"], kc.hubs["hb"]);
    let alpha = member(&kc, "alpha");
    let against_m = notice(&kc, alpha, 7);
    // It lacked it: M's frame on a normal session.
    let mut hub = started(Role::Hub, h1, disk(&kc, None));
    hub.session_up(alpha, 1);
    hub.session_up(h2, 1);
    hub.sent.clear();
    assert_eq!(hub.admits.get(&alpha).map(|a| a.0), Some(false));
    hub.frame(alpha, 1, SUSPENSION, &against_m);
    assert_eq!(hub.admits.get(&alpha).map(|a| a.0), Some(true), "the door");
    assert_eq!(hub.node.counts().notices_acted, 1);
    assert_eq!(
        notices_to(&hub, h2),
        std::slice::from_ref(&against_m),
        "and it passes it on"
    );
    // It held it: M's frame at its door is a repeat.
    let mut hub = hub_with_the_door(&kc, h1, &against_m);
    hub.session_up(h2, 1);
    hub.sent.clear();
    let (acted, held) = (
        hub.node.counts().notices_acted,
        hub.node.counts().notices_held,
    );
    let dropped = hub.node.counts().door_dropped;
    hub.frame(alpha, 1, SUSPENSION, &against_m);
    assert_eq!(hub.node.counts().notices_acted, acted, "nothing changes");
    assert_eq!(hub.node.counts().notices_held, held + 1, "a repeat");
    assert_eq!(
        hub.node.counts().door_dropped,
        dropped,
        "the door carries it"
    );
    assert!(notices_to(&hub, h2).is_empty(), "nothing is passed on");
    assert_eq!(
        hub.admits.get(&alpha).map(|a| a.0),
        Some(true),
        "the door stays"
    );
}

/// CN172 (b): behind the door, a notice against another member comes from `H1`. `M`
/// acts on it and passes it on to `H2` and not back to `H1`. On a new session with
/// `H2` it gives both notices it holds in force: a hub that holds them drops each as a
/// repeat, and one that restarted from an older disk acts on each. Nothing else goes
/// through the door: an entry `M` applies is passed on to no hub.
#[test]
fn cn172_b_behind_the_door_a_notice_against_another_machine_is_carried_too() {
    let mut kc = world(&["HUBS 2"]);
    let (h1, h2) = (kc.hubs["ha"], kc.hubs["hb"]);
    let (alpha, bravo) = (member(&kc, "alpha"), member(&kc, "bravo"));
    let (against_m, against_x) = (notice(&kc, alpha, 7), notice(&kc, bravo, 8));
    let mut m = started(Role::Member, alpha, disk(&kc, None));
    m.session_up(h1, 1);
    m.session_up(h2, 1);
    import(&mut m, SUSPENSION, &against_m);
    assert!(m.suspended);
    m.sent.clear();
    m.handshakes.clear();
    m.frame(h1, 1, SUSPENSION, &against_x);
    assert_eq!(
        m.node.counts().notices_acted,
        2,
        "M acts on it behind the door"
    );
    assert_eq!(notices_to(&m, h2), std::slice::from_ref(&against_x));
    assert!(notices_to(&m, h1).is_empty(), "not back to H1");
    assert!(
        m.handshakes.is_empty(),
        "no handshake for a notice against another"
    );
    // A new session with H2: both notices M holds in force.
    m.sent.clear();
    m.session_up(h2, 2);
    // The one against itself last (draft 105), though M acted on it first.
    let given = notices_to(&m, h2);
    assert_eq!(given, [against_x.clone(), against_m.clone()]);
    // At an H2 that holds both: each a repeat.
    let mut hub = hub_with_the_door(&kc, h2, &against_m);
    import(&mut hub, SUSPENSION, &against_x);
    hub.sent.clear();
    let (acted, held) = (
        hub.node.counts().notices_acted,
        hub.node.counts().notices_held,
    );
    for one in &given {
        hub.frame(alpha, 1, SUSPENSION, one);
    }
    assert_eq!(hub.node.counts().notices_acted, acted);
    assert_eq!(hub.node.counts().notices_held, held + 2);
    // At an H2 that restarted from an older disk, with neither: it acts on each.
    let mut hub = started(Role::Hub, h2, disk(&kc, None));
    hub.session_up(alpha, 1);
    for one in &given {
        hub.frame(alpha, 1, SUSPENSION, one);
    }
    assert_eq!(hub.node.counts().notices_acted, 2);
    assert_eq!(
        hub.admits.get(&alpha).map(|a| a.0),
        Some(true),
        "M at the door"
    );
    assert_eq!(
        hub.admits.get(&bravo).map(|a| a.0),
        Some(true),
        "X at the door"
    );
    // Only notices go through the door from behind it: an entry M applies (given to
    // it as a file) is passed on to no hub.
    m.sent.clear();
    let another = kc.world.member("delta", "kd");
    let added = entry(&mut kc, &Change::AddMember(Box::new(another)));
    let before = head_of(&m).1;
    import(&mut m, ENTRY, &added);
    assert_ne!(head_of(&m).1, before, "M applied it");
    assert!(m.suspended);
    assert!(
        m.sent.iter().all(|s| s.1 != ENTRY),
        "an entry is not carried through the door: {:?}",
        m.sent.iter().map(|s| s.1).collect::<Vec<_>>()
    );
}

/// Control §7, draft 105: "on a new session the notice against itself goes last, after
/// every other notice it gives", whichever it acted on first. Here `M` acts on a notice
/// against `X`, then on its own, then on one against a third member: on a new session
/// the other two go in the order it holds them, and its own after both.
#[test]
fn cn172_b_on_a_new_session_its_own_notice_goes_last() {
    let kc = world(&["HUBS 2"]);
    let (h1, h2) = (kc.hubs["ha"], kc.hubs["hb"]);
    let (alpha, bravo, charlie) = (
        member(&kc, "alpha"),
        member(&kc, "bravo"),
        member(&kc, "charlie"),
    );
    let against_m = notice(&kc, alpha, 7);
    let against_x = notice(&kc, bravo, 8);
    let against_y = notice(&kc, charlie, 9);
    let mut m = started(Role::Member, alpha, disk(&kc, None));
    m.session_up(h1, 1);
    m.frame(h1, 1, SUSPENSION, &against_x);
    assert!(!m.suspended);
    m.frame(h1, 1, SUSPENSION, &against_m);
    assert!(m.suspended);
    m.frame(h1, 1, SUSPENSION, &against_y);
    assert_eq!(m.node.counts().notices_acted, 3);
    m.sent.clear();
    m.session_up(h2, 1);
    assert_eq!(
        notices_to(&m, h2),
        [against_x.clone(), against_y.clone(), against_m.clone()]
    );
    // And on a later session with the hub they came from, the same.
    m.sent.clear();
    m.session_up(h1, 2);
    assert_eq!(notices_to(&m, h1), [against_x, against_y, against_m]);
}

/// Rule 3 at the hub, away from the record: a hub with no session with the machine
/// sends nothing when the suspension ends. A hub at which the door ends because the
/// machine was REMOVED sends it the entry that removes it and then one `HEAD`, before it
/// erases the door's session (control §2.4 and §7, draft 140; K5P §2, draft 102). Until
/// draft 140 it sent that machine nothing: rule 3's `HEAD` is for "the machine still
/// being a member", and the door carried no entry.
#[test]
fn a_hub_sends_its_head_at_the_doors_end_only_on_a_session_and_only_to_a_member() {
    let heads_to = |host: &Host, peer: PeerId| {
        host.sent
            .iter()
            .filter(|s| s.0 == peer && s.1 == HEAD)
            .count()
    };
    // No session.
    let mut kc = world(&["HUBS 2"]);
    let (ha, alpha) = (kc.hubs["ha"], member(&kc, "alpha"));
    let mut hub = started(Role::Hub, ha, disk(&kc, None));
    import(&mut hub, SUSPENSION, &notice(&kc, alpha, 7));
    assert_eq!(hub.admits.get(&alpha).map(|a| a.0), Some(true));
    hub.sent.clear();
    let reinstate = entry(&mut kc, &Change::Reinstate(vec![[7; 8]]));
    import(&mut hub, ENTRY, &reinstate);
    assert_eq!(hub.admits.get(&alpha).map(|a| a.0), Some(false));
    assert_eq!(heads_to(&hub, alpha), 0, "no session, no HEAD");
    // A session, and the machine is removed.
    let mut kc = world(&["HUBS 2"]);
    let mut hub = started(Role::Hub, ha, disk(&kc, None));
    import(&mut hub, SUSPENSION, &notice(&kc, alpha, 7));
    hub.give(Input::SessionUp {
        peer: alpha,
        session: 1,
        kind: SessionKind::ControlOnly,
        roster: (0, [0; 8]),
        join: None,
    });
    hub.sent.clear();
    let removal = entry(&mut kc, &Change::Remove(alpha));
    import(&mut hub, ENTRY, &removal);
    assert!(!hub.admits.contains_key(&alpha), "gone");
    let to_alpha: Vec<u8> = hub
        .sent
        .iter()
        .filter(|s| s.0 == alpha)
        .map(|s| s.1)
        .collect();
    assert_eq!(
        to_alpha,
        [ENTRY, HEAD],
        "a removed machine is sent the entry that removes it, then one HEAD"
    );
    // And with a session and a reinstate, one (the record's case (a)).
    let mut kc = world(&["HUBS 2"]);
    let mut hub = started(Role::Hub, ha, disk(&kc, None));
    import(&mut hub, SUSPENSION, &notice(&kc, alpha, 7));
    hub.give(Input::SessionUp {
        peer: alpha,
        session: 1,
        kind: SessionKind::ControlOnly,
        roster: (0, [0; 8]),
        join: None,
    });
    hub.sent.clear();
    let reinstate = entry(&mut kc, &Change::Reinstate(vec![[7; 8]]));
    import(&mut hub, ENTRY, &reinstate);
    assert_eq!(heads_to(&hub, alpha), 1);
}

// -----------------------------------------------------------------------------------
// The reference's record `node-door-notices` (CN172), on three real nodes
// -----------------------------------------------------------------------------------
//
// `M` (alpha) and the hubs `H1` and `H2` are real nodes; `X` is bravo. K5P is played
// by the harness as the record's readings say: every packet takes 1 ms; of a handshake
// `M` starts at `t`, the INIT reaches the hub at `t + 1` (the hub's end is the door's
// if the hub then holds `M` suspended, else normal), the hub's end is Established at
// `t + 3` and `M`'s at `t + 4` (control-only if `M` is then behind the door, else
// normal); what is sent at one instant arrives in the order it was sent; a frame of `M`
// goes on its session with that hub that became Established last (K5P §5) and is lost
// if the hub no longer holds that session's other end; and a hub that comes to hold `M`
// suspended erases every session with `M` at once (K5P §2). The hubs' own frames to
// `M` are not carried: the record's world has none but `H1`'s notice against `X`, which
// is given to `M` by hand as the record gives it (in (c) "every frame that carried it
// to `M` was lost"). Of `M`'s frames the notices are carried, and the `GET_HELD` it is
// given to send.
//
// What is compared is what the NODES decide: every notice `M` sent (when, to which
// hub, against whom, on which of its sessions with that hub by order, and whether it
// was passed on or given to a new session), what each hub did with it, every handshake
// `M` asked for, and so every INIT and each end's kind and instant; and that the hub's
// door took each `GET_HELD`. The index values and the "erased" column are K5P's (k5-p's
// own tests are where they are checked). **By outcome:** the world and the notices'
// bytes are this harness's.

const GET_HELD: u8 = 0x25;
const HELD_END: u8 = 0x2B;
const PASSED_ON: &str = "passed on";
const NEW_SESSION: &str = "given to a new session";
const ACTED_M: &str = "acted on it: M suspended, the session it came on erased";
const ACTED_X: &str = "acted on it, and passes it on to its sessions but M's";
const HUBS: [&str; 2] = ["H1", "H2"];

/// What is on its way.
#[derive(Debug)]
enum Due {
    /// `M`'s INIT reaches the hub.
    Init(usize, usize),
    /// The hub's end of that handshake is Established.
    HubUp(usize, usize),
    /// `M`'s end is.
    MUp(usize, usize),
    /// A frame of `M` reaches the hub, on that session.
    ToHub(usize, usize, u8, Vec<u8>),
    /// A frame from the hub reaches `M` (given by hand).
    ToM(usize, u8, Vec<u8>),
}

/// One handshake of `M` with a hub and the session it makes.
#[derive(Debug, Default)]
struct Made {
    init: u64,
    /// The kind of the hub's end, fixed when the INIT reached it.
    answered: Option<SessionKind>,
    /// The hub's end: its kind and when it became Established.
    hub: Option<(SessionKind, u64)>,
    /// The hub still holds its end.
    hub_holds: bool,
    /// `M`'s end.
    m: Option<(SessionKind, u64)>,
}

/// A notice `M` sent or a hub was given: when, the hub, against whom, and a word.
type Noted = (u64, &'static str, &'static str, String);

struct Doors {
    m: Host,
    hubs: [Host; 2],
    hub_ids: [PeerId; 2],
    m_id: PeerId,
    x_id: PeerId,
    against_m: Vec<u8>,
    against_x: Vec<u8>,
    now: u64,
    due: Vec<(u64, Due)>,
    made: [Vec<Made>; 2],
    /// Every notice `M` sent; the word is which of its sessions with that hub (by
    /// order), and why.
    sent: Vec<Noted>,
    /// What the hubs did with each.
    did: Vec<Noted>,
    /// Every handshake `M` asked for: when and with which hub.
    asked: Vec<(u64, &'static str)>,
    /// Every `GET_HELD` a hub's door took: when and on which of its sessions with `M`.
    taken: [Vec<(u64, usize)>; 2],
    /// Every notice a hub's node sent `M` as its end became Established: when, and the
    /// notice. (What a hub sends `M` reaches it only where a case gives it by hand.)
    at_door: [Vec<(u64, Vec<u8>)>; 2],
}

impl Doors {
    fn new(kc: &Kc) -> Doors {
        let hub_ids = [kc.hubs["ha"], kc.hubs["hb"]];
        let (m_id, x_id) = (member(kc, "alpha"), member(kc, "bravo"));
        let m = started(Role::Member, m_id, disk(kc, None));
        assert!(m.ready.is_some(), "{:?}", m.alarms);
        Doors {
            m,
            hubs: [
                started(Role::Hub, hub_ids[0], disk(kc, None)),
                started(Role::Hub, hub_ids[1], disk(kc, None)),
            ],
            hub_ids,
            m_id,
            x_id,
            against_m: notice(kc, m_id, 7),
            against_x: notice(kc, x_id, 8),
            now: 0,
            due: Vec::new(),
            made: [Vec::new(), Vec::new()],
            sent: Vec::new(),
            did: Vec::new(),
            asked: Vec::new(),
            taken: [Vec::new(), Vec::new()],
            at_door: [Vec::new(), Vec::new()],
        }
    }

    fn against(&self, body: &[u8]) -> &'static str {
        let notice = Notice::decode(body).expect("a notice");
        if notice.peer_id == self.m_id {
            "M"
        } else {
            assert_eq!(notice.peer_id, self.x_id);
            "X"
        }
    }

    /// `M`'s session with that hub that became Established last.
    fn newest(&self, hub: usize) -> usize {
        self.made[hub]
            .iter()
            .rposition(|made| made.m.is_some())
            .expect("M holds a session with that hub")
    }

    /// `M` starts a handshake with that hub now.
    fn handshake(&mut self, hub: usize) {
        let pair = self.made[hub].len();
        self.made[hub].push(Made {
            init: self.now,
            ..Made::default()
        });
        self.due.push((self.now + 1, Due::Init(hub, pair)));
        self.due.push((self.now + 3, Due::HubUp(hub, pair)));
        self.due.push((self.now + 4, Due::MUp(hub, pair)));
    }

    /// What `M` just did: its notices go on their way, and the handshakes it asked for
    /// start.
    fn after_m(&mut self, why: &'static str) {
        let sent = std::mem::take(&mut self.m.sent);
        let asked = std::mem::take(&mut self.m.handshakes);
        for (peer, ctype, body) in sent {
            // Only the notices travel in this world: the `GET_HELD`s control draft 147
            // has `M` send of itself are outside it (CN172), and its `GET_HELD`s are the
            // ones the row gives, at the row's times.
            if ctype != SUSPENSION {
                continue;
            }
            let hub = self
                .hub_ids
                .iter()
                .position(|id| *id == peer)
                .expect("behind the door a notice goes to hubs only");
            let on = self.newest(hub);
            self.sent.push((
                self.now,
                HUBS[hub],
                self.against(&body),
                format!("{on}: {why}"),
            ));
            self.due
                .push((self.now + 1, Due::ToHub(hub, on, SUSPENSION, body)));
        }
        for peer in asked {
            let hub = self
                .hub_ids
                .iter()
                .position(|id| *id == peer)
                .expect("a handshake with a hub");
            self.asked.push((self.now, HUBS[hub]));
            self.handshake(hub);
        }
    }

    /// A file with that notice is given to `M` now.
    fn file_at_m(&mut self, body: &[u8]) {
        self.m.ms = self.now;
        import(&mut self.m, SUSPENSION, body);
        self.after_m(PASSED_ON);
    }

    /// `M` is given a `GET_HELD` to send to that hub now.
    fn get_held(&mut self, hub: usize) {
        let on = self.newest(hub);
        let body = Frame::GetHeld { nonce: [0x47; 8] }.encode().1;
        self.due
            .push((self.now + 1, Due::ToHub(hub, on, GET_HELD, body)));
    }

    /// That hub starts again from a disk that holds no notice: its sessions are gone.
    fn restart(&mut self, kc: &Kc, hub: usize) {
        let mut host = started(Role::Hub, self.hub_ids[hub], disk(kc, None));
        host.ms = self.now;
        self.hubs[hub] = host;
        for made in &mut self.made[hub] {
            made.hub_holds = false;
        }
    }

    fn held_at(&self, hub: usize) -> bool {
        self.hubs[hub]
            .admits
            .get(&self.m_id)
            .is_some_and(|admit| admit.0)
    }

    fn one(&mut self, due: Due) {
        match due {
            Due::Init(hub, pair) => {
                let kind = if self.held_at(hub) {
                    SessionKind::ControlOnly
                } else {
                    SessionKind::Normal
                };
                self.made[hub][pair].answered = Some(kind);
            }
            Due::HubUp(hub, pair) => {
                let kind = self.made[hub][pair].answered.expect("the INIT came first");
                self.hubs[hub].ms = self.now;
                self.hubs[hub].give(Input::SessionUp {
                    peer: self.m_id,
                    session: pair as u32 + 1,
                    kind,
                    roster: (0, [0; 8]),
                    join: None,
                });
                for sent in std::mem::take(&mut self.hubs[hub].sent) {
                    if sent.0 == self.m_id && sent.1 == SUSPENSION {
                        self.at_door[hub].push((self.now, sent.2));
                    }
                }
                self.made[hub][pair].hub = Some((kind, self.now));
                self.made[hub][pair].hub_holds = true;
            }
            Due::MUp(hub, pair) => {
                let kind = if self.m.suspended {
                    SessionKind::ControlOnly
                } else {
                    SessionKind::Normal
                };
                self.m.ms = self.now;
                self.m.give(Input::SessionUp {
                    peer: self.hub_ids[hub],
                    session: pair as u32 + 1,
                    kind,
                    roster: (0, [0; 8]),
                    join: None,
                });
                self.made[hub][pair].m = Some((kind, self.now));
                self.after_m(NEW_SESSION);
            }
            Due::ToHub(hub, pair, ctype, body) => self.at_hub(hub, pair, ctype, &body),
            Due::ToM(hub, ctype, body) => {
                let on = self.newest(hub) as u32 + 1;
                self.m.ms = self.now;
                self.m.frame(self.hub_ids[hub], on, ctype, &body);
                self.after_m(PASSED_ON);
            }
        }
    }

    /// A frame of `M` at the hub's end of that session.
    fn at_hub(&mut self, hub: usize, pair: usize, ctype: u8, body: &[u8]) {
        assert!(
            self.made[hub][pair].hub_holds,
            "{} ms: a frame 0x{ctype:02x} of M went into a session with no other end",
            self.now
        );
        let m_id = self.m_id;
        let was = self.held_at(hub);
        let host = &mut self.hubs[hub];
        let before = host.node.counts();
        host.ms = self.now;
        host.sent.clear();
        host.frame(m_id, pair as u32 + 1, ctype, body);
        let after = host.node.counts();
        assert_eq!(
            after.door_dropped, before.door_dropped,
            "the door carries 0x{ctype:02x}"
        );
        if ctype == GET_HELD {
            assert!(
                host.sent.iter().any(|s| s.0 == m_id && s.1 == HELD_END),
                "the hub answers a GET_HELD at its door"
            );
            self.taken[hub].push((self.now, pair));
            return;
        }
        let to_m = host
            .sent
            .iter()
            .filter(|s| s.0 == m_id && s.1 == SUSPENSION)
            .count();
        let acted = after.notices_acted - before.notices_acted;
        let held = after.notices_held - before.notices_held;
        let against = self.against(body);
        let what = match (acted, held, against) {
            (1, 0, "M") => {
                assert!(!was && self.held_at(hub), "M is suspended there from now");
                for (n, made) in self.made[hub].iter_mut().enumerate() {
                    if made.hub_holds {
                        made.hub_holds = false;
                        self.hubs[hub].session_down(m_id, n as u32 + 1);
                    }
                }
                ACTED_M
            }
            (1, 0, _) => {
                assert_eq!(to_m, 0, "not back to M");
                ACTED_X
            }
            (0, 1, _) => {
                assert_eq!(to_m, 0, "a repeat is passed on to nobody");
                A_REPEAT
            }
            other => panic!("{} ms: a notice at {}: {other:?}", self.now, HUBS[hub]),
        };
        self.did
            .push((self.now, HUBS[hub], against, what.to_string()));
    }

    /// Everything due up to that instant, in the order it was sent; a timer of a node
    /// that runs out on the way runs at its instant.
    fn run_to(&mut self, until: u64) {
        loop {
            let next = self
                .due
                .iter()
                .enumerate()
                .min_by_key(|(n, (at, _))| (*at, *n))
                .map(|(n, (at, _))| (n, *at))
                .filter(|(_, at)| *at <= until);
            let to = next.map_or(until, |(_, at)| at);
            assert!(to >= self.now);
            self.now = to;
            while self.m.quiet_step(to) {
                self.after_m("a timer");
            }
            for host in &mut self.hubs {
                while host.quiet_step(to) {}
                host.sent.clear();
            }
            let Some((n, _)) = next else {
                return;
            };
            let (_, due) = self.due.remove(n);
            self.one(due);
        }
    }

    fn compare(&self, case: &Json) {
        // The record names a session by its K5P index: here, which one it is by order.
        let nth = |table: &str, index: &Json| -> usize {
            case.get(table)
                .list()
                .iter()
                .position(|row| row.list()[0].text() == index.text())
                .unwrap_or_else(|| panic!("no session {index:?} in {table}"))
        };
        let hub_of = |name: &Json| -> usize {
            HUBS.iter()
                .position(|h| *h == name.text())
                .expect("H1 or H2")
        };
        let want: Vec<(u64, String, String, String)> = case
            .get("notices M sent (t, hub, against, M's index, why)")
            .list()
            .iter()
            .map(|row| {
                let row = row.list();
                let table = format!(
                    "M's sessions with {} (index, kind, Established at, erased)",
                    row[1].text()
                );
                (
                    ms(&row[0]),
                    row[1].text().to_string(),
                    row[2].text().to_string(),
                    format!("{}: {}", nth(&table, &row[3]), row[4].text()),
                )
            })
            .collect();
        assert_eq!(told(&self.sent), want, "every notice M sent");
        let want: Vec<(u64, String, String, String)> = case
            .get("what the hubs did (t, hub, against, what)")
            .list()
            .iter()
            .map(|row| {
                let row = row.list();
                (
                    ms(&row[0]),
                    row[1].text().to_string(),
                    row[2].text().to_string(),
                    row[3].text().to_string(),
                )
            })
            .collect();
        assert_eq!(told(&self.did), want, "what the hubs did with each");
        let want: Vec<(u64, usize)> = case
            .get("handshakes M started for its own notice (t, hub)")
            .list()
            .iter()
            .map(|row| (ms(&row.list()[0]), hub_of(&row.list()[1])))
            .collect();
        let got: Vec<(u64, usize)> = self
            .asked
            .iter()
            .map(|(at, hub)| (*at, HUBS.iter().position(|h| h == hub).expect("a hub")))
            .collect();
        assert_eq!(got, want, "the handshakes M asked for");
        assert_eq!(
            self.m.node.counts().own_notice_handshakes,
            want.len() as u64,
            "each for its own notice, first sent to that hub"
        );
        for (hub, name) in HUBS.iter().enumerate() {
            let want: Vec<u64> = case
                .get(&format!("M's INITs to {name} (t)"))
                .list()
                .iter()
                .map(ms)
                .collect();
            let got: Vec<u64> = self.made[hub].iter().map(|made| made.init).collect();
            assert_eq!(got, want, "M's INITs to {name}");
            let at_hub = format!("{name}'s sessions with M (index, kind, Established at, erased)");
            let at_m = format!("M's sessions with {name} (index, kind, Established at, erased)");
            let ends = |table: &str| -> Vec<(String, u64)> {
                case.get(table)
                    .list()
                    .iter()
                    .map(|row| (row.list()[1].text().to_string(), ms(&row.list()[2])))
                    .collect()
            };
            let got: Vec<(String, u64)> = self.made[hub].iter().map(|m| end(m.hub)).collect();
            assert_eq!(got, ends(&at_hub), "{name}'s ends");
            let got: Vec<(String, u64)> = self.made[hub].iter().map(|m| end(m.m)).collect();
            assert_eq!(got, ends(&at_m), "M's ends with {name}");
            let want: Vec<(u64, usize)> = case
                .get(&format!("GET_HELD taken at {name} (t, on)"))
                .list()
                .iter()
                .map(|row| (ms(&row.list()[0]), nth(&at_hub, &row.list()[1])))
                .collect();
            assert_eq!(self.taken[hub], want, "every GET_HELD {name}'s door took");
        }
    }
}

/// A record's seconds, in milliseconds.
fn ms(seconds: &Json) -> u64 {
    ms_of(seconds.text())
}

fn ms_of(text: &str) -> u64 {
    let (whole, part) = text.split_once('.').unwrap_or((text, "0"));
    assert!(part.len() <= 3, "finer than a millisecond: {text}");
    let whole: u64 = whole.parse().expect("seconds");
    let part: u64 = format!("{part:0<3}").parse().expect("milliseconds");
    whole * 1000 + part
}

fn told(rows: &[Noted]) -> Vec<(u64, String, String, String)> {
    rows.iter()
        .map(|(at, hub, against, word)| (*at, hub.to_string(), against.to_string(), word.clone()))
        .collect()
}

/// An end as the record words it: its kind and when it became Established.
fn end(end: Option<(SessionKind, u64)>) -> (String, u64) {
    let (kind, at) = end.expect("every handshake of the record completes");
    let word = match kind {
        SessionKind::Normal => "normal",
        SessionKind::ControlOnly => "control-only",
        other => panic!("a session of kind {other:?}"),
    };
    (word.to_string(), at)
}

/// CN172 (a): `M` holds a session with `H1` (made at 0 s) and none with `H2`; at 5 s a
/// notice against `M` is given to `M` as a file; at 10 s `M` starts a handshake with
/// `H2`. A second after each handshake for the notice `M` is given a `GET_HELD`.
#[test]
fn the_references_record_of_notices_carried_through_the_door_a() {
    let record = json::vector("node/node-door-notices");
    let kc = world(&["HUBS 2"]);
    let mut run = Doors::new(&kc);
    run.handshake(0);
    run.run_to(5_000);
    let against_m = run.against_m.clone();
    run.file_at_m(&against_m);
    run.run_to(6_000);
    run.get_held(0);
    run.run_to(10_000);
    run.handshake(1);
    run.run_to(11_000);
    run.get_held(1);
    run.run_to(15_000);
    run.compare(record.get("(a) a file at M; H1 and H2 lack the notice"));
}

/// CN172 (b), to 10 s (control draft 107): the notice against `M` is in force at both
/// hubs from 0 s and at `M` from 0.5 s; `M` handshakes with each hub at 1 s; at 10 s a
/// notice against `X` is given to `M` as a file, and neither hub holds it.
fn b_to_20s(kc: &Kc) -> Doors {
    let mut run = Doors::new(kc);
    let (against_m, against_x) = (run.against_m.clone(), run.against_x.clone());
    for hub in &mut run.hubs {
        import(hub, SUSPENSION, &against_m);
        hub.sent.clear();
    }
    run.run_to(500);
    run.file_at_m(&against_m);
    run.run_to(1_000);
    run.handshake(0);
    run.handshake(1);
    run.run_to(10_000);
    run.file_at_m(&against_x);
    run
}

/// CN172 (b): at 20 s `M` starts a handshake with `H2`, which holds both notices.
#[test]
fn the_references_record_of_notices_carried_through_the_door_b() {
    let record = json::vector("node/node-door-notices");
    let kc = world(&["HUBS 2"]);
    let mut run = b_to_20s(&kc);
    run.run_to(20_000);
    run.handshake(1);
    run.run_to(25_000);
    run.compare(record.get("(b) a notice against X given to M as a file"));
    // Why the notice against `X` cannot come to `M` from a hub (draft 107): each hub
    // holds both notices from 10.001 s, and at its door sends `M` the one against `M`
    // and no other, on the session of 20 s as on the two before.
    for (hub, sessions) in [(0, 2), (1, 3)] {
        let against: Vec<&str> = run.at_door[hub]
            .iter()
            .map(|(_, body)| run.against(body))
            .collect();
        assert_eq!(against, vec!["M"; sessions], "at {}'s door", HUBS[hub]);
    }
}

/// CN172 (b), the second run: `H2` restarts at 15 s from an older disk, its sessions
/// and both notices gone. Given the notice against `X` first and the one against `M`
/// last (control draft 105), it acts on each.
#[test]
fn the_references_record_of_notices_carried_through_the_door_b_with_a_hub_restarted() {
    let record = json::vector("node/node-door-notices");
    let kc = world(&["HUBS 2"]);
    let mut run = b_to_20s(&kc);
    run.run_to(15_000);
    run.restart(&kc, 1);
    run.run_to(20_000);
    run.handshake(1);
    run.run_to(25_000);
    run.compare(record.get("(b) second run: H2 restarted from an older disk at 15 s"));
}

/// CN172 (c): the notice against `M` is in force at `H1` from 0 s, and `M`, which does
/// not hold it, handshakes at 1 s (`H1` answers with the door); at 10 s the notice is
/// given to `M` as a file; at 11 s `M` is given a `GET_HELD` to send.
#[test]
fn the_references_record_of_notices_carried_through_the_door_c() {
    let record = json::vector("node/node-door-notices");
    let kc = world(&["HUBS 2"]);
    let mut run = Doors::new(&kc);
    let against_m = run.against_m.clone();
    import(&mut run.hubs[0], SUSPENSION, &against_m);
    run.run_to(1_000);
    run.handshake(0);
    run.run_to(10_000);
    run.file_at_m(&against_m);
    run.run_to(11_000);
    run.get_held(0);
    run.run_to(15_000);
    run.compare(record.get("(c) H1 held it, M did not"));
}

/// CN172 (d) (control draft 107): the notice against `M` is in force at `H1` from 0 s;
/// `M` and `H2` do not hold it. `M` handshakes with `H2` at 1 s and with `H1` at 5 s
/// (`H1` answers with the door); at 6 s `H1` sends `M` the notice on that session. `M`
/// passes it on to `H2` and not back to `H1`, and starts its one handshake with `H2`
/// and none with `H1`, to which it has sent nothing.
#[test]
fn the_references_record_of_notices_carried_through_the_door_d() {
    let record = json::vector("node/node-door-notices");
    let kc = world(&["HUBS 2"]);
    let mut run = Doors::new(&kc);
    let against_m = run.against_m.clone();
    import(&mut run.hubs[0], SUSPENSION, &against_m);
    run.hubs[0].sent.clear();
    run.run_to(1_000);
    run.handshake(1);
    run.run_to(5_000);
    run.handshake(0);
    run.run_to(6_000);
    // What `M` is given at 6 s is the frame a hub's node sends at its door: `H1`'s node
    // sent it as its end became Established (that one is lost here; the record's is
    // the one a second later), and `H2`, which holds no notice, sent none.
    assert_eq!(
        run.at_door[0],
        vec![(5_003, against_m.clone())],
        "at its door a hub sends the notice in force against that machine, and no other"
    );
    assert!(run.at_door[1].is_empty(), "{:?}", run.at_door[1]);
    assert!(run.sent.is_empty(), "M holds no notice yet: {:?}", run.sent);
    run.due.push((6_001, Due::ToM(0, SUSPENSION, against_m)));
    run.run_to(10_000);
    run.compare(record.get("(d) H1 sends M the notice at its door; H2 lacks it"));
    assert!(
        run.sent.iter().all(|sent| sent.1 == "H2"),
        "not back to the hub it came from: {:?}",
        run.sent
    );
    assert!(
        run.did.iter().all(|did| did.1 == "H2"),
        "H1 is sent nothing: {:?}",
        run.did
    );
}

/// `est − top` as the node has them.
fn est_less_top(host: &Host) -> u64 {
    let (top, est) = host.node.time();
    est.expect("an est") - top.expect("a top")
}

/// The reference's record `node-own-suspension` (CN171; control drafts 103, 114 and
/// 115), THE NODE'S PART, on a real node `M`: alpha, with a hub `H` and a member `P`
/// that is no hub (charlie). The record's lease is 60 seconds, so role 4's is set to
/// 60 by an entry, and the pair's lease is the smaller of the two roles' (§6.3 rule 4).
///
/// `M` starts with `top` 100 and `est` 1,000 on its disk, and the heartbeat it accepts
/// at 1 s is issued so that `est − top` is then what the record's first lease line
/// gives: 1 in (i), 36 in (ii). A handshake takes no time here, and a `Tick` is given
/// each second.
///
/// **What is compared.** At 2 s what the node says of `P` (the record's "Fresh"). At
/// 5 s, the notice against `M` given as a file: the node says `M` is suspended, has
/// its daemon forget `P` (the record's admit "no"; the sessions, the pair key and the
/// hint it lists are the daemon's to erase on that word), sends the notice to `H` and
/// then asks for a handshake with `H`. Of the record's three INITs to `H` that one is
/// the node's; the one at 20 s is `DEAD_AFTER`'s and the one at 30 s K5P §2's, and the
/// node asks for neither. On the door session of 5 s and on the one of 20 s the node
/// gives the notice again and asks for nothing. From 5 s to 30 s it says nothing of
/// `P`. At 30 s, the reinstate: `M` is no longer suspended and `P` is back with the
/// direct lease the heartbeat gives, held in (i) and out in (ii) (out from 26 s, as
/// the record says). The record's admit word at 30 s is the direct path's (§6.3 rule
/// 5: "control-only on that kind of path"); it lists no relayed path, whose lease
/// holds here.
///
/// **Not read:** what `P` sends from 10 s and how K5P takes it, the sessions' indexes
/// and instants, the hint lines, and `M`'s first contact with `P` at 31 s: k5-p's and
/// the daemon's.
fn the_record_of_its_own_suspension(name: &str) {
    let record = json::vector("node/node-own-suspension");
    assert!(
        record
            .get("what")
            .text()
            .contains("the direct-path lease 60 s"),
        "the record's lease"
    );
    let case = record.get(name);
    // "1.000 > HEARTBEAT accepted, issued 0: P is Fresh"
    let lines = case.get("lease lines").list();
    let (at, rest) = lines[0]
        .text()
        .split_once(" > HEARTBEAT accepted, issued ")
        .expect("the heartbeat's line");
    let (issued, then) = rest.split_once(": ").expect("what P is then");
    assert_eq!((ms_of(at), then), (1_000, "P is Fresh"));
    let issued: i64 = issued.parse().expect("an issued time");
    // The record's est is M's clock in seconds: est − top when the heartbeat is taken.
    let behind = u64::try_from(1 - issued).expect("issued before it is accepted");
    let mut kc = world(&["HUBS 1", &format!("HB beat s1 {} 0 on", 1_001 - behind)]);
    let mut leases = kc.world.state.leases;
    leases[3] = 60;
    entry(&mut kc, &Change::SetLeases(leases));
    let (h, m_id, p_id) = (kc.hubs["ha"], member(&kc, "alpha"), member(&kc, "charlie"));
    let against_m = notice(&kc, m_id, 7);

    let mut m = started(Role::Member, m_id, disk(&kc, Some((100, 1_000))));
    assert_eq!(m.node.time(), (Some(100), Some(1_000)), "{:?}", m.alarms);
    m.session_up(h, 1);
    m.session_up(p_id, 1);
    m.tick(1);
    m.frame(h, 1, HEARTBEAT, &kc.objects["beat"].0);
    assert_eq!(est_less_top(&m), behind, "{:?}", m.alarms);
    m.tick(1);
    let held = Lease {
        direct: true,
        relayed: true,
    };
    assert_eq!(case.get("P at M at 2 s").text(), "Fresh");
    assert_eq!(m.admits.get(&p_id), Some(&(false, held)), "P at 2 s");

    // 5 s: the notice, as a file.
    m.tick(3);
    assert_eq!(m.ms, 5_000);
    m.sent.clear();
    m.trace.clear();
    import(&mut m, SUSPENSION, &against_m);
    assert!(m.suspended);
    assert_eq!(case.get("at 5 s, with P").get("admit(P) at M").text(), "no");
    assert!(
        m.forgot.contains(&p_id) && !m.forgot.contains(&h),
        "P is gone at M, and the hub is not: {:?}",
        m.forgot
    );
    assert!(!m.admits.contains_key(&p_id));
    let gone = m.forgot.clone();
    let passed = case
        .get("at 5 s, with H: the notice passed on (t, M's index)")
        .list();
    assert_eq!(ms(&passed[0]), m.ms);
    assert_eq!(notices_to(&m, h), std::slice::from_ref(&against_m));
    let inits: Vec<u64> = case
        .get("M's INITs to H (t)")
        .list()
        .iter()
        .map(ms)
        .collect();
    assert_eq!(inits, [5_000, 20_000, 30_000], "the record's INITs to H");
    assert_eq!(m.handshakes, [h], "the INIT of 5 s is the node's");
    let sent = m
        .trace
        .iter()
        .position(|line| line.starts_with("Send {") && line.contains("ctype: 0x15"))
        .expect("the notice");
    let asked = m
        .trace
        .iter()
        .position(|line| line.starts_with("Handshake {"))
        .expect("the handshake");
    assert!(
        sent < asked,
        "the notice, then the handshake: {:?}",
        m.trace
    );
    // The door session that handshake makes, and at 20 s the one DEAD_AFTER's makes:
    // on each the notice again, and no handshake asked.
    let door = |m: &mut Host, session: u32| {
        m.give(Input::SessionUp {
            peer: h,
            session,
            kind: SessionKind::ControlOnly,
            roster: (0, [0; 8]),
            join: None,
        });
    };
    door(&mut m, 2);
    assert_eq!(notices_to(&m, h).len(), 2, "on the door session of 5 s");
    for second in 6..=30u64 {
        m.tick(1);
        if second == 20 {
            door(&mut m, 3);
            assert_eq!(notices_to(&m, h).len(), 3, "on the door session of 20 s");
        }
        if second == 30 {
            break;
        }
        assert!(
            !m.admits.contains_key(&p_id) && m.forgot == gone,
            "nothing is said of P at {second} s"
        );
        assert_eq!(m.handshakes, [h], "no handshake asked at {second} s");
        // (ii): "the lease still held at 25 s and was out at 26 s", while P is gone.
        assert_eq!(
            m.node.lease_holds(60),
            second + behind - 1 <= 60,
            "the 60 seconds at {second} s"
        );
    }
    assert_eq!((m.ms, est_less_top(&m)), (30_000, 29 + behind));

    // 30 s: the reinstate.
    let reinstate = entry(&mut kc, &Change::Reinstate(vec![[7; 8]]));
    import(&mut m, ENTRY, &reinstate);
    assert!(!m.suspended, "{:?}", m.alarms);
    let back = case.get("at 30 s, with P");
    let state = back.get("P's state at M").text();
    let direct = match state {
        "Fresh" => true,
        "Expired" => false,
        other => panic!("P's state at 30 s: {other}"),
    };
    assert_eq!(
        direct,
        29 + behind <= 60,
        "the record's state and its heartbeat"
    );
    assert_eq!(
        m.admits.get(&p_id),
        Some(&(
            false,
            Lease {
                direct,
                relayed: true
            }
        )),
        "P is back at M, {state}"
    );
    // §6.3 rule 5: the record's word is the direct path's.
    assert_eq!(
        back.get("admit(P) at M").text(),
        if direct { "yes" } else { "control-only" }
    );
    assert_eq!(
        lines[2].text(),
        format!("30.000 > the notice ends at M: P is back, {state}")
    );
    assert_eq!(m.handshakes, [h], "the INITs of 20 s and 30 s are K5P's");
    assert_eq!(m.node.counts().own_notice_handshakes, 1);
}

#[test]
fn the_references_record_of_its_own_suspension_with_the_lease_held() {
    the_record_of_its_own_suspension("(i) the lease holds at 30 s");
}

#[test]
fn the_references_record_of_its_own_suspension_with_the_lease_out() {
    the_record_of_its_own_suspension("(ii) the lease out from 26 s");
}

/// Another good notice against a machine that is suspended already is not acted on
/// (control §7), and its id is remembered for the operator's reinstate: another machine
/// may hold it in force. One with a changed signature is not, nor the one in force
/// itself; and once the suspension is lifted nothing is left of it.
#[test]
fn another_notice_against_a_suspended_machine_is_remembered_by_its_id() {
    let mut kc = world(&["HUBS 2"]);
    let (ha, alpha, bravo) = (kc.hubs["ha"], member(&kc, "alpha"), member(&kc, "bravo"));
    let mut m = started(Role::Member, alpha, disk(&kc, None));
    m.session_up(ha, 1);
    m.frame(ha, 1, SUSPENSION, &notice(&kc, bravo, 7));
    assert!(m.node.other_notices(&bravo).is_empty());
    m.frame(ha, 1, SUSPENSION, &notice(&kc, bravo, 8));
    m.frame(ha, 1, SUSPENSION, &notice(&kc, bravo, 8));
    let mut forged = notice(&kc, bravo, 9);
    let last = forged.len() - 1;
    forged[last] ^= 1;
    m.frame(ha, 1, SUSPENSION, &forged);
    m.frame(ha, 1, SUSPENSION, &notice(&kc, bravo, 7));
    assert_eq!(m.node.counts().notices_acted, 1);
    assert_eq!(m.node.other_notices(&bravo), [[8; 8]]);
    assert!(m.node.other_notices(&alpha).is_empty());
    let reinstate = entry(&mut kc, &Change::Reinstate(vec![[7; 8]]));
    import(&mut m, ENTRY, &reinstate);
    assert!(m.node.other_notices(&bravo).is_empty(), "lifted here");
    // The other one is in force now, and what was seen under the first is over.
    m.frame(ha, 1, SUSPENSION, &notice(&kc, bravo, 8));
    assert_eq!(m.node.counts().notices_acted, 2);
    assert!(m.node.other_notices(&bravo).is_empty());
}
