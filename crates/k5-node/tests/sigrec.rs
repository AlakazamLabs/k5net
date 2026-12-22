//! The reference's records of the signer's machine, replayed line for line on real
//! nodes: `vectors/control/ref/node/node-signer-time.json` (row CN152), both cases, and
//! `node-signer-restart.json` (a signer started from an old disk),
//! `node-signer-fork.json` (row CN151: a fork proof at the signer), and
//! `node-signer-window.json` (row CN155: the 150 seconds of a network submission, and
//! the period of `HEAD` by session).
//!
//! `S` is a [`Node`](k5node::Node) in the signer's role; `hub` and `h2` are nodes in the
//! hub's role, each with the heartbeat and the `est` the record gives it on its disk.
//! The record's inputs are its `START`, `SESSION` and `TICKS` lines and the `RUN` that
//! follows the sessions; every other line is written here FROM WHAT THE NODES DID: the
//! frames they sent (decoded), and what the signer's counts say changed.
//!
//! **What the replay fixes that the control spec does not**:
//! - the frames one machine sends in one step are put in flight in ascending order of
//!   the receiver's name, as the record has them; the node's own order is the order
//!   its sessions came up, and neither order means anything on the wire;
//! - a `GET_ENTRIES` sent on a `HEAD` goes first to that `HEAD`'s sender, then to the
//!   other hubs in order of name;
//! - at a `SESSION` each side's `HEAD` goes first, then what else the hub sends, then
//!   what else the signer sends;
//! - in a second of `TICKS` the signer's clock runs first and then each hub's, in
//!   ascending order of name, and what one machine sends in that second is put in
//!   flight with its `HEAD`s last;
//! - a `GET_HELD`'s nonce is printed as its place among those the asker has sent that
//!   hub (1 for the first), and a `HELD_END`'s as the place of the nonce it answers.
//!   Control §8.1 allows any value not sent on that session before: the node counts
//!   across all its sessions and the reference on each.
//!
//! **What is compared.** Every line whole, but for three kinds whose parenthesis is
//! the reference's commentary and is cut: `START …`, `> WHOLE …` and `> DROP …`. The
//! parentheses of `> SEND` and `> TIME` lines are data and are compared, and so is a
//! `> TAKE` line's "(its top now N)", which is written here from the hub's own state;
//! what the record says after that parenthesis is commentary and is cut.
//!
//! Also cut: the parenthesis of `LATE …`, of `> DROP S ENTRY …` and of a `> GOT …` line
//! (the fork record's "it holds this proof: it sent it, so passes nothing on"; that
//! nothing is passed on is in the `> SEND` lines, which are compared). A `> REFUSE` line's
//! parenthesis is compared, with the hub's own `top` in it.
//!
//! **A late frame** (`LATE <fid>`): the restart record's f18 is delivered three seconds
//! after it is sent (the record's own account of its world). The replay is told that
//! frame's number and its delay; it holds the frame out of every `RUN` and delivers it
//! at the end of the second it is due in.
//!
//! In the restart record the hubs' disks hold THE REFERENCE'S BYTES: its entry `real`
//! and its heartbeat `h1250`, from the record's `frames`.
//!
//! **The window record and the fork record start from a signer that has been running**: caught up, its
//! `TIME` round done, a heartbeat signed at 1000. A real node gets there only through
//! frames the record does not show, so the replay runs A PREAMBLE THAT IS NOT IN THE
//! RECORD and then compares the record's lines: the signer starts with 990 saved; its
//! sessions with both hubs come up and everything is delivered, so both `GET_HELD`
//! answers are whole, both hubs report `est` 1000, its time is set to 1000 and it signs
//! the heartbeat 1000 at once, all in the record's second 0; then the sessions the
//! record does not have at its start end (`h2`'s in the fork record and in the window
//! record's case (a), both in its case (b)). The fork record's `SESSION hub S` names a
//! session that "predates the record": the line is written and nothing is started.
//! Its `> SEND … hub S FORK_PROOF …` is the hub NODE's own send: the reference's proof
//! (its bytes, from `frames`) is given to the hub as an operator's import, so the hub
//! holds it and sends it to its sessions as §4.1 step 6 says, and does not send it a
//! second time when the signer passes it back.
//! In case (a) the record writes what reaches the hub as `> GOT hub …` and a `HEAD`
//! without its head; the replay writes those lines so for that case, the hub still
//! being a real node. `> SEND … hub S SUBMIT b1` and `CONSOLE S b1` are the record's
//! script: the body is the reference's bytes (`frames`), sent as from the hub, and
//! typed at the console with the id it shows. `LOST <fid>`: every `HEAD` the hub
//! sends in case (a) is lost, as the record says of its world.
//!
//! `> DROP S HEARTBEAT` is written when a heartbeat reaches the signer and the node
//! counts it neither accepted nor refused and its signer's time is what it was.

#[path = "../../k5-roster/tests/judge/mod.rs"]
mod judge;
mod sim;

use std::collections::{BTreeMap, VecDeque};

use judge::json::{self, Json};
use judge::timecase::Kc;
use k5control::entry::SignedEntry;
use k5control::frames::Frame;
use k5control::objects::Heartbeat;
use k5node::files::{self, Top};
use k5node::{Counts, FileId, Input, PeerId, Role};
use k5roster::reroot::Machine;
use k5signer::Records;
use sim::setup::{disk, started, world};
use sim::{Host, P};

const HEAD: u8 = 0x10;
const GET_ENTRIES: u8 = 0x11;
const ENTRY: u8 = 0x12;
const FORK_PROOF: u8 = 0x14;
const SUBMIT: u8 = 0x17;
const SUBMIT_RESULT: u8 = 0x18;
const HEARTBEAT: u8 = 0x13;
const TIME: u8 = 0x1F;
const GET_HELD: u8 = 0x25;
const HELD_END: u8 = 0x2B;

struct Net {
    kc: Kc,
    hosts: BTreeMap<&'static str, Host>,
    ids: BTreeMap<&'static str, PeerId>,
    /// The disk each machine starts from.
    disks: BTreeMap<&'static str, BTreeMap<FileId, Vec<u8>>>,
    flights: VecDeque<Flight>,
    fid: usize,
    log: Vec<String>,
    /// The signer's counts when its lines were last written.
    was: Counts,
    /// The hubs the signer has sent a `TIME` ask.
    asked: Vec<&'static str>,
    /// The nonces of the `GET_HELD`s each asker has sent each hub, in order.
    nonces: BTreeMap<(&'static str, &'static str), Vec<[u8; 8]>>,
    /// The `issued` of every heartbeat the signer signed.
    signed: Vec<u64>,
    /// The entry the record calls `real`, if it has one.
    real: Option<[u8; 32]>,
    /// The record's seconds so far.
    second: u64,
    /// A frame delivered late: its number and how many seconds after it is sent.
    late: Option<(usize, u64)>,
    /// The late frame while it waits, and the second it is due in.
    waiting: Option<(u64, Flight)>,
    /// The bodies the record's script submits, by the record's names.
    bodies: BTreeMap<String, Vec<u8>>,
    /// The record's name of each entry it names.
    named: BTreeMap<[u8; 32], String>,
    /// The name of the body last submitted to the signer.
    last: String,
    /// The names of the two halves of the proof last delivered to the signer.
    proof: String,
    /// The signer's log was frozen when its lines were last written.
    frozen: bool,
    /// The record's sessions predate it: a `SESSION` line starts nothing.
    predate: bool,
    /// The window record's case (a): what reaches a hub is written `> GOT`, and a
    /// `HEAD` without its head.
    plain: bool,
    /// Every `HEAD` a hub sends is lost.
    lose: bool,
    /// The record's second of every `HEAD` sent, by (from, to).
    heads_at: BTreeMap<(&'static str, &'static str), Vec<u64>>,
}

type Flight = (usize, &'static str, &'static str, u8, Vec<u8>);

fn name(of: &str) -> &'static str {
    ["S", "hub", "h2"]
        .into_iter()
        .find(|n| *n == of)
        .unwrap_or_else(|| panic!("no machine named {of}"))
}

impl Net {
    /// The record's world: two hubs whose log ends at `p0`, each holding the heartbeat
    /// issued 1000; `hub`'s `est` and `h2`'s as given; the signer's saved time 1000.
    fn new(est: [u64; 2]) -> Net {
        let kc = world(&["HUBS 2"]);
        let signer = kc
            .world
            .state
            .members
            .iter()
            .find(|m| m.role == 5)
            .expect("the roster has a signer's machine")
            .peer_id;
        let mut ids = BTreeMap::new();
        ids.insert("S", signer);
        ids.insert("hub", kc.hubs["ha"]);
        ids.insert("h2", kc.hubs["hb"]);
        let mut disks = BTreeMap::new();
        let mut s = disk(&kc, None);
        s.insert(
            FileId::SignerRecord,
            files::signer_record(&P, &Records::default()),
        );
        s.insert(FileId::SignerTime, files::signer_time(&P, 1000));
        disks.insert("S", s);
        disks.insert("hub", disk(&kc, Some((1000, est[0]))));
        disks.insert("h2", disk(&kc, Some((1000, est[1]))));
        Net {
            kc,
            hosts: BTreeMap::new(),
            ids,
            disks,
            flights: VecDeque::new(),
            fid: 0,
            log: Vec::new(),
            was: Counts::default(),
            asked: Vec::new(),
            nonces: BTreeMap::new(),
            signed: Vec::new(),
            real: None,
            second: 0,
            late: None,
            waiting: None,
            bodies: BTreeMap::new(),
            named: BTreeMap::new(),
            last: String::new(),
            proof: String::new(),
            frozen: false,
            predate: false,
            plain: false,
            lose: false,
            heads_at: BTreeMap::new(),
        }
    }

    /// The window record's world after the preamble the header describes. `keep_hub`:
    /// the session with `hub` stays up (case (a)).
    fn window(record: &Json, keep_hub: bool) -> Net {
        let mut net = Net::running(keep_hub);
        let b1 = json::unhex(record.get("frames").get("b1 (submitted)").text());
        net.body("b1", b1);
        net
    }

    /// A body of the record's script, under the record's name.
    fn body(&mut self, name: &str, bytes: Vec<u8>) {
        let id = SignedEntry::decode(&bytes)
            .expect("the reference's body decodes")
            .body
            .entry_id(&P);
        self.named.insert(id, name.to_string());
        self.bodies.insert(name.to_string(), bytes);
    }

    /// A signer that has been running, after the preamble the header describes.
    fn running(keep_hub: bool) -> Net {
        let mut net = Net::new([1000, 1000]);
        net.disks
            .get_mut("S")
            .expect("the signer's disk")
            .insert(FileId::SignerTime, files::signer_time(&P, 990));
        for line in ["START S", "SESSION S hub", "SESSION S h2", "RUN"] {
            net.event(line);
        }
        let signer = net.hosts["S"].node.signer().expect("a signer");
        assert!(signer.caught_up(), "the preamble: caught up");
        assert!(
            signer.enough_reports(),
            "the preamble: its TIME round is done"
        );
        assert_eq!(net.signer_time(), 1000, "the preamble: its time");
        assert_eq!(
            net.signed,
            [1000],
            "the preamble: a heartbeat signed at 1000"
        );
        net.down("h2");
        if !keep_hub {
            net.down("hub");
        }
        net.log.clear();
        net.flights.clear();
        net.nonces.clear();
        net.signed.clear();
        net.heads_at.clear();
        net.fid = 0;
        net.second = 0;
        net.was = net.hosts["S"].node.counts();
        net
    }

    /// The session between the signer and `hub` ends at both ends.
    fn down(&mut self, hub: &'static str) {
        let (s_id, hub_id) = (self.ids["S"], self.ids[hub]);
        let session = if hub == "h2" { 11 } else { 10 };
        self.host("S").session_down(hub_id, session);
        self.host(hub).session_down(s_id, 1);
        self.sent("S");
        self.sent(hub);
    }

    /// The restart record's world: the signer on an old disk (its log ends at `p0`, its
    /// record lost, its saved time 1000); both hubs hold `real` above `p0` and the
    /// heartbeat `h1250`, with `est` 1310 and 1300 when their sessions come up.
    fn restart(record: &Json) -> Net {
        let mut net = Net::new([0, 0]);
        let frames = record.get("frames");
        let real = json::unhex(frames.get("real (co-signed by s1 before the start)").text());
        let beat = json::unhex(frames.get("h1250 (issued 1250, naming real)").text());
        let entry = SignedEntry::decode(&real).expect("the reference's entry decodes");
        net.real = Some(entry.body.entry_id(&P));
        let mut chain = net.kc.world.chain.clone();
        chain.push(entry);
        let machine = Machine::start(&P, chain, None).expect("the reference's entry applies");
        for (hub, est) in [("hub", 1310), ("h2", 1300)] {
            let mut d = BTreeMap::new();
            d.insert(FileId::State, files::state(&P, &machine.saved()));
            let top = Top {
                top: 1250,
                heartbeat: Some(beat.clone()),
            };
            d.insert(FileId::Top, files::top(&P, &top));
            d.insert(FileId::Est, files::est(&P, est));
            net.disks.insert(hub, d);
        }
        let s = net.disks.get_mut("S").expect("the signer's disk");
        s.remove(&FileId::SignerRecord);
        net.late = Some((18, 3));
        net
    }

    fn named(&self, id: &PeerId) -> &'static str {
        self.ids
            .iter()
            .find(|(_, i)| *i == id)
            .map(|(n, _)| *n)
            .expect("a machine of the record")
    }

    /// A machine, started from its disk the first time it is named.
    fn host(&mut self, who: &'static str) -> &mut Host {
        if !self.hosts.contains_key(who) {
            let role = if who == "S" { Role::Signer } else { Role::Hub };
            let host = started(role, self.ids[who], self.disks[who].clone());
            assert!(host.ready.is_some(), "{who}: {:?}", host.alarms);
            self.hosts.insert(who, host);
        }
        self.hosts.get_mut(who).expect("just made")
    }

    fn signer_time(&self) -> u64 {
        self.hosts["S"].node.signer().expect("a signer").time()
    }

    /// A frame in the record's words.
    fn words(&self, from: &'static str, to: &'static str, ctype: u8, body: &[u8]) -> String {
        let head = self
            .kc
            .world
            .chain
            .last()
            .expect("a chain")
            .body
            .entry_id(&P);
        match (ctype, Frame::decode(ctype, body)) {
            (HEAD, Ok(Frame::Head { epoch, .. })) if self.plain => format!("HEAD epoch={epoch}"),
            (HEAD, Ok(Frame::Head { epoch, head: h, .. })) => {
                format!("HEAD epoch={epoch} head={}", self.entry_name(&h, &head))
            }
            (SUBMIT, Ok(Frame::Submit(bytes))) => {
                let id = SignedEntry::decode(&bytes)
                    .expect("an entry")
                    .body
                    .entry_id(&P);
                format!("SUBMIT {}", self.entry_name(&id, &head))
            }
            (FORK_PROOF, Ok(Frame::ForkProof(one, two))) => {
                let names: Vec<String> = [one, two]
                    .iter()
                    .map(|half| {
                        let id = SignedEntry::decode(half)
                            .expect("an entry")
                            .body
                            .entry_id(&P);
                        self.entry_name(&id, &head)
                    })
                    .collect();
                format!("FORK_PROOF {}", names.join(","))
            }
            (SUBMIT_RESULT, Ok(Frame::SubmitResult { entry_id, code })) => {
                format!(
                    "SUBMIT_RESULT {} code={code}",
                    self.entry_name(&entry_id, &head)
                )
            }
            (
                GET_ENTRIES,
                Ok(Frame::GetEntries {
                    from_epoch, count, ..
                }),
            ) => {
                format!("GET_ENTRIES from_epoch={from_epoch} count={count}")
            }
            (ENTRY, Ok(Frame::Entry(bytes))) => {
                let id = SignedEntry::decode(&bytes)
                    .expect("an entry")
                    .body
                    .entry_id(&P);
                format!("ENTRY {}", self.entry_name(&id, &head))
            }
            (GET_HELD, Ok(Frame::GetHeld { nonce })) => {
                format!("GET_HELD nonce={}", self.place(from, to, &nonce))
            }
            (
                HELD_END,
                Ok(Frame::HeldEnd {
                    nonce,
                    vetoes,
                    objected,
                    held,
                    ..
                }),
            ) => {
                let what = if vetoes.is_empty() && objected.is_empty() && held.is_empty() {
                    "empty".to_string()
                } else {
                    format!(
                        "{} vetoed, {} objected, {} held",
                        vetoes.len(),
                        objected.len(),
                        held.len()
                    )
                };
                format!("HELD_END nonce={} ({what})", self.place(to, from, &nonce))
            }
            (TIME, Ok(Frame::TimeAsk)) => {
                if from == "S" && self.asked.contains(&to) {
                    format!("TIME ask (again, at {})", self.signer_time())
                } else {
                    "TIME ask".to_string()
                }
            }
            (TIME, Ok(Frame::TimeReport { heartbeat, est })) => {
                let issued = Heartbeat::decode(&heartbeat).expect("a heartbeat").issued;
                format!("TIME report (h{issued}, est={est})")
            }
            (HEARTBEAT, _) => {
                let issued = Heartbeat::decode(body).expect("a heartbeat").issued;
                format!("HEARTBEAT issued={issued}")
            }
            (other, _) => format!("frame {other:#04x}"),
        }
    }

    /// An entry by the record's name for it.
    fn entry_name(&self, id: &[u8; 32], p0: &[u8; 32]) -> String {
        if id == p0 {
            "p0".to_string()
        } else if Some(*id) == self.real {
            "real".to_string()
        } else if let Some(name) = self.named.get(id) {
            name.clone()
        } else {
            json::hex(&id[..4])
        }
    }

    /// A nonce's place among those `asker` has sent `hub`, from 1 (see the header).
    fn place(&self, asker: &'static str, hub: &'static str, nonce: &[u8; 8]) -> usize {
        self.nonces
            .get(&(asker, hub))
            .and_then(|sent| sent.iter().position(|n| n == nonce))
            .map_or(0, |at| at + 1)
    }

    /// What `from` has sent since it was last looked at, as (to, type, body).
    fn sent(&mut self, from: &'static str) -> Vec<(&'static str, u8, Vec<u8>)> {
        let sent = std::mem::take(&mut self.host(from).sent);
        sent.into_iter()
            .map(|(to, ctype, body)| (self.named(&to), ctype, body))
            .collect()
    }

    /// Puts frames in flight, each with its `> SEND` line.
    fn fly(&mut self, from: &'static str, frames: Vec<(&'static str, u8, Vec<u8>)>) {
        for (to, ctype, body) in frames {
            self.fid += 1;
            if let (GET_HELD, Ok(Frame::GetHeld { nonce })) = (ctype, Frame::decode(ctype, &body)) {
                self.nonces.entry((from, to)).or_default().push(nonce);
            }
            let words = self.words(from, to, ctype, &body);
            self.log
                .push(format!("> SEND f{} {from} {to} {words}", self.fid));
            if from == "S" && ctype == TIME && !self.asked.contains(&to) {
                self.asked.push(to);
            }
            if ctype == HEAD {
                self.heads_at
                    .entry((from, to))
                    .or_default()
                    .push(self.second);
                if self.lose && from != "S" {
                    self.log.push(format!("LOST f{}", self.fid));
                    continue;
                }
            }
            self.flights.push_back((self.fid, from, to, ctype, body));
        }
    }

    /// What `from` sends on a frame from `sender`: in ascending order of the receiver's name (the
    /// record's order; see the header), but a `GET_ENTRIES` goes first to that sender and then to the others in order of name (the record's
    /// order for §8.2's ask "to that sender and to every hub").
    fn step_after(&mut self, from: &'static str, sender: &'static str) {
        let mut frames = self.sent(from);
        frames.sort_by_key(|(to, ctype, _)| (!(*ctype == GET_ENTRIES && *to == sender), *to));
        self.fly(from, frames);
    }

    /// What `from` sent in one second: as [`Net::step_after`], with its `HEAD`s last.
    fn step_heads_last(&mut self, from: &'static str) {
        let mut frames = self.sent(from);
        frames.sort_by_key(|(to, ctype, _)| (*ctype == HEAD, *to));
        self.fly(from, frames);
    }

    /// The signer's lines for what its counts say changed; `hub`: whose frame it was.
    fn signer_lines(&mut self, hub: Option<&'static str>) {
        let now = self.hosts["S"].node.counts();
        let was = std::mem::replace(&mut self.was, now);
        let time = self.signer_time();
        if now.signer_answers_whole > was.signer_answers_whole {
            self.log
                .push(format!("> WHOLE S {}", hub.expect("a hub's HELD_END")));
        }
        if now.entries_applied > was.entries_applied {
            let head = self.hosts["S"]
                .node
                .machine()
                .expect("running")
                .log()
                .head();
            assert_eq!(Some(head), self.real, "the entry it applied");
            self.log.push("> APPLY S real".to_string());
        }
        if now.signer_caught_up > was.signer_caught_up {
            self.log.push("> CAUGHTUP S".to_string());
        }
        if now.time_sets > was.time_sets {
            self.log.push(format!("> TIMESET S {time}"));
        } else if now.time_evals > was.time_evals {
            let signer = self.hosts["S"].node.signer().expect("a signer");
            let hubs = signer.machine().log().state().hubs.len();
            self.log.push(format!(
                "> TIME S at {time} too few ({} of {hubs}): no move; asks again at {}",
                signer.reports(),
                time + 60
            ));
        }
        if now.freezes > was.freezes {
            self.log.push(format!("> FREEZE S {}", self.proof));
        }
        if now.submissions_cosigned > was.submissions_cosigned {
            self.log.push(format!("> COSIGN S {}", self.last));
        }
        if now.submissions_again > was.submissions_again {
            self.log.push(format!("> AGAIN S {}", self.last));
        }
        if now.submissions_refused > was.submissions_refused {
            self.log.push(format!("> REFUSE S {}", self.last));
        }
        let frozen = self.hosts["S"]
            .node
            .machine()
            .expect("running")
            .log()
            .frozen()
            .is_some();
        if self.frozen && !frozen {
            self.log.push(format!("> THAW S {}", self.last));
        }
        self.frozen = frozen;
        if now.heartbeats_signed > was.heartbeats_signed {
            let issued = self.hosts["S"]
                .sent
                .iter()
                .find(|(_, ctype, _)| *ctype == HEARTBEAT)
                .map(|(_, _, body)| Heartbeat::decode(body).expect("a heartbeat").issued)
                .expect("a heartbeat it signed is sent");
            self.signed.push(issued);
            self.log.push(format!("> HEARTBEAT S {issued}"));
        }
    }

    /// `RUN`: every frame in flight is delivered, oldest first, until none is left.
    fn run(&mut self) {
        while let Some(flight) = self.flights.pop_front() {
            if self.late.is_some_and(|(fid, _)| fid == flight.0) {
                let (_, wait) = self.late.take().expect("just seen");
                self.waiting = Some((self.second + wait, flight));
                continue;
            }
            self.deliver(flight);
        }
    }

    /// One frame arrives: its `DELIVER` line, what the receiver did, what it sent.
    fn deliver(&mut self, flight: Flight) {
        let (fid, from, to, ctype, body) = flight;
        {
            self.log.push(format!("DELIVER f{fid}"));
            let (from_id, session) = (self.ids[from], if to == "S" { 10 } else { 1 });
            let session = if to == "S" && from == "h2" {
                11
            } else {
                session
            };
            let before = self.host(to).node.counts();
            let time = (to == "S").then(|| self.signer_time());
            let got = (self.plain && to != "S").then(|| self.words(from, to, ctype, &body));
            if to == "S" && (ctype == SUBMIT || ctype == FORK_PROOF) {
                // Named for the signer's lines that follow.
                let words = self.words(from, to, ctype, &body);
                let name = words.split(' ').nth(1).unwrap_or("").to_string();
                if ctype == SUBMIT {
                    self.last = name;
                } else {
                    self.proof = name;
                }
            }
            self.host(to).frame(from_id, session, ctype, &body);
            if let Some(words) = got {
                if ctype == HEARTBEAT {
                    let after = self.hosts[to].node.counts();
                    assert!(
                        after.heartbeats_accepted > before.heartbeats_accepted,
                        "{to} takes the heartbeat"
                    );
                }
                self.log.push(format!("> GOT {to} {words}"));
            } else if ctype == HEARTBEAT {
                let issued = Heartbeat::decode(&body).expect("a heartbeat").issued;
                let after = self.hosts[to].node.counts();
                let took = after.heartbeats_accepted > before.heartbeats_accepted;
                let refused = after.heartbeats_refused > before.heartbeats_refused;
                if to == "S" {
                    assert!(!took && !refused, "the signer takes no heartbeat");
                    assert_eq!(Some(self.signer_time()), time, "its time is not moved");
                    self.log.push(format!("> DROP S HEARTBEAT issued={issued}"));
                } else if took {
                    let top = self.hosts[to].node.time().0.expect("a top");
                    self.log.push(format!(
                        "> TAKE {to} HEARTBEAT issued={issued} (its top now {top})"
                    ));
                } else {
                    assert!(refused, "{to} neither took nor refused a heartbeat");
                    let top = self.hosts[to].node.time().0.expect("a top");
                    assert!(issued <= top, "refused for another reason");
                    self.log.push(format!(
                        "> REFUSE {to} HEARTBEAT issued={issued} (§6.2 step 4: not above its top, {top})"
                    ));
                }
            }
            if to == "S" {
                if ctype == ENTRY
                    && self.hosts["S"].node.counts().entries_applied == before.entries_applied
                {
                    let id = SignedEntry::decode(&body)
                        .expect("an entry")
                        .body
                        .entry_id(&P);
                    assert_eq!(Some(id), self.real, "the entry it dropped");
                    self.log.push("> DROP S ENTRY real".to_string());
                }
                self.signer_lines(Some(from));
            }
            self.step_after(to, from);
        }
    }

    fn event(&mut self, line: &str) {
        let words: Vec<&str> = line.split(' ').collect();
        match words[0] {
            "START" => {
                self.log.push(line.to_string());
                self.host("S");
                self.was = self.hosts["S"].node.counts();
            }
            "SESSION" if self.predate => self.log.push(line.to_string()),
            "SESSION" => {
                self.log.push(line.to_string());
                let (a, b) = (name(words[1]), name(words[2]));
                let (a_id, b_id) = (self.ids[a], self.ids[b]);
                let session = if b == "h2" { 11 } else { 10 };
                self.host(a).session_up(b_id, session);
                self.host(b).session_up(a_id, 1);
                // Each side's HEAD first, then what else each sends.
                let (from_a, from_b) = (self.sent(a), self.sent(b));
                let heads = |frames: &[(&'static str, u8, Vec<u8>)], yes: bool| {
                    frames
                        .iter()
                        .filter(|(_, ctype, _)| (*ctype == HEAD) == yes)
                        .cloned()
                        .collect::<Vec<_>>()
                };
                let (a_head, a_rest) = (heads(&from_a, true), heads(&from_a, false));
                let (b_head, b_rest) = (heads(&from_b, true), heads(&from_b, false));
                self.fly(a, a_head);
                self.fly(b, b_head);
                // The hub's other frames, then the signer's.
                if a == "S" {
                    self.fly(b, b_rest);
                    self.fly(a, a_rest);
                } else {
                    self.fly(a, a_rest);
                    self.fly(b, b_rest);
                }
                self.signer_lines(None);
            }
            "RUN" => {
                self.log.push(line.to_string());
                self.run();
            }
            "TICKS" => {
                self.log.push(line.to_string());
                self.ticks(words[1].parse().expect("seconds"));
            }
            "SUBMIT" => {
                // The record's script: the hub sends the signer a body of the record's.
                let body = self.bodies[words[1]].clone();
                let frame = Frame::Submit(body).encode().1;
                self.fly("hub", vec![("S", SUBMIT, frame)]);
            }
            "PROOF" => {
                // The hub is given the record's proof as an import, and sends it itself.
                let messages = [k5control::file::Message {
                    ctype: FORK_PROOF,
                    body: self.bodies["the proof"].clone(),
                }];
                self.host("hub").give(Input::Imported {
                    id: 2,
                    messages: &messages,
                });
                self.step_after("hub", "hub");
            }
            "CONSOLE" => {
                self.log.push(line.to_string());
                let body = self.bodies[words[2]].clone();
                let id = SignedEntry::decode(&body)
                    .expect("an entry")
                    .body
                    .entry_id(&P);
                self.last = words[2].to_string();
                self.host("S").give(Input::Command {
                    id: 1,
                    cmd: k5node::Command::Submit {
                        body: &body,
                        confirm: Some(id),
                        hub_guard: false,
                    },
                });
                self.signer_lines(None);
                self.step_heads_last("S");
            }
            other => panic!("no event {other}"),
        }
    }

    /// Seconds pass, one at a time.
    fn ticks(&mut self, seconds: u64) {
        {
            {
                for _ in 0..seconds {
                    self.second += 1;
                    self.host("S").tick(1);
                    self.signer_lines(None);
                    self.step_heads_last("S");
                    for hub in ["h2", "hub"] {
                        if self.hosts.contains_key(hub) {
                            self.host(hub).tick(1);
                            self.step_heads_last(hub);
                        }
                    }
                    if !self.flights.is_empty() {
                        self.log.push("RUN".to_string());
                        self.run();
                    }
                    if self
                        .waiting
                        .as_ref()
                        .is_some_and(|(due, _)| *due == self.second)
                    {
                        let (_, flight) = self.waiting.take().expect("just seen");
                        self.log.push(format!("LATE f{}", flight.0));
                        self.deliver(flight);
                        if !self.flights.is_empty() {
                            self.log.push("RUN".to_string());
                            self.run();
                        }
                    }
                }
            }
        }
    }
}

/// A line as it is compared (see the header).
fn compared(line: &str) -> &str {
    if [
        "START", "> WHOLE", "> DROP", "> GOT", "LATE", "TICKS", "CONSOLE",
    ]
    .iter()
    .any(|kind| line.starts_with(kind))
    {
        line.split(" (").next().unwrap_or(line)
    } else if line.starts_with("> TAKE") {
        line.find(')').map_or(line, |at| &line[..=at])
    } else {
        line
    }
}

fn replay(case: &Json, est: [u64; 2]) -> Net {
    let net = run_record(case, Net::new(est));
    assert_eq!(
        net.signer_time(),
        case.get("at the end").get("signer time").number(),
        "the signer's time at the end"
    );
    net
}

/// A case's log. A first line in a parenthesis is the record's note, not a line of it.
fn lines(case: &Json) -> Vec<String> {
    case.get("log")
        .list()
        .iter()
        .map(|l| l.text().to_string())
        .filter(|l| !l.starts_with('('))
        .collect()
}

fn run_record(case: &Json, mut net: Net) -> Net {
    let want = lines(case);
    // The record's inputs, read from its log: `START`, `SESSION` and `TICKS`, its
    // script (a `SUBMIT` or a `FORK_PROOF` sent as from the hub, `CONSOLE`), and the
    // `RUN` that follows a `SESSION`'s lines or a script line, or stands right under a
    // `TICKS` (one in which nothing was sent). Every other `RUN` the replay writes
    // itself, in each second in which something was sent.
    let mut last = "";
    let mut before = "";
    for line in &want {
        let first = line.split(' ').next().unwrap_or("");
        match first {
            "START" | "SESSION" | "TICKS" => {
                last = first;
                net.event(line);
            }
            "RUN" if last == "SESSION" || last == "SCRIPT" || before == "TICKS" => {
                last = "RUN";
                net.event(line);
            }
            "CONSOLE" => {
                last = "SCRIPT";
                net.event(line);
            }
            ">" if line.contains(" hub S SUBMIT ") => {
                last = "SCRIPT";
                let name = line.rsplit(' ').next().unwrap_or("");
                net.event(&format!("SUBMIT {name}"));
            }
            ">" if line.contains(" hub S FORK_PROOF ") => {
                last = "SCRIPT";
                net.event("PROOF");
            }
            _ => {}
        }
        before = first;
    }
    agree(&net, &want);
    net
}

/// The nodes' log is the record's, line for line (as [`compared`]).
fn agree(net: &Net, want: &[String]) {
    let ours: Vec<&str> = net.log.iter().map(|l| compared(l)).collect();
    let theirs: Vec<&str> = want.iter().map(|l| compared(l)).collect();
    let at = ours
        .iter()
        .zip(&theirs)
        .position(|(a, b)| a != b)
        .unwrap_or(ours.len().min(theirs.len()));
    assert!(
        ours == theirs,
        "line {} differs.\n  the record: {:?}\n  the nodes:  {:?}\n\nTHE NODES' WHOLE LOG:\n{}\n",
        at + 1,
        theirs.get(at),
        ours.get(at),
        ours.join("\n")
    );
}

#[test]
fn node_signer_time_both_hubs_answer_line_for_line() {
    let record = json::vector("node/node-signer-time");
    let net = replay(record.get("(i) both hubs answer"), [2000, 1990]);
    assert_eq!(net.signed, [1990, 2050]);
}

#[test]
fn node_signer_time_one_hub_never_answers_line_for_line() {
    let record = json::vector("node/node-signer-time");
    let net = replay(record.get("(ii) one hub never answers"), [2000, 1990]);
    assert_eq!(net.signed, [1001, 1061, 1121]);
}

#[test]
fn node_signer_restart_line_for_line() {
    let record = json::vector("node/node-signer-restart");
    let net = run_record(&record, Net::restart(&record));
    let end = record.get("at the end").get("S");
    assert_eq!(net.signer_time(), end.get("signer time").number());
    let issued: Vec<u64> = end
        .get("heartbeats signed (issued)")
        .list()
        .iter()
        .map(Json::number)
        .collect();
    assert_eq!(net.signed, issued);
    let signer = net.hosts["S"].node.signer().expect("a signer");
    assert!(signer.caught_up());
    assert_eq!(Some(signer.machine().log().head()), net.real);
}

#[test]
fn node_signer_window_a_at_150_seconds_line_for_line() {
    let record = json::vector("node/node-signer-window");
    let mut net = Net::window(&record, true);
    (net.plain, net.lose) = (true, true);
    let net = run_record(record.get("(a) at 150 seconds"), net);
    let counts = net.hosts["S"].node.counts();
    assert_eq!(
        (counts.submissions_cosigned, counts.submissions_refused),
        (1, 0)
    );
    assert_eq!(net.signer_time(), 1150);
}

#[test]
fn node_signer_window_a_at_151_seconds_line_for_line() {
    let record = json::vector("node/node-signer-window");
    let mut net = Net::window(&record, true);
    (net.plain, net.lose) = (true, true);
    let net = run_record(record.get("(a) at 151 seconds"), net);
    let counts = net.hosts["S"].node.counts();
    assert_eq!(
        (counts.submissions_cosigned, counts.submissions_refused),
        (1, 1),
        "refused from the network, co-signed at the console"
    );
    assert_eq!(net.signer_time(), 1151);
}

#[test]
fn node_signer_window_b_the_period_of_head_line_for_line() {
    let record = json::vector("node/node-signer-window");
    let case = record.get("(b) the period of HEAD");
    let want = lines(case);
    let at = case.get("HEAD sent at (seconds of the record)");
    let seconds = |key: &str| -> Vec<u64> { at.get(key).list().iter().map(Json::number).collect() };
    // The record's sessions come up inside its TICKS, at the seconds its table gives.
    let (hub_up, h2_up) = (seconds("S to hub")[0], seconds("S to h2")[0]);
    let total: u64 = want[0]
        .split(' ')
        .nth(1)
        .and_then(|n| n.parse().ok())
        .expect("TICKS <n>");
    let mut net = Net::window(&record, false);
    net.log.push(want[0].clone());
    net.ticks(hub_up);
    net.event("SESSION S hub");
    net.event("RUN");
    net.ticks(h2_up - hub_up);
    net.event("SESSION S h2");
    net.event("RUN");
    net.ticks(total - h2_up);
    agree(&net, &want);
    for (key, from, to) in [
        ("S to hub", "S", "hub"),
        ("hub to S", "hub", "S"),
        ("S to h2", "S", "h2"),
        ("h2 to S", "h2", "S"),
    ] {
        assert_eq!(net.heads_at[&(from, to)], seconds(key), "HEAD sent, {key}");
    }
}

#[test]
fn node_signer_fork_line_for_line() {
    let record = json::vector("node/node-signer-fork");
    let frames = record.get("frames");
    let mut net = Net::running(true);
    (net.plain, net.predate) = (true, true);
    for name in ["x1", "y1", "rr", "y2"] {
        net.body(
            name,
            json::unhex(frames.get(&format!("SUBMIT {name}")).text()),
        );
    }
    // The proof's other half has a name in the record and no body of its own there.
    let proof = json::unhex(
        frames
            .get("FORK_PROOF (x1 and x1b, in ascending order of entry_id)")
            .text(),
    );
    let Ok(Frame::ForkProof(one, two)) = Frame::decode(FORK_PROOF, &proof) else {
        panic!("the reference's proof decodes");
    };
    for half in [one, two] {
        let id = SignedEntry::decode(&half)
            .expect("an entry")
            .body
            .entry_id(&P);
        net.named.entry(id).or_insert_with(|| "x1b".to_string());
    }
    net.bodies.insert("the proof".to_string(), proof);
    let net = run_record(&record, net);
    let end = record.get("at the end").get("S");
    let issued: Vec<u64> = end
        .get("heartbeats signed (issued)")
        .list()
        .iter()
        .map(Json::number)
        .collect();
    assert_eq!(net.signed, issued);
    let signer = net.hosts["S"].node.signer().expect("a signer");
    let head = signer.machine().log().head();
    assert_eq!(net.named.get(&head).map(String::as_str), Some("y2"));
    assert!(signer.machine().log().frozen().is_none());
    assert!(
        net.hosts["S"].alarms.iter().any(|a| a.contains("fork")),
        "{:?}",
        net.hosts["S"].alarms
    );
}
