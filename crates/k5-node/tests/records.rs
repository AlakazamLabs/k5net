//! The reference's node-level records of the log on the wire, replayed line for line on
//! real nodes (`vectors/control/ref/node/node-catch-up.json`; the grammar is in the
//! record itself).
//!
//! Each machine of the record is a [`Node`](k5node::Node) with a disk in memory. The
//! record's events are given to them as the daemon would give them (a session coming up
//! with the peer's handshake payload, a frame, seconds passing), and every line the
//! record writes after an event is written here FROM WHAT THE NODES DID: the frames they
//! sent, and how each node's log and catch-up stand before and after. The entries are
//! the reference's own bytes.
//!
//! **Who the machines are** (the record's `who`): `ha` is the hub of the log cases'
//! world, `hb` is hub2, which the record's e1 adds to the hub list (its `peer_id` is
//! read from that entry), `M` is alpha and `P` is bravo: members of every state of the
//! record that its one rule connects. So every session of the record is one a node
//! admits (policy §2), and no machine is a made-up one. `PUSH` ("the signer's new
//! entry reaches that hub (outside this record)") is an `ENTRY` frame on the hub's
//! session with the signer's machine.

#[path = "../../k5-roster/tests/judge/mod.rs"]
mod judge;
mod sim;

use std::collections::{BTreeMap, BTreeSet};

use judge::json::{self, Json};
use judge::{World, state_text_hash};
use k5control::entry::SignedEntry;
use k5control::frames::Frame;
use k5node::{FileId, PeerId, Role};
use k5roster::reroot::Machine;
use sim::setup::started;
use sim::{Host, P};

const HEAD: u8 = 0x10;
const GET_ENTRIES: u8 = 0x11;
const ENTRY: u8 = 0x12;
const FORK_PROOF: u8 = 0x14;

/// A frame on its way.
struct Flight {
    fid: usize,
    from: usize,
    to: usize,
    ctype: u8,
    body: Vec<u8>,
}

/// How one machine stood before an input.
struct Before {
    behind: Option<u64>,
    /// The parent of the proof that froze it, by name.
    frozen: Option<String>,
    alarms: usize,
    chain: Vec<String>,
    held: BTreeSet<String>,
}

struct Replay {
    world: World,
    /// Each entry's bytes, id and epoch, by the record's name for it.
    entries: BTreeMap<String, (Vec<u8>, [u8; 32], u64)>,
    names: Vec<String>,
    hosts: Vec<Host>,
    /// The peer a `PUSH` comes from.
    signer: PeerId,
    flight: Vec<Flight>,
    frames: usize,
    log: Vec<String>,
}

impl Replay {
    fn new(record: &Json) -> Replay {
        let mut world = World::new();
        let texts = |key: &str| -> Vec<String> {
            record
                .get(key)
                .list()
                .iter()
                .map(|l| l.text().to_string())
                .collect()
        };
        // The members the entries add, by the cases' names.
        let mut prev: BTreeMap<String, String> = BTreeMap::new();
        for line in texts("definitions") {
            let words: Vec<&str> = line.split(' ').collect();
            assert_eq!(words[0], "DEF", "{line}");
            prev.insert(words[1].to_string(), words[2].to_string());
            if let Some(add) = words[4].strip_prefix("add:") {
                let (name, key) = add.split_once('=').expect("add:name=key");
                world.member(name, key);
            }
        }
        let mut entries = BTreeMap::new();
        for name in prev.keys() {
            let e = record.get("entries").get(name);
            let bytes = e.get("signed_entry").bytes();
            let entry = SignedEntry::decode(&bytes).expect("the reference's entry");
            let id = entry.body.entry_id(&P);
            assert_eq!(json::hex(&id), e.get("entry_id").text(), "{name}");
            assert_eq!(entry.body.epoch, e.get("epoch").number(), "{name}");
            entries.insert(name.clone(), (bytes, id, entry.body.epoch));
        }
        // The record's e0 is the log cases' start: CV2's e1, on the real entry 0.
        assert_eq!(entries["e0"].0, world.chain[1].encode());
        assert_eq!(
            world.state.hubs.len(),
            1,
            "the log cases' world has one hub"
        );
        let ha = world.state.hubs[0].peer_id;
        let id_of = |world: &World, name: &str| {
            world
                .names
                .iter()
                .find(|(_, n)| n.as_str() == name)
                .map(|(id, _)| *id)
                .expect("a named member")
        };
        // The signer's machine (role 5): where a PUSH comes from.
        let signer = world
            .state
            .members
            .iter()
            .find(|m| m.role == 5)
            .expect("the signer's machine")
            .peer_id;
        // hub2, by the record's e1 (change 0x05).
        let hub2 = match SignedEntry::decode(&entries["e1"].0)
            .expect("e1")
            .body
            .change(&P)
        {
            Ok(k5control::entry::Change::SetHub(hub)) => hub.peer_id,
            other => panic!("the record's e1 adds no hub: {other:?}"),
        };
        assert_ne!(hub2, ha);
        let mut names = Vec::new();
        let mut hosts = Vec::new();
        for line in texts("machines") {
            let words: Vec<&str> = line.split(' ').collect();
            assert_eq!(words[0], "MACHINE", "{line}");
            let (name, head) = (words[1], words[3]);
            let (role, me) = match name {
                "ha" => (Role::Hub, ha),
                "hb" => (Role::Hub, hub2),
                "P" => (Role::Member, id_of(&world, "bravo")),
                "M" => (Role::Member, id_of(&world, "alpha")),
                other => panic!("no machine named {other}"),
            };
            // Its chain: the real entry 0, then the record's entries up to its head.
            let mut path = vec![head.to_string()];
            while prev[path.last().expect("a head")] != "-" {
                let parent = prev[path.last().expect("a head")].clone();
                path.push(parent);
            }
            let mut chain = vec![world.chain[0].clone()];
            for entry in path.iter().rev() {
                chain.push(SignedEntry::decode(&entries[entry].0).expect("an entry"));
            }
            let hub = (role == Role::Hub).then_some(me);
            let machine = Machine::start(&P, chain, hub).expect("a machine on that chain");
            let mut files = BTreeMap::new();
            files.insert(FileId::State, k5node::files::state(&P, &machine.saved()));
            let mut host = started(role, me, files);
            assert!(host.ready.is_some(), "{name}: {:?}", host.alarms);
            if role == Role::Hub {
                // Where a PUSH comes from.
                host.session_up_at(signer, 9, 0);
            }
            host.sent.clear();
            names.push(name.to_string());
            hosts.push(host);
        }
        Replay {
            world,
            entries,
            names,
            hosts,
            signer,
            flight: Vec::new(),
            frames: 0,
            log: Vec::new(),
        }
    }

    fn at(&self, name: &str) -> usize {
        self.names
            .iter()
            .position(|n| n == name)
            .unwrap_or_else(|| panic!("no machine named {name}"))
    }

    fn entry_name(&self, id: &[u8; 32]) -> String {
        self.entries
            .iter()
            .find(|(_, e)| &e.1 == id)
            .map(|(name, _)| name.clone())
            .unwrap_or_else(|| "?".into())
    }

    fn before(&self, m: usize) -> Before {
        let log = self.hosts[m].node.machine().expect("a running node").log();
        let mut chain: Vec<(u64, String)> = Vec::new();
        let mut held = BTreeSet::new();
        for (name, (_, id, epoch)) in &self.entries {
            if log.on_chain(id).is_some() {
                chain.push((*epoch, name.clone()));
            }
            if log.holds(id) {
                held.insert(name.clone());
            }
        }
        chain.sort();
        Before {
            behind: self.hosts[m].node.behind_of(),
            frozen: log.frozen().map(|b| self.entry_name(&b)),
            alarms: self.hosts[m].alarms.len(),
            chain: chain.into_iter().map(|(_, name)| name).collect(),
            held,
        }
    }

    /// The closing STATE line, as the log cases write it.
    fn state_line(&self, m: usize) -> String {
        let log = self.hosts[m].node.machine().expect("a running node").log();
        let (members, removed) = self.world.named(log.state());
        let out = log.removed_on_branches(&P);
        let mut admitted: Vec<String> = log
            .state()
            .members
            .iter()
            .filter(|member| !out.contains(&member.peer_id))
            .filter_map(|member| self.world.names.get(&member.peer_id).cloned())
            .collect();
        admitted.sort();
        format!(
            "> STATE {} {} {} {} {}",
            self.names[m],
            self.entry_name(&log.head()),
            state_text_hash(&members, &removed),
            u8::from(log.frozen().is_some()),
            if admitted.is_empty() {
                "-".to_string()
            } else {
                admitted.join(",")
            }
        )
    }

    /// What a frame is, in the record's words.
    fn words(&self, ctype: u8, body: &[u8]) -> String {
        match Frame::decode(ctype, body).expect("a frame of the log") {
            Frame::Head {
                epoch,
                head,
                frozen,
                ..
            } => format!(
                "HEAD {epoch} {} frozen={}",
                self.entry_name(&head),
                u8::from(frozen)
            ),
            Frame::GetEntries {
                from_epoch,
                count,
                want,
            } => format!(
                "GET_ENTRIES {from_epoch} {count} want={}",
                if want == [0; 32] {
                    "0".to_string()
                } else {
                    self.entry_name(&want)
                }
            ),
            Frame::Entry(bytes) => {
                let id = SignedEntry::decode(&bytes)
                    .expect("an entry")
                    .body
                    .entry_id(&P);
                format!("ENTRY {}", self.entry_name(&id))
            }
            Frame::ForkProof(first, second) => {
                let name = |bytes: &[u8]| {
                    let id = SignedEntry::decode(bytes)
                        .expect("an entry")
                        .body
                        .entry_id(&P);
                    self.entry_name(&id)
                };
                format!("FORK_PROOF {} {}", name(&first), name(&second))
            }
            other => panic!("a frame this record does not have: {other:?}"),
        }
    }

    /// What machine `m` has to send, to the record's machines only.
    fn take(&mut self, m: usize) -> Vec<(usize, u8, Vec<u8>)> {
        std::mem::take(&mut self.hosts[m].sent)
            .into_iter()
            .filter_map(|(peer, ctype, body)| {
                let to = self.hosts.iter().position(|h| h.me == peer)?;
                Some((to, ctype, body))
            })
            .collect()
    }

    fn send(&mut self, from: usize, to: usize, ctype: u8, body: Vec<u8>) {
        self.frames += 1;
        self.log.push(format!(
            "> SEND f{} {} {} {}",
            self.frames,
            self.names[from],
            self.names[to],
            self.words(ctype, &body)
        ));
        self.flight.push(Flight {
            fid: self.frames,
            from,
            to,
            ctype,
            body,
        });
    }

    /// The lines after machine `m` was given something: what its log did, whether it
    /// became Behind or Synced, what it answered, what it sent, and its state.
    fn after(&mut self, m: usize, was: &Before, cause: &str, given: Option<(usize, u8, &[u8])>) {
        let now = self.before(m);
        let name = self.names[m].clone();
        let sends = self.take(m);
        let mut log_moved = false;
        // What it was given: one entry, or a proof's two halves, in the frame's order.
        let name_of = |bytes: &[u8]| {
            let id = SignedEntry::decode(bytes)
                .expect("an entry")
                .body
                .entry_id(&P);
            self.entry_name(&id)
        };
        let given_entries: Vec<String> = match given {
            Some((_, ENTRY, body)) => vec![name_of(body)],
            Some((_, FORK_PROOF, body)) => match Frame::decode(FORK_PROOF, body) {
                Ok(Frame::ForkProof(first, second)) => vec![name_of(&first), name_of(&second)],
                _ => Vec::new(),
            },
            _ => Vec::new(),
        };
        let mut lines = Vec::new();
        for entry in &given_entries {
            if was.held.contains(entry) {
                lines.push(format!("> DUP {name} {entry}"));
            } else if now.chain.contains(entry) {
                lines.push(format!("> ACCEPT {name} {entry}"));
                log_moved = true;
            } else if now.held.contains(entry) {
                lines.push(format!("> KEEP {name} {entry}"));
                log_moved = true;
            }
        }
        // And what else its log did with them: entries it kept before that are now on
        // its chain.
        for entry in &now.chain {
            if !was.chain.contains(entry) && !given_entries.contains(entry) {
                lines.push(format!("> ACCEPT {name} {entry}"));
                log_moved = true;
            }
        }
        for entry in &now.held {
            if !was.held.contains(entry)
                && !now.chain.contains(entry)
                && !given_entries.contains(entry)
            {
                lines.push(format!("> KEEP {name} {entry}"));
                log_moved = true;
            }
        }
        if let (None, Some(parent)) = (&was.frozen, &now.frozen) {
            lines.push(format!("> FREEZE {name} {parent}"));
            // The freeze's alarm (control §4.2): the node raised one.
            assert!(
                self.hosts[m].alarms.len() > was.alarms,
                "{name} froze and raised no alarm"
            );
            lines.push(format!("> ALARM {name} fork {parent}"));
        }
        self.log.append(&mut lines);
        for (_, ctype, body) in &sends {
            if let Ok(Frame::GetEntries { want, .. }) = Frame::decode(*ctype, body)
                && want != [0; 32]
            {
                self.log
                    .push(format!("> WANT {name} {}", self.entry_name(&want)));
            }
        }
        match (was.behind, now.behind) {
            (None, Some(epoch)) => self.log.push(format!("> BEHIND {name} {epoch} ({cause})")),
            // (A machine that froze while Behind is not Synced: it is Frozen.)
            (Some(_), None) if now.frozen.is_none() => {
                let head = now.chain.last().expect("a head").clone();
                self.log.push(format!("> SYNCED {name} {head}"));
            }
            _ => {}
        }
        if let Some((from, GET_ENTRIES, _)) = given {
            let answered = sends
                .iter()
                .filter(|(to, ctype, _)| *to == from && *ctype == ENTRY)
                .count();
            self.log
                .push(format!("> ANSWER {name} {} {answered}", self.names[from]));
        }
        for (to, ctype, body) in sends {
            self.send(m, to, ctype, body);
        }
        // The state is written after an entry that moved the log, and after every proof.
        if log_moved || matches!(given, Some((_, FORK_PROOF, _))) {
            let line = self.state_line(m);
            self.log.push(line);
        }
    }

    fn deliver(&mut self, fid: usize) {
        let at = self
            .flight
            .iter()
            .position(|f| f.fid == fid)
            .unwrap_or_else(|| panic!("f{fid} is not in flight"));
        let f = self.flight.remove(at);
        let was = self.before(f.to);
        let from = self.hosts[f.from].me;
        self.hosts[f.to].frame(from, 1, f.ctype, &f.body);
        let cause = match f.ctype {
            HEAD => format!("a HEAD from {}", self.names[f.from]),
            _ => format!("a frame from {}", self.names[f.from]),
        };
        self.after(f.to, &was, &cause, Some((f.from, f.ctype, &f.body)));
    }

    fn event(&mut self, line: &str) {
        self.log.push(line.to_string());
        let words: Vec<&str> = line.split(' ').collect();
        match words[0] {
            "SESSION" => {
                let (a, b) = (self.at(words[1]), self.at(words[2]));
                let shown = |r: &Replay, m: usize| {
                    let log = r.hosts[m].node.machine().expect("a running node").log();
                    (log.head_epoch(), json::hex(&log.head()[..8]))
                };
                let (pa, pb) = (shown(self, a), shown(self, b));
                for (from, to, p) in [(a, b, &pa), (b, a, &pb)] {
                    self.log.push(format!(
                        "> PAYLOAD {} {} {} {}",
                        self.names[from], self.names[to], p.0, p.1
                    ));
                }
                let (was_a, was_b) = (self.before(a), self.before(b));
                let (ia, ib) = (self.hosts[a].me, self.hosts[b].me);
                self.hosts[a].session_up_at(ib, 1, pb.0);
                self.hosts[b].session_up_at(ia, 1, pa.0);
                for (m, was, from) in [(a, &was_a, b), (b, &was_b, a)] {
                    if let (None, Some(epoch)) = (was.behind, self.hosts[m].node.behind_of()) {
                        self.log.push(format!(
                            "> BEHIND {} {epoch} (the handshake payload from {})",
                            self.names[m], self.names[from]
                        ));
                    }
                }
                // What the payloads started first, then each side's HEAD at Established,
                // then a frozen side's proof.
                let (sa, sb) = (self.take(a), self.take(b));
                let group = |ctype: u8| match ctype {
                    HEAD => 1,
                    FORK_PROOF => 2,
                    _ => 0,
                };
                for wanted in 0..3 {
                    for (m, sends) in [(a, &sa), (b, &sb)] {
                        for (to, ctype, body) in sends {
                            if group(*ctype) == wanted {
                                self.send(m, *to, *ctype, body.clone());
                            }
                        }
                    }
                }
            }
            "RUN" => {
                while let Some(fid) = self.flight.iter().map(|f| f.fid).min() {
                    self.log.push(format!("DELIVER f{fid}"));
                    self.deliver(fid);
                }
            }
            "DELIVER" => self.deliver(words[1][1..].parse().expect("a frame number")),
            "LOSE" => {
                let fid: usize = words[1][1..].parse().expect("a frame number");
                let before = self.flight.len();
                self.flight.retain(|f| f.fid != fid);
                assert_eq!(self.flight.len() + 1, before, "f{fid} is not in flight");
            }
            "PUSH" => {
                let m = self.at(words[1]);
                let bytes = self.entries[words[2]].0.clone();
                let was = self.before(m);
                let signer = self.signer;
                self.hosts[m].frame(signer, 9, ENTRY, &bytes);
                self.after(m, &was, "the signer", None);
            }
            "TICKS" => {
                let secs: u64 = words[1].parse().expect("seconds");
                for m in 0..self.hosts.len() {
                    self.hosts[m].tick(secs);
                }
                for m in 0..self.hosts.len() {
                    for (to, ctype, body) in self.take(m) {
                        self.send(m, to, ctype, body);
                    }
                }
            }
            other => panic!("an event this replay does not know: {other}"),
        }
    }

    /// What the record says of each machine at the end, as far as a node shows it.
    fn check_end(&self, record: &Json) {
        for (m, name) in self.names.iter().enumerate() {
            let want = record.get("at the end").get(name);
            let now = self.before(m);
            let log = self.hosts[m].node.machine().expect("a running node").log();
            let names = |list: &Json| -> Vec<String> {
                list.list().iter().map(|l| l.text().to_string()).collect()
            };
            assert_eq!(now.chain, names(want.get("chain")), "{name}: its chain");
            assert_eq!(
                now.chain.last().expect("a head"),
                want.get("head").text(),
                "{name}"
            );
            assert_eq!(log.head_epoch(), want.get("epoch").number(), "{name}");
            let mut beside: Vec<String> = now
                .held
                .iter()
                .filter(|e| !now.chain.contains(e))
                .cloned()
                .collect();
            let mut want_beside = names(want.get("kept beside its chain"));
            beside.sort();
            want_beside.sort();
            assert_eq!(beside, want_beside, "{name}: kept beside its chain");
            let frozen = log.frozen().is_some();
            assert!(
                matches!(want.get("frozen"), Json::Bool(b) if *b == frozen),
                "{name}: frozen"
            );
            let sync = match (frozen, now.behind) {
                (true, _) => "Frozen",
                (false, Some(_)) => "Behind",
                (false, None) => "Synced",
            };
            assert_eq!(sync, want.get("sync").text(), "{name}");
            let proof: Vec<String> = log
                .proof_halves()
                .map(|(first, second)| {
                    [first, second]
                        .iter()
                        .map(|bytes| {
                            let id = SignedEntry::decode(bytes)
                                .expect("an entry")
                                .body
                                .entry_id(&P);
                            self.entry_name(&id)
                        })
                        .collect()
                })
                .unwrap_or_default();
            let want_proof = match want.get("proof") {
                Json::Null => Vec::new(),
                list => names(list),
            };
            assert_eq!(proof, want_proof, "{name}: its proof");
            let mut carried: Vec<String> = log
                .carried_removals()
                .iter()
                .filter_map(|id| self.world.names.get(id).cloned())
                .collect();
            carried.sort();
            assert_eq!(
                carried,
                names(want.get("carried removals")),
                "{name}: carried removals"
            );
            let line = self.state_line(m);
            let admitted = line.rsplit(' ').next().expect("the admitted");
            assert_eq!(
                admitted,
                names(want.get("admitted")).join(","),
                "{name}: admitted"
            );
        }
    }
}

/// Replays a record's events and compares every line.
fn replay(name: &str) -> (Replay, Json) {
    let record = json::vector(name);
    let want: Vec<String> = record
        .get("log")
        .list()
        .iter()
        .map(|l| l.text().to_string())
        .collect();
    let mut replay = Replay::new(&record);
    for event in record.get("events").list() {
        replay.event(event.text());
    }
    let at = replay
        .log
        .iter()
        .zip(&want)
        .position(|(a, b)| a != b)
        .unwrap_or(replay.log.len().min(want.len()));
    assert!(
        replay.log == want,
        "{name}: line {} differs.\n  the record: {:?}\n  the nodes:  {:?}\n  before it:  {:?}",
        at + 1,
        want.get(at),
        replay.log.get(at),
        &replay.log[at.saturating_sub(4)..at]
    );
    (replay, record)
}

#[test]
fn node_catch_up_line_for_line() {
    let (replay, record) = replay("node/node-catch-up");
    assert_eq!(replay.log.len(), 114, "the record's 114 lines");
    replay.check_end(&record);
    assert!(replay.flight.is_empty(), "no frame is left in flight");
}

/// The reference's record of a fork (control §4.1, §4.2, draft 58): two hubs on two
/// branches; a member that catches up on one and walks back on the other; each end of
/// each walk freezes on the other branch's half; the proof goes to every session, its
/// sender's too, and to each new session while frozen; a machine whose head is the
/// proof's parent keeps both halves and stays there; a frozen machine walks for a head it
/// lacks and keeps what it fetches. `hb` runs as a member here too: no minute passes in
/// the record, and nothing in it turns on `hb` being a hub of the list.
#[test]
fn node_fork_line_for_line() {
    let (replay, record) = replay("node/node-fork");
    assert_eq!(replay.log.len(), 133, "the record's 133 lines");
    replay.check_end(&record);
    assert!(replay.flight.is_empty(), "no frame is left in flight");
    for host in &replay.hosts {
        assert_eq!(host.node.counts().freezes, 1, "each machine froze once");
    }
}
