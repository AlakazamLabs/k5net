//! The reference's record of row CN154 (control draft 73: a hub's push, and the one
//! peer it spares), replayed line for line on real nodes:
//! `vectors/control/ref/node/node-hub-push.json`.
//!
//! `ha` is a [`Node`](k5node::Node) in the hub's role, `M` and `P` are members' nodes
//! and `S` is a node in the signer's role, each with the disk the record gives it. The
//! two heartbeats are THE REFERENCE'S BYTES, from the record's `heartbeats`: `h1000` is
//! on `M`'s disk, and `h1060` is what `SIGN S h1060` sends (the record's signer signs
//! it there; here the line is the record's script, and `S`'s node is in the replay for
//! what it does with a heartbeat a hub sends it).
//!
//! The record's inputs are its `SESSION`, `RUN` and `SIGN` lines. Every other line is
//! written here FROM WHAT THE NODES DID: the heartbeats they sent, and what each
//! node's counts say it did with one that arrived.
//!
//! **What the replay fixes that the control spec does not:** the heartbeats one machine
//! sends in one step are put in flight in ascending order of the receiver's name (the
//! record's order).
//!
//! **Heartbeats only.** The record shows no other frame, and the replay carries no
//! other: what the nodes send beside heartbeats (`HEAD`, the signer's asks) is dropped.
//! Every machine is at the same head, so nothing turns on them here.
//!
//! **What is compared.** Every line whole, but for a parenthesis at a line's end, which
//! is the reference's commentary. At the end: each machine's `top` and `est`, and
//! whether it was re-armed. What a machine "holds" is not read from it directly: `ha`
//! and `P` each hand theirs over in the record's last session, and those lines are
//! compared.

#[path = "../../k5-roster/tests/judge/mod.rs"]
mod judge;
mod sim;

use std::collections::{BTreeMap, VecDeque};

use judge::json::{self, Json};
use k5control::objects::Heartbeat;
use k5node::files::{self, Top};
use k5node::{FileId, PeerId, Role};
use k5signer::Records;
use sim::setup::{disk, member, started, world};
use sim::{Host, P};

const HEARTBEAT: u8 = 0x13;
const NAMES: [&str; 4] = ["M", "P", "S", "ha"];

/// A line without the parenthesis at its end.
fn bare(line: &str) -> &str {
    line.split(" (").next().unwrap_or(line).trim_end()
}

struct Net {
    hosts: BTreeMap<&'static str, Host>,
    ids: BTreeMap<&'static str, PeerId>,
    /// The session number each pair uses now, by the peer of `ha`.
    sessions: BTreeMap<&'static str, u32>,
    flights: VecDeque<(usize, &'static str, &'static str, Vec<u8>)>,
    fid: usize,
    log: Vec<String>,
    beats: BTreeMap<String, Vec<u8>>,
}

fn name(of: &str) -> &'static str {
    NAMES
        .into_iter()
        .find(|n| *n == of)
        .unwrap_or_else(|| panic!("no machine named {of}"))
}

impl Net {
    fn named(&self, id: &PeerId) -> &'static str {
        self.ids
            .iter()
            .find(|(_, i)| *i == id)
            .map(|(n, _)| *n)
            .expect("a machine of the record")
    }

    /// The heartbeats `from` has sent since it was last looked at, in ascending order
    /// of the receiver's name, put in flight; everything else it sent is dropped.
    fn step(&mut self, from: &'static str) -> usize {
        let sent = std::mem::take(&mut self.hosts.get_mut(from).expect("a machine").sent);
        let mut beats: Vec<(&'static str, Vec<u8>)> = sent
            .into_iter()
            .filter(|(_, ctype, _)| *ctype == HEARTBEAT)
            .map(|(to, _, body)| (self.named(&to), body))
            .collect();
        beats.sort_by_key(|(to, _)| *to);
        let n = beats.len();
        for (to, body) in beats {
            self.fly(from, to, body);
        }
        n
    }

    fn fly(&mut self, from: &'static str, to: &'static str, body: Vec<u8>) {
        self.fid += 1;
        let issued = Heartbeat::decode(&body).expect("a heartbeat").issued;
        self.log.push(format!(
            "> SEND f{} {from} {to} HEARTBEAT h{issued}",
            self.fid
        ));
        self.flights.push_back((self.fid, from, to, body));
    }

    /// The session number between `ha` and `other`, as each end names it.
    fn session(&self, at: &'static str, peer: &'static str) -> u32 {
        let other = if at == "ha" { peer } else { at };
        self.sessions[other]
    }

    fn run(&mut self) {
        while let Some((fid, from, to, body)) = self.flights.pop_front() {
            self.log.push(format!("DELIVER f{fid}"));
            let issued = Heartbeat::decode(&body).expect("a heartbeat").issued;
            let (from_id, session) = (self.ids[from], self.session(to, from));
            let host = self.hosts.get_mut(to).expect("a machine");
            let before = host.node.counts();
            host.frame(from_id, session, HEARTBEAT, &body);
            let after = host.node.counts();
            let line = if to == "S" {
                assert_eq!(after.heartbeats_accepted, before.heartbeats_accepted);
                assert_eq!(after.heartbeats_refused, before.heartbeats_refused);
                assert!(after.signer_dropped > before.signer_dropped);
                format!("> DROP S HEARTBEAT h{issued}")
            } else if after.rearms > before.rearms {
                format!("> REARM {to} h{issued}")
            } else if after.heartbeats_accepted > before.heartbeats_accepted {
                format!("> ACCEPT {to} h{issued}")
            } else {
                assert!(after.heartbeats_refused > before.heartbeats_refused);
                format!("> REFUSE {to} h{issued}")
            };
            let refused = line.starts_with("> REFUSE");
            self.log.push(line);
            let pushed = self.step(to);
            if to == "ha" && refused {
                assert_eq!(
                    pushed, 0,
                    "a heartbeat it holds already is pushed to nobody"
                );
                self.log.push(format!("> PUSH ha h{issued}: to nobody"));
            }
        }
    }

    fn event(&mut self, line: &str) {
        let words: Vec<&str> = line.split(' ').collect();
        self.log.push(bare(line).to_string());
        match words[0] {
            "SESSION" => {
                let (a, b) = (name(words[1]), name(words[2]));
                assert_eq!(a, "ha", "the record's sessions are the hub's");
                let (a_id, b_id) = (self.ids[a], self.ids[b]);
                // A session that starts again: the old one ends at both ends first.
                if let Some(old) = self.sessions.get(b).copied() {
                    self.hosts.get_mut(a).expect("ha").session_down(b_id, old);
                    self.hosts
                        .get_mut(b)
                        .expect("a machine")
                        .session_down(a_id, old);
                    self.step_drop(a);
                    self.step_drop(b);
                }
                let session = self.sessions.values().max().copied().unwrap_or(0) + 1;
                self.sessions.insert(b, session);
                self.hosts.get_mut(a).expect("ha").session_up(b_id, session);
                self.hosts
                    .get_mut(b)
                    .expect("a machine")
                    .session_up(a_id, session);
                self.step(a);
                self.step(b);
            }
            "RUN" => self.run(),
            "SIGN" => {
                assert_eq!(words[1], "S");
                let body = self.beats[words[2]].clone();
                self.fly("S", "ha", body);
            }
            other => panic!("no event {other}"),
        }
    }

    /// What `from` sent is dropped unseen (a session that predates the record).
    fn step_drop(&mut self, from: &'static str) {
        let sent = std::mem::take(&mut self.hosts.get_mut(from).expect("a machine").sent);
        assert!(
            sent.iter().all(|(_, ctype, _)| *ctype != HEARTBEAT),
            "{from} handed a heartbeat over where the record has none"
        );
    }
}

#[test]
fn node_hub_push_line_for_line() {
    let record = json::vector("node/node-hub-push");
    let kc = world(&["HUBS 1"]);
    let beats: BTreeMap<String, Vec<u8>> = ["h1000", "h1060"]
        .into_iter()
        .map(|n| {
            (
                n.to_string(),
                json::unhex(record.get("heartbeats").get(n).text()),
            )
        })
        .collect();
    let signer = kc
        .world
        .state
        .members
        .iter()
        .find(|m| m.role == 5)
        .expect("the roster has a signer's machine")
        .peer_id;
    let mut ids = BTreeMap::new();
    ids.insert("ha", kc.hubs["ha"]);
    ids.insert("M", member(&kc, "alpha"));
    ids.insert("P", member(&kc, "bravo"));
    ids.insert("S", signer);
    // ha is behind: top and est 900, no heartbeat. M restarted with h1000 saved (top
    // 1000). P: top 900. S: a signer that has run before.
    let timed = |top: u64, est: u64, heartbeat: Option<Vec<u8>>| {
        let mut d = disk(&kc, None);
        d.insert(FileId::Top, files::top(&P, &Top { top, heartbeat }));
        d.insert(FileId::Est, files::est(&P, est));
        d
    };
    let mut s = disk(&kc, None);
    s.insert(
        FileId::SignerRecord,
        files::signer_record(&P, &Records::default()),
    );
    s.insert(FileId::SignerTime, files::signer_time(&P, 1000));
    let mut hosts = BTreeMap::new();
    hosts.insert("ha", started(Role::Hub, ids["ha"], timed(900, 900, None)));
    hosts.insert(
        "M",
        started(
            Role::Member,
            ids["M"],
            timed(1000, 1000, Some(beats["h1000"].clone())),
        ),
    );
    hosts.insert("P", started(Role::Member, ids["P"], timed(900, 900, None)));
    hosts.insert("S", started(Role::Signer, ids["S"], s));
    for (who, host) in &hosts {
        assert!(host.ready.is_some(), "{who}: {:?}", host.alarms);
    }
    let mut net = Net {
        hosts,
        ids,
        sessions: BTreeMap::new(),
        flights: VecDeque::new(),
        fid: 0,
        log: Vec::new(),
        beats,
    };
    // "the sessions ha-P and ha-S predate the record, with nothing handed over at
    // their start".
    for (peer, session) in [("P", 1), ("S", 2)] {
        let (ha, id) = (net.ids["ha"], net.ids[peer]);
        net.sessions.insert(peer, session);
        net.hosts.get_mut("ha").expect("ha").session_up(id, session);
        net.hosts
            .get_mut(peer)
            .expect("a machine")
            .session_up(ha, session);
        net.step_drop("ha");
        net.step_drop(peer);
    }
    let want: Vec<String> = record
        .get("log")
        .list()
        .iter()
        .map(|l| l.text().to_string())
        .collect();
    for line in &want {
        match line.split(' ').next().unwrap_or("") {
            "SESSION" | "RUN" | "SIGN" => net.event(line),
            _ => {}
        }
    }
    // The record's first line is a note in a parenthesis, not a line of the log.
    let theirs: Vec<&str> = want
        .iter()
        .filter(|l| !l.starts_with('('))
        .map(|l| bare(l))
        .collect();
    let ours: Vec<&str> = net.log.iter().map(|l| bare(l)).collect();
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
    let end: &Json = record.get("at the end");
    for who in ["ha", "M", "P"] {
        let (host, e) = (&net.hosts[who], end.get(who));
        assert_eq!(
            host.node.time(),
            (Some(e.get("top").number()), Some(e.get("est").number())),
            "{who}: top and est"
        );
        let rearmed = match e.get("re-armed since its start") {
            Json::Bool(b) => *b,
            _ => panic!("{who}: re-armed is not a truth value"),
        };
        assert_eq!(host.node.counts().rearms > 0, rearmed, "{who}: re-armed");
    }
}
