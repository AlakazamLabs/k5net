//! The reference's record of a submission crossing a member, its hub and the signer,
//! and its result coming back, replayed line for line on real nodes:
//! `vectors/control/ref/node/node-submission.json`.
//!
//! All six machines are [`Node`](k5node::Node)s: the members `alpha`, `bravo` and
//! `charlie`, the hubs `hub` and `h2`, and `S` in the signer's role. The body `b1` and
//! charlie's stray result are THE REFERENCE'S BYTES, from the record's `frames`.
//!
//! **The record starts from sessions that predate it and a signer that has been
//! running** (caught up, a `HEAD` from a hub this second). Real nodes get there only
//! through frames the record does not show, so the replay runs A PREAMBLE THAT IS NOT
//! IN THE RECORD: the signer starts with 990 saved and each hub with `est` 1000; the
//! record's five sessions come up and everything in flight is delivered until nothing
//! is left (the signer's catch-up and `TIME` round, its heartbeat 1000, every
//! session's `HEAD`s and hand-overs). Then the record's lines are compared. Its
//! `SESSION` lines name those sessions; they are written and start nothing.
//!
//! The record's inputs: `ISSUE alpha b1` (the operator's publish of a `SUBMIT` on
//! alpha's node), `STRAY charlie b1` (the record's script: the stray frame sent as from
//! charlie) and `RUN`. Every other line is written here FROM WHAT THE NODES DID.
//!
//! **What the replay fixes that the control spec does not:** the frames one machine
//! sends in one step are put in flight in ascending order of the receiver's name (the
//! record's order), and of one machine's frames to one receiver in the node's order.
//!
//! **What is compared.** Every line, but for a parenthesis at a line's end, which is
//! the reference's commentary.

#[path = "../../k5-roster/tests/judge/mod.rs"]
mod judge;
mod sim;

use std::collections::{BTreeMap, VecDeque};

use judge::json::{self, Json};
use k5control::entry::SignedEntry;
use k5control::frames::Frame;
use k5node::files;
use k5node::{FileId, Input, PeerId, Role};
use k5signer::Records;
use sim::setup::{disk, member, started, world};
use sim::{Host, P};

const ENTRY: u8 = 0x12;
const SUBMIT: u8 = 0x17;
const SUBMIT_RESULT: u8 = 0x18;
const NAMES: [&str; 6] = ["S", "alpha", "bravo", "charlie", "h2", "hub"];
/// The record's sessions.
const SESSIONS: [(&str, &str); 5] = [
    ("alpha", "hub"),
    ("charlie", "hub"),
    ("hub", "S"),
    ("h2", "S"),
    ("bravo", "h2"),
];

fn bare(line: &str) -> &str {
    line.split(" (").next().unwrap_or(line).trim_end()
}

type Flight = (usize, &'static str, &'static str, u8, Vec<u8>);

struct Net {
    hosts: BTreeMap<&'static str, Host>,
    ids: BTreeMap<&'static str, PeerId>,
    flights: VecDeque<Flight>,
    fid: usize,
    log: Vec<String>,
    b1: [u8; 32],
    /// The preamble: nothing is written.
    quiet: bool,
}

impl Net {
    fn named(&self, id: &PeerId) -> &'static str {
        self.ids
            .iter()
            .find(|(_, i)| *i == id)
            .map(|(n, _)| *n)
            .expect("a machine of the record")
    }

    /// The session number of a pair, the same at both ends.
    fn session(a: &str, b: &str) -> u32 {
        let at = SESSIONS
            .iter()
            .position(|(x, y)| (*x == a && *y == b) || (*x == b && *y == a))
            .unwrap_or_else(|| panic!("no session {a}-{b}"));
        at as u32 + 1
    }

    fn entry_name(&self, bytes: &[u8]) -> &'static str {
        let id = SignedEntry::decode(bytes)
            .expect("an entry")
            .body
            .entry_id(&P);
        assert_eq!(id, self.b1, "an entry the record has no name for");
        "b1"
    }

    fn words(&self, ctype: u8, body: &[u8]) -> String {
        match (ctype, Frame::decode(ctype, body)) {
            (SUBMIT, Ok(Frame::Submit(bytes))) => format!("SUBMIT {}", self.entry_name(&bytes)),
            (ENTRY, Ok(Frame::Entry(bytes))) => format!("ENTRY {}", self.entry_name(&bytes)),
            (SUBMIT_RESULT, Ok(Frame::SubmitResult { entry_id, .. })) => {
                assert_eq!(entry_id, self.b1);
                "SUBMIT_RESULT b1".to_string()
            }
            (other, _) => format!("frame {other:#04x}"),
        }
    }

    fn fly(&mut self, from: &'static str, to: &'static str, ctype: u8, body: Vec<u8>) {
        self.fid += 1;
        if !self.quiet {
            let words = self.words(ctype, &body);
            self.log
                .push(format!("> SEND f{} {from} {to} {words}", self.fid));
        }
        self.flights.push_back((self.fid, from, to, ctype, body));
    }

    /// What `from` sent since it was last looked at, in ascending order of the
    /// receiver's name, put in flight.
    fn step(&mut self, from: &'static str) {
        let sent = std::mem::take(&mut self.hosts.get_mut(from).expect("a machine").sent);
        let mut frames: Vec<(&'static str, u8, Vec<u8>)> = sent
            .into_iter()
            .map(|(to, ctype, body)| (self.named(&to), ctype, body))
            .collect();
        frames.sort_by_key(|(to, _, _)| *to);
        for (to, ctype, body) in frames {
            self.fly(from, to, ctype, body);
        }
    }

    fn run(&mut self) {
        while let Some((fid, from, to, ctype, body)) = self.flights.pop_front() {
            let words = (!self.quiet).then(|| self.words(ctype, &body));
            let (from_id, session) = (self.ids[from], Self::session(from, to));
            let host = self.hosts.get_mut(to).expect("a machine");
            let before = host.node.counts();
            host.frame(from_id, session, ctype, &body);
            let after = host.node.counts();
            if let Some(words) = words {
                self.log.push(format!("DELIVER f{fid}"));
                match ctype {
                    ENTRY if after.entries_applied > before.entries_applied => {
                        self.log.push(format!("> ACCEPT {to} b1"));
                    }
                    ENTRY => self.log.push(format!("> DROP {to} {words}")),
                    SUBMIT if to == "S" => {
                        assert!(after.submissions_cosigned > before.submissions_cosigned);
                        self.log.push("> COSIGN S b1".to_string());
                    }
                    SUBMIT_RESULT if after.results_dropped > before.results_dropped => {
                        self.log.push(format!("> DROP {to} {words} from {from}"));
                    }
                    SUBMIT_RESULT if to == "alpha" => {
                        let Ok(Frame::SubmitResult { code, .. }) = Frame::decode(ctype, &body)
                        else {
                            panic!("a result");
                        };
                        assert_eq!(code, 0);
                        assert!(after.results_passed > before.results_passed);
                        self.log.push(format!("> GOT alpha {words}: accepted"));
                    }
                    _ => {}
                }
            }
            self.step(to);
        }
    }
}

fn status(host: &mut Host) -> String {
    let before = host.answers.len();
    host.give(Input::Command {
        id: 7,
        cmd: k5node::Command::Status,
    });
    match &host.answers[before].1 {
        k5node::Answer::Done(text) => text.clone(),
        other => panic!("no status: {other:?}"),
    }
}

#[test]
fn node_submission_line_for_line() {
    let record = json::vector("node/node-submission");
    let frames = record.get("frames");
    let key = |start: &str| -> Vec<u8> {
        let Json::Object(pairs) = frames else {
            panic!("frames");
        };
        let found: Vec<&Json> = pairs
            .iter()
            .filter(|(k, _)| k.starts_with(start))
            .map(|(_, v)| v)
            .collect();
        assert_eq!(found.len(), 1, "one frame named {start}");
        json::unhex(found[0].text())
    };
    let (submit, stray) = (key("SUBMIT b1"), key("the stray SUBMIT_RESULT"));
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
    for name in ["alpha", "bravo", "charlie"] {
        ids.insert(name, member(&kc, name));
    }
    let mut s = disk(&kc, None);
    s.insert(
        FileId::SignerRecord,
        files::signer_record(&P, &Records::default()),
    );
    s.insert(FileId::SignerTime, files::signer_time(&P, 990));
    let mut hosts = BTreeMap::new();
    for name in NAMES {
        let (role, d) = match name {
            "S" => (Role::Signer, s.clone()),
            "hub" | "h2" => (Role::Hub, disk(&kc, Some((1000, 1000)))),
            _ => (Role::Member, disk(&kc, Some((1000, 1000)))),
        };
        let host = started(role, ids[name], d);
        assert!(host.ready.is_some(), "{name}: {:?}", host.alarms);
        hosts.insert(name, host);
    }
    let b1 = SignedEntry::decode(&submit)
        .expect("the reference's body decodes")
        .body
        .entry_id(&P);
    let mut net = Net {
        hosts,
        ids,
        flights: VecDeque::new(),
        fid: 0,
        log: Vec::new(),
        b1,
        quiet: true,
    };
    // The preamble (see the header): the sessions, and everything they start.
    for (a, b) in SESSIONS {
        let (a_id, b_id, session) = (net.ids[a], net.ids[b], Net::session(a, b));
        net.hosts.get_mut(a).expect("a").session_up(b_id, session);
        net.hosts.get_mut(b).expect("b").session_up(a_id, session);
        net.step(a);
        net.step(b);
    }
    net.run();
    let signer = net.hosts["S"].node.signer().expect("a signer");
    assert!(signer.caught_up(), "the preamble: caught up");
    assert_eq!(signer.time(), 1000, "the preamble: its time");
    net.quiet = false;
    net.fid = 0;
    let want: Vec<String> = record
        .get("log")
        .list()
        .iter()
        .map(|l| l.text().to_string())
        .collect();
    for line in &want {
        let words: Vec<&str> = line.split(' ').collect();
        match words[0] {
            "SESSION" => net.log.push(line.clone()),
            "ISSUE" => {
                net.log.push(bare(line).to_string());
                assert_eq!((words[1], words[2]), ("alpha", "b1"));
                let frame = Frame::Submit(submit.clone()).encode().1;
                let alpha = net.hosts.get_mut("alpha").expect("alpha");
                let before = alpha.answers.len();
                alpha.give(Input::Command {
                    id: 1,
                    cmd: k5node::Command::Publish {
                        ctype: SUBMIT,
                        body: &frame,
                    },
                });
                assert!(
                    matches!(&alpha.answers[before].1, k5node::Answer::Done(_)),
                    "{:?}",
                    alpha.answers[before].1
                );
                net.step("alpha");
            }
            "STRAY" => {
                net.log.push(bare(line).to_string());
                assert_eq!((words[1], words[2]), ("charlie", "b1"));
                net.fly("charlie", "hub", SUBMIT_RESULT, stray.clone());
            }
            "RUN" => {
                net.log.push(line.clone());
                net.run();
            }
            _ => {}
        }
    }
    let ours: Vec<&str> = net.log.iter().map(|l| bare(l)).collect();
    let theirs: Vec<&str> = want.iter().map(|l| bare(l)).collect();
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
    // At the end: every machine's head is b1; the signer co-signed once; the hub
    // counted one result from a peer it sends no requests to; alpha was shown it.
    for name in NAMES {
        assert_eq!(
            net.hosts[name]
                .node
                .machine()
                .expect("running")
                .log()
                .head(),
            b1,
            "{name}: its head"
        );
    }
    assert_eq!(net.hosts["S"].node.counts().submissions_cosigned, 1);
    assert_eq!(net.hosts["hub"].node.counts().results_dropped, 1);
    let shown = status(net.hosts.get_mut("alpha").expect("alpha"));
    assert!(shown.contains("SUBMIT_RESULT code 0"), "{shown}");
}
