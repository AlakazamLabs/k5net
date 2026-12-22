//! Slice 5g: the signer cases (`vectors/control/tier2/t2-ks-*`) through the NODE. Each
//! case's events become inputs to a [`Node`](k5node::Node) in the signer's role, and
//! the lines are written from what the node did (its counts and its state) and
//! compared with the case's own trace, line for line; then the end state.
//!
//! k5-signer's own driver gives the same cases to `Signer` directly. This one shows
//! the node carries them: sessions, frames, the disk, the key's calls, the clock.
//!
//! **How an event becomes input**:
//! - `START` (the first): the node starts from a disk with the case's chain, its time,
//!   and its record or none (`lost`). A later `START`: the process dies and starts from
//!   what is on the disk (`lost`: without its record).
//! - `HEADFROM h`: the session with that hub comes up the first time; then the hub's
//!   `HEAD`, and, once after each start, its whole answer to the node's `GET_HELD` (a
//!   held re-root it holds is given first). A `true` hub then gives the true chain as
//!   `ENTRY` frames; a `fail` hub names a new head each time and gives nothing.
//! - `SUBMIT x net`: a `SUBMIT` frame on a hub's session. `SUBMIT x console`: the
//!   console's two calls (the first answer, then the id it showed).
//! - `VETO t`: a veto frame from a hub. `TICKS n`: n seconds on the node's clock.
//! - `> HOLD x` is written when the node's machine comes to hold a re-root a hub gave;
//!   for one it holds because it has just co-signed it, the case's line is `> COSIGN`.
//!
//! **Translated, because the event is a step of the model and no input of a node:**
//! - `EVAL` (cases 06, 07, 12, 14): the model evaluates the `TIME` reports "now". The
//!   node evaluates when every hub of the list has answered the round, or 10 seconds
//!   after the round's first ask, and with too few it asks again 60 seconds later. So
//!   `EVAL` is "the clock runs to the node's next evaluation" (none if the node has
//!   evaluated since the last `EVAL`); a hub that has reported reports again whenever
//!   the node asks it again; a `> TIMESET` the node made at a round's last report is
//!   written at the case's `EVAL` line; and the end state's time is the case's plus
//!   the seconds the driver ran after the last time the node's time was set.
//! - `PREPARE x` (case 10: the id saved, no signature): a `SUBMIT` with the key
//!   absent, answered 8, with no line of the case; then the case's restart.
//! - `ABSENCE n` (case 16): `Node::set_longest_absence`, after each start.
//!
//! - `SUBMIT x force` (case 15, CN123): the console's two calls with `hub_guard: true`,
//!   the operator's second yes for a hub's binding inside the guard (interface v2.14).
//!   `SUBMIT x console` gives `hub_guard: false`.
//!
//! Every case is run; a test fails if a case is neither run nor listed as not run.

#[path = "../../k5-roster/tests/judge/mod.rs"]
mod judge;
#[path = "../../k5-signer/tests/ksworld/mod.rs"]
mod ksworld;
mod sim;

use std::collections::{BTreeMap, BTreeSet};

use judge::json::{self, Json};
use k5control::frames::Frame;
use k5control::objects::{Heartbeat, Veto};
use k5node::files;
use k5node::{Counts, FileId, Input, Role};
use k5roster::reroot::Machine;
use k5signer::Records;
use ksworld::{Ks, lines, token, vetoer};
use sim::setup::started;
use sim::{Host, P};

const HEAD: u8 = 0x10;
const ENTRY: u8 = 0x12;
const SUBMIT: u8 = 0x17;
const SUBMIT_RESULT: u8 = 0x18;
const OBJECTION: u8 = 0x1A;
const TIME: u8 = 0x1F;
const GET_HELD: u8 = 0x25;
const HELD_END: u8 = 0x2B;

/// The cases this driver does not run, each with its reason.
const NOT_RUN: [(&str, &str); 0] = [];

struct Run {
    ks: Ks,
    host: Host,
    /// The hubs with a session, and the session's number.
    up: BTreeMap<String, u32>,
    /// The hubs whose `GET_HELD` answer was given since the last start.
    answered: BTreeSet<String>,
    /// The hubs that report, and how many `TIME` asks each has answered.
    reports: BTreeMap<String, usize>,
    was: Counts,
    held: Vec<[u8; 32]>,
    ignored: usize,
    out: Vec<String>,
    /// `> TIMESET` lines the node made, kept for the case's `EVAL` line.
    time_lines: Vec<String>,
    evals_seen: u64,
    /// Seconds the driver ran for `EVAL`s since the node's time was last set.
    ran: u64,
    /// The node's clock, in seconds since the case began, at each `EVAL`.
    eval_at: Vec<u64>,
    clock: u64,
    fails: u8,
    /// The body of the submission in hand, for its lines.
    name: String,
    /// Each refused submission: the body and its code.
    refused: Vec<(String, u8)>,
}

impl Run {
    fn signer_id(ks: &Ks) -> [u8; 16] {
        let machine = Machine::start(&P, ks.chain.clone(), None).expect("a machine");
        machine
            .log()
            .state()
            .members
            .iter()
            .find(|m| m.role == 5)
            .expect("the roster has a signer's machine")
            .peer_id
    }

    fn new(ks: Ks, lost: bool) -> Run {
        let machine = Machine::start(&P, ks.chain.clone(), None).expect("a machine");
        let mut disk = BTreeMap::new();
        disk.insert(FileId::State, files::state(&P, &machine.saved()));
        if !lost {
            disk.insert(
                FileId::SignerRecord,
                files::signer_record(&P, &Records::default()),
            );
        }
        disk.insert(FileId::SignerTime, files::signer_time(&P, ks.time));
        let host = started(Role::Signer, Run::signer_id(&ks), disk);
        assert!(host.ready.is_some(), "{:?}", host.alarms);
        let mut run = Run {
            was: host.node.counts(),
            ks,
            host,
            up: BTreeMap::new(),
            answered: BTreeSet::new(),
            reports: BTreeMap::new(),
            held: Vec::new(),
            ignored: 0,
            out: Vec::new(),
            time_lines: Vec::new(),
            evals_seen: 0,
            ran: 0,
            eval_at: Vec::new(),
            clock: 0,
            fails: 0,
            name: String::new(),
            refused: Vec::new(),
        };
        run.setting();
        run
    }

    fn setting(&mut self) {
        if let Some(seconds) = self.ks.absence {
            self.host.node.set_longest_absence(seconds);
        }
    }

    /// The process dies and starts again from its disk; `lost`: without its record.
    fn restart(&mut self, lost: bool) {
        if lost {
            self.host.files.remove(&FileId::SignerRecord);
        }
        self.host.crash();
        self.setting();
        self.up.clear();
        self.answered.clear();
        self.was = self.host.node.counts();
        self.held = self.signer().machine().held();
        self.ignored = 0;
    }

    fn signer(&self) -> &k5signer::Signer {
        self.host.node.signer().expect("a signer runs on it")
    }

    /// The session with a hub, brought up the first time it is needed.
    fn session(&mut self, hub: &str) -> ([u8; 16], u32) {
        let id = self.ks.hub(hub).1;
        if !self.up.contains_key(hub) {
            let session = 10 + self.up.len() as u32;
            self.up.insert(hub.to_string(), session);
            self.host.session_up(id, session);
        }
        (id, self.up[hub])
    }

    /// Any hub with a session: the first of the case's hubs, brought up if none is.
    fn a_hub(&mut self) -> ([u8; 16], u32) {
        let name = match self.up.keys().next() {
            Some(name) => name.clone(),
            None => self.ks.hubs[0].0.clone(),
        };
        self.session(&name)
    }

    fn frame(&mut self, hub: &str, ctype: u8, body: &[u8]) {
        let (id, session) = self.session(hub);
        self.host.frame(id, session, ctype, body);
        self.wrote();
    }

    /// The lines for what the node's counts and state say it did since the last call.
    fn wrote(&mut self) {
        let now = self.host.node.counts();
        let was = std::mem::replace(&mut self.was, now);
        let held = self.signer().machine().held();
        for id in &held {
            // `> HOLD` is for a held re-root a hub gave. One the signer has just
            // co-signed is held too, and the case writes `> COSIGN` for it alone.
            if !self.held.contains(id) && self.ks.name(id) != self.name {
                self.out.push(format!("> HOLD {}", self.ks.name(id)));
            }
        }
        self.held = held;
        if now.entries_applied > was.entries_applied {
            assert_eq!(
                now.entries_applied,
                was.entries_applied + 1,
                "one at a time"
            );
            let head = self.signer().machine().log().head();
            self.out.push(format!("> APPLY {}", self.ks.name(&head)));
        }
        let ignored = self.signer().ignored();
        if ignored.len() > self.ignored {
            for hub in &ignored[self.ignored..] {
                let name = &self
                    .ks
                    .hubs
                    .iter()
                    .find(|(_, id, _)| id == hub)
                    .expect("a hub")
                    .0;
                self.out.push(format!("> IGNORE {name}"));
            }
        }
        self.ignored = ignored.len();
        if now.signer_caught_up > was.signer_caught_up {
            self.out.push("> CAUGHTUP".to_string());
        }
        if now.submissions_cosigned > was.submissions_cosigned {
            self.out.push(format!("> COSIGN {}", self.name));
        }
        if now.submissions_again > was.submissions_again {
            self.out.push(format!("> AGAIN {}", self.name));
        }
        if now.submissions_refused > was.submissions_refused {
            self.out.push(format!("> REFUSE {}", self.name));
        }
        if now.time_sets > was.time_sets {
            self.ran = 0;
            self.time_lines
                .push(format!("> TIMESET {}", self.signer().time()));
        }
        for _ in was.heartbeats_signed..now.heartbeats_signed {
            self.out.push("> HEARTBEAT".to_string());
        }
    }

    /// Every hub that reports answers each `TIME` ask the node has sent it and it has
    /// not answered yet.
    fn give_reports(&mut self) {
        let names: Vec<String> = self.reports.keys().cloned().collect();
        for name in names {
            let (id, session) = self.session(&name);
            let asks = self
                .host
                .sent
                .iter()
                .filter(|(to, ctype, body)| {
                    *to == id
                        && *ctype == TIME
                        && matches!(Frame::decode(TIME, body), Ok(Frame::TimeAsk))
                })
                .count();
            while self.reports[&name] < asks {
                *self.reports.get_mut(&name).expect("it reports") += 1;
                let (who, issued, est) = self.ks.reports[&name].clone();
                let seed = match who.as_str() {
                    "s1" => 0x24,
                    "s0" => 0x25,
                    other => panic!("no key {other}"),
                };
                let mut beat = Heartbeat {
                    network_id: self.ks.network,
                    signer_gen: 1,
                    issued,
                    epoch: self.ks.p0_epoch,
                    head: self.ks.p0,
                    sig: Box::new([0; 3373]),
                };
                beat.sig =
                    judge::hybrid_sign(&judge::hybrid(seed), b"k5r heartbeat", &beat.signed_part());
                let frame = Frame::TimeReport {
                    heartbeat: beat.encode(),
                    est,
                }
                .encode()
                .1;
                self.host.frame(id, session, TIME, &frame);
                self.wrote();
            }
        }
    }

    fn tick(&mut self) {
        self.clock += 1;
        self.host.tick(1);
        self.wrote();
        self.give_reports();
    }

    fn event(&mut self, event: &str) {
        let words: Vec<&str> = event.split(' ').collect();
        match words[0] {
            "TICKS" => {
                let n: u64 = words[1].parse().expect("a count");
                let before = self.out.len();
                for _ in 0..n {
                    self.tick();
                }
                let made: Vec<String> = self.out.drain(before..).collect();
                let beats = made.iter().filter(|l| *l == "> HEARTBEAT").count();
                self.out.push(format!(
                    "# {n} TICK lines (one a second); in them {beats} > HEARTBEAT line(s), and these others:"
                ));
                let others: Vec<String> = made.into_iter().filter(|l| l != "> HEARTBEAT").collect();
                if others.is_empty() {
                    self.out.push("# (none)".to_string());
                }
                self.out.extend(others);
            }
            "HEADFROM" => {
                self.out.push(event.to_string());
                let (name, _, does) = self.ks.hub(words[1]).clone();
                let (id, _) = self.session(&name);
                let log = self.signer().machine().log();
                let (own, own_epoch) = (log.head(), log.head_epoch());
                let (head, epoch) = match does.as_str() {
                    "behind" => (own, own_epoch),
                    "true" => match self.ks.truth.last() {
                        Some(last) => (self.ks.bodies[last].id, self.ks.states[last].1),
                        None => (self.ks.p0, self.ks.p0_epoch),
                    },
                    "fail" => {
                        self.fails += 1;
                        ([0xEF + self.fails; 32], own_epoch + 1)
                    }
                    other => panic!("no hub kind {other}"),
                };
                // Its whole answer to the node's `GET_HELD`, once after each start.
                if self.answered.insert(name.clone()) {
                    let nonce = self
                        .host
                        .sent
                        .iter()
                        .rev()
                        .find(|(to, ctype, _)| *to == id && *ctype == GET_HELD)
                        .map(|(_, _, body)| match Frame::decode(GET_HELD, body) {
                            Ok(Frame::GetHeld { nonce }) => nonce,
                            _ => panic!("not a GET_HELD"),
                        })
                        .expect("the node asked this hub what it holds");
                    let held: Vec<String> =
                        self.ks.hub_held.get(&name).cloned().unwrap_or_default();
                    for n in &held {
                        let bytes = self.ks.bodies[n].cosigned.clone();
                        self.frame(&name, ENTRY, &bytes);
                    }
                    let frame = Frame::Head {
                        epoch,
                        head,
                        reroot: self.ks.network,
                        est: 0,
                        top: 0,
                        frozen: false,
                    }
                    .encode()
                    .1;
                    self.frame(&name, HEAD, &frame);
                    let end = Frame::HeldEnd {
                        nonce,
                        base: self.ks.network,
                        vetoes: Vec::new(),
                        objected: Vec::new(),
                        held: held.iter().map(|n| self.ks.bodies[n].id).collect(),
                    }
                    .encode()
                    .1;
                    self.frame(&name, HELD_END, &end);
                } else {
                    let frame = Frame::Head {
                        epoch,
                        head,
                        reroot: self.ks.network,
                        est: 0,
                        top: 0,
                        frozen: false,
                    }
                    .encode()
                    .1;
                    self.frame(&name, HEAD, &frame);
                }
                if does == "true" {
                    for n in self.ks.truth.clone() {
                        let bytes = self.ks.bodies[&n].cosigned.clone();
                        self.frame(&name, ENTRY, &bytes);
                    }
                }
            }
            "SUBMIT" | "PREPARE" => {
                self.out.push(event.to_string());
                self.name = words[1].to_string();
                let body = self.ks.bodies[words[1]].submitted.clone();
                let id = self.ks.bodies[words[1]].id;
                let results = self.results().len();
                if words[0] == "PREPARE" {
                    // The id saved and no signature: a submission with the key absent.
                    let lines = self.out.len();
                    let seed = self.host.signer_seed.take();
                    let (hub, session) = self.a_hub();
                    let frame = Frame::Submit(body).encode().1;
                    self.host.frame(hub, session, SUBMIT, &frame);
                    self.host.signer_seed = seed;
                    self.wrote();
                    assert_eq!(self.results()[results..], [(id, 8)], "answered 8");
                    // No line of the case: the refusal is the translation's.
                    self.out.truncate(lines);
                    return;
                }
                match words[2] {
                    "net" => {
                        let (hub, session) = self.a_hub();
                        let frame = Frame::Submit(body).encode().1;
                        self.host.frame(hub, session, SUBMIT, &frame);
                        self.wrote();
                        if let Some((_, code)) = self.results()[results..].first()
                            && *code != 0
                        {
                            self.refused.push((words[1].to_string(), *code));
                        }
                    }
                    // `console`: the operator confirms the body. `force`: and gives the
                    // second, separate yes for a hub's binding inside the guard
                    // (`hub_guard`, interface v2.14; control §3.4).
                    "console" | "force" => {
                        let before = self.host.answers.len();
                        self.host.give(Input::Command {
                            id: 1,
                            cmd: k5node::Command::Submit {
                                body: &body,
                                confirm: None,
                                hub_guard: false,
                            },
                        });
                        assert!(
                            matches!(&self.host.answers[before].1, k5node::Answer::Done(_)),
                            "the console's first answer"
                        );
                        self.host.give(Input::Command {
                            id: 2,
                            cmd: k5node::Command::Submit {
                                body: &body,
                                confirm: Some(id),
                                hub_guard: words[2] == "force",
                            },
                        });
                        self.wrote();
                    }
                    other => panic!("no way to submit `{other}` through the node"),
                }
            }
            "VETO" => {
                self.out.push(event.to_string());
                let by = vetoer(words[1]);
                let mut veto = Veto {
                    network_id: self.ks.network,
                    base: self.signer().machine().log().last_reroot(),
                    vetoed: token(words[1]).record(),
                    by: by.record(),
                    sig: [0; 64],
                };
                veto.sig = by.sign(b"k5r object", &veto.signed_part());
                let frame = Frame::Veto(veto.encode()).encode().1;
                let name = self.up.keys().next().expect("a hub").clone();
                self.frame(&name, OBJECTION, &frame);
            }
            "REPORT" => {
                self.out.push(event.to_string());
                self.reports.entry(words[1].to_string()).or_insert(0);
                self.session(words[1]);
                self.give_reports();
            }
            "EVAL" => {
                self.out.push(event.to_string());
                let mut ran = 0;
                while self.host.node.counts().time_evals == self.evals_seen {
                    assert!(ran < 200, "the node never evaluated");
                    self.tick();
                    ran += 1;
                    if self.time_lines.is_empty() {
                        self.ran += 1;
                    }
                }
                self.evals_seen = self.host.node.counts().time_evals;
                self.eval_at.push(self.clock);
                let lines = std::mem::take(&mut self.time_lines);
                self.out.extend(lines);
            }
            other => panic!("no event {other}"),
        }
    }

    /// The `SUBMIT_RESULT`s the node has sent, as (entry_id, code).
    fn results(&self) -> Vec<([u8; 32], u8)> {
        self.host
            .sent
            .iter()
            .filter(|(_, ctype, _)| *ctype == SUBMIT_RESULT)
            .map(|(_, _, body)| match Frame::decode(SUBMIT_RESULT, body) {
                Ok(Frame::SubmitResult { entry_id, code }) => (entry_id, code),
                _ => panic!("not a result"),
            })
            .collect()
    }
}

/// A case through the node: its lines compared, then its end state.
fn run(id: &str) -> Run {
    let case = json::case(&format!("tier2/{id}"));
    let ks = Ks::new(&lines(case.get("definitions")));
    let events = lines(case.get("events"));
    let mut run: Option<Run> = None;
    let mut ks = Some(ks);
    for event in &events {
        if let Some(what) = event.strip_prefix("START ") {
            let lost = what == "lost";
            match run.as_mut() {
                None => run = Some(Run::new(ks.take().expect("the world"), lost)),
                Some(run) => run.restart(lost),
            }
            run.as_mut().expect("started").out.push(event.clone());
        } else {
            run.as_mut().expect("it has started").event(event);
        }
    }
    let run = run.expect("the case starts");
    let want = lines(case.get("trace"));
    let at = run
        .out
        .iter()
        .zip(&want)
        .position(|(a, b)| a != b)
        .unwrap_or(run.out.len().min(want.len()));
    assert!(
        run.out == want,
        "{id}: line {} differs.\n  the case: {:?}\n  the node: {:?}\n\nTHE NODE'S WHOLE LOG:\n{}\n",
        at + 1,
        want.get(at),
        run.out.get(at),
        run.out.join("\n")
    );
    let end = case.get("at the end");
    let signer = run.signer();
    assert_eq!(
        run.ks.name(&signer.machine().log().head()),
        end.get("head").text(),
        "{id}: its head"
    );
    assert_eq!(
        signer.time(),
        end.get("signer time").number() + run.ran,
        "{id}: its time (the case's, and the {} s the driver ran for EVAL)",
        run.ran
    );
    let caught = match end.get("caught up") {
        Json::Bool(b) => *b,
        _ => panic!("{id}: caught up is not a truth value"),
    };
    assert_eq!(signer.caught_up(), caught, "{id}: caught up");
    let held: Vec<String> = signer
        .machine()
        .held()
        .iter()
        .map(|h| run.ks.name(h).to_string())
        .collect();
    let want_held: Vec<String> = lines(end.get("holds (held re-roots)"));
    assert_eq!(held, want_held, "{id}: held re-roots");
    assert_eq!(
        signer.ignored().len(),
        end.get("hubs ignored").list().len(),
        "{id}: hubs ignored"
    );
    run
}

#[test]
fn the_signer_cases_as_they_are_through_the_node() {
    for id in [
        "t2-ks-01", "t2-ks-02", "t2-ks-03", "t2-ks-04", "t2-ks-05", "t2-ks-08", "t2-ks-09",
        "t2-ks-11", "t2-ks-13", "t2-ks-17", "t2-ks-18",
    ] {
        run(id);
    }
}

#[test]
fn the_case_with_the_signers_longest_absence_through_the_node() {
    run("t2-ks-16");
}

#[test]
fn case_15_a_hubs_binding_inside_the_guard_and_the_consoles_explicit_confirmation() {
    // CN123: refused from the network and at the bare console; co-signed at the
    // console with the explicit confirmation (`hub_guard`, interface v2.14).
    run("t2-ks-15");
}

#[test]
fn the_time_cases_through_the_node_with_eval_as_the_nodes_own_evaluation() {
    for id in ["t2-ks-06", "t2-ks-12", "t2-ks-14"] {
        run(id);
    }
}

#[test]
fn case_07_through_the_node_and_its_margin() {
    // The third evaluation moves the time to the candidate 1200 only if the node's
    // clock is still below it then. The driver ran the clock to get there, so that
    // margin is checked by itself: a change of the node's timing must fail here, not
    // quietly change what the case shows.
    let run = run("t2-ks-07");
    assert_eq!(run.eval_at.len(), 3, "three evaluations");
    let clock_then = run.ks.time + run.eval_at[2];
    assert!(
        clock_then < 1200,
        "the node's clock at the third evaluation ({clock_then}) is not below the candidate 1200"
    );
}

#[test]
fn the_case_of_a_saved_id_and_no_signature_through_the_node() {
    run("t2-ks-10");
}

#[test]
fn every_signer_case_is_run_here_or_listed_with_its_reason() {
    let ran = [
        "t2-ks-01", "t2-ks-02", "t2-ks-03", "t2-ks-04", "t2-ks-05", "t2-ks-06", "t2-ks-07",
        "t2-ks-08", "t2-ks-09", "t2-ks-10", "t2-ks-11", "t2-ks-12", "t2-ks-13", "t2-ks-14",
        "t2-ks-15", "t2-ks-16", "t2-ks-17", "t2-ks-18",
    ];
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/control/tier2");
    let mut found = 0;
    for entry in std::fs::read_dir(dir).expect("the cases' folder") {
        let name = entry.expect("an entry").file_name();
        let name = name.to_string_lossy();
        let Some(id) = name.strip_suffix(".json") else {
            continue;
        };
        if !id.starts_with("t2-ks-") {
            continue;
        }
        found += 1;
        let listed = NOT_RUN.iter().find(|(case, _)| *case == id);
        assert!(
            ran.contains(&id) != listed.is_some(),
            "{id} is neither run nor listed, or both"
        );
        if let Some((_, why)) = listed {
            assert!(!why.is_empty());
            // It cannot be run: its events have one the driver has no input for.
            let case = json::case(&format!("tier2/{id}"));
            assert!(
                lines(case.get("events"))
                    .iter()
                    .any(|e| e.ends_with(" force")),
                "{id} is listed as not runnable, and has no event that is"
            );
        }
    }
    assert_eq!(
        found,
        ran.len() + NOT_RUN.len(),
        "every case file is accounted for"
    );
}
