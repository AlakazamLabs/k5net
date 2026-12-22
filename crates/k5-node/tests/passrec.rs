//! Two of the reference's records of a pass at its holder, replayed on real nodes with
//! the reference's own pass bytes.
//!
//! **`ref/node/node-pass-crash-loop` (CN175, control draft 109), whole.** H (bravo) is
//! started, runs 120 seconds, takes a pass from a file with a session up with T (alpha),
//! and is then stopped and started ten times, 30 seconds apart, a new session with T
//! after each start. The replay gives two real nodes the record's events (`RUN`, `FILE`,
//! `STOP …; START …`), writes what they did in the record's lines, and requires the two
//! logs to be equal line for line; then the record's table of the ten starts (the time
//! on H's disk after each start, what it holds, its state for T, what it presented on
//! the new session), and when H deletes the pass if it is left running.
//!
//! **`ref/node/node-pass-holder-side` (CN174), its sections (b) and (c):** the files a
//! holder refuses, each with the step the record's line names, and a pass whose
//! heartbeat is one second too old against one that is just young enough. **The other
//! sections of that record are not replayed here:** (a), (d), (e) and (f) give no bytes
//! for their pass, and their K5P and paths lines are a whole stack's, not a node's. This
//! crate's own tests of those rows are in `tests/holder.rs`.
//!
//! The lines the replay writes:
//! - `> TAKE FILE bravo <pass> (holder; dur <n>)` / `> REFUSE FILE bravo <pass>`: the
//!   node's answer to the import;
//! - `> SEND bravo PASS <pass> (on <sid>)`: a `PASS` frame H's node sent T, delivered at
//!   once; `> PASSED alpha <pass>` / `> REFUSE alpha <pass>`: what T's node did with it;
//! - `> RESTART bravo (off 0 s; it holds …)`: what H's node holds after a start;
//! - `> GONE bravo <pass>`: H's node holds it no longer.
//!
//! Read without their remark in brackets: `> GONE …` and `> REFUSE FILE …`. A line of
//! the record that is only a remark (it begins with a bracket) is not a line of the log.

#[path = "../../k5-roster/tests/judge/mod.rs"]
mod judge;
mod sim;

use std::collections::BTreeMap;

use judge::json::{self, Json};
use judge::noticecase::Kd;
use k5control::file::Message;
use k5control::objects::Pass;
use k5node::files::{self, Top};
use k5node::{Answer, FileId, Input, PeerId, Role};
use k5roster::reroot::Machine;
use sim::{Host, P};

const PASS: u8 = 0x16;

/// CV2's e1: alpha of role 1, bravo an ordinary member, as the records' world has them.
const E1: &str = "ROOT e1 0 - tokA,tokB,tokC alpha=admin,bravo=member,charlie=member,signer=signer,hub=hub - - 1 2 -";

/// The records' `top` at each machine (CN174's "its heartbeat issued at top, 1,000,000").
const TOP: u64 = 1_000_000;

/// The world, and a disk a node of it starts from: with `top`, a saved `top` and `est`
/// of that value (no heartbeat is accepted after the start, so no lease holds: "at each
/// both leases for the other are out").
fn world(top: Option<u64>) -> (Kd, BTreeMap<FileId, Vec<u8>>) {
    let kd = Kd::new(
        "node-pass-records",
        &[E1.to_string(), "MACHINE charlie e1".to_string()],
    );
    let machine = Machine::start(&P, kd.chain.clone(), None).expect("the chain");
    let mut disk = BTreeMap::from([(FileId::State, files::state(&P, &machine.saved()))]);
    if let Some(top) = top {
        disk.insert(
            FileId::Top,
            files::top(
                &P,
                &Top {
                    top,
                    heartbeat: None,
                },
            ),
        );
        disk.insert(FileId::Est, files::est(&P, top));
    }
    (kd, disk)
}

fn node(me: PeerId, disk: &BTreeMap<FileId, Vec<u8>>) -> Host {
    let mut host = Host::new(Role::Member, me, disk.clone());
    host.start();
    assert!(host.ready.is_some(), "{:?}", host.alarms);
    host
}

/// The file is given to the node; the words of its answer, taken or not.
fn import(host: &mut Host, bytes: &[u8]) -> String {
    let before = host.answers.len();
    let messages = [Message {
        ctype: PASS,
        body: bytes.to_vec(),
    }];
    host.give(Input::Imported {
        id: 9,
        messages: &messages,
    });
    match &host.answers[before].1 {
        Answer::Done(text) | Answer::Refused(text) => text.clone(),
        other => panic!("no answer in words: {other:?}"),
    }
}

const TAKEN: &str = ": taken: this machine is the pass's holder";

/// Whether the node holds a pass as its holder.
fn holds(host: &Host) -> bool {
    !host
        .node
        .machine()
        .expect("running")
        .own_passes()
        .is_empty()
}

/// The time of each pass on the node's disk, as saved.
fn saved_time(host: &Host) -> Vec<u64> {
    files::read_state(&P, &host.files[&FileId::State])
        .expect("the state file reads")
        .own_passes
        .iter()
        .map(|own| own.ran)
        .collect()
}

/// A record's line without its remark in brackets, where the replay writes none.
fn bare(line: &str) -> String {
    if line.starts_with("> GONE ") || line.starts_with("> REFUSE FILE ") {
        line.split(" (").next().unwrap_or(line).to_string()
    } else {
        line.to_string()
    }
}

fn texts(list: &Json) -> Vec<String> {
    list.list().iter().map(|t| t.text().to_string()).collect()
}

/// Every `PASS` frame H's node sent since it was last looked at goes to T's node on the
/// session `sid`. Writes the lines; returns the names presented.
fn deliver(
    h: &mut Host,
    t: &mut Host,
    (h_id, t_id): (PeerId, PeerId),
    sid: u32,
    got: &mut Vec<String>,
) -> Vec<String> {
    let mut presented = Vec::new();
    for (to, ctype, body) in std::mem::take(&mut h.sent) {
        if ctype != PASS {
            continue;
        }
        assert_eq!(to, t_id, "a PASS goes to the target and to nobody else");
        got.push(format!("> SEND bravo PASS p (on s{sid})"));
        presented.push("p".to_string());
        let before = t.node.counts().passes_accepted;
        t.frame(h_id, sid, PASS, &body);
        if t.node.counts().passes_accepted > before {
            got.push("> PASSED alpha p".to_string());
        } else {
            got.push("> REFUSE alpha p".to_string());
        }
    }
    presented
}

/// One section of the crash-loop record on two real nodes.
fn crash_loop(section: &Json, name: &str) {
    let (kd, disk) = world(Some(TOP));
    let (h_id, t_id) = (kd.peers["bravo"], kd.peers["alpha"]);
    let (mut h, mut t) = (node(h_id, &disk), node(t_id, &disk));
    let pass = section.get("pass").bytes();
    let dur = Pass::decode(&pass).expect("the record's pass").dur;
    let want: Vec<String> = texts(section.get("lines"))
        .into_iter()
        .filter(|line| !line.starts_with('('))
        .collect();
    let mut got: Vec<String> = Vec::new();
    let mut sid = 0u32;
    // Seconds H has run since it took the file, and the starts so far.
    let (mut since_file, mut starts) = (0u64, 0u64);
    // The record's table: a row for each start.
    let mut rows: Vec<String> = Vec::new();
    for line in &want {
        let words: Vec<&str> = line.split(' ').collect();
        match words[0] {
            "RUN" => {
                let n: u64 = words[2].parse().expect("seconds");
                let held = holds(&h);
                h.tick(n);
                t.tick(n);
                since_file += n;
                got.push(line.clone());
                if held && !holds(&h) {
                    got.push("> GONE bravo p".to_string());
                }
            }
            "FILE" => {
                sid += 1;
                h.session_up(t_id, sid);
                t.session_up(h_id, sid);
                h.sent.clear();
                got.push(line.clone());
                let said = import(&mut h, &pass);
                if said.contains(TAKEN) {
                    got.push(format!("> TAKE FILE bravo p (holder; dur {dur})"));
                } else {
                    got.push("> REFUSE FILE bravo p".to_string());
                }
                deliver(&mut h, &mut t, (h_id, t_id), sid, &mut got);
                since_file = 0;
            }
            // "STOP bravo; START bravo at once": the process ends and begins again, its
            // continuous clock at zero; its sessions are gone at both ends, and a new
            // session with T comes up after the start.
            "STOP" => {
                starts += 1;
                let held = holds(&h);
                t.session_down(h_id, sid);
                h.ms = 0;
                h.crash();
                got.push(line.clone());
                if held && !holds(&h) {
                    got.push("> GONE bravo p".to_string());
                }
                let holding: Vec<&str> = if holds(&h) { vec!["p"] } else { Vec::new() };
                got.push(format!(
                    "> RESTART bravo (off 0 s; it holds {})",
                    if holding.is_empty() { "nothing" } else { "p" }
                ));
                let saved = saved_time(&h);
                let state = match h.admits.get(&t_id) {
                    Some((_, lease)) if lease.direct => "Passed",
                    _ => "Expired",
                };
                sid += 1;
                h.session_up(t_id, sid);
                t.session_up(h_id, sid);
                let presented = deliver(&mut h, &mut t, (h_id, t_id), sid, &mut got);
                rows.push(format!(
                    "{starts} {since_file} {saved:?} {holding:?} {state} {presented:?}"
                ));
            }
            // An answer: the replay writes its own.
            ">" => {}
            other => panic!("{name}: a line this replay does not know: {other}: {line}"),
        }
    }
    // Left running after the tenth start: when the pass is deleted, if it is still held.
    let left = section.get("left running: deleted (s after the tenth start, s after the file)");
    if let Json::List(when) = left {
        let mut n = 0u64;
        while holds(&h) {
            h.tick(1);
            t.tick(1);
            n += 1;
            assert!(n <= 4_000, "{name}: the pass is never deleted");
        }
        got.push("> GONE bravo p".to_string());
        assert_eq!(
            (n, since_file + n),
            (when[0].number(), when[1].number()),
            "{name}: seconds after the tenth start, and after the file, at which H deletes the pass"
        );
    } else {
        assert!(!holds(&h), "{name}: nothing is left to run out");
    }
    let theirs: Vec<String> = want.iter().map(|l| bare(l)).collect();
    let first = got
        .iter()
        .zip(&theirs)
        .position(|(a, b)| a != b)
        .unwrap_or(got.len().min(theirs.len()));
    assert!(
        got == theirs,
        "{name}: the logs differ at line {first} (the record has {} lines, the replay {}):\n  the record: {:?}\n  the replay: {:?}",
        theirs.len(),
        got.len(),
        theirs.get(first),
        got.get(first),
    );
    // The table of the starts, each row as the record has it.
    let table = section.get(
        "each start (n, s after the file, saved time on H's disk after the start, held, H's state for T, presented on the new session)",
    );
    let their_rows: Vec<String> = table
        .list()
        .iter()
        .map(|row| {
            let row = row.list();
            let saved: Vec<u64> = row[2].list().iter().map(Json::number).collect();
            format!(
                "{} {} {saved:?} {:?} {} {:?}",
                row[0].number(),
                row[1].number(),
                texts(&row[3]),
                row[4].text(),
                texts(&row[5]),
            )
        })
        .collect();
    assert_eq!(rows, their_rows, "{name}: the starts");
    assert_eq!(
        saved_time(&h).len(),
        section.get("on H's disk at the end").list().len(),
        "{name}: what is on H's disk at the end"
    );
}

#[test]
fn node_pass_crash_loop_line_for_line_on_two_real_nodes() {
    let record = json::vector("node/node-pass-crash-loop");
    crash_loop(record.get("(a) dur 3,600"), "(a)");
    crash_loop(record.get("(b) dur 600"), "(b)");
}

/// The step a record's line names ("§10 step N: …"), if it names one.
fn step_of(line: &str) -> Option<String> {
    line.split_once("§10 step ")
        .and_then(|(_, rest)| rest.split(':').next())
        .map(str::to_string)
}

/// The step the node's answer names ("refused at step N: …"), if it names one.
fn step_said(answer: &str) -> Option<String> {
    answer
        .split_once("refused at step ")
        .and_then(|(_, rest)| rest.split(':').next())
        .map(str::to_string)
}

#[test]
fn node_pass_holder_side_the_files_a_holder_refuses() {
    // (b): five files in turn, in a run of its own, with a session up with T. None is
    // taken; where the record's line names the step that refuses the file, the node's
    // answer names that step; where the file "is not a pass that decodes", the node's
    // answer says that it is refused before any step. The refusals the node's answers
    // name, by step and as "the file", are the record's counts exactly, and the node's
    // own two counts are their sums.
    let record = json::vector("node/node-pass-holder-side");
    let b = record.get("(b)");
    let (kd, disk) = world(Some(TOP));
    let (h_id, t_id) = (kd.peers["bravo"], kd.peers["alpha"]);
    let mut h = node(h_id, &disk);
    h.session_up(t_id, 1);
    h.sent.clear();
    let want = texts(b.get("lines"));
    let mut got: Vec<String> = Vec::new();
    // The refusals by step, from the node's answers; "the file" where none is named.
    let mut by_step: BTreeMap<String, u64> = BTreeMap::new();
    let refused_before = h.node.counts().own_passes_refused;
    for line in &want {
        let words: Vec<&str> = line.split(' ').collect();
        if words[0] != "FILE" {
            continue;
        }
        let name = words[2];
        let file = b.get("files").get(name);
        got.push(line.clone());
        let said = import(&mut h, &file.get("pass").bytes());
        assert!(!said.contains(TAKEN), "{name}: {said}");
        assert!(
            matches!(file.get("taken"), Json::Bool(false)),
            "{name}: the record"
        );
        got.push(format!("> REFUSE FILE bravo {name}"));
        let theirs = step_of(file.get("line").text());
        assert_eq!(
            step_said(&said),
            theirs,
            "{name}: the step the node's answer names ({said}), and the record's line"
        );
        // Counted by what the NODE said: a step, or the file's own refusal.
        let key = match step_said(&said) {
            Some(step) => step,
            None if said.contains("refused before any step") => "the file".to_string(),
            None => panic!("{name}: an answer that names no step and is not the file's: {said}"),
        };
        *by_step.entry(key).or_default() += 1;
        assert!(!holds(&h), "{name}: neither held");
        assert!(
            h.sent.iter().all(|(_, ctype, _)| *ctype != PASS),
            "{name}: nor presented"
        );
        assert!(
            h.admits.get(&t_id).is_none_or(|(_, lease)| !lease.direct),
            "{name}: H's state for T stays Expired"
        );
    }
    assert_eq!(
        got,
        want.iter().map(|l| bare(l)).collect::<Vec<String>>(),
        "(b): the lines"
    );
    // The record's counts by step, against what the node's answers named.
    let Json::Object(counted) = b.get("refusals counted at H, by step") else {
        panic!("the record's refusals by step");
    };
    let theirs: BTreeMap<String, u64> = counted
        .iter()
        .map(|(step, n)| (step.clone(), n.number()))
        .collect();
    assert_eq!(by_step, theirs, "(b): refusals by step");
    // The node's own counts: the files a step refused, and the files refused before any
    // step ("the file"), each as the record has it.
    let at_a_step: u64 = theirs
        .iter()
        .filter(|(step, _)| step.as_str() != "the file")
        .map(|(_, n)| *n)
        .sum();
    assert_eq!(
        h.node.counts().own_passes_refused - refused_before,
        at_a_step,
        "(b): the node counted each file a step refused"
    );
    assert_eq!(
        h.node.counts().own_pass_files_refused,
        theirs["the file"],
        "(b): and each file that is not a pass that decodes, as the file's"
    );
    assert!(b.get("held").list().is_empty() && b.get("presented").list().is_empty());
    assert!(b.get("H's list of pass ids seen").list().is_empty());
    assert!(
        saved_time(&h).is_empty(),
        "(b): nothing of a refused file is on the disk"
    );
}

#[test]
fn node_pass_holder_side_a_pass_too_old_for_a_target_is_too_old_for_its_holder() {
    // (c): in runs of their own, a pass whose heartbeat's `issued` is 604,801 below H's
    // top (refused at step 7) and one at 604,800 below (taken, and presented).
    let record = json::vector("node/node-pass-holder-side");
    let c = record.get("(c)");
    for name in ["c1", "c2"] {
        let case = c.get(name);
        let pass = case.get("pass").bytes();
        let decoded = Pass::decode(&pass).expect("the record's pass");
        // The record's world has top 1,000,000 at H: its own number says so.
        assert_eq!(
            TOP - decoded.heartbeat.issued,
            case.get("issued below H's top").number(),
            "{name}: the heartbeat's age at H's top"
        );
        let (kd, disk) = world(Some(TOP));
        let (h_id, t_id) = (kd.peers["bravo"], kd.peers["alpha"]);
        let mut h = node(h_id, &disk);
        h.session_up(t_id, 1);
        h.sent.clear();
        let said = import(&mut h, &pass);
        let taken = matches!(case.get("taken"), Json::Bool(true));
        assert_eq!(said.contains(TAKEN), taken, "{name}: {said}");
        assert_eq!(
            step_said(&said),
            step_of(case.get("line").text()),
            "{name}: the step the node's answer names ({said})"
        );
        assert_eq!(holds(&h), taken, "{name}: held");
        let presented = h.sent.iter().filter(|(_, ctype, _)| *ctype == PASS).count();
        assert_eq!(
            presented,
            case.get("presented").list().len(),
            "{name}: presented on the session that is up"
        );
        let state = match h.admits.get(&t_id) {
            Some((_, lease)) if lease.direct => "Passed",
            _ => "Expired",
        };
        assert_eq!(
            state,
            case.get("H's state for T after it").text(),
            "{name}: H's state for T"
        );
        let Json::Object(counted) = case.get("refusals counted at H, by step") else {
            panic!("the record's refusals by step");
        };
        assert_eq!(
            h.node.counts().own_passes_refused,
            counted.iter().map(|(_, n)| n.number()).sum::<u64>(),
            "{name}: the node's count of refusals"
        );
    }
}
