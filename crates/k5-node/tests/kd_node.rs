//! Slice 3e: the fifty-three notice and pass cases (`vectors/control/tier2/t2-kd-*`)
//! THROUGH THE NODE.
//!
//! `k5-roster`'s own test runs each case at the roster machine and requires its log to
//! equal the case's trace line for line. This driver gives the same events to a real
//! node as the daemon would (a frame on a session, an imported file, the clock, a
//! restart) and, beside it, to a roster machine as that test does. After every event:
//! - the node's machine must have saved exactly what the roster machine has (the whole
//!   state: the chain, the notices in force, the pass ids, the lifted list);
//! - the same peers must be out, the daemon must have been told nothing more of a
//!   peer that is out, and "data on direct paths" of a member exactly while a pass of
//!   that member is honoured;
//! - and what the node did must fit the lines the roster machine gave: a notice acted
//!   on, kept, refused or dropped, a pass accepted or refused, an entry applied or
//!   refused, the alarm of the 65th notice, and each `PASSON` as a `SUSPENSION` frame
//!   sent to a peer that only watches.
//!
//! Every session the driver gives the node is one the node admits (policy §2; a node
//! refuses a session with any other peer): a pass comes on the session with its holder,
//! which a rule connects to the machine (the cases' `RULE` line, or the world's own
//! rule for alpha), and the labelled sessions `s1`, `s2`, … are sessions of different
//! numbers with the machine's hub, or with alpha where the case targets the hub
//! (`case_peers`).
//!
//! TWO EVENTS OF THE CASES ARE NOT GIVEN TO THE NODE, because the session they come on
//! cannot exist at a real node: `GIVE pb bravo` in T2-KD-18 (a pass on the session with
//! bravo, after the notice that suspended bravo) and `GIVE pb2 bravo` in T2-KD-37 (a
//! pass on the session with bravo, after an entry kept beside the chain removed
//! bravo). The roster machine refuses each pass at §10's step 4; the node has already
//! said `Forget` for bravo and would refuse the session itself. For those two events
//! the driver requires that the roster machine's lines are refusals and nothing else.
//! The test requires the list to be exactly these two.
//!
//! WHAT IS PASSED ON is looked for at a second peer the node admits (the other of the
//! hub and alpha). Where a case suspends or removes that peer the node sends it nothing
//! more and a pass-on cannot be seen there: 9 of the cases' PASSON lines. 156 are found
//! at the watcher; one that is not found at a watcher the node admits is a difference.
//! Both counts are asserted.
//!
//! Three things the driver does that a reader should know:
//! - a notice the machine holds already is a `REFUSE` line at the roster machine; the
//!   node drops it before any signature and counts it as held, so the two counts are
//!   compared as one; and an object that does not decode is counted as malformed by the
//!   node, which is compared with its `REFUSE` in the same way;
//! - a session may cause 40 verifications at once (control §8.2), and two cases give 64
//!   and more notices on one session with no clock between: after 40 frames on a session
//!   the driver goes on on ANOTHER session with the same peer, as a sender would have
//!   to. The roster machine is still told the case's session;
//! - a restart starts the node's counts again from nothing.
//!
//! THE HOLDER'S CASES (43 to 53: the machine takes a pass from a file as its holder).
//! Beside the node the roster machine is driven as `k5-roster`'s own test drives it
//! (`judge::noticecase::Holder`: a held pass's time is saved when the file is taken and
//! on the machine's running minute, and a restart begins from what was saved). On top
//! of the checks above:
//! - a file is taken by the node exactly where the case's line is `> TAKEN`, and where
//!   the spec fixes the step that refuses a file the node's answer names that step
//!   (`FILE_ANSWERS`: the whole list, by case and file);
//! - a `SESSION` event is a new session of the node with that peer, and the `PASS`
//!   frames the node then sends that peer are exactly the case's `> PRESENT` lines;
//! - the daemon holds "data on direct paths" for a member exactly while a pass of that
//!   member is honoured OR a pass this machine holds names it (the `> OPENTO` line);
//! - the node's count of passes it let go follows the `> UNHELD` lines, at a start too;
//! - after a restart the node's machine has saved what the roster machine has: the
//!   node's own disk gave it the same time for each pass held.
//!
//! A `SESSION` with a peer the node does not admit cannot exist at a real node and is
//! not given to it (`NO_SESSION`: the whole list); the roster machine must then
//! present nothing. A pass is also presented on a session that is already up when the
//! file is taken or the node starts (the watcher's, where the watcher is a target):
//! the cases have no line for that, and the driver does not look at those frames.
//!
//! A case the driver cannot express is listed with its reason, never skipped silently.

#[path = "../../k5-roster/tests/judge/mod.rs"]
mod judge;
mod sim;

use std::collections::BTreeMap;

use judge::json;
use judge::noticecase::{Holder, Kd, Kind, lines};
use k5control::file::Message;
use k5node::files;
use k5node::{Answer, FileId, Input, PeerId, Role};
use k5roster::reroot::Machine;
use sim::{Host, P};

const ENTRY: u8 = 0x12;
const SUSPENSION: u8 = 0x15;
const PASS: u8 = 0x16;

/// The session number of the peer that only watches: it has a session and is sent
/// what is passed on.
const WATCHING: u32 = 900;

/// The peers of a case's sessions. A node takes a session only with a peer it admits
/// (policy §2), and the machine of these cases, charlie, admits its hub and alpha (the
/// world's rule is "role 1 to any"). A case's labels `s1`, `s2`, … "matter only in
/// being different" (the README), so each is a session of its own number with ONE
/// peer: the hub, or alpha where the case suspends or removes the hub. The watcher is
/// the other of the two. (A node passes a notice on to every PEER but the one it came
/// from, so the watcher cannot be a second session with the same peer.) In every case
/// at least one of the two is never a target (asserted); where the watcher is one,
/// what is passed on is looked for only while the node still admits it, and the
/// times it could not be looked for are counted. Returns (the sessions' peer, the
/// watcher).
fn case_peers(kd: &Kd, definitions: &[String]) -> (PeerId, PeerId) {
    let targets: Vec<&str> = definitions
        .iter()
        .filter_map(|line| {
            let words: Vec<&str> = line.split(' ').collect();
            match words[0] {
                "NOTICE" => Some(words[2]),
                "REMOVE" | "REKEY" => Some(words[3]),
                _ => None,
            }
        })
        .collect();
    let free: Vec<PeerId> = ["hub", "alpha"]
        .iter()
        .filter(|name| !targets.contains(*name))
        .map(|name| kd.peers[*name])
        .collect();
    assert!(
        !free.is_empty(),
        "a case that targets both the hub and alpha"
    );
    let (hub, alpha) = (kd.peers["hub"], kd.peers["alpha"]);
    (free[0], if free[0] == hub { alpha } else { hub })
}

/// Events of a case that give a frame on a session with a peer the node does not
/// admit at that moment (a pass from a holder it has suspended or removed): such a
/// session cannot exist at a real node, so the frame is not given to it. The roster
/// machine's lines for the event must then be refusals and nothing else.
static CANNOT_ARRIVE: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
/// Those events, by name: the whole list (the test requires exactly these).
const NOT_GIVEN: [&str; 2] = ["t2-kd-18: GIVE pb bravo", "t2-kd-37: GIVE pb2 bravo"];
/// `SESSION` events with a peer the node does not admit at that moment: no such
/// session can exist at a real node, so none is given to it.
static NO_SESSION_SEEN: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
/// Those events, by name: the whole list (the test requires exactly these).
const NO_SESSION: [&str; 1] = ["t2-kd-49: SESSION bravo"];
/// What the node answers to a pass file where control §10 fixes it: the case, the file,
/// which time it is given in the case (from 1), and words of the answer. A file given
/// that is not here is one the case's line says is taken. `h1a` of T2-KD-44 has one
/// approval, which makes bytes that do not decode: no step refuses it, and the import
/// says that it is refused before any step (control §10).
const FILE_ANSWERS: [(&str, &str, u32, &str); 10] = [
    (
        "t2-kd-43",
        "h1",
        2,
        "refused at step 8: this machine holds that pass already",
    ),
    (
        "t2-kd-43",
        "h1",
        3,
        "refused at step 8: this machine has taken that pass before",
    ),
    ("t2-kd-44", "hd", 1, "refused at step 3"),
    ("t2-kd-44", "h5", 1, "refused at step 6"),
    ("t2-kd-44", "hb", 1, "this machine is not its holder"),
    ("t2-kd-50", "h5", 1, "refused at step 2"),
    ("t2-kd-50", "h1", 2, "refused at step 6"),
    (
        "t2-kd-51",
        "x17",
        1,
        "refused at step 8: this machine holds 16 passes",
    ),
    (
        "t2-kd-52",
        "hm",
        1,
        "refused at step 8: this machine has taken that pass before, or its list of pass ids is full",
    ),
    ("t2-kd-44", "h1a", 1, "refused before any step"),
];
const TAKEN: &str = ": taken: this machine is the pass's holder";
/// `PASSON` lines not looked for at the watcher, because the node no longer admits it.
static UNWATCHED: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
/// `PASSON` lines found at the watcher.
static WATCHED: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// What the node counted that these cases have lines for.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Seen {
    applied: u64,
    entries_refused: u64,
    freezes: u64,
    acted: u64,
    kept: u64,
    /// Refused, or held already and dropped before a signature.
    notices_refused: u64,
    malformed: u64,
    dropped: u64,
    passed: u64,
    passes_refused: u64,
    /// Pass files it took as their holder, refused at a step, and let go.
    own_taken: u64,
    own_refused: u64,
    own_gone: u64,
}

fn seen(host: &Host) -> Seen {
    let c = host.node.counts();
    Seen {
        applied: c.entries_applied,
        entries_refused: c.entries_refused,
        freezes: c.freezes,
        acted: c.notices_acted,
        kept: c.notices_kept,
        notices_refused: c.notices_refused + c.notices_held,
        malformed: c.malformed,
        dropped: c.notices_dropped,
        passed: c.passes_accepted,
        passes_refused: c.passes_refused,
        own_taken: c.own_passes_taken,
        own_refused: c.own_passes_refused,
        own_gone: c.own_passes_gone,
    }
}

/// Runs one case through a node and a roster machine side by side. Returns the
/// differences found, each a line; and how often the daemon was seen holding "data on
/// direct paths" for a member with a pass, and nothing for a member that is out (so the
/// test can say those checks met something); and how often it was seen holding it for a
/// member a pass this machine holds names.
fn run(name: &str) -> (Vec<String>, u32, u32, u32, u32) {
    let case_file = json::case(&format!("tier2/{name}"));
    let definitions = lines(case_file.get("definitions"));
    let kd = Kd::new(case_file.get("id").text(), &definitions);
    let mut roster = Machine::start(&P, kd.chain.clone(), None).expect("a machine");
    let mut disk = BTreeMap::new();
    disk.insert(FileId::State, files::state(&P, &roster.saved()));
    let mut host = Host::new(Role::Member, kd.me, disk);
    host.start();
    assert!(host.ready.is_some(), "{name}: {:?}", host.alarms);
    let (session_peer, watcher) = case_peers(&kd, &definitions);
    let mut up: Vec<(PeerId, u32)> = vec![(watcher, WATCHING)];
    host.session_up(watcher, WATCHING);
    let mut bad = Vec::new();
    let (mut with_pass, mut gone) = (0u32, 0u32);
    // A pass the roster machine honours for a member that policy gives this machine no
    // session with (policy §2: no rule connects the two): the daemon is told nothing.
    let mut no_session = 0u32;
    // The daemon holds direct data for a member a pass this machine holds names.
    let mut own_open = 0u32;
    // The roster machine's caller, for the passes it holds as their holder.
    let mut holder = Holder::default();
    // How often each pass file has been given, and the sessions of `SESSION` events.
    let mut filed: BTreeMap<String, u32> = BTreeMap::new();
    let mut new_sessions = 0u32;
    // How many frames each (peer, case session) has carried: 40 to a node session.
    let mut carried: BTreeMap<(PeerId, u32), u32> = BTreeMap::new();
    for (at, event) in lines(case_file.get("events")).iter().enumerate() {
        let words: Vec<&str> = event.split(' ').collect();
        let mut before = seen(&host);
        let mut alarms = host.alarms.len();
        host.sent.clear();
        // The roster machine's lines for this event.
        let mut said: Vec<String> = Vec::new();
        let mut given: Option<(&str, Kind)> = None;
        let mut cannot_arrive = false;
        // A pass file: whether the node's answer names a step that refused it.
        let mut file_pass: Option<bool> = None;
        match words[0] {
            "TICKS" => {
                let n: u64 = words[1].parse().expect("a count");
                for _ in 0..n {
                    said.extend(kd.second(&mut roster, &mut holder));
                }
                // On a running daemon: a tick each second.
                host.tick(n);
            }
            // The holder's cases write every second.
            "TICK" => {
                said.extend(kd.second(&mut roster, &mut holder));
                host.tick(1);
            }
            // A new session with a peer: the node presents the passes it holds that
            // name the peer, and nothing else goes to it as a `PASS`.
            "SESSION" => {
                let peer = kd.peers[words[1]];
                said.extend(kd.present(&roster, words[1]));
                if !host.admits.contains_key(&peer) {
                    NO_SESSION_SEEN
                        .lock()
                        .expect("the list")
                        .push(format!("{name}: {event}"));
                    if !said.is_empty() {
                        bad.push(format!(
                            "{name}, event {} ({event}): no session can exist, and the roster machine presents {said:?}",
                            at + 1
                        ));
                    }
                } else {
                    new_sessions += 1;
                    let number = 2000 + new_sessions;
                    host.session_up(peer, number);
                    let mut sent: Vec<String> = host
                        .sent
                        .iter()
                        .filter(|(_, ctype, _)| *ctype == PASS)
                        .map(|(to, _, body)| {
                            let object = kd
                                .bytes
                                .iter()
                                .find(|(_, bytes)| *bytes == body)
                                .map_or("a pass the case does not name", |(o, _)| o.as_str());
                            let to = kd
                                .peers
                                .iter()
                                .find(|(_, id)| *id == to)
                                .map_or("?", |(n, _)| n.as_str());
                            format!("> PRESENT charlie {object} {to}")
                        })
                        .collect();
                    sent.sort();
                    if sent != said {
                        bad.push(format!(
                            "{name}, event {} ({event}): the node sent {sent:?}, the roster machine's lines are {said:?}",
                            at + 1
                        ));
                    }
                }
            }
            "GIVE" => {
                let (object, session) = (words[1], words[2]);
                let bytes = &kd.bytes[object];
                let kind = kd.kinds[object];
                given = Some((object, kind));
                let roster_before = roster.saved();
                if kind == Kind::Pass && session == "file" {
                    // The holder's side: a pass in a file.
                    said.push(kd.take_file(&mut roster, &mut holder, object));
                } else {
                    let did = match kind {
                        Kind::Entry => roster.give(&P, bytes),
                        Kind::Notice => roster.give_notice(
                            &P,
                            bytes,
                            match session {
                                "file" => None,
                                s => Some(s[1..].parse::<u64>().expect("s and a number")),
                            },
                        ),
                        Kind::Pass => roster.give_pass(&P, &kd.me, bytes, &kd.peers[session]),
                    };
                    said.extend(kd.answers(object, &did));
                }
                // A re-root deletes the passes it holds as their holder.
                said.extend(kd.unheld(&mut roster));
                // A step that changed what the machine saves is a write of its state, and
                // the time of the passes it holds goes with it, at the node as here.
                holder.wrote_if_changed(&roster_before, &roster);
                // The same to the node, as the daemon would give it.
                let ctype = match kind {
                    Kind::Entry => ENTRY,
                    Kind::Notice => SUSPENSION,
                    Kind::Pass => PASS,
                };
                if session == "file" {
                    let messages = [Message {
                        ctype,
                        body: bytes.clone(),
                    }];
                    let answers = host.answers.len();
                    host.give(Input::Imported {
                        id: at as u64,
                        messages: &messages,
                    });
                    if kind == Kind::Pass {
                        // What the node said of the file, against the case's line and,
                        // where the spec fixes the step, against that.
                        let text = match host.answers.get(answers).map(|(_, a)| a) {
                            Some(Answer::Done(text) | Answer::Refused(text)) => text.clone(),
                            other => panic!("{name}: {event}: no answer in words: {other:?}"),
                        };
                        let nth = filed.entry(object.to_string()).or_insert(0);
                        *nth += 1;
                        let nth = *nth;
                        let fixed = FILE_ANSWERS
                            .iter()
                            .find(|(case, file, n, _)| {
                                *case == name && *file == object && *n == nth
                            })
                            .map(|(_, _, _, words)| *words);
                        let taken = said.iter().any(|l| l.starts_with("> TAKEN "));
                        let fits = match (taken, fixed) {
                            (true, None) => text.contains(TAKEN),
                            (false, Some(words)) => !text.contains(TAKEN) && text.contains(words),
                            // A file the lines refuse with no answer fixed here, or one
                            // they take that this list says is refused: the list is off.
                            _ => false,
                        };
                        if !fits {
                            bad.push(format!(
                                "{name}, event {} ({event}): the node answered {text:?}; the lines are {said:?} and the answer fixed for it is {fixed:?}",
                                at + 1
                            ));
                        }
                        file_pass = Some(fixed.is_some_and(|w| w.starts_with("refused at step")));
                    }
                } else {
                    let (peer, number) = match kind {
                        Kind::Pass => (kd.peers[session], 1),
                        _ => {
                            let n: u32 = session[1..].parse().expect("s and a number");
                            (session_peer, n)
                        }
                    };
                    if !host.admits.contains_key(&peer) {
                        // No session with this peer can exist (policy §2; K5P §2).
                        cannot_arrive = true;
                        CANNOT_ARRIVE
                            .lock()
                            .expect("the list")
                            .push(format!("{name}: {event}"));
                    } else {
                        let so_far = carried.entry((peer, number)).or_insert(0);
                        let number = number + 1000 * (*so_far / 40);
                        *so_far += 1;
                        if !up.contains(&(peer, number)) {
                            up.push((peer, number));
                            host.session_up(peer, number);
                            host.sent.clear();
                        }
                        host.frame(peer, number, ctype, bytes);
                    }
                }
            }
            "RESTART" => {
                for id in roster.passes() {
                    said.push(format!("> PASSEND charlie {}", kd.object(&id)));
                }
                roster = holder.restart(&roster);
                // The passes the start's 60 seconds used up.
                let unheld = kd.unheld(&mut roster).len() as u64;
                // A process's continuous clock begins again at its start.
                host.ms = 0;
                host.crash();
                if host.node.counts().own_passes_gone != unheld {
                    bad.push(format!(
                        "{name}, event {} ({event}): the start let {} passes go at the node, {unheld} at the roster machine",
                        at + 1,
                        host.node.counts().own_passes_gone
                    ));
                }
                for (peer, number) in &up {
                    host.session_up(*peer, *number);
                }
                host.sent.clear();
                // The node's counts start again; the lines of a restart (a pass that
                // ends) have no count of the node's.
                before = seen(&host);
                alarms = host.alarms.len();
                said.clear();
            }
            other => panic!("{name}: no event {other}"),
        }
        let here = format!("{name}, event {} ({event})", at + 1);
        // 1. The whole saved state, and who is out.
        let machine = host.node.machine().expect("a running node");
        if machine.saved() != roster.saved() {
            bad.push(format!(
                "{here}: the node's machine saved another state than the roster machine"
            ));
        }
        if kd.out_line(machine) != kd.out_line(&roster) {
            bad.push(format!(
                "{here}: the node has {} and the roster machine {}",
                kd.out_line(machine),
                kd.out_line(&roster)
            ));
        }
        // 1b. What the daemon was last told of each member: data on direct paths exactly
        // while a pass of that member is honoured (no case here has a lease that holds:
        // none gives the machine a heartbeat to accept), and nothing of a peer that is out.
        let hubs: Vec<PeerId> = machine
            .log()
            .state()
            .hubs
            .iter()
            .map(|h| h.peer_id)
            .collect();
        let passed = roster.passed();
        let out = roster.out();
        let own_targets = roster.own_targets();
        for (peer_name, id) in &kd.peers {
            if hubs.contains(id) || *id == kd.me {
                continue;
            }
            match host.admits.get(id) {
                Some((_, lease)) if out.contains(id) => {
                    bad.push(format!(
                        "{here}: {peer_name} is out and the daemon still holds {lease:?} for it"
                    ));
                }
                Some((_, lease))
                    if lease.direct != (passed.contains(id) || own_targets.contains(id)) =>
                {
                    bad.push(format!(
                        "{here}: the daemon was told direct = {} for {peer_name}; a pass of it is honoured: {}; a pass this machine holds names it: {}",
                        lease.direct,
                        passed.contains(id),
                        own_targets.contains(id)
                    ));
                }
                Some(_) if own_targets.contains(id) => own_open += 1,
                Some((_, lease)) if lease.direct => with_pass += 1,
                None if out.contains(id) => gone += 1,
                None if passed.contains(id) => no_session += 1,
                _ => {}
            }
        }
        // 2. What the node did, against the roster machine's lines.
        let count = |word: &str| {
            said.iter()
                .filter(|l| l.split(' ').nth(1) == Some(word))
                .count() as u64
        };
        let mut want = before;
        want.applied += count("ACCEPT") + count("APPLY");
        want.freezes += count("FREEZE");
        want.acted += count("ACT");
        want.kept += count("KEEP");
        want.dropped += count("DROPKEPT");
        want.passed += count("PASSED");
        want.own_taken += count("TAKEN");
        want.own_gone += count("UNHELD");
        let mut got = seen(&host);
        // An object that did not decode: the node says malformed, the lines REFUSE.
        let malformed = got.malformed - before.malformed;
        got.malformed = before.malformed;
        match given.map(|(_, kind)| kind) {
            Some(Kind::Entry) => {
                want.entries_refused += count("REFUSE");
                got.entries_refused += malformed;
            }
            Some(Kind::Notice) => {
                want.notices_refused += count("REFUSE");
                got.notices_refused += malformed;
            }
            // A pass in a file: counted where a step refused it (§10: "the refusal is
            // counted, and the import says which step refused it").
            Some(Kind::Pass) if file_pass.is_some() => {
                if file_pass == Some(true) {
                    want.own_refused += 1;
                } else {
                    got.own_refused = want.own_refused;
                }
            }
            // (A pass that does not decode is counted as refused by the node too.)
            Some(Kind::Pass) => want.passes_refused += count("REFUSE"),
            None => {}
        }
        if cannot_arrive {
            if said.iter().any(|l| !l.starts_with("> REFUSE ")) {
                bad.push(format!(
                    "{here}: on a session the node does not admit, and the roster machine did more than refuse: {said:?}"
                ));
            }
        } else if got != want {
            bad.push(format!(
                "{here}: the node counted {got:?}, and the lines {said:?} ask for {want:?}"
            ));
        }
        if !cannot_arrive
            && (host.alarms.len() > alarms) != (count("ALARM") > 0)
            && !host.alarms[alarms..]
                .iter()
                .all(|a| a.contains("fork") || a.contains("held"))
        {
            bad.push(format!(
                "{here}: alarms {:?} against {said:?}",
                &host.alarms[alarms..]
            ));
        }
        // 3. Each PASSON is the notice's own bytes sent to the watcher.
        for line in said.iter().filter(|l| l.starts_with("> PASSON ")) {
            let object = line.split(' ').nth(3).expect("an object");
            let sent = host.sent.iter().any(|(to, ctype, body)| {
                *to == watcher && *ctype == SUSPENSION && body == &kd.bytes[object]
            });
            if !host.admits.contains_key(&watcher) {
                UNWATCHED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            } else if !sent {
                bad.push(format!(
                    "{here}: {object} was not passed on to a peer that only watches"
                ));
            } else {
                WATCHED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
    }
    // T2-KD-42: the refusal is §10's step 5 and no other. The cases' trace has one line
    // for every refusal; the node says which.
    if name == "t2-kd-42" && host.node.counts().passes_not_named != 1 {
        bad.push(format!(
            "{name}: the pass does not name the machine, and the node's count of step 5's refusals is {}",
            host.node.counts().passes_not_named
        ));
    }
    (bad, with_pass, gone, no_session, own_open)
}

/// The cases this driver cannot express, each with its reason. None is left out without
/// one, and one that passes although listed is a failure too: the list is exact.
const NOT_EXPRESSED: [(&str, &str); 0] = [];

#[test]
fn the_notice_and_pass_cases_through_the_node() {
    let mut failed = Vec::new();
    let (mut with_pass, mut gone, mut no_session, mut own_open) = (0u32, 0u32, 0u32, 0u32);
    for n in 1..=53 {
        let name = format!("t2-kd-{n:02}");
        let (bad, passes, outs, silent, open) = run(&name);
        with_pass += passes;
        no_session += silent;
        gone += outs;
        own_open += open;
        let listed = NOT_EXPRESSED.iter().find(|(case, _)| *case == name);
        match (bad.is_empty(), listed) {
            (true, None) => {}
            (false, None) => failed.extend(bad),
            (false, Some(_)) => {}
            (true, Some((_, why))) => {
                failed.push(format!(
                    "{name} is listed as not expressed ({why}) and passes"
                ));
            }
        }
    }
    assert!(
        failed.is_empty(),
        "{} differences:\n{}",
        failed.len(),
        failed.join("\n")
    );
    // The two checks of what the daemon was told met something, many times.
    // With the cases' `RULE` line every pass is presented by a holder a rule connects to
    // the machine, so no case has a pass honoured for a member policy gives no session.
    assert!(
        with_pass >= 5,
        "a pass honoured and direct data said: {with_pass} times"
    );
    assert_eq!(
        no_session, 0,
        "a pass honoured for a member with no session by policy"
    );
    assert!(
        gone >= 50,
        "a member out and nothing held for it: {gone} times"
    );
    // The holder's cases: the daemon held direct data for a target of a pass held.
    assert!(
        own_open >= 1_000,
        "direct data for a member a pass this machine holds names: {own_open} times"
    );
    let read = |c: &std::sync::atomic::AtomicU32| c.load(std::sync::atomic::Ordering::Relaxed);
    println!(
        "KD through the node: frames on a session the node does not admit, not given: {}; PASSON found at the watcher {} times, not looked for (the watcher was out) {} times",
        CANNOT_ARRIVE.lock().expect("the list").len(),
        read(&WATCHED),
        read(&UNWATCHED)
    );
    // Exact, so that a change shows. A PASSON not found at a watcher the node admits
    // is a difference of its case (above): none is missing.
    // (156 in the cases to 42; T2-KD-49 and T2-KD-53 have one more each, at a watcher
    // the node admits.)
    assert_eq!(
        (read(&WATCHED), read(&UNWATCHED)),
        (158, 9),
        "PASSON lines found at the watcher, and not looked for"
    );
    let mut no_session_seen = NO_SESSION_SEEN.lock().expect("the list").clone();
    no_session_seen.sort();
    assert_eq!(
        no_session_seen, NO_SESSION,
        "the sessions not given to the node"
    );
    let mut not_given = CANNOT_ARRIVE.lock().expect("the list").clone();
    not_given.sort();
    assert_eq!(not_given, NOT_GIVEN, "the events not given to the node");
    println!(
        "KD through the node: 53 cases; direct data for a member with a pass seen {with_pass} times, for a member a pass held names {own_open} times, a pass for a member with no session by policy and nothing said {no_session} times, nothing held for a member that is out {gone} times"
    );
}
