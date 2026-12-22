//! The reference's record of a pass at its holder (CN161; control draft 88, §10 "The
//! holder's side"), replayed line for line on real nodes:
//! `vectors/control/ref/node/node-pass-holder.json`.
//!
//! alpha (the holder), bravo and charlie (its targets) and w01 (a member the pass does
//! not name) are [`Node`](k5node::Node)s on the KD cases' large network (CV2's e1 and
//! w01 to w70). The passes p, q, r and y are THE REFERENCE'S BYTES. The record does not
//! carry x01 to x17 ("17 passes for alpha, each target bravo"): they are made here from
//! the record's p, with the ids 81… to 91…, bravo as
//! the one target, and the approvals made again by the harness's tokA and tokB.
//!
//! The record's lines that do not begin with ">" drive the replay, and so does
//! "> RESTART alpha", which is an event though it is written as a line:
//! - `SESSION <sid> alpha <b>`: a session, up at both ends; `END <sid>`: down at both;
//! - `FILE <machine> <pass>`: the pass is given to that machine's node as a file;
//! - `RUN alpha <n> s`: alpha's clock runs n seconds;
//! - `> RESTART alpha (off n s; …)`: alpha's node is stopped and started from its
//!   disk; its sessions are gone at both ends. The off time is not given to any clock;
//! - `REROOT alpha r1`: a two-token re-root of this network, made here, is given to
//!   alpha's node as a file.
//!
//! Written FROM WHAT THE NODES DID:
//! - `> TAKE FILE alpha <pass> (holder; dur <n>)` and `> REFUSE FILE <machine> <pass>`:
//!   the node's answer to the import; the seconds are the pass's own;
//! - `> SEND fN alpha <to> PASS <pass> (on <sid>)`: a PASS frame alpha's node sent. An
//!   effect names a peer and no session (the daemon sends on the peer's newest), so
//!   the session written is the newest one up with that peer;
//! - `> PASSED / > REFUSE <machine> <pass>`: the target's counts, the frame being
//!   delivered at once, as the record says;
//! - `> RESTART alpha (off n s; it holds …)`: what the node holds after the restart;
//! - `> GONE alpha <pass>` and `> DROP alpha <pass>`: a pass the node no longer holds
//!   after its clock ran, or after the re-root.
//!
//! Read without their remark in brackets: `FILE …`, `> REFUSE FILE …`, `> GONE …`,
//! `> DROP …` and `REROOT …`. Every other line is compared whole.
//!
//! **Control draft 108.** The record was remade for it (imported from the reference at
//! main): "the holder judges the pass before it holds it". alpha takes x01 to
//! x14 while it holds q and r, and refuses x15 to x17 for the 16 it may hold; after the
//! re-root a pass of the epoch before it, y (the reference's bytes), is refused at step
//! 6. The whole record is compared.

#[path = "../../k5-roster/tests/judge/mod.rs"]
mod judge;
mod sim;

use std::cell::RefCell;
use std::collections::BTreeMap;

use judge::json::{self, Json};
use judge::noticecase::{Kd, lines};
use judge::{Token, two_token_reroot};
use k5control::file::{self, Message};
use k5control::objects::Pass;
use k5node::files;
use k5node::{Answer, FileId, Input, PeerId, Role};
use k5roster::reroot::Machine;
use sim::{Host, P};

const PASS: u8 = 0x16;

fn bare(line: &str) -> String {
    let cut = ["FILE ", "> REFUSE FILE ", "> GONE ", "> DROP ", "REROOT "]
        .iter()
        .any(|start| line.starts_with(start));
    if cut {
        line.split(" (")
            .next()
            .unwrap_or(line)
            .split(": ")
            .next()
            .unwrap_or(line)
            .to_string()
    } else {
        line.to_string()
    }
}

#[test]
fn node_pass_holder_line_for_line_on_four_real_nodes() {
    let record = json::vector("node/node-pass-holder");
    let want: Vec<String> = record
        .get("log")
        .list()
        .iter()
        .map(|l| l.text().to_string())
        .collect();
    // The large network, by the KD cases' own definition of it.
    let root = lines(json::case("tier2/t2-kd-24").get("definitions"))
        .into_iter()
        .find(|l| l.starts_with("ROOT e1 "))
        .expect("the large world's ROOT line");
    let kd = Kd::new(
        "node-pass-holder",
        &[root, "MACHINE charlie e1".to_string()],
    );
    let machine = Machine::start(&P, kd.chain.clone(), None).expect("the chain");
    let state = machine.log().state().clone();
    let disk = BTreeMap::from([(FileId::State, files::state(&P, &machine.saved()))]);
    let names = ["alpha", "bravo", "charlie", "w01"];
    let ids: Vec<PeerId> = names.iter().map(|n| kd.peers[*n]).collect();
    let mut hosts: Vec<Host> = ids
        .iter()
        .map(|id| {
            let mut host = Host::new(Role::Member, *id, disk.clone());
            host.start();
            assert!(host.ready.is_some(), "{:?}", host.alarms);
            host
        })
        .collect();
    let at = |name: &str| names.iter().position(|n| *n == name).expect("a machine");
    // The passes: the record's four, and x01 to x17 made from its p.
    let Json::Object(given) = record.get("passes") else {
        panic!("passes");
    };
    let mut passes: BTreeMap<String, Vec<u8>> = given
        .iter()
        .map(|(name, bytes)| (name.clone(), bytes.bytes()))
        .collect();
    let p = Pass::decode(&passes["p"]).expect("the record's p");
    for n in 1..=17u8 {
        let mut x = p.clone();
        x.pass_id = [0x80 + n; 8];
        x.targets = vec![kd.peers["bravo"]];
        let object = x.signed_part();
        let mut approvals: Vec<(u8, [u8; 64])> = [Token::A, Token::B]
            .iter()
            .map(|t| {
                let index = state
                    .admin
                    .iter()
                    .position(|r| r == &t.record())
                    .expect("a token of the admin list");
                (index as u8, t.sign(b"k5r pass", &object))
            })
            .collect();
        approvals.sort_by_key(|(index, _)| *index);
        x.approvals = [approvals[0], approvals[1]];
        passes.insert(format!("x{n:02}"), x.encode());
    }
    let name_of = |bytes: &[u8]| -> String {
        passes
            .iter()
            .find(|(_, b)| b.as_slice() == bytes)
            .map_or_else(|| "a pass with no name".to_string(), |(n, _)| n.clone())
    };
    let held = |host: &Host| -> Vec<String> {
        host.node
            .machine()
            .expect("running")
            .own_passes()
            .iter()
            .map(|(_, _, bytes)| name_of(bytes))
            .collect()
    };
    // The sessions up, in the order they came: id, the machine at the other end.
    let mut sessions: Vec<(String, usize)> = Vec::new();
    let number = |sid: &str| -> u32 { sid[1..].parse().expect("s and a number") };
    let mut got: Vec<String> = Vec::new();
    let mut fid = 0usize;
    // What alpha sent is written, delivered at once to its target, and the target's
    // verdict written.
    let sends = |hosts: &mut Vec<Host>,
                 sessions: &Vec<(String, usize)>,
                 fid: &mut usize,
                 got: &mut Vec<String>| {
        for (to, ctype, body) in std::mem::take(&mut hosts[0].sent) {
            if ctype != PASS {
                continue;
            }
            let m = ids
                .iter()
                .position(|id| *id == to)
                .expect("a machine of the record");
            let (sid, _) = sessions
                .iter()
                .rev()
                .find(|(_, other)| *other == m)
                .expect("a session with that machine");
            let pass = name_of(&body);
            *fid += 1;
            got.push(format!(
                "> SEND f{fid} alpha {} PASS {pass} (on {sid})",
                names[m]
            ));
            let before = hosts[m].node.counts();
            hosts[m].frame(ids[0], number(sid), PASS, &body);
            let after = hosts[m].node.counts();
            if after.passes_accepted > before.passes_accepted {
                got.push(format!("> PASSED {} {pass}", names[m]));
            }
            if after.passes_refused > before.passes_refused {
                got.push(format!("> REFUSE {} {pass}", names[m]));
            }
            hosts[m].sent.clear();
        }
    };
    let import = |host: &mut Host, ctype: u8, bytes: &[u8]| -> String {
        let before = host.answers.len();
        let messages = [Message {
            ctype,
            body: bytes.to_vec(),
        }];
        host.give(Input::Imported {
            id: 4,
            messages: &messages,
        });
        match &host.answers[before].1 {
            Answer::Done(text) => text.clone(),
            other => panic!("no answer in words: {other:?}"),
        }
    };
    // The refusals alpha's node named a step for, by step, from the import's words.
    let by_step: RefCell<BTreeMap<String, u64>> = RefCell::new(BTreeMap::new());
    // One pass in a file at one machine: the node's answer as the record's line.
    let file = |hosts: &mut Vec<Host>,
                sessions: &Vec<(String, usize)>,
                fid: &mut usize,
                got: &mut Vec<String>,
                who: &str,
                pass: &str| {
        let m = at(who);
        let said = import(&mut hosts[m], PASS, &passes[pass]);
        if said.contains("taken: this machine is the pass's holder") {
            let dur = Pass::decode(&passes[pass]).expect("a pass").dur;
            got.push(format!("> TAKE FILE {who} {pass} (holder; dur {dur})"));
        } else {
            // Why, as the record's remark has it: a machine that is not the holder; the
            // 16 it may hold; and y, of the epoch before the re-root (step 6).
            let why = if m != 0 {
                "not its holder"
            } else if pass == "y" {
                "refused at step 6"
            } else {
                "holds 16 passes"
            };
            assert!(said.contains(why), "{who} {pass}: {said}");
            if m == 0 {
                // The answer is the file's one message's line: "1: refused at step N: ...".
                let step = said
                    .split_once("refused at step ")
                    .and_then(|(_, rest)| rest.split(':').next())
                    .unwrap_or_else(|| panic!("alpha names the step that refused {pass}: {said}"));
                *by_step.borrow_mut().entry(step.to_string()).or_default() += 1;
            }
            got.push(format!("> REFUSE FILE {who} {pass}"));
        }
        if m == 0 {
            sends(hosts, sessions, fid, got);
        } else {
            assert!(
                hosts[m].sent.iter().all(|(_, c, _)| *c != PASS),
                "{who} presents nothing"
            );
        }
    };
    for line in &want {
        let words: Vec<&str> = line.split(' ').collect();
        match words[0] {
            "SESSION" => {
                let (sid, other) = (words[1], at(words[3]));
                assert_eq!(words[2], "alpha");
                got.push(line.clone());
                sessions.push((sid.to_string(), other));
                hosts[other].session_up(ids[0], number(sid));
                hosts[other].sent.clear();
                hosts[0].session_up(ids[other], number(sid));
                sends(&mut hosts, &sessions, &mut fid, &mut got);
            }
            "END" => {
                got.push(line.clone());
                let i = sessions
                    .iter()
                    .position(|(sid, _)| sid == words[1])
                    .expect("a session that is up");
                let (sid, other) = sessions.remove(i);
                hosts[0].session_down(ids[other], number(&sid));
                hosts[other].session_down(ids[0], number(&sid));
            }
            "FILE" => {
                got.push(bare(line));
                let who = words[1];
                match words[2].split_once("..") {
                    // "x01..x17": seventeen files, one after another.
                    Some((first, last)) => {
                        let (a, b): (u8, u8) = (
                            first[1..].parse().expect("a number"),
                            last[1..].parse().expect("a number"),
                        );
                        for n in a..=b {
                            file(
                                &mut hosts,
                                &sessions,
                                &mut fid,
                                &mut got,
                                who,
                                &format!("x{n:02}"),
                            );
                        }
                    }
                    None => file(&mut hosts, &sessions, &mut fid, &mut got, who, words[2]),
                }
            }
            "RUN" => {
                assert_eq!(words[1], "alpha");
                got.push(line.clone());
                let before = held(&hosts[0]);
                hosts[0].tick(words[2].parse().expect("seconds"));
                let after = held(&hosts[0]);
                for pass in before.iter().filter(|p| !after.contains(p)) {
                    got.push(format!("> GONE alpha {pass}"));
                }
                sends(&mut hosts, &sessions, &mut fid, &mut got);
            }
            "REROOT" => {
                assert_eq!(words[1], "alpha");
                got.push(bare(line));
                let log = hosts[0].node.machine().expect("running").log();
                let (reroot, _) =
                    two_token_reroot(log.network_id(), log.head(), log.head_epoch() + 5, &state);
                let before = held(&hosts[0]);
                // A re-root of this size is a file of its announcement and its parts
                // (control §5.1).
                let messages = file::export_entry(&P, &reroot).expect("the file's messages");
                let answers = hosts[0].answers.len();
                hosts[0].give(Input::Imported {
                    id: 5,
                    messages: &messages,
                });
                let said = format!("{:?}", hosts[0].answers[answers].1);
                assert!(
                    hosts[0].node.machine().expect("running").log().head_epoch() > 72,
                    "the re-root is applied: {said}"
                );
                let after = held(&hosts[0]);
                for pass in before.iter().filter(|p| !after.contains(p)) {
                    got.push(format!("> DROP alpha {pass}"));
                }
            }
            ">" if words[1] == "RESTART" => {
                // The event: its sessions are gone at both ends, and it starts from
                // its disk.
                for (sid, other) in std::mem::take(&mut sessions) {
                    hosts[other].session_down(ids[0], number(&sid));
                }
                // A process's continuous clock begins again at its start, and with it
                // the minute on which the node saves.
                hosts[0].ms = 0;
                hosts[0].crash();
                let off = line
                    .split("(off ")
                    .nth(1)
                    .and_then(|rest| rest.split(' ').next())
                    .expect("the seconds off");
                got.push(format!(
                    "> RESTART alpha (off {off} s; it holds {})",
                    held(&hosts[0]).join(", ")
                ));
                // The record's own numbers for the start (control draft 109): the time of
                // each pass held, once the start's 60 seconds are counted and saved. They
                // are what tells this rule from draft 108's: the lines of the log do not.
                let Json::Object(started) =
                    record.get("time run of each pass held after the restart's start (s)")
                else {
                    panic!("the record's times after the start");
                };
                let theirs: BTreeMap<String, u64> = started
                    .iter()
                    .map(|(pass, ran)| (pass.clone(), ran.number()))
                    .collect();
                let on_disk: BTreeMap<String, u64> =
                    files::read_state(&P, &hosts[0].files[&FileId::State])
                        .expect("the state file reads")
                        .own_passes
                        .iter()
                        .map(|own| (name_of(&own.bytes), own.ran))
                        .collect();
                assert_eq!(
                    on_disk, theirs,
                    "the time of each pass on alpha's disk after the start"
                );
            }
            // A line the replay writes from what the nodes did, or the logs differ.
            ">" => {}
            other => panic!("a line of the record this replay does not know: {other}: {line}"),
        }
    }
    let theirs: Vec<String> = want.iter().map(|l| bare(l)).collect();
    let first = got
        .iter()
        .zip(&theirs)
        .position(|(a, b)| a != b)
        .unwrap_or(got.len().min(theirs.len()));
    assert!(
        got == theirs,
        "line {} of {} (mine {}) differs.\n  the record: {:?}\n  the nodes:  {:?}\n\nMINE, ROUND IT:\n{}\n",
        first + 1,
        theirs.len(),
        got.len(),
        theirs.get(first),
        got.get(first),
        got[first.saturating_sub(10)..(first + 4).min(got.len())].join("\n")
    );
    // "The refusal is counted, and the import says which step refused it" (§10): the
    // steps the node's answers named, as the record counts them, and the node's own
    // count of refusals is their sum. (Every refusal at alpha comes after its restart.)
    let Json::Object(counted) = record.get("refusals counted at alpha, by step") else {
        panic!("the record's refusals by step");
    };
    let theirs: BTreeMap<String, u64> = counted
        .iter()
        .map(|(step, n)| (step.clone(), n.text().parse().expect("a count")))
        .collect();
    assert_eq!(*by_step.borrow(), theirs, "refusals at alpha, by step");
    assert_eq!(
        hosts[0].node.counts().own_passes_refused,
        theirs.values().sum::<u64>(),
        "and the node counted each"
    );
    // At the end: alpha holds what the record's end says, in memory and on its disk
    // (nothing), and each target honours what the record's end says.
    let end = record.get("at the end");
    let texts =
        |j: &Json| -> Vec<String> { j.list().iter().map(|t| t.text().to_string()).collect() };
    assert_eq!(
        held(&hosts[0]),
        texts(end.get("alpha (B)").get("holds")),
        "what alpha holds"
    );
    let saved = files::read_state(&P, &hosts[0].files[&FileId::State]).expect("the state file");
    assert_eq!(
        saved.own_passes.len(),
        end.get("alpha (B)").get("on its disk").list().len(),
        "and what is on its disk"
    );
    assert!(
        hosts[0].sent.iter().all(|(_, ctype, _)| *ctype != PASS),
        "a pass it refuses is not presented"
    );
    for who in ["bravo", "charlie", "w01"] {
        let mut honoured: Vec<String> = hosts[at(who)]
            .node
            .machine()
            .expect("running")
            .passes()
            .iter()
            .map(|id| json::hex(id))
            .collect();
        honoured.sort();
        let mut theirs = texts(end.get(who).get("passes honoured"));
        theirs.sort();
        assert_eq!(honoured, theirs, "{who}");
    }
}
