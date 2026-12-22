//! The reference's record of row CN153 (control draft 70: an objection across a
//! re-root), replayed line for line on real nodes:
//! `vectors/control/ref/node/node-objection-reroot.json`.
//!
//! The record's three machines `m1`, `m2` and `m3` are each a [`Node`](k5node::Node) of
//! a member with a disk in memory, on the network the record's own `DEF` lines build.
//! `h`, the hub they have a session with, is the record's script: it is no machine of
//! the record (it has no "at the end"), and what it sends are the reference's own
//! bytes, taken from the record's `frames`. Every line after a `DELIVER` is written
//! here FROM WHAT THE NODE DID: its last re-root before and after, and the keys
//! objected at it.
//!
//! **What is compared.** A line's words up to its parenthesis. The record's
//! parentheses say why in the reference's words ("judged against the new base, L372");
//! they are its commentary and are not reproduced.

#[path = "../../k5-roster/tests/judge/mod.rs"]
mod judge;
mod sim;

use std::collections::BTreeMap;

use judge::json::{self, Json};
use judge::rerootcase::{Kb, key_record};
use k5control::objects::Objection;
use k5node::files;
use k5node::{FileId, PeerId, Role};
use k5roster::reroot::Machine;
use sim::{Host, P};

const ENTRY: u8 = 0x12;
const OBJECTION: u8 = 0x1A;

/// A line without its parenthesis.
fn bare(line: &str) -> &str {
    line.split(" (").next().unwrap_or(line).trim_end()
}

/// The keys objected at a machine, by their names in the record, or `-`.
fn objected(host: &Host) -> String {
    let marked = host.node.machine().expect("running").objected();
    let names: Vec<&str> = ["t1", "t2", "t3", "t4"]
        .into_iter()
        .filter(|name| marked.contains(&key_record(name)))
        .collect();
    assert_eq!(
        names.len(),
        marked.len(),
        "a key the record has no name for"
    );
    if names.is_empty() {
        "-".to_string()
    } else {
        names.join(",")
    }
}

#[test]
fn node_objection_reroot_line_for_line() {
    let record = json::vector("node/node-objection-reroot");
    let definitions: Vec<String> = record
        .get("definitions (the form of a re-root case file)")
        .list()
        .iter()
        .map(|l| l.text().to_string())
        .collect();
    let kb = Kb::new(&definitions);
    let hub = kb.hubs[0].1;
    // The reference's bytes, by the name a log line gives each: `obj:sn@s1` is the
    // frame "objection sn (… by s1)", and `r1` is "re-root r1".
    let mut bytes: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let Json::Object(frames) = record.get("frames") else {
        panic!("the record's frames");
    };
    for (key, value) in frames {
        let words: Vec<&str> = key.split(' ').collect();
        let name = match words[0] {
            "objection" => {
                let by = key
                    .rsplit("by ")
                    .next()
                    .expect("who made it")
                    .trim_end_matches(')');
                format!("obj:{}@{by}", words[1])
            }
            "re-root" => words[1].to_string(),
            other => panic!("a frame the replay does not know: {other}"),
        };
        bytes.insert(name, json::unhex(value.text()));
    }
    // Three members of that network, each its own machine.
    let chain = Machine::start(&P, kb.chain.clone(), None).expect("a machine");
    let hubs: Vec<PeerId> = kb.hubs.iter().map(|(_, id)| *id).collect();
    let members: Vec<PeerId> = chain
        .log()
        .state()
        .members
        .iter()
        .filter(|m| m.role != 5 && !hubs.contains(&m.peer_id))
        .map(|m| m.peer_id)
        .collect();
    assert!(
        !members.is_empty(),
        "the network has a member that is no hub"
    );
    let mut hosts: BTreeMap<String, Host> = BTreeMap::new();
    let mut log: Vec<String> = Vec::new();
    let mut flights: Vec<(String, String, u8, String)> = Vec::new();
    let want: Vec<String> = record
        .get("log")
        .list()
        .iter()
        .map(|l| l.text().to_string())
        .collect();
    // The record's own inputs are its `SESSION` lines, the `> SEND` lines of `h` (the
    // script) and `RUN`: they are read from its log, in order. Everything else is
    // written from the nodes.
    for line in &want {
        let words: Vec<&str> = line.split(' ').collect();
        match words[0] {
            "SESSION" => {
                let name = words[2].to_string();
                let me = members[hosts.len() % members.len()];
                let mut disk = BTreeMap::new();
                disk.insert(FileId::State, files::state(&P, &chain.saved()));
                let mut host = Host::new(Role::Member, me, disk);
                host.start();
                assert!(host.ready.is_some(), "{name}: {:?}", host.alarms);
                host.session_up(hub, 1);
                hosts.insert(name, host);
                log.push(line.clone());
            }
            ">" if words[1] == "SEND" && words[3] == "h" => {
                let ctype = match words[5] {
                    "OBJECTION" => OBJECTION,
                    "ENTRY" => ENTRY,
                    other => panic!("a frame the script does not send: {other}"),
                };
                flights.push((
                    words[2].to_string(),
                    words[4].to_string(),
                    ctype,
                    words[6].to_string(),
                ));
                log.push(line.clone());
            }
            "RUN" => {
                log.push(line.clone());
                for (fid, to, ctype, name) in std::mem::take(&mut flights) {
                    log.push(format!("DELIVER {fid}"));
                    let host = hosts.get_mut(&to).expect("a machine of the record");
                    let before = host.node.machine().expect("running").log().last_reroot();
                    let was = objected(host);
                    host.frame(hub, 1, ctype, &bytes[&name]);
                    let after = host.node.machine().expect("running").log().last_reroot();
                    if ctype == ENTRY {
                        if after == before {
                            assert!(
                                host.node.machine().expect("running").held().is_empty(),
                                "{to}: a re-root held is no line of this record"
                            );
                            log.push(format!("> REFUSE {to} {name}"));
                            continue;
                        }
                        assert_eq!(after, kb.id_of[&name], "{to}: its base is {name}");
                        log.push(format!("> APPLY {to} {name}"));
                    }
                    let now = objected(host);
                    log.push(format!("> OBJECTED {to} {now}"));
                    let _ = was;
                }
            }
            // Every other line of the record is one the nodes must have written.
            _ => {}
        }
    }
    let ours: Vec<&str> = log.iter().map(|l| bare(l)).collect();
    let theirs: Vec<&str> = want.iter().map(|l| bare(l)).collect();
    let at = ours
        .iter()
        .zip(&theirs)
        .position(|(a, b)| a != b)
        .unwrap_or(ours.len().min(theirs.len()));
    assert!(
        ours == theirs,
        "line {} differs.\n  the record: {:?}\n  the nodes:  {:?}\n  before it:  {:?}",
        at + 1,
        theirs.get(at),
        ours.get(at),
        &ours[at.saturating_sub(4)..at]
    );
    // "at the end": each machine's base, what is objected, and the objections it holds.
    let end = record.get("at the end");
    for (name, host) in &hosts {
        let machine = host.node.machine().expect("running");
        let said = end.get(name);
        assert_eq!(
            machine.log().last_reroot(),
            kb.id_of[said.get("base").text()],
            "{name}: its base"
        );
        assert_eq!(objected(host), said.get("objected").text(), "{name}");
        let mut held: Vec<String> = machine
            .objections()
            .iter()
            .map(|o| {
                let encoded = Objection::encode(o);
                bytes
                    .iter()
                    .find(|(_, b)| **b == encoded)
                    .map(|(n, _)| n.clone())
                    .expect("an objection of the record")
            })
            .collect();
        held.sort();
        let mut theirs: Vec<String> = said
            .get("objections held")
            .list()
            .iter()
            .map(|l| l.text().to_string())
            .collect();
        theirs.sort();
        assert_eq!(held, theirs, "{name}: the objections it holds");
    }
    assert_eq!(hosts.len(), 3);
}
