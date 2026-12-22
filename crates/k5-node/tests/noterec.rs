//! The reference's record of a suspension notice crossing three machines, replayed
//! line for line on real nodes: `vectors/control/ref/node/node-notice.json`.
//!
//! alpha, the hub and charlie are [`Node`](k5node::Node)s on CV2's e1; the notice `n1`
//! is THE REFERENCE'S BYTES, from the record.
//!
//! The record's lines that do not begin with ">" drive the replay: `SESSION` names a
//! session (the sessions come up before the first line is compared, and what they
//! start, each side's HEAD, is delivered first and writes nothing: the record starts
//! from sessions that predate it); `ISSUE alpha n1` is the admin's tool giving the
//! notice to alpha's node as a file; after `RUN` every frame in flight is delivered,
//! oldest first, and the `DELIVER` lines are the replay's own. Every line that begins
//! with ">" is written FROM WHAT THE NODES DID:
//! - `> ACT <machine> n1`: the node counted a notice acted on;
//! - `> PASSON <machine> n1`: the machine's line for "it passes the notice on to every
//!   session but the one it came on". It is written when the node acted on the notice;
//!   the frames it then sent are the `> SEND` lines that follow, and there are none at
//!   charlie, whose one session is the one the notice came on;
//! - `> SEND fN <from> <to> SUSPENSION n1`: a frame the node sent, with the record's
//!   bytes;
//! - `> CUT hub bravo`: the hub told its daemon that bravo is suspended (its door:
//!   no data, no relayed path).
//!
//! Two lines end in the reference's own remark and are read without it: `ISSUE alpha n1
//! (…)` and `> CUT hub bravo: …`.

#[path = "../../k5-roster/tests/judge/mod.rs"]
mod judge;
mod sim;

use judge::json;
use k5control::file::Message;
use k5node::{Input, PeerId, Role};
use sim::Host;
use sim::setup::{disk, member, started, world};

const SUSPENSION: u8 = 0x15;

fn bare(line: &str) -> String {
    let line = line.split(" (").next().unwrap_or(line);
    match line.strip_prefix("> CUT ") {
        Some(rest) => format!("> CUT {}", rest.split(':').next().unwrap_or(rest)),
        None => line.to_string(),
    }
}

#[test]
fn node_notice_line_for_line_on_three_real_nodes() {
    let record = json::vector("node/node-notice");
    let n1 = record.get("notice").get("n1").bytes();
    let want: Vec<String> = record
        .get("log")
        .list()
        .iter()
        .map(|l| l.text().to_string())
        .collect();
    let kc = world(&["HUBS 1"]);
    let hub_id = kc.world.state.hubs[0].peer_id;
    assert_eq!(kc.world.state.hubs.len(), 1, "CV2's e1 has one hub");
    let bravo = member(&kc, "bravo");
    let names = ["alpha", "hub", "charlie"];
    let ids: [PeerId; 3] = [member(&kc, "alpha"), hub_id, member(&kc, "charlie")];
    let mut hosts: Vec<Host> = names
        .iter()
        .zip(ids)
        .map(|(name, id)| {
            let role = if *name == "hub" {
                Role::Hub
            } else {
                Role::Member
            };
            let host = started(role, id, disk(&kc, Some((1000, 1000))));
            assert!(host.ready.is_some(), "{name}: {:?}", host.alarms);
            host
        })
        .collect();
    let at = |name: &str| names.iter().position(|n| *n == name).expect("a machine");
    let name_of = |id: &PeerId| -> &'static str {
        ids.iter()
            .position(|i| i == id)
            .map_or("a machine that is not in the record", |i| names[i])
    };
    // Frames in flight: number, from, to, type, body.
    let mut flight: Vec<(usize, usize, usize, u8, Vec<u8>)> = Vec::new();
    let mut fid = 0usize;
    let mut got: Vec<String> = Vec::new();
    // What a machine sent since it was last looked at, put in flight in ascending order
    // of the receiver's name (the record's order). `quiet`: nothing is written.
    let step = |hosts: &mut Vec<Host>,
                from: usize,
                quiet: bool,
                fid: &mut usize,
                flight: &mut Vec<(usize, usize, usize, u8, Vec<u8>)>,
                got: &mut Vec<String>| {
        let mut sent: Vec<(&'static str, u8, Vec<u8>)> = std::mem::take(&mut hosts[from].sent)
            .into_iter()
            .map(|(to, ctype, body)| (name_of(&to), ctype, body))
            .collect();
        sent.sort_by_key(|(to, _, _)| *to);
        for (to, ctype, body) in sent {
            *fid += 1;
            if !quiet {
                let what = if ctype == SUSPENSION && body == n1 {
                    "SUSPENSION n1".to_string()
                } else {
                    format!("a frame of type {ctype:#04x}")
                };
                got.push(format!("> SEND f{fid} {} {to} {what}", names[from]));
            }
            flight.push((*fid, from, at(to), ctype, body));
        }
    };
    // The sessions of the record, which predate it: up at both ends, and what they
    // start is delivered, writing nothing.
    let sessions: Vec<(usize, usize)> = want
        .iter()
        .filter_map(|l| l.strip_prefix("SESSION "))
        .map(|pair| {
            let (a, b) = pair.split_once(' ').expect("two machines");
            (at(a), at(b))
        })
        .collect();
    assert_eq!(sessions.len(), 2);
    for (n, (a, b)) in sessions.iter().enumerate() {
        let session = n as u32 + 1;
        hosts[*a].session_up(ids[*b], session);
        hosts[*b].session_up(ids[*a], session);
        step(&mut hosts, *a, true, &mut fid, &mut flight, &mut got);
        step(&mut hosts, *b, true, &mut fid, &mut flight, &mut got);
    }
    let session_of = |a: usize, b: usize| -> u32 {
        sessions
            .iter()
            .position(|(x, y)| (*x, *y) == (a, b) || (*x, *y) == (b, a))
            .expect("a session of the record") as u32
            + 1
    };
    while !flight.is_empty() {
        let (_, from, to, ctype, body) = flight.remove(0);
        hosts[to].frame(ids[from], session_of(from, to), ctype, &body);
        step(&mut hosts, to, true, &mut fid, &mut flight, &mut got);
    }
    fid = 0;
    // What a machine did at an input: the lines, in the record's order.
    let did = |hosts: &mut Vec<Host>,
               m: usize,
               acted_before: u64,
               cut_before: bool,
               fid: &mut usize,
               flight: &mut Vec<(usize, usize, usize, u8, Vec<u8>)>,
               got: &mut Vec<String>| {
        if hosts[m].node.counts().notices_acted > acted_before {
            got.push(format!("> ACT {} n1", names[m]));
            got.push(format!("> PASSON {} n1", names[m]));
        }
        step(hosts, m, false, fid, flight, got);
        // A hub tells its daemon the member is suspended: its door.
        let cut = hosts[m]
            .admits
            .get(&bravo)
            .is_some_and(|(suspended, _)| *suspended);
        if names[m] == "hub" && cut && !cut_before {
            got.push("> CUT hub bravo".to_string());
        }
    };
    let cut_at = |hosts: &Vec<Host>, m: usize| {
        hosts[m]
            .admits
            .get(&bravo)
            .is_some_and(|(suspended, _)| *suspended)
    };
    for line in &want {
        if line.starts_with('>') || line.starts_with("DELIVER f") {
            continue;
        }
        if line.starts_with("SESSION ") {
            got.push(line.clone());
        } else if line.starts_with("ISSUE alpha n1") {
            got.push(bare(line));
            let m = at("alpha");
            let (acted, cut) = (hosts[m].node.counts().notices_acted, cut_at(&hosts, m));
            let messages = [Message {
                ctype: SUSPENSION,
                body: n1.clone(),
            }];
            hosts[m].give(Input::Imported {
                id: 1,
                messages: &messages,
            });
            did(&mut hosts, m, acted, cut, &mut fid, &mut flight, &mut got);
        } else if line == "RUN" {
            got.push(line.clone());
            while !flight.is_empty() {
                let (n, from, to, ctype, body) = flight.remove(0);
                got.push(format!("DELIVER f{n}"));
                let (acted, cut) = (hosts[to].node.counts().notices_acted, cut_at(&hosts, to));
                hosts[to].frame(ids[from], session_of(from, to), ctype, &body);
                did(&mut hosts, to, acted, cut, &mut fid, &mut flight, &mut got);
            }
        } else {
            panic!("a line of the record this replay does not know: {line}");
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
        "line {} differs.\n  the record: {:?}\n  the nodes:  {:?}\n\nTHE NODES' WHOLE LOG:\n{}\n",
        first + 1,
        theirs.get(first),
        got.get(first),
        got.join("\n")
    );
    // At the end: bravo is admitted nowhere, and the notice is in force at each.
    for (m, name) in names.iter().enumerate() {
        let admitted = match hosts[m].admits.get(&bravo) {
            // A hub keeps a suspended member's one door: that is not admission.
            Some((suspended, _)) => !*suspended,
            None => false,
        };
        assert!(!admitted, "{name}: bravo is still admitted");
        let machine = hosts[m].node.machine().expect("running");
        assert_eq!(machine.notices().len(), 1, "{name}: one notice in force");
        assert_eq!(machine.out(), [bravo], "{name}: bravo is out");
    }
}

// ---------------------------------------------------------------------------------
// `vectors/control/ref/node/node-pass.json`, whole: bravo (the holder), alpha and
// charlie are real nodes on CV2's e1, and the two passes are the record's bytes.
//
// The record's lines that do not begin with ">" drive the replay: `SESSION bravo
// alpha` (up at both ends); `NO SESSION bravo charlie` (checked at both: neither holds
// an admission for the other; the line is written); `FILE bravo <pass>` (the pass is
// given to bravo's node as a file); after `RUN` every frame in flight is delivered,
// oldest first, and the DELIVER lines are the replay's own. Written FROM WHAT THE
// NODES DID:
// - `> TAKE FILE bravo <pass> (holder; dur <n>)`: bravo's node said it took the file;
//   the seconds are the pass's own;
// - `> SEND fN bravo <to> PASS <pass>`: a PASS frame bravo's node sent, with the
//   record's bytes;
// - `> PASSED alpha <pass>`: alpha's count of passes accepted;
// - `> ADMIT charlie bravo no`: charlie's node holds no admission for bravo.
// Remarks in brackets at the end of `NO SESSION`, `FILE` and `> ADMIT` lines are the
// reference's and are not compared.
// ---------------------------------------------------------------------------------

#[test]
fn node_pass_whole_line_for_line_on_three_real_nodes() {
    use k5control::objects::Pass;
    const PASS: u8 = 0x16;
    let record = json::vector("node/node-pass");
    let want: Vec<String> = record
        .get("log")
        .list()
        .iter()
        .map(|l| l.text().to_string())
        .collect();
    let kc = world(&["HUBS 1"]);
    let (alpha_id, bravo_id, charlie_id) = (
        member(&kc, "alpha"),
        member(&kc, "bravo"),
        member(&kc, "charlie"),
    );
    let mut alpha = started(Role::Member, alpha_id, disk(&kc, Some((1000, 1000))));
    let mut bravo = started(Role::Member, bravo_id, disk(&kc, Some((1000, 1000))));
    let charlie = started(Role::Member, charlie_id, disk(&kc, Some((1000, 1000))));
    let passes = record.get("pass");
    let name_of = |bytes: &[u8]| -> String {
        ["p1", "p2"]
            .iter()
            .find(|n| passes.get(n).bytes() == bytes)
            .map_or_else(
                || "a pass that is not the record's".to_string(),
                |n| n.to_string(),
            )
    };
    let mut got: Vec<String> = Vec::new();
    let mut flight: Vec<(usize, Vec<u8>)> = Vec::new();
    let mut fid = 0usize;
    for line in &want {
        if line == "SESSION bravo alpha" {
            alpha.session_up(bravo_id, 1);
            bravo.session_up(alpha_id, 1);
            alpha.sent.clear();
            bravo.sent.clear();
            got.push(line.clone());
        } else if line.starts_with("NO SESSION bravo charlie") {
            assert!(!charlie.admits.contains_key(&bravo_id), "at charlie");
            assert!(!bravo.admits.contains_key(&charlie_id), "at bravo");
            got.push(bare(line));
        } else if let Some(rest) = line.strip_prefix("FILE bravo ") {
            got.push(bare(line));
            let name = rest.split(' ').next().expect("a pass");
            let bytes = passes.get(name).bytes();
            let before = bravo.answers.len();
            let messages = [Message {
                ctype: PASS,
                body: bytes.clone(),
            }];
            bravo.give(Input::Imported {
                id: 3,
                messages: &messages,
            });
            let said = format!("{:?}", bravo.answers[before].1);
            if said.contains("taken: this machine is the pass's holder") {
                let dur = Pass::decode(&bytes).expect("a pass").dur;
                got.push(format!("> TAKE FILE bravo {name} (holder; dur {dur})"));
            } else {
                got.push(format!("> REFUSE FILE bravo {name}: {said}"));
            }
            for (to, ctype, body) in std::mem::take(&mut bravo.sent) {
                assert_eq!(ctype, PASS, "bravo sends nothing but its pass");
                let to = if to == alpha_id {
                    "alpha"
                } else {
                    "a machine that is not alpha"
                };
                fid += 1;
                got.push(format!("> SEND f{fid} bravo {to} PASS {}", name_of(&body)));
                flight.push((fid, body));
            }
        } else if line == "RUN" {
            got.push(line.clone());
            for (n, body) in std::mem::take(&mut flight) {
                got.push(format!("DELIVER f{n}"));
                let before = alpha.node.counts();
                alpha.frame(bravo_id, 1, PASS, &body);
                let after = alpha.node.counts();
                if after.passes_accepted > before.passes_accepted {
                    got.push(format!("> PASSED alpha {}", name_of(&body)));
                }
                if after.passes_refused > before.passes_refused {
                    got.push(format!("> REFUSE alpha {}", name_of(&body)));
                }
            }
        } else if line.starts_with("> ADMIT charlie bravo") {
            got.push(format!(
                "> ADMIT charlie bravo {}",
                if charlie.admits.contains_key(&bravo_id) {
                    "yes"
                } else {
                    "no"
                }
            ));
        } else if line.starts_with('>') || line.starts_with("DELIVER f") {
            // A line written above from what the nodes did, or the logs differ.
        } else {
            panic!("a line of the record this replay does not know: {line}");
        }
    }
    // The TAKE lines are compared whole; the three kinds named in the header without
    // their remark.
    let theirs: Vec<String> = want
        .iter()
        .map(|l| {
            if l.starts_with("> TAKE FILE ") {
                l.clone()
            } else {
                bare(l)
            }
        })
        .collect();
    assert_eq!(got, theirs, "the nodes (left) and the record (right)");
    // At the end: bravo holds both passes; alpha honours one, the record's id; charlie
    // none.
    let end = record.get("at the end");
    let held: Vec<String> = bravo
        .node
        .machine()
        .expect("running")
        .own_passes()
        .iter()
        .map(|(_, _, bytes)| name_of(bytes))
        .collect();
    let theirs: Vec<String> = end
        .get("bravo (the holder)")
        .get("holds")
        .list()
        .iter()
        .map(|p| p.text().to_string())
        .collect();
    assert_eq!(held, theirs);
    let honoured: Vec<String> = alpha
        .node
        .machine()
        .expect("running")
        .passes()
        .iter()
        .map(|id| json::hex(id))
        .collect();
    let theirs: Vec<String> = end
        .get("alpha")
        .get("passes")
        .list()
        .iter()
        .map(|p| p.text().to_string())
        .collect();
    assert_eq!(honoured, theirs);
    assert!(end.get("charlie").get("passes").list().is_empty());
    assert!(charlie.node.machine().expect("running").passes().is_empty());
    assert!(
        alpha.admits[&bravo_id].1.direct,
        "a pass honoured: direct data"
    );
}
