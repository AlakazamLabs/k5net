//! The twenty-seven re-root cases (`vectors/control/tier2/t2-kb-*`): the four steps, the
//! held forms and their holds, vetoes, a signer's objection, the hubs' answers, and a
//! peer's `HEAD`. For each case the harness builds the real signed objects, gives them
//! to `k5roster::reroot::Machine` as the case's events say, prints the log in the
//! case's format, and requires it to equal the case's own trace, line for line, and the
//! machine to end as the case says. The full logs (every `TICK` line) are also written
//! out (to `K5_ROSTER_LOGS`, if set) for the model's monitor to judge as an outside
//! program (`scripts/check.sh`).

mod judge;

use std::collections::BTreeMap;

use judge::json::{self, Json};
use judge::rerootcase::{Kb, key_record, key_sign, lines, signer};
use judge::{P, hybrid};
use k5control::entry::{CarriedVeto, Change, SignedEntry};
use k5control::objects::{Objection, Veto};
use k5control::state::Malformed;
use k5roster::reroot::{Did, Machine, NotTaken, Refusal};

/// What one run of a case wrote and where its machines ended.
struct Ran {
    kb: Kb,
    /// Every line, each `TICK` its own.
    full: Vec<String>,
    /// The same with each run of `TICK` lines summarised as a case's `trace` does.
    short: Vec<String>,
    machines: BTreeMap<String, Machine>,
}

/// Runs one case. With `restarts`, each machine is stopped and started again from what
/// it saved after every event but one hub's answer.
fn run(case_file: &Json, restarts: bool) -> Ran {
    let definitions = lines(case_file.get("definitions"));
    let kb = Kb::new(&definitions);
    let mut machines: BTreeMap<String, Machine> = BTreeMap::new();
    for line in &definitions {
        let words: Vec<&str> = line.split(' ').collect();
        if words[0] == "BASE" {
            assert_eq!(words[2], "e0");
            let machine = Machine::start(&P, kb.chain.clone(), None).expect("a machine");
            machines.insert(words[1].to_string(), machine);
        }
    }
    // The hubs of a case that names them are machines too: each holds what it is given.
    let mut hubs: BTreeMap<String, Machine> = BTreeMap::new();
    if kb.hubs.len() > 1 {
        for (name, id) in &kb.hubs {
            let hub = Machine::start(&P, kb.chain.clone(), Some(*id)).expect("a hub");
            hubs.insert(name.clone(), hub);
        }
    }
    let mut full: Vec<String> = Vec::new();
    let mut short: Vec<String> = Vec::new();
    // What the one hub of a case without a HUBLIST holds.
    let mut published: Vec<Vec<u8>> = Vec::new();
    let mut published_objections: Vec<Vec<u8>> = Vec::new();
    let mut veto_text: BTreeMap<Vec<u8>, String> = BTreeMap::new();
    for event in lines(case_file.get("events")) {
        let words: Vec<&str> = event.split(' ').collect();
        let mut wrote: Vec<String> = Vec::new();
        if words[0] == "PUBLISH" {
            wrote.push(event.clone());
            if let Some(id) = words[1].strip_prefix("obj:") {
                let (id, key) = id.split_once('@').expect("obj:<id>@<key>");
                published_objections.push(kb.objection(id, &signer(key)));
            } else if let Some((hub, text)) = words[1].split_once(':') {
                let bytes = kb.veto(text);
                veto_text.insert(bytes.clone(), text.to_string());
                let did = hubs.get_mut(hub).expect("a hub").give_veto(&P, &bytes);
                if did.iter().any(|d| matches!(d, Did::VetoKept(_))) {
                    for (other, _) in kb.hubs.iter().filter(|(other, _)| other != hub) {
                        wrote.push(format!("> PASS {hub} {other}:{text}"));
                    }
                }
            } else {
                published.push(kb.veto(words[1]));
            }
            full.extend(wrote.iter().cloned());
            short.extend(wrote);
            continue;
        }
        let m = words[0];
        let machine = machines.get_mut(m).expect("a machine");
        match words[1] {
            "TICKS" => {
                let mut ticks = 0u64;
                for _ in 0..words[2].parse::<u64>().expect("a count") {
                    // A machine with no hold running has nothing to time.
                    if machine.timing() {
                        machine.tick(1);
                        ticks += 1;
                        full.push(format!("TICK {m}"));
                    }
                }
                match ticks {
                    0 => {}
                    1 => short.push(format!("TICK {m}")),
                    n => {
                        short.push(format!("# {n} TICK {m} lines (one a second), and in them:"));
                        short.push("# (nothing)".to_string());
                    }
                }
            }
            "DELIVER" => {
                let did = machine.give(&P, &kb.bytes[words[2]]);
                // Its own head, or a re-root it is holding: not even this line.
                if !did.is_empty() {
                    wrote.push(format!("DELIVER {m} {}", words[2]));
                    wrote.extend(kb.answers(m, &did));
                }
            }
            "HUBS" => {
                wrote.push(format!("HUBS {m}"));
                let did = machine.hub_answer(&P, &kb.hubs[0].1, &published, &published_objections);
                wrote.extend(kb.answers(m, &did));
            }
            "ASK" => {
                let hub = words[2];
                let vetoes: Vec<Vec<u8>> = if kb.hostile.iter().any(|h| h == hub) {
                    Vec::new()
                } else {
                    hubs[hub].vetoes().iter().map(Veto::encode).collect()
                };
                let named: Vec<&str> = vetoes.iter().map(|v| veto_text[v].as_str()).collect();
                let list = if named.is_empty() {
                    "-".to_string()
                } else {
                    named.join(",")
                };
                wrote.push(format!("ASK {m} {hub} {list}"));
                let id = kb
                    .hubs
                    .iter()
                    .find(|(name, _)| name == hub)
                    .expect("a hub")
                    .1;
                let did = machine.hub_answer(&P, &id, &vetoes, &[]);
                wrote.extend(kb.answers(m, &did));
            }
            "VETO" => {
                wrote.push(format!("VETO {m} {}", words[2]));
                let did = if let Some(id) = words[2].strip_prefix("obj:") {
                    let (id, key) = id.split_once('@').expect("obj:<id>@<key>");
                    machine.give_objection(&P, &kb.objection(id, &signer(key)))
                } else {
                    machine.give_veto(&P, &kb.veto(words[2]))
                };
                wrote.extend(kb.answers(m, &did));
            }
            "BADOBJ" => {
                wrote.push(format!("BADOBJ {m} {}", words[2]));
                // By a signer key that is not the base's (seed 4F).
                let did = machine.give_objection(&P, &kb.objection(words[2], &hybrid(0x4F)));
                assert!(matches!(did[..], [Did::NotTaken(_)]), "{did:?}");
            }
            "RESTART" => {
                wrote.push(format!("RESTART {m}"));
                let saved = machine.saved();
                *machine = Machine::restore(&P, &saved, None).expect("what it saved restores");
                assert_eq!(
                    machine.saved(),
                    saved,
                    "restored, it would save the same again"
                );
            }
            "HEAD" => {
                let fetched = words[3] == "True";
                wrote.push(format!(
                    "HEAD {m} {} {}",
                    words[2],
                    if fetched { "fetched" } else { "unfetched" }
                ));
                let id = kb.id_of[words[2]];
                let mut did = machine.peer_last_reroot(&id);
                if did == [Did::Want(id)] {
                    if fetched {
                        // What a delivery of the bytes writes, then the HEAD's own.
                        did = machine.give(&P, &kb.bytes[words[2]]);
                        did.extend(machine.peer_last_reroot(&id));
                    } else {
                        did = machine.not_fetched(&id);
                    }
                }
                wrote.extend(kb.answers(m, &did));
            }
            other => panic!("no event {other}"),
        }
        if kb.members && wrote.len() > 1 {
            wrote.push(kb.admit(m, machine));
        }
        full.extend(wrote.iter().cloned());
        short.extend(wrote);
        // Not after one hub's answer: the answers that have come since a hold ended are
        // in memory only, and a machine that restarts asks every hub again (§4.3).
        if restarts && words[1] != "ASK" {
            let saved = machine.saved();
            *machine = Machine::restore(&P, &saved, None).expect("what it saved restores");
            assert_eq!(
                machine.saved(),
                saved,
                "restored, it would save the same again"
            );
        }
    }
    Ran {
        kb,
        full,
        short,
        machines,
    }
}

/// Where the first difference between a log and a case's trace is, if any.
fn difference(name: &str, got: &[String], want: &[String]) -> Option<String> {
    if got == want {
        return None;
    }
    let at = got
        .iter()
        .zip(want)
        .position(|(a, b)| a != b)
        .unwrap_or(got.len().min(want.len()));
    Some(format!(
        "{name}: line {at}: wrote {:?}, the case has {:?}",
        got.get(at),
        want.get(at)
    ))
}

#[test]
fn the_reroot_cases_line_for_line() {
    let logs_dir = std::env::var_os("K5_ROSTER_LOGS");
    let mut failed = Vec::new();
    for n in 1..=28 {
        let name = format!("t2-kb-{n:02}");
        let case_file = json::case(&format!("tier2/{name}"));
        let ran = run(&case_file, false);
        if let Some(dir) = &logs_dir {
            // For the monitor: the definitions, then the log with every line.
            let mut text = lines(case_file.get("definitions")).join("\n");
            text.push('\n');
            text.push_str(&ran.full.join("\n"));
            text.push('\n');
            let path = std::path::Path::new(dir).join(format!("{name}.log"));
            std::fs::write(&path, text).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        }
        failed.extend(difference(
            &name,
            &ran.short,
            &lines(case_file.get("trace")),
        ));
        // Where each machine ends.
        for (m, machine) in &ran.machines {
            let end = case_file.get("at the end").get(m);
            let named = |ids: &[[u8; 32]]| -> Vec<String> {
                ids.iter().map(|id| ran.kb.name(id).to_string()).collect()
            };
            let got = (
                ran.kb.name(&machine.log().last_reroot()).to_string(),
                ran.kb.name(&machine.log().head()).to_string(),
                named(&machine.held()),
                named(machine.dropped()),
            );
            let want = (
                end.get("last re-root").text().to_string(),
                end.get("head").text().to_string(),
                lines(end.get("holds (held re-roots)")),
                lines(end.get("dropped for good")),
            );
            if got != want {
                failed.push(format!("{name}: {m} ends {got:?}, the case has {want:?}"));
            }
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

#[test]
fn restarted_after_every_event_the_reroot_logs_are_the_same() {
    // What a machine saves is enough: stopped and started from it after each event (a
    // hold goes on from where it was saved), it writes the same log to the end.
    let mut failed = Vec::new();
    for n in 1..=28 {
        let name = format!("t2-kb-{n:02}");
        let case_file = json::case(&format!("tier2/{name}"));
        let ran = run(&case_file, true);
        failed.extend(difference(
            &name,
            &ran.short,
            &lines(case_file.get("trace")),
        ));
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

#[test]
fn the_harness_builds_the_references_objects() {
    // The reference's own bytes for eight of the cases: the world each stands on, every
    // re-root, veto and objection. The harness, which shares no code with it, builds
    // the same bytes; so what the machine is given in the tests above is what the
    // reference means by each name.
    for (n, objects) in [
        (3, &["thief", "veto t3@e0@t1"][..]),
        (5, &["ht"]),
        (7, &["ht", "keep", "veto t3@e0@t1"]),
        (8, &["ht", "drop", "veto t3@e0@t1"]),
        (11, &["alone", "with", "one", "veto rk@e0@t1"]),
        (14, &["sn", "objection obj:sn@s1", "bad objection sn"]),
        (18, &["co", "veto t3@e0@t1"]),
        (23, &["h1", "veto t1@e0@t2"]),
    ] {
        let name = format!("t2-kb-{n:02}");
        let case_file = json::case(&format!("tier2/{name}"));
        let kb = Kb::new(&lines(case_file.get("definitions")));
        let theirs = json::vector(&format!("tier2-kb/{name}"));
        json::same(
            &format!("{name}: network_id"),
            &kb.network,
            theirs.get("network_id"),
        );
        let objects_of = theirs.get("objects");
        json::same(
            &format!("{name}: e0"),
            &kb.bytes["e0"],
            objects_of.get("e0").get("signed_entry"),
        );
        for object in objects {
            let what = format!("{name}: {object}");
            let theirs = objects_of.get(object);
            if let Some(text) = object.strip_prefix("veto ") {
                json::same(&what, &kb.veto(text), theirs.get("bytes"));
            } else if object.starts_with("objection ") {
                json::same(
                    &what,
                    &kb.objection("sn", &signer("s1")),
                    theirs.get("bytes"),
                );
            } else if object.starts_with("bad objection ") {
                json::same(
                    &what,
                    &kb.objection("sn", &hybrid(0x4F)),
                    theirs.get("bytes"),
                );
            } else {
                json::same(&what, &kb.bytes[*object], theirs.get("signed_entry"));
                json::same(&what, &kb.id_of[*object], theirs.get("entry_id"));
            }
        }
    }
}

fn defs(lines: &[&str]) -> Vec<String> {
    lines.iter().map(|l| l.to_string()).collect()
}

#[test]
fn a_reroot_ends_a_freeze_and_closes_what_is_off_its_path() {
    // §4.3, "Then": two entries on one parent freeze the machine; a two-token re-root
    // built on x1 is applied whatever branch the machine is on; the freeze ends; x2
    // (above its `prev`) and y1 (the other branch) are closed, and x1 stays.
    let kb = Kb::new(&defs(&[
        "DEF e0 0 - s1 t1,t2,t3 s1,s2",
        "ORD x1 e0 1 s1",
        "ORD y1 e0 1 s1",
        "ORD x2 x1 2 s1",
        "DEF r 50 t1,t2 s1 t1,t2,t3 s1,s2 x1",
    ]));
    let mut m = Machine::start(&P, kb.chain.clone(), None).expect("a machine");
    for name in ["x1", "x2", "y1"] {
        m.give(&P, &kb.bytes[name]);
    }
    assert_eq!(m.log().frozen(), Some(kb.id_of["e0"]), "two bodies on e0");
    assert_eq!(m.log().head(), kb.id_of["x2"]);
    assert_eq!(m.give(&P, &kb.bytes["r"]), [Did::Apply(kb.id_of["r"])]);
    assert_eq!(m.log().frozen(), None);
    assert_eq!(m.log().head(), kb.id_of["r"]);
    assert_eq!(m.log().last_reroot(), kb.id_of["r"]);
    assert!(m.log().holds(&kb.id_of["x1"]), "on its path");
    assert!(!m.log().holds(&kb.id_of["x2"]) && !m.log().holds(&kb.id_of["y1"]));
    assert_eq!(*m.log().state(), kb.states["r"]);
    // What it saved starts again as the same machine.
    let saved = m.saved();
    let again = Machine::restore(&P, &saved, None).expect("restores");
    assert_eq!(again.saved(), saved);
    assert_eq!(again.log().last_reroot(), kb.id_of["r"]);
    // The re-root given again: nothing. An entry it closed, given again, is judged
    // as any entry on a parent below the last re-root is (the log's rule): the head
    // and the state do not move, and the machine is not frozen by it.
    assert!(m.give(&P, &kb.bytes["r"]).is_empty());
    m.give(&P, &kb.bytes["x2"]);
    assert_eq!(
        m.log().head(),
        kb.id_of["r"],
        "a closed entry does not come back"
    );
    assert_eq!(m.log().frozen(), None);
    assert_eq!(*m.log().state(), kb.states["r"]);
}

#[test]
fn a_hub_counts_itself_and_needs_enough_others_for_more_than_half_of_the_list() {
    // §4.3, "When a hold ends" (draft 61): a hub whose own hold ends counts what it
    // holds itself as one whole answer. With three hubs it needs ONE other.
    let kb = Kb::new(&defs(&[
        "DEF e0 0 - s1 t1,t2,t3 s1,s2",
        "DEF ht 7 t3 s1 t3,tx s1,s2",
        "HUBLIST h1 h2 h3",
    ]));
    let [h1, h2, h3] = [kb.hubs[0].1, kb.hubs[1].1, kb.hubs[2].1];
    let mut m = Machine::start(&P, kb.chain.clone(), Some(h1)).expect("a hub");
    assert!(matches!(
        m.give(&P, &kb.bytes["ht"])[..],
        [Did::Hold(..), Did::HeldAlarm(_)]
    ));
    // An answer before the hold has ended is not one "since the hold ended".
    m.tick(86_399);
    assert!(m.hub_answer(&P, &h2, &[], &[]).is_empty());
    assert!(m.hub_answer(&P, &h3, &[], &[]).is_empty());
    m.tick(1);
    assert!(!m.timing());
    // Itself alone is one of three: nothing is ready.
    assert!(m.holds_ready(&P).is_empty());
    assert!(m.hub_answer(&P, &h1, &[], &[]).is_empty(), "its own answer");
    assert!(
        m.hub_answer(&P, &[0x77; 16], &[], &[]).is_empty(),
        "no hub of the list"
    );
    assert!(!m.hub_counted(&h2));
    // One other: with itself, two of three.
    assert_eq!(
        m.hub_answer(&P, &h2, &[], &[]),
        [Did::Apply(kb.id_of["ht"])]
    );
    // A machine that is no hub needs two of the three.
    let mut m = Machine::start(&P, kb.chain.clone(), None).expect("a machine");
    m.give(&P, &kb.bytes["ht"]);
    m.tick(86_400);
    assert!(m.holds_ready(&P).is_empty());
    assert!(m.hub_answer(&P, &h3, &[], &[]).is_empty());
    assert!(m.hub_counted(&h3) && !m.hub_counted(&h1));
    assert_eq!(
        m.hub_answer(&P, &h1, &[], &[]),
        [Did::Apply(kb.id_of["ht"])]
    );
    // A network's only hub needs nobody: its held re-root is ready when its hold ends.
    // (Before draft 61 it could never be applied: there was no other hub to answer.)
    let kb = Kb::new(&defs(&[
        "DEF e0 0 - s1 t1,t2,t3 s1,s2",
        "DEF ht 7 t3 s1 t3,tx s1,s2",
    ]));
    let only = kb.hubs[0].1;
    let mut m = Machine::start(&P, kb.chain.clone(), Some(only)).expect("a hub");
    m.give(&P, &kb.bytes["ht"]);
    m.tick(86_399);
    assert!(m.holds_ready(&P).is_empty());
    m.tick(1);
    assert_eq!(m.holds_ready(&P), [Did::Apply(kb.id_of["ht"])]);
}

#[test]
fn a_veto_that_is_not_one_for_this_base_by_its_tokens_changes_nothing() {
    let kb = Kb::new(&defs(&[
        "DEF e0 0 - s1 t1,t2,t3 s1,s2",
        "DEF thief 9 t3 s1 t3,tx s1,s2",
        "DEF own 5 t1,t2 s1 t1,t2,t3 s1,s2",
    ]));
    let mut m = Machine::start(&P, kb.chain.clone(), None).expect("a machine");
    m.give(&P, &kb.bytes["thief"]);
    let good = Veto::decode(&kb.veto("t3@e0@t1")).expect("a veto");
    let signed = |mut veto: Veto, by: &str| {
        veto.sig = key_sign(by, b"k5r object", &veto.signed_part());
        veto.encode()
    };
    // For another base: the ordinary entry the cases call e0 is not the base's entry.
    let mut other = good;
    other.base = kb.id_of["e0"];
    assert_eq!(
        m.give_veto(&P, &signed(other, "t1")),
        [Did::NotTaken(NotTaken::Base)]
    );
    // For another network.
    let mut other = good;
    other.network_id[0] ^= 1;
    assert_eq!(
        m.give_veto(&P, &signed(other, "t1")),
        [Did::NotTaken(NotTaken::Network)]
    );
    // By a key that is no token of the base; of a key that is not in its admin list.
    let mut other = good;
    other.by = key_record("t9");
    assert_eq!(
        m.give_veto(&P, &signed(other, "t9")),
        [Did::NotTaken(NotTaken::Keys)]
    );
    let mut other = good;
    other.vetoed = key_record("t9");
    assert_eq!(
        m.give_veto(&P, &signed(other, "t1")),
        [Did::NotTaken(NotTaken::Keys)]
    );
    // A signature that does not verify.
    let mut other = good;
    other.sig[5] ^= 1;
    assert_eq!(
        m.give_veto(&P, &other.encode()),
        [Did::NotTaken(NotTaken::Signature)]
    );
    assert_eq!(m.held(), [kb.id_of["thief"]], "none of them dropped it");
    assert!(m.vetoes().is_empty());
    // The veto itself drops it; a second veto of the same key, by another token, is
    // not saved.
    assert_eq!(
        m.give_veto(&P, &good.encode()),
        [
            Did::VetoKept(key_record("t3")),
            Did::Drop(kb.id_of["thief"])
        ]
    );
    assert!(m.give_veto(&P, &kb.veto("t3@e0@t2")).is_empty());
    // The veto it holds, given again with a broken signature: dropped before the
    // signature is looked at (§8.2), so it is nothing and not 'a bad signature'.
    let mut again = good;
    again.sig[5] ^= 1;
    assert!(m.give_veto(&P, &again.encode()).is_empty());
    assert_eq!(m.vetoes(), [good]);
    // A re-root that keeps both keys and does not LIST the veto ends it (draft 46: the
    // re-root's list is authoritative, whatever objects the machine holds), and a
    // veto for the OLD base is no longer taken: the base is the re-root now.
    assert_eq!(m.give(&P, &kb.bytes["own"]), [Did::Apply(kb.id_of["own"])]);
    assert!(m.vetoes().is_empty(), "the object was for the old base");
    assert!(m.carried_vetoes().is_empty(), "and the re-root lists none");
    assert_eq!(
        m.give_veto(&P, &kb.veto("t2@e0@t1")),
        [Did::NotTaken(NotTaken::Base)]
    );
    assert!(matches!(
        m.give_veto(&P, &kb.veto("t2@own@t1"))[..],
        [Did::VetoKept(_)]
    ));
}

#[test]
fn an_objection_is_saved_and_given_back_and_carries_while_valid() {
    // §5.4: "An objection is kept and carried exactly as a veto is."
    let kb = Kb::new(&defs(&[
        "DEF e0 0 - s1 t1,t2,t3 s1,s2",
        "DEF sn 30 t1,t2 n1 t1,t2,t3 n1,n2",
        "DEF own 5 t1,t2 s1 t1,t2,t3 s1,s2",
    ]));
    let objection = kb.objection("sn", &signer("s2"));
    let mut m = Machine::start(&P, kb.chain.clone(), None).expect("a machine");
    // Before the re-root it names has come: saved all the same (a hub that is given
    // it early must not lose it), and the re-root is refused when it comes, with no
    // alarm.
    let mut early = Machine::start(&P, kb.chain.clone(), None).expect("a machine");
    assert_eq!(
        early.give_objection(&P, &objection),
        [Did::ObjectionKept(kb.id_of["sn"])]
    );
    assert_eq!(early.objections().len(), 1);
    assert_eq!(
        early.give(&P, &kb.bytes["sn"]),
        [Did::Refuse(Some(kb.id_of["sn"]), Refusal::Dropped)]
    );
    assert!(early.held().is_empty());
    // Held first, then the objection: saved, and the re-root dropped.
    m.give(&P, &kb.bytes["sn"]);
    assert_eq!(
        m.give_objection(&P, &objection),
        [
            Did::ObjectionKept(kb.id_of["sn"]),
            Did::Drop(kb.id_of["sn"])
        ]
    );
    // By the base's STANDBY key here; it is what the machine now answers with.
    let held: Vec<Vec<u8>> = m.objections().iter().map(Objection::encode).collect();
    assert_eq!(held, std::slice::from_ref(&objection));
    // The one it holds, given again with a broken signature: dropped before the
    // signature is looked at (§8.2).
    let mut broken = objection.clone();
    let last = broken.len() - 1;
    broken[last] ^= 1;
    assert!(m.give_objection(&P, &broken).is_empty());
    // A second objection to the same re-root, by the active key: nothing more.
    assert!(
        m.give_objection(&P, &kb.objection("sn", &signer("s1")))
            .is_empty()
    );
    assert_eq!(m.objections().len(), 1);
    // It survives a restart, and another machine that is given it in a hub's answer
    // at its hold's end drops the re-root.
    let saved = m.saved();
    let again = Machine::restore(&P, &saved, None).expect("restores");
    assert_eq!(again.saved(), saved);
    let mut other = Machine::start(&P, kb.chain.clone(), None).expect("a machine");
    other.give(&P, &kb.bytes["sn"]);
    other.tick(86_400);
    assert_eq!(
        other.hub_answer(&P, &kb.hubs[0].1, &[], &held),
        [
            Did::ObjectionKept(kb.id_of["sn"]),
            Did::Drop(kb.id_of["sn"])
        ]
    );
    // A re-root that keeps both its tokens and the signer key that made it keeps it
    // (§5.4, draft 70; before, every objection ended with its base).
    assert_eq!(m.give(&P, &kb.bytes["own"]), [Did::Apply(kb.id_of["own"])]);
    assert_eq!(m.objections().len(), 1);
}

#[test]
fn cn153_an_objection_carries_to_a_new_base_exactly_when_it_is_still_valid_there() {
    // Control §5.4 (draft 70): "when a machine's base changes it judges each objection
    // it holds against the new base, keeps the ones that are valid there (the signer
    // key that made it is a signer key of the new base, and both its keys are tokens of
    // it) with their marks, and drops the rest."
    let kb = Kb::new(&defs(&[
        "DEF e0 0 - s1 t1,t2,t3 s1,s2",
        "DEF sn 30 t1,t2 n1 t1,t2,t3 n1,n2",
        // (i) keeps tokens t1 and t2 and both signer keys.
        "DEF keep 5 t1,t2 s1 t1,t2,t3 s1,s2",
        // A brand-new-signer re-root by t1 and t2 on that new base.
        "DEF sn2 31 t1,t2 n1 t1,t2,t3 n1,n2 keep",
        // (ii) replaces t2 by t4.
        "DEF swap 6 t1,t3 s1 t1,t3,t4 s1,s2",
        // (iii) the standby switch: s2 active, a new standby.
        "DEF switch 7 t1,t2 s2 t1,t2,t3 s2,s3",
    ]));
    let (t1, t2) = (key_record("t1"), key_record("t2"));
    let by_active = kb.objection("sn", &signer("s1"));
    let by_standby = kb.objection("sn", &signer("s2"));
    let holding = |objection: &[u8]| {
        let mut m = Machine::start(&P, kb.chain.clone(), None).expect("a machine");
        assert_eq!(
            m.give_objection(&P, objection),
            [Did::ObjectionKept(kb.id_of["sn"])]
        );
        let mut marked = vec![t1, t2];
        marked.sort_unstable();
        assert_eq!(m.objected(), marked);
        m
    };
    // (i) Kept: both keys stay objected, and a brand-new-signer re-root they approve
    // that arrives on the new base is refused as one dropped for good.
    let mut m = holding(&by_active);
    assert_eq!(
        m.give(&P, &kb.bytes["keep"]),
        [Did::Apply(kb.id_of["keep"])]
    );
    assert_eq!(m.objections().len(), 1, "kept across the re-root");
    assert_eq!(m.objected().len(), 2);
    assert_eq!(
        m.give(&P, &kb.bytes["sn2"]),
        [Did::Refuse(Some(kb.id_of["sn2"]), Refusal::Dropped)]
    );
    assert!(m.held().is_empty());
    // It is saved with the new base: a restart holds it.
    let again = Machine::restore(&P, &m.saved(), None).expect("restores");
    assert_eq!(again.objected().len(), 2);
    // (ii) A token replaced: dropped at the re-root, nothing objected, and the same
    // bytes given again are not valid there.
    let mut m = holding(&by_active);
    assert_eq!(
        m.give(&P, &kb.bytes["swap"]),
        [Did::Apply(kb.id_of["swap"])]
    );
    assert!(m.objections().is_empty());
    assert!(m.objected().is_empty());
    assert_eq!(
        m.give_objection(&P, &by_active),
        [Did::NotTaken(NotTaken::Keys)]
    );
    assert!(m.objected().is_empty());
    // (iii) The standby switch: one made by the old active key is dropped; one made by
    // the standby key, now active, is kept.
    let mut m = holding(&by_active);
    assert_eq!(
        m.give(&P, &kb.bytes["switch"]),
        [Did::Apply(kb.id_of["switch"])]
    );
    assert!(m.objections().is_empty(), "its signer key is gone");
    let mut m = holding(&by_standby);
    assert_eq!(
        m.give(&P, &kb.bytes["switch"]),
        [Did::Apply(kb.id_of["switch"])]
    );
    assert_eq!(
        m.objections().len(),
        1,
        "its signer key is the active one now"
    );
    assert_eq!(m.objected().len(), 2);
}

#[test]
fn the_conflict_alarm_is_once_for_a_reroot_since_the_last_reroot() {
    let kb = Kb::new(&defs(&[
        "DEF e0 0 - s1 t1,t2,t3 s1,s2",
        "DEF bad 50 t8,t9 s1 t8,t9 s1,s2",
        "DEF own 5 t1,t2 s1 t1,t2,t3 s1,s2",
    ]));
    let bad = kb.id_of["bad"];
    let alarmed = |did: &[Did]| matches!(did, [Did::Refuse(..), Did::Conflict(id)] if *id == bad);
    let mut m = Machine::start(&P, kb.chain.clone(), None).expect("a machine");
    assert!(alarmed(&m.give(&P, &kb.bytes["bad"])));
    assert!(matches!(
        m.give(&P, &kb.bytes["bad"])[..],
        [Did::Refuse(..)]
    ));
    assert_eq!(m.alarm_repeats(), 1, "the repeat is counted");
    // A re-root is applied: the list is emptied, and `bad`, still above the machine's
    // own last re-root, shows again.
    assert_eq!(m.give(&P, &kb.bytes["own"]), [Did::Apply(kb.id_of["own"])]);
    assert!(alarmed(&m.give(&P, &kb.bytes["bad"])));
    // Another network's re-root: refused, and no alarm.
    let mut other = SignedEntry::decode(&kb.bytes["bad"]).expect("an entry");
    other.body.network_id[0] ^= 1;
    assert!(matches!(
        m.give(&P, &other.encode())[..],
        [Did::Refuse(Some(_), Refusal::Network)]
    ));
}

#[test]
fn cn112_the_sixty_fifth_refused_reroot_is_counted_and_not_shown() {
    // §4.3 (draft 39): the conflict alarm for at most 64 re-roots since the last
    // re-root; past that a new one is counted and shown in the status, not raised.
    let mut lines = vec!["DEF e0 0 - s1 t1,t2,t3 s1,s2".to_string()];
    for i in 1..=65 {
        lines.push(format!("DEF b{i:02} {} t8,t9 s1 t8,t9 s1,s2", 50 + i));
    }
    lines.push("DEF own 5 t1,t2 s1 t1,t2,t3 s1,s2".to_string());
    let kb = Kb::new(&lines);
    let mut m = Machine::start(&P, kb.chain.clone(), None).expect("a machine");
    for i in 1..=64 {
        let name = format!("b{i:02}");
        let did = m.give(&P, &kb.bytes[&name]);
        assert!(
            matches!(did[..], [Did::Refuse(..), Did::Conflict(id)] if id == kb.id_of[&name]),
            "{name}: {did:?}"
        );
    }
    assert_eq!(m.alarm_repeats(), 0);
    assert!(matches!(
        m.give(&P, &kb.bytes["b65"])[..],
        [Did::Refuse(..)]
    ));
    assert_eq!(m.alarm_repeats(), 1, "counted, not raised");
    // After a re-root is applied the next such one raises the alarm again.
    assert_eq!(m.give(&P, &kb.bytes["own"]), [Did::Apply(kb.id_of["own"])]);
    let did = m.give(&P, &kb.bytes["b65"]);
    assert!(matches!(did[..], [Did::Refuse(..), Did::Conflict(id)] if id == kb.id_of["b65"]));
}

#[test]
fn neg_cn64_v3_v4_a_form_whose_hold_is_0_and_one_whose_hold_is_not() {
    // NEG-CN64 variants 3 and 4: a base that allows 'one token and the recovery key'
    // and not 'the recovery key alone'.
    let kb = Kb::new(&defs(&[
        "DEF e0 0 - s1 t1,t2,rk s1,s2",
        "DEF alone 10 rk s1 t7,t8 s1,s2",
        "DEF with 20 t1,rk s1 t1,t9 s1,s2",
        "FORMS with",
    ]));
    let mut m = Machine::start(&P, kb.chain.clone(), None).expect("a machine");
    assert_eq!(
        m.give(&P, &kb.bytes["alone"]),
        [
            Did::Refuse(Some(kb.id_of["alone"]), Refusal::Form),
            Did::Conflict(kb.id_of["alone"])
        ],
        "that form's hold is 0: refused, not held"
    );
    assert!(m.held().is_empty());
    assert_eq!(
        m.give(&P, &kb.bytes["with"]),
        [
            Did::Hold(kb.id_of["with"], 86_400),
            Did::HeldAlarm(kb.id_of["with"])
        ]
    );
}

#[test]
fn a_veto_that_ended_does_not_come_back_when_its_key_is_listed_again() {
    // §4.3: "To use a vetoed key for a held re-root again, the owner drops it and lists
    // it again": a re-root that drops either key cannot list the veto. The audit of the
    // model found that the model brought the veto back at the relisting; no case
    // reaches it, so this is checked against the spec here.
    let kb = Kb::new(&defs(&[
        "DEF e0 0 - s1 t1,t2,t3 s1,s2",
        "DEF drop 50 t1,t2 s1 t1,t2,t4 s1,s2",
        "DEF back 60 t1,t2 s1 t1,t2,t3 s1,s2 drop",
        "DEF held 200 t3 s1 t3,tx s1,s2 back",
    ]));
    let mut m = Machine::start(&P, kb.chain.clone(), None).expect("a machine");
    let veto = kb.veto("t3@e0@t1");
    assert!(matches!(m.give_veto(&P, &veto)[..], [Did::VetoKept(_)]));
    // `drop` drops the vetoed key t3: the veto ends.
    assert_eq!(
        m.give(&P, &kb.bytes["drop"]),
        [Did::Apply(kb.id_of["drop"])]
    );
    assert!(
        m.vetoes().is_empty(),
        "the veto ended when its key was dropped"
    );
    // `back` lists t3 again. The veto does not come back; given again it is a veto
    // for a base that is no longer this machine's.
    assert_eq!(
        m.give(&P, &kb.bytes["back"]),
        [Did::Apply(kb.id_of["back"])]
    );
    assert!(
        m.vetoes().is_empty(),
        "and it stays ended when the key is listed again"
    );
    assert_eq!(m.give_veto(&P, &veto), [Did::NotTaken(NotTaken::Base)]);
    // So t3's one-token re-root is held again, as the spec's own remedy needs.
    assert_eq!(
        m.give(&P, &kb.bytes["held"]),
        [
            Did::Hold(kb.id_of["held"], 86_400),
            Did::HeldAlarm(kb.id_of["held"])
        ]
    );
    // The same across a restart.
    let saved = m.saved();
    let again = Machine::restore(&P, &saved, None).expect("restores");
    assert!(again.vetoes().is_empty());
    assert_eq!(again.held(), [kb.id_of["held"]]);
}

#[test]
fn the_vetoes_in_force_after_a_reroot_are_exactly_those_it_lists() {
    // §4.3 (draft 46): "when a machine applies a re-root, the vetoes in force from
    // older bases are exactly the pairs the re-root lists, whatever veto objects the
    // machine holds."
    let kb = Kb::new(&defs(&[
        "DEF e0 0 - s1 t1,t2,t3 s1,s2",
        "DEF kl 50 t1,t2 s1 t1,t2,t3 s1,s2",
        "DEF hk 90 t3 s1 t3,tx s1,s2 kl",
        "CARRIES kl t3@t1",
    ]));
    // This machine never saw a veto object.
    let mut m = Machine::start(&P, kb.chain.clone(), None).expect("a machine");
    assert_eq!(m.give(&P, &kb.bytes["kl"]), [Did::Apply(kb.id_of["kl"])]);
    assert!(m.vetoes().is_empty(), "it holds no object");
    let listed = CarriedVeto {
        vetoed: key_record("t3"),
        by: key_record("t1"),
    };
    assert_eq!(m.carried_vetoes(), [listed]);
    assert!(m.vetoed(&[key_record("t3")]));
    // A held re-root by the vetoed key is refused.
    assert!(matches!(
        m.give(&P, &kb.bytes["hk"])[..],
        [Did::Refuse(Some(_), Refusal::Vetoed)]
    ));
    // A veto object of that key for the new base: the key is vetoed in force already,
    // so it is not saved.
    assert!(m.give_veto(&P, &kb.veto("t3@kl@t2")).is_empty());
    assert!(m.vetoes().is_empty());
    // The list is on disk.
    let again = Machine::restore(&P, &m.saved(), None).expect("restores");
    assert_eq!(again.carried_vetoes(), [listed]);
    assert!(again.vetoed(&[key_record("t3")]));
}

#[test]
fn cn114_a_reroot_whose_veto_list_is_malformed() {
    // §4.3: "A re-root is malformed if n_vetoes is above 6, the pairs are not in
    // strictly ascending order of vetoed, by is not a token, by equals vetoed, or
    // either key record is not in the admin list of the re-root's own state."
    let kb = Kb::new(&defs(&["DEF e0 0 - s1 t1,t2,t3,rk s1,s2"]));
    let state = kb.states["e0"].clone();
    let judge = |vetoes: Vec<CarriedVeto>| {
        let (change_type, bytes) = Change::Reroot {
            lower: false,
            time: 1000,
            base_epoch: 0,
            vetoes,
            state: Box::new(state.clone()),
        }
        .encode();
        Change::decode(&P, change_type, &bytes)
    };
    let pair = |vetoed: &str, by: &str| CarriedVeto {
        vetoed: key_record(vetoed),
        by: key_record(by),
    };
    let sorted = |mut list: Vec<CarriedVeto>| {
        list.sort_by_key(|v| v.vetoed);
        list
    };
    // Well formed: none, one, two; and a recovery key may be the VETOED key.
    assert!(judge(Vec::new()).is_ok());
    assert!(judge(vec![pair("t3", "t1")]).is_ok());
    let two = sorted(vec![pair("t3", "t1"), pair("rk", "t2")]);
    let Ok(Change::Reroot { vetoes, .. }) = judge(two.clone()) else {
        panic!("two pairs in order are well formed");
    };
    assert_eq!(vetoes, two, "and they are read back as written");
    // Seven pairs.
    let seven: Vec<CarriedVeto> = (1..=7u8)
        .map(|i| {
            let mut vetoed = [0u8; 34];
            vetoed[0] = 1;
            vetoed[1] = i;
            CarriedVeto {
                vetoed,
                by: key_record("t1"),
            }
        })
        .collect();
    assert!(matches!(judge(seven), Err(Malformed::Count)));
    // Two pairs for one vetoed key; pairs out of order.
    assert!(matches!(
        judge(vec![pair("t3", "t1"), pair("t3", "t2")]),
        Err(Malformed::Order)
    ));
    let mut backwards = two;
    backwards.reverse();
    assert!(matches!(judge(backwards), Err(Malformed::Order)));
    // `by` the recovery key; `by` equal to `vetoed`; a key that is not in the
    // re-root's own admin list, on either side.
    for bad in [
        pair("t3", "rk"),
        pair("t3", "t3"),
        pair("t4", "t1"),
        pair("t3", "t4"),
    ] {
        assert!(matches!(judge(vec![bad]), Err(Malformed::CarriedVeto)));
    }
}

// ---------------------------------------------------------------------------------
// Control draft 65: an objection binds by approving key (§5.4; rows CN80, CN113,
// CN147, CN148). No record of the reference stands behind these yet.
// ---------------------------------------------------------------------------------

/// The world of these cases: tokens t1, t2, t3; `sn`, `sn2`, `sn3` name a brand-new
/// signer key and are approved by t1 and t2; `sx` by t1 and t3; `sy` by t3 and one more.
fn rounds() -> Kb {
    Kb::new(&defs(&[
        "DEF e0 0 - s1 t1,t2,t3 s1,s2",
        "DEF sn 30 t1,t2 n1 t1,t2,t3 n1,n2",
        "DEF sn2 31 t1,t2 n1 t1,t2,t3 n1,n2",
        "DEF sn3 32 t1,t2 n1 t1,t2,t3 n1,n2",
        "DEF sx 33 t1,t3 n1 t1,t2,t3 n1,n2",
        "DEF own 5 t1,t2 s1 t1,t2,t3 s1,s2",
        "DEF sw 6 t1,t2 s2 t1,t2,t3 s2,n2",
        "DEF ht 7 t1 s1 t1,t2,t3 s1,s2",
    ]))
}

#[test]
fn cn147_one_objection_stops_every_brand_new_signer_re_root_its_keys_approve() {
    let kb = rounds();
    let objection = kb.objection("sn", &signer("s1"));
    // A machine that was up for the first round: the objection drops `sn`, and every
    // later round by the same two tokens is refused as it arrives. Nothing is counted.
    let mut m = Machine::start(&P, kb.chain.clone(), None).expect("a machine");
    m.give(&P, &kb.bytes["sn"]);
    assert_eq!(
        m.give_objection(&P, &objection),
        [
            Did::ObjectionKept(kb.id_of["sn"]),
            Did::Drop(kb.id_of["sn"])
        ]
    );
    assert_eq!(m.objected(), {
        let mut keys = vec![key_record("t1"), key_record("t2")];
        keys.sort_unstable();
        keys
    });
    for round in ["sn2", "sn3"] {
        assert_eq!(
            m.give(&P, &kb.bytes[round]),
            [Did::Refuse(Some(kb.id_of[round]), Refusal::Dropped)],
            "{round}"
        );
        // The signer's objection to that round changes nothing: both keys are marked.
        assert!(
            m.give_objection(&P, &kb.objection(round, &signer("s1")))
                .is_empty()
        );
    }
    assert_eq!(m.objections().len(), 1, "one object, whatever the rounds");
    // One approved by ONE marked key and a third token: refused too (CN80).
    assert_eq!(
        m.give(&P, &kb.bytes["sx"]),
        [Did::Refuse(Some(kb.id_of["sx"]), Refusal::Dropped)]
    );
    // A machine that was away through all of it is given the first and a later one.
    // It holds one (one for each approving key, §4.3); the objection drops it, and the
    // other is refused.
    let mut away = Machine::start(&P, kb.chain.clone(), None).expect("a machine");
    away.give(&P, &kb.bytes["sn"]);
    assert_eq!(away.held(), [kb.id_of["sn"]]);
    // At its hold's end a hub names the two keys, and no objection has come: not whole.
    away.tick(86_400);
    let hub = kb.hubs[0].1;
    let named = [key_record("t1"), key_record("t2")];
    let over = [kb.id_of["sn"]];
    let end = away.held_end(&P, &hub, &kb.network, &[], &named, &[], &[], &over);
    assert!(!end.whole);
    assert_eq!(away.held(), [kb.id_of["sn"]], "nothing is applied");
    // One named key of the two is enough to bind.
    let end = away.held_end(&P, &hub, &kb.network, &[], &named[..1], &[], &[], &over);
    assert!(!end.whole);
    // A named objected key that approves nothing held under step 3 binds nothing.
    let end = away.held_end(
        &P,
        &hub,
        &kb.network,
        &[],
        &[key_record("t3")],
        &[],
        &[],
        &[],
    );
    assert!(end.whole);
    assert_eq!(away.held(), [kb.id_of["sn"]]);
    // The objection comes: dropped, and the later round is refused.
    assert_eq!(
        away.give_objection(&P, &objection),
        [
            Did::ObjectionKept(kb.id_of["sn"]),
            Did::Drop(kb.id_of["sn"])
        ]
    );
    assert_eq!(
        away.give(&P, &kb.bytes["sn3"]),
        [Did::Refuse(Some(kb.id_of["sn3"]), Refusal::Dropped)]
    );
    // The marks survive a restart.
    let again = Machine::restore(&P, &away.saved(), None).expect("restores");
    assert_eq!(again.objected(), away.objected());
}

#[test]
fn cn148_which_objections_are_taken_and_what_they_touch() {
    let kb = rounds();
    let (t1, t2, t3) = (key_record("t1"), key_record("t2"), key_record("t3"));
    let mut m = Machine::start(&P, kb.chain.clone(), None).expect("a machine");
    // A key that is not in the base's admin list; a signature by a key that is not a
    // signer key of the base: not taken, and nothing is objected.
    let stranger = key_record("tx");
    assert_eq!(
        m.give_objection(
            &P,
            &kb.objection_marking("sn", [t1, stranger], &signer("s1"))
        ),
        [Did::NotTaken(NotTaken::Keys)]
    );
    assert_eq!(
        m.give_objection(&P, &kb.objection_marking("sn", [t1, t2], &signer("n1"))),
        [Did::NotTaken(NotTaken::Keys)]
    );
    let mut broken = kb.objection("sn", &signer("s1"));
    let last = broken.len() - 1;
    broken[last] ^= 1;
    assert_eq!(
        m.give_objection(&P, &broken),
        [Did::NotTaken(NotTaken::Signature)]
    );
    assert!(m.objected().is_empty());
    // A valid one that names a re-root the machine never held, and one those keys did
    // not approve (`ht` is by t1 alone): taken, its two keys objected.
    assert_eq!(
        m.give_objection(&P, &kb.objection_marking("ht", [t1, t2], &signer("s2"))),
        [Did::ObjectionKept(kb.id_of["ht"])]
    );
    assert_eq!(m.objected().len(), 2);
    // A second naming the same two keys with another entry_id: dropped before its
    // signature is verified (a broken one gives nothing either), and not saved.
    assert!(
        m.give_objection(&P, &kb.objection("sn2", &signer("s1")))
            .is_empty()
    );
    let mut broken = kb.objection("sn2", &signer("s1"));
    let last = broken.len() - 1;
    broken[last] ^= 1;
    assert!(m.give_objection(&P, &broken).is_empty());
    assert_eq!(m.objections().len(), 1);
    // One naming one objected key and one that is not: saved; three keys are objected.
    assert_eq!(
        m.give_objection(&P, &kb.objection("sx", &signer("s1"))),
        [Did::ObjectionKept(kb.id_of["sx"])]
    );
    assert_eq!(m.objections().len(), 2);
    let mut all = vec![t1, t2, t3];
    all.sort_unstable();
    assert_eq!(m.objected(), all);
    // An objection touches nothing else. A one-token hold by an objected key is held
    // as before (an objection is not a veto).
    m.give(&P, &kb.bytes["ht"]);
    assert_eq!(m.held(), [kb.id_of["ht"]]);
    // A re-root co-signed by the base's STANDBY (§5.3's switch), approved by two
    // objected tokens: applied at once (an objection does not touch the switch). On the
    // new base (draft 70) the objection the standby key made is kept, since that key is
    // the active one now and both its tokens are still in the list; the one the old
    // active key made is dropped with that key.
    let mut switched = Machine::restore(&P, &m.saved(), None).expect("restores");
    assert_eq!(
        switched.give(&P, &kb.bytes["sw"])[0],
        Did::Apply(kb.id_of["sw"])
    );
    assert_eq!(switched.objections().len(), 1);
    let mut kept = vec![t1, t2];
    kept.sort_unstable();
    assert_eq!(switched.objected(), kept);
    // A two-token re-root co-signed by the active signer key that keeps both signer
    // keys and all three tokens: applied at once, and both objections carry.
    assert_eq!(m.give(&P, &kb.bytes["own"])[0], Did::Apply(kb.id_of["own"]));
    assert_eq!(m.objections().len(), 2);
    assert_eq!(m.objected(), all);
}

#[test]
fn cn113_an_objection_before_any_re_root_refuses_every_one_its_keys_approve() {
    let kb = rounds();
    let mut early = Machine::start(&P, kb.chain.clone(), None).expect("a machine");
    assert_eq!(
        early.give_objection(&P, &kb.objection("sn", &signer("s2"))),
        [Did::ObjectionKept(kb.id_of["sn"])]
    );
    for id in ["sn", "sn2", "sx"] {
        assert_eq!(
            early.give(&P, &kb.bytes[id]),
            [Did::Refuse(Some(kb.id_of[id]), Refusal::Dropped)],
            "{id}"
        );
    }
    assert!(early.held().is_empty());
}
