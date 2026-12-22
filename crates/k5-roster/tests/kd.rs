//! The fifty-three notice and pass cases (`vectors/control/tier2/t2-kd-*`): suspension
//! notices, what ends them, the kept ones, the 64 for each key, break-glass passes at a
//! target, and (43 to 53) a pass at its holder. For each case the harness builds the
//! real signed objects, gives them to `k5roster::reroot::Machine` as the case's events
//! say, prints the log in the case's format, and requires it to equal the case's own
//! trace, line for line, and the machine to end as the case says. The full logs (every
//! `TICK` line) are also written out (to `K5_ROSTER_LOGS`, if set) for the model's
//! monitor to judge as an outside program (`scripts/check.sh`).
//!
//! **The holder's side.** `Machine` counts a held pass's seconds and judges a file; when
//! its state is written is its caller's business. Here the harness is the caller, and
//! does what control §10 asks of one: it saves a pass's time when the file is taken and
//! at each whole minute of the machine's running time, a restart begins from what was
//! saved, and at a start the sum with the 60 seconds is saved before a pass is used.

mod judge;

use judge::P;
use judge::json::{self, Json};
use judge::noticecase::{Holder, Kd, Kind, lines};
use k5roster::log::Outcome;
use k5roster::notice::{Noted, NoticeRefusal, PassRefusal};
use k5roster::reroot::{Did, Machine};

/// The first case with a holder, and the number of cases.
const FIRST_HOLDER_CASE: u32 = 43;
const CASES: u32 = 53;

/// What one run of a case wrote and where its machine ended.
struct Ran {
    kd: Kd,
    /// Every line, each `TICK` its own.
    full: Vec<String>,
    /// The same with each run of `TICK` lines summarised as a case's `trace` does.
    short: Vec<String>,
    machine: Machine,
}

/// Runs one case. With `restarts`, the machine is stopped and started again from what
/// it saved after every event at which it holds nothing a restart loses (a kept notice,
/// a pass that is honoured).
fn run(case_file: &Json, restarts: bool) -> Ran {
    let definitions = lines(case_file.get("definitions"));
    let kd = Kd::new(case_file.get("id").text(), &definitions);
    let mut machine = Machine::start(&P, kd.chain.clone(), None).expect("a machine");
    let mut holder = Holder::default();
    let mut full: Vec<String> = Vec::new();
    let mut short: Vec<String> = Vec::new();
    for event in lines(case_file.get("events")) {
        let words: Vec<&str> = event.split(' ').collect();
        match words[0] {
            "TICKS" => {
                let n: u64 = words[1].parse().expect("a count");
                let mut last = Vec::new();
                for _ in 0..n {
                    last = kd.second(&mut machine, &mut holder);
                    full.extend(last.iter().cloned());
                }
                short.push(format!(
                    "# {n} TICK lines (one a second), each followed by its > lines; the last few:"
                ));
                short.extend(last);
            }
            // The holder's cases write every second.
            "TICK" => {
                let wrote = kd.second(&mut machine, &mut holder);
                full.extend(wrote.iter().cloned());
                short.extend(wrote);
            }
            "GIVE" => {
                let (object, session) = (words[1], words[2]);
                let bytes = &kd.bytes[object];
                let held_before = !machine.own_passes().is_empty();
                let before = machine.saved();
                let mut wrote = vec![format!("GIVE charlie {object} {session}")];
                match (kd.kinds[object], session) {
                    // A pass in a file, at the machine that takes the file (§10).
                    (Kind::Pass, "file") => {
                        wrote.push(kd.take_file(&mut machine, &mut holder, object));
                    }
                    (Kind::Pass, peer) => {
                        let did = machine.give_pass(&P, &kd.me, bytes, &kd.peers[peer]);
                        wrote.extend(kd.answers(object, &did));
                    }
                    (Kind::Notice, session) => {
                        let session = match session {
                            "file" => None,
                            s => Some(s[1..].parse::<u64>().expect("s and a number")),
                        };
                        let did = machine.give_notice(&P, bytes, session);
                        wrote.extend(kd.answers(object, &did));
                    }
                    (Kind::Entry, _) => {
                        let did = machine.give(&P, bytes);
                        wrote.extend(kd.answers(object, &did));
                    }
                }
                // A re-root deletes the passes it holds.
                wrote.extend(kd.unheld(&mut machine));
                holder.wrote_if_changed(&before, &machine);
                wrote.extend(kd.step_end(&machine, held_before));
                full.extend(wrote.iter().cloned());
                short.extend(wrote);
            }
            // A new session with a peer: each pass it holds that names the peer is
            // presented. There is no session with a peer it admits on no path.
            "SESSION" => {
                let held_before = !machine.own_passes().is_empty();
                let mut wrote = vec![format!("SESSION charlie {}", words[1])];
                wrote.extend(kd.present(&machine, words[1]));
                wrote.extend(kd.step_end(&machine, held_before));
                full.extend(wrote.iter().cloned());
                short.extend(wrote);
            }
            "RESTART" => {
                // A pass in force ends at a restart (§10); its id stays on disk.
                let ended = machine.passes();
                let held_before = !machine.own_passes().is_empty();
                machine = holder.restart(&machine);
                assert!(machine.passes().is_empty(), "no pass outlives a restart");
                let mut wrote = vec!["RESTART charlie".to_string()];
                for id in &ended {
                    wrote.push(format!("> PASSEND charlie {}", kd.object(id)));
                }
                wrote.extend(kd.unheld(&mut machine));
                wrote.extend(kd.step_end(&machine, held_before));
                full.extend(wrote.iter().cloned());
                short.extend(wrote);
            }
            other => panic!("no event {other}"),
        }
        if restarts && machine.kept_notices().is_empty() && machine.passes().is_empty() {
            let saved = machine.saved();
            machine = Machine::restore(&P, &saved, None).expect("what it saved restores");
            assert_eq!(
                machine.saved(),
                saved,
                "restored, it would save the same again"
            );
        }
    }
    Ran {
        kd,
        full,
        short,
        machine,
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
fn the_notice_and_pass_cases_line_for_line() {
    let logs_dir = std::env::var_os("K5_ROSTER_LOGS");
    let mut failed = Vec::new();
    for n in 1..=CASES {
        let name = format!("t2-kd-{n:02}");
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
        // Where the machine ends.
        let (kd, machine) = (&ran.kd, &ran.machine);
        let end = case_file.get("at the end");
        let sorted = |mut names: Vec<String>| {
            names.sort();
            names
        };
        let objects = |ids: Vec<[u8; 8]>| -> Vec<String> {
            sorted(ids.iter().map(|id| kd.object(id).to_string()).collect())
        };
        let since: Vec<String> = machine
            .log()
            .since_reroot()
            .iter()
            .filter_map(|id| kd.entry_names.get(id))
            .filter(|name| name.as_str() != "e1")
            .cloned()
            .collect();
        let got = (
            kd.entry_names[&machine.log().last_reroot()].clone(),
            since,
            objects(machine.notices().iter().map(|n| n.notice_id).collect()),
            objects(machine.kept_notices()),
            kd.admits_nothing_from(machine),
            objects(machine.passes()),
        );
        let want = (
            end.get("last re-root").text().to_string(),
            lines(end.get("entries since")),
            lines(end.get("in force")),
            lines(end.get("kept")),
            lines(end.get("admits nothing from")),
            lines(end.get("passes honoured")),
        );
        if got != want {
            failed.push(format!("{name}: it ends {got:?}, the case has {want:?}"));
        }
        // The passes it holds as their holder: said by every case from the first with
        // a holder on; before those no case has one, and the machine must hold none.
        let holds = objects(machine.own_passes().iter().map(|(id, _, _)| *id).collect());
        let wanted = if n >= FIRST_HOLDER_CASE {
            lines(end.get("passes held as holder"))
        } else {
            Vec::new()
        };
        if holds != wanted {
            failed.push(format!(
                "{name}: it ends holding {holds:?} as holder, the case has {wanted:?}"
            ));
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

#[test]
fn restarted_after_every_event_the_notice_logs_are_the_same() {
    // What a machine saves is enough: stopped and started from it after each event, it
    // writes the same log to the end. (Not after an event that leaves a kept notice or
    // a pass that is honoured: a kept notice is in memory only and a restart ends a
    // pass, so there the log would rightly differ. And not the holder's cases, 43 on: a
    // start counts 60 seconds against a pass it holds, so there it would differ too.)
    let mut failed = Vec::new();
    for n in 1..FIRST_HOLDER_CASE {
        let name = format!("t2-kd-{n:02}");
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

const E1: &str = "ROOT e1 0 - tokA,tokB,tokC alpha=admin,bravo=member,charlie=member,signer=signer,hub=hub - - 1 2 -";

fn defs(lines: &[&str]) -> Vec<String> {
    lines.iter().map(|l| l.to_string()).collect()
}

#[test]
fn a_pass_runs_for_its_seconds_and_its_id_is_remembered_across_a_restart() {
    // §10: Passed "for `dur` seconds of M's continuous clock from acceptance, or until
    // M restarts"; `pass_id` is saved, so the same pass is refused after either.
    let kd = Kd::new(
        "beside-the-cases",
        &defs(&[
            E1,
            "PASS p 0 bravo tokA,tokB charlie 60",
            "MACHINE charlie e1",
        ]),
    );
    let id = Kd::object_id("beside-the-cases", "p");
    let bravo = kd.peers["bravo"];
    let mut m = Machine::start(&P, kd.chain.clone(), None).expect("a machine");
    assert_eq!(
        m.give_pass(&P, &kd.me, &kd.bytes["p"], &bravo),
        [Did::Noted(Noted::Passed(id))]
    );
    assert_eq!(m.passed(), [bravo]);
    assert!(m.tick(59).is_empty());
    assert_eq!(m.tick(1), [Did::Noted(Noted::PassEnd(id))]);
    assert!(m.passed().is_empty());
    assert_eq!(
        m.give_pass(&P, &kd.me, &kd.bytes["p"], &bravo),
        [Did::Noted(Noted::RefusePass(Some(id), PassRefusal::Seen))]
    );
    // Another machine: honoured, then a restart ends it, and it is not taken again.
    let mut m = Machine::start(&P, kd.chain.clone(), None).expect("a machine");
    m.give_pass(&P, &kd.me, &kd.bytes["p"], &bravo);
    let saved = m.saved();
    let mut m = Machine::restore(&P, &saved, None).expect("restores");
    assert!(m.passed().is_empty(), "a restart ends every pass");
    assert_eq!(
        m.give_pass(&P, &kd.me, &kd.bytes["p"], &bravo),
        [Did::Noted(Noted::RefusePass(Some(id), PassRefusal::Seen))]
    );
    // Seen comes first (draft 42): the same pass with a broken approval, and on the
    // wrong session, is still 'seen', before any signature or step is looked at.
    let mut broken = kd.bytes["p"].clone();
    let last = broken.len() - 1;
    broken[last] ^= 1;
    assert_eq!(
        m.give_pass(&P, &kd.me, &broken, &kd.peers["alpha"]),
        [Did::Noted(Noted::RefusePass(Some(id), PassRefusal::Seen))]
    );
    // A machine that is not among the targets, and a session with another peer.
    let alpha = kd.peers["alpha"];
    let mut other = Machine::start(&P, kd.chain.clone(), None).expect("a machine");
    assert_eq!(
        other.give_pass(&P, &alpha, &kd.bytes["p"], &bravo),
        [Did::Noted(Noted::RefusePass(Some(id), PassRefusal::Target))]
    );
    assert_eq!(
        other.give_pass(&P, &kd.me, &kd.bytes["p"], &alpha),
        [Did::Noted(Noted::RefusePass(
            Some(id),
            PassRefusal::Session
        ))]
    );
}

#[test]
fn kept_notices_from_a_file_count_against_the_sixteen_only_and_a_restart_loses_them() {
    // §7: "at most 4 per sending session and 16 in all (one imported from a file has no
    // session and counts against the 16 only)".
    let mut lines = vec![E1.to_string()];
    for i in 1..=17 {
        lines.push(format!("NOTICE k{i:02} bravo 5 tokA"));
    }
    let kd = Kd::new("beside-the-cases", &lines);
    let mut m = Machine::start(&P, kd.chain.clone(), None).expect("a machine");
    for i in 1..=16 {
        let did = m.give_notice(&P, &kd.bytes[&format!("k{i:02}")], None);
        assert!(
            matches!(did[..], [Did::Noted(Noted::Keep(_))]),
            "k{i:02}: {did:?}"
        );
    }
    let id = Kd::object_id("beside-the-cases", "k17");
    assert_eq!(
        m.give_notice(&P, &kd.bytes["k17"], None),
        [Did::Noted(Noted::Refuse(Some(id), NoticeRefusal::KeptFull))]
    );
    // One it keeps already, given again: nothing, and it is not counted twice.
    assert!(m.give_notice(&P, &kd.bytes["k01"], Some(1)).is_empty());
    assert_eq!(m.kept_notices().len(), 16);
    // Kept notices are in memory only: a restart loses them (whoever has one in force
    // gives it again once the re-root is there).
    let saved = m.saved();
    let m = Machine::restore(&P, &saved, None).expect("restores");
    assert!(m.kept_notices().is_empty());
    assert!(m.notices().is_empty());
}

#[test]
fn a_notice_already_held_or_lifted_is_dropped_before_its_signature_is_looked_at() {
    // §8.2: "a notice the machine already holds or whose `notice_id` is lifted...
    // dropped before any signature is verified". Shown by the REASON: the same notice
    // with a broken signature is refused as a repeat (or as lifted), where a machine
    // that verified first would say the signature.
    let kd = Kd::new(
        "beside-the-cases",
        &defs(&[
            E1,
            "NOTICE n1 bravo 0 tokA",
            "NOTICE n2 alpha 0 tokA",
            "LIFT l2 e1 n2 tokA,tokB",
            "NOTICE n3 bravo 5 tokA",
        ]),
    );
    let broken = |name: &str| {
        let mut bytes = kd.bytes[name].clone();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        bytes
    };
    let id = |name: &str| Some(Kd::object_id("beside-the-cases", name));
    let mut m = Machine::start(&P, kd.chain.clone(), None).expect("a machine");
    // Not held yet: the broken one is refused for its signature.
    assert_eq!(
        m.give_notice(&P, &broken("n1"), Some(1)),
        [Did::Noted(Noted::Refuse(
            id("n1"),
            NoticeRefusal::Signature
        ))]
    );
    assert!(matches!(
        m.give_notice(&P, &kd.bytes["n1"], Some(1))[..],
        [Did::Noted(Noted::Act(_))]
    ));
    assert_eq!(
        m.give_notice(&P, &broken("n1"), Some(1)),
        [Did::Noted(Noted::Refuse(id("n1"), NoticeRefusal::Repeat))]
    );
    // Lifted before it ever arrives.
    m.give(&P, &kd.bytes["l2"]);
    assert_eq!(
        m.give_notice(&P, &broken("n2"), Some(1)),
        [Did::Noted(Noted::Refuse(id("n2"), NoticeRefusal::Lifted))]
    );
    // Kept: the same id again is nothing at all.
    assert!(matches!(
        m.give_notice(&P, &kd.bytes["n3"], Some(1))[..],
        [Did::Noted(Noted::Keep(_))]
    ));
    assert!(m.give_notice(&P, &broken("n3"), Some(2)).is_empty());
    assert_eq!(m.kept_notices().len(), 1);
}

#[test]
fn frozen_a_removal_on_another_branch_is_kept_puts_its_target_out_and_ends_its_pass() {
    // §4.2: a frozen machine "keeps every valid entry it is given that descends from
    // B" and treats "every member and hub that any valid entry it holds, on any branch
    // above B, removes" as removed. §10: "A removal... always overrides a pass". And
    // §4.3: the freeze ends when it accepts a re-root. The audit found the model
    // refusing such an entry and never ending the freeze; this is the spec, on k5-roster.
    let kd = Kd::new(
        "beside-the-cases",
        &defs(&[
            E1,
            "ADD a1 e1 delta member tokA,tokB",
            "REMOVE rb e1 bravo tokC",
            "PASS pb 0 bravo tokA,tokB charlie 3600",
            "PASS pb2 0 bravo tokA,tokB charlie 3600",
            "ROOT rr 5 e1 tokA,tokB,tokC alpha=admin,bravo=member,charlie=member,signer=signer,hub=hub - - 1 2 tokA,tokB",
        ]),
    );
    let bravo = kd.peers["bravo"];
    let id = |name: &str| Kd::object_id("beside-the-cases", name);
    let mut m = Machine::start(&P, kd.chain.clone(), None).expect("a machine");
    assert_eq!(
        m.give_pass(&P, &kd.me, &kd.bytes["pb"], &bravo),
        [Did::Noted(Noted::Passed(id("pb")))]
    );
    // Its own branch: a1. Then the other body for that position, a removal of bravo.
    assert!(matches!(
        m.give(&P, &kd.bytes["a1"])[..],
        [Did::Log(Outcome::Accept(_))]
    ));
    let did = m.give(&P, &kd.bytes["rb"]);
    let rb = kd.entry_ids["rb"];
    assert_eq!(
        did,
        [
            Did::Log(Outcome::Keep(rb)),
            Did::Log(Outcome::Freeze(kd.entry_ids["e1"])),
            Did::Noted(Noted::PassEnd(id("pb")))
        ],
        "kept, frozen, and bravo's pass ends: a removal overrides it"
    );
    assert!(m.log().frozen().is_some());
    assert_eq!(
        m.log().head(),
        kd.entry_ids["a1"],
        "its own head does not move"
    );
    assert!(m.out().contains(&bravo), "bravo is treated as removed");
    assert!(!m.admitted().contains(&bravo));
    // A new pass for bravo is refused at step 4.
    assert_eq!(
        m.give_pass(&P, &kd.me, &kd.bytes["pb2"], &bravo),
        [Did::Noted(Noted::RefusePass(
            Some(id("pb2")),
            PassRefusal::Holder
        ))]
    );
    // A two-token re-root ends the freeze. Its state lists bravo (it was built without
    // knowing of the removal): accepted, and bravo stays out (the carried-removal list).
    let did = m.give(&P, &kd.bytes["rr"]);
    assert_eq!(did[0], Did::Apply(kd.entry_ids["rr"]));
    assert_eq!(m.log().frozen(), None, "the freeze ends at a re-root");
    assert!(m.out().contains(&bravo) && !m.admitted().contains(&bravo));
}

#[test]
fn frozen_a_notice_against_a_peer_that_only_a_kept_entry_removes_is_refused() {
    // §4.2: a frozen machine's working state treats as removed "every member and hub
    // that any valid entry it holds, on any branch above B, removes". §7: a machine
    // acts on a notice only if its "`peer_id` is a member or hub in its working state".
    // So a new notice against such a peer is refused, and takes none of its key's 64
    // places. (The round-2 audit of the model found the model and its monitor both
    // acting on it; so did this crate.)
    let kd = Kd::new(
        "beside-the-cases",
        &defs(&[
            E1,
            "ADD a1 e1 delta member tokA,tokB",
            "REMOVE rb e1 bravo tokC",
            "NOTICE nb bravo 0 tokA",
            "NOTICE nc charlie 0 tokA",
        ]),
    );
    let bravo = kd.peers["bravo"];
    let id = |name: &str| Kd::object_id("beside-the-cases", name);
    let mut m = Machine::start(&P, kd.chain.clone(), None).expect("a machine");
    assert!(matches!(
        m.give(&P, &kd.bytes["a1"])[..],
        [Did::Log(Outcome::Accept(_))]
    ));
    let did = m.give(&P, &kd.bytes["rb"]);
    assert_eq!(
        did,
        [
            Did::Log(Outcome::Keep(kd.entry_ids["rb"])),
            Did::Log(Outcome::Freeze(kd.entry_ids["e1"])),
        ]
    );
    assert!(m.out().contains(&bravo), "bravo is treated as removed");
    // The state at its own head still lists bravo: only the kept entry removes it.
    assert!(
        m.log().state().members.iter().any(|x| x.peer_id == bravo),
        "the case needs bravo listed at the head"
    );
    assert_eq!(
        m.give_notice(&P, &kd.bytes["nb"], Some(1)),
        [Did::Noted(Noted::Refuse(
            Some(id("nb")),
            NoticeRefusal::Target
        ))]
    );
    assert!(m.notices().is_empty(), "no place is taken");
    // A frozen machine still acts on a notice against a peer nothing removes.
    assert_eq!(
        m.give_notice(&P, &kd.bytes["nc"], Some(1)),
        [Did::Noted(Noted::Act(id("nc")))]
    );
}
