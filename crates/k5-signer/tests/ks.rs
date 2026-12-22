//! The twelve signer cases (`vectors/control/tier2/t2-ks-*`): what the signer co-signs
//! and when. For each case the harness (k5-roster's, with fixed TEST keys) builds the
//! real bodies, gives them to `k5signer::Signer` as the case's events say, prints the
//! log in the case's format, and requires it to equal the case's own trace, line for
//! line, and the signer to end as the case says. The full logs are also written out
//! (to `K5_ROSTER_LOGS`, if set) for the model's monitor to judge as an outside program
//! (`scripts/check.sh`).

#[path = "../../k5-roster/tests/judge/mod.rs"]
mod judge;

mod ksworld;

use ksworld::*;

/// What one run of a case wrote and where the signer ended.
struct Ran {
    ks: Ks,
    full: Vec<String>,
    short: Vec<String>,
    signer: Signer,
    /// Each refused submission, in order: the body and the `SUBMIT_RESULT` code.
    refused: Vec<(String, u8)>,
}

fn run(case_file: &Json) -> Ran {
    let ks = Ks::new(&lines(case_file.get("definitions")));
    let key: HybridSecret = hybrid(0x24);
    let mut signer: Option<Signer> = None;
    let (mut full, mut short) = (Vec::new(), Vec::new());
    let mut refused = Vec::new();
    let mut failed_heads = 0u8;
    for event in lines(case_file.get("events")) {
        let words: Vec<&str> = event.split(' ').collect();
        let mut wrote: Vec<String> = Vec::new();
        match words[0] {
            "START" => {
                wrote.push(event.clone());
                let lost = words[1] == "lost";
                signer = Some(match signer.take() {
                    None => {
                        let machine =
                            Machine::start(&P, ks.chain.clone(), None).expect("a machine");
                        let records = (!lost).then(Records::default);
                        Signer::start(machine, records, ks.time)
                    }
                    Some(old) => {
                        // A restart: its machine from what it saved; its records, or
                        // none of them.
                        let machine = Machine::restore(&P, &old.machine().saved(), None)
                            .expect("what it saved restores");
                        let records = (!lost).then(|| old.records().clone());
                        Signer::start(machine, records, old.time())
                    }
                });
                if let (Some(s), Some(seconds)) = (signer.as_mut(), ks.absence) {
                    s.set_longest_absence(seconds);
                }
            }
            "TICKS" => {
                let n: u64 = words[1].parse().expect("a count");
                let s = signer.as_mut().expect("it has started");
                let (mut beats, mut others) = (0u64, Vec::new());
                for _ in 0..n {
                    full.push("TICK".to_string());
                    for line in ks.lines(&s.tick(&P, &key, &mut Zeros, 1)) {
                        full.push(line.clone());
                        if line == "> HEARTBEAT" {
                            beats += 1;
                        } else {
                            others.push(line);
                        }
                    }
                }
                short.push(format!(
                    "# {n} TICK lines (one a second); in them {beats} > HEARTBEAT line(s), and these others:"
                ));
                if others.is_empty() {
                    short.push("# (none)".to_string());
                }
                short.extend(others);
                continue;
            }
            "HEADFROM" => {
                wrote.push(event.clone());
                let s = signer.as_mut().expect("it has started");
                let (name, id, does) = ks.hub(words[1]);
                let held: Vec<Vec<u8>> = ks
                    .hub_held
                    .get(name)
                    .map(|names| {
                        names
                            .iter()
                            .map(|n| ks.bodies[n].cosigned.clone())
                            .collect()
                    })
                    .unwrap_or_default();
                match does.as_str() {
                    "behind" => {
                        let head = s.machine().log().head();
                        wrote.extend(ks.lines(&s.hub_answers(&P, *id, head, &held)));
                    }
                    "true" => {
                        let head = ks.truth.last().map_or(ks.p0, |n| ks.bodies[n].id);
                        wrote.extend(ks.lines(&s.hub_answers(&P, *id, head, &held)));
                        for n in &ks.truth {
                            let did = s.delivered(&P, *id, &ks.bodies[n].cosigned);
                            wrote.extend(ks.lines(&did));
                        }
                    }
                    "fail" => {
                        // A new head each time it is asked, never delivered.
                        let head = [0xF0 + failed_heads; 32];
                        failed_heads += 1;
                        wrote.extend(ks.lines(&s.hub_answers(&P, *id, head, &held)));
                    }
                    other => panic!("no hub kind {other}"),
                }
            }
            "MEMBERHEAD" => wrote.push(event.clone()),
            "SUBMIT" | "PREPARE" => {
                wrote.push(event.clone());
                let s = signer.as_mut().expect("it has started");
                let body = &ks.bodies[words[1]];
                if words[0] == "PREPARE" {
                    assert_eq!(s.prepare(&P, &body.submitted, Via::Network), None);
                } else {
                    let via = match words[2] {
                        "console" => Via::Console,
                        // The console with §3.4's explicit confirmation.
                        "force" => Via::Confirmed,
                        _ => Via::Network,
                    };
                    let answer = s.submit(&P, &key, &mut Zeros, &body.submitted, via);
                    if answer.again {
                        wrote.push(format!("> AGAIN {}", words[1]));
                    } else if answer.code == Code::Accepted {
                        wrote.push(format!("> COSIGN {}", words[1]));
                        if answer.heartbeat.is_some() {
                            wrote.push("> HEARTBEAT".to_string());
                        }
                    } else {
                        refused.push((words[1].to_string(), answer.code as u8));
                        wrote.push(format!("> REFUSE {}", words[1]));
                    }
                }
            }
            "VETO" => {
                wrote.push(event.clone());
                let s = signer.as_mut().expect("it has started");
                let by = vetoer(words[1]);
                let mut veto = Veto {
                    network_id: ks.network,
                    base: s.machine().log().last_reroot(),
                    vetoed: token(words[1]).record(),
                    by: by.record(),
                    sig: [0; 64],
                };
                veto.sig = by.sign(b"k5r object", &veto.signed_part());
                s.give_veto(&P, &veto.encode());
            }
            "REPORT" => {
                wrote.push(event.clone());
                let s = signer.as_mut().expect("it has started");
                let (who, issued, est) = &ks.reports[words[1]];
                let seed = match who.as_str() {
                    "s1" => 0x24,
                    "s0" => 0x25,
                    other => panic!("no key {other}"),
                };
                let mut beat = Heartbeat {
                    network_id: ks.network,
                    signer_gen: 1,
                    issued: *issued,
                    epoch: ks.p0_epoch,
                    head: ks.p0,
                    sig: Box::new([0; 3373]),
                };
                beat.sig = hybrid_sign(&hybrid(seed), b"k5r heartbeat", &beat.signed_part());
                s.time_report(ks.hub(words[1]).1, &beat.encode(), *est);
            }
            "EVAL" => {
                wrote.push(event.clone());
                let s = signer.as_mut().expect("it has started");
                wrote.extend(ks.lines(&s.time_eval()));
            }
            other => panic!("no event {other}"),
        }
        full.extend(wrote.iter().cloned());
        short.extend(wrote);
    }
    Ran {
        ks,
        full,
        short,
        signer: signer.expect("it started"),
        refused,
    }
}

#[test]
fn the_signer_cases_line_for_line() {
    let logs_dir = std::env::var_os("K5_ROSTER_LOGS");
    let mut failed = Vec::new();
    for n in 1..=18 {
        let name = format!("t2-ks-{n:02}");
        let case_file = json::case(&format!("tier2/{name}"));
        let ran = run(&case_file);
        if let Some(dir) = &logs_dir {
            let mut text = lines(case_file.get("definitions")).join("\n");
            text.push('\n');
            text.push_str(&ran.full.join("\n"));
            text.push('\n');
            let path = std::path::Path::new(dir).join(format!("{name}.log"));
            std::fs::write(&path, text).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        }
        let want = lines(case_file.get("trace"));
        if ran.short != want {
            let at = ran
                .short
                .iter()
                .zip(&want)
                .position(|(a, b)| a != b)
                .unwrap_or(ran.short.len().min(want.len()));
            failed.push(format!(
                "{name}: line {at}: wrote {:?}, the case has {:?}",
                ran.short.get(at),
                want.get(at)
            ));
        }
        let (ks, signer) = (&ran.ks, &ran.signer);
        let end = case_file.get("at the end");
        let mut ignored: Vec<String> = signer
            .ignored()
            .iter()
            .map(|hub| {
                ks.hubs
                    .iter()
                    .find(|(_, id, _)| id == hub)
                    .expect("a hub")
                    .0
                    .clone()
            })
            .collect();
        ignored.sort();
        let got = (
            ks.name(&signer.machine().log().head()).to_string(),
            signer.time(),
            signer.caught_up(),
            signer
                .machine()
                .held()
                .iter()
                .map(|id| ks.name(id).to_string())
                .collect::<Vec<_>>(),
            ignored,
        );
        let want = (
            end.get("head").text().to_string(),
            end.get("signer time").number(),
            matches!(end.get("caught up"), Json::Bool(true)),
            lines(end.get("holds (held re-roots)")),
            lines(end.get("hubs ignored")),
        );
        if got != want {
            failed.push(format!("{name}: it ends {got:?}, the case has {want:?}"));
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

#[test]
fn the_refusal_codes_are_the_notes_and_the_references() {
    // The codes are not in the log (`REFUSE` is one line for all). Each case's note
    // names one where §5.1 does, and the reference reports its own for KS-08 and 09.
    let codes = |n: u32| run(&json::case(&format!("tier2/t2-ks-{n:02}"))).refused;
    let named = |list: &[(&str, u8)]| -> Vec<(String, u8)> {
        list.iter().map(|(b, c)| (b.to_string(), *c)).collect()
    };
    assert_eq!(codes(1), named(&[("x4", 7)]), "the removal limit");
    assert_eq!(
        codes(2),
        named(&[("x1", 7), ("x1a", 7)]),
        "no record: no removal yet"
    );
    assert_eq!(
        codes(3),
        named(&[("other", 8), ("other", 1)]),
        "not caught up; not next"
    );
    assert_eq!(
        codes(4),
        named(&[("y1", 8)]),
        "no HEAD in the last 150 seconds"
    );
    assert_eq!(
        codes(10),
        named(&[("y2", 4)]),
        "the position is saved for another body"
    );
    assert_eq!(codes(11), named(&[("y2", 4), ("y2", 4)]));
    for n in [8, 9] {
        let theirs = json::vector(&format!("tier2-ks/t2-ks-{n:02}"));
        let want: Vec<(String, u8)> = theirs
            .get("refusal codes (SUBMIT_RESULT, not part of the log)")
            .list()
            .iter()
            .map(|r| {
                (
                    r.get("body").text().to_string(),
                    r.get("code").number() as u8,
                )
            })
            .collect();
        assert_eq!(codes(n), want, "t2-ks-{n:02}: the reference's codes");
    }
}

#[test]
fn the_harness_builds_the_references_bodies() {
    // The reference's own bytes for KS-08 and KS-09: `p0`, and each body as it is
    // submitted. The harness shares no code with it.
    for n in [8, 9] {
        let name = format!("t2-ks-{n:02}");
        let ks = Ks::new(&lines(
            json::case(&format!("tier2/{name}")).get("definitions"),
        ));
        let theirs = json::vector(&format!("tier2-ks/{name}"));
        json::same(
            &format!("{name}: network_id"),
            &ks.network,
            theirs.get("network_id"),
        );
        json::same(&format!("{name}: p0"), &ks.p0, theirs.get("p0"));
        for (body, built) in &ks.bodies {
            let object = theirs.get("objects").get(body);
            json::same(
                &format!("{name}: {body}'s id"),
                &built.id,
                object.get("entry_id"),
            );
            json::same(
                &format!("{name}: {body} as submitted"),
                &built.submitted,
                object.get("submitted (without co-signature)"),
            );
        }
    }
}

/// A signer on `p0` that has caught up from one hub, and that hub's id.
fn caught_up(ks: &Ks, records: Option<Records>) -> (Signer, [u8; 16]) {
    let machine = Machine::start(&P, ks.chain.clone(), None).expect("a machine");
    let mut signer = Signer::start(machine, records, 1000);
    let hub = ks.hubs[0].1;
    assert_eq!(
        signer.hub_answers(&P, hub, ks.p0, &[]),
        [Event::CaughtUp],
        "a hub with nothing above its head"
    );
    (signer, hub)
}

fn defs(lines: &[&str]) -> Vec<String> {
    lines.iter().map(|l| l.to_string()).collect()
}

#[test]
fn a_bad_approval_a_wrong_count_and_the_console_with_no_hub() {
    let ks = Ks::new(&defs(&[
        "HUB h1 behind",
        "NHUBS 1",
        "SIGNER p0 1000 s1",
        "BODY y1 p0 ord -",
        "BODY x1 p0 remove1 tokC",
    ]));
    let key = hybrid(0x24);
    let (mut signer, _) = caught_up(&ks, Some(Records::default()));
    // Code 2: an approval's signature does not verify.
    let mut bad = SignedEntry::decode(&ks.bodies["y1"].submitted).expect("an entry");
    if let Approval::Indexed(_, sig) = &mut bad.approvals[0] {
        sig[7] ^= 1;
    }
    let answer = signer.submit(&P, &key, &mut Zeros, &bad.encode(), Via::Network);
    assert_eq!(answer.code, Code::BadSignature);
    // Code 3: a one-token removal carrying two approvals (§2.3 takes exactly the
    // number required).
    let good = SignedEntry::decode(&ks.bodies["x1"].submitted).expect("an entry");
    let (parent, _) = &ks.states["p0"];
    let two = signed_entry(
        parent,
        good.body.clone(),
        &[Token::A, Token::C],
        None,
        CoSigner::Active,
    );
    let mut two_unsigned = two;
    two_unsigned.cosign = None;
    let answer = signer.submit(&P, &key, &mut Zeros, &two_unsigned.encode(), Via::Network);
    assert_eq!(answer.code, Code::BadChange);
    // Nothing was saved for the position by either: the good body is co-signed.
    assert!(signer.records().positions.is_empty());
    let answer = signer.submit(
        &P,
        &key,
        &mut Zeros,
        &ks.bodies["y1"].submitted,
        Via::Network,
    );
    assert_eq!(answer.code, Code::Accepted);
    let signed =
        SignedEntry::decode(&answer.entry.expect("the co-signed entry")).expect("an entry");
    signed
        .verify_cosign(key.public())
        .expect("its co-signature verifies under the signer's key");
    // With no hub at all after a start: nothing from the network (8), and no
    // heartbeat; the console, confirmed, is co-signed.
    let machine = Machine::start(&P, ks.chain.clone(), None).expect("a machine");
    let mut alone = Signer::start(machine, Some(Records::default()), 1000);
    assert!(
        alone.tick(&P, &key, &mut Zeros, 300).is_empty(),
        "no heartbeat before a hub answers"
    );
    let net = alone.submit(
        &P,
        &key,
        &mut Zeros,
        &ks.bodies["y1"].submitted,
        Via::Network,
    );
    assert_eq!(net.code, Code::NotCaughtUp);
    let console = alone.submit(
        &P,
        &key,
        &mut Zeros,
        &ks.bodies["y1"].submitted,
        Via::Console,
    );
    assert_eq!(console.code, Code::Accepted);
}

#[test]
fn the_removal_counts_survive_a_restart_with_its_records() {
    let ks = Ks::new(&defs(&[
        "HUB h1 behind",
        "NHUBS 1",
        "SIGNER p0 1000 s1",
        "BODY x1 p0 remove1 tokC",
        "BODY x2 x1 remove1 tokC",
        "BODY x3 x2 remove1 tokC",
        "BODY x4 x3 remove1 tokC",
    ]));
    let key = hybrid(0x24);
    let (mut signer, hub) = caught_up(&ks, Some(Records::default()));
    for name in ["x1", "x2", "x3"] {
        let answer = signer.submit(
            &P,
            &key,
            &mut Zeros,
            &ks.bodies[name].submitted,
            Via::Network,
        );
        assert_eq!(answer.code, Code::Accepted, "{name}");
    }
    assert_eq!(signer.records().removals.len(), 3);
    // Stopped and started with its records: the fourth is still refused.
    let machine =
        Machine::restore(&P, &signer.machine().saved(), None).expect("what it saved restores");
    let mut again = Signer::start(machine, Some(signer.records().clone()), signer.time());
    let head = again.machine().log().head();
    again.hub_answers(&P, hub, head, &[]);
    let answer = again.submit(
        &P,
        &key,
        &mut Zeros,
        &ks.bodies["x4"].submitted,
        Via::Network,
    );
    assert_eq!(answer.code, Code::Limit);
}

#[test]
fn one_binding_a_machine_in_3600_seconds() {
    // §5.1: "It refuses more than one binding per machine per 3,600 seconds and raises
    // an alarm at the second."
    let ks = Ks::new(&defs(&["HUB h1 behind", "NHUBS 1", "SIGNER p0 1000 s1"]));
    let key = hybrid(0x24);
    let device = hybrid(0xA1);
    let (mut signer, hub) = caught_up(&ks, Some(Records::default()));
    let binding = |signer: &Signer, counter: u64| -> Vec<u8> {
        let log = signer.machine().log();
        let state = log.state();
        let m01 = state
            .members
            .iter()
            .find(|m| m.name == name_bytes("m01"))
            .expect("m01");
        let (s, ek_s) = static_keys(0x60 + counter as u8, 0x70 + counter as u8);
        let change = Change::Binding {
            peer_id: m01.peer_id,
            counter,
            s,
            ek_s,
            suites: 1,
        };
        let after = apply(&P, state, &change).expect("the binding applies");
        let (change_type, bytes) = change.encode();
        let body = Body {
            network_id: ks.network,
            epoch: log.head_epoch() + 1,
            prev: log.head(),
            change_type,
            change: bytes,
            state_hash: after.hash(&P),
        };
        let mut entry = signed_entry(state, body, &[], Some(&device), CoSigner::Active);
        entry.cosign = None;
        entry.encode()
    };
    let first = binding(&signer, 1);
    assert_eq!(
        signer
            .submit(&P, &key, &mut Zeros, &first, Via::Network)
            .code,
        Code::Accepted
    );
    let second = binding(&signer, 2);
    let answer = signer.submit(&P, &key, &mut Zeros, &second, Via::Network);
    assert_eq!(answer.code, Code::Limit);
    assert!(answer.binding_alarm, "an alarm at the second");
    // 3,599 seconds after the first: still refused. At 3,600 it is co-signed.
    signer.tick(&P, &key, &mut Zeros, 3_599);
    let head = signer.machine().log().head();
    signer.hub_answers(&P, hub, head, &[]);
    assert_eq!(
        signer
            .submit(&P, &key, &mut Zeros, &second, Via::Network)
            .code,
        Code::Limit
    );
    signer.tick(&P, &key, &mut Zeros, 1);
    assert_eq!(
        signer
            .submit(&P, &key, &mut Zeros, &second, Via::Network)
            .code,
        Code::Accepted
    );
}

/// A machine's own binding on the signer's head: `counter`, new static keys of that
/// number, signed by `device`, with no co-signature.
fn own_binding(
    ks: &Ks,
    signer: &Signer,
    peer_id: [u8; 16],
    counter: u64,
    device: &HybridSecret,
) -> Vec<u8> {
    let log = signer.machine().log();
    let state = log.state();
    let (s, ek_s) = static_keys(0x60 + counter as u8, 0x70 + counter as u8);
    let change = Change::Binding {
        peer_id,
        counter,
        s,
        ek_s,
        suites: 1,
    };
    let after = apply(&P, state, &change).expect("the binding applies");
    let (change_type, bytes) = change.encode();
    let body = Body {
        network_id: ks.network,
        epoch: log.head_epoch() + 1,
        prev: log.head(),
        change_type,
        change: bytes,
        state_hash: after.hash(&P),
    };
    let mut entry = signed_entry(state, body, &[], Some(device), CoSigner::Active);
    entry.cosign = None;
    entry.encode()
}

/// A change on the signer's head approved by two tokens, with no co-signature.
fn approved_by_two(ks: &Ks, signer: &Signer, change: &Change) -> Vec<u8> {
    let log = signer.machine().log();
    let state = log.state();
    let after = apply(&P, state, change).expect("the change applies");
    let (change_type, bytes) = change.encode();
    let body = Body {
        network_id: ks.network,
        epoch: log.head_epoch() + 1,
        prev: log.head(),
        change_type,
        change: bytes,
        state_hash: after.hash(&P),
    };
    let mut entry = signed_entry(state, body, &[Token::A, Token::B], None, CoSigner::Active);
    entry.cosign = None;
    entry.encode()
}

/// The signer's time moves on and its hub answers with the signer's own head.
fn later(signer: &mut Signer, key: &HybridSecret, hub: [u8; 16], seconds: u64) {
    signer.tick(&P, key, &mut Zeros, seconds);
    let head = signer.machine().log().head();
    signer.hub_answers(&P, hub, head, &[]);
}

/// One case of the reference's record of the binding limits across a `0x04` (CN197,
/// control draft 138, §5.1 with §3.4; `node-binding-limits-follow-the-machine`), on a
/// real signer. The record is of names, not bytes: the machine is `m01` for its M and
/// the hub `h2` for its H2, and the name after the replacement is the same machine
/// under its new `peer_id`.
///
/// Compared, event by event at the record's signer times: the signer's answer
/// (co-signed, or `SUBMIT_RESULT` 7 with the reason the record gives) and the alarms so
/// far; "the same body again" is the body that was refused, submitted again. At the
/// end: the last binding the signer holds, under which `peer_id` and of which second,
/// and its hubs' last bindings.
///
/// Not compared: the entries' other checks (§2.4), which the record does not run and
/// the signer does.
fn cn197(case: &str, world: &[&str], a_hub: bool) {
    let file = json::vector("node/node-binding-limits-follow-the-machine");
    let case_json = file.get("cases").get(case);
    let tag = format!("CN197 {case}");
    let ks = Ks::new(&defs(world));
    let key = hybrid(0x24);
    let (mut signer, hub) = caught_up(&ks, Some(Records::default()));
    // The machine: its `peer_id`, its device key, the counter of its record, and the
    // record's name for it now.
    let (mut id, mut device, next) = if a_hub {
        (ks.hubs[1].1, hybrid(0xD2), hybrid(0xD9))
    } else {
        let state = signer.machine().log().state();
        let m01 = state
            .members
            .iter()
            .find(|m| m.name == name_bytes("m01"))
            .expect("m01");
        (m01.peer_id, hybrid(0xA1), hybrid(0xA9))
    };
    let mut name = if a_hub { "H2" } else { "M" }.to_string();
    let mut counter = 0;
    let start = signer.time();
    let (mut now, mut alarms) = (0, 0);
    // A binding the signer refused: "the same body again" at the next event.
    let mut refused: Option<Vec<u8>> = None;

    let events = case_json
        .get("events (t, what, the signer's answer, why, alarms so far)")
        .list();
    assert!(!events.is_empty(), "{tag}: the record has events");
    for event in events {
        let row = event.list();
        let (at, what, want, why) = (row[0].number(), row[1].text(), row[2].text(), &row[3]);
        assert!(at >= now, "{tag}: the events are in order");
        if at > now {
            later(&mut signer, &key, hub, at - now);
            now = at;
        }
        let mut renamed: Option<([u8; 16], String)> = None;
        let bytes = if let Some(who) = what.strip_prefix("a binding of ") {
            assert_eq!(who, name, "{tag}: the machine's name at {at} s");
            match refused.take() {
                Some(bytes) => bytes,
                None => own_binding(&ks, &signer, id, counter + 1, &device),
            }
        } else if let Some(rest) = what.strip_prefix("a 0x04: ") {
            let (old, new) = rest.split_once(" becomes ").expect("old becomes new");
            assert_eq!(old, name, "{tag}: the machine's name at {at} s");
            let state = signer.machine().log().state();
            let public = next.public().clone();
            let new_id = peer_id(&P, &public);
            assert_ne!(new_id, id);
            let change = if a_hub {
                let mut record = state
                    .hubs
                    .iter()
                    .find(|h| h.peer_id == id)
                    .expect("the hub")
                    .clone();
                record.device = public;
                record.peer_id = new_id;
                Change::ReplaceHubKey(id, Box::new(record))
            } else {
                let mut record = state
                    .members
                    .iter()
                    .find(|m| m.peer_id == id)
                    .expect("the member")
                    .clone();
                record.device = public;
                record.peer_id = new_id;
                Change::ReplaceMemberKey(id, Box::new(record))
            };
            renamed = Some((new_id, new.to_string()));
            approved_by_two(&ks, &signer, &change)
        } else {
            panic!("{tag}: an event this replay does not know: {what}");
        };
        let answer = signer.submit(&P, &key, &mut Zeros, &bytes, Via::Network);
        match want {
            "co-signed" => {
                assert_eq!(answer.code, Code::Accepted, "{tag}: at {at} s, {what}");
                assert!(!answer.binding_alarm, "{tag}: no alarm at {at} s");
                assert!(matches!(why, Json::Null), "{tag}: no reason at {at} s");
                match renamed {
                    Some((new_id, new)) => {
                        id = new_id;
                        name = new;
                        device = hybrid(if a_hub { 0xD9 } else { 0xA9 });
                    }
                    None => counter += 1,
                }
            }
            "SUBMIT_RESULT 7" => {
                assert_eq!(answer.code, Code::Limit, "{tag}: at {at} s, {what}");
                assert!(answer.binding_alarm, "{tag}: the alarm at {at} s");
                assert!(
                    why.text()
                        .contains("a second binding for one machine within 3,600 s"),
                    "{tag}: {}",
                    why.text()
                );
                assert!(renamed.is_none(), "{tag}: a binding is what is refused");
                refused = Some(bytes);
            }
            other => panic!("{tag}: an answer this replay does not know: {other}"),
        }
        alarms += u64::from(answer.binding_alarm);
        assert_eq!(
            alarms,
            row[4].number(),
            "{tag}: the alarms so far at {at} s"
        );
    }

    // The end: the last binding it holds is the machine's, under its name of now.
    let Json::Object(last) = case_json.get("the signer's last binding per peer_id at the end")
    else {
        panic!("{tag}: the last bindings are an object");
    };
    assert_eq!(last.len(), 1, "{tag}: one machine");
    assert_eq!(last[0].0, name, "{tag}: under its name of now");
    let bindings = &signer.records().bindings;
    assert!(
        bindings.iter().all(|(who, _)| who == &id),
        "{tag}: every binding it keeps is under the machine's peer_id of now"
    );
    assert_eq!(
        bindings.iter().map(|(_, at)| *at - start).max(),
        Some(last[0].1.number()),
        "{tag}: the second of its last binding"
    );
    let Json::Object(hubs) = case_json.get("its hubs' last bindings at the end") else {
        panic!("{tag}: the hubs' last bindings are an object");
    };
    let hub_bindings = &signer.records().hub_bindings;
    assert_eq!(
        hub_bindings.len(),
        hubs.len(),
        "{tag}: the hubs' last bindings"
    );
    for (who, at) in hubs {
        assert_eq!(who, &name, "{tag}: the hub's name of now");
        assert_eq!(
            hub_bindings[0],
            (id, start + at.number()),
            "{tag}: the hub's own last binding, under its peer_id of now"
        );
    }
    assert_eq!(
        a_hub,
        !hubs.is_empty(),
        "{tag}: only a hub's binding is a hub's"
    );
}

/// §5.1 with §3.4: a `0x04` keeps everything of the record but the device key, and the
/// limit is on the machine's bindings. The hour is counted from the binding, not from
/// the replacement.
#[test]
fn cn197_a_a_members_hour_across_its_device_key_replacement_on_the_references_record() {
    cn197(
        "(a)",
        &["HUB h1 behind", "NHUBS 1", "SIGNER p0 1000 s1"],
        false,
    );
}

/// The signer stopped and started with what it saved: its machine and its records.
fn restarted(signer: &Signer, hub: [u8; 16]) -> Signer {
    let machine =
        Machine::restore(&P, &signer.machine().saved(), None).expect("what it saved restores");
    let mut again = Signer::start(machine, Some(signer.records().clone()), signer.time());
    let head = again.machine().log().head();
    again.hub_answers(&P, hub, head, &[]);
    again
}

#[test]
fn the_hour_follows_a_machine_across_a_restart_and_a_device_key_replacement() {
    // The time of a machine's last binding is in the signer's records, so a restart does
    // not forget it (§5.1). A signer that restarts between the binding and the `0x04`
    // reads it back under the old `peer_id`, and carries it to the new one when it
    // co-signs the replacement; one that restarts after the `0x04` reads it back under
    // the new one. The binding inside the hour is refused either way.
    let ks = Ks::new(&defs(&["HUB h1 behind", "NHUBS 1", "SIGNER p0 1000 s1"]));
    let key = hybrid(0x24);
    let (mut signer, hub) = caught_up(&ks, Some(Records::default()));
    let m01 = signer
        .machine()
        .log()
        .state()
        .members
        .iter()
        .find(|m| m.name == name_bytes("m01"))
        .expect("m01")
        .clone();
    let first = own_binding(&ks, &signer, m01.peer_id, 1, &hybrid(0xA1));
    assert_eq!(
        signer
            .submit(&P, &key, &mut Zeros, &first, Via::Network)
            .code,
        Code::Accepted
    );
    later(&mut signer, &key, hub, 500);
    // Stopped and started between the binding and the replacement.
    let mut signer = restarted(&signer, hub);
    assert_eq!(
        signer
            .records()
            .bindings
            .iter()
            .map(|b| b.0)
            .collect::<Vec<_>>(),
        vec![m01.peer_id],
        "read back under the old peer_id"
    );
    later(&mut signer, &key, hub, 500);
    let next = hybrid(0xA9);
    let mut record = signer
        .machine()
        .log()
        .state()
        .members
        .iter()
        .find(|m| m.peer_id == m01.peer_id)
        .expect("m01")
        .clone();
    record.device = next.public().clone();
    record.peer_id = peer_id(&P, &record.device);
    let new_id = record.peer_id;
    let rekey = approved_by_two(
        &ks,
        &signer,
        &Change::ReplaceMemberKey(m01.peer_id, Box::new(record)),
    );
    assert_eq!(
        signer
            .submit(&P, &key, &mut Zeros, &rekey, Via::Network)
            .code,
        Code::Accepted
    );
    later(&mut signer, &key, hub, 200);
    let second = own_binding(&ks, &signer, new_id, 2, &next);
    let answer = signer.submit(&P, &key, &mut Zeros, &second, Via::Network);
    assert_eq!(answer.code, Code::Limit, "1,200 seconds after its last");
    assert!(answer.binding_alarm, "an alarm at the second");
    // Stopped and started after the replacement: still refused, and co-signed when the
    // hour from the binding is over.
    let mut signer = restarted(&signer, hub);
    assert_eq!(
        signer
            .records()
            .bindings
            .iter()
            .map(|b| b.0)
            .collect::<Vec<_>>(),
        vec![new_id],
        "read back under the new peer_id"
    );
    let answer = signer.submit(&P, &key, &mut Zeros, &second, Via::Network);
    assert_eq!(answer.code, Code::Limit);
    assert!(answer.binding_alarm);
    later(&mut signer, &key, hub, 2_399);
    assert_eq!(
        signer
            .submit(&P, &key, &mut Zeros, &second, Via::Network)
            .code,
        Code::Limit
    );
    later(&mut signer, &key, hub, 1);
    assert_eq!(
        signer
            .submit(&P, &key, &mut Zeros, &second, Via::Network)
            .code,
        Code::Accepted
    );
}

/// §3.4's wait between two hubs' bindings (`longest_absence`) is for ANOTHER hub's last
/// binding. A hub whose device key was replaced is the same hub: once its own hour is
/// over its next binding is co-signed, and is not held back by its own last one under
/// the old `peer_id`.
#[test]
fn cn197_b_a_hubs_own_hour_across_its_device_key_replacement_on_the_references_record() {
    cn197(
        "(b)",
        &[
            "HUB h1 behind",
            "HUB h2 behind",
            "NHUBS 1",
            "SIGNER p0 1000 s1",
        ],
        true,
    );
}

#[test]
fn a_reroot_that_leaves_out_a_veto_the_signer_holds_is_refused() {
    // §4.3 (draft 46): the signer co-signs a re-root only if "it lists every veto the
    // signer holds in force whose two keys are in its admin list".
    let ks = Ks::new(&defs(&[
        "HUB h1 behind",
        "NHUBS 1",
        "SIGNER p0 1000 s1",
        "BODY bare p0 rr2 -",
        "BODY full p0 rr2 - tokC",
    ]));
    let key = hybrid(0x24);
    let (mut signer, _) = caught_up(&ks, Some(Records::default()));
    let mut veto = Veto {
        network_id: ks.network,
        base: signer.machine().log().last_reroot(),
        vetoed: token("tokC").record(),
        by: Token::B.record(),
        sig: [0; 64],
    };
    veto.sig = Token::B.sign(b"k5r object", &veto.signed_part());
    signer.give_veto(&P, &veto.encode());
    assert!(signer.machine().vetoed(&[token("tokC").record()]));
    // Both tokens approve `bare`, and it keeps the whole admin list, but it does not
    // list the veto: refused, and nothing is recorded for the position.
    let bare = &ks.bodies["bare"].submitted;
    let answer = signer.submit(&P, &key, &mut Zeros, bare, Via::Network);
    assert_eq!(answer.code, Code::BadChange);
    // The same re-root with the veto listed is co-signed, and the veto stays in force
    // at the signer through the list.
    let full = &ks.bodies["full"].submitted;
    let answer = signer.submit(&P, &key, &mut Zeros, full, Via::Network);
    assert_eq!(answer.code, Code::Accepted);
    assert!(signer.machine().vetoed(&[token("tokC").record()]));
    assert!(signer.machine().vetoes().is_empty(), "with no object");
}

#[test]
fn cn151_a_signer_that_holds_a_fork_proof_co_signs_no_ordinary_entry_and_goes_on_with_heartbeats() {
    // Control §5.1 (draft 68): the signer takes a `FORK_PROOF` from a hub as every
    // machine does; while it holds a proof that counts it co-signs no ordinary entry
    // (`SUBMIT_RESULT` 10), after the answers for a position already signed and before
    // "not next after head"; it goes on signing heartbeats.
    let ks = Ks::new(&defs(&[
        "HUB h1 behind",
        "NHUBS 1",
        "SIGNER p0 1000 s1",
        "BODY y1 p0 ord -",
        "BODY y2 p0 ord -",
        "BODY w1 y1 ord -",
    ]));
    let key = hybrid(0x24);
    let (mut signer, hub) = caught_up(&ks, Some(Records::default()));
    // It co-signs `y1` on its head, before any proof.
    let first = signer.submit(
        &P,
        &key,
        &mut Zeros,
        &ks.bodies["y1"].submitted,
        Via::Network,
    );
    assert_eq!(first.code, Code::Accepted);
    let stored = first.entry.clone().expect("the co-signed entry");
    assert!(signer.machine().log().frozen().is_none());
    // A hub gives it a proof: two co-signed ordinary bodies on one parent.
    signer.give_proof(
        &P,
        hub,
        &ks.bodies["y1"].cosigned,
        &ks.bodies["y2"].cosigned,
    );
    assert_eq!(
        signer.machine().log().frozen(),
        Some(ks.p0),
        "its log is frozen at the parent"
    );
    // An ordinary body built on its head: code 10, and nothing is saved for it.
    let before = signer.records().clone();
    let answer = signer.submit(
        &P,
        &key,
        &mut Zeros,
        &ks.bodies["w1"].submitted,
        Via::Network,
    );
    assert_eq!(answer.code, Code::Forked);
    assert_eq!(answer.code as u8, 10);
    assert!(answer.entry.is_none());
    assert_eq!(signer.records(), &before, "nothing saved for that position");
    // The body it co-signed before the proof, again: 0 and the SAME stored bytes.
    let again = signer.submit(
        &P,
        &key,
        &mut Zeros,
        &ks.bodies["y1"].submitted,
        Via::Network,
    );
    assert_eq!(again.code, Code::Accepted);
    assert!(again.again);
    assert_eq!(again.entry, Some(stored));
    // Another body at the position it signed: 4, which is checked before 10.
    let other = signer.submit(
        &P,
        &key,
        &mut Zeros,
        &ks.bodies["y2"].submitted,
        Via::Network,
    );
    assert_eq!(other.code, Code::PositionSigned);
    // Its heartbeats go on: leases must not lapse while the fork is repaired.
    let events = signer.tick(&P, &key, &mut Zeros, 61);
    assert!(
        events.iter().any(|e| matches!(e, Event::Heartbeat(_))),
        "{events:?}"
    );
}
