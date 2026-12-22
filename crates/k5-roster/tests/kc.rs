//! The twenty-five time cases (`vectors/control/tier2/t2-kc-*`): heartbeats, `top` and
//! `est`, the lowering rule, the operator's settle, the lease, what a re-root does to
//! time, and (14 to 25) re-arming after a start by the heartbeat held (§6.3 rule 7). For each case the harness builds the real signed heartbeats and re-roots,
//! gives them to `k5roster::reroot::Machine` as the case's events say, prints the log
//! in the case's format, and requires it to equal the case's own trace, line for line,
//! and the machine to end as the case says. The full logs (every `TICK` and its
//! answers) are also written out (to `K5_ROSTER_LOGS`, if set) for the model's monitor
//! to judge as an outside program (`scripts/check.sh`).

mod judge;

use judge::json::{self, Json};
use judge::timecase::Kc;
use judge::{CoSigner, P, Token, signed_entry};
use k5control::apply::apply;
use k5control::entry::{Body, Change};
use k5roster::reroot::{Did, Machine};
use k5roster::time::Timed;

fn lines(value: &Json) -> Vec<String> {
    value.list().iter().map(|l| l.text().to_string()).collect()
}

impl Kc {
    fn machine(&self) -> Machine {
        let fresh = Machine::start(&P, self.world.chain.clone(), None).expect("a machine");
        match self.start {
            None => fresh,
            Some((top, est)) => {
                let mut saved = fresh.saved();
                saved.top = Some(top);
                // A `saved` machine's `top` is an accepted heartbeat's (the README).
                saved.top_heartbeat = true;
                saved.est = Some(est);
                Machine::restore(&P, &saved, None).expect("it starts from what it saved")
            }
        }
    }

    /// The two lines after every event.
    fn status(&self, machine: &Machine) -> [String; 2] {
        let (top, est) = machine.time();
        [
            format!("> TIME M {} {}", top.unwrap_or(0), est.unwrap_or(0)),
            format!(
                "> LEASE M {}",
                if machine.lease_holds(self.lease) {
                    "yes"
                } else {
                    "no"
                }
            ),
        ]
    }
}

/// What one run of a case wrote and where its machine ended.
struct Ran {
    kc: Kc,
    full: Vec<String>,
    short: Vec<String>,
    machine: Machine,
}

fn run(case_file: &Json) -> Ran {
    let kc = Kc::new(&lines(case_file.get("definitions")));
    let mut machine = kc.machine();
    let (mut full, mut short) = (Vec::new(), Vec::new());
    // `est` as it was last written to disk: every 60 seconds of the machine's clock
    // from the case's beginning, and whenever a re-root or a settle sets it.
    let mut est_on_disk = machine.time().1;
    let mut ticks = 0u64;
    for event in lines(case_file.get("events")) {
        let words: Vec<&str> = event.split(' ').collect();
        let mut wrote: Vec<String> = Vec::new();
        match words[0] {
            "TICKS" => {
                let n: u64 = words[1].parse().expect("a count");
                for _ in 0..n {
                    let did = machine.tick(1);
                    assert!(did.is_empty(), "{did:?}");
                    ticks += 1;
                    if ticks.is_multiple_of(60) {
                        est_on_disk = machine.time().1;
                    }
                    full.push("TICK M".to_string());
                    full.extend(kc.status(&machine));
                }
                short.push(format!(
                    "# {n} TICK lines (one a second), each followed by its > lines; after the last:"
                ));
                short.extend(kc.status(&machine));
                continue;
            }
            "GIVE" => {
                let (bytes, heartbeat) = &kc.objects[words[1]];
                wrote.push(format!("GIVE M {}", words[1]));
                let did = if *heartbeat {
                    machine.give_heartbeat(bytes)
                } else {
                    machine.give(&P, bytes)
                };
                wrote.push(match did.first() {
                    Some(Did::Timed(Timed::Accept(_))) => format!("> ACCEPT M {}", words[1]),
                    Some(Did::Apply(_)) => {
                        est_on_disk = machine.time().1;
                        format!("> APPLY M {}", words[1])
                    }
                    Some(Did::Timed(Timed::Refuse(_)) | Did::Refuse(..)) => {
                        format!("> REFUSE M {}", words[1])
                    }
                    other => panic!("{}: {other:?}", words[1]),
                });
            }
            "HUBGIVE" => {
                let (bytes, heartbeat) = &kc.objects[words[1]];
                assert!(*heartbeat, "a hub hands a heartbeat");
                wrote.push(format!("HUBGIVE M {} {}", words[1], words[2]));
                let did = machine.give_heartbeat_from_hub(bytes, &kc.hubs[words[2]]);
                wrote.push(match did[..] {
                    [Did::Timed(Timed::Accept(_))] => format!("> ACCEPT M {}", words[1]),
                    [Did::Timed(Timed::Rearm(est))] => {
                        // Saved before the lease is used (§6.3 rule 7).
                        assert_eq!(Some(est), machine.time().1);
                        est_on_disk = machine.time().1;
                        format!("> REARM M {}", words[1])
                    }
                    [Did::Timed(Timed::Refuse(_))] => format!("> REFUSE M {}", words[1]),
                    ref other => panic!("{}: {other:?}", words[1]),
                });
            }
            "SETTLE" => {
                wrote.push("SETTLE M".to_string());
                wrote.push(match machine.settle()[..] {
                    [Did::Timed(Timed::Settled)] => {
                        est_on_disk = machine.time().1;
                        "> SETTLED M".to_string()
                    }
                    [Did::Timed(Timed::SettleRefused)] => "> REFUSE M settle".to_string(),
                    ref other => panic!("{other:?}"),
                });
            }
            "RESTART" => {
                wrote.push("RESTART M".to_string());
                // `top` is on disk at its value now; `est` at the value last written.
                let mut saved = machine.saved();
                saved.est = est_on_disk;
                machine = Machine::restore(&P, &saved, None).expect("what it saved restores");
            }
            other => panic!("no event {other}"),
        }
        wrote.extend(kc.status(&machine));
        full.extend(wrote.iter().cloned());
        short.extend(wrote);
    }
    Ran {
        kc,
        full,
        short,
        machine,
    }
}

#[test]
fn the_time_cases_line_for_line() {
    let logs_dir = std::env::var_os("K5_ROSTER_LOGS");
    let mut failed = Vec::new();
    for n in 1..=25 {
        let name = format!("t2-kc-{n:02}");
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
        // Where the machine ends.
        let end = case_file.get("at the end");
        let machine = &ran.machine;
        let (top, est) = machine.time();
        let active = if machine.log().state().signer_gen == 2 {
            "s2"
        } else {
            "s1"
        };
        let got = (
            top.unwrap_or(0),
            est.unwrap_or(0),
            machine.log().last_reroot_epoch(),
            active.to_string(),
            machine.lease_holds(ran.kc.lease),
        );
        let want = (
            end.get("top").number(),
            end.get("est").number(),
            end.get("time_epoch").number(),
            end.get("active signer key").text().to_string(),
            matches!(end.get("lease holds"), Json::Bool(true)),
        );
        if got != want {
            failed.push(format!("{name}: it ends {got:?}, the case has {want:?}"));
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

#[test]
fn settle_acts_in_its_sixtieth_second_and_not_in_the_sixty_first() {
    let kc = Kc::new(&[
        "HB h1100 s1 1100 0 on".to_string(),
        "MACHINE M s1 saved 1000 1600".to_string(),
    ]);
    for (wait, settled) in [(60, true), (61, false)] {
        let mut m = kc.machine();
        assert_eq!(
            m.settle(),
            [Did::Timed(Timed::SettleRefused)],
            "no heartbeat yet"
        );
        m.give_heartbeat(&kc.objects["h1100"].0);
        m.tick(wait);
        let want = if settled {
            Timed::Settled
        } else {
            Timed::SettleRefused
        };
        assert_eq!(
            m.settle(),
            [Did::Timed(want)],
            "{wait} s after the heartbeat"
        );
        let est = if settled { 1100 } else { 1600 + wait };
        assert_eq!(m.time(), (Some(1100), Some(est)));
    }
}

#[test]
fn a_reroot_makes_the_old_keys_heartbeats_dead_and_the_lease_wait_for_the_new() {
    // §6.5: after a re-root no heartbeat counts as accepted until the next; one of
    // the old generation, or of an epoch below `time_epoch`, is refused.
    let kc = Kc::new(&[
        "RR r1 5 2000 0 s2".to_string(),
        "HB hold s1 3000 0 on".to_string(),
        "HB hlow s2 3000 0 on".to_string(),
        "HB hnew s2 3000 5 on".to_string(),
        "HB hfirst s1 1500 0 on".to_string(),
        "MACHINE M s1 saved 1000 1000".to_string(),
    ]);
    let mut m = kc.machine();
    m.give_heartbeat(&kc.objects["hfirst"].0);
    assert!(m.lease_holds(600));
    assert!(matches!(
        m.give(&P, &kc.objects["r1"].0)[..],
        [Did::Apply(_)]
    ));
    assert_eq!(m.time(), (Some(2000), Some(2000)));
    assert!(!m.lease_holds(600), "control-only until the next heartbeat");
    assert_eq!(
        m.settle(),
        [Did::Timed(Timed::SettleRefused)],
        "none since the re-root"
    );
    for dead in ["hold", "hlow"] {
        assert!(
            matches!(
                m.give_heartbeat(&kc.objects[dead].0)[..],
                [Did::Timed(Timed::Refuse(_))]
            ),
            "{dead}"
        );
    }
    assert_eq!(
        m.give_heartbeat(&kc.objects["hnew"].0),
        [Did::Timed(Timed::Accept(3000))]
    );
    assert!(m.lease_holds(600));
    // What it saved starts again with both values and no heartbeat since the start.
    let saved = m.saved();
    let again = Machine::restore(&P, &saved, None).expect("restores");
    assert_eq!(again.time(), (Some(3000), Some(3000)));
    assert!(!again.lease_holds(600));
}

/// A machine of `kc` that has just started with `top` 1000, as a member or as the hub
/// `hub`, and with the flag that says `top` is a heartbeat's as given.
fn started(kc: &Kc, hub: Option<[u8; 16]>, top_heartbeat: bool) -> Machine {
    let fresh = Machine::start(&P, kc.world.chain.clone(), hub).expect("a machine");
    let mut saved = fresh.saved();
    saved.top = Some(1000);
    saved.top_heartbeat = top_heartbeat;
    saved.est = Some(1000);
    Machine::restore(&P, &saved, hub).expect("it starts from what it saved")
}

fn handed(machine: &mut Machine, kc: &Kc, beat: &str, hub: &[u8; 16]) -> Timed {
    match machine.give_heartbeat_from_hub(&kc.objects[beat].0, hub)[..] {
        [Did::Timed(timed)] => timed,
        ref other => panic!("{other:?}"),
    }
}

const NOT_NEWER: Timed = Timed::Refuse(k5roster::time::HeartbeatRefusal::NotNewer);

#[test]
fn a_hub_a_stranger_and_a_top_that_is_a_reroots_time_are_never_rearmed() {
    // §6.3 rule 7, what the cases do not reach.
    let kc = Kc::new(&["HUBS 3".to_string(), "HB h1000 s1 1000 0 on".to_string()]);
    let (ha, hb, hc) = (kc.hubs["ha"], kc.hubs["hb"], kc.hubs["hc"]);
    // "For members only": a hub handed the heartbeat by both other hubs.
    let mut hub = started(&kc, Some(ha), true);
    for from in [&hb, &hc, &hb] {
        assert_eq!(handed(&mut hub, &kc, "h1000", from), NOT_NEWER);
    }
    assert!(!hub.rearmed() && hub.time() == (Some(1000), Some(1000)));
    // "By a hub in its hub list": three machines that are no hub, then one true hub.
    let mut member = started(&kc, None, true);
    for stranger in [[0x71u8; 16], [0x72; 16], [0x73; 16]] {
        assert_eq!(handed(&mut member, &kc, "h1000", &stranger), NOT_NEWER);
    }
    assert_eq!(handed(&mut member, &kc, "h1000", &ha), NOT_NEWER);
    assert!(!member.rearmed() && !member.lease_holds(86_400));
    // One more true hub is the second of three.
    assert_eq!(handed(&mut member, &kc, "h1000", &hb), Timed::Rearm(1060));
    assert!(member.rearmed() && member.lease_holds(86_400));
    // "top must be a heartbeat's": the saved flag clear, every hub hands it.
    let mut unflagged = started(&kc, None, false);
    for from in [&ha, &hb, &hc] {
        assert_eq!(handed(&mut unflagged, &kc, "h1000", from), NOT_NEWER);
    }
    assert!(!unflagged.rearmed() && unflagged.time() == (Some(1000), Some(1000)));
    // The flag is saved as it stands: set by an accepted heartbeat, kept by a re-arm.
    assert!(member.saved().top_heartbeat && !unflagged.saved().top_heartbeat);
}

/// `hub` is removed by an entry of two tokens, which `machine` is given and applies.
fn remove_hub(kc: &mut Kc, machine: &mut Machine, hub: [u8; 16]) {
    let change = Change::Remove(hub);
    let after = apply(&P, &kc.world.state, &change).expect("the hub is removed");
    let last = kc.world.chain.last().expect("a chain");
    let (change_type, bytes) = change.encode();
    let body = Body {
        network_id: kc.world.chain[0].body.entry_id(&P),
        epoch: last.body.epoch + 1,
        prev: last.body.entry_id(&P),
        change_type,
        change: bytes,
        state_hash: after.hash(&P),
    };
    let entry = signed_entry(
        &kc.world.state,
        body,
        &[Token::A, Token::B],
        None,
        CoSigner::Active,
    );
    machine.give(&P, &entry.encode());
    assert_eq!(
        machine.log().state().hubs.len(),
        after.hubs.len(),
        "the removal is applied"
    );
    kc.world.chain.push(entry);
    kc.world.state = after;
}

#[test]
fn more_than_half_is_of_the_hub_list_as_it_stands_at_the_hand_over() {
    let mut kc = Kc::new(&["HUBS 3".to_string(), "HB h1000 s1 1000 0 on".to_string()]);
    let (ha, hb, hc) = (kc.hubs["ha"], kc.hubs["hb"], kc.hubs["hc"]);
    let mut machine = started(&kc, None, true);
    // hb hands it: one of three.
    assert_eq!(handed(&mut machine, &kc, "h1000", &hb), NOT_NEWER);
    // hb is removed (two tokens): the list is ha and hc.
    remove_hub(&mut kc, &mut machine, hb);
    // A re-arm is decided at a hand-over only: the shorter list re-arms nothing by itself.
    assert!(!machine.rearmed());
    // ha hands it. hb's hand-over no longer counts, and ha alone is one of two.
    assert_eq!(handed(&mut machine, &kc, "h1000", &ha), NOT_NEWER);
    // The removed hub hands it again: nothing.
    assert_eq!(handed(&mut machine, &kc, "h1000", &hb), NOT_NEWER);
    assert!(!machine.rearmed());
    // hc: both hubs of the list as it stands.
    assert_eq!(handed(&mut machine, &kc, "h1000", &hc), Timed::Rearm(1060));
}

#[test]
fn a_hub_is_counted_for_four_different_heartbeats_and_the_oldest_is_forgotten() {
    // Five good heartbeats of top's `issued` that differ in their `epoch` field.
    let mut definitions = vec!["HUBS 3".to_string()];
    for k in 0..5 {
        definitions.push(format!("HB e{k} s1 1000 {k} on"));
    }
    let kc = Kc::new(&definitions);
    let (ha, hb) = (kc.hubs["ha"], kc.hubs["hb"]);
    let mut machine = started(&kc, None, true);
    for k in 0..5 {
        assert_eq!(handed(&mut machine, &kc, &format!("e{k}"), &ha), NOT_NEWER);
    }
    // ha's hand-over of the first is forgotten: with hb's it would have been two of three.
    assert_eq!(handed(&mut machine, &kc, "e0", &hb), NOT_NEWER);
    assert!(!machine.rearmed());
    // The newest four still count.
    assert_eq!(handed(&mut machine, &kc, "e4", &hb), Timed::Rearm(1060));
}

/// `HUBS 3` and six good heartbeats of `top`'s `issued`, `e0` to `e5`, that differ in
/// their `epoch` field.
fn six_heartbeats() -> Kc {
    let mut definitions = vec!["HUBS 3".to_string()];
    for k in 0..6 {
        definitions.push(format!("HB e{k} s1 1000 {k} on"));
    }
    Kc::new(&definitions)
}

#[test]
fn a_heartbeat_handed_again_by_the_same_hub_is_not_another_one() {
    // Draft 54: "a hub handing again a heartbeat it is already counted for changes
    // nothing and isn't a fifth".
    let kc = six_heartbeats();
    let (ha, hb) = (kc.hubs["ha"], kc.hubs["hb"]);
    let mut machine = started(&kc, None, true);
    // ha: e0, e1, e2, e0 again three times, then e4: four different ones.
    for beat in ["e0", "e1", "e2", "e0", "e0", "e0", "e4"] {
        assert_eq!(handed(&mut machine, &kc, beat, &ha), NOT_NEWER);
    }
    // Nothing was forgotten: hb hands e0, the first, and that is two of three.
    assert_eq!(handed(&mut machine, &kc, "e0", &hb), Timed::Rearm(1060));
}

#[test]
fn the_oldest_is_the_one_that_hub_was_first_counted_for_and_only_its_own_count_goes() {
    // Draft 54: "'oldest' is the heartbeat that hub was FIRST counted for among those
    // it is still counted for; forgetting removes only that hub from that heartbeat's
    // count".
    let kc = six_heartbeats();
    let (ha, hb, hc) = (kc.hubs["ha"], kc.hubs["hb"], kc.hubs["hc"]);
    // hb is counted for e0 before ha is counted for anything, so e0 is the oldest
    // heartbeat the machine knows, and it is hb's. Then ha: e2, e3, e4, e5 (four), and
    // a fifth, e1.
    let run = || {
        let mut machine = started(&kc, None, true);
        assert_eq!(handed(&mut machine, &kc, "e0", &hb), NOT_NEWER);
        for beat in ["e2", "e3", "e4", "e5", "e1"] {
            assert_eq!(handed(&mut machine, &kc, beat, &ha), NOT_NEWER);
        }
        machine
    };
    // ha's count of e2, the one IT was first counted for, is gone: hc's e2 is one of three.
    let mut machine = run();
    assert_eq!(handed(&mut machine, &kc, "e2", &hc), NOT_NEWER);
    // ha's count of e3, its second, is still there: hb's e3 is two of three.
    assert_eq!(handed(&mut machine, &kc, "e3", &hb), Timed::Rearm(1060));
    // hb's count of e0 was not touched by ha's fifth: hc's e0 is two of three.
    let mut machine = run();
    assert_eq!(handed(&mut machine, &kc, "e0", &hc), Timed::Rearm(1060));
}

#[test]
fn a_hubs_oldest_is_its_own_first_even_where_another_hub_handed_a_heartbeat_before_it() {
    // The order that tells "the heartbeat THAT HUB was first counted for" from "the
    // heartbeat the machine saw first". hb hands e3 before anyone, and is then removed
    // from the list, so its hand-over stays in the count and counts for nothing. ha
    // hands e0, e1, e2, then e3 (its fourth, and the machine's oldest), then a fifth.
    let run = || {
        let mut kc = six_heartbeats();
        let (ha, hb, hc) = (kc.hubs["ha"], kc.hubs["hb"], kc.hubs["hc"]);
        let mut machine = started(&kc, None, true);
        assert_eq!(handed(&mut machine, &kc, "e3", &hb), NOT_NEWER);
        remove_hub(&mut kc, &mut machine, hb);
        for beat in ["e0", "e1", "e2", "e3", "e4"] {
            assert_eq!(handed(&mut machine, &kc, beat, &ha), NOT_NEWER);
        }
        (kc, machine, hc)
    };
    // ha's fifth forgot ha's count of e0, its own first: hc's e0 is one of two.
    let (kc, mut machine, hc) = run();
    assert_eq!(handed(&mut machine, &kc, "e0", &hc), NOT_NEWER);
    // And kept ha's count of e3, though e3 is the oldest heartbeat the machine knows:
    // hc's e3 is both hubs of the list.
    let (kc, mut machine, hc) = run();
    assert_eq!(handed(&mut machine, &kc, "e3", &hc), Timed::Rearm(1060));
}
