//! The health judge and the watcher (the release review's condition 4 for the
//! rollback that may not run).

use super::*;

/// A member as it stood before the upgrade: running, tunnel up, a hub session, a
/// heartbeat, one doctor failure it already had.
fn member() -> Facts {
    Facts {
        running: true,
        tunnel_on: true,
        roster_epoch: 7,
        doctor_fails: vec!["clock: an old failure".into()],
        hub_sessions: 2,
        heartbeat_fresh: true,
        top: 500,
        ..Facts::default()
    }
}

fn signer() -> Facts {
    Facts {
        running: true,
        roster_epoch: 7,
        hub_sessions: 2,
        signer_caught_up: true,
        heartbeats_signed: 1,
        signer_key_active: true,
        ..Facts::default()
    }
}

fn not_yet(role: Role, before: &Facts, now: &Facts, says: &str) {
    match judge(role, before, now) {
        Verdict::NotYet(why) => assert!(
            why.iter().any(|w| w.contains(says)),
            "{says:?} not among {why:?}"
        ),
        Verdict::Healthy => panic!("healthy, though {says}"),
    }
}

/// Each thing that held before must hold after, by role; what did not hold before is not
/// asked for.
#[test]
fn healthy_is_what_held_before_by_role() {
    let before = member();
    assert_eq!(judge(Role::Member, &before, &before), Verdict::Healthy);
    let with = |f: &dyn Fn(&mut Facts)| {
        let mut x = before.clone();
        f(&mut x);
        x
    };
    not_yet(
        Role::Member,
        &before,
        &with(&|x| x.running = false),
        "not running",
    );
    not_yet(
        Role::Member,
        &before,
        &with(&|x| x.tunnel_on = false),
        "tunnel",
    );
    not_yet(
        Role::Member,
        &before,
        &with(&|x| x.hub_sessions = 0),
        "session with a hub",
    );
    not_yet(
        Role::Member,
        &before,
        &with(&|x| x.heartbeat_fresh = false),
        "heartbeat",
    );
    not_yet(Role::Member, &before, &with(&|x| x.top = 499), "top");
    not_yet(
        Role::Member,
        &before,
        &with(&|x| x.roster_epoch = 6),
        "epoch",
    );
    not_yet(Role::Member, &before, &with(&|x| x.frozen = true), "frozen");
    not_yet(
        Role::Member,
        &before,
        &with(&|x| x.reroot_conflict = true),
        "conflict",
    );
    not_yet(
        Role::Member,
        &before,
        &with(&|x| x.doctor_fails.push("routes: missing".into())),
        "routes: missing",
    );
    not_yet(
        Role::Member,
        &before,
        &with(&|x| x.alarms.push(format!("this machine is {NOT_SIGNER}"))),
        NOT_SIGNER,
    );
    // The failure it had before is no reason; more epochs and a later top are fine.
    assert_eq!(
        judge(
            Role::Member,
            &before,
            &with(&|x| {
                x.roster_epoch = 9;
                x.top = 900;
            })
        ),
        Verdict::Healthy
    );
    // What did not hold before is not asked for.
    let lonely = Facts {
        hub_sessions: 0,
        heartbeat_fresh: false,
        tunnel_on: false,
        frozen: true,
        ..member()
    };
    assert_eq!(judge(Role::Member, &lonely, &lonely), Verdict::Healthy);
    // A hub: a session with a member or another hub.
    let hub = Facts {
        member_sessions: 3,
        hub_sessions: 0,
        ..member()
    };
    assert_eq!(judge(Role::Hub, &hub, &hub), Verdict::Healthy);
    let other_hub = Facts {
        member_sessions: 0,
        hub_sessions: 1,
        ..member()
    };
    assert_eq!(judge(Role::Hub, &hub, &other_hub), Verdict::Healthy);
    not_yet(
        Role::Hub,
        &hub,
        &Facts {
            member_sessions: 0,
            hub_sessions: 0,
            ..member()
        },
        "member or another hub",
    );
}

/// The signer: caught up, a heartbeat signed since its start, its key the active one, a
/// hub session; it has no tunnel.
#[test]
fn the_signer_is_healthy_caught_up_signing_with_the_active_key() {
    let before = signer();
    assert_eq!(judge(Role::Signer, &before, &before), Verdict::Healthy);
    for (change, says) in [
        (
            Facts {
                signer_caught_up: false,
                ..signer()
            },
            "caught up",
        ),
        (
            Facts {
                heartbeats_signed: 0,
                ..signer()
            },
            "no heartbeat",
        ),
        (
            Facts {
                signer_key_active: false,
                ..signer()
            },
            "signer key",
        ),
        (
            Facts {
                hub_sessions: 0,
                ..signer()
            },
            "session with a hub",
        ),
    ] {
        not_yet(Role::Signer, &before, &change, says);
    }
}

fn look(secs: u64, restarts: u32, facts: Option<Facts>) -> Look {
    Look {
        secs,
        restarts,
        facts,
    }
}

/// Healthy within the limit: committed. Never healthy: waited for until the limit
/// (120 s), then rolled back; the previous version healthy: rolled back, done; looked at
/// again after that, nothing more.
#[test]
fn the_watcher_commits_or_rolls_back_at_the_limit() {
    let before = member();
    let sick = Facts {
        hub_sessions: 0,
        ..member()
    };
    let mut w = Watcher::new(Role::Member, before.clone(), None);
    assert_eq!(w.step(&look(5, 0, None)), Action::Wait);
    assert_eq!(w.step(&look(30, 0, Some(before.clone()))), Action::Commit);
    assert_eq!(
        w.step(&look(31, 0, Some(sick.clone()))),
        Action::Wait,
        "over"
    );

    let mut w = Watcher::new(Role::Member, before.clone(), None);
    assert_eq!(w.step(&look(119, 0, Some(sick.clone()))), Action::Wait);
    let Action::RollBack(why) = w.step(&look(120, 0, Some(sick.clone()))) else {
        panic!("no rollback at the limit");
    };
    assert!(why.contains("session with a hub"), "{why}");
    assert_eq!(w.step(&look(10, 0, None)), Action::Wait);
    let Action::Done(Outcome::RolledBack(first)) = w.step(&look(20, 0, Some(before.clone())))
    else {
        panic!("the previous version healthy: not reported");
    };
    assert_eq!(first, why);
    assert_eq!(w.step(&look(500, 5, None)), Action::Wait, "over");
}

/// A crash loop rolls back at once; a control socket that never answers rolls back at the
/// limit; the signer's limit is 180 s.
#[test]
fn a_crash_loop_or_silence_rolls_back_and_the_signer_has_180_s() {
    let mut w = Watcher::new(Role::Member, member(), None);
    let Action::RollBack(why) = w.step(&look(4, CRASH_LOOP, None)) else {
        panic!("a crash loop not rolled back");
    };
    assert!(why.contains("crash loop"), "{why}");

    let mut w = Watcher::new(Role::Member, member(), None);
    let Action::RollBack(why) = w.step(&look(120, 0, None)) else {
        panic!("silence not rolled back");
    };
    assert!(why.contains("did not answer"), "{why}");

    let sick = Facts {
        signer_caught_up: false,
        ..signer()
    };
    let mut w = Watcher::new(Role::Signer, signer(), None);
    assert_eq!(w.step(&look(150, 0, Some(sick.clone()))), Action::Wait);
    assert_eq!(w.step(&look(179, 0, Some(sick.clone()))), Action::Wait);
    assert!(matches!(
        w.step(&look(180, 0, Some(sick))),
        Action::RollBack(_)
    ));
    assert_eq!(limit(Role::Signer), 180);
    assert_eq!(limit(Role::Member), 120);
    assert_eq!(limit(Role::Hub), 120);
}

/// The previous version, rolled back to, not healthy either: the watcher stops and says
/// so; it never rolls back twice.
#[test]
fn a_failed_rollback_stops_and_never_loops() {
    let sick = Facts {
        running: false,
        ..member()
    };
    let mut w = Watcher::new(Role::Member, member(), None);
    assert!(matches!(
        w.step(&look(120, 0, Some(sick.clone()))),
        Action::RollBack(_)
    ));
    let Action::Done(Outcome::RollbackFailed(why)) = w.step(&look(120, 0, Some(sick.clone())))
    else {
        panic!("a failed rollback not reported");
    };
    assert!(why.contains("the previous one"), "{why}");
    for secs in [121, 500, 5000] {
        assert_eq!(w.step(&look(secs, 3, Some(sick.clone()))), Action::Wait);
    }
}

/// Condition 4: the previous version cannot read what is on disk now (or the release
/// said "no automatic rollback"): nothing is rolled back, and it is said.
#[test]
fn an_unreadable_format_means_no_rollback() {
    let mut w = Watcher::new(
        Role::Member,
        member(),
        Some("the previous version does not read this machine's state files".into()),
    );
    let Action::Done(Outcome::NotRolledBack(why)) = w.step(&look(120, 0, None)) else {
        panic!("rolled back over an unreadable format");
    };
    assert!(why.contains("does not read"), "{why}");
}

/// The facts are read from the daemon's own words: doctor's lines, status's head, peers,
/// sessions and alarms, and the node's status with its hub heads, top, heartbeat and
/// signer lines.
#[test]
fn the_facts_are_read_from_doctor_status_and_node_status() {
    let doctor = "ok    interface    k5net0 up\nfail  routes       a route is missing\nok    roster       ready; epoch 1099511627777\n";
    let hub = "a".repeat(32);
    let member = "b".repeat(32);
    let status = format!(
        "up 30s on k5net0 (1 lane(s)); this machine cc; 2 peer(s); 2 handshake(s)\npeer {hub}  198.18.0.1\n  session normal, last handshake 3s ago (1 in all, 0 started by hand), key phase 0\npeer {member}  198.18.0.2\n  session control-only, last handshake 2s ago (1 in all, 0 started by hand), key phase 0\ncontrol plane: ready true stopped false\n  alarm: this machine is no longer the signer: stop it\n  alarm: a re-root conflict: a peer's last re-root is one this machine was given and does not follow\n"
    );
    let node = format!(
        "Signer: Running; top Some(86466), est Some(86497); Fresh by a heartbeat; suspended: false; results of its own requests: []; Counts {{ heartbeats_signed: 3, held_asks: 1 }}; signer time 86497, caught up: true\nhub head {hub} epoch 5 head 00 reroot 00 est 86481 frozen false\n"
    );
    let f = read_facts(doctor, &status, &node, true);
    assert!(f.running && f.tunnel_on && f.heartbeat_fresh && f.signer_caught_up);
    assert_eq!(f.roster_epoch, 1099511627777);
    assert_eq!(
        f.doctor_fails,
        vec!["routes a route is missing".to_string()]
    );
    assert_eq!((f.hub_sessions, f.member_sessions), (1, 1));
    assert_eq!((f.top, f.heartbeats_signed), (86466, 3));
    assert!(f.alarms.iter().any(|a| a.contains(NOT_SIGNER)));
    assert!(f.reroot_conflict && !f.frozen && f.signer_key_active);
    // Stopped, down, frozen, silent.
    let f = read_facts(
        "fail  roster       the node stopped: a disk alarm\n",
        "the tunnel is down: run `k5net up`\ncontrol plane: ready false stopped true\n  FROZEN by a fork proof: two co-signed entries\n",
        "Member: Running; top None, est None; no heartbeat since the start; Counts { }",
        false,
    );
    assert!(!f.running && !f.tunnel_on && f.frozen && !f.heartbeat_fresh);
    assert_eq!((f.roster_epoch, f.top, f.hub_sessions), (0, 0, 0));
    assert_eq!(f.doctor_fails.len(), 1);
}

/// The baseline is kept for the watcher as lines, and read back as it was.
#[test]
fn the_baseline_reads_back() {
    let f = Facts {
        doctor_fails: vec!["routes a route is missing".into()],
        alarms: vec!["a re-root is held".into()],
        heartbeats_signed: 3,
        ..signer()
    };
    assert_eq!(Facts::decode(&f.encode()).unwrap(), f);
    assert_eq!(Facts::decode(&member().encode()).unwrap(), member());
    assert!(Facts::decode("running maybe").is_err());
    assert!(Facts::decode("colour blue").is_err());
}
