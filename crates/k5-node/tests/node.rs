//! Slice 1 beyond the time cases: starting from the disk, who is admitted and when it
//! is said, what waits for a write, and re-arming with a disk that fails.

#[path = "../../k5-roster/tests/judge/mod.rs"]
mod judge;
mod sim;

use judge::timecase::Kc;
use judge::{CoSigner, Token, signed_entry};
use k5control::apply::apply;
use k5control::entry::{Body, Change};
use k5control::objects::Notice;
use k5node::{Answer, Command, FileId, Input, Lease, PeerId, Role};
use k5roster::admit::Admit;
use k5roster::reroot::Machine;
use sim::setup::{disk, member, started, world};
use sim::{Host, P};

const HEARTBEAT: u8 = 0x13;
const ENTRY: u8 = 0x12;
const H1000: &str = "HB h1000 s1 1000 0 on";
const H1200: &str = "HB h1200 s1 1200 0 on";

/// A member `alpha` of a world with three hubs, started with `top` and `est` 1000, and
/// a session with every hub (10, 11, 12) and with `bravo` (1).
fn alpha(kc: &Kc) -> Host {
    let mut host = started(
        Role::Member,
        member(kc, "alpha"),
        disk(kc, Some((1000, 1000))),
    );
    assert!(host.ready.is_some(), "{:?}", host.alarms);
    up(&mut host, kc);
    host
}

fn up(host: &mut Host, kc: &Kc) {
    for (n, hub) in kc.hubs.values().enumerate() {
        host.session_up(*hub, 10 + n as u32);
    }
    host.session_up(member(kc, "bravo"), 1);
}

fn hub_frame(host: &mut Host, kc: &Kc, hub: &str, beat: &str) {
    let at = kc.hubs.keys().position(|name| name == hub).expect("a hub");
    host.frame(kc.hubs[hub], 10 + at as u32, HEARTBEAT, &kc.objects[beat].0);
}

/// What the daemon was last told of every peer is what `k5-roster` says of it now: the
/// node adds nothing and holds nothing back (but for the signer's machine, which a
/// member never has a session with).
#[track_caller]
fn says_what_the_roster_says(host: &Host) {
    let machine = host.node.machine().expect("running");
    let state = machine.log().state();
    for (peer, admit) in machine.admissions(&host.me) {
        if peer == host.me {
            assert!(!host.admits.contains_key(&peer), "it admits itself");
            continue;
        }
        let signer = state
            .members
            .iter()
            .any(|m| m.peer_id == peer && m.role == 5);
        let want = match admit {
            _ if signer && host.role != Role::Hub => None,
            Admit::No => None,
            Admit::Door => Some((true, Lease::default())),
            Admit::Yes { direct, relayed } => Some((false, Lease { direct, relayed })),
        };
        assert_eq!(host.admits.get(&peer).copied(), want, "peer {peer:02x?}");
    }
}

fn count(host: &Host, what: &str) -> usize {
    host.trace
        .iter()
        .filter(|line| line.starts_with(what))
        .count()
}

#[test]
fn a_member_starts_from_its_disk_and_says_who_is_admitted_then_ready() {
    let kc = world(&["HUBS 3", H1000]);
    let host = started(
        Role::Member,
        member(&kc, "alpha"),
        disk(&kc, Some((1000, 1000))),
    );
    assert!(host.alarms.is_empty(), "{:?}", host.alarms);
    assert_eq!(host.ready, Some(kc.world.chain[0].body.entry_id(&P)));
    // `Ready` is the last thing said, after every `Admit`, `Roster` and `Policy`.
    assert!(host.trace.last().expect("effects").starts_with("Ready"));
    assert_eq!(count(&host, "Roster"), 1);
    assert_eq!(count(&host, "Policy"), 1);
    // Every hub, bravo and charlie; not itself, and not the signer's machine.
    assert_eq!(host.admits.len(), 5, "{:?}", host.admits);
    for hub in kc.hubs.values() {
        assert!(host.admits.contains_key(hub));
    }
    // No heartbeat since the start: no data to a member on any kind of path.
    assert_eq!(
        host.admits[&member(&kc, "bravo")],
        (false, Lease::default())
    );
    assert_eq!(
        host.admits[&member(&kc, "charlie")],
        (false, Lease::default())
    );
    says_what_the_roster_says(&host);
    assert_eq!(host.node.time(), (Some(1000), Some(1000)));
}

#[test]
fn a_heartbeat_brings_the_leases_and_nothing_is_said_twice() {
    let kc = world(&["HUBS 3", H1000, H1200]);
    let mut host = alpha(&kc);
    let bravo = member(&kc, "bravo");
    let admits = count(&host, "Admit");
    hub_frame(&mut host, &kc, "ha", "h1200");
    assert_eq!(host.node.counts().heartbeats_accepted, 1);
    assert_eq!(
        host.admits[&bravo],
        (
            false,
            Lease {
                direct: true,
                relayed: true
            }
        )
    );
    says_what_the_roster_says(&host);
    // bravo and charlie changed; the hubs did not, and are not said again.
    assert_eq!(count(&host, "Admit"), admits + 2);
    // It is on disk with its `top`.
    let top = k5node::files::read_top(&P, &host.files[&FileId::Top]).expect("the file");
    assert_eq!(
        (top.top, top.heartbeat.as_ref()),
        (1200, Some(&kc.objects["h1200"].0))
    );
    let to: Vec<PeerId> = host
        .sent
        .iter()
        .filter(|(_, ctype, body)| *ctype == HEARTBEAT && body == &kc.objects["h1200"].0)
        .map(|(peer, _, _)| *peer)
        .collect();
    // A machine that is no hub pushes it to nobody (control §6.1: "hubs push each new
    // one to every peer, and peers pass the newest one they hold to each new session").
    assert!(to.is_empty(), "{to:?}");
    // The same heartbeat again, and thirty quiet seconds: nothing is said.
    let said = count(&host, "Admit") + count(&host, "Forget") + count(&host, "Roster");
    hub_frame(&mut host, &kc, "hb", "h1200");
    host.tick(30);
    assert_eq!(
        count(&host, "Admit") + count(&host, "Forget") + count(&host, "Roster"),
        said
    );
    says_what_the_roster_says(&host);
}

#[test]
fn a_restart_hands_each_new_session_the_heartbeat_it_saved() {
    // Control draft 55: the newest heartbeat is saved and handed on after a restart.
    let kc = world(&["HUBS 3", H1000, H1200]);
    let mut host = alpha(&kc);
    hub_frame(&mut host, &kc, "ha", "h1200");
    host.crash();
    assert!(host.sent.is_empty());
    host.session_up(member(&kc, "charlie"), 7);
    // Its HEAD (every new session gets one, control §4.1), then the heartbeat.
    assert_eq!(host.sent.len(), 2);
    assert_eq!(
        (host.sent[0].0, host.sent[0].1),
        (member(&kc, "charlie"), 0x10)
    );
    assert_eq!(
        host.sent[1],
        (
            member(&kc, "charlie"),
            HEARTBEAT,
            kc.objects["h1200"].0.clone()
        )
    );
    // And it holds no lease by it: it has accepted nothing since the start.
    assert!(!host.node.lease_holds(86_400));
    says_what_the_roster_says(&host);
}

#[test]
fn a_second_session_with_a_peer_is_handed_the_newest_heartbeat_again() {
    // Control §6.1: "peers pass the newest one they hold to each new session". Two
    // sessions with one hub that cross: the first comes up, the heartbeat goes out, a
    // second comes up a moment later and the first is erased. The heartbeat goes out
    // again when the second comes up, so whichever session survives was given it.
    // (An `Effect::Send` names the peer; the daemon picks the session that is up.)
    let kc = world(&["HUBS 3", H1000, H1200]);
    for role in [Role::Member, Role::Signer] {
        let mut host = started(role, member(&kc, "alpha"), disk(&kc, Some((1000, 1000))));
        assert!(host.ready.is_some(), "{role:?}: {:?}", host.alarms);
        let ha = kc.hubs["ha"];
        let beats = |host: &Host| -> Vec<Vec<u8>> {
            host.sent
                .iter()
                .filter(|(peer, ctype, _)| *peer == ha && *ctype == HEARTBEAT)
                .map(|(_, _, body)| body.clone())
                .collect()
        };
        // The heartbeat it holds: the one saved with its `top`.
        host.session_up(ha, 1);
        let held = beats(&host);
        assert_eq!(held.len(), 1, "{role:?}: handed to the first session");
        host.sent.clear();
        host.session_up(ha, 2);
        assert_eq!(beats(&host), held, "{role:?}: and to the second");
        host.sent.clear();
        host.session_down(ha, 1);
        assert!(beats(&host).is_empty());
        // A newer one it accepts is the one a third session is handed. The signer's
        // machine accepts none from a hub: it is the one that signs them, and a
        // heartbeat handed back to it is dropped (slice 5, the authors' ruling on what a
        // signer takes), so it still hands out the one it holds.
        host.frame(kc.hubs["hb"], 9, HEARTBEAT, &kc.objects["h1200"].0);
        host.session_up(kc.hubs["hb"], 9);
        host.frame(kc.hubs["hb"], 9, HEARTBEAT, &kc.objects["h1200"].0);
        host.sent.clear();
        host.session_up(ha, 3);
        let newest = if role == Role::Signer {
            held.clone()
        } else {
            vec![kc.objects["h1200"].0.clone()]
        };
        assert_eq!(beats(&host), newest, "{role:?}: the newest it holds");
    }
}

#[test]
fn what_is_on_the_disk_decides_how_it_starts() {
    let kc = world(&["HUBS 3", H1000]);
    let me = member(&kc, "alpha");
    let good = disk(&kc, Some((1000, 1500)));
    // No state file: it never joined. No alarm, and no `Ready`.
    let host = started(Role::Member, me, Default::default());
    assert!(host.ready.is_none() && host.alarms.is_empty());
    // A state file that is not ours: it stops, and says why to every command.
    let mut bad = good.clone();
    bad.get_mut(&FileId::State).expect("the file")[40] ^= 1;
    let mut host = started(Role::Member, me, bad);
    assert!(host.ready.is_none());
    assert!(
        host.alarms[0].contains("Corrupt") && host.alarms[0].contains("Stopped"),
        "{:?}",
        host.alarms
    );
    host.give(Input::Command {
        id: 1,
        cmd: Command::Status,
    });
    assert!(matches!(&host.answers[0].1, Answer::Refused(why) if why.contains("stopped")));
    // `Top` not ours: it starts from `est`, with an alarm, and can't be re-armed.
    let mut bad = good.clone();
    bad.get_mut(&FileId::Top).expect("the file")[3] ^= 1;
    let host = started(Role::Member, me, bad);
    assert!(host.ready.is_some());
    assert!(
        host.alarms[0].contains("top") && host.alarms[0].contains("StartedWithout"),
        "{:?}",
        host.alarms
    );
    assert_eq!(host.node.time(), (Some(1500), Some(1500)));
    // `Top` missing: the same, and no alarm (a machine that heard nothing has none).
    let mut none = good.clone();
    none.remove(&FileId::Top);
    let host = started(Role::Member, me, none);
    assert!(host.alarms.is_empty());
    assert_eq!(host.node.time(), (Some(1500), Some(1500)));
    // `Est` missing: it starts from `top`.
    let mut none = good.clone();
    none.remove(&FileId::Est);
    let host = started(Role::Member, me, none);
    assert_eq!(host.node.time(), (Some(1000), Some(1000)));
    // The configuration says hub and the roster does not list it as one: no `Ready`.
    let host = started(Role::Hub, me, good.clone());
    assert!(host.ready.is_none());
    assert!(
        host.alarms[0].contains("does not list"),
        "{:?}",
        host.alarms
    );
    // And a hub of the list configured as a member.
    let host = started(Role::Member, kc.hubs["ha"], good);
    assert!(host.ready.is_none());
    assert!(
        host.alarms[0].contains("lists it as a hub"),
        "{:?}",
        host.alarms
    );
}

#[test]
fn a_saved_entry_0_whose_signatures_are_not_a_births_stops_the_start() {
    // A machine judges entry 0 whole at every start: a state file is where a machine
    // that never joined through a hub (the network's first, written by a tool) gets
    // its entry 0 from.
    let kc = world(&["HUBS 3", H1000]);
    let me = member(&kc, "alpha");
    let machine = Machine::start(&P, kc.world.chain.clone(), None).expect("a machine");
    let births = judge::bad_births(&kc.world.chain[0]);
    assert_eq!(births.len(), 5);
    for (what, birth, _) in births {
        let mut saved = machine.saved();
        saved.log.chain[0] = birth.encode();
        let mut files = disk(&kc, Some((1000, 1500)));
        files.insert(FileId::State, k5node::files::state(&P, &saved));
        let host = started(Role::Member, me, files);
        assert!(host.ready.is_none(), "{what}: it does not run");
        assert!(
            host.alarms[0].contains("Corrupt") && host.alarms[0].contains("Stopped"),
            "{what}: {:?}",
            host.alarms
        );
    }
    // The same disk with the entry 0 it was born with: it runs.
    let host = started(Role::Member, me, disk(&kc, Some((1000, 1500))));
    assert!(host.ready.is_some() && host.alarms.is_empty());
}

#[test]
fn a_hub_gives_every_member_data_whatever_its_own_heartbeats() {
    // Interface v2.2, G8 (control §6.3 rule 6): a hub's own session is never leased.
    let kc = world(&["HUBS 3", H1000]);
    let host = started(Role::Hub, kc.hubs["ha"], disk(&kc, Some((1000, 1000))));
    assert!(host.ready.is_some(), "{:?}", host.alarms);
    for name in ["alpha", "bravo", "charlie"] {
        assert_eq!(
            host.admits[&member(&kc, name)],
            (
                false,
                Lease {
                    direct: true,
                    relayed: true
                }
            ),
            "{name}"
        );
    }
    says_what_the_roster_says(&host);
}

/// A removal of `peer`, the next entry on the world's chain: by two tokens if it is a
/// hub, by one (`tokC`, as CV2's own removal) if it is an ordinary member, which is the
/// number control §2.3 requires and no other.
fn removal(kc: &Kc, peer: PeerId) -> Vec<u8> {
    let change = Change::Remove(peer);
    let after = apply(&P, &kc.world.state, &change).expect("it is removed");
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
    let hub = kc.world.state.hubs.iter().any(|h| h.peer_id == peer);
    let tokens: &[Token] = if hub {
        &[Token::A, Token::B]
    } else {
        &[Token::C]
    };
    signed_entry(&kc.world.state, body, tokens, None, CoSigner::Active).encode()
}

#[test]
fn an_entry_is_acted_on_and_passed_on_only_when_it_is_on_the_disk() {
    let kc = world(&["HUBS 3", H1000]);
    let mut host = alpha(&kc);
    let (bravo, charlie, ha) = (member(&kc, "bravo"), member(&kc, "charlie"), kc.hubs["ha"]);
    let entry = removal(&kc, charlie);
    host.sent.clear();
    host.hold_writes = true;
    host.frame(ha, 10, ENTRY, &entry);
    assert_eq!(host.node.counts().entries_applied, 1);
    // The write is asked for; nothing else has happened.
    assert_eq!(host.held.len(), 1);
    assert_eq!(host.held[0].1, FileId::State);
    assert!(host.admits.contains_key(&charlie) && host.forgot.is_empty() && host.sent.is_empty());
    let roster = count(&host, "Roster");
    // Time passing says nothing of it either.
    host.tick(5);
    assert!(host.forgot.is_empty() && count(&host, "Roster") == roster);
    // It lands: charlie is forgotten, the roster's head is said, and the entry goes to
    // every session but the one it came on.
    host.hold_writes = false;
    host.land();
    assert_eq!(host.forgot, vec![charlie]);
    assert_eq!(count(&host, "Roster"), roster + 1);
    let to: Vec<PeerId> = host
        .sent
        .iter()
        .filter(|(_, ctype, body)| *ctype == ENTRY && body == &entry)
        .map(|(peer, _, _)| *peer)
        .collect();
    assert!(
        to.contains(&bravo) && to.contains(&kc.hubs["hb"]) && !to.contains(&ha),
        "{to:02x?}"
    );
    says_what_the_roster_says(&host);
    // What is on the disk is what it starts from.
    host.crash();
    assert!(!host.admits.contains_key(&charlie));
    says_what_the_roster_says(&host);
}

#[test]
fn a_state_write_that_fails_holds_the_entry_until_one_lands() {
    let kc = world(&["HUBS 3", H1000]);
    let mut host = alpha(&kc);
    let charlie = member(&kc, "charlie");
    host.fail.insert(FileId::State);
    host.frame(kc.hubs["ha"], 10, ENTRY, &removal(&kc, charlie));
    assert!(
        host.alarms
            .iter()
            .any(|a| a.contains("state") && a.contains("Retrying")),
        "{:?}",
        host.alarms
    );
    host.tick(9);
    assert!(host.forgot.is_empty() && host.admits.contains_key(&charlie));
    // The disk is well again: the write is made again within 10 seconds and lands.
    host.fail.clear();
    host.tick(2);
    assert_eq!(host.forgot, vec![charlie]);
    says_what_the_roster_says(&host);
}

#[test]
fn a_re_arm_counts_only_when_its_est_is_on_the_disk() {
    // Interface v2.3: on the hand-over that completes the majority the node writes
    // `est`, and treats the machine as Fresh only at that write's `Written`.
    let kc = world(&["HUBS 2", H1000]);
    let mut host = alpha(&kc);
    let bravo = member(&kc, "bravo");
    host.fail.insert(FileId::Est);
    hub_frame(&mut host, &kc, "ha", "h1000");
    assert_eq!(host.node.counts().rearms, 0);
    hub_frame(&mut host, &kc, "hb", "h1000");
    assert_eq!(host.node.counts().rearms, 1);
    // `k5-roster` holds the lease already; the node does not say so.
    assert!(host.node.machine().expect("running").lease_holds(86_400));
    assert!(!host.node.lease_holds(86_400));
    assert_eq!(host.admits[&bravo], (false, Lease::default()));
    assert!(
        host.alarms
            .iter()
            .any(|a| a.contains("est") && a.contains("Retrying")),
        "{:?}",
        host.alarms
    );
    host.tick(9);
    assert_eq!(host.admits[&bravo], (false, Lease::default()));
    // The write lands: Fresh from now, and the 60 seconds were added once.
    host.fail.clear();
    host.tick(1);
    assert!(host.node.lease_holds(86_400));
    assert_eq!(
        host.admits[&bravo],
        (
            false,
            Lease {
                direct: true,
                relayed: true
            }
        )
    );
    assert_eq!(host.node.time(), (Some(1000), Some(1070)));
    assert_eq!(
        k5node::files::read_est(&P, &host.files[&FileId::Est]),
        Ok(1070)
    );
    says_what_the_roster_says(&host);
}

/// Control §6.3 rule 6: "a hub's own session is never leased". A member's `Admit` for
/// each hub of its list gives data on both kinds of path, so the session is a normal
/// one, whatever the member's own lease: with no heartbeat since its start, with none
/// ever, and while a re-arm waits for its `est` to reach the disk (where the node holds
/// every other peer's lease back).
#[test]
fn a_member_with_no_lease_still_has_a_normal_session_with_each_hub() {
    let normal = (
        false,
        Lease {
            direct: true,
            relayed: true,
        },
    );
    let kc = world(&["HUBS 2", H1000]);
    let bravo = member(&kc, "bravo");
    let hubs_are_normal = |host: &Host, when: &str| {
        for (name, hub) in &kc.hubs {
            assert_eq!(host.admits[hub], normal, "{name}, {when}");
        }
        assert_eq!(
            host.admits[&bravo],
            (false, Lease::default()),
            "bravo, {when}"
        );
    };
    // It never heard a heartbeat.
    let never = started(Role::Member, member(&kc, "alpha"), disk(&kc, None));
    assert!(!never.node.lease_holds(86_400));
    hubs_are_normal(&never, "no heartbeat ever");
    // It has a saved one and has accepted none since its start.
    let mut host = alpha(&kc);
    assert!(!host.node.lease_holds(86_400));
    hubs_are_normal(&host, "no heartbeat since the start");
    // Both hubs hand it over: a re-arm, whose `est` does not reach the disk.
    host.fail.insert(FileId::Est);
    hub_frame(&mut host, &kc, "ha", "h1000");
    hub_frame(&mut host, &kc, "hb", "h1000");
    assert_eq!(host.node.counts().rearms, 1);
    assert!(!host.node.lease_holds(86_400));
    hubs_are_normal(&host, "a re-arm waits for the disk");
    host.tick(9);
    hubs_are_normal(&host, "the re-arm still waits");
    // And nothing was ever said of a hub but that: no Admit took its data away.
    let hub_lines: Vec<&String> = host
        .trace
        .iter()
        .filter(|line| line.contains("Admit") && line.contains("direct: false"))
        .collect();
    for line in &hub_lines {
        for hub in kc.hubs.values() {
            assert!(!line.contains(&format!("{hub:?}")), "{line}");
        }
    }
}

#[test]
fn only_a_hub_of_the_list_on_its_own_session_counts_toward_a_re_arm() {
    let kc = world(&["HUBS 3", H1000]);
    let mut host = alpha(&kc);
    let (bravo, charlie) = (member(&kc, "bravo"), member(&kc, "charlie"));
    host.session_up(charlie, 2);
    // The heartbeat it holds, from two members that are no hubs, and again.
    for _ in 0..2 {
        host.frame(bravo, 1, HEARTBEAT, &kc.objects["h1000"].0);
        host.frame(charlie, 2, HEARTBEAT, &kc.objects["h1000"].0);
    }
    assert_eq!(host.node.counts().rearms, 0);
    assert!(!host.node.lease_holds(86_400));
    // A hub on a session that was never announced counts for nothing.
    host.frame(kc.hubs["ha"], 99, HEARTBEAT, &kc.objects["h1000"].0);
    host.frame(kc.hubs["hb"], 98, HEARTBEAT, &kc.objects["h1000"].0);
    assert_eq!(host.node.counts().no_session, 2);
    assert_eq!(host.node.counts().rearms, 0);
    // One hub, then a hub that is removed before it hands it, then the last hub: the
    // list is ha and hc when the re-arm is decided, and both have handed it.
    hub_frame(&mut host, &kc, "ha", "h1000");
    host.frame(kc.hubs["ha"], 10, ENTRY, &removal(&kc, kc.hubs["hb"]));
    assert_eq!(
        host.node
            .machine()
            .expect("running")
            .log()
            .state()
            .hubs
            .len(),
        2
    );
    hub_frame(&mut host, &kc, "hb", "h1000");
    assert_eq!(host.node.counts().rearms, 0);
    hub_frame(&mut host, &kc, "hc", "h1000");
    assert_eq!(host.node.counts().rearms, 1);
    assert!(host.node.lease_holds(86_400));
    says_what_the_roster_says(&host);
}

#[test]
fn a_clock_that_goes_back_is_an_alarm_and_no_time() {
    let kc = world(&["HUBS 3", H1000]);
    let mut host = alpha(&kc);
    host.tick(10);
    let est = host.node.time().1;
    host.ms -= 5_000;
    host.give(Input::Tick);
    assert_eq!(host.node.counts().clock_back, 1);
    assert!(host.alarms.iter().any(|a| a.contains("clock went back")));
    assert_eq!(host.node.time().1, est);
}

/// A suspension notice against `peer` by two tokens.
fn notice(kc: &Kc, peer: PeerId) -> Vec<u8> {
    let mut notice = Notice {
        network_id: kc.world.chain[0].body.entry_id(&P),
        notice_id: [7; 8],
        peer_id: peer,
        epoch: 0,
        approvals: Vec::new(),
    };
    let object = notice.signed_part();
    let mut approvals: Vec<([u8; 34], [u8; 64])> = [Token::A, Token::B]
        .iter()
        .map(|t| (t.record(), t.sign(b"k5r suspend", &object)))
        .collect();
    approvals.sort();
    notice.approvals = approvals;
    notice.encode()
}

/// The reference's record "N57 (the door's frames)": what was dropped at each end and
/// what was taken, by frame type.
fn door_record() -> judge::json::Json {
    let path = format!(
        "{}/../../spec/vectors/n57-suspended-at-hub.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    judge::json::Json::parse(&text)
        .get("N57 (the door's frames)")
        .clone()
}

/// The frame types a list of the record's lines names ("... control frame 0x27 on ...").
fn types_in(lines: &judge::json::Json) -> Vec<u8> {
    lines
        .list()
        .iter()
        .map(|line| {
            let text = line.text();
            let at = text.find("control frame 0x").expect("a frame type") + 16;
            u8::from_str_radix(&text[at..at + 2], 16).expect("hex")
        })
        .collect()
}

#[test]
fn the_door_at_the_hub_takes_and_drops_what_the_references_record_says() {
    let record = door_record();
    // The record's stand-in bodies: a part frame is told by its first byte, its kind.
    assert!(
        record
            .get("what")
            .text()
            .contains("ENTRY_PART (0x27, kind 1)")
    );
    let dropped = types_in(record.get("dropped at B (the hub)"));
    assert_eq!(dropped, [0x27, 0x11]);
    let kc = world(&["HUBS 1", H1000]);
    let (ha, bravo) = (kc.hubs["ha"], member(&kc, "bravo"));
    // A hub that holds a notice against bravo in force: bravo has the door and no more.
    let mut machine = Machine::start(&P, kc.world.chain.clone(), Some(ha)).expect("a machine");
    machine.give_notice(&P, &notice(&kc, bravo), None);
    assert_eq!(machine.admit(&ha, &bravo), Admit::Door);
    let mut files = disk(&kc, Some((1000, 1000)));
    files.insert(FileId::State, k5node::files::state(&P, &machine.saved()));
    let mut host = started(Role::Hub, ha, files);
    assert!(host.ready.is_some(), "{:?}", host.alarms);
    assert_eq!(host.admits[&bravo], (true, Lease::default()));
    says_what_the_roster_says(&host);
    host.session_up(bravo, 5);
    // The door hands the suspended member no heartbeat: the hub's HEAD, and "the notice
    // in force against that machine" (control §7), both of which the member's end of
    // the door takes.
    let types: Vec<u8> = host.sent.iter().map(|(_, ctype, _)| *ctype).collect();
    assert_eq!(types, [0x10, 0x15]);
    host.sent.clear();
    // From the suspended member: the ENTRY_PART (kind 1) and the GET_ENTRIES are dropped.
    host.frame(bravo, 5, 0x27, &[1; 40]);
    host.frame(bravo, 5, 0x11, &[0; 42]);
    assert_eq!(host.node.counts().door_dropped, 2);
    // A heartbeat and an entry are no frames of the door either.
    host.frame(bravo, 5, HEARTBEAT, &kc.objects["h1000"].0);
    host.frame(bravo, 5, ENTRY, &removal(&kc, member(&kc, "charlie")));
    assert_eq!(host.node.counts().door_dropped, 4);
    assert_eq!(host.node.counts().entries_applied, 0);
    // The GET_HELD is taken (the record's "taken" at the hub), and a GET_PART (kind 0).
    // (The GET_HELD carries a nonce, control draft 59, and is answered at the door with
    // the hub's HEAD and a HELD_END. The GET_PART names an entry of zeros, which the hub
    // does not hold: it is read and not answered.)
    let (answers, refused) = (
        host.node.counts().held_answers,
        host.node.counts().parts_refused,
    );
    host.sent.clear();
    host.frame(bravo, 5, 0x25, &[7; 8]);
    host.frame(bravo, 5, 0x27, &[0; 37]);
    assert_eq!(host.node.counts().door_dropped, 4);
    assert_eq!(host.node.counts().held_answers, answers + 1);
    assert_eq!(host.node.counts().parts_refused, refused + 1);
    let types: Vec<u8> = host.sent.iter().map(|(_, ctype, _)| *ctype).collect();
    assert_eq!(types, [0x10, 0x2B], "HEAD, then HELD_END");
}

#[test]
fn a_member_that_learns_it_is_suspended_keeps_the_door_with_its_hubs() {
    let record = door_record();
    assert!(
        record
            .get("what")
            .text()
            .contains("GET_PART (0x27, kind 0)")
    );
    assert_eq!(types_in(record.get("dropped at A (the member)")), [0x27]);
    let kc = world(&["HUBS 3", H1000, H1200]);
    let mut host = alpha(&kc);
    let ha = kc.hubs["ha"];
    assert!(!host.suspended);
    // The notice against this machine, on its session with a hub.
    host.frame(ha, 10, 0x15, &notice(&kc, host.me));
    assert!(host.suspended);
    assert!(host.trace.iter().any(|l| l == "Suspended(true)"));
    // From a hub at the door: the GET_PART (kind 0) is dropped and counted.
    host.frame(ha, 10, 0x27, &[0; 37]);
    assert_eq!(host.node.counts().door_dropped, 1);
    // A heartbeat is no frame of the door: it is dropped, not accepted.
    hub_frame(&mut host, &kc, "hb", "h1200");
    assert_eq!(host.node.counts().door_dropped, 2);
    assert_eq!(host.node.counts().heartbeats_accepted, 0);
    // The HEAD is taken (the record's "taken" at the member), and an ENTRY_PART (kind 1).
    // (The stand-in HEAD names a head of zeros, which is no entry: it is read and
    // starts nothing and is counted malformed. The stand-in part's offset is no
    // multiple of 32,768: it passes the door, is read, and is malformed too.)
    let (malformed, heads) = (host.node.counts().malformed, host.node.counts().heads_in);
    host.frame(ha, 10, 0x10, &[0; 89]);
    host.frame(ha, 10, 0x27, &[1; 40]);
    assert_eq!(host.node.counts().door_dropped, 2);
    assert_eq!(host.node.counts().heads_in, heads + 1);
    assert_eq!(host.node.counts().malformed, malformed + 2);
    // It is saved: a restart knows it is suspended before anything arrives.
    host.crash();
    assert!(host.suspended && host.ready.is_some());
}

#[test]
fn cn138_a_record_lost_within_a_minute_of_a_raise_does_not_bring_an_old_heartbeat_back() {
    // Control draft 56, §6.3: `est` is saved at once when an accepted heartbeat raises
    // it. Without that the `est` on disk lags `top` by the raise for up to a minute, and
    // a machine that loses its record of `top` in that minute starts from the older
    // `est`, accepts an old recorded heartbeat above it, and holds a longer lease.
    let kc = world(&[
        "HUBS 3",
        H1000,
        "HB h5000 s1 5000 0 on",
        "HB h11000 s1 11000 0 on",
    ]);
    let mut host = alpha(&kc);
    // Long cut off: its time is 1000. A heartbeat raises `top` and `est` by 10,000.
    hub_frame(&mut host, &kc, "ha", "h11000");
    assert_eq!(host.node.time(), (Some(11_000), Some(11_000)));
    // The raise is on the disk at once, not at the next minute.
    assert_eq!(
        k5node::files::read_est(&P, &host.files[&FileId::Est]),
        Ok(11_000)
    );
    // 30 seconds later it crashes, and its record of the heartbeat, `top` and the flag
    // is lost.
    host.tick(30);
    host.files.remove(&FileId::Top);
    host.crash();
    assert!(host.ready.is_some(), "{:?}", host.alarms);
    assert_eq!(host.node.time(), (Some(11_000), Some(11_000)));
    up(&mut host, &kc);
    // An older heartbeat, above the `est` it had before the raise: not newer.
    let refused = host.node.counts().heartbeats_refused;
    hub_frame(&mut host, &kc, "hb", "h5000");
    assert_eq!(host.node.counts().heartbeats_accepted, 0);
    assert_eq!(host.node.counts().heartbeats_refused, refused + 1);
    assert_eq!(host.node.time(), (Some(11_000), Some(11_000)));
    assert!(!host.node.lease_holds(86_400));
    // With no heartbeat in the lost record it cannot be re-armed either.
    for hub in ["ha", "hb", "hc"] {
        hub_frame(&mut host, &kc, hub, "h11000");
    }
    assert_eq!(host.node.counts().rearms, 0);
    says_what_the_roster_says(&host);
}

/// Control §6.3 rule 4: a lease holds while `est` is no more than its seconds above
/// `top`. At a node to which nothing arrives, run only when it asks to be (as the daemon
/// runs it), each lease runs out in its own second: the first second at which `est` is
/// more than its seconds above `top`, and the daemon is told then. The heartbeat comes 7
/// seconds in, so that those seconds are on no 60-second mark of the node's.
#[test]
fn the_leases_run_out_at_a_quiet_node_in_their_own_seconds() {
    let kc = world(&["HUBS 3", H1000, H1200]);
    let mut host = alpha(&kc);
    let bravo = member(&kc, "bravo");
    host.tick(7);
    hub_frame(&mut host, &kc, "ha", "h1200");
    let start = host.ms;
    let held = Lease {
        direct: true,
        relayed: true,
    };
    assert_eq!(host.admits.get(&bravo).copied(), Some((false, held)));
    // Each lease's last second, from the state and the machine's own time.
    let machine = host.node.machine().expect("running");
    let (top, est) = machine.time();
    let age = est.expect("an est") - top.expect("a top");
    let state = machine.log().state();
    let role = state
        .members
        .iter()
        .find(|m| m.peer_id == bravo)
        .expect("bravo is a member")
        .role;
    let direct = u64::from(state.leases[usize::from(role) - 1]) - age + 1;
    let relayed = u64::from(state.leases[5]) - age + 1;
    assert!(
        direct % 60 != 0 && relayed % 60 != 0,
        "on no 60-second mark, or the node's other ticks would hide a lease's end"
    );
    let end = start + (direct.max(relayed) + 100) * 1000;
    let mut changes = Vec::new();
    let mut last = Some((false, held));
    while host.quiet_step(end) {
        let now = host.admits.get(&bravo).copied();
        if now != last {
            changes.push(((host.ms - start) / 1000, now));
            last = now;
        }
    }
    let mut want = vec![
        (
            direct.min(relayed),
            Some((
                false,
                Lease {
                    direct: direct > relayed,
                    relayed: relayed > direct,
                },
            )),
        ),
        (direct.max(relayed), Some((false, Lease::default()))),
    ];
    want.dedup_by_key(|(second, _)| *second);
    if direct == relayed {
        want[0].1 = Some((false, Lease::default()));
    }
    assert_eq!(changes, want, "(seconds after the heartbeat, what is said)");
}

/// A binding (`0x03`) of `alpha`'s own keys on `parent`, after the entry `prev` (its
/// epoch and id): the entry's bytes and the state after it. Signed by alpha's device
/// key and the signer, as control §2.1 has it; no token.
fn own_binding(
    kc: &Kc,
    parent: &k5control::state::State,
    prev: (u64, [u8; 32]),
    suites: u8,
) -> (Vec<u8>, k5control::state::State, (u64, [u8; 32])) {
    let me = member(kc, "alpha");
    let m = parent
        .members
        .iter()
        .find(|m| m.peer_id == me)
        .expect("alpha's record");
    let change = Change::Binding {
        peer_id: me,
        counter: m.counter + 1,
        s: m.s,
        ek_s: m.ek_s.clone(),
        suites,
    };
    let after = apply(&P, parent, &change).expect("the binding applies");
    let (change_type, bytes) = change.encode();
    let body = Body {
        network_id: kc.world.chain[0].body.entry_id(&P),
        epoch: prev.0 + 1,
        prev: prev.1,
        change_type,
        change: bytes,
        state_hash: after.hash(&P),
    };
    let device = kc.world.device("alpha");
    let entry = signed_entry(parent, body, &[], Some(&device), CoSigner::Active);
    let id = entry.body.entry_id(&P);
    (entry.encode(), after, (prev.0 + 1, id))
}

/// Interface v2.16: `OwnSuites` is said after `Start`, before any `Admit`, with the list
/// of this machine's own record; a binding of its own that keeps the list says nothing,
/// and one that changes it says the new list, once.
#[test]
fn own_suites_is_said_after_start_and_again_only_when_a_binding_changes_the_list() {
    let kc = world(&["HUBS 3", H1000]);
    let mut host = alpha(&kc);
    let me = member(&kc, "alpha");
    let state = kc.world.state.clone();
    let listed = state
        .members
        .iter()
        .find(|m| m.peer_id == me)
        .expect("alpha's record")
        .suites;
    let said = |host: &Host| -> Vec<String> {
        host.trace
            .iter()
            .filter(|t| t.starts_with("OwnSuites"))
            .cloned()
            .collect()
    };
    assert_eq!(said(&host), vec![format!("OwnSuites({listed})")]);
    let own = host.trace.iter().position(|t| t.starts_with("OwnSuites"));
    let admit = host.trace.iter().position(|t| t.starts_with("Admit"));
    assert!(own < admit, "{:?}", host.trace);
    // A binding that keeps the list: the entry is applied, and nothing is said of it.
    let last = kc.world.chain.last().expect("a chain");
    let prev = (last.body.epoch, last.body.entry_id(&P));
    let (same, state, prev) = own_binding(&kc, &state, prev, listed);
    let ha = kc.hubs["ha"];
    host.frame(ha, 10, ENTRY, &same);
    assert_eq!(host.node.counts().entries_applied, 1);
    assert_eq!(said(&host).len(), 1, "{:?}", said(&host));
    // A binding to the other list (control §3.3: 2 or 3): said, once.
    let other = if listed == 3 { 2 } else { 3 };
    let (changed, _, _) = own_binding(&kc, &state, prev, other);
    host.frame(ha, 10, ENTRY, &changed);
    assert_eq!(host.node.counts().entries_applied, 2);
    assert_eq!(
        said(&host),
        vec![
            format!("OwnSuites({listed})"),
            format!("OwnSuites({other})")
        ]
    );
    host.tick(5);
    assert_eq!(said(&host).len(), 2, "said once");
}
