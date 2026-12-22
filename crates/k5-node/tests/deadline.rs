//! A node to which nothing arrives is run by the daemon only at the instants it asks
//! for ([`Node::next_deadline`]). So everything the node does by its clock alone has
//! to be in that answer: what is not is done late, at whatever `Tick` comes next (the
//! `est` save, each 60 seconds, at the latest).
//!
//! Found by the whole-stack soak with the daemon's signer role on the files of
//! `k5net network create`: a newborn signer was caught up at once and signed its first
//! heartbeat 60 seconds later, where control §5.1 and row CN152 (ii) put it "one second
//! after its catch-up". The node's clock stopped at the heartbeat's second when it was
//! run; nothing asked for it to be run then. Every other test of this crate gives a
//! `Tick` each second, which no daemon does.
//!
//! 1. CN152 (ii) at a newborn signer (signer time 0, as the tool writes it), run only
//!    at its deadlines: the first heartbeat is one second after the catch-up, with that
//!    second as its `issued`; the next 60 seconds after it.
//! 2. The same life run both ways, a `Tick` each second and a `Tick` only when asked
//!    for: the same frames in the same seconds. At the signer (its heartbeats, its
//!    `TIME` asks, its `HEAD`s) and at a hub with two sessions that came up 20 seconds
//!    apart (CN155: each session's `HEAD` again 60 seconds after its last).

#[path = "../../k5-roster/tests/judge/mod.rs"]
mod judge;
#[path = "../../k5-signer/tests/ksworld/mod.rs"]
mod ksworld;
mod sim;

use std::collections::BTreeMap;

use k5control::frames::Frame;
use k5control::objects::Heartbeat;
use k5node::files;
use k5node::{FileId, Input, PeerId, Role};
use k5roster::reroot::Machine;
use k5signer::Records;
use ksworld::Ks;
use sim::setup::{disk, member, started, world};
use sim::{Host, P};

const HEAD: u8 = 0x10;
const HEARTBEAT: u8 = 0x13;
const TIME: u8 = 0x1F;
const GET_HELD: u8 = 0x25;
const HELD_END: u8 = 0x2B;

/// How a life's quiet seconds are run.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Drive {
    /// A `Tick` at every second: what the other tests of this crate do.
    EverySecond,
    /// A `Tick` only at the instants the node asks for: what the daemon does.
    AsAsked,
}

/// One frame the node sent, with the second it was sent in.
type Sent = (u64, PeerId, u8, Vec<u8>);

/// `secs` quiet seconds; what the node sends in them is moved to `log` with its second.
fn run(host: &mut Host, drive: Drive, secs: u64, log: &mut Vec<Sent>) {
    let end = host.ms + secs * 1000;
    take(host, log);
    while host.ms < end {
        match drive {
            Drive::EverySecond => {
                host.ms += 1000;
                host.give(Input::Tick);
            }
            Drive::AsAsked => {
                host.quiet_step(end);
            }
        }
        take(host, log);
    }
}

fn take(host: &mut Host, log: &mut Vec<Sent>) {
    let second = host.ms / 1000;
    for (to, ctype, body) in host.sent.drain(..) {
        log.push((second, to, ctype, body));
    }
}

/// The seconds in which a frame of this type went to this peer.
fn seconds(log: &[Sent], to: PeerId, ctype: u8) -> Vec<u64> {
    log.iter()
        .filter(|(_, peer, c, _)| *peer == to && *c == ctype)
        .map(|(second, _, _, _)| *second)
        .collect()
}

/// The newborn network of `k5net network create` at its signer: two hubs, the chain's
/// one entry, signer time 0 and an empty record on the disk.
fn newborn() -> (Ks, Host) {
    let lines: Vec<String> = ["HUB h1 true", "HUB h2 true", "NHUBS 2", "SIGNER p0 0 s1"]
        .iter()
        .map(|l| l.to_string())
        .collect();
    let ks = Ks::new(&lines);
    assert_eq!(ks.time, 0);
    let machine = Machine::start(&P, ks.chain.clone(), None).expect("a machine");
    let me = machine
        .log()
        .state()
        .members
        .iter()
        .find(|m| m.role == 5)
        .expect("the roster has a signer's machine")
        .peer_id;
    let mut on_disk = BTreeMap::new();
    on_disk.insert(FileId::State, files::state(&P, &machine.saved()));
    on_disk.insert(
        FileId::SignerRecord,
        files::signer_record(&P, &Records::default()),
    );
    on_disk.insert(FileId::SignerTime, files::signer_time(&P, 0));
    let mut host = Host::new(Role::Signer, me, on_disk);
    host.signer_seed = Some([0x24; 32]);
    host.start();
    assert!(host.ready.is_some(), "{:?}", host.alarms);
    (ks, host)
}

/// CN152 (ii)'s life at the newborn signer: `h1` answers at once and names the signer's
/// own head, `h2` never has a session ("one hub never answers"). Then `secs` quiet
/// seconds.
fn signer_life(drive: Drive, secs: u64) -> (Host, PeerId, Vec<Sent>) {
    let (ks, mut host) = newborn();
    let h1 = ks.hub("h1").1;
    let mut log = Vec::new();
    host.session_up(h1, 10);
    let nonce = host
        .sent
        .iter()
        .rev()
        .find(|(to, ctype, _)| *to == h1 && *ctype == GET_HELD)
        .map(|(_, _, body)| match Frame::decode(GET_HELD, body) {
            Ok(Frame::GetHeld { nonce }) => nonce,
            _ => panic!("not a GET_HELD"),
        })
        .expect("the signer asks its hub what it holds");
    let base = host.node.machine().expect("running").log().last_reroot();
    let head = Frame::Head {
        epoch: ks.p0_epoch,
        head: ks.p0,
        reroot: base,
        est: 0,
        top: 0,
        frozen: false,
    }
    .encode()
    .1;
    host.frame(h1, 10, HEAD, &head);
    let end = Frame::HeldEnd {
        nonce,
        base,
        vetoes: Vec::new(),
        objected: Vec::new(),
        held: Vec::new(),
    }
    .encode()
    .1;
    host.frame(h1, 10, HELD_END, &end);
    let signer = host.node.signer().expect("a signer runs on it");
    assert!(signer.caught_up(), "caught up from one hub of two");
    assert_eq!(signer.time(), 0, "in the second it started in");
    assert_eq!(host.node.counts().heartbeats_signed, 0);
    run(&mut host, drive, secs, &mut log);
    (host, h1, log)
}

fn issued(log: &[Sent], to: PeerId) -> Vec<(u64, u64)> {
    log.iter()
        .filter(|(_, peer, ctype, _)| *peer == to && *ctype == HEARTBEAT)
        .map(|(second, _, _, body)| {
            (
                *second,
                Heartbeat::decode(body).expect("a heartbeat").issued,
            )
        })
        .collect()
}

#[test]
fn cn152_ii_a_newborn_signer_run_only_when_it_asks_signs_one_second_after_its_catch_up() {
    // Control §5.1: "The first is due at the first second after its catch-up is done;
    // each later one 60 seconds after the last one signed." CN152 (ii): "its first
    // heartbeat is one second after its catch-up, from the saved time".
    let (host, h1, log) = signer_life(Drive::AsAsked, 130);
    assert_eq!(
        issued(&log, h1),
        [(1, 1), (61, 61), (121, 121)],
        "(the second it was sent in, its issued)"
    );
    assert_eq!(host.node.counts().heartbeats_signed, 3);
    assert_eq!(host.node.counts().heartbeats_skipped, 0);
    // "The evaluation 10 seconds after the first ask moves nothing; it asks again 60
    // seconds later": the first ask went with the session, the second goes at 70 s.
    assert_eq!(host.node.counts().time_sets, 0);
    let asks: Vec<u64> = log
        .iter()
        .filter(|(_, peer, ctype, body)| {
            *peer == h1 && *ctype == TIME && matches!(Frame::decode(TIME, body), Ok(Frame::TimeAsk))
        })
        .map(|(second, _, _, _)| *second)
        .collect();
    assert_eq!(
        asks,
        [0, 70],
        "at its start, and 60 seconds after the evaluation at 10 s"
    );
    // Its issued was on the disk before each heartbeat carried it (§5.2).
    let saved = files::read_signer_time(&P, &host.files[&FileId::SignerTime]).expect("a time");
    assert!(saved >= 121);
}

#[test]
fn a_signers_quiet_life_is_the_same_run_each_second_and_run_only_when_it_asks() {
    let (_, h1, each) = signer_life(Drive::EverySecond, 200);
    let (_, _, asked) = signer_life(Drive::AsAsked, 200);
    assert!(!seconds(&each, h1, HEARTBEAT).is_empty());
    assert!(!seconds(&each, h1, TIME).is_empty());
    assert!(!seconds(&each, h1, HEAD).is_empty());
    assert_eq!(
        seconds(&asked, h1, HEARTBEAT),
        seconds(&each, h1, HEARTBEAT)
    );
    assert_eq!(seconds(&asked, h1, TIME), seconds(&each, h1, TIME));
    assert_eq!(seconds(&asked, h1, HEAD), seconds(&each, h1, HEAD));
    assert_eq!(asked, each, "every frame, in its second");
}

/// A hub with two members' sessions that came up 20 seconds apart, then 170 quiet
/// seconds.
fn hub_life(drive: Drive) -> (PeerId, PeerId, Vec<Sent>) {
    let kc = world(&["HUBS 3", "HB h1000 s1 1000 0 on"]);
    let mut host = started(Role::Hub, kc.hubs["ha"], disk(&kc, Some((1000, 1000))));
    assert!(host.ready.is_some(), "{:?}", host.alarms);
    let (alpha, bravo) = (member(&kc, "alpha"), member(&kc, "bravo"));
    let mut log = Vec::new();
    host.session_up(alpha, 5);
    run(&mut host, drive, 20, &mut log);
    host.session_up(bravo, 6);
    run(&mut host, drive, 170, &mut log);
    (alpha, bravo, log)
}

#[test]
fn cn155_a_quiet_hub_sends_each_sessions_head_60_seconds_after_its_last() {
    // Control §4.1: "each side sends its `HEAD` again 60 seconds after it last sent one
    // on that session, not at a mark of its clock." CN155: "two sessions that came up
    // 20 seconds apart send theirs 20 seconds apart, each minute".
    let (alpha, bravo, asked) = hub_life(Drive::AsAsked);
    assert_eq!(seconds(&asked, alpha, HEAD), [0, 60, 120, 180]);
    assert_eq!(seconds(&asked, bravo, HEAD), [20, 80, 140]);
    let (_, _, each) = hub_life(Drive::EverySecond);
    assert_eq!(asked, each, "every frame, in its second");
}
