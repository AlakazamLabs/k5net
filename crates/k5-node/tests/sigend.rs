//! Slice 5h: what the signer's machine does when a re-root is applied there other than
//! by its own co-signature (control §4.3 "When a hold ends", §5.2, drafts 76 and 79).
//!
//! 1. A held re-root at its hold's end: the signer's machine asks its hubs `GET_HELD`
//!    and applies on the whole answer from more than half, like every machine.
//! 2. On accepting a re-root that names its key (here one a hub delivers in its
//!    catch-up): its time is set, a heartbeat is signed at once with `issued` above the
//!    re-root's time, and its record and time are saved.
//! 3. On accepting one that names another key (the standby's switch), and when a
//!    signature its key makes does not verify under the state's active signer key: it
//!    is no longer the signer and signs nothing.

#[path = "../../k5-roster/tests/judge/mod.rs"]
mod judge;
#[path = "../../k5-signer/tests/ksworld/mod.rs"]
mod ksworld;
mod sim;

use std::collections::BTreeMap;

use judge::json::{self, Json};
use judge::rerootcase::Kb;
use k5control::entry::SignedEntry;
use k5control::frames::Frame;
use k5control::objects::Heartbeat;
use k5control::sig::hybrid_verify;
use k5node::files;
use k5node::{FileId, PeerId, Role};
use k5roster::reroot::Machine;
use k5signer::Records;
use ksworld::Ks;
use sim::{Host, P};

const HEAD: u8 = 0x10;
const ENTRY: u8 = 0x12;
const HEARTBEAT: u8 = 0x13;
const SUBMIT: u8 = 0x17;
const SUBMIT_RESULT: u8 = 0x18;
const GET_HELD: u8 = 0x25;
const INVITE_SIGN: u8 = 0x29;
const INVITE_SIGNED: u8 = 0x2A;
const HELD_END: u8 = 0x2B;
const OBJECTION: u8 = 0x1A;

/// A signer's node on this machine's state, with its record and this time.
fn signer_node(machine: &Machine, time: u64, seed: [u8; 32]) -> Host {
    let me = machine
        .log()
        .state()
        .members
        .iter()
        .find(|m| m.role == 5)
        .expect("the roster has a signer's machine")
        .peer_id;
    let mut disk = BTreeMap::new();
    disk.insert(FileId::State, files::state(&P, &machine.saved()));
    disk.insert(
        FileId::SignerRecord,
        files::signer_record(&P, &Records::default()),
    );
    disk.insert(FileId::SignerTime, files::signer_time(&P, time));
    let mut host = Host::new(Role::Signer, me, disk);
    host.signer_seed = Some(seed);
    host.start();
    assert!(host.ready.is_some(), "{:?}", host.alarms);
    host
}

/// The nonce of the last `GET_HELD` the node sent this hub.
fn nonce(host: &Host, hub: PeerId) -> [u8; 8] {
    host.sent
        .iter()
        .rev()
        .find(|(to, ctype, _)| *to == hub && *ctype == GET_HELD)
        .map(|(_, _, body)| match Frame::decode(GET_HELD, body) {
            Ok(Frame::GetHeld { nonce }) => nonce,
            _ => panic!("not a GET_HELD"),
        })
        .expect("the node asked this hub what it holds")
}

fn asks(host: &Host) -> usize {
    host.sent
        .iter()
        .filter(|(_, ctype, _)| *ctype == GET_HELD)
        .count()
}

/// The hub's `HEAD` naming this head, and its `HELD_END` to the node's last ask,
/// naming these held re-roots.
fn answer(host: &mut Host, hub: PeerId, head: [u8; 32], epoch: u64, held: Vec<[u8; 32]>) {
    let base = host.node.machine().expect("running").log().last_reroot();
    let nonce = nonce(host, hub);
    let frame = Frame::Head {
        epoch,
        head,
        reroot: base,
        est: 0,
        top: 0,
        frozen: false,
    }
    .encode()
    .1;
    host.frame(hub, 10, HEAD, &frame);
    let end = Frame::HeldEnd {
        nonce,
        base,
        vetoes: Vec::new(),
        objected: Vec::new(),
        held,
    }
    .encode()
    .1;
    host.frame(hub, 10, HELD_END, &end);
}

/// The heartbeats the node has sent, by `issued`.
fn beats(host: &Host) -> Vec<Heartbeat> {
    host.sent
        .iter()
        .filter(|(_, ctype, _)| *ctype == HEARTBEAT)
        .map(|(_, _, body)| Heartbeat::decode(body).expect("a heartbeat"))
        .collect()
}

fn results(host: &Host) -> Vec<u8> {
    host.sent
        .iter()
        .filter(|(_, ctype, _)| *ctype == SUBMIT_RESULT)
        .map(|(_, _, body)| match Frame::decode(SUBMIT_RESULT, body) {
            Ok(Frame::SubmitResult { code, .. }) => code,
            _ => panic!("not a result"),
        })
        .collect()
}

fn sign_nows(host: &Host) -> usize {
    host.trace.iter().filter(|t| t.contains("SignNow")).count()
}

fn head(host: &Host) -> [u8; 32] {
    host.node.machine().expect("running").log().head()
}

fn defs(lines: &[&str]) -> Vec<String> {
    lines.iter().map(|l| l.to_string()).collect()
}

#[test]
fn a_held_re_root_at_the_signer_is_applied_at_its_holds_end_on_the_hubs_whole_answer() {
    // Control §4.3: "the one rule for the end of every hold". T2-KS-08's world: the hub
    // holds `owned`, a held re-root on the true head `real`.
    let ks = Ks::new(&defs(&[
        "HUB h1 true",
        "NHUBS 1",
        "SIGNER p0 1000 s1",
        "BODY real p0 ord -",
        "TRUE real",
        "BODY owned real rrh tokA",
        "HUBHELD h1 owned",
        "BODY next real ord -",
        "BODY after owned ord -",
    ]));
    let hub = ks.hub("h1").1;
    let machine = Machine::start(&P, ks.chain.clone(), None).expect("a machine");
    let mut host = signer_node(&machine, ks.time, [0x24; 32]);
    host.session_up(hub, 10);
    host.frame(hub, 10, ENTRY, &ks.bodies["owned"].cosigned);
    let (real, owned) = (ks.bodies["real"].id, ks.bodies["owned"].id);
    answer(&mut host, hub, real, ks.states["real"].1, vec![owned]);
    host.frame(hub, 10, ENTRY, &ks.bodies["real"].cosigned);
    let signer = host.node.signer().expect("a signer");
    assert!(signer.caught_up());
    assert_eq!(signer.machine().held(), [owned]);
    assert_eq!(ks.name(&head(&host)), "real", "its head after the catch-up");
    // While it holds it, an ordinary submission is answered 9.
    host.sent.clear();
    let submit = |host: &mut Host, name: &str| {
        let frame = Frame::Submit(ks.bodies[name].submitted.clone()).encode().1;
        host.frame(hub, 10, SUBMIT, &frame);
    };
    submit(&mut host, "next");
    assert_eq!(results(&host), [9]);
    // The hold runs out (with no key in these seconds: no heartbeat is signed). At
    // its end the signer's machine asks its hub `GET_HELD`, and applies nothing yet.
    host.signer_seed = None;
    let asked = asks(&host);
    let mut ran = 0u64;
    while asks(&host) == asked {
        assert!(ran < 200_000, "the hold never ended");
        host.tick(1);
        ran += 1;
    }
    assert_eq!(head(&host), real, "not applied before the hub's answer");
    assert_eq!(
        host.node.signer().expect("a signer").machine().held(),
        [owned]
    );
    // The hub's whole answer (one hub of one: more than half): applied.
    host.signer_seed = Some([0x24; 32]);
    host.sent.retain(|(_, ctype, _)| *ctype == GET_HELD);
    answer(&mut host, hub, real, ks.states["real"].1, vec![owned]);
    assert_eq!(head(&host), owned, "applied at its hold's end");
    let signer = host.node.signer().expect("a signer");
    assert!(signer.machine().held().is_empty());
    assert!(
        !signer.not_signer(),
        "it names its key: it is still the signer"
    );
    // §5.2: its time as every machine's, and a heartbeat at once, above the re-root's
    // time; its record and its time are on the disk.
    let (reroot_time, _) = signer
        .machine()
        .log()
        .last_reroot_time(&P)
        .expect("a re-root's time");
    assert!(signer.time() >= reroot_time);
    let sent = beats(&host);
    assert_eq!(sent.len(), 1, "a heartbeat at once");
    assert!(sent[0].issued > reroot_time);
    assert_eq!(sent[0].head, owned);
    let saved = files::read_signer_time(&P, &host.files[&FileId::SignerTime]).expect("a time");
    assert!(saved >= sent[0].issued, "its issued was on the disk first");
    // And it co-signs again: the entry after the re-root.
    host.sent.clear();
    submit(&mut host, "after");
    assert_eq!(results(&host), [0]);
    assert_eq!(ks.name(&head(&host)), "after");
    // A restart holds the same: the re-root applied at its hold's end and the entry
    // after it are on the disk.
    host.crash();
    assert_eq!(ks.name(&head(&host)), "after");
    assert!(host.node.machine().expect("running").log().holds(&owned));
}

/// The world of the test above with two ordinary bodies on each head, run to the point
/// where the signer's hold has ended and it has asked its hub `GET_HELD`. Returns the
/// world, the node and the hub.
fn at_the_holds_end() -> (Ks, Host, PeerId) {
    let ks = Ks::new(&defs(&[
        "HUB h1 true",
        "NHUBS 1",
        "SIGNER p0 1000 s1",
        "BODY real p0 ord -",
        "TRUE real",
        "BODY owned real rrh tokA",
        "HUBHELD h1 owned",
        "BODY next real ord -",
        "BODY next2 next ord -",
        "BODY after owned ord -",
        "BODY after2 after ord -",
    ]));
    let hub = ks.hub("h1").1;
    let machine = Machine::start(&P, ks.chain.clone(), None).expect("a machine");
    let mut host = signer_node(&machine, ks.time, [0x24; 32]);
    host.session_up(hub, 10);
    host.frame(hub, 10, ENTRY, &ks.bodies["owned"].cosigned);
    let (real, owned) = (ks.bodies["real"].id, ks.bodies["owned"].id);
    answer(&mut host, hub, real, ks.states["real"].1, vec![owned]);
    host.frame(hub, 10, ENTRY, &ks.bodies["real"].cosigned);
    assert!(host.node.signer().expect("a signer").caught_up());
    host.signer_seed = None;
    let asked = asks(&host);
    let mut ran = 0u64;
    while asks(&host) == asked {
        assert!(ran < 200_000, "the hold never ended");
        host.tick(1);
        ran += 1;
    }
    assert_eq!(head(&host), real, "not applied before the hub's answer");
    host.signer_seed = Some([0x24; 32]);
    host.sent.retain(|(_, ctype, _)| *ctype == GET_HELD);
    (ks, host, hub)
}

/// The hub's `HEAD` every 60 seconds for 1,500 seconds, naming `names`; the body
/// `first` is submitted from the network 151 seconds in and `second` 1,500 seconds in.
/// Returns the two answers.
fn submitted_later(
    ks: &Ks,
    host: &mut Host,
    hub: PeerId,
    names: &str,
    first: &str,
    second: &str,
) -> (Vec<u8>, Vec<u8>) {
    let mut codes = Vec::new();
    for at in 1..=1_500u64 {
        host.tick(1);
        if at.is_multiple_of(60) {
            let frame = Frame::Head {
                epoch: ks.states[names].1,
                head: ks.bodies[names].id,
                reroot: host.node.machine().expect("running").log().last_reroot(),
                est: 0,
                top: 0,
                frozen: false,
            }
            .encode()
            .1;
            host.frame(hub, 10, HEAD, &frame);
        }
        let name = match at {
            151 => first,
            1_500 => second,
            _ => continue,
        };
        host.sent.clear();
        let frame = Frame::Submit(ks.bodies[name].submitted.clone()).encode().1;
        host.frame(hub, 10, SUBMIT, &frame);
        codes.push(results(host));
    }
    let second = codes.pop().expect("two answers");
    (codes.pop().expect("two answers"), second)
}

/// Control §5.1, with no held re-root anywhere: long after its catch-up the signer
/// still hears its hub's `HEAD`s, one each 60 seconds, and co-signs a network
/// submission 151 seconds after its catch-up and one 1,500 seconds after.
#[test]
fn long_after_its_catch_up_the_hubs_heads_still_count_at_the_signer() {
    let ks = Ks::new(&defs(&[
        "HUB h1 true",
        "NHUBS 1",
        "SIGNER p0 1000 s1",
        "BODY real p0 ord -",
        "TRUE real",
        "BODY next real ord -",
        "BODY next2 next ord -",
    ]));
    let hub = ks.hub("h1").1;
    let machine = Machine::start(&P, ks.chain.clone(), None).expect("a machine");
    let mut host = signer_node(&machine, ks.time, [0x24; 32]);
    host.session_up(hub, 10);
    answer(
        &mut host,
        hub,
        ks.bodies["real"].id,
        ks.states["real"].1,
        Vec::new(),
    );
    host.frame(hub, 10, ENTRY, &ks.bodies["real"].cosigned);
    assert!(host.node.signer().expect("a signer").caught_up());
    assert_eq!(ks.name(&head(&host)), "real");
    let codes = submitted_later(&ks, &mut host, hub, "real", "next", "next2");
    assert_eq!(
        codes,
        (vec![0], vec![0]),
        "151 s and 1,500 s after the catch-up"
    );
    assert_eq!(ks.name(&head(&host)), "next2");
}

/// Control §5.1: a network submission is taken while the signer has had a hub's `HEAD`
/// in the last 150 seconds. That goes on after a held re-root was applied at the
/// signer's hold's end: the hub's `HEAD`s, one each 60 seconds, still count, and a
/// submission 151 seconds after the apply and one 1,500 seconds after are co-signed.
/// (The node told the signer of a hub's `HEAD` only while it still kept that hub's
/// answer for the hold's end, and it forgets those answers at the apply: from 150
/// seconds on every network submission was answered 8, until a restart.)
#[test]
fn after_a_held_re_root_is_applied_the_hubs_heads_still_count_at_the_signer() {
    let (ks, mut host, hub) = at_the_holds_end();
    let (real, owned) = (ks.bodies["real"].id, ks.bodies["owned"].id);
    answer(&mut host, hub, real, ks.states["real"].1, vec![owned]);
    assert_eq!(head(&host), owned, "applied at its hold's end");
    // The hub has applied it too by its next `HEAD`.
    let codes = submitted_later(&ks, &mut host, hub, "owned", "after", "after2");
    assert_eq!(
        codes,
        (vec![0], vec![0]),
        "151 s and 1,500 s after the apply"
    );
    assert_eq!(ks.name(&head(&host)), "after2");
}

/// The same after a held re-root was DROPPED at its hold's end: the hub's answer
/// carries the veto of the key that approved it. The hub's `HEAD`s still count, and
/// the signer co-signs on the head it kept.
#[test]
fn after_a_held_re_root_is_dropped_the_hubs_heads_still_count_at_the_signer() {
    let (ks, mut host, hub) = at_the_holds_end();
    let (real, owned) = (ks.bodies["real"].id, ks.bodies["owned"].id);
    let (vetoed, by) = (ksworld::token("tokA"), ksworld::vetoer("tokA"));
    let mut veto = ksworld::Veto {
        network_id: ks.network,
        base: host.node.machine().expect("running").log().last_reroot(),
        vetoed: vetoed.record(),
        by: by.record(),
        sig: [0; 64],
    };
    veto.sig = by.sign(b"k5r object", &veto.signed_part());
    host.frame(hub, 10, OBJECTION, &veto.encode());
    let signer = host.node.signer().expect("a signer");
    assert!(signer.machine().held().is_empty(), "dropped at the veto");
    answer(&mut host, hub, real, ks.states["real"].1, vec![owned]);
    assert_eq!(head(&host), real, "nothing is applied");
    let codes = submitted_later(&ks, &mut host, hub, "real", "next", "next2");
    assert_eq!(
        codes,
        (vec![0], vec![0]),
        "151 s and 1,500 s after the drop"
    );
    assert_eq!(ks.name(&head(&host)), "next2");
}

/// The seconds a held re-root of these worlds is held (control §4.3).
const HOLD: u64 = 86_400;

/// The world of the test above, with three ordinary bodies after the held re-root.
fn held_world() -> Ks {
    Ks::new(&defs(&[
        "HUB h1 true",
        "NHUBS 1",
        "SIGNER p0 1000 s1",
        "BODY real p0 ord -",
        "TRUE real",
        "BODY owned real rrh tokA",
        "HUBHELD h1 owned",
        "BODY after owned ord -",
        "BODY after2 after ord -",
        "BODY after3 after2 ord -",
        // For the reference's records: an ordinary entry on the same head and two
        // after it, and two on the head itself.
        "BODY e6 real ord -",
        "BODY b1 e6 ord -",
        "BODY b2 b1 ord -",
        "BODY c1 real ord -",
        "BODY c2 c1 ord -",
    ]))
}

/// The signer of that world, caught up from its hub and holding the re-root, run to
/// the second its hold ends, where it asks the hub `GET_HELD`. For the last `named`
/// minutes of the hold the hub's `HEAD`, one each 60 seconds, names the re-root (a hub
/// whose own hold ended first, CN190): after each, nothing is waited for and the hub
/// is not ignored.
fn at_the_holds_end_of(ks: &Ks, named: u64) -> (Host, PeerId) {
    let hub = ks.hub("h1").1;
    let machine = Machine::start(&P, ks.chain.clone(), None).expect("a machine");
    let mut host = signer_node(&machine, ks.time, [0x24; 32]);
    host.session_up(hub, 10);
    host.frame(hub, 10, ENTRY, &ks.bodies["owned"].cosigned);
    let (real, owned) = (ks.bodies["real"].id, ks.bodies["owned"].id);
    answer(&mut host, hub, real, ks.states["real"].1, vec![owned]);
    host.frame(hub, 10, ENTRY, &ks.bodies["real"].cosigned);
    assert!(host.node.signer().expect("a signer").caught_up());
    let asked = asks(&host);
    // No key in the quiet part of the hold: no heartbeat is signed there.
    host.signer_seed = None;
    host.tick(HOLD - 60 * named - 1);
    assert_eq!(asks(&host), asked, "the hold still runs");
    host.signer_seed = Some([0x24; 32]);
    if named > 0 {
        host.tick(1);
    }
    for n in 0..named {
        hub_names(&mut host, hub, ks, "owned");
        for step in [1, 9, 1, 49] {
            let signer = host.node.signer().expect("a signer");
            assert_eq!(
                (signer.waited().len(), signer.ignored().len()),
                (0, 0),
                "HEAD {n}: a held re-root the hub names is not waited for"
            );
            host.tick(step);
        }
    }
    let mut late = 0;
    while asks(&host) == asked {
        assert!(late < 3, "the hold did not end at {HOLD} s");
        host.tick(1);
        late += 1;
    }
    assert_eq!(head(&host), real, "not applied before the hub's answer");
    assert_eq!(host.node.counts().signer_hubs_ignored, 0);
    (host, hub)
}

/// A `HEAD` of the hub's that names this body as its head, the re-root being its last.
fn hub_names(host: &mut Host, hub: PeerId, ks: &Ks, name: &str) {
    let frame = Frame::Head {
        epoch: ks.states[name].1,
        head: ks.bodies[name].id,
        reroot: ks.bodies["owned"].id,
        est: 0,
        top: 0,
        frozen: false,
    }
    .encode()
    .1;
    host.frame(hub, 10, HEAD, &frame);
}

/// The `HELD_END` of a hub that has applied the re-root (its base is the re-root, and
/// it holds nothing), to the node's last ask. The `HEAD` inside that answer is lost.
fn held_end_of_a_hub_on_the_re_root(host: &mut Host, hub: PeerId, ks: &Ks) {
    let end = Frame::HeldEnd {
        nonce: nonce(host, hub),
        base: ks.bodies["owned"].id,
        vetoes: Vec::new(),
        objected: Vec::new(),
        held: Vec::new(),
    }
    .encode()
    .1;
    host.frame(hub, 10, HELD_END, &end);
}

fn submit(host: &mut Host, hub: PeerId, ks: &Ks, name: &str) -> Vec<u8> {
    host.sent.clear();
    let frame = Frame::Submit(ks.bodies[name].submitted.clone()).encode().1;
    host.frame(hub, 10, SUBMIT, &frame);
    results(host)
}

/// CN189 (a) (control §5.1, draft 130): "A `HEAD` that named a head above the signer's
/// own counts from the moment the signer has applied that head, as a `HEAD` that came
/// when it did: the 150 seconds run from its arrival." The hub applied the held re-root
/// while the signer was cut off. At 0 s its `HEAD` names the re-root, above the
/// signer's head; the `HELD_END` of its answer comes at 2 s and the signer applies the
/// re-root; no other `HEAD` comes. A network submission at 3 s is co-signed, one at
/// 150 s is co-signed, and one at 151 s is refused (8).
#[test]
fn cn189_a_a_head_that_named_the_held_re_root_counts_once_the_signer_has_applied_it() {
    let ks = held_world();
    let (mut host, hub) = at_the_holds_end_of(&ks, 0);
    hub_names(&mut host, hub, &ks, "owned");
    host.tick(2);
    held_end_of_a_hub_on_the_re_root(&mut host, hub, &ks);
    assert_eq!(ks.name(&head(&host)), "owned", "applied at 2 s");
    assert_eq!(host.node.signer().expect("a signer").since_head(), Some(2));
    host.tick(1);
    assert_eq!(submit(&mut host, hub, &ks, "after"), [0], "at 3 s");
    host.tick(147);
    assert_eq!(submit(&mut host, hub, &ks, "after2"), [0], "at 150 s");
    host.tick(1);
    assert_eq!(submit(&mut host, hub, &ks, "after3"), [8], "at 151 s");
}

/// CN189 (b): the same, but the `HELD_END` comes only at 160 s. The signer applies the
/// re-root then, and a submission at 161 s is refused (8): the `HEAD` that named the
/// re-root came 161 seconds before. (Counted from the applying it would be co-signed.)
#[test]
fn cn189_b_the_150_seconds_run_from_the_heads_arrival_not_from_the_applying() {
    let ks = held_world();
    let (mut host, hub) = at_the_holds_end_of(&ks, 0);
    hub_names(&mut host, hub, &ks, "owned");
    host.tick(160);
    held_end_of_a_hub_on_the_re_root(&mut host, hub, &ks);
    assert_eq!(ks.name(&head(&host)), "owned", "applied at 160 s");
    host.tick(1);
    assert_eq!(submit(&mut host, hub, &ks, "after"), [8], "at 161 s");
    // The hub's next `HEAD` opens the window.
    hub_names(&mut host, hub, &ks, "owned");
    assert_eq!(submit(&mut host, hub, &ks, "after"), [0]);
}

/// CN190 (control §5.1, draft 130): "A head that a hub names and that the signer holds
/// as a held re-root is not waited for and is not counted against that hub." The hub's
/// hold ended 300 seconds before the signer's; its five `HEAD`s in between name the
/// re-root. Nothing is waited for and the hub is not ignored (`at_the_holds_end_of`). At
/// the signer's hold's end the hub's answer comes whole, the signer applies the
/// re-root, and a network submission in that second is co-signed.
#[test]
fn cn190_a_held_re_root_a_hub_names_is_not_waited_for_or_counted_against_the_hub() {
    let ks = held_world();
    let (mut host, hub) = at_the_holds_end_of(&ks, 5);
    hub_names(&mut host, hub, &ks, "owned");
    held_end_of_a_hub_on_the_re_root(&mut host, hub, &ks);
    assert_eq!(ks.name(&head(&host)), "owned", "applied at its hold's end");
    assert_eq!(submit(&mut host, hub, &ks, "after"), [0], "in that second");
    assert_eq!(host.node.counts().signer_hubs_ignored, 0);
}

/// A head the hub named is no longer waited for once the machine holds it, whichever
/// way it got there: here the hub's `HEAD` names a held re-root BEFORE the re-root is
/// given. It is waited for until it comes; from then it is held, nothing is waited
/// for, and through the next 30 seconds nothing is counted against the hub.
#[test]
fn a_head_the_machine_holds_by_now_is_not_waited_for() {
    let ks = held_world();
    let hub = ks.hub("h1").1;
    let machine = Machine::start(&P, ks.chain.clone(), None).expect("a machine");
    let mut host = signer_node(&machine, ks.time, [0x24; 32]);
    host.session_up(hub, 10);
    let (real, owned) = (ks.bodies["real"].id, ks.bodies["owned"].id);
    answer(&mut host, hub, real, ks.states["real"].1, Vec::new());
    host.frame(hub, 10, ENTRY, &ks.bodies["real"].cosigned);
    assert!(host.node.signer().expect("a signer").caught_up());
    hub_names(&mut host, hub, &ks, "owned");
    let waited = |host: &Host| {
        host.node
            .signer()
            .expect("a signer")
            .waited()
            .iter()
            .map(|(_, id, _)| *id)
            .collect::<Vec<_>>()
    };
    assert_eq!(waited(&host), [owned], "named, and not given yet");
    host.tick(3);
    host.frame(hub, 10, ENTRY, &ks.bodies["owned"].cosigned);
    let signer = host.node.signer().expect("a signer");
    assert_eq!(signer.machine().held(), [owned], "held from now");
    assert_eq!(
        waited(&host),
        [] as [[u8; 32]; 0],
        "and no longer waited for"
    );
    host.tick(30);
    assert_eq!(waited(&host), [] as [[u8; 32]; 0]);
    assert_eq!(host.node.counts().signer_hubs_ignored, 0);
    assert!(host.node.signer().expect("a signer").ignored().is_empty());
}

// ---- The reference's records of CN188, CN189 and CN190 (control draft 130) ----

/// A word of a record's row: a name or a number.
fn word(j: &Json) -> String {
    match j {
        Json::Text(t) => t.clone(),
        Json::Number(n) => n.clone(),
        other => panic!("not a word of a row: {other:?}"),
    }
}

/// One case of a record of CN188 to CN190, replayed on a real signer's node. The records
/// are of names, not bytes ("the rows ask when S co-signs or refuses, not what it
/// signs"): `E5` is this world's `real`, `R` its held re-root `owned`, `E6` its `e6`,
/// and `X1` to `X3` the bodies given, each the next after S's head.
///
/// `host` is S at the record's 0 s; `b0` its base then; `hub_base` the last re-root H
/// names in its `HEAD`s (the record does not list that field).
///
/// **What is done:** every frame the record has H send S, in the record's order and at
/// the second it reaches S (one marked lost is not given; one marked "reaches S at"
/// is given then): `HEAD`, the veto, the `HELD_END`, an entry. **What is compared:**
/// every submission's `SUBMIT_RESULT` at its second; S's head, the held re-roots and
/// the hubs ignored at the end. **Not compared:** the record's own log lines and its
/// list of the `HEAD`s S took.
#[allow(clippy::too_many_arguments)]
fn signer_record_case(
    record: &str,
    row: &str,
    case: &str,
    xs: [&str; 3],
    ks: &Ks,
    mut host: Host,
    hub: PeerId,
    b0: [u8; 32],
    hub_base: [u8; 32],
) {
    let rec = json::vector(record);
    assert!(rec.get("rows").text().starts_with(row), "{record}: {row}");
    let c = rec.get("cases").get(case);
    let name = |n: &str| -> &str {
        match n {
            "E5" => "real",
            "E6" => "e6",
            "R" => "owned",
            "X1" => xs[0],
            "X2" => xs[1],
            "X3" => xs[2],
            other => panic!("{row} {case}: a name this replay does not know: {other}"),
        }
    };
    let id = |n: &str| -> [u8; 32] { if n == "b0" { b0 } else { ks.bodies[name(n)].id } };
    // H's frames to S, by the second each reaches S.
    let mut frames: Vec<(u64, Vec<String>)> = Vec::new();
    for f in c.get("frames (t, from, to, frame...)").list() {
        let f = f.list();
        if f[1].text() != "H" {
            continue;
        }
        let mut words: Vec<String> = f[3..].iter().map(word).collect();
        let mut at = f[0].number();
        let last = words.last().cloned().unwrap_or_default();
        if last == "(lost)" {
            continue;
        }
        if let Some(late) = last
            .strip_prefix("(reaches S at ")
            .and_then(|rest| rest.strip_suffix(" s)"))
        {
            at = late.parse().expect("a second");
            words.pop();
        }
        frames.push((at, words));
    }
    let subs: Vec<(u64, String, u8)> = c
        .get("submissions (t, entry, SUBMIT_RESULT)")
        .list()
        .iter()
        .map(|x| {
            let x = x.list();
            (
                x[0].number(),
                x[1].text().to_string(),
                u8::try_from(x[2].number()).expect("a code"),
            )
        })
        .collect();
    let end = frames
        .iter()
        .map(|f| f.0)
        .chain(subs.iter().map(|x| x.0))
        .max()
        .expect("a frame or a submission");
    for second in 0..=end {
        for (_, words) in frames.iter().filter(|f| f.0 == second) {
            match words[0].as_str() {
                "HEAD" => {
                    let frame = Frame::Head {
                        epoch: ks.states[name(&words[1])].1,
                        head: id(&words[1]),
                        reroot: hub_base,
                        est: 0,
                        top: 0,
                        frozen: false,
                    }
                    .encode()
                    .1;
                    host.frame(hub, 10, HEAD, &frame);
                }
                "VETO" => {
                    let (vetoed, by) = (ksworld::token(&words[1]), ksworld::vetoer(&words[1]));
                    let mut veto = ksworld::Veto {
                        network_id: ks.network,
                        base: id(&words[2]),
                        vetoed: vetoed.record(),
                        by: by.record(),
                        sig: [0; 64],
                    };
                    veto.sig = by.sign(b"k5r object", &veto.signed_part());
                    host.frame(hub, 10, OBJECTION, &veto.encode());
                }
                "END" => {
                    let vetoes = if words[3] == "-" {
                        Vec::new()
                    } else {
                        vec![ksworld::token(&words[3]).record()]
                    };
                    assert_eq!((words[4].as_str(), words[5].as_str()), ("-", "-"));
                    let frame = Frame::HeldEnd {
                        nonce: nonce(&host, hub),
                        base: id(&words[2]),
                        vetoes,
                        objected: Vec::new(),
                        held: Vec::new(),
                    }
                    .encode()
                    .1;
                    host.frame(hub, 10, HELD_END, &frame);
                }
                "ENTRY" => host.frame(hub, 10, ENTRY, &ks.bodies[name(&words[1])].cosigned),
                other => panic!("{row} {case}: a frame this replay does not give: {other}"),
            }
        }
        for (_, entry, code) in subs.iter().filter(|x| x.0 == second) {
            assert_eq!(
                submit(&mut host, hub, ks, name(entry)),
                [*code],
                "{row} {case}: {entry} at {second} s"
            );
        }
        if second < end {
            host.tick(1);
        }
    }
    let at_end = c.get("at the end");
    let chain = at_end.get("S's chain from E5").list();
    assert_eq!(
        head(&host),
        ks.bodies[name(chain.last().expect("a head").text())].id,
        "{row} {case}: S's head at the end"
    );
    let signer = host.node.signer().expect("a signer");
    assert_eq!(
        (
            signer.machine().held().len(),
            signer.ignored().len(),
            usize::try_from(host.node.counts().signer_hubs_ignored).expect("a count")
        ),
        (
            at_end.get("held re-roots").list().len(),
            c.get("hubs ignored (hub, from, until)").list().len(),
            c.get("failures counted against a hub (t, hub, head)")
                .list()
                .len()
        ),
        "{row} {case}: held re-roots, hubs ignored now, hubs ever ignored"
    );
}

/// The signer of `held_world`, caught up and holding the re-root, `before` seconds
/// before its hold ends (0: at the end, where it has asked its hub `GET_HELD`). Returns
/// it with its hub and its base.
fn holding(ks: &Ks, before: u64) -> (Host, PeerId, [u8; 32]) {
    let hub = ks.hub("h1").1;
    let machine = Machine::start(&P, ks.chain.clone(), None).expect("a machine");
    let mut host = signer_node(&machine, ks.time, [0x24; 32]);
    host.session_up(hub, 10);
    host.frame(hub, 10, ENTRY, &ks.bodies["owned"].cosigned);
    let (real, owned) = (ks.bodies["real"].id, ks.bodies["owned"].id);
    answer(&mut host, hub, real, ks.states["real"].1, vec![owned]);
    host.frame(hub, 10, ENTRY, &ks.bodies["real"].cosigned);
    assert!(host.node.signer().expect("a signer").caught_up());
    let asked = asks(&host);
    host.signer_seed = None;
    host.tick(HOLD - before - 1);
    host.signer_seed = Some([0x24; 32]);
    host.tick(1);
    assert_eq!(
        asks(&host),
        asked + usize::from(before == 0),
        "the hold ends {before} s from here"
    );
    let b0 = host.node.machine().expect("running").log().last_reroot();
    (host, hub, b0)
}

/// Control §5.1 (draft 130), at a start: "A head that a hub names and that the signer
/// holds as a held re-root is not waited for". A signer that starts while it holds a
/// held re-root which its one hub has already applied: the hub's `HEAD` names the
/// re-root and its `GET_HELD` answer comes whole. The signer is caught up, waits for
/// nothing, ignores no hub, and signs its first heartbeat one second later, on its own
/// head. (Before draft 130 it waited for the re-root as for a head never delivered,
/// and was not caught up while its hold lasted.)
#[test]
fn a_signer_that_starts_while_its_hub_is_ahead_on_a_held_re_root_is_caught_up() {
    let ks = held_world();
    let hub = ks.hub("h1").1;
    let mut machine = Machine::start(&P, ks.chain.clone(), None).expect("a machine");
    machine.give(&P, &ks.bodies["real"].cosigned);
    machine.give(&P, &ks.bodies["owned"].cosigned);
    let owned = ks.bodies["owned"].id;
    assert_eq!(
        machine.held(),
        [owned],
        "it holds the re-root when it stops"
    );
    let mut host = signer_node(&machine, ks.time, [0x24; 32]);
    assert_eq!(ks.name(&head(&host)), "real");
    let signer = host.node.signer().expect("a signer");
    assert!(!signer.caught_up(), "not before a hub has answered");
    assert_eq!(
        signer.machine().held(),
        [owned],
        "and still holds it at its start"
    );
    host.session_up(hub, 10);
    hub_names(&mut host, hub, &ks, "owned");
    held_end_of_a_hub_on_the_re_root(&mut host, hub, &ks);
    let signer = host.node.signer().expect("a signer");
    assert!(
        signer.caught_up(),
        "caught up: the hub named a head it holds as held"
    );
    assert_eq!(
        (signer.waited().len(), signer.ignored().len()),
        (0, 0),
        "nothing waited for, no hub ignored"
    );
    assert_eq!(
        ks.name(&head(&host)),
        "real",
        "the re-root is not applied early"
    );
    host.sent.clear();
    host.tick(1);
    let sent = beats(&host);
    assert_eq!(
        sent.len(),
        1,
        "its first heartbeat, one second after the catch-up"
    );
    assert_eq!(sent[0].head, ks.bodies["real"].id, "on its own head");
    host.tick(30);
    assert_eq!(host.node.counts().signer_hubs_ignored, 0);
}

/// CN188 on the reference's record (`node-signer-window-after-catch-up`): the signer's
/// window long after its catch-up, after a held re-root applied, and after one dropped.
#[test]
fn cn188_on_the_references_record() {
    let record = "node/node-signer-window-after-catch-up";
    let ks = held_world();
    let owned = ks.bodies["owned"].id;
    // (a): S starts on E5 while H holds E6. (The world's chain ends one entry below
    // E5: the machine is given E5 before the signer starts on it.)
    let hub = ks.hub("h1").1;
    let mut machine = Machine::start(&P, ks.chain.clone(), None).expect("a machine");
    machine.give(&P, &ks.bodies["real"].cosigned);
    let mut host = signer_node(&machine, ks.time, [0x24; 32]);
    assert_eq!(ks.name(&head(&host)), "real", "CN188 (a): S starts on E5");
    let b0 = host.node.machine().expect("running").log().last_reroot();
    host.session_up(hub, 10);
    signer_record_case(
        record,
        "CN188 ",
        "(a)",
        ["b1", "b2", ""],
        &ks,
        host,
        hub,
        b0,
        b0,
    );
    // (b): its hold of R ends at 0 s; H applied R.
    let (host, hub, b0) = holding(&ks, 0);
    signer_record_case(
        record,
        "CN188 ",
        "(b)",
        ["after", "after2", ""],
        &ks,
        host,
        hub,
        b0,
        owned,
    );
    // (c): H's answer carries the veto, and S drops R.
    let (host, hub, b0) = holding(&ks, 0);
    signer_record_case(
        record,
        "CN188 ",
        "(c)",
        ["c1", "c2", ""],
        &ks,
        host,
        hub,
        b0,
        b0,
    );
}

/// CN189 on the reference's record (`node-signer-head-named-newer`). In the record S's
/// hold ended while it had no session and it asks on its first one; here the session
/// was up when the hold ended, and the ask is the same one.
#[test]
fn cn189_on_the_references_record() {
    let record = "node/node-signer-head-named-newer";
    let ks = held_world();
    let owned = ks.bodies["owned"].id;
    for case in ["(a)", "(b)"] {
        let (host, hub, b0) = holding(&ks, 0);
        signer_record_case(
            record,
            "CN189 ",
            case,
            ["after", "after2", "after3"],
            &ks,
            host,
            hub,
            b0,
            owned,
        );
    }
}

/// CN190 on the reference's record (`node-signer-held-reroot-applied-first`): H's hold
/// ended 300 s before S's.
#[test]
fn cn190_on_the_references_record() {
    let ks = held_world();
    let owned = ks.bodies["owned"].id;
    let (host, hub, b0) = holding(&ks, 300);
    signer_record_case(
        "node/node-signer-held-reroot-applied-first",
        "CN190 ",
        "the run",
        ["after", "", ""],
        &ks,
        host,
        hub,
        b0,
        owned,
    );
}

#[test]
fn a_re_root_a_hub_delivers_in_the_catch_up_sets_the_signers_time_and_its_next_heartbeat() {
    // Control §5.2: "On accepting a re-root whose state names its key as active", by
    // whatever road. The signer lost a two-token re-root it had co-signed; a hub gives
    // it back.
    let ks = Ks::new(&defs(&[
        "HUB h1 true",
        "NHUBS 1",
        "SIGNER p0 1000 s1",
        "BODY rr p0 rr2 -",
        "TRUE rr",
    ]));
    let hub = ks.hub("h1").1;
    let machine = Machine::start(&P, ks.chain.clone(), None).expect("a machine");
    let mut host = signer_node(&machine, ks.time, [0x24; 32]);
    host.session_up(hub, 10);
    let rr = ks.bodies["rr"].id;
    answer(&mut host, hub, rr, ks.states["rr"].1, Vec::new());
    host.frame(hub, 10, ENTRY, &ks.bodies["rr"].cosigned);
    assert_eq!(head(&host), rr);
    let signer = host.node.signer().expect("a signer");
    assert!(signer.caught_up() && !signer.not_signer());
    let (reroot_time, _) = signer
        .machine()
        .log()
        .last_reroot_time(&P)
        .expect("a re-root's time");
    assert!(signer.time() >= reroot_time);
    host.tick(2);
    let sent = beats(&host);
    assert!(!sent.is_empty(), "a heartbeat once it is caught up");
    assert!(sent[0].issued > reroot_time, "above the re-root's time");
    assert_eq!(sent[0].head, rr);
    // Its record is on the disk again.
    assert!(host.files.contains_key(&FileId::SignerRecord));
}

/// The re-root cases' world with the standby's switch `sw`: co-signed by the base's
/// standby key s2, naming s2 as active.
fn switch_world() -> (Kb, [u8; 32]) {
    let kb = Kb::new(&defs(&[
        "DEF e0 0 - s1 t1,t2,t3 s1,s2",
        "DEF sw 10 t1,t2 s2 t1,t2,t3 s2,s5",
    ]));
    let id = SignedEntry::decode(&kb.bytes["sw"])
        .expect("the switch")
        .body
        .entry_id(&P);
    (kb, id)
}

fn stopped(host: &Host) -> bool {
    host.node.counts().signer_stopped == 1
        && host
            .alarms
            .iter()
            .any(|a| a.contains("no longer the signer"))
}

#[test]
fn the_standbys_switch_reaches_the_old_signer_from_a_hub_and_it_signs_nothing_more() {
    // Control §5.2, draft 79.
    let (kb, sw) = switch_world();
    let hub = kb.hubs[0].1;
    let machine = Machine::start(&P, kb.chain.clone(), None).expect("a machine");
    let mut host = signer_node(&machine, 1000, [0x24; 32]);
    host.session_up(hub, 10);
    let log = machine.log();
    answer(&mut host, hub, log.head(), log.head_epoch(), Vec::new());
    assert!(host.node.signer().expect("a signer").caught_up());
    host.tick(2);
    assert_eq!(
        beats(&host).len(),
        1,
        "it is the signer: its first heartbeat"
    );
    assert!(!stopped(&host));
    // A hub delivers the switch, like any entry: applied on acceptance.
    host.frame(hub, 10, ENTRY, &kb.bytes["sw"]);
    assert_eq!(head(&host), sw);
    assert!(host.node.signer().expect("a signer").not_signer());
    assert!(stopped(&host), "{:?}", host.alarms);
    // A submission: 8. An invite: 1. And no heartbeat, and the key is not asked for.
    host.sent.clear();
    let asked = sign_nows(&host);
    host.frame(
        hub,
        10,
        SUBMIT,
        &Frame::Submit(kb.bytes["sw"].clone()).encode().1,
    );
    assert_eq!(results(&host), [8]);
    host.frame(
        hub,
        10,
        INVITE_SIGN,
        &Frame::InviteSign(vec![0; 234]).encode().1,
    );
    let invites: Vec<u8> = host
        .sent
        .iter()
        .filter(|(_, ctype, _)| *ctype == INVITE_SIGNED)
        .map(|(_, _, body)| match Frame::decode(INVITE_SIGNED, body) {
            Ok(Frame::InviteSigned { code, .. }) => code,
            _ => panic!("not a result"),
        })
        .collect();
    assert_eq!(invites, [1]);
    host.tick(130);
    assert!(
        beats(&host).is_empty(),
        "no heartbeat from a machine that is not the signer"
    );
    assert_eq!(sign_nows(&host), asked, "the key is not asked for");
    assert_eq!(host.node.counts().signer_stopped, 1, "said once");
}

#[test]
fn a_signer_started_with_a_key_that_is_not_the_active_one_is_stopped_at_its_first_signature() {
    // The backstop (control §5.2, draft 79): nothing in its state says the key file is
    // the wrong one; the first signature the key makes does not verify.
    let (kb, _) = switch_world();
    let hub = kb.hubs[0].1;
    let machine = Machine::start(&P, kb.chain.clone(), None).expect("a machine");
    let mut host = signer_node(&machine, 1000, [0x77; 32]);
    host.session_up(hub, 10);
    let log = machine.log();
    answer(&mut host, hub, log.head(), log.head_epoch(), Vec::new());
    assert!(host.node.signer().expect("a signer").caught_up());
    assert!(!stopped(&host), "nothing is known yet");
    host.sent.clear();
    host.tick(2);
    assert!(
        sign_nows(&host) >= 1,
        "its first heartbeat fell due and the key was asked"
    );
    assert!(beats(&host).is_empty(), "the signature is not sent");
    assert!(stopped(&host), "{:?}", host.alarms);
    host.frame(
        hub,
        10,
        SUBMIT,
        &Frame::Submit(kb.bytes["sw"].clone()).encode().1,
    );
    assert_eq!(results(&host), [8]);
}

#[test]
fn the_standbys_machine_after_the_switch_signs_as_any_signer_does() {
    let (kb, sw) = switch_world();
    let hub = kb.hubs[0].1;
    let mut machine = Machine::start(&P, kb.chain.clone(), None).expect("a machine");
    machine.give(&P, &kb.bytes["sw"]);
    assert_eq!(machine.log().head(), sw, "the switch is applied");
    // Started with the standby key s2, which the state now names as active.
    let mut host = signer_node(&machine, 1000, [0x25; 32]);
    host.session_up(hub, 10);
    let log = machine.log();
    answer(&mut host, hub, log.head(), log.head_epoch(), Vec::new());
    host.tick(2);
    let sent = beats(&host);
    assert_eq!(sent.len(), 1, "its first heartbeat");
    let state = log.state();
    assert!(
        hybrid_verify(
            &state.signer,
            b"k5r heartbeat",
            &sent[0].signed_part(),
            &sent[0].sig
        )
        .is_ok(),
        "under the active signer key of the state"
    );
    assert_eq!(sent[0].signer_gen, state.signer_gen);
    assert!(!host.node.signer().expect("a signer").not_signer());
    assert_eq!(host.node.counts().signer_stopped, 0);
}
