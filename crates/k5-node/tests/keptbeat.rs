//! CN179 (control draft 121, §6.2 "A heartbeat that comes before its entry is kept", §6.5,
//! §8.2): a heartbeat that reaches a machine before the entry its `head` names is kept,
//! one at most, starts the catch-up, and is judged again after each entry or re-root
//! the machine applies.
//!
//! The machine is the member `alpha` of the time cases' world, with one hub. It starts
//! from a saved `top` of 8,940 and accepts a heartbeat of 9,000 from its hub, so it has
//! accepted one since its start and rule 7 counts nothing. The row's epochs 5, 6 and 7
//! are this world's head epoch and the two above it. A heartbeat is a `HEARTBEAT` frame
//! on the hub's session and an entry is an `ENTRY` frame there; a second is one `Tick`.

#[path = "../../k5-roster/tests/judge/mod.rs"]
mod judge;
mod sim;

use judge::timecase::Kc;
use judge::{CoSigner, P, Token, hybrid, hybrid_sign, signed_entry, static_keys};
use k5control::apply::apply;
use k5control::entry::{Approval, Body, Change, SignedEntry};
use k5control::frames::Frame;
use k5control::objects::Heartbeat;
use k5control::state::{Hub, State, peer_id};
use k5node::{PeerId, Role};
use sim::Host;

const HEARTBEAT: u8 = 0x13;
const ENTRY: u8 = 0x12;
const GET_ENTRIES: u8 = 0x11;
const HEAD: u8 = 0x10;
/// The hub's session with the machine.
const SESSION: u32 = 10;
/// The lease the cases ask about: a day.
const LEASE: u64 = 86_400;
/// The active signer key K1 (seed 24, generation 1) and the standby K2 (seed 25).
const K1: (u8, u32) = (0x24, 1);
/// K2 once a re-root has made it active: generation 2.
const K2: (u8, u32) = (0x25, 2);

/// The world, the machine and what the cases build on.
struct Case {
    kc: Kc,
    host: Host,
    hub: PeerId,
    network: [u8; 32],
    /// The machine's head and its epoch (the row's E5, epoch 5).
    head: [u8; 32],
    epoch: u64,
}

/// A heartbeat signed by the key of that seed.
fn beat(case: &Case, key: (u8, u32), issued: u64, epoch: u64, head: [u8; 32]) -> Vec<u8> {
    let mut beat = Heartbeat {
        network_id: case.network,
        signer_gen: key.1,
        issued,
        epoch,
        head,
        sig: Box::new([0; 3373]),
    };
    beat.sig = hybrid_sign(&hybrid(key.0), b"k5r heartbeat", &beat.signed_part());
    beat.encode()
}

/// A two-token re-root on the machine's head, one epoch above it, with `time` 10,000:
/// its bytes and its id. With `switch` it makes the standby key K2 active (generation
/// 2, a new standby) and K2 co-signs it; without, the state is the head's and K1
/// co-signs it.
fn reroot(case: &Case, switch: bool) -> (Vec<u8>, [u8; 32], State) {
    let mut state = case.kc.world.state.clone();
    if switch {
        state.signer = hybrid(0x25).public().clone();
        state.signer_gen = 2;
        state.standby = hybrid(0x2A).public().clone();
    }
    state.well_formed(&P).expect("a well-formed state");
    let change = Change::Reroot {
        lower: false,
        time: 10_000,
        base_epoch: 0,
        vetoes: Vec::new(),
        state: Box::new(state.clone()),
    };
    let (change_type, bytes) = change.encode();
    let body = Body {
        network_id: case.network,
        epoch: case.epoch + 1,
        prev: case.head,
        change_type,
        change: bytes,
        state_hash: state.hash(&P),
    };
    let object = body.encode();
    let mut approvals: Vec<([u8; 34], [u8; 64])> = [Token::A, Token::B]
        .iter()
        .map(|t| (t.record(), t.sign(body.approval_label(), &object)))
        .collect();
    approvals.sort();
    let mut entry = SignedEntry {
        body,
        approvals: approvals
            .into_iter()
            .map(|(record, sig)| Approval::Keyed(record, sig))
            .collect(),
        device_sig: None,
        cosign: None,
    };
    entry.cosign = Some(hybrid_sign(
        &hybrid(if switch { 0x25 } else { 0x24 }),
        b"k5r cosign",
        &entry.cosign_object(),
    ));
    (entry.encode(), entry.body.entry_id(&P), state)
}

/// An ordinary entry on `prev` (whose state is `state`): a hub is added, by two tokens,
/// co-signed by `by`. Its bytes, its id and the state after it.
fn add_hub(
    case: &Case,
    state: &State,
    (prev, epoch): ([u8; 32], u64),
    k: u8,
    by: CoSigner,
) -> (Vec<u8>, [u8; 32], State) {
    let device = hybrid(0xD0 + k).public().clone();
    let (s, ek_s) = static_keys(0xE0 + k, 0xF0 + k);
    let mut addr6 = [0u8; 16];
    addr6[..8].copy_from_slice(&[0x20, 0x01, 0, 0x02, 0, 0, 0xff, 0xff]);
    addr6[15] = k;
    let change = Change::SetHub(Box::new(Hub {
        peer_id: peer_id(&P, &device),
        device,
        s,
        ek_s,
        counter: 0,
        suites: 1,
        addr4: [198, 19, 0, k],
        port4: 5000,
        addr6,
        port6: 5000,
    }));
    let after = apply(&P, state, &change).expect("the hub is added");
    let (change_type, bytes) = change.encode();
    let body = Body {
        network_id: case.network,
        epoch: epoch + 1,
        prev,
        change_type,
        change: bytes,
        state_hash: after.hash(&P),
    };
    let entry = signed_entry(state, body, &[Token::A, Token::B], None, by);
    (entry.encode(), entry.body.entry_id(&P), after)
}

impl Case {
    /// The machine, started, with a session with its hub, at `top` 9,000 by a heartbeat
    /// it accepted since its start.
    fn new() -> Case {
        let kc = sim::setup::world(&["MACHINE M s1 saved 8940 8940"]);
        let me = kc.world.id_in(&kc.world.state, "alpha");
        let hub = kc.world.state.hubs[0].peer_id;
        let last = kc.world.chain.last().expect("a chain");
        let mut case = Case {
            host: Host::new(Role::Member, me, sim::setup::disk(&kc, kc.start)),
            hub,
            network: kc.world.chain[0].body.entry_id(&P),
            head: last.body.entry_id(&P),
            epoch: last.body.epoch,
            kc,
        };
        case.host.start();
        case.up();
        let first = beat(&case, K1, 9_000, case.epoch, case.head);
        case.heartbeat(&first);
        assert_eq!(case.top(), 9_000, "the machine starts at top 9,000");
        assert_eq!(
            case.accepted(),
            1,
            "by a heartbeat accepted since its start"
        );
        assert!(case.host.node.lease_holds(LEASE));
        case
    }

    fn up(&mut self) {
        assert!(self.host.ready.is_some(), "{:?}", self.host.alarms);
        self.host.session_up(self.hub, SESSION);
    }

    fn heartbeat(&mut self, bytes: &[u8]) {
        self.host.frame(self.hub, SESSION, HEARTBEAT, bytes);
    }

    fn entry(&mut self, bytes: &[u8]) {
        self.host.frame(self.hub, SESSION, ENTRY, bytes);
    }

    fn top(&self) -> u64 {
        self.host.node.time().0.expect("a top")
    }

    fn accepted(&self) -> u64 {
        self.host.node.counts().heartbeats_accepted
    }

    /// How many `GET_ENTRIES` the machine has sent its hub.
    fn asked(&self) -> usize {
        self.host
            .sent
            .iter()
            .filter(|(to, ctype, _)| *to == self.hub && *ctype == GET_ENTRIES)
            .count()
    }

    /// How many `HEAD`s the machine has sent its hub.
    fn heads(&self) -> usize {
        self.host
            .sent
            .iter()
            .filter(|(to, ctype, _)| *to == self.hub && *ctype == HEAD)
            .count()
    }

    /// The re-root R that keeps K1 active, with its two heartbeats B1 (`issued` 10,001)
    /// and B2 (10,061).
    fn r_b1_b2(&self) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
        let (r, id, _) = reroot(self, false);
        let b1 = beat(self, K1, 10_001, self.epoch + 1, id);
        let b2 = beat(self, K1, 10_061, self.epoch + 1, id);
        (r, b1, b2)
    }
}

/// CN179 (a): B1, then R. B1 is not accepted when it comes: `top` stays, it is kept, and
/// the machine asks for the entries. When R is applied B1 is accepted at once: `top`
/// 10,001, a heartbeat accepted since the re-root, the lease holds, and B1 is the
/// heartbeat the machine saves. No second heartbeat is needed.
/// The re-root makes the machine Synced by its own row, and no `HEAD` goes out for it
/// (§8.2, draft 122).
/// Mutations caught: "a heartbeat that comes before its entry is not kept", "the kept
/// heartbeat is not judged again after an entry", "the catch-up does not start from a
/// heartbeat that is not accepted", "a re-root that makes the machine Synced sends a
/// HEAD".
#[test]
fn cn179_a_the_heartbeat_then_its_re_root() {
    let mut case = Case::new();
    let (r, b1, _) = case.r_b1_b2();
    let asked = case.asked();
    case.heartbeat(&b1);
    assert_eq!(case.top(), 9_000, "B1 is not accepted when it comes");
    assert_eq!(case.accepted(), 1);
    assert_eq!(case.host.node.heartbeat_kept(), Some(10_001), "it is kept");
    assert_eq!(
        case.asked(),
        asked + 1,
        "the machine asks its hub for the entries from the heartbeat"
    );
    assert_eq!(
        case.host.node.behind_of(),
        Some(case.epoch + 1),
        "the heartbeat's epoch made the machine Behind"
    );
    let heads = case.heads();
    case.entry(&r);
    assert_eq!(case.top(), 10_001, "R is applied and B1 accepted at once");
    assert_eq!(case.accepted(), 2);
    assert_eq!(case.host.node.heartbeat_kept(), None, "the slot is empty");
    // Control §8.2 (draft 122): the re-root makes the machine Synced by its own row, and
    // no `HEAD` goes out for it.
    assert_eq!(case.host.node.behind_of(), None, "Synced by the re-root");
    assert_eq!(
        case.heads(),
        heads,
        "no HEAD when a re-root makes the machine Synced"
    );
    assert!(
        case.host.node.lease_holds(LEASE),
        "a heartbeat is accepted since the re-root: the lease holds"
    );
    // The heartbeat the machine holds, and hands to a session after a restart, is B1.
    case.host.land();
    case.host.crash();
    case.up();
    assert!(
        case.host
            .sent
            .iter()
            .any(|(to, ctype, body)| *to == case.hub && *ctype == HEARTBEAT && *body == b1),
        "B1 is the heartbeat the machine saved"
    );
}

/// CN179 (b): one slot. B2 takes it from B1 (a higher `issued`); B1 again is dropped;
/// when R is applied B2 is accepted and B1 never is.
/// Mutation caught: "a heartbeat with a lower issued takes the slot".
#[test]
fn cn179_b_one_slot_and_the_higher_issued_holds_it() {
    let mut case = Case::new();
    let (r, b1, b2) = case.r_b1_b2();
    case.heartbeat(&b1);
    case.host.tick(1);
    case.heartbeat(&b2);
    assert_eq!(case.host.node.heartbeat_kept(), Some(10_061), "B2 takes it");
    case.host.tick(1);
    case.heartbeat(&b1);
    assert_eq!(
        case.host.node.heartbeat_kept(),
        Some(10_061),
        "B1 again is dropped"
    );
    case.host.tick(1);
    case.entry(&r);
    assert_eq!(case.top(), 10_061, "B2 is accepted");
    assert_eq!(case.accepted(), 2, "and B1 never is");
    assert_eq!(case.host.node.heartbeat_kept(), None);
}

/// CN179 (c): 150 seconds. With R at 150 s B1 is still judged and accepted; with R at
/// 151 s the slot is empty: `top` is R's `time` and no heartbeat is accepted since the
/// re-root.
/// Mutations caught: "a kept heartbeat is kept for ever", "a kept heartbeat is gone at
/// 150 seconds".
#[test]
fn cn179_c_it_is_kept_for_150_seconds() {
    let mut case = Case::new();
    let (r, b1, _) = case.r_b1_b2();
    case.heartbeat(&b1);
    case.host.tick(150);
    assert_eq!(case.host.node.heartbeat_kept(), Some(10_001));
    case.entry(&r);
    assert_eq!(case.top(), 10_001, "R at 150 s: B1 is accepted");
    assert_eq!(case.accepted(), 2);

    let mut case = Case::new();
    let (r, b1, _) = case.r_b1_b2();
    case.heartbeat(&b1);
    case.host.tick(151);
    assert_eq!(case.host.node.heartbeat_kept(), None, "gone at 151 s");
    case.entry(&r);
    assert_eq!(case.top(), 10_000, "R at 151 s: top is R's time");
    assert_eq!(case.accepted(), 1, "and no heartbeat is accepted");
    assert!(
        !case.host.node.lease_holds(LEASE),
        "no heartbeat since the re-root: no lease until the signer's next"
    );
}

/// CN179 (d): a restart empties the slot (a kept heartbeat is never saved).
#[test]
fn cn179_d_a_restart_empties_the_slot() {
    let mut case = Case::new();
    let (r, b1, _) = case.r_b1_b2();
    case.heartbeat(&b1);
    assert_eq!(case.host.node.heartbeat_kept(), Some(10_001));
    case.host.tick(1);
    case.host.land();
    case.host.crash();
    case.up();
    assert_eq!(case.host.node.heartbeat_kept(), None);
    case.host.tick(1);
    case.entry(&r);
    assert_eq!(case.top(), 10_000, "after R, top is its time");
    assert_eq!(case.accepted(), 0, "no heartbeat accepted since the start");
    assert!(!case.host.node.lease_holds(LEASE));
}

/// CN179 (e): in R's place comes R', which makes K2 active. Judged again, B1 (signed by
/// K1) fails step 2 and is dropped; an ordinary entry on R' brings nothing back.
/// Mutation caught: "a kept heartbeat refused for another reason stays".
#[test]
fn cn179_e_refused_for_another_reason_it_is_dropped() {
    let mut case = Case::new();
    let (_, b1, _) = case.r_b1_b2();
    let (r_prime, id, state) = reroot(&case, true);
    case.heartbeat(&b1);
    assert_eq!(case.host.node.heartbeat_kept(), Some(10_001));
    case.entry(&r_prime);
    assert_eq!(case.top(), 10_000, "R' is applied");
    assert_eq!(
        case.host.node.heartbeat_kept(),
        None,
        "B1 is judged again, fails step 2 and is dropped"
    );
    case.host.tick(1);
    let (e7, _, _) = add_hub(&case, &state, (id, case.epoch + 1), 2, CoSigner::Standby);
    let applied = case.host.node.counts().entries_applied;
    case.entry(&e7);
    assert_eq!(
        case.host.node.counts().entries_applied,
        applied + 1,
        "the ordinary entry on R' is applied"
    );
    assert_eq!(case.top(), 10_000);
    assert_eq!(
        case.accepted(),
        1,
        "no heartbeat accepted since the re-root"
    );
}

/// CN179 (f): no re-root. B3 names E7; after E6 is applied step 3 still refuses it and
/// it stays; after E7 it is accepted.
/// The ordinary entries bring the head to the epoch shown: Synced, and one `HEAD` to
/// every session (§8.2's Behind row).
/// Mutations caught: "a kept heartbeat whose head is still not held is dropped", "no
/// HEAD when ordinary entries bring the head to the epoch shown".
#[test]
fn cn179_f_it_stays_while_its_head_is_still_not_held() {
    let mut case = Case::new();
    let state = case.kc.world.state.clone();
    let (e6, id6, after6) = add_hub(&case, &state, (case.head, case.epoch), 2, CoSigner::Active);
    let (e7, id7, _) = add_hub(&case, &after6, (id6, case.epoch + 1), 3, CoSigner::Active);
    let b3 = beat(&case, K1, 9_060, case.epoch + 2, id7);
    case.heartbeat(&b3);
    assert_eq!(case.host.node.heartbeat_kept(), Some(9_060), "B3 is kept");
    let heads = case.heads();
    case.entry(&e6);
    assert_eq!(case.host.node.counts().entries_applied, 1, "E6 is applied");
    assert_eq!(
        (case.host.node.behind_of(), case.heads()),
        (Some(case.epoch + 2), heads),
        "still Behind after E6, and no HEAD"
    );
    assert_eq!(
        (case.top(), case.host.node.heartbeat_kept()),
        (9_000, Some(9_060)),
        "E7 is not held yet: B3 stays"
    );
    case.entry(&e7);
    assert_eq!(case.host.node.counts().entries_applied, 2, "E7 is applied");
    assert_eq!(case.top(), 9_060, "B3 is accepted");
    assert_eq!(case.accepted(), 2);
    assert_eq!(case.host.node.heartbeat_kept(), None);
    // Control §8.2's Behind row: ordinary entries brought the head to the epoch shown.
    assert_eq!(
        (case.host.node.behind_of(), case.heads()),
        (None, heads + 1),
        "Synced by ordinary entries: one HEAD to every session"
    );
}

/// CN179 (g): what is not kept. B1 with a bit of its signature changed fails step 2; B1
/// with `issued` 9,000 is not newer; a heartbeat that names a head the machine does not
/// hold at an epoch not above its own shows no higher epoch. The first two still show
/// epoch 6, so the machine asks for the entries; after R, `top` is 10,000 and no
/// heartbeat is accepted. And one whose `issued` is below `top`, dropped before its
/// signature is looked at, shows its epoch all the same.
/// Mutations caught: "a heartbeat is kept whatever epoch it shows", "a heartbeat
/// dropped for its issued shows no epoch".
#[test]
fn cn179_g_what_is_not_kept() {
    let case = Case::new();
    let (r, b1, _) = case.r_b1_b2();
    let (_, id, _) = reroot(&case, false);
    let mut forged = b1.clone();
    *forged.last_mut().expect("a signature") ^= 1;
    let old = beat(&case, K1, 9_000, case.epoch + 1, id);
    for (what, bytes) in [("a changed signature", forged), ("issued 9,000", old)] {
        let mut case = Case::new();
        let asked = case.asked();
        case.heartbeat(&bytes);
        assert_eq!(case.host.node.heartbeat_kept(), None, "{what}: not kept");
        assert_eq!(
            case.asked(),
            asked + 1,
            "{what}: it shows epoch 6, and the machine asks for the entries"
        );
        case.entry(&r);
        assert_eq!(case.top(), 10_000, "{what}: after R, top is its time");
        assert_eq!(case.accepted(), 1, "{what}: no heartbeat is accepted");
    }
    // A head not held at an epoch not above the machine's own: §4.1's walk, not this.
    let mut case = Case::new();
    let other = beat(&case, K1, 9_060, case.epoch, [0xEE; 32]);
    case.heartbeat(&other);
    assert_eq!(case.host.node.heartbeat_kept(), None, "no higher epoch");
    assert_eq!(case.top(), 9_000);
    // Below `top`: dropped before its signature, and it shows its epoch all the same.
    let mut case = Case::new();
    let below = beat(&case, K1, 8_999, case.epoch + 1, id);
    let asked = case.asked();
    case.heartbeat(&below);
    assert_eq!(case.host.node.heartbeat_kept(), None, "below top: not kept");
    assert_eq!(case.asked(), asked + 1, "below top: it shows epoch 6");
}

/// CN181 (control draft 124, §8.2): a re-root below the epoch a machine was shown leaves
/// it Behind. The hub's `HEAD` shows the row's epoch 8 (three above the machine's head)
/// and a head the machine lacks; the hub then gives the re-root R, one epoch above the
/// head. R is applied and passed on to the machine's other session; the machine is still
/// Behind, sends no `HEAD`, and goes on asking: its next `GET_ENTRIES` is from the epoch
/// above R. The ordinary entries E7 and E8 are applied and not passed on; at E8 the head
/// is at the epoch shown: Synced, and one `HEAD` to every session.
/// Mutation caught: "a re-root below the epoch shown marks the machine Synced".
#[test]
fn cn181_a_re_root_below_the_epoch_shown_leaves_the_machine_behind() {
    let mut case = Case::new();
    let bravo = case.kc.world.id_in(&case.kc.world.state, "bravo");
    case.host.session_up(bravo, 2);
    let (r, id, state) = reroot(&case, false);
    let (e7, id7, after7) = add_hub(&case, &state, (id, case.epoch + 1), 2, CoSigner::Active);
    let (e8, _, _) = add_hub(&case, &after7, (id7, case.epoch + 2), 3, CoSigner::Active);
    let shown = case.epoch + 3;
    let (_, head) = Frame::Head {
        epoch: shown,
        head: [0xAB; 32],
        reroot: case.network,
        est: 0,
        top: 0,
        frozen: false,
    }
    .encode();
    // What the machine has sent bravo: the entries passed on, and the HEADs.
    let to_bravo = |host: &Host, ctype: u8| -> Vec<Vec<u8>> {
        host.sent
            .iter()
            .filter(|(to, c, _)| *to == bravo && *c == ctype)
            .map(|(_, _, body)| body.clone())
            .collect()
    };
    let asked = case.asked();
    case.host.frame(case.hub, SESSION, HEAD, &head);
    assert_eq!(
        case.host.node.behind_of(),
        Some(shown),
        "Behind at the HEAD"
    );
    assert_eq!(
        case.asked(),
        asked + 1,
        "and it asks its hub for the entries"
    );
    case.host.sent.clear();
    case.entry(&r);
    assert_eq!(case.host.node.counts().entries_applied, 1, "R is applied");
    assert_eq!(case.top(), 10_000, "and sets time");
    assert_eq!(
        to_bravo(&case.host, ENTRY),
        [r],
        "the re-root is passed on to the other session"
    );
    assert_eq!(
        case.host.node.behind_of(),
        Some(shown),
        "its head is below the epoch it was shown: still Behind"
    );
    assert_eq!(
        (case.heads(), to_bravo(&case.host, HEAD).len()),
        (0, 0),
        "and no HEAD"
    );
    // It goes on asking: at its next second, from the epoch above the re-root.
    case.host.sent.clear();
    case.host.tick(1);
    let asks: Vec<u64> = case
        .host
        .sent
        .iter()
        .filter(|(to, ctype, _)| *to == case.hub && *ctype == GET_ENTRIES)
        .map(|(_, _, body)| match Frame::decode(GET_ENTRIES, body) {
            Ok(Frame::GetEntries { from_epoch, .. }) => from_epoch,
            other => panic!("not a GET_ENTRIES: {other:?}"),
        })
        .collect();
    assert_eq!(
        asks,
        [case.epoch + 2],
        "its next GET_ENTRIES is from the epoch above the re-root"
    );
    // E7 and E8, in answer: applied while Behind, and not passed on.
    case.host.sent.clear();
    case.entry(&e7);
    assert_eq!(case.host.node.counts().entries_applied, 2, "E7 is applied");
    assert_eq!(case.host.node.behind_of(), Some(shown), "still Behind");
    case.entry(&e8);
    assert_eq!(case.host.node.counts().entries_applied, 3, "E8 is applied");
    assert_eq!(
        to_bravo(&case.host, ENTRY).len(),
        0,
        "entries applied while Behind are not passed on"
    );
    assert_eq!(
        case.host.node.behind_of(),
        None,
        "its head is at the epoch it was shown: Synced"
    );
    assert_eq!(
        (case.heads(), to_bravo(&case.host, HEAD).len()),
        (1, 1),
        "one HEAD to every session"
    );
}

// ---- CN185 (control draft 126, §6.2): the second slot, for the first heartbeat of the
// ---- key that a re-root still to come makes active. R' is the re-root that makes K2
// ---- active (generation 2, `time` 10,000); B' is K2's heartbeat for it (`issued`
// ---- 10,001). The slot is unverified, takes only from a hub of the list, is judged
// ---- once at a re-root and is empty after it; the two slots do not touch. ----

/// R' and B', and R''s id and state.
fn r_prime(case: &Case) -> (Vec<u8>, Vec<u8>, [u8; 32], State) {
    let (r, id, state) = reroot(case, true);
    let b = beat(case, K2, 10_001, case.epoch + 1, id);
    (r, b, id, state)
}

/// CN185 (a): the hub hands B' before R'. B' is not accepted, and is kept in the second
/// slot, the first untouched; the machine asks for the entries. When R' is applied B' is
/// accepted: `top` 10,001, and no second heartbeat is needed.
/// Mutation caught: "a heartbeat of the next generation is not kept".
#[test]
fn cn185_a_the_new_signers_heartbeat_then_its_re_root() {
    let mut case = Case::new();
    let (r, b, _, _) = r_prime(&case);
    let asked = case.asked();
    case.heartbeat(&b);
    assert_eq!((case.top(), case.accepted()), (9_000, 1), "not accepted");
    assert_eq!(
        (
            case.host.node.heartbeat_kept(),
            case.host.node.heartbeat_kept_unverified()
        ),
        (None, Some(10_001)),
        "kept in the second slot; the first is empty"
    );
    assert_eq!(
        case.asked(),
        asked + 1,
        "it shows epoch 6: the machine asks"
    );
    case.entry(&r);
    assert_eq!((case.top(), case.accepted()), (10_001, 2), "accepted at R'");
    assert_eq!(case.host.node.heartbeat_kept_unverified(), None);
    assert!(case.host.node.lease_holds(LEASE));
}

/// CN185 (b): a member that is no hub hands B': not kept. After R', `top` is its time and
/// no heartbeat is accepted.
/// Mutation caught: "the second slot is taken from a session that is no hub's".
#[test]
fn cn185_b_only_a_hub_of_the_list_fills_the_second_slot() {
    let mut case = Case::new();
    let (r, b, _, _) = r_prime(&case);
    let bravo = case.kc.world.id_in(&case.kc.world.state, "bravo");
    case.host.session_up(bravo, 2);
    case.host.frame(bravo, 2, HEARTBEAT, &b);
    assert_eq!(case.host.node.heartbeat_kept_unverified(), None, "not kept");
    case.entry(&r);
    assert_eq!((case.top(), case.accepted()), (10_000, 1));
    assert!(!case.host.node.lease_holds(LEASE));
}

/// CN185 (c): the two slots do not touch. V, signed by K1, names the ordinary entry E6
/// and is kept in the first slot; B' is then kept in the second and the first still holds
/// V. E6 is applied and V accepted; B' is still kept, and was not judged: no ordinary
/// entry changes the signer key.
/// Mutations caught: "a heartbeat for the second slot empties the first", "the second
/// slot is judged at an ordinary entry".
#[test]
fn cn185_c_the_two_slots_do_not_touch() {
    let mut case = Case::new();
    let (_, b, _, _) = r_prime(&case);
    let state = case.kc.world.state.clone();
    let (e6, id6, _) = add_hub(&case, &state, (case.head, case.epoch), 2, CoSigner::Active);
    let v = beat(&case, K1, 9_060, case.epoch + 1, id6);
    case.heartbeat(&v);
    case.heartbeat(&b);
    assert_eq!(
        (
            case.host.node.heartbeat_kept(),
            case.host.node.heartbeat_kept_unverified()
        ),
        (Some(9_060), Some(10_001)),
        "V in the first slot, B' in the second"
    );
    case.entry(&e6);
    assert_eq!(
        (case.top(), case.accepted()),
        (9_060, 2),
        "V is accepted at E6"
    );
    assert_eq!(
        (
            case.host.node.heartbeat_kept(),
            case.host.node.heartbeat_kept_unverified()
        ),
        (None, Some(10_001)),
        "B' is still kept, and was not judged"
    );
}

/// CN185 (d): F is B' with one bit of its signature changed. It is kept (nothing in it
/// is verified); at R' it is judged, step 2 refuses it, and the slot is empty: an
/// ordinary entry after it finds nothing.
/// Mutation caught: "the second slot's heartbeat is kept after its judging".
#[test]
fn cn185_d_judged_once_and_the_slot_is_empty_whatever_the_result() {
    let mut case = Case::new();
    let (r, b, id, state) = r_prime(&case);
    let mut forged = b.clone();
    *forged.last_mut().expect("a signature") ^= 1;
    case.heartbeat(&forged);
    assert_eq!(case.host.node.heartbeat_kept_unverified(), Some(10_001));
    case.entry(&r);
    assert_eq!(
        (case.top(), case.accepted()),
        (10_000, 1),
        "refused at step 2"
    );
    assert_eq!(
        case.host.node.heartbeat_kept_unverified(),
        None,
        "the slot is empty after its judging"
    );
    case.host.tick(1);
    let (e7, _, _) = add_hub(&case, &state, (id, case.epoch + 1), 2, CoSigner::Standby);
    case.entry(&e7);
    assert_eq!(
        case.host.node.counts().entries_applied,
        2,
        "the entry on R'"
    );
    assert_eq!((case.top(), case.accepted()), (10_000, 1));
}

/// CN185 (e): the newest to arrive holds the slot. B' then F: F is judged at R' and
/// refused, and no heartbeat is accepted. F then B': B' is accepted.
/// Mutation caught: "the first to arrive holds the second slot".
#[test]
fn cn185_e_the_newest_to_arrive_holds_the_second_slot() {
    let forged = |b: &[u8]| {
        let mut f = b.to_vec();
        *f.last_mut().expect("a signature") ^= 1;
        f
    };
    let mut case = Case::new();
    let (r, b, _, _) = r_prime(&case);
    case.heartbeat(&b);
    case.heartbeat(&forged(&b));
    case.entry(&r);
    assert_eq!(
        (case.top(), case.accepted()),
        (10_000, 1),
        "the forged one came last and held the slot"
    );
    let mut case = Case::new();
    let (r, b, _, _) = r_prime(&case);
    case.heartbeat(&forged(&b));
    case.heartbeat(&b);
    case.entry(&r);
    assert_eq!(
        (case.top(), case.accepted()),
        (10_001, 2),
        "the true one came last and held the slot"
    );
}

/// CN185 (f): 150 seconds, and a restart. R' at 151 s finds the slot empty; so does R'
/// after a restart.
/// Mutation caught: "the second slot's heartbeat is kept for ever".
#[test]
fn cn185_f_150_seconds_and_a_restart_empty_the_second_slot() {
    let mut case = Case::new();
    let (r, b, _, _) = r_prime(&case);
    case.heartbeat(&b);
    case.host.tick(150);
    assert_eq!(case.host.node.heartbeat_kept_unverified(), Some(10_001));
    case.host.tick(1);
    assert_eq!(case.host.node.heartbeat_kept_unverified(), None, "at 151 s");
    case.entry(&r);
    assert_eq!((case.top(), case.accepted()), (10_000, 1));

    let mut case = Case::new();
    let (r, b, _, _) = r_prime(&case);
    case.heartbeat(&b);
    case.host.tick(1);
    case.host.land();
    case.host.crash();
    case.up();
    assert_eq!(
        case.host.node.heartbeat_kept_unverified(),
        None,
        "a restart"
    );
    case.host.tick(1);
    case.entry(&r);
    assert_eq!((case.top(), case.accepted()), (10_000, 0));
}

/// CN185 (g): a heartbeat whose generation is two above the active one is not kept.
/// Mutation caught: "any higher generation fills the second slot".
#[test]
fn cn185_g_a_generation_two_above_is_not_kept() {
    let mut case = Case::new();
    let (r, _, id, _) = r_prime(&case);
    let far = beat(&case, (0x25, 3), 10_001, case.epoch + 1, id);
    case.heartbeat(&far);
    assert_eq!(case.host.node.heartbeat_kept_unverified(), None, "not kept");
    case.entry(&r);
    assert_eq!((case.top(), case.accepted()), (10_000, 1));
}
