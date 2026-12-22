//! The reference's record of job 78's group A (`vectors/control/ref/node/
//! audit78-group-a.json`): the rows this crate decides (`Machine::give` and its
//! neighbours).
//!
//! **How strong each tie to the record is.**
//! - **The world is the record's own.** Every test starts its machine from the three
//!   signed entries the record gives (`e0`, `e1`, `add-hub2`) and requires the head to be
//!   the record's `p0` and the state's hash the record's `state_hash`.
//! - **On the record's BYTES:** C1.1's two signed entries (tokC's approval in low-s and
//!   in high-s form), C1.2's three signed entries and three heartbeats. Each is given to
//!   a machine as it stands and the verdict compared.
//! - **By outcome only:** C2.17, C2.24, CN117 and CN118, CN114, CN36 and C3's re-root.
//!   The record describes each input in words and gives the outcome as words, booleans
//!   and a log. Each scenario is BUILT here on the record's `p0` with the harness's TEST
//!   keys (the same seeds as the record's world), and what a real `Machine` does is
//!   compared with the record's fields. Where the words leave a choice, the choice is
//!   written at the test. Such a row shows the rule is the record's; it does not show
//!   the two implementations agree on one particular entry's bytes.

mod judge;

use judge::json::{self, Json};
use judge::{CoSigner, P, Token, World, hybrid, hybrid_sign, signed_entry, static_keys};
use k5control::entry::{Approval, Body, CarriedVeto, Change, SignedEntry};
use k5control::objects::Notice;
use k5control::state::State;
use k5roster::log::Outcome;
use k5roster::reroot::{Did, Machine};

/// The record.
fn record() -> Json {
    json::vector("node/audit78-group-a")
}

/// The record's row with this id.
fn row(id: &str) -> Json {
    record()
        .get("rows")
        .list()
        .iter()
        .find(|r| r.get("id").text() == id)
        .unwrap_or_else(|| panic!("no row {id}"))
        .clone()
}

fn lines(value: &Json) -> Vec<String> {
    value.list().iter().map(|l| l.text().to_string()).collect()
}

fn name_bytes(name: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[..name.len()].copy_from_slice(name.as_bytes());
    out
}

/// The record's world: its chain to `p0`.
struct Ks {
    chain: Vec<SignedEntry>,
    network: [u8; 32],
    p0: [u8; 32],
    p0_epoch: u64,
    /// The record's names for the hubs, and their `peer_id`s.
    hubs: Vec<(String, [u8; 16])>,
}

impl Ks {
    fn hub(&self, name: &str) -> (String, [u8; 16]) {
        self.hubs
            .iter()
            .find(|(n, _)| n == name)
            .unwrap_or_else(|| panic!("no hub {name}"))
            .clone()
    }
}

/// The record's world at `p0`, and its state.
fn at_p0() -> (Ks, State) {
    let file = record();
    let world = file.get("world");
    let chain: Vec<SignedEntry> = ["e0", "e1", "add-hub2"]
        .iter()
        .map(|name| {
            let bytes = world.get("chain").get(name).get("signed_entry").bytes();
            SignedEntry::decode(&bytes).unwrap_or_else(|e| panic!("{name}: {e:?}"))
        })
        .collect();
    let p0 = world.get("chain").get("add-hub2");
    let Json::Object(hubs) = world.get("p0").get("hubs") else {
        panic!("hubs");
    };
    let ks = Ks {
        network: world.get("network_id").array(),
        p0: p0.get("entry_id").array(),
        p0_epoch: p0.get("epoch").number(),
        hubs: hubs.iter().map(|(n, id)| (n.clone(), id.array())).collect(),
        chain,
    };
    let machine = Machine::start(&P, ks.chain.clone(), None).expect("the record's chain");
    let state = machine.log().state().clone();
    assert_eq!(machine.log().head(), ks.p0, "the record's p0");
    assert_eq!(machine.log().head_epoch(), ks.p0_epoch);
    assert_eq!(
        state.hash(&P),
        world.get("p0").get("state_hash").array::<32>(),
        "p0's state"
    );
    let ids: Vec<[u8; 16]> = state.hubs.iter().map(|h| h.peer_id).collect();
    assert!(ks.hubs.iter().all(|(_, id)| ids.contains(id)) && ids.len() == ks.hubs.len());
    (ks, state)
}

fn machine(ks: &Ks) -> Machine {
    Machine::start(&P, ks.chain.clone(), None).expect("the record's chain")
}

/// A body on `prev` at `epoch` carrying `change`, whose state is `parent` changed by it.
fn body(ks: &Ks, parent: &State, prev: [u8; 32], epoch: u64, change: &Change) -> Body {
    let (change_type, bytes) = change.encode();
    Body {
        network_id: ks.network,
        epoch,
        prev,
        change_type,
        change: bytes,
        state_hash: judge::state_after(parent, change).hash(&P),
    }
}

/// An ordinary entry on `p0`.
fn on_p0(ks: &Ks, state: &State, change: &Change, tokens: &[Token]) -> SignedEntry {
    let b = body(ks, state, ks.p0, ks.p0_epoch + 1, change);
    signed_entry(state, b, tokens, None, CoSigner::Active)
}

/// A lease change: the state's leases with the first one set.
fn leases(state: &State, first: u32) -> Change {
    let mut l = state.leases;
    l[0] = first;
    Change::SetLeases(l)
}

/// A re-root on `prev` whose state is `state`, approved by tokA and tokB by key record
/// and co-signed by the active signer key.
fn reroot(
    ks: &Ks,
    prev: [u8; 32],
    epoch: u64,
    state: &State,
    vetoes: Vec<CarriedVeto>,
) -> SignedEntry {
    let change = Change::Reroot {
        lower: false,
        time: 1000,
        base_epoch: 0,
        vetoes,
        state: Box::new(state.clone()),
    };
    let (change_type, bytes) = change.encode();
    let body = Body {
        network_id: ks.network,
        epoch,
        prev,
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
        &hybrid(0x24),
        b"k5r cosign",
        &entry.cosign_object(),
    ));
    entry
}

fn accepted(did: &[Did], id: [u8; 32]) -> bool {
    did.contains(&Did::Log(Outcome::Accept(id)))
}

fn member_id(state: &State, name: &str) -> [u8; 16] {
    state
        .members
        .iter()
        .find(|m| m.name == name_bytes(name))
        .unwrap_or_else(|| panic!("no member {name}"))
        .peer_id
}

#[test]
fn c2_17_counts_are_taken_from_the_state_at_the_parent() {
    let r = row("C2.17");
    let (ks, state) = at_p0();
    assert_eq!(
        (state.policy.remove_need, state.policy.routine_need),
        (1, 2),
        "p0's policy"
    );
    let h2 = ks.hub("h2").1;
    // The removal of the hub h2: by tokA alone, and by tokA and tokB.
    let change = Change::Remove(h2);
    let one = on_p0(&ks, &state, &change, &[Token::A]);
    let mut m = machine(&ks);
    let did = m.give(&P, &one.encode());
    assert!(r.get("one_token_removal").text().starts_with("refused"));
    assert!(
        matches!(
            did.as_slice(),
            [Did::Log(Outcome::Reject(_, k5roster::log::Why::Approvals))]
        ),
        "the one-token removal of a hub: {did:?}"
    );
    assert_eq!(m.log().head(), ks.p0);
    let two = on_p0(&ks, &state, &change, &[Token::A, Token::B]);
    let did = m.give(&P, &two.encode());
    assert_eq!(r.get("two_token_removal").text(), "accepted");
    assert!(accepted(&did, two.body.entry_id(&P)), "{did:?}");
    assert_eq!(r.get("tokens_needed_for_h2").number(), 2);
    // R1, a two-token re-root on p0 whose state sets routine_need from 2 to 1; after it
    // a lease change approved by tokA alone: R is R1's state's, its parent.
    let mut m = machine(&ks);
    let mut after = state.clone();
    after.policy.routine_need = 1;
    let r1 = reroot(&ks, ks.p0, ks.p0_epoch + 1, &after, Vec::new());
    let r1_id = r1.body.entry_id(&P);
    let did = m.give(&P, &r1.encode());
    assert_eq!(did, [Did::Apply(r1_id)], "R1 is applied");
    let change = leases(&after, 7_200);
    let b = body(&ks, &after, r1_id, ks.p0_epoch + 2, &change);
    let lease = signed_entry(&after, b, &[Token::A], None, CoSigner::Active);
    let did = m.give(&P, &lease.encode());
    assert!(
        accepted(&did, lease.body.entry_id(&P)),
        "the one-token lease change after R1: {did:?}"
    );
    let log = lines(r.get("machine_log"));
    assert_eq!(
        log,
        [
            "> APPLY charlie R1",
            "> ACCEPT charlie one-token lease change"
        ]
    );
}

#[test]
fn c2_24_a_bindings_counter_is_the_records_plus_one() {
    let r = row("C2.24");
    let (ks, state) = at_p0();
    let bravo = member_id(&state, "bravo");
    let current = state
        .members
        .iter()
        .find(|m| m.peer_id == bravo)
        .expect("bravo")
        .counter;
    assert_eq!(current, 0, "bravo's counter at p0");
    let device = World::new().device("bravo");
    let (s, ek_s) = static_keys(0x92, 0xA2);
    let ours = [
        ("counter + 1", 1u64),
        ("the current counter", 0),
        ("counter + 2", 2),
    ];
    let Json::Object(theirs) = r.get("bindings") else {
        panic!("bindings");
    };
    assert_eq!(theirs.len(), 3);
    for ((name, counter), (their_name, verdict)) in ours.iter().zip(theirs) {
        assert_eq!(name, their_name);
        let change = Change::Binding {
            peer_id: bravo,
            counter: *counter,
            s,
            ek_s: ek_s.clone(),
            suites: 1,
        };
        let b = body(&ks, &state, ks.p0, ks.p0_epoch + 1, &change);
        let entry = signed_entry(&state, b, &[], Some(&device), CoSigner::Active);
        let mut m = machine(&ks);
        let did = m.give(&P, &entry.encode());
        let ok = accepted(&did, entry.body.entry_id(&P));
        assert_eq!(ok, verdict.text() == "accepted", "{name}: {did:?}");
        if !ok {
            assert!(verdict.text().starts_with("refused"), "{name}");
            assert_eq!(m.log().head(), ks.p0, "{name}: the head does not move");
        }
    }
}

#[test]
fn cn117_and_cn118_an_entry_that_fails_only_the_epoch_rule_is_kept_and_freezes() {
    let r = row("CN117-CN118");
    let (ks, state) = at_p0();
    let bravo = member_id(&state, "bravo");
    let charlie = member_id(&state, "charlie");
    // P, a lease change at p0; E, its true next entry (another lease change); X, a
    // removal of bravo on P with epoch P + 2.
    let p = on_p0(&ks, &state, &leases(&state, 7_200), &[Token::A, Token::B]);
    let p_id = p.body.entry_id(&P);
    let at_p = judge::state_after(&state, &leases(&state, 7_200));
    let next = |change: &Change, epoch: u64, tokens: &[Token]| {
        let b = body(&ks, &at_p, p_id, epoch, change);
        signed_entry(&at_p, b, tokens, None, CoSigner::Active)
    };
    let e = next(
        &leases(&at_p, 7_300),
        ks.p0_epoch + 2,
        &[Token::A, Token::B],
    );
    let x = next(&Change::Remove(bravo), ks.p0_epoch + 3, &[Token::A]);
    let e_id = e.body.entry_id(&P);
    let Json::Object(orders) = r.get("orders") else {
        panic!("orders");
    };
    assert_eq!(orders.len(), 3);
    for (order, theirs) in orders {
        let mut m = machine(&ks);
        for name in order.split(", ") {
            let entry = match name {
                "P" => &p,
                "E" => &e,
                "X" => &x,
                other => panic!("{other}"),
            };
            m.give(&P, &entry.encode());
        }
        let yes = |key: &str| matches!(theirs.get(key), Json::Bool(true));
        assert_eq!(
            m.log().head() == e_id,
            yes("head is E"),
            "{order}: the head"
        );
        assert_eq!(m.log().frozen().is_some(), yes("frozen"), "{order}: frozen");
        assert_eq!(m.log().frozen(), Some(p_id), "{order}: frozen at P");
        assert_eq!(
            m.admitted().contains(&bravo),
            yes("bravo admitted"),
            "{order}: bravo"
        );
    }
    // E1 and E2 on P, each passing every step: a lease change, and a removal of charlie.
    let e1 = next(
        &leases(&at_p, 7_400),
        ks.p0_epoch + 2,
        &[Token::A, Token::B],
    );
    let e2 = next(&Change::Remove(charlie), ks.p0_epoch + 2, &[Token::A]);
    let two = r.get("two_before_P");
    let mut m = machine(&ks);
    for entry in [&e1, &e2, &p] {
        m.give(&P, &entry.encode());
    }
    assert_eq!(two.get("head").text(), "P");
    assert_eq!(m.log().head(), p_id, "given before P: the head stays at P");
    assert_eq!(m.log().frozen(), Some(p_id));
    assert!(matches!(two.get("frozen"), Json::Bool(true)));
    assert!(matches!(two.get("charlie admitted"), Json::Bool(false)));
    assert!(!m.admitted().contains(&charlie), "charlie is out");
    let one = r.get("one_after_the_other");
    let mut m = machine(&ks);
    for entry in [&p, &e1, &e2] {
        m.give(&P, &entry.encode());
    }
    assert_eq!(one.get("head").text(), "E1");
    assert_eq!(
        m.log().head(),
        e1.body.entry_id(&P),
        "one after the other: the head is E1"
    );
    assert_eq!(m.log().frozen(), Some(p_id));
    assert!(matches!(one.get("charlie admitted"), Json::Bool(false)));
    assert!(!m.admitted().contains(&charlie), "charlie is out");
}

#[test]
fn cn114_a_malformed_veto_list_refuses_the_re_root_and_a_well_formed_one_applies() {
    let r = row("CN114");
    let (ks, state) = at_p0();
    let (a, b, c, d) = (
        Token::A.record(),
        Token::B.record(),
        Token::C.record(),
        Token::D.record(),
    );
    // A recovery key record (§1: kind 3), for the variant that needs a state listing one.
    let mut recovery = [0u8; 34];
    recovery[0] = 3;
    recovery[1..33].copy_from_slice(&hybrid(0x61).public().ed);
    let mut with_recovery = state.clone();
    with_recovery.admin.push(recovery);
    with_recovery.admin.sort();
    let pair = |vetoed: [u8; 34], by: [u8; 34]| CarriedVeto { vetoed, by };
    let sorted = |mut v: Vec<CarriedVeto>| {
        v.sort_by_key(|x| x.vetoed);
        v
    };
    // Seven pairs: seven different vetoed records, ascending (six is the most).
    let seven: Vec<CarriedVeto> = sorted(
        (0u8..7)
            .map(|i| {
                let mut k = c;
                k[33] = k[33].wrapping_add(i);
                pair(k, a)
            })
            .collect(),
    );
    let mut out_of_order = sorted(vec![pair(c, a), pair(b, a)]);
    out_of_order.reverse();
    let variants: Vec<(&str, State, Vec<CarriedVeto>)> = vec![
        ("7 pairs", state.clone(), seven),
        (
            "two pairs for one vetoed",
            state.clone(),
            vec![pair(c, a), pair(c, b)],
        ),
        ("pairs out of order", state.clone(), out_of_order),
        (
            "by the recovery key",
            with_recovery,
            vec![pair(c, recovery)],
        ),
        ("by equal to vetoed", state.clone(), vec![pair(c, c)]),
        (
            "a key not in the re-root's own admin list",
            state.clone(),
            vec![pair(d, a)],
        ),
    ];
    let Json::Object(theirs) = r.get("variants") else {
        panic!("variants");
    };
    assert_eq!(
        theirs.iter().map(|(k, _)| k.as_str()).collect::<Vec<_>>(),
        variants.iter().map(|(k, ..)| *k).collect::<Vec<_>>()
    );
    for ((name, new_state, vetoes), (_, verdict)) in variants.into_iter().zip(theirs) {
        let entry = reroot(&ks, ks.p0, ks.p0_epoch + 1, &new_state, vetoes);
        let mut m = machine(&ks);
        let did = m.give(&P, &entry.encode());
        assert!(matches!(
            verdict.get("head and state unchanged"),
            Json::Bool(true)
        ));
        // Refused as malformed, and the re-root conflict alarm for it (§4.3, control
        // draft 94: a re-root refused for its state or its veto list raises it): the
        // record's two log lines.
        let id = entry.body.entry_id(&P);
        assert_eq!(
            lines(verdict.get("log")),
            [
                format!("> REFUSE charlie {name}"),
                format!("> ALARM charlie conflict {name}")
            ]
        );
        assert!(
            matches!(
                did.as_slice(),
                [Did::Refuse(Some(a), k5roster::reroot::Refusal::Malformed(_)), Did::Conflict(b)]
                    if *a == id && *b == id
            ),
            "{name}: {did:?}"
        );
        assert_eq!(
            (m.log().head(), m.log().state()),
            (ks.p0, &state),
            "{name}: nothing moves"
        );
    }
    // One well-formed pair: tokA vetoed by tokB.
    assert_eq!(r.get("well_formed_pair").text(), "applied");
    let entry = reroot(&ks, ks.p0, ks.p0_epoch + 1, &state, vec![pair(a, b)]);
    let mut m = machine(&ks);
    let did = m.give(&P, &entry.encode());
    assert_eq!(
        did,
        [Did::Apply(entry.body.entry_id(&P))],
        "the well-formed one"
    );
}

/// The verdict on one signed entry of the record, given to a machine at `p0` as it
/// stands: whether it was accepted, and what the machine said.
fn given(ks: &Ks, bytes: &[u8]) -> (bool, Vec<Did>) {
    let entry = SignedEntry::decode(bytes).expect("the record's entry decodes");
    assert_eq!(entry.body.prev, ks.p0, "it stands on p0");
    let mut m = machine(ks);
    let did = m.give(&P, bytes);
    let ok = accepted(&did, entry.body.entry_id(&P));
    if !ok {
        assert_eq!(m.log().head(), ks.p0, "the head does not move");
    }
    (ok, did)
}

#[test]
fn c1_1_the_records_entry_with_the_high_s_approval_is_refused_and_its_twin_accepted() {
    let r = row("C1.1-C1.5");
    let (ks, _) = at_p0();
    let (ok, did) = given(&ks, &r.get("signed_entry_low_s").bytes());
    assert_eq!(r.get("entry_low_s").text(), "accepted");
    assert!(ok, "tokC's low-s approval: {did:?}");
    let (ok, did) = given(&ks, &r.get("signed_entry_high_s").bytes());
    assert!(r.get("entry_high_s").text().starts_with("refused"));
    assert!(!ok);
    assert!(
        matches!(
            did.as_slice(),
            [Did::Log(Outcome::Reject(_, k5roster::log::Why::Approvals))]
        ),
        "the high-s twin is refused for its approvals: {did:?}"
    );
}

#[test]
fn c1_2_the_records_entries_and_heartbeats_with_one_half_from_elsewhere() {
    let r = row("C1.2");
    let (ks, _) = at_p0();
    let Json::Object(entries) = r.get("entry_level").get("entries") else {
        panic!("entries");
    };
    assert_eq!(entries.len(), 3);
    for (name, case) in entries {
        let (ok, did) = given(&ks, &case.get("signed_entry").bytes());
        let verdict = case.get("verdict").text();
        assert_eq!(ok, verdict == "accepted", "{name}: {did:?}");
        if !ok {
            assert_eq!(verdict, "refused: co-signature", "{name}");
            assert!(
                matches!(
                    did.as_slice(),
                    [Did::Log(Outcome::Reject(
                        _,
                        k5roster::log::Why::CoSignature
                    ))]
                ),
                "{name}: {did:?}"
            );
        }
    }
    let Json::Object(beats) = r.get("heartbeat_level").get("heartbeats") else {
        panic!("heartbeats");
    };
    assert_eq!(beats.len(), 3);
    for (name, case) in beats {
        let mut m = machine(&ks);
        let did = m.give_heartbeat(&case.get("bytes").bytes());
        let taken = did
            .iter()
            .any(|d| matches!(d, Did::Timed(k5roster::time::Timed::Accept(_))));
        assert_eq!(
            taken,
            matches!(case.get("taken"), Json::Bool(true)),
            "{name}: {did:?}"
        );
    }
}

/// A re-root body on `prev`, approved by `tokens` by key record and co-signed by the
/// active signer key.
fn reroot_signed(body: Body, tokens: &[Token]) -> SignedEntry {
    let object = body.encode();
    let mut approvals: Vec<([u8; 34], [u8; 64])> = tokens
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
        &hybrid(0x24),
        b"k5r cosign",
        &entry.cosign_object(),
    ));
    entry
}

fn reroot_body(ks: &Ks, prev: [u8; 32], epoch: u64, base_epoch: u64, state: &State) -> Body {
    let change = Change::Reroot {
        lower: false,
        time: 1000,
        base_epoch,
        vetoes: Vec::new(),
        state: Box::new(state.clone()),
    };
    let (change_type, bytes) = change.encode();
    Body {
        network_id: ks.network,
        epoch,
        prev,
        change_type,
        change: bytes,
        state_hash: state.hash(&P),
    }
}

/// A suspension notice against `peer` stamped `epoch`, approved by one token.
fn notice(ks: &Ks, id: [u8; 8], peer: [u8; 16], epoch: u64, token: Token) -> Notice {
    let mut notice = Notice {
        network_id: ks.network,
        notice_id: id,
        peer_id: peer,
        epoch,
        approvals: Vec::new(),
    };
    let object = notice.signed_part();
    notice.approvals = vec![(token.record(), token.sign(b"k5r suspend", &object))];
    notice
}

/// CN36. Choices the record's words leave open, made here: R1 changes one lease and is
/// approved by tokA; the notices are approved by tokB; the hold's end is answered by
/// every hub of the list with nothing to say. The notice ids are the record's own
/// (`36…` and `37…`, from its log).
#[test]
fn cn36_a_notice_stamped_with_the_bases_epoch_outlives_the_held_re_root() {
    let r = row("CN36");
    let (ks, state) = at_p0();
    let (bravo, alpha) = (member_id(&state, "bravo"), member_id(&state, "alpha"));
    let mut m = machine(&ks);
    // R0: a two-token re-root at p0 setting hold_one to 604,800 s; its epoch is E0.
    let mut s0 = state.clone();
    s0.policy.hold_one = 604_800;
    let e0 = ks.p0_epoch + 1;
    let r0 = reroot_signed(reroot_body(&ks, ks.p0, e0, 0, &s0), &[Token::A, Token::B]);
    let r0_id = r0.body.entry_id(&P);
    assert_eq!(m.give(&P, &r0.encode()), [Did::Apply(r0_id)], "R0");
    // R1: a one-token re-root on R0 (base_epoch E0), held 7 days.
    let mut s1 = s0.clone();
    s1.leases[0] = 7_200;
    let e1 = e0 + 1;
    let r1 = reroot_signed(reroot_body(&ks, r0_id, e1, e0, &s1), &[Token::A]);
    let r1_id = r1.body.entry_id(&P);
    // (This machine also raises its alarm for a held re-root, as for any.)
    assert_eq!(
        m.give(&P, &r1.encode()),
        [Did::Hold(r1_id, 604_800), Did::HeldAlarm(r1_id)],
        "R1 is held"
    );
    // Day 3: a notice against bravo stamped E0, and one against alpha stamped with
    // R1's epoch.
    m.tick(3 * 86_400);
    let (n36, n37) = ([0x36; 8], [0x37; 8]);
    let did = m.give_notice(&P, &notice(&ks, n36, bravo, e0, Token::B).encode(), None);
    assert!(matches!(r.get("kept_on_day_3"), Json::Bool(true)));
    assert!(
        did.contains(&Did::Noted(k5roster::notice::Noted::Act(n36))),
        "{did:?}"
    );
    let did = m.give_notice(&P, &notice(&ks, n37, alpha, e1, Token::B).encode(), None);
    assert_eq!(
        did,
        [Did::Noted(k5roster::notice::Noted::Keep(n37))],
        "kept, not acted on"
    );
    assert!(m.notices().iter().all(|n| n.notice_id != n37));
    // The kept one is dropped after 600 s.
    let did = m.tick(599);
    assert!(did.is_empty(), "{did:?}");
    let did = m.tick(1);
    assert!(matches!(
        r.get("held_epoch_notice_dropped"),
        Json::Bool(true)
    ));
    assert_eq!(did, [Did::Noted(k5roster::notice::Noted::DropKept(n37))]);
    // R1's hold ends on day 7, and it applies once the hubs have answered.
    m.tick(4 * 86_400);
    let mut did = Vec::new();
    for hub in [ks.hub("hub").1, ks.hub("h2").1] {
        did.extend(m.hub_answer(&P, &hub, &[], &[]));
    }
    assert!(did.contains(&Did::Apply(r1_id)), "R1 applies: {did:?}");
    assert!(matches!(r.get("in_force_after_R1"), Json::Bool(true)));
    assert!(
        m.notices().iter().any(|n| n.notice_id == n36),
        "the notice stamped E0 is in force after R1: E0 is R1's base_epoch"
    );
    // R2, a two-token re-root on R1: the notice has ended.
    let r2 = reroot_signed(
        reroot_body(&ks, r1_id, e1 + 1, e1, &s1),
        &[Token::A, Token::B],
    );
    let did = m.give(&P, &r2.encode());
    assert!(
        did.contains(&Did::Apply(r2.body.entry_id(&P))),
        "R2: {did:?}"
    );
    assert!(matches!(r.get("ended_after_R2"), Json::Bool(true)));
    assert!(
        did.contains(&Did::Noted(k5roster::notice::Noted::End(n36))),
        "{did:?}"
    );
    assert!(m.notices().is_empty());
}

/// C3's re-root: a two-token re-root at p0 whose state has no standby (the presence
/// byte before the standby's keys is 0). The body is signed as it stands.
#[test]
fn c3_a_re_root_whose_state_has_no_standby_is_refused_and_the_head_does_not_move() {
    let r = row("C3-states");
    assert_eq!(
        lines(r.get("reroot_with_no_standby")),
        [
            "> REFUSE charlie a re-root with no standby",
            "> ALARM charlie conflict a re-root with no standby"
        ]
    );
    let (ks, state) = at_p0();
    let mut body = reroot_body(&ks, ks.p0, ks.p0_epoch + 1, 0, &state);
    let at = body
        .change
        .windows(32)
        .position(|w| w == state.standby.ed)
        .expect("the standby's key in the change");
    assert_eq!(body.change[at - 1], 1, "its presence byte");
    body.change[at - 1] = 0;
    let entry = reroot_signed(body, &[Token::A, Token::B]);
    let mut m = machine(&ks);
    let did = m.give(&P, &entry.encode());
    // Refused as malformed, for its standby. (This machine also raises the re-root
    // conflict alarm for it (control draft 94), the record's second log line.)
    let id = entry.body.entry_id(&P);
    assert_eq!(
        did,
        [
            Did::Refuse(
                Some(id),
                k5roster::reroot::Refusal::Malformed(k5control::state::Malformed::Standby)
            ),
            Did::Conflict(id)
        ],
        "refused: {did:?}"
    );
    assert_eq!((m.log().head(), m.log().state()), (ks.p0, &state));
}
