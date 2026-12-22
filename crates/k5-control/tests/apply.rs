//! The state after a change: CV2's eight ordinary entries against the reference's
//! states, the negative rows that a state decides, and each refusal.

mod common;

use common::{hex, vector};
use k5control::apply::{Refused, apply};
use k5control::entry::{Body, Change, SignedEntry};
use k5control::state::{Malformed, State};
use k5p_crypto::RustCrypto;

const P: RustCrypto = RustCrypto;

/// (name, the change, the state after) for CV2's entries, and the state at e0.
fn cv2() -> (State, Vec<(String, Change, State)>) {
    let cv1 = vector("tier1/cv1");
    let e0 = State::decode(&P, &cv1.get("objects").list()[0].get("state").bytes()).expect("e0");
    let cv2 = vector("tier1/cv2");
    let steps = cv2
        .get("objects")
        .list()
        .iter()
        .map(|o| {
            let body = Body::decode(&o.get("body").bytes()).expect("a body");
            let change = body.change(&P).expect("a change");
            let after = State::decode(&P, &o.get("state").bytes()).expect("a state");
            (o.get("name").text().to_string(), change, after)
        })
        .collect();
    (e0, steps)
}

fn state_at(name: &str) -> State {
    let (e0, steps) = cv2();
    if name == "e0" {
        return e0;
    }
    steps
        .into_iter()
        .find(|(n, _, _)| n == name)
        .expect("an entry of CV2")
        .2
}

#[test]
fn cv2_each_ordinary_change_gives_the_references_state() {
    let (mut state, steps) = cv2();
    let mut applied = 0;
    for (name, change, after) in &steps {
        if matches!(change, Change::Reroot { .. }) {
            assert_eq!(
                apply(&P, &state, change),
                Err(Refused::NotOrdinary),
                "{name}"
            );
            continue;
        }
        let got = apply(&P, &state, change).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(
            hex(&got.encode()),
            hex(&after.encode()),
            "{name}: the state after"
        );
        // Applied twice, no ordinary change of CV2 gives the same state again, and
        // most are refused outright.
        if let Ok(twice) = apply(&P, &got, change) {
            assert!(
                matches!(
                    change,
                    Change::SetRules(_)
                        | Change::SetLeases(_)
                        | Change::SetHub(_)
                        | Change::Reinstate(_)
                ),
                "{name}: applied twice"
            );
            assert_eq!(twice, got, "{name}: setting the same again changes nothing");
        }
        state = got;
        applied += 1;
    }
    assert_eq!(applied, 8);
}

#[test]
fn the_negative_rows_a_state_decides() {
    let e1 = state_at("e1");
    let variants = |name: &str| {
        vector(&format!("tier1-neg/{name}"))
            .get("variants")
            .list()
            .to_vec()
    };
    // NEG-CN4 v1 and v3: well-formed bytes whose state_hash is not the hash of the
    // state the change gives.
    let cn4 = variants("neg-cn4");
    for n in [0, 2] {
        let signed = SignedEntry::decode(&cn4[n].get("bytes").bytes()).expect("decodes");
        let change = signed.body.change(&P).expect("a change");
        match apply(&P, &e1, &change) {
            Ok(state) => assert_ne!(state.hash(&P), signed.body.state_hash, "variant {n}"),
            Err(why) => panic!("variant {n}: the change applies; it was {why:?}"),
        }
    }
    // NEG-CN75 v2: a member added under a name in use.
    let cn75 = variants("neg-cn75");
    let signed = SignedEntry::decode(&cn75[1].get("bytes").bytes()).expect("decodes");
    let change = signed.body.change(&P).expect("a change");
    assert_eq!(
        apply(&P, &e1, &change),
        Err(Refused::State(Malformed::Address))
    );
}

#[test]
fn what_does_not_apply() {
    let (e0, steps) = cv2();
    let change = |name: &str| steps.iter().find(|(n, _, _)| n == name).unwrap().1.clone();
    let e1 = state_at("e1");
    let Change::AddMember(delta) = change("e1") else {
        panic!("e1 adds a member");
    };

    // An add: the same record again; a record whose id was removed; a counter of 1.
    assert_eq!(apply(&P, &e1, &change("e1")), Err(Refused::Reused));
    let e2 = state_at("e2");
    let Change::Remove(gone) = change("e2") else {
        panic!("e2 removes");
    };
    assert!(e2.removed.contains(&gone));
    let back = e1
        .members
        .iter()
        .find(|m| m.peer_id == gone)
        .expect("e2 removes a member of e1")
        .clone();
    assert_eq!(
        apply(&P, &e2, &Change::AddMember(Box::new(back))),
        Err(Refused::Reused),
        "a removed peer_id never comes back"
    );
    let mut counted = delta.clone();
    counted.counter = 1;
    assert_eq!(
        apply(&P, &e0, &Change::AddMember(counted)),
        Err(Refused::Counter)
    );

    // A removal of a machine that is not there, and of one already removed.
    assert_eq!(
        apply(&P, &e0, &Change::Remove([0xEE; 16])),
        Err(Refused::Unknown)
    );
    assert_eq!(apply(&P, &e2, &Change::Remove(gone)), Err(Refused::Unknown));

    // A binding: the counter must be the current one + 1.
    let e2_state = state_at("e2");
    let Change::Binding {
        peer_id,
        counter,
        s,
        ek_s,
        suites,
    } = change("e3")
    else {
        panic!("e3 is a binding");
    };
    for wrong in [counter - 1, counter + 1] {
        let binding = Change::Binding {
            peer_id,
            counter: wrong,
            s,
            ek_s: ek_s.clone(),
            suites,
        };
        assert_eq!(apply(&P, &e2_state, &binding), Err(Refused::BindingCounter));
    }
    let nobody = Change::Binding {
        peer_id: [0xEE; 16],
        counter,
        s,
        ek_s: ek_s.clone(),
        suites,
    };
    assert_eq!(apply(&P, &e2_state, &nobody), Err(Refused::Unknown));
    // The same static key as another record: the state it gives is malformed.
    let other = e2_state
        .members
        .iter()
        .find(|m| m.peer_id != peer_id)
        .expect("another member");
    let shared = Change::Binding {
        peer_id,
        counter,
        s: other.s,
        ek_s,
        suites,
    };
    assert_eq!(
        apply(&P, &e2_state, &shared),
        Err(Refused::State(Malformed::SharedKey))
    );

    // A key replacement: only the device key may differ, and the kinds must match.
    let e3 = state_at("e3");
    let Change::ReplaceMemberKey(old, new) = change("e4") else {
        panic!("e4 replaces a member's device key");
    };
    let mut renamed = new.clone();
    renamed.name[0] ^= 1;
    assert_eq!(
        apply(&P, &e3, &Change::ReplaceMemberKey(old, renamed)),
        Err(Refused::Replacement),
        "the name is kept"
    );
    let mut rekeyed = new.clone();
    rekeyed.s[0] ^= 1;
    assert_eq!(
        apply(&P, &e3, &Change::ReplaceMemberKey(old, rekeyed)),
        Err(Refused::Replacement),
        "S is kept"
    );
    let hub = e3.hubs[0].clone();
    assert_eq!(
        apply(&P, &e3, &Change::ReplaceHubKey(old, Box::new(hub.clone()))),
        Err(Refused::Replacement),
        "a member's key is not replaced by a hub record"
    );
    assert_eq!(
        apply(&P, &e3, &Change::ReplaceMemberKey(hub.peer_id, new.clone())),
        Err(Refused::Replacement),
        "a hub's key is not replaced by a member record"
    );
    assert_eq!(
        apply(&P, &e3, &Change::ReplaceMemberKey([0xEE; 16], new.clone())),
        Err(Refused::Unknown)
    );
    let e4 = apply(&P, &e3, &change("e4")).expect("e4 applies");
    assert!(
        e4.removed.contains(&old),
        "the old peer_id joins the removed list"
    );
    assert!(e4.members.iter().any(|m| m.peer_id == new.peer_id));

    // A reinstate: ids already lifted are skipped; the list stays ascending.
    let e7 = state_at("e7");
    let Change::Reinstate(ids) = change("e8") else {
        panic!("e8 is a reinstate");
    };
    let e8 = apply(&P, &e7, &change("e8")).expect("e8 applies");
    let mut more = ids.clone();
    more.push([0x00; 8]);
    more.push([0xFF; 8]);
    let e8b = apply(&P, &e8, &Change::Reinstate(more)).expect("applies");
    assert_eq!(e8b.lifted.len(), e8.lifted.len() + 2);
    assert!(e8b.lifted.windows(2).all(|pair| pair[0] < pair[1]));

    // The removed list at 65,535: no removal and no key replacement.
    let mut full = e3.clone();
    full.removed = (0..65_535u32)
        .map(|i| {
            let mut id = [0u8; 16];
            id[..4].copy_from_slice(&i.to_be_bytes());
            id[15] = 0xA5;
            id
        })
        .collect();
    full.well_formed(&P)
        .expect("a full removed list is a state");
    assert_eq!(
        apply(&P, &full, &Change::Remove(old)),
        Err(Refused::RemovedFull)
    );
    assert_eq!(apply(&P, &full, &change("e4")), Err(Refused::RemovedFull));

    // A change to a hub: every field of its record but the device key may change, and
    // the binding counter must be the hub's current one. (The state after e3 is used
    // when e3 bound new keys for a hub, so that its counter is above 0.)
    let with_counter = [state_at("e3"), state_at("e8")]
        .into_iter()
        .find(|s| s.hubs.iter().any(|h| h.counter > 0));
    let base = with_counter.unwrap_or_else(|| {
        // No hub of the vectors has been bound again: make one that has, by a binding.
        let e8 = state_at("e8");
        let hub = e8.hubs[0].clone();
        let mut ek_s = hub.ek_s.clone();
        ek_s[0] ^= 1;
        let mut s = hub.s;
        s[0] ^= 1;
        let bound = Change::Binding {
            peer_id: hub.peer_id,
            counter: hub.counter + 1,
            s,
            ek_s,
            suites: hub.suites,
        };
        apply(&P, &e8, &bound).expect("a hub's binding applies")
    });
    let hub = base
        .hubs
        .iter()
        .find(|h| h.counter > 0)
        .expect("a bound hub")
        .clone();
    let mut moved = hub.clone();
    moved.port4 ^= 1;
    let after = apply(&P, &base, &Change::SetHub(Box::new(moved.clone()))).expect("applies");
    assert!(
        after.hubs.contains(&moved),
        "the same counter: the record is replaced"
    );
    for counter in [hub.counter - 1, 0, hub.counter + 1] {
        if counter == hub.counter {
            continue;
        }
        let mut reset = moved.clone();
        reset.counter = counter;
        assert_eq!(
            apply(&P, &base, &Change::SetHub(Box::new(reset))),
            Err(Refused::HubCounter),
            "counter {counter} where the hub's is {}",
            hub.counter
        );
    }

    // Leases and rules out of range give a malformed state.
    let mut leases = e0.leases;
    leases[0] = 59;
    assert_eq!(
        apply(&P, &e0, &Change::SetLeases(leases)),
        Err(Refused::State(Malformed::Lease))
    );
}

/// The variants of one of the reference's negative files.
fn neg(name: &str) -> Vec<common::Json> {
    vector(&format!("tier1-neg/{name}"))
        .get("variants")
        .list()
        .to_vec()
}

#[test]
fn neg_cn107_a_key_replacement_by_a_record_of_the_other_kind() {
    let e3 = state_at("e3");
    let v = neg("neg-cn107");
    let mut kinds = Vec::new();
    for variant in &v[..2] {
        let signed = SignedEntry::decode(&variant.get("bytes").bytes()).expect("decodes");
        // The approvals are good: nothing but the kind refuses it.
        signed
            .verify_approvals(&P, &e3.admin)
            .expect("two tokens of e3");
        let change = signed.body.change(&P).expect("a change");
        kinds.push(matches!(change, Change::ReplaceHubKey(..)));
        assert_eq!(apply(&P, &e3, &change), Err(Refused::Replacement));
        assert_eq!(variant.get("verdict").text(), "rejected");
        // The reference's reading: the body carries the parent's state_hash.
        assert_eq!(signed.body.state_hash, e3.hash(&P));
    }
    assert_eq!(
        kinds,
        [true, false],
        "a hub record first, then a member record"
    );
}

#[test]
fn neg_cn109_an_add_whose_counter_is_not_0() {
    let e1 = state_at("e1");
    let v = neg("neg-cn109");
    let signed = SignedEntry::decode(&v[0].get("bytes").bytes()).expect("decodes");
    signed
        .verify_approvals(&P, &e1.admin)
        .expect("two tokens of e1");
    let change = signed.body.change(&P).expect("a change");
    assert_eq!(apply(&P, &e1, &change), Err(Refused::Counter));
    // Nothing but the counter refuses it: with the record as it is the state would be
    // well formed and its hash is the body's; with counter 0 the add applies.
    let Change::AddMember(member) = change else {
        panic!("not an add");
    };
    assert_eq!(member.counter, 1);
    let mut would_be = e1.clone();
    would_be.members.push((*member).clone());
    would_be.members.sort_by_key(|m| m.peer_id);
    would_be
        .well_formed(&P)
        .expect("well formed but for the rule");
    assert_eq!(would_be.hash(&P), signed.body.state_hash);
    let mut zero = member.clone();
    zero.counter = 0;
    apply(&P, &e1, &Change::AddMember(zero)).expect("with counter 0 it applies");
}

#[test]
fn neg_cn110_a_hub_change_must_carry_the_hubs_current_counter() {
    let v = neg("neg-cn110");
    // The world: after e8, two bindings by the hub bring its counter to 2.
    let mut state = state_at("e8");
    let hub_id = state.hubs[0].peer_id;
    let mut prev = None;
    for entry in v[0].get("world").list() {
        let signed = SignedEntry::decode(&entry.get("bytes").bytes()).expect("decodes");
        assert_eq!(hex(&signed.body.entry_id(&P)), entry.get("entry_id").text());
        if let Some(prev) = prev {
            assert_eq!(signed.body.prev, prev, "h2 is on h1");
        }
        prev = Some(signed.body.entry_id(&P));
        let change = signed.body.change(&P).expect("a change");
        assert!(matches!(change, Change::Binding { peer_id, .. } if peer_id == hub_id));
        signed
            .verify_device(&state.hubs[0].device)
            .expect("the hub signs its binding");
        signed.verify_cosign(&state.signer).expect("co-signed");
        let suites = state.hubs[0].suites;
        state = apply(&P, &state, &change).expect("the binding applies");
        assert_eq!(state.hash(&P), signed.body.state_hash);
        assert_eq!(
            state.hubs[0].suites, suites,
            "the bindings keep the hub's suites"
        );
    }
    assert_eq!(state.hubs[0].counter, 2);
    let port_before = state.hubs[0].port4;

    assert_eq!(v.len(), 4);
    for variant in &v {
        let signed = SignedEntry::decode(&variant.get("bytes").bytes()).expect("decodes");
        assert_eq!(Some(signed.body.prev), prev, "on h2");
        signed
            .verify_approvals(&P, &state.admin)
            .expect("two tokens");
        assert_eq!(signed.approvals.len(), 2);
        let change = signed.body.change(&P).expect("a change");
        let Change::SetHub(hub) = &change else {
            panic!("not a hub change");
        };
        assert_eq!(hub.counter, variant.get("counter").number());
        assert_eq!(hub.port4, port_before + 1);
        let got = apply(&P, &state, &change);
        if hub.counter == 2 {
            assert_eq!(variant.get("verdict").text(), "accepted");
            let after = got.expect("the current counter: it applies");
            assert_eq!(after.hash(&P), signed.body.state_hash);
            assert_eq!(
                (after.hubs[0].port4, after.hubs[0].counter),
                (port_before + 1, 2)
            );
        } else {
            assert_eq!(variant.get("verdict").text(), "rejected");
            assert_eq!(got, Err(Refused::HubCounter), "counter {}", hub.counter);
        }
    }
}
