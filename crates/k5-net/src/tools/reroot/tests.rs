//! The re-root tool's own rules, on a machine of the approver tests' network (software
//! P-256 keys standing in for approver Macs; the signer's key seed 0x43).

use super::*;
use crate::tools::approver::tests::{SoftKey, network, scratch};
use crate::tools::approver::{ApprovalKey, MAX_PROMPT};
use k5control::sig::{HybridSecret, Rnd, token_digest};
use k5roster::reroot::Did;

const P: k5p_crypto::RustCrypto = k5p_crypto::RustCrypto;

fn cosign(e: &mut SignedEntry) {
    let signer = HybridSecret::from_seed(&P, &[0x43; 32]).unwrap();
    e.cosign = Some(
        signer
            .sign(
                b"k5r cosign",
                &e.cosign_object(),
                Rnd::fresh(&mut crate::tools::Os),
            )
            .unwrap(),
    );
}

/// An ordinary entry on `m`'s head, approved by `keys` (by index) and co-signed, given
/// to `m`.
fn ordinary(m: &mut Machine, change: Change, keys: &[&SoftKey]) {
    let body = crate::tools::approve::body_on_head(&P, m, &change).unwrap();
    let digest = body.approval_digest(&P);
    let admin = m.log().state().admin.clone();
    let mut approvals: Vec<Approval> = keys
        .iter()
        .map(|k| {
            let i = admin.iter().position(|r| r == &k.record()).unwrap();
            Approval::Indexed(i as u8, k.sign_digest(&digest))
        })
        .collect();
    approvals.sort_by_key(|a| match a {
        Approval::Indexed(i, _) => *i,
        Approval::Keyed(..) => u8::MAX,
    });
    let mut e = SignedEntry {
        body,
        approvals,
        device_sig: None,
        cosign: None,
    };
    cosign(&mut e);
    let did = m.give(&P, &e.encode());
    assert!(
        matches!(
            did.as_slice(),
            [Did::Log(k5roster::log::Outcome::Accept(_)), ..]
        ),
        "{did:?}"
    );
}

/// A re-root `body` approved by `keys` (keyed, ascending) and co-signed.
fn approved(body: &Body, keys: &[&SoftKey]) -> SignedEntry {
    let digest = body.approval_digest(&P);
    let mut approvals: Vec<Approval> = keys
        .iter()
        .map(|k| Approval::Keyed(k.record(), k.sign_digest(&digest)))
        .collect();
    approvals.sort_by_key(|a| match a {
        Approval::Keyed(r, _) => *r,
        Approval::Indexed(..) => [0xff; KEY_RECORD_LEN],
    });
    let mut e = SignedEntry {
        body: body.clone(),
        approvals,
        device_sig: None,
        cosign: None,
    };
    cosign(&mut e);
    e
}

fn veto_bytes(m: &Machine, vetoed: &SoftKey, by: &SoftKey) -> Vec<u8> {
    let mut v = Veto {
        network_id: m.log().network_id(),
        base: m.log().last_reroot(),
        vetoed: vetoed.record(),
        by: by.record(),
        sig: [0; 64],
    };
    v.sig = by.sign_digest(&v.digest(&P));
    v.encode()
}

fn change_of(body: &Body) -> (bool, u64, u64, Vec<CarriedVeto>, State) {
    match body.change(&P).unwrap() {
        Change::Reroot {
            lower,
            time,
            base_epoch,
            vetoes,
            state,
        } => (lower, time, base_epoch, vetoes, *state),
        other => panic!("not a re-root: {other:?}"),
    }
}

/// The body names its head, climbs 2^40 and the random part past the highest entry,
/// takes its last re-root's epoch, lists the veto in force whose two keys it keeps, and
/// carries over every list the plan does not name: a lifted notice, the removed list, the
/// members, hubs, leases and rules, the signer key and its generation.
#[test]
fn a_body_carries_over_what_the_plan_does_not_name() {
    let (a, b, c) = (SoftKey::new(0x61), SoftKey::new(0x62), SoftKey::new(0x63));
    let (_, mut m) = network(&[&a, &b, &c]);
    // A lift (two approvals), a lease change and a veto of c by a.
    ordinary(&mut m, Change::Reinstate(vec![[7; 8]]), &[&a, &b]);
    let mut leases = m.log().state().leases;
    leases[3] = 700;
    ordinary(&mut m, Change::SetLeases(leases), &[&a, &b]);
    let did = m.give_veto(&P, &veto_bytes(&m, &c, &a));
    assert!(did.iter().any(|d| matches!(d, Did::VetoKept(_))), "{did:?}");
    let own = m.log().state().clone();
    assert_eq!(own.lifted, vec![[7; 8]]);

    let d = SoftKey::new(0x64);
    let body = build(&P, &m, &[Edit::AddKey(d.record())], 1234, false, 77).unwrap();
    assert_eq!(body.prev, m.log().head());
    assert_eq!(body.epoch, m.log().highest().0 + EPOCH_STEP + 77);
    let (lower, time, base_epoch, vetoes, new) = change_of(&body);
    assert_eq!((lower, time, base_epoch), (false, 1234, 0));
    assert_eq!(
        vetoes,
        vec![CarriedVeto {
            vetoed: c.record(),
            by: a.record()
        }]
    );
    let mut want = own.clone();
    want.admin.push(d.record());
    want.admin.sort_unstable();
    assert_eq!(new, want, "everything but the key carried over");
    assert_eq!(new.signer_gen, own.signer_gen);
    assert_eq!(body.state_hash, new.hash(&P));

    // A re-root that drops a: the veto by a ends, and is not listed; the screen says so.
    let body = build(&P, &m, &[Edit::DropKey(a.record())], 1234, false, 0).unwrap();
    let (_, _, _, vetoes, _) = change_of(&body);
    assert!(vetoes.is_empty());
    let shown = review(&P, &m, &body.encode(), None).unwrap();
    assert!(shown.warning.contains(&Line::VetoEnds {
        vetoed: c.record(),
        by: a.record()
    }));
    let text = Screen::of(&P, &m, &body, &shown, "f").text();
    assert!(text.contains("ENDS the veto of"), "{text}");

    // Without its veto the approver refuses it.
    let body = build(&P, &m, &[Edit::AddKey(d.record())], 1234, false, 0).unwrap();
    let (lower, time, base_epoch, _, new) = change_of(&body);
    let (t, bytes) = Change::Reroot {
        lower,
        time,
        base_epoch,
        vetoes: Vec::new(),
        state: Box::new(new),
    }
    .encode();
    let mut bare = body.clone();
    bare.change_type = t;
    bare.change = bytes;
    assert_eq!(
        review(&P, &m, &bare.encode(), None),
        Err(Refused::MissingVeto(c.record()))
    );
}

/// The approval is over `"k5r reroot"`, never `"k5r approve"`; two approvals are applied
/// at once, one is held for `hold_one`, and a veto of its key drops it.
#[test]
fn two_approvals_apply_one_is_held_and_a_veto_drops_it() {
    let (a, b) = (SoftKey::new(0x61), SoftKey::new(0x62));
    let (_, m) = network(&[&a, &b]);
    let body = build(&P, &m, &[Edit::HoldOne(172_800)], 5, false, 3).unwrap();
    let (prepared, _) = Prepared::reroot(&P, &m, &body.encode(), &a.record(), "f").unwrap();
    assert_eq!(
        prepared.digest(),
        &token_digest(&P, b"k5r reroot", &body.encode())
    );
    assert_ne!(
        prepared.digest(),
        &token_digest(&P, b"k5r approve", &body.encode())
    );
    // Two: applied.
    let (_, mut both) = network(&[&a, &b]);
    let did = both.give(&P, &approved(&body, &[&a, &b]).encode());
    assert!(matches!(did.as_slice(), [Did::Apply(_), ..]), "{did:?}");
    // One: held for the base's hold_one (86,400), then vetoed by b.
    let (_, mut one) = network(&[&a, &b]);
    let held = approved(&body, &[&a]);
    let id = held.body.entry_id(&P);
    let did = one.give(&P, &held.encode());
    assert!(did.contains(&Did::Hold(id, 86_400)), "{did:?}");
    assert_eq!(one.held_left(), vec![(id, 86_400)]);
    let did = one.give_veto(&P, &veto_bytes(&one, &a, &b));
    assert!(did.contains(&Did::Drop(id)), "{did:?}");
    assert!(one.held().is_empty());
    let again = one.give(&P, &held.encode());
    assert!(
        matches!(again.as_slice(), [Did::Refuse(Some(x), _)] if *x == id),
        "{again:?}"
    );
}

/// A plan's `approver add` lists a record only with its fingerprint under THIS network's
/// id (control §1, draft 117; CN178 (f)): the birth's fingerprint for the same key, one
/// character wrong and none at all are refused, and neither value is shown.
#[test]
fn a_record_is_listed_only_with_its_fingerprint_under_the_network() {
    let (a, b) = (SoftKey::new(0x61), SoftKey::new(0x62));
    let (_, m) = network(&[&a, &b]);
    let network = m.log().network_id();
    let d = SoftKey::new(0x64);
    let dir = scratch("plan");
    fs::write(
        dir.join("d.record"),
        approver::record_text("dave", &d.record(), approver::ACCESS_TOUCH_ID_OR_PASSWORD),
    )
    .unwrap();
    let right = key_fp_under(&P, &network, &d.record());
    let birth = super::super::key_fp(&P, &d.record());
    assert_ne!(right, birth);
    let mut wrong = right.clone().into_bytes();
    wrong[0] = if wrong[0] == b'a' { b'b' } else { b'a' };
    let wrong = String::from_utf8(wrong).unwrap();
    for (typed, want) in [
        (birth.as_str(), "is not this record's"),
        (wrong.as_str(), "is not this record's"),
        ("", "a fingerprint is needed"),
        ("not-a-fingerprint", "is not an enrolment fingerprint"),
    ] {
        fs::write(dir.join("p"), format!("approver add d.record {typed}\n")).unwrap();
        let err = read_plan(&P, &dir.join("p"), &m).unwrap_err().msg;
        assert!(err.contains(want), "{typed:?}: {err}");
        for shown in [&right, &birth] {
            assert!(
                !err.contains(shown.as_str()),
                "{typed:?} shows {shown}: {err}"
            );
        }
    }
    fs::write(
        dir.join("p"),
        format!(
            "# a new approver\napprover add d.record {}\napprover drop {}\n",
            right.to_uppercase().replace('-', " "),
            super::super::key_fp(&P, &b.record())
        ),
    )
    .unwrap();
    let plan = read_plan(&P, &dir.join("p"), &m).unwrap();
    assert_eq!(
        plan.edits,
        vec![Edit::AddKey(d.record()), Edit::DropKey(b.record())]
    );
    // An empty plan, and a line no plan has.
    fs::write(dir.join("p"), "# nothing\n").unwrap();
    assert!(
        read_plan(&P, &dir.join("p"), &m)
            .unwrap_err()
            .msg
            .contains("a plan with no line")
    );
    fs::write(dir.join("p"), "signer bogus x\n").unwrap();
    assert!(
        read_plan(&P, &dir.join("p"), &m)
            .unwrap_err()
            .msg
            .contains("a line this tool does not read")
    );
    let _ = fs::remove_dir_all(&dir);
}

/// What the person wrote and what the review computed are the same: a line that changes
/// nothing is refused.
#[test]
fn a_plan_line_that_changes_nothing_is_refused() {
    let (a, b) = (SoftKey::new(0x61), SoftKey::new(0x62));
    let (_, m) = network(&[&a, &b]);
    let edits = [Edit::RoutineNeed(2), Edit::HoldOne(172_800)];
    let body = build(&P, &m, &edits, 5, false, 0).unwrap();
    let shown = review(&P, &m, &body.encode(), None).unwrap();
    // routine-need 2 is the network's already: the review shows the hold alone.
    assert!(
        same_difference(&edits, &shown).is_ok(),
        "both explained by the policy line"
    );
    let edits = [Edit::Role(state_name("alpha").unwrap(), 1)];
    let body = build(&P, &m, &edits, 5, false, 0).unwrap();
    let shown = review(&P, &m, &body.encode(), None).unwrap();
    assert!(
        same_difference(&edits, &shown)
            .unwrap_err()
            .contains("changes nothing")
    );
}

/// A change to one field of a re-root's change: lower, time, base_epoch, vetoes, state.
type Field<'a> = dyn Fn(&mut bool, &mut u64, &mut u64, &mut Vec<CarriedVeto>, &mut State) + 'a;

fn strip(text: &str, id: &[u8; 32]) -> String {
    text.replace(&hex::encode(id), "<id>")
        .replace(&short(id), "<id>")
}

fn screen_and_prompt(
    m: &Machine,
    body: &Body,
    me: &[u8; KEY_RECORD_LEN],
) -> Option<(String, String)> {
    let (prepared, shown) = Prepared::reroot(&P, m, &body.encode(), me, "form").ok()?;
    let screen = Screen::of(&P, m, body, &shown, "form").text();
    Some((
        strip(&screen, &shown.entry_id),
        strip(prepared.reason(), &shown.entry_id),
    ))
}

/// Shown = signed (job 94's rule, for a re-root): for each field of the body in turn, a
/// second body that differs only there has another screen and another prompt, with the
/// entry's id taken out of both; or it is not offered at all.
#[test]
fn a_body_that_differs_anywhere_is_shown_differently() {
    let (a, b, c) = (SoftKey::new(0x61), SoftKey::new(0x62), SoftKey::new(0x63));
    let (_, mut m) = network(&[&a, &b, &c]);
    ordinary(&mut m, Change::Reinstate(vec![[7; 8]]), &[&a, &b]);
    let me = a.record();
    let base = build(&P, &m, &[Edit::HoldOne(172_800)], 1000, false, 5).unwrap();
    let (base_screen, base_prompt) = screen_and_prompt(&m, &base, &me).expect("offered");
    let (lower, time, base_epoch, vetoes, state) = change_of(&base);
    let with = |f: &Field<'_>| {
        let (mut l, mut t, mut be, mut v, mut s) =
            (lower, time, base_epoch, vetoes.clone(), state.clone());
        f(&mut l, &mut t, &mut be, &mut v, &mut s);
        let state_hash = s.hash(&P);
        let (change_type, change) = Change::Reroot {
            lower: l,
            time: t,
            base_epoch: be,
            vetoes: v,
            state: Box::new(s),
        }
        .encode();
        Body {
            change_type,
            change,
            state_hash,
            ..base.clone()
        }
    };
    let other = HybridSecret::from_seed(&P, &[0x55; 32])
        .unwrap()
        .public()
        .clone();
    let mut cases: Vec<(&str, Body)> = vec![
        (
            "epoch",
            Body {
                epoch: base.epoch + 1,
                ..base.clone()
            },
        ),
        (
            "prev",
            Body {
                prev: [9; 32],
                ..base.clone()
            },
        ),
        (
            "network",
            Body {
                network_id: [9; 32],
                ..base.clone()
            },
        ),
        (
            "state_hash",
            Body {
                state_hash: [9; 32],
                ..base.clone()
            },
        ),
    ];
    cases.push(("lower", with(&|l, _, _, _, _| *l = true)));
    cases.push(("time", with(&|_, t, _, _, _| *t += 1)));
    cases.push(("base_epoch", with(&|_, _, be, _, _| *be += 1)));
    cases.push((
        "a veto listed",
        with(&|_, _, _, v, _| {
            v.push(CarriedVeto {
                vetoed: c.record(),
                by: b.record(),
            })
        }),
    ));
    cases.push(("routine", with(&|_, _, _, _, s| s.policy.routine_need = 1)));
    cases.push(("removal", with(&|_, _, _, _, s| s.policy.remove_need = 2)));
    cases.push((
        "hold_one",
        with(&|_, _, _, _, s| s.policy.hold_one = 172_801),
    ));
    cases.push((
        "a key",
        with(&|_, _, _, _, s| s.admin.retain(|k| k != &c.record())),
    ));
    cases.push(("signer_gen", with(&|_, _, _, _, s| s.signer_gen += 1)));
    cases.push((
        "active key",
        with(&|_, _, _, _, s| s.signer = other.clone()),
    ));
    cases.push(("standby", with(&|_, _, _, _, s| s.standby = other.clone())));
    cases.push(("a role", with(&|_, _, _, _, s| s.members[0].role = 3)));
    cases.push((
        "a member's S",
        with(&|_, _, _, _, s| s.members[0].s[3] ^= 1),
    ));
    cases.push((
        "a member's counter",
        with(&|_, _, _, _, s| s.members[0].counter += 1),
    ));
    cases.push(("a hub's port", with(&|_, _, _, _, s| s.hubs[0].port4 += 1)));
    cases.push(("a hub's ekS", with(&|_, _, _, _, s| s.hubs[0].ek_s[9] ^= 1)));
    cases.push(("a lease", with(&|_, _, _, _, s| s.leases[1] += 1)));
    cases.push(("removed", with(&|_, _, _, _, s| s.removed.push([0xEE; 16]))));
    cases.push((
        "lifted",
        with(&|_, _, _, _, s| {
            s.lifted.push([8; 8]);
            s.lifted.sort_unstable();
        }),
    ));
    cases.push((
        "a rule",
        with(&|_, _, _, _, s| {
            s.rules.push(k5control::state::Rule {
                from_kind: 0,
                from: [0; 16],
                to_kind: 0,
                to: [0; 16],
                proto: 6,
                port_lo: 22,
                port_hi: 22,
            })
        }),
    ));
    let mut shown = 0;
    for (what, body) in &cases {
        match screen_and_prompt(&m, body, &me) {
            Some((screen, prompt)) => {
                shown += 1;
                assert_ne!(screen, base_screen, "{what}: the same screen");
                assert_ne!(prompt, base_prompt, "{what}: the same prompt");
            }
            None => {
                // Not offered: a refusal is no screen to confuse with the base's.
                assert!(
                    review(&P, &m, &body.encode(), Some(&me)).is_err(),
                    "{what}: neither shown nor refused"
                );
            }
        }
    }
    assert!(shown >= 18, "only {shown} of {} were offered", cases.len());
}

/// Every line of the warning block is in the Touch ID prompt, whole, and a re-root that
/// changes every word of authority still fits it.
#[test]
fn every_warning_line_is_in_the_prompt() {
    let (a, b, c) = (SoftKey::new(0x61), SoftKey::new(0x62), SoftKey::new(0x63));
    let (_, mut m) = network(&[&a, &b, &c]);
    let did = m.give_veto(&P, &veto_bytes(&m, &c, &a));
    assert!(did.iter().any(|d| matches!(d, Did::VetoKept(_))));
    let d = SoftKey::new(0x64);
    let standby = HybridSecret::from_seed(&P, &[0x56; 32])
        .unwrap()
        .public()
        .clone();
    let edits = [
        Edit::AddKey(d.record()),
        Edit::DropKey(a.record()),
        Edit::Standby(standby),
        Edit::RoutineNeed(1),
        Edit::RemoveNeed(2),
        Edit::HoldOne(172_800),
    ];
    let body = build(&P, &m, &edits, 99_999, true, 1).unwrap();
    let (prepared, shown) = Prepared::reroot(&P, &m, &body.encode(), &b.record(), "form").unwrap();
    let screen = Screen::of(&P, &m, &body, &shown, "form");
    assert!(screen.warning.len() >= 6, "{:?}", screen.warning);
    for w in &screen.warning {
        assert!(
            prepared.reason().contains(w.as_str()),
            "{w} is not in the prompt"
        );
    }
    assert!(prepared.reason().contains(&hex::encode(&shown.entry_id)));
    assert!(
        prepared.reason().chars().count() <= MAX_PROMPT,
        "{} characters",
        prepared.reason().chars().count()
    );
}

/// The daemon's status lines are read back whole; anything else is not a hub's head.
#[test]
fn hub_heads_are_read_from_the_status() {
    let status = format!(
        "Member: Synced; ...\nheld re-root {} left 300\nhub head {} epoch 7 head {} reroot {} est \
         1200 frozen false\nhub head zz epoch 7\n",
        "ab".repeat(32),
        "01".repeat(16),
        "02".repeat(32),
        "03".repeat(32)
    );
    assert_eq!(
        hub_heads(&status),
        vec![HubHead {
            peer: [1; 16],
            epoch: 7,
            head: [2; 32],
            reroot: [3; 32],
            est: 1200,
            frozen: false
        }]
    );
}

/// The largest change a plan can make to authority, in a network of six approval keys
/// with a veto in force against each: four keys dropped and four added, every policy
/// field, the standby key, time with `lower`, two vetoes carried and four ended. Word for
/// word the warning block does not fit the Touch ID dialog's 1,024 characters; in short it
/// does, whole: every key by its fingerprint, the policy field by field, the signer keys,
/// time, and the vetoes by a fingerprint the screen prints too.
#[test]
fn the_largest_authority_change_fits_the_prompt_in_short() {
    let keys: Vec<SoftKey> = (0x61..=0x66).map(SoftKey::new).collect();
    let refs: Vec<&SoftKey> = keys.iter().collect();
    let (_, mut m) = network(&refs);
    let [a, b, c, d, e, f] = &refs[..] else {
        unreachable!()
    };
    for (vetoed, by) in [(b, a), (a, b), (d, c), (c, d), (f, e), (e, f)] {
        let did = m.give_veto(&P, &veto_bytes(&m, vetoed, by));
        assert!(did.iter().any(|x| matches!(x, Did::VetoKept(_))), "{did:?}");
    }
    let new: Vec<SoftKey> = (0x71..=0x74).map(SoftKey::new).collect();
    let standby = HybridSecret::from_seed(&P, &[0x57; 32])
        .unwrap()
        .public()
        .clone();
    let mut edits: Vec<Edit> = [c, d, e, f]
        .iter()
        .map(|k| Edit::DropKey(k.record()))
        .collect();
    edits.extend(new.iter().map(|k| Edit::AddKey(k.record())));
    edits.extend([
        Edit::Standby(standby.clone()),
        Edit::RoutineNeed(1),
        Edit::RemoveNeed(2),
        Edit::HoldOne(172_800),
    ]);
    let body = build(&P, &m, &edits, 99_999, true, 1).unwrap();
    let (prepared, shown) = Prepared::reroot(&P, &m, &body.encode(), &a.record(), "form").unwrap();
    let screen = Screen::of(&P, &m, &body, &shown, "form");
    let word_for_word: usize = screen.warning.iter().map(|w| w.chars().count() + 2).sum();
    let reason = prepared.reason();
    println!(
        "the largest change: warning block {word_for_word} characters word for word; the \
         prompt {} characters in short",
        reason.chars().count()
    );
    assert!(screen.prompt_fits());
    assert!(reason.chars().count() <= MAX_PROMPT, "{reason}");
    assert!(reason.contains(&hex::encode(&shown.entry_id)));
    assert!(
        reason.contains("ADDS keys ") && reason.contains("DROPS keys "),
        "{reason}"
    );
    let network_id = m.log().network_id();
    for k in &new {
        assert!(reason.contains(&key_fp_under(&P, &network_id, &k.record())));
    }
    for k in [c, d, e, f] {
        assert!(reason.contains(&listed_key_fp(&P, m.log(), &k.record())));
    }
    assert!(
        reason.contains(&super::super::hybrid_fp(&P, &standby)),
        "{reason}"
    );
    assert!(reason.contains("POLICY routine 2→1, removal 1→2, hold one 86400 s→172800 s"));
    assert!(reason.contains("SETS TIME to 99999"), "{reason}");
    assert!(
        reason.contains("VETOES 2 carried, 4 ended, fingerprint "),
        "{reason}"
    );
    // The vetoes' fingerprint in the prompt is the one the screen prints.
    let fp = reason
        .split("VETOES 2 carried, 4 ended, fingerprint ")
        .nth(1)
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .trim();
    assert!(screen.text().contains(fp), "{fp} not on the screen");

    // The same with the active signer key changed too (a body no plan makes in this
    // part): even in short the warning block does not fit, and the screen says so.
    let (lower, time, base_epoch, vetoes, mut state) = change_of(&body);
    state.signer = HybridSecret::from_seed(&P, &[0x58; 32])
        .unwrap()
        .public()
        .clone();
    state.signer_gen += 1;
    let state_hash = state.hash(&P);
    let (change_type, change) = Change::Reroot {
        lower,
        time,
        base_epoch,
        vetoes,
        state: Box::new(state),
    }
    .encode();
    let bigger = Body {
        change_type,
        change,
        state_hash,
        ..body.clone()
    };
    let shown = review(&P, &m, &bigger.encode(), Some(&a.record())).expect("offered");
    let screen = Screen::of(&P, &m, &bigger, &shown, "form");
    assert!(
        !screen.prompt_fits(),
        "{} characters",
        screen.prompt_head().chars().count()
    );
}

/// The switch's plan line makes the standby active, `signer_gen` one up and the next key
/// the standby; the retiring re-root's line takes a brand-new key only: one a state this
/// machine held named as a signer key (the standby here) is refused.
#[test]
fn the_switch_and_the_brand_new_key_are_plan_lines() {
    let (a, b) = (SoftKey::new(0x61), SoftKey::new(0x62));
    let (st, m) = network(&[&a, &b]);
    let dir = scratch("signer-lines");
    let line = |k: &k5control::state::HybridPublic| {
        super::super::standby::public_line(&super::super::standby::public_bytes(k))
    };
    let next = HybridSecret::from_seed(&P, &[0x59; 32])
        .unwrap()
        .public()
        .clone();
    fs::write(dir.join("next.public"), line(&next)).unwrap();
    fs::write(dir.join("standby.public"), line(&st.standby)).unwrap();
    // A switch names the old signer's machine: alone, the line is refused.
    fs::write(dir.join("p"), "signer switch next.public\n").unwrap();
    let why = read_plan(&P, &dir.join("p"), &m).unwrap_err().msg;
    assert!(why.contains("names the old signer's machine"), "{why}");
    let sig = st.members.iter().find(|x| x.role == 5).unwrap().peer_id;
    // Kept: in the state, and said in the warning block of the screen and the prompt.
    fs::write(dir.join("p"), "signer switch next.public sig keep\n").unwrap();
    let kept = read_plan(&P, &dir.join("p"), &m).unwrap();
    let body = build(&P, &m, &kept.edits, 5, false, 0).unwrap();
    let (_, _, _, _, new) = change_of(&body);
    assert!(new.members.iter().any(|x| x.peer_id == sig));
    let shown = review(&P, &m, &body.encode(), None).unwrap();
    let screen = Screen::of(&P, &m, &body, &shown, "form");
    assert!(screen.text().contains("KEEPS sig"), "{}", screen.text());
    assert!(
        screen.prompt_head().contains("KEEPS sig"),
        "{}",
        screen.prompt_head()
    );
    // Named: removed in the same re-root (control §5.3 L388, row CN182), and no warning.
    fs::write(dir.join("p"), "signer switch next.public sig\n").unwrap();
    let plan = read_plan(&P, &dir.join("p"), &m).unwrap();
    assert_eq!(
        plan.edits,
        vec![Edit::SignerSwitch {
            next: next.clone(),
            old: sig,
            keep: false
        }]
    );
    let body = build(&P, &m, &plan.edits, 5, false, 0).unwrap();
    let (_, _, _, _, new) = change_of(&body);
    assert_eq!(new.signer, st.standby);
    assert_eq!(new.signer_gen, st.signer_gen + 1);
    assert_eq!(new.standby, next);
    assert!(
        !new.members.iter().any(|x| x.peer_id == sig),
        "the old signer's machine stays"
    );
    assert!(new.removed.contains(&sig));
    let shown = review(&P, &m, &body.encode(), None).unwrap();
    same_difference(&plan.edits, &shown).expect("the screen's change is the plan's");
    assert!(
        !Screen::of(&P, &m, &body, &shown, "form")
            .text()
            .contains("KEEPS")
    );
    fs::write(dir.join("p"), "signer new standby.public\n").unwrap();
    let why = read_plan(&P, &dir.join("p"), &m).unwrap_err().msg;
    assert!(why.contains("brand-new"), "{why}");
    fs::write(dir.join("p"), "signer new next.public\n").unwrap();
    let plan = read_plan(&P, &dir.join("p"), &m).unwrap();
    let body = build(&P, &m, &plan.edits, 5, false, 0).unwrap();
    let (_, _, _, _, new) = change_of(&body);
    assert_eq!(
        (new.signer.clone(), new.standby.clone()),
        (next, st.standby.clone())
    );
    let _ = fs::remove_dir_all(&dir);
}

/// Two ordinary bodies on `m`'s head, each approved by `keys` (by index) and co-signed:
/// a lease change and the removal of the member `alpha`, a fork's two halves.
pub(crate) fn fork_halves(m: &Machine, keys: &[&SoftKey]) -> (Vec<u8>, Vec<u8>) {
    let admin = m.log().state().admin.clone();
    let alpha = m
        .log()
        .state()
        .members
        .iter()
        .find(|x| name_text(&x.name) == "alpha")
        .unwrap()
        .peer_id;
    let mut leases = crate::tools::network::DEFAULT_LEASES;
    leases[3] = 1_200;
    let half = |change: Change| {
        let body = crate::tools::approve::body_on_head(&P, m, &change).unwrap();
        let digest = body.approval_digest(&P);
        let mut approvals: Vec<Approval> = keys
            .iter()
            .map(|k| {
                let i = admin.iter().position(|r| r == &k.record()).unwrap();
                Approval::Indexed(i as u8, k.sign_digest(&digest))
            })
            .collect();
        approvals.sort_by_key(|a| match a {
            Approval::Indexed(i, _) => *i,
            Approval::Keyed(..) => u8::MAX,
        });
        let mut e = SignedEntry {
            body,
            approvals,
            device_sig: None,
            cosign: None,
        };
        cosign(&mut e);
        e.encode()
    };
    (half(Change::SetLeases(leases)), half(Change::Remove(alpha)))
}

/// A re-root that ends a freeze (control §4.2, ruled (a)). Both halves given at once (a
/// `FORK_PROOF`): the head stays at the fork's parent `B`, the re-root is built there and
/// nowhere else (`--on` refused), follows neither body, and is applied. The halves given
/// one after the other: the head is one entry further, on the first; the re-root is built
/// on that head by default, or on the other branch's head by its fingerprint (`--on`),
/// and each is applied. Every screen and prompt says it ends the freeze, both bodies,
/// which branch it follows, and the removal on the second body (alpha), which stays in
/// force; `--on` that names no head is refused, and so is `--on` on a log not frozen.
#[test]
fn a_reroot_ends_a_freeze_on_the_parent_or_on_a_branch_head() {
    let (a, b) = (SoftKey::new(0x61), SoftKey::new(0x62));
    let edits = [Edit::HoldOne(172_800)];
    let (_, plain) = network(&[&a, &b]);
    let parent = plain.log().head();
    let (x, y) = fork_halves(&plain, &[&a, &b]);
    let id = |e: &[u8]| SignedEntry::decode(e).unwrap().body.entry_id(&P);
    let (xi, yi) = (id(&x), id(&y));
    let why = build_on(&P, &plain, &edits, 5, false, 1, Some("0000")).unwrap_err();
    assert!(why.contains("is not frozen"), "{why}");
    let says = |m: &Machine, body: &Body, follows: &str| {
        let (screen, prompt) = screen_and_prompt(m, body, &a.record()).unwrap();
        for text in [&screen, &prompt] {
            for said in [
                "ENDS THE FREEZE at the fork on".to_string(),
                entry_fp(&P, &xi),
                entry_fp(&P, &yi),
                follows.to_string(),
                "removals on either branch stay in force (§4.3): alpha".to_string(),
            ] {
                assert!(text.contains(&said), "{said:?} not said: {text}");
            }
        }
    };
    let applies = |mut m: Machine, body: &Body| {
        let did = m.give(&P, &approved(body, &[&a, &b]).encode());
        assert!(matches!(did.as_slice(), [Did::Apply(_), ..]), "{did:?}");
        assert!(m.log().frozen().is_none(), "still frozen");
    };

    // ---- Both halves at once: frozen with the head at B.
    let at_parent = || {
        let (_, mut m) = network(&[&a, &b]);
        let (first, second) = if xi < yi { (&x, &y) } else { (&y, &x) };
        m.give_proof(&P, first, second, None);
        assert_eq!(m.log().frozen(), Some(parent));
        assert_eq!(m.log().head(), parent);
        m
    };
    let m = at_parent();
    let body = build(&P, &m, &edits, 5, false, 1).unwrap();
    assert_eq!(body.prev, parent);
    says(
        &m,
        &body,
        "built on the parent itself: neither body is followed",
    );
    let why = build_on(&P, &m, &edits, 5, false, 1, Some(&entry_fp(&P, &yi))).unwrap_err();
    assert!(why.contains("the re-root goes there"), "{why}");
    applies(m, &body);

    // ---- One after the other: the head one entry further, on x.
    let further = || {
        let (_, mut m) = network(&[&a, &b]);
        m.give(&P, &x);
        assert_eq!(m.log().head(), xi);
        m.give(&P, &y);
        assert_eq!(m.log().frozen(), Some(parent));
        assert_eq!(m.log().head(), xi, "the stated limit: one entry further");
        m
    };
    let m = further();
    let own = build(&P, &m, &edits, 5, false, 1).unwrap();
    assert_eq!(own.prev, xi);
    says(
        &m,
        &own,
        &format!(
            "built on this machine's own branch (body {})",
            entry_fp(&P, &xi)
        ),
    );
    let named = build_on(&P, &m, &edits, 5, false, 1, Some(&entry_fp(&P, &xi))).unwrap();
    assert_eq!(named.prev, xi, "its own head, named");
    let other = build_on(
        &P,
        &m,
        &edits,
        5,
        false,
        1,
        Some(&entry_fp(&P, &yi).to_uppercase().replace(' ', "")),
    )
    .unwrap();
    assert_eq!(other.prev, yi);
    says(
        &m,
        &other,
        &format!("built on ANOTHER branch (body {})", entry_fp(&P, &yi)),
    );
    let why = build_on(&P, &m, &edits, 5, false, 1, Some("0000 1111")).unwrap_err();
    assert!(why.contains("names no head"), "{why}");
    let why = build_on(&P, &m, &edits, 5, false, 1, Some(&entry_fp(&P, &parent))).unwrap_err();
    assert!(
        why.contains("names no head"),
        "the parent is no head now: {why}"
    );
    applies(m, &own);
    applies(further(), &other);
}
