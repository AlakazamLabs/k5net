//! The approver's checks (§1 "A token shows what it signs, from its own copy of the
//! roster"; C23; rows CN70, CN71 and CN54's last part), on a device that holds the
//! tier-1 chain.

mod judge;

use judge::{P, Token, World};
use k5control::apply::apply;
use k5control::entry::{Body, CarriedVeto, Change};
use k5control::objects::{Heartbeat, Invite, Notice, Pass, Veto};
use k5control::sig::token_digest;
use k5control::state::{Rule, State};
use k5roster::approve::{KeyPlace, Line, Object, Refused, Shown, review, review_object};
use k5roster::log::Outcome;
use k5roster::notice::{NoticeRefusal, Unsigned};
use k5roster::reroot::{Did, Machine, Refusal};

const AB: &[Token] = &[Token::A, Token::B];

fn device() -> (Machine, World) {
    let world = World::new();
    let machine = Machine::start(&P, world.chain.clone(), None).expect("a machine");
    (machine, world)
}

/// A body on the device's head with this change and this state after it.
fn body_with(machine: &Machine, change: &Change, state_hash: [u8; 32]) -> Body {
    let (change_type, bytes) = change.encode();
    Body {
        network_id: machine.log().network_id(),
        epoch: machine.log().head_epoch() + 1,
        prev: machine.log().head(),
        change_type,
        change: bytes,
        state_hash,
    }
}

/// An ordinary body on the device's head, with the right `state_hash`.
fn ordinary(machine: &Machine, change: &Change) -> Body {
    let after = apply(&P, machine.log().state(), change).expect("the change applies");
    body_with(machine, change, after.hash(&P))
}

/// A re-root body on the device's head to `state`, listing no veto.
fn reroot(machine: &Machine, state: &State) -> Body {
    reroot_listing(machine, state, Vec::new())
}

/// A re-root body on the device's head to `state`, listing `vetoes`.
fn reroot_listing(machine: &Machine, state: &State, vetoes: Vec<CarriedVeto>) -> Body {
    let change = Change::Reroot {
        lower: false,
        time: 1000,
        base_epoch: machine.log().last_reroot_epoch(),
        vetoes,
        state: Box::new(state.clone()),
    };
    body_with(machine, &change, state.hash(&P))
}

fn shown(machine: &Machine, body: &Body) -> Shown {
    review(&P, machine, &body.encode(), Some(&Token::A.record())).expect("it is offered")
}

/// The device accepts `body` approved by tokA and tokB and co-signed.
fn accept(machine: &mut Machine, body: Body) {
    let id = body.entry_id(&P);
    let parent = machine.log().state().clone();
    let signed = judge::signed_entry(&parent, body, AB, None, judge::CoSigner::Active);
    let did = machine.give(&P, &signed.encode());
    assert_eq!(machine.log().head(), id, "the entry is accepted: {did:?}");
}

#[test]
fn cn70_a_body_that_is_not_on_the_devices_head_is_refused_with_nothing_to_sign() {
    let (machine, world) = device();
    let mut leases = machine.log().state().leases;
    leases[3] = 600;
    let mut body = ordinary(&machine, &Change::SetLeases(leases));
    // On the head: offered, and the digest is the device's own, from the whole body.
    let ok = shown(&machine, &body);
    assert_eq!(ok.digest, body.approval_digest(&P));
    assert_eq!(ok.entry_id, body.entry_id(&P));
    assert!(ok.warning.is_empty());
    assert_eq!(
        ok.lines,
        [Line::Leases(machine.log().state().leases, leases)]
    );
    // On the entry before the head: refused.
    body.prev = world.chain[0].body.entry_id(&P);
    assert_ne!(body.prev, machine.log().head());
    assert_eq!(
        review(&P, &machine, &body.encode(), None),
        Err(Refused::NotOnHead)
    );
    // Another network's.
    let mut other = ordinary(&machine, &Change::SetLeases(leases));
    other.network_id[0] ^= 1;
    assert_eq!(
        review(&P, &machine, &other.encode(), None),
        Err(Refused::Network)
    );
    // Not a body at all.
    assert!(matches!(
        review(&P, &machine, &body.encode()[..40], None),
        Err(Refused::Malformed(_))
    ));
}

#[test]
fn what_is_shown_is_computed_from_the_devices_own_state() {
    let (machine, world) = device();
    let own = machine.log().state().clone();
    // A removal: the name and role shown are the device's own; the body carries only
    // the peer_id, so nothing supplied alongside can change them (CN70's second part:
    // `review` takes no names).
    let bravo = world.id_in(&own, "bravo");
    let record = own
        .members
        .iter()
        .find(|m| m.peer_id == bravo)
        .expect("bravo");
    let got = shown(&machine, &ordinary(&machine, &Change::Remove(bravo)));
    let [Line::Removed(who)] = got.lines.as_slice() else {
        panic!("one removal: {:?}", got.lines);
    };
    assert_eq!(
        (who.peer_id, who.name, who.role, who.hub, who.listed),
        (bravo, Some(record.name), Some(record.role), false, true)
    );
    // A `state_hash` that is not what the device computes: refused (§1 step 3).
    let mut wrong = ordinary(&machine, &Change::Remove(bravo));
    wrong.state_hash[0] ^= 1;
    assert_eq!(
        review(&P, &machine, &wrong.encode(), None),
        Err(Refused::StateHash)
    );
    // A change that does not apply to its state (a member it does not list).
    let nobody = body_with(&machine, &Change::Remove([0xEE; 16]), own.hash(&P));
    assert_eq!(
        review(&P, &machine, &nobody.encode(), None),
        Err(Refused::Change)
    );
}

#[test]
fn cn71_a_reroot_shows_authority_first() {
    let (machine, mut world) = device();
    let own = machine.log().state().clone();
    assert_eq!(own.policy.routine_need, 2, "the tier-1 network needs two");
    let new_key = [Token::C, Token::D]
        .into_iter()
        .map(Token::record)
        .find(|k| !own.admin.contains(k))
        .expect("a token the network does not list");
    let delta = world.member("delta", "kd");
    let allow_all = Rule {
        from_kind: 0,
        from: [0; 16],
        to_kind: 0,
        to: [0; 16],
        proto: 0,
        port_lo: 0,
        port_hi: 65535,
    };
    let mut new = apply(&P, &own, &Change::AddMember(Box::new(delta.clone()))).expect("added");
    new.admin.push(new_key);
    new.admin.sort_unstable();
    new.policy.routine_need = 1;
    new.rules.push(allow_all);
    let got = shown(&machine, &reroot(&machine, &new));
    // The warning block: the key, the counts, the policy before and after, the time.
    assert_eq!(
        got.warning,
        [
            Line::KeyAdded {
                key: new_key,
                this_device: false
            },
            Line::KeyCount {
                before: own.admin.len(),
                after: own.admin.len() + 1
            },
            Line::Policy {
                before: own.policy,
                after: new.policy
            },
            Line::Time {
                time: 1000,
                est: machine.time().1,
                lower: false
            },
        ]
    );
    // Then the member and the rule, and nothing else.
    assert_eq!(
        got.lines,
        [
            Line::MemberAdded(Box::new(delta)),
            Line::RuleAdded(allow_all)
        ]
    );
    // A re-root that drops this device's own key says so.
    let mut without_me = own.clone();
    without_me.admin.retain(|k| k != &Token::A.record());
    assert_ne!(without_me.admin, own.admin, "tokA is listed");
    let got = shown(&machine, &reroot(&machine, &without_me));
    assert_eq!(
        got.warning[..2],
        [
            Line::KeyDropped {
                key: Token::A.record(),
                this_device: true
            },
            Line::KeyCount {
                before: own.admin.len(),
                after: own.admin.len() - 1
            },
        ]
    );
    assert!(got.lines.is_empty());
}

/// A suspension notice against `peer`, approved by `tokens`.
fn notice(machine: &Machine, id: [u8; 8], peer: [u8; 16], tokens: &[Token]) -> Notice {
    let mut notice = Notice {
        network_id: machine.log().network_id(),
        notice_id: id,
        peer_id: peer,
        epoch: machine.log().last_reroot_epoch(),
        approvals: Vec::new(),
    };
    let object = notice.signed_part();
    notice.approvals = tokens
        .iter()
        .map(|t| (t.record(), t.sign(b"k5r suspend", &object)))
        .collect();
    notice.approvals.sort();
    notice
}

#[test]
fn cn71_a_reinstate_names_the_machine_of_a_notice_the_device_holds() {
    let (mut machine, world) = device();
    let own = machine.log().state().clone();
    let bravo = world.id_in(&own, "bravo");
    let held = [0x77; 8];
    let did = machine.give_notice(&P, &notice(&machine, held, bravo, AB).encode(), None);
    assert_eq!(
        machine
            .notices()
            .iter()
            .map(|n| n.notice_id)
            .collect::<Vec<_>>(),
        [held],
        "the notice is in force: {did:?}"
    );
    let unknown = [0x78; 8];
    let got = shown(
        &machine,
        &ordinary(&machine, &Change::Reinstate(vec![held, unknown])),
    );
    let [
        Line::Lifted {
            notice_id: first,
            machine: Some(who),
        },
        Line::Lifted {
            notice_id: second,
            machine: None,
        },
    ] = got.lines.as_slice()
    else {
        panic!("two lifts, the second unknown: {:?}", got.lines);
    };
    assert_eq!((*first, *second), (held, unknown));
    let record = own
        .members
        .iter()
        .find(|m| m.peer_id == bravo)
        .expect("bravo");
    assert_eq!((who.peer_id, who.name), (bravo, Some(record.name)));
}

/// Control §3.4: a key replacement (`0x04`) of a machine under a suspension this device
/// holds ends that suspension, and the device says so plainly, in the warning block,
/// before it signs. One of a machine with no suspension warns of none.
#[test]
fn a_key_replacement_says_the_suspension_it_ends() {
    let (mut machine, world) = device();
    let own = machine.log().state().clone();
    let bravo = world.id_in(&own, "bravo");
    let held = [0x79; 8];
    machine.give_notice(&P, &notice(&machine, held, bravo, AB).encode(), None);
    assert_eq!(machine.notices().len(), 1, "the notice is in force");
    let rekey = |state: &State, who: [u8; 16]| {
        let mut record = state
            .members
            .iter()
            .find(|m| m.peer_id == who)
            .expect("the member")
            .clone();
        record.device = judge::hybrid(0x2F).public().clone();
        record.peer_id = k5control::state::peer_id(&P, &record.device);
        Change::ReplaceMemberKey(who, Box::new(record))
    };
    let got = shown(&machine, &ordinary(&machine, &rekey(&own, bravo)));
    let ended: Vec<_> = got
        .warning
        .iter()
        .filter_map(|l| match l {
            Line::SuspensionEnds { notice_id, machine } => Some((*notice_id, machine.peer_id)),
            _ => None,
        })
        .collect();
    assert_eq!(ended, vec![(held, bravo)], "{:?}", got.warning);
    let alpha = world.id_in(&own, "alpha");
    let got = shown(&machine, &ordinary(&machine, &rekey(&own, alpha)));
    assert!(
        !got.warning
            .iter()
            .any(|l| matches!(l, Line::SuspensionEnds { .. })),
        "no suspension of alpha: {:?}",
        got.warning
    );
}

#[test]
fn cn54_a_reroot_that_leaves_out_a_lift_is_refused() {
    let (mut machine, _) = device();
    let lifted = [0x79; 8];
    let body = ordinary(&machine, &Change::Reinstate(vec![lifted]));
    accept(&mut machine, body);
    let own = machine.log().state().clone();
    assert_eq!(own.lifted, [lifted]);
    // The re-root's state carries the lift: offered.
    shown(&machine, &reroot(&machine, &own));
    // It leaves the id out: the device refuses to sign.
    let mut without = own.clone();
    without.lifted.clear();
    assert_eq!(
        review(&P, &machine, &reroot(&machine, &without).encode(), None),
        Err(Refused::MissingLift(lifted))
    );
}

#[test]
fn a_reroot_that_leaves_out_a_veto_in_force_is_refused() {
    // §4.3 (draft 46): a re-root lists every veto in force whose two keys its admin
    // list keeps; the device checks that against the vetoes it holds itself.
    let (mut machine, _) = device();
    let (a, b) = (Token::A.record(), Token::B.record());
    let mut veto = Veto {
        network_id: machine.log().network_id(),
        base: machine.log().last_reroot(),
        vetoed: b,
        by: a,
        sig: [0; 64],
    };
    veto.sig = Token::A.sign(b"k5r object", &veto.signed_part());
    assert_eq!(machine.give_veto(&P, &veto.encode()), [Did::VetoKept(b)]);
    let own = machine.log().state().clone();
    // Both keys stay and the veto is not listed: refused.
    assert_eq!(
        review(&P, &machine, &reroot(&machine, &own).encode(), None),
        Err(Refused::MissingVeto(b))
    );
    // Listed: offered, and shown in the warning block.
    let carried = CarriedVeto { vetoed: b, by: a };
    let got = shown(&machine, &reroot_listing(&machine, &own, vec![carried]));
    assert!(got.warning.contains(&Line::VetoCarried(carried)));
    // The vetoed key is dropped by the re-root: the veto need not be listed.
    let mut without_b = own.clone();
    without_b.admin.retain(|k| k != &b);
    let got = shown(&machine, &reroot(&machine, &without_b));
    assert_eq!(
        got.warning[0],
        Line::KeyDropped {
            key: b,
            this_device: false
        }
    );
}

#[test]
fn a_reroot_a_machine_refuses_on_its_body_is_not_offered() {
    // §4.3 step 1, by the roster's own check: a re-root that is not above everything
    // this device holds is refused by every machine, so the device offers nothing.
    let (machine, _) = device();
    let own = machine.log().state().clone();
    let mut body = reroot(&machine, &own);
    shown(&machine, &body);
    // Below the head's epoch. (AT the head's epoch the entry_id decides, §4.3 step 1's
    // tie rule, so that would depend on the id.)
    body.epoch = machine.log().head_epoch() - 1;
    assert_eq!(
        review(&P, &machine, &body.encode(), None),
        Err(Refused::AsAMachine(Refusal::NotAbove))
    );
}

#[test]
fn a_reroot_on_the_head_of_a_branch_held_while_frozen() {
    // §1 step 2: "for a re-root: its own head, or the head of a branch it holds while
    // frozen". The way out of a freeze: what is shown is the difference from the state
    // at THAT entry, and the device says it is not its own head.
    let (mut machine, world) = device();
    let e1 = machine.log().head();
    let e1_state = machine.log().state().clone();
    let lease = |seconds: u32| {
        let mut leases = e1_state.leases;
        leases[3] = seconds;
        Change::SetLeases(leases)
    };
    // Its own branch: a lease of 600. Then another body for that position: 700.
    let (mine, other) = (lease(600), lease(700));
    let a = ordinary(&machine, &mine);
    let b = ordinary(&machine, &other);
    let (a_id, b_id) = (a.entry_id(&P), b.entry_id(&P));
    accept(&mut machine, a);
    let signed = judge::signed_entry(&e1_state, b, AB, None, judge::CoSigner::Active);
    let did = machine.give(&P, &signed.encode());
    assert_eq!(
        did,
        [Did::Log(Outcome::Keep(b_id)), Did::Log(Outcome::Freeze(e1))]
    );
    assert_eq!(machine.log().head(), a_id);
    let on_b = apply(&P, &e1_state, &other).expect("applies");
    // A re-root built on the branch's head, to the branch's state with one more rule.
    let rule = Rule {
        from_kind: 0,
        from: [0; 16],
        to_kind: 0,
        to: [0; 16],
        proto: 6,
        port_lo: 22,
        port_hi: 22,
    };
    let mut new = on_b.clone();
    new.rules.push(rule);
    let mut body = reroot(&machine, &new);
    body.prev = b_id;
    let got = shown(&machine, &body);
    assert!(got.on_branch);
    // The difference from the state at b: the rule, and not the lease (b has 700).
    assert_eq!(got.lines, [Line::RuleAdded(rule)]);
    // The same state on the device's own head: not on a branch, and the lease shows.
    let got = shown(&machine, &reroot(&machine, &new));
    assert!(!got.on_branch);
    assert_eq!(
        got.lines,
        [
            Line::Leases(machine.log().state().leases, new.leases),
            Line::RuleAdded(rule)
        ]
    );
    // On e1, which is neither its head nor a branch's head: nothing to sign.
    let mut below = reroot(&machine, &new);
    below.prev = world.chain[1].body.entry_id(&P);
    assert_eq!(below.prev, e1);
    assert_eq!(
        review(&P, &machine, &below.encode(), None),
        Err(Refused::NotOnHead)
    );
    // An ordinary body on the branch's head is not offered: only a re-root is.
    let mut ordinary_on_b = ordinary(&machine, &lease(800));
    ordinary_on_b.prev = b_id;
    assert_eq!(
        review(&P, &machine, &ordinary_on_b.encode(), None),
        Err(Refused::NotOnHead)
    );
}

#[test]
fn a_reroot_shows_the_suspensions_it_ends() {
    // §7: a re-root ends every notice with an approving key that is not in its admin
    // list (and those of an older epoch, against no member, or lifted). The device
    // shows each one it holds in force, in the warning block, by the machine's own rule.
    let (mut machine, world) = device();
    let own = machine.log().state().clone();
    let bravo = world.id_in(&own, "bravo");
    let held = [0x7A; 8];
    machine.give_notice(&P, &notice(&machine, held, bravo, AB).encode(), None);
    assert_eq!(machine.notices().len(), 1);
    let ends = |shown: &Shown| -> Vec<[u8; 8]> {
        shown
            .warning
            .iter()
            .filter_map(|line| match line {
                Line::SuspensionEnds { notice_id, machine } => {
                    assert_eq!(machine.peer_id, bravo);
                    Some(*notice_id)
                }
                _ => None,
            })
            .collect()
    };
    // Both its keys stay, and its epoch is the base_epoch the re-root names: it stays.
    assert!(ends(&shown(&machine, &reroot(&machine, &own))).is_empty());
    // The re-root drops tokB, which approved it: it ends.
    let mut without_b = own.clone();
    without_b.admin.retain(|k| k != &Token::B.record());
    assert_eq!(
        ends(&shown(&machine, &reroot(&machine, &without_b))),
        [held]
    );
    // The re-root names another base_epoch: the notice's epoch is then neither.
    let mut body = reroot(&machine, &own);
    let Change::Reroot {
        lower,
        time,
        base_epoch,
        vetoes,
        state,
    } = body.change(&P).expect("a re-root")
    else {
        panic!("a re-root");
    };
    let other = Change::Reroot {
        lower,
        time,
        base_epoch: base_epoch + 77,
        vetoes,
        state,
    };
    body.change = other.encode().1;
    assert_eq!(ends(&shown(&machine, &body)), [held]);
}

#[test]
fn a_veto_shows_whose_key_it_is_and_is_never_offered_for_the_devices_own() {
    // §1: "a veto shows the key it vetoes by its short form and whose it is (and a
    // device never offers a veto of its own key)". The device is handed the veto's own
    // bytes with no signature and computes the digest itself.
    let (machine, _) = device();
    let (a, b) = (Token::A.record(), Token::B.record());
    let veto = |vetoed, by| Veto {
        network_id: machine.log().network_id(),
        base: machine.log().last_reroot(),
        vetoed,
        by,
        sig: [0; 64],
    };
    let signed = veto(b, a).signed_part();
    let got = review_object(&P, &machine, &signed, &a).expect("offered");
    assert_eq!(got.digest, token_digest(&P, b"k5r object", &signed));
    let Object::Veto { vetoed, by } = got.what else {
        panic!("a veto");
    };
    let tokens = machine
        .log()
        .state()
        .admin
        .iter()
        .filter(|k| matches!(k[0], 1 | 2))
        .count();
    assert_eq!((vetoed.key, vetoed.this_device), (b, false));
    assert_eq!((by.key, by.this_device), (a, true));
    for shown in [vetoed, by] {
        assert!(
            matches!(shown.place, KeyPlace::Token { n, of } if of == tokens && (1..=of).contains(&n)),
            "{:?}",
            shown.place
        );
        assert!(shown.added_by.is_some(), "the entry that added it");
    }
    assert_ne!(vetoed.place, by.place);
    // Its own key: never offered.
    assert_eq!(
        review_object(&P, &machine, &veto(a, b).signed_part(), &a).err(),
        Some(Refused::OwnKey)
    );
    // A veto another key is to sign.
    let stranger = [Token::C, Token::D]
        .into_iter()
        .map(Token::record)
        .find(|k| k != &a && k != &b)
        .expect("a third key");
    assert_eq!(
        review_object(&P, &machine, &signed, &stranger).err(),
        Some(Refused::NotThisDevice)
    );
    // Of another base.
    let mut other = veto(b, a);
    other.base = [9; 32];
    assert_eq!(
        review_object(&P, &machine, &other.signed_part(), &a).err(),
        Some(Refused::VetoBase)
    );
    // The same key twice: not a veto at all.
    assert!(matches!(
        review_object(&P, &machine, &veto(a, a).signed_part(), &a),
        Err(Refused::Malformed(_))
    ));
    // Of a key the base's admin list does not have.
    let unlisted = [Token::C, Token::D]
        .into_iter()
        .map(Token::record)
        .find(|k| !machine.log().state().admin.contains(k))
        .expect("a key the network does not list");
    assert_eq!(
        review_object(&P, &machine, &veto(unlisted, a).signed_part(), &a).err(),
        Some(Refused::VetoKeys)
    );
}

#[test]
fn a_notice_shows_the_machine_and_is_judged_by_the_machines_own_list() {
    let (machine, world) = device();
    let own = machine.log().state().clone();
    let bravo = world.id_in(&own, "bravo");
    let a = Token::A.record();
    let n = notice(&machine, [0x7B; 8], bravo, &[]);
    let signed = n.signed_part();
    let got = review_object(&P, &machine, &signed, &a).expect("offered");
    assert_eq!(got.digest, token_digest(&P, b"k5r suspend", &signed));
    let record = own
        .members
        .iter()
        .find(|m| m.peer_id == bravo)
        .expect("bravo");
    let Object::Notice {
        notice_id,
        machine: shown,
        approvals_needed,
    } = got.what
    else {
        panic!("a notice");
    };
    assert_eq!(notice_id, [0x7B; 8]);
    assert_eq!(
        (shown.peer_id, shown.name, shown.role),
        (bravo, Some(record.name), Some(record.role))
    );
    assert_eq!(approvals_needed, 1, "an ordinary member");
    // Against nobody this device's state lists: the machine's own refusal.
    let nobody = notice(&machine, [0x7C; 8], [0xEE; 16], &[]);
    assert_eq!(
        review_object(&P, &machine, &nobody.signed_part(), &a).err(),
        Some(Refused::Notice(Unsigned::Refused(NoticeRefusal::Target)))
    );
    // Stamped with an epoch above its last re-root's.
    let mut ahead = notice(&machine, [0x7D; 8], bravo, &[]);
    ahead.epoch += 5;
    assert_eq!(
        review_object(&P, &machine, &ahead.signed_part(), &a).err(),
        Some(Refused::Notice(Unsigned::EpochAhead))
    );
    // To be signed by a key that is no token of the admin list.
    let stranger = [Token::C, Token::D]
        .into_iter()
        .map(Token::record)
        .find(|k| !own.admin.contains(k))
        .expect("a key the network does not list");
    assert_eq!(
        review_object(&P, &machine, &signed, &stranger).err(),
        Some(Refused::Notice(Unsigned::Refused(NoticeRefusal::Approvals)))
    );
}

#[test]
fn a_pass_and_an_invite_show_what_they_give() {
    let (machine, world) = device();
    let own = machine.log().state().clone();
    let (bravo, charlie) = (world.id_in(&own, "bravo"), world.id_in(&own, "charlie"));
    let a = Token::A.record();
    let pass = Pass {
        network_id: machine.log().network_id(),
        pass_id: [1; 8],
        epoch: machine.log().last_reroot_epoch(),
        head: machine.log().head(),
        holder: bravo,
        dur: 3_600,
        targets: vec![charlie],
        heartbeat: Heartbeat {
            network_id: machine.log().network_id(),
            signer_gen: own.signer_gen,
            issued: 5_000,
            epoch: machine.log().head_epoch(),
            head: machine.log().head(),
            sig: Box::new([0; 3373]),
        },
        approvals: [(0, [0; 64]), (0, [0; 64])],
    };
    let signed = pass.signed_part();
    let got = review_object(&P, &machine, &signed, &a).expect("offered");
    assert_eq!(got.digest, token_digest(&P, b"k5r pass", &signed));
    let Object::Pass {
        holder,
        targets,
        seconds,
    } = got.what
    else {
        panic!("a pass");
    };
    assert_eq!((holder.peer_id, seconds), (bravo, 3_600));
    assert_eq!(
        targets.iter().map(|t| t.peer_id).collect::<Vec<_>>(),
        [charlie]
    );
    assert!(holder.name.is_some() && targets[0].name.is_some());
    let refused = |change: &dyn Fn(&mut Pass)| {
        let mut other = pass.clone();
        change(&mut other);
        review_object(&P, &machine, &other.signed_part(), &a).err()
    };
    assert_eq!(refused(&|p| p.head = [7; 32]), Some(Refused::NotOnHead));
    assert_eq!(refused(&|p| p.epoch += 1), Some(Refused::PassEpoch));
    assert_eq!(
        refused(&|p| p.holder = [0xEE; 16]),
        Some(Refused::PassHolder)
    );
    assert_eq!(
        refused(&|p| p.targets = vec![[0xEE; 16]]),
        Some(Refused::PassTarget([0xEE; 16]))
    );
    // An invite: the name, role and addresses it gives.
    let mut name = [0u8; 32];
    name[..5].copy_from_slice(b"delta");
    let invite = Invite {
        network_id: machine.log().network_id(),
        invite_id: [2; 8],
        psk_commit: [3; 32],
        name,
        role: 2,
        v4: [198, 18, 0, 9],
        v6: [0x20, 0x01, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9],
        life: 600,
        epoch: machine.log().last_reroot_epoch(),
        nonce: [4; 16],
        issuer: world.id_in(&own, "alpha"),
        approval: (0, [0; 64]),
        signer_sig: Box::new([0; 3373]),
    };
    let signed = invite.approved_part();
    let got = review_object(&P, &machine, &signed, &a).expect("offered");
    assert_eq!(got.digest, token_digest(&P, b"k5r invite", &signed));
    assert_eq!(
        got.what,
        Object::Invite {
            name,
            role: 2,
            v4: invite.v4,
            v6: invite.v6,
            life: 600,
        }
    );
    // Bytes that begin as no object a token approves.
    assert_eq!(
        review_object(&P, &machine, &[0x55, 1, 2, 3], &a).err(),
        Some(Refused::Kind)
    );
}
