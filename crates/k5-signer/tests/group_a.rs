//! The reference's record of job 78's group A (`vectors/control/ref/node/
//! audit78-group-a.json`): the rows the SIGNER decides. (CN93's signer side is in
//! `tests/base_epoch.rs`.)
//!
//! **How strong each tie to the record is.**
//! - **The world is the record's own.** Every signer here starts from the three signed
//!   entries the record gives (`e0`, `e1`, `add-hub2`); its head must be the record's
//!   `p0`.
//! - **CN119, on the record's own entry id.** The reinstate is built here on `p0` with
//!   the harness's test keys; its `entry_id` must be the record's `reinstate_entry`, so
//!   the body (the network, epoch 3, `p0` as `prev`, the change, the state's hash after
//!   it) is the reference's to the byte. The two re-roots stand on it, as the record's
//!   `reroots_prev` says; the record gives no id for them, so they are tied by their
//!   codes only.
//! - **C9.2 and C5.18, by outcome only.** The record describes each input in words and
//!   gives codes. Each input is BUILT here from those words; where the words leave a
//!   choice it is written at the test. Such a row shows the rule is the record's; it
//!   does not show the two implementations agree on one invite's or one entry's bytes.

#[path = "../../k5-roster/tests/judge/mod.rs"]
mod judge;

use judge::json::{self, Json};
use judge::{CoSigner, P, Token, hybrid, hybrid_sign, signed_entry};
use k5control::entry::{Approval, Body, Change, SignedEntry};
use k5control::objects::Invite;
use k5control::sig::FreshBytes;
use k5control::state::State;
use k5roster::reroot::{Did, Machine};
use k5signer::{Code, Event, InviteRefusal, Records, Signer, Via};

struct Zeros;

impl FreshBytes for Zeros {
    fn fill(&mut self, out: &mut [u8; 32]) {
        *out = [0; 32];
    }
}

fn record() -> Json {
    json::vector("node/audit78-group-a")
}

fn row(id: &str) -> Json {
    record()
        .get("rows")
        .list()
        .iter()
        .find(|r| r.get("id").text() == id)
        .unwrap_or_else(|| panic!("no row {id}"))
        .clone()
}

fn name_bytes(name: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[..name.len()].copy_from_slice(name.as_bytes());
    out
}

/// The record's world at `p0`.
struct At {
    network: [u8; 32],
    p0: [u8; 32],
    p0_epoch: u64,
    hub: [u8; 16],
    chain: Vec<SignedEntry>,
}

fn at_p0() -> At {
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
    let machine = Machine::start(&P, chain.clone(), None).expect("the record's chain");
    let at = At {
        network: world.get("network_id").array(),
        p0: p0.get("entry_id").array(),
        p0_epoch: p0.get("epoch").number(),
        hub: machine.log().state().hubs[0].peer_id,
        chain,
    };
    assert_eq!(machine.log().head(), at.p0, "the record's p0");
    assert_eq!(machine.log().head_epoch(), at.p0_epoch);
    at
}

/// A signer that holds the record's chain; caught up from a hub if `caught_up`.
fn signer(at: &At, caught_up: bool) -> Signer {
    let machine = Machine::start(&P, at.chain.clone(), None).expect("the record's chain");
    let mut signer = Signer::start(machine, Some(Records::default()), 1000);
    if caught_up {
        assert_eq!(
            signer.hub_answers(&P, at.hub, at.p0, &[]),
            [Event::CaughtUp]
        );
    }
    signer
}

/// A two-token re-root (tokA and tokB, by key record) on `prev` whose state is `state`,
/// `base_epoch` 0, with the co-signature of `cosigner` if one is given.
fn reroot(at: &At, prev: [u8; 32], epoch: u64, state: &State, cosigner: Option<u8>) -> SignedEntry {
    let change = Change::Reroot {
        lower: false,
        time: 1000,
        base_epoch: 0,
        vetoes: Vec::new(),
        state: Box::new(state.clone()),
    };
    let (change_type, bytes) = change.encode();
    let body = Body {
        network_id: at.network,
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
    if let Some(seed) = cosigner {
        entry.cosign = Some(hybrid_sign(
            &hybrid(seed),
            b"k5r cosign",
            &entry.cosign_object(),
        ));
    }
    entry
}

/// An ordinary entry on `prev`, approved by tokA and tokB, as it is submitted.
fn ordinary(at: &At, parent: &State, prev: [u8; 32], epoch: u64, change: &Change) -> Vec<u8> {
    let (change_type, bytes) = change.encode();
    let body = Body {
        network_id: at.network,
        epoch,
        prev,
        change_type,
        change: bytes,
        state_hash: judge::state_after(parent, change).hash(&P),
    };
    let mut entry = signed_entry(parent, body, &[Token::A, Token::B], None, CoSigner::Active);
    entry.cosign = None;
    entry.encode()
}

/// CN119 (§3.6 "Across a re-root"; §4.3): the signer co-signs a reinstate on `p0` that
/// lists the notice id `7c…`, so the lifted list of its state at its head holds it. A
/// re-root on that entry whose state leaves the id out is refused, `SUBMIT_RESULT` 3;
/// the same re-root with the id in its state is co-signed.
#[test]
fn cn119_a_reroot_that_leaves_out_a_lifted_id_is_refused() {
    let r = row("CN119");
    let at = at_p0();
    let mut signer = signer(&at, true);
    let key = hybrid(0x24);
    let state = signer.machine().log().state().clone();
    assert!(state.lifted.is_empty(), "nothing is lifted at p0");
    let id: [u8; 8] = [0x7c; 8];
    let change = Change::Reinstate(vec![id]);
    let reinstate = ordinary(&at, &state, at.p0, at.p0_epoch + 1, &change);
    let answer = signer.submit(&P, &key, &mut Zeros, &reinstate, Via::Network);
    assert_eq!(u64::from(answer.code as u8), r.get("reinstate").number());
    assert_eq!(answer.code, Code::Accepted);
    // The body is the reference's, to the byte: the same entry id.
    let reinstate_id: [u8; 32] = r.get("reinstate_entry").array();
    assert_eq!(answer.entry_id, Some(reinstate_id), "the record's entry");
    assert_eq!(signer.machine().log().head(), reinstate_id);
    assert_eq!(
        signer.machine().log().head_epoch(),
        r.get("reinstate_epoch").number()
    );
    let lifted: Vec<[u8; 8]> = r
        .get("signers_lifted_list_at_its_head")
        .list()
        .iter()
        .map(|v| v.array())
        .collect();
    let with = signer.machine().log().state().clone();
    assert_eq!(with.lifted, lifted, "the signer's lifted list at its head");
    assert_eq!(lifted, [id]);
    // The two re-roots stand on the reinstate.
    let prev: [u8; 32] = r.get("reroots_prev").array();
    assert_eq!(prev, reinstate_id);
    let epoch = at.p0_epoch + 2;
    let mut without = with.clone();
    without.lifted.clear();
    let before = signer.records().clone();
    let first = reroot(&at, prev, epoch, &without, None).encode();
    let answer = signer.submit(&P, &key, &mut Zeros, &first, Via::Network);
    assert_eq!(
        u64::from(answer.code as u8),
        r.get("without_the_id").number(),
        "the re-root whose state leaves the id out"
    );
    assert_eq!(answer.code, Code::BadChange);
    assert_eq!(signer.records(), &before, "nothing saved for that position");
    let second = reroot(&at, prev, epoch, &with, None).encode();
    let answer = signer.submit(&P, &key, &mut Zeros, &second, Via::Network);
    assert_eq!(
        u64::from(answer.code as u8),
        r.get("with_the_id").number(),
        "the same re-root with the id in its state"
    );
    assert_eq!(answer.code, Code::Accepted);
}

/// The invite of C9.2's words: `invite_id` `1a…`, `nonce` `6e…`, for delta at
/// 198.18.0.50 and 2001:2:0:50::1, issued by alpha at the signer's head epoch. **The
/// record's words do not give** `psk_commit`, the role or `life`: here zeros, role 2
/// and 600 s. The signer's checks read none of the three.
fn good_invite(at: &At, state: &State) -> Invite {
    let alpha = state
        .members
        .iter()
        .find(|m| m.name == name_bytes("alpha"))
        .expect("alpha");
    assert_eq!(alpha.role, 1, "alpha is an admin member");
    Invite {
        network_id: at.network,
        invite_id: [0x1a; 8],
        psk_commit: [0; 32],
        name: name_bytes("delta"),
        role: 2,
        v4: [198, 18, 0, 50],
        v6: [0x20, 0x01, 0, 0x02, 0, 0, 0, 0x50, 0, 0, 0, 0, 0, 0, 0, 1],
        life: 600,
        epoch: at.p0_epoch,
        nonce: [0x6e; 16],
        issuer: alpha.peer_id,
        approval: (0, [0; 64]),
        signer_sig: Box::new([0; 3373]),
    }
}

/// The invite's first 234 bytes, approved by tokA over what it now says.
fn approved(state: &State, invite: &mut Invite) -> Vec<u8> {
    let index = state
        .admin
        .iter()
        .position(|record| record == &Token::A.record())
        .expect("tokA is in the admin list") as u8;
    invite.approval = (index, Token::A.sign(b"k5r invite", &invite.approved_part()));
    invite.signed_part()
}

/// C9.2 (§9.1): what the signer co-signs an invite on, each code of `INVITE_SIGNED`
/// compared with the record's. Each bad invite differs from the good one in the one
/// thing named and is approved again by tokA, so that one thing is what is refused;
/// the one whose approval "does not verify" is the good one with one bit of the
/// approval's signature flipped.
#[test]
fn c9_2_what_the_signer_co_signs_an_invite_on() {
    let r = row("C9.2");
    let codes = r.get("codes");
    let at = at_p0();
    let running = signer(&at, true);
    let state = running.machine().log().state().clone();
    let key = hybrid(0x24);
    let member = |name: &str| {
        state
            .members
            .iter()
            .find(|m| m.name == name_bytes(name))
            .unwrap_or_else(|| panic!("no member {name}"))
            .clone()
    };
    let (alpha, bravo) = (member("alpha"), member("bravo"));
    assert_eq!(bravo.role, 2, "bravo is no admin member");
    let code = |signer: &Signer, bytes: &[u8]| -> (u64, bool) {
        match signer.cosign_invite(&P, &key, &mut Zeros, bytes) {
            Ok(whole) => {
                let invite = Invite::decode(&whole).expect("an invite");
                let s = signer.machine().log().state();
                invite
                    .verify(&P, &s.admin, &s.signer)
                    .expect("both signatures verify");
                (0, true)
            }
            Err(refusal) => (u64::from(refusal.code()), false),
        }
    };
    let changed = |change: &dyn Fn(&mut Invite)| {
        let mut invite = good_invite(&at, &state);
        change(&mut invite);
        approved(&state, &mut invite)
    };
    let good = changed(&|_| ());
    assert_eq!(good.len(), 234);
    let (c, cosigned) = code(&running, &good);
    assert_eq!(c, codes.get("good").number(), "the good one");
    assert_eq!(
        cosigned,
        matches!(r.get("the_good_invite_cosigned"), Json::Bool(true))
    );
    let mut flipped = good.clone();
    flipped[233] ^= 1;
    let mut v6_in_alphas = alpha.v6;
    v6_in_alphas[15] ^= 0x10;
    let cases: [(&str, Vec<u8>); 7] = [
        ("another network", changed(&|i| i.network_id[0] ^= 1)),
        ("an approval that does not verify", flipped),
        (
            "issuer bravo (role 2)",
            changed(&|i| i.issuer = bravo.peer_id),
        ),
        ("name alpha's", changed(&|i| i.name = alpha.name)),
        ("v4 alpha's", changed(&|i| i.v4 = alpha.v4)),
        ("v6 in alpha's /64", changed(&|i| i.v6 = v6_in_alphas)),
        (
            "epoch above the signer's head",
            changed(&|i| i.epoch = at.p0_epoch + 1),
        ),
    ];
    for (name, bytes) in &cases {
        let (c, cosigned) = code(&running, bytes);
        assert_eq!(c, codes.get(name).number(), "{name}");
        assert!(!cosigned, "{name}");
        assert_ne!(c, 0, "{name}");
    }
    // The good one, to a signer that has started and not caught up.
    let starting = signer(&at, false);
    assert_eq!(
        starting.cosign_invite(&P, &key, &mut Zeros, &good),
        Err(InviteRefusal::NotCaughtUp)
    );
    assert_eq!(
        u64::from(InviteRefusal::NotCaughtUp.code()),
        codes.get("the signer not caught up").number()
    );
    // The record's nine codes, and no other: every one was compared above.
    let Json::Object(all) = codes else {
        panic!("codes");
    };
    assert_eq!(all.len(), 9);
}

/// C5.18 (§5.2): the running signer (key s1) is given the standby switch, a two-token
/// re-root at `p0` whose state names s2 active with gen 2, co-signed by s2. It applies
/// it and stops: no heartbeat in 130 seconds, an ordinary submission gets
/// `SUBMIT_RESULT` 8, an `INVITE_SIGN` gets `INVITE_SIGNED` 1, and nothing is signed.
/// **The record's words do not give** the switch's next standby key (here the test key
/// of seed 61) or which ordinary entry is submitted (here a lease change on the
/// switch). The record's alarm "not the signer" is the node's line; at this crate it is
/// [`Signer::not_signer`].
#[test]
fn c5_18_a_signer_whose_key_is_no_longer_active_signs_nothing() {
    let r = row("C5.18");
    let at = at_p0();
    let mut signer = signer(&at, true);
    let key = hybrid(0x24);
    let state = signer.machine().log().state().clone();
    assert_eq!(state.signer.ed, key.public().ed, "s1 is active at p0");
    assert_eq!(
        state.standby.ed,
        hybrid(0x25).public().ed,
        "s2 is the standby"
    );
    assert_eq!(state.signer_gen, 1);
    // While it is the signer its heartbeats come: what "none after" is measured against.
    let beats = |events: &[Event]| {
        events
            .iter()
            .filter(|e| matches!(e, Event::Heartbeat(_)))
            .count()
    };
    assert!(beats(&signer.tick(&P, &key, &mut Zeros, 61)) > 0);
    let mut switched = state.clone();
    switched.signer = hybrid(0x25).public().clone();
    switched.standby = hybrid(0x61).public().clone();
    switched.signer_gen = 2;
    let switch = reroot(&at, at.p0, at.p0_epoch + 1, &switched, Some(0x25));
    let switch_id = switch.body.entry_id(&P);
    let events = signer.delivered(&P, at.hub, &switch.encode());
    let applied = events
        .iter()
        .any(|e| matches!(e, Event::Machine(Did::Apply(id)) if *id == switch_id));
    assert_eq!(
        applied,
        matches!(r.get("applied"), Json::Bool(true)),
        "{events:?}"
    );
    assert_eq!(signer.machine().log().head(), switch_id);
    // The state names another key as active: until its host says whether it holds that
    // key it signs nothing (control §5.2, draft 126). This machine holds s1 alone.
    assert!(signer.key_changed() && !signer.not_signer());
    assert!(!signer.heartbeat_due());
    signer.holds_key(false);
    assert!(signer.not_signer(), "the record's alarm: not the signer");
    assert_eq!(lines(r.get("alarms")), ["not the signer"]);
    // 130 seconds: no heartbeat.
    let after = signer.tick(&P, &key, &mut Zeros, 130);
    assert_eq!(
        beats(&after) as u64,
        r.get("heartbeats_after").number(),
        "{after:?}"
    );
    assert!(!signer.heartbeat_due());
    // An ordinary submission on its head: 8, and nothing is saved or signed.
    let before = signer.records().clone();
    let mut leases = switched.leases;
    leases[0] += 1;
    let body = ordinary(
        &at,
        &switched,
        switch_id,
        at.p0_epoch + 2,
        &Change::SetLeases(leases),
    );
    let answer = signer.submit(&P, &key, &mut Zeros, &body, Via::Network);
    assert_eq!(u64::from(answer.code as u8), r.get("submit").number());
    assert_eq!(answer.code, Code::NotCaughtUp);
    assert!(answer.entry.is_none());
    assert_eq!(signer.records(), &before, "no signature made");
    // An INVITE_SIGN: 1.
    let mut invite = good_invite(&at, &switched);
    invite.epoch = at.p0_epoch + 1;
    let bytes = approved(&switched, &mut invite);
    let refused = signer
        .cosign_invite(&P, &key, &mut Zeros, &bytes)
        .expect_err("no invite is co-signed");
    assert_eq!(u64::from(refused.code()), r.get("invite").number());
}

fn lines(value: &Json) -> Vec<String> {
    value.list().iter().map(|l| l.text().to_string()).collect()
}
