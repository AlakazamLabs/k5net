//! The signer co-signs an invite (§9.1): CV8's invite, on the reference's bytes. Handed
//! the invite's first 234 bytes (the invite with its token approval), the signer at e8
//! makes the reference's own 3,607 bytes: the same signature, since the vectors fix
//! ML-DSA's `rnd`.

#[path = "../../k5-roster/tests/judge/mod.rs"]
mod judge;

use judge::json::{self, Json};
use judge::{P, Token, hybrid};
use k5control::entry::SignedEntry;
use k5control::objects::Invite;
use k5control::sig::FreshBytes;
use k5roster::reroot::Machine;
use k5signer::{InviteRefusal, Records, Signer};

struct Zeros;

impl FreshBytes for Zeros {
    fn fill(&mut self, out: &mut [u8; 32]) {
        *out = [0; 32];
    }
}

fn object<'a>(file: &'a Json, name: &str) -> &'a Json {
    file.get("objects")
        .list()
        .iter()
        .find(|o| o.get("name").text() == name)
        .unwrap_or_else(|| panic!("no object {name}"))
}

/// A signer that holds the reference's chain e0 to e8; caught up if `caught_up`.
fn signer_at_e8(caught_up: bool) -> Signer {
    let (cv1, cv2) = (json::vector("tier1/cv1"), json::vector("tier1/cv2"));
    let mut chain =
        vec![SignedEntry::decode(&object(&cv1, "e0").get("signed_entry").bytes()).expect("e0")];
    for n in 1..=8 {
        let bytes = object(&cv2, &format!("e{n}")).get("signed_entry").bytes();
        chain.push(SignedEntry::decode(&bytes).expect("an entry"));
    }
    let machine = Machine::start(&P, chain, None).expect("the reference's chain replays");
    let mut signer = Signer::start(machine, Some(Records::default()), 1000);
    if caught_up {
        let hub = signer.machine().log().state().hubs[0].peer_id;
        let head = signer.machine().log().head();
        signer.hub_answers(&P, hub, head, &[]);
        assert!(signer.caught_up());
    }
    signer
}

#[test]
fn cv8_the_signer_co_signs_the_references_invite_to_the_same_bytes() {
    let whole = object(&json::vector("tier1/cv8-invite"), "inv1")
        .get("invite")
        .bytes();
    assert_eq!(whole.len(), 3_607);
    let key = hybrid(0x24);
    let signer = signer_at_e8(true);
    let made = signer
        .cosign_invite(&P, &key, &mut Zeros, &whole[..234])
        .expect("the invite is co-signed");
    assert_eq!(
        json::hex(&made),
        json::hex(&whole),
        "the reference's 3,607 bytes"
    );
    let invite = Invite::decode(&made).expect("an invite");
    let state = signer.machine().log().state();
    invite
        .verify(&P, &state.admin, &state.signer)
        .expect("both signatures verify");
}

#[test]
fn what_the_signer_does_not_co_sign() {
    let whole = object(&json::vector("tier1/cv8-invite"), "inv1")
        .get("invite")
        .bytes();
    let approved = &whole[..234];
    let key = hybrid(0x24);
    // Before its catch-up it signs nothing.
    assert_eq!(
        signer_at_e8(false).cosign_invite(&P, &key, &mut Zeros, approved),
        Err(InviteRefusal::NotCaughtUp)
    );
    let signer = signer_at_e8(true);
    let refused = |bytes: &[u8]| {
        signer
            .cosign_invite(&P, &key, &mut Zeros, bytes)
            .expect_err("refused")
    };
    // Not 234 bytes; and the whole invite is not what is submitted.
    assert_eq!(refused(&approved[..233]), InviteRefusal::Malformed);
    assert_eq!(refused(&whole), InviteRefusal::Malformed);
    // Another network's.
    let mut other = approved.to_vec();
    other[2] ^= 1;
    assert_eq!(refused(&other), InviteRefusal::Network);
    // A byte the approval covers is changed (the role, offset 106): it no longer
    // verifies. And a broken approval signature.
    let mut other = approved.to_vec();
    other[106] ^= 1;
    assert_eq!(refused(&other), InviteRefusal::Approval);
    let mut other = approved.to_vec();
    other[233] ^= 1;
    assert_eq!(refused(&other), InviteRefusal::Approval);
    // An approval index past the admin list.
    let mut other = approved.to_vec();
    other[169] = 9;
    assert_eq!(refused(&other), InviteRefusal::Approval);
}

#[test]
fn cn146_a_name_or_an_address_that_is_not_free_is_refused_and_a_v6_is_its_slash_64() {
    // Control §9.1 (draft 64): "free" is §3.3's sense. The reference's invite, changed
    // and approved again by token A, so that only the name or the address is at fault.
    let whole = object(&json::vector("tier1/cv8-invite"), "inv1")
        .get("invite")
        .bytes();
    let key = hybrid(0x24);
    let signer = signer_at_e8(true);
    let state = signer.machine().log().state();
    let index = state
        .admin
        .iter()
        .position(|record| record == &Token::A.record())
        .expect("token A is in the admin list") as u8;
    let taken = state.members[0].clone();
    let approved_again = |change: &dyn Fn(&mut Invite)| {
        let mut invite = Invite::decode(&whole).expect("the reference's invite");
        change(&mut invite);
        invite.approval = (index, Token::A.sign(b"k5r invite", &invite.approved_part()));
        signer.cosign_invite(&P, &key, &mut Zeros, &invite.signed_part())
    };
    // Unchanged but for the approval: co-signed (so the changes below are what is
    // refused).
    assert!(approved_again(&|_| ()).is_ok());
    assert_eq!(
        approved_again(&|i| i.name = taken.name),
        Err(InviteRefusal::InUse)
    );
    assert_eq!(
        approved_again(&|i| i.v4 = taken.v4),
        Err(InviteRefusal::InUse)
    );
    assert_eq!(
        approved_again(&|i| i.v6 = taken.v6),
        Err(InviteRefusal::InUse)
    );
    // Another address inside that member's /64 is not free either.
    assert_eq!(
        approved_again(&|i| {
            i.v6 = taken.v6;
            i.v6[15] ^= 0x10;
        }),
        Err(InviteRefusal::InUse)
    );
}
