//! The reference's negative files, as far as bytes and signatures decide them: what is
//! malformed is malformed here for the same reason. Rows that need a machine (its head,
//! its holds, what it keeps) are not judged in this file.

mod common;

use common::{Json, vector};
use k5control::entry::{Change, SignedEntry};
use k5control::objects::Pass;
use k5control::state::{Malformed, State};
use k5p_crypto::RustCrypto;

const P: RustCrypto = RustCrypto;

/// The variants of one negative file.
fn variants(name: &str) -> Vec<Json> {
    vector(&format!("tier1-neg/{name}"))
        .get("variants")
        .list()
        .to_vec()
}

/// What decoding the signed entry and then its change gives.
fn judge(v: &Json) -> Result<(SignedEntry, Change), Malformed> {
    let signed = SignedEntry::decode(&v.get("bytes").bytes())?;
    let change = signed.body.change(&P)?;
    Ok((signed, change))
}

fn refused(v: &Json, reason: Malformed, said: &str) {
    assert_eq!(v.get("verdict").text(), "rejected");
    assert!(
        v.get("why").text().starts_with(said),
        "the reference says {:?}",
        v.get("why").text()
    );
    assert_eq!(judge(v).err(), Some(reason), "{said}");
}

/// The state after CV2's e1: where the negative entries are offered.
fn e1() -> State {
    let cv2 = vector("tier1/cv2");
    State::decode(&P, &cv2.get("objects").list()[0].get("state").bytes()).expect("e1")
}

#[test]
fn neg_cn1_an_approval_moved_to_another_body_verifies_nowhere() {
    let e1 = e1();
    for v in variants("neg-cn1") {
        let (signed, _) = judge(&v).expect("the bytes are well formed");
        assert!(!signed.approvals.is_empty());
        assert!(
            signed.verify_approvals(&P, &e1.admin).is_err(),
            "the approvals were made over another body"
        );
        assert_eq!(v.get("verdict").text(), "rejected");
    }
}

#[test]
fn neg_cn4_trailing_bytes_and_seven_approvals() {
    let v = variants("neg-cn4");
    refused(&v[1], Malformed::Trailing, "Malformed: trailing bytes");
    refused(&v[3], Malformed::Count, "Malformed: n_approvals above 6");
    // Variants 1 and 3 are well formed as bytes: they are refused for the state the
    // change gives, which is not judged here.
    for n in [0, 2] {
        judge(&v[n]).expect("well formed as bytes");
        assert!(v[n].get("why").text().contains("state_hash"));
    }
}

#[test]
fn neg_cn58_a_re_roots_time_at_the_bound_and_one_below() {
    let v = variants("neg-cn58");
    assert_eq!(v[0].get("time").number(), (1 << 61) - 604_800);
    refused(&v[0], Malformed::Time, "Rejected: time");
    let (_, change) = judge(&v[1]).expect("one below the bound is in range");
    let Change::Reroot { time, .. } = change else {
        panic!("not a re-root");
    };
    assert_eq!(time, (1 << 61) - 604_801);
    assert_eq!(v[1].get("verdict").text(), "accepted at once");
}

#[test]
fn neg_cn64_an_alg_4_record_and_a_policy_with_reserved_bytes() {
    let v = variants("neg-cn64");
    refused(
        &v[0],
        Malformed::KeyRecord,
        "Malformed: a key record with alg 4",
    );
    refused(
        &v[1],
        Malformed::Reserved,
        "Malformed: policy reserved bytes",
    );
    // Variants 3 and 4 are well-formed re-roots: refused or held by the base's policy.
    for n in [2, 3] {
        judge(&v[n]).expect("well formed as bytes");
    }
}

#[test]
fn neg_cn75_a_rules_change_cut_short() {
    let v = variants("neg-cn75");
    refused(&v[0], Malformed::Short, "Malformed: truncated");
    // Variant 2 adds a member under a name in use: its bytes are a well-formed member
    // record, and it is the state it gives that is malformed.
    let (_, change) = judge(&v[1]).expect("well formed as bytes");
    let Change::AddMember(member) = change else {
        panic!("not an add");
    };
    let mut state = e1();
    assert!(
        state.members.iter().any(|m| m.name == member.name),
        "the name is in use"
    );
    state.members.push(*member);
    state.members.sort_by_key(|m| m.peer_id);
    assert_eq!(state.well_formed(&P), Err(Malformed::Address));
}

#[test]
fn neg_cn8_one_admin_key_no_standby_and_change_types_that_do_not_exist() {
    let v = variants("neg-cn8");
    refused(&v[0], Malformed::Count, "Malformed: n_admin");
    refused(&v[1], Malformed::Standby, "Malformed: no standby");
    assert_eq!(v.len(), 6);
    for unknown in &v[2..] {
        refused(
            unknown,
            Malformed::Type,
            "Rejected: not an ordinary change type",
        );
    }
}

#[test]
fn neg_cn98_a_p256_record_that_is_not_a_point() {
    for v in variants("neg-cn98") {
        refused(
            &v,
            Malformed::KeyRecord,
            "Malformed: a key record with alg 4",
        );
    }
}

/// Draft 38's rows that a decoder decides. Each is a two-token re-root on e1 whose
/// state has one thing wrong, or an object with one thing wrong.
#[test]
fn neg_cn104_to_cn106_states_draft_38_calls_malformed() {
    for (file, count, reason, said) in [
        (
            "neg-cn104",
            1,
            Malformed::Member,
            "Malformed: a member's name is empty",
        ),
        ("neg-cn105", 3, Malformed::Member, "Malformed: a "),
        ("neg-cn106", 2, Malformed::Address, "Malformed: v4_"),
    ] {
        let v = variants(file);
        assert_eq!(v.len(), count, "{file}");
        for variant in &v {
            refused(variant, reason, said);
        }
    }
    // The hub's suites, not a member's, in the third variant of NEG-CN105.
    assert!(
        variants("neg-cn105")[2]
            .get("why")
            .text()
            .contains("a hub's suites")
    );
}

#[test]
fn neg_cn107_a_key_replacement_one_byte_short() {
    let v = variants("neg-cn107");
    assert_eq!(v[2].get("change_length").text(), "16 + 3278");
    refused(&v[2], Malformed::Short, "Malformed: record length");
    // Variants 1 and 2 decode (their lengths are a hub record's and a member's); what
    // refuses them is the state at the parent: tests/apply.rs.
    for n in [0, 1] {
        judge(&v[n]).expect("well formed as bytes");
    }
}

#[test]
fn neg_cn108_a_pass_with_a_target_twice_or_out_of_order() {
    let v = variants("neg-cn108");
    assert_eq!(v.len(), 2);
    for variant in &v {
        assert_eq!(variant.get("verdict").text(), "refused");
        assert!(variant.get("why").text().contains("doesn't decode"));
        assert_eq!(
            Pass::decode(&variant.get("bytes").bytes()),
            Err(Malformed::Order)
        );
    }
}
