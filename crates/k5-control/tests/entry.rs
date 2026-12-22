//! Entries against the reference's bytes: CV1's entry 0, CV2's nine entries (one of
//! each change), CV11's large re-root.

mod common;

use common::{hex, vector};
use k5control::entry::{Approval, Body, Change, SignedEntry};
use k5control::state::{Malformed, State};
use k5p_crypto::RustCrypto;

const P: RustCrypto = RustCrypto;

/// Checks one entry object of a vector file; `parent` is the state before it (its own
/// state for entry 0). Returns the state after it.
fn check(name: &str, o: &common::Json, parent: Option<&State>) -> State {
    let body_bytes = o.get("body").bytes();
    let body = Body::decode(&body_bytes).unwrap_or_else(|e| panic!("{name}: body {e:?}"));
    assert_eq!(
        hex(&body.encode()),
        hex(&body_bytes),
        "{name}: the body again"
    );
    assert_eq!(hex(&body.entry_id(&P)), o.get("entry_id").text(), "{name}");
    assert_eq!(hex(&body.state_hash), o.get("state_hash").text(), "{name}");
    assert_eq!(
        std::str::from_utf8(body.approval_label()).unwrap(),
        o.get("approval_digest_label").text(),
        "{name}"
    );
    assert_eq!(
        hex(&body.approval_digest(&P)),
        o.get("approval_digest").text(),
        "{name}"
    );

    // The change: typed, and back to the same bytes.
    let change = body
        .change(&P)
        .unwrap_or_else(|e| panic!("{name}: change {e:?}"));
    let (change_type, change_bytes) = change.encode();
    assert_eq!(change_type, body.change_type, "{name}");
    assert_eq!(
        hex(&change_bytes),
        hex(&body.change),
        "{name}: the change again"
    );

    // The signed entry.
    let signed_bytes = o.get("signed_entry").bytes();
    let signed =
        SignedEntry::decode(&signed_bytes).unwrap_or_else(|e| panic!("{name}: signed {e:?}"));
    assert_eq!(signed.body, body, "{name}");
    assert_eq!(
        hex(&signed.encode()),
        hex(&signed_bytes),
        "{name}: the entry again"
    );
    let message = o.get("cosign_message_hex").bytes();
    assert_eq!(
        hex(&[&b"k5r cosign"[..], &signed.cosign_object()].concat()),
        hex(&message),
        "{name}: what the co-signature covers"
    );
    let listed = o.get("approvals").list();
    assert_eq!(signed.approvals.len(), listed.len(), "{name}");
    for (got, want) in signed.approvals.iter().zip(listed) {
        let bytes = match got {
            Approval::Indexed(i, sig) => [&[*i][..], sig].concat(),
            Approval::Keyed(record, sig) => [&record[..], sig].concat(),
        };
        assert_eq!(
            hex(&bytes),
            want.get("record").text(),
            "{name}: an approval"
        );
    }

    // The signatures, under the keys of the state at the parent.
    let after = State::decode(&P, &o.get("state").bytes()).expect("the state after");
    assert_eq!(after.hash(&P), body.state_hash, "{name}: state_hash");
    let before = parent.unwrap_or(&after);
    signed
        .verify_approvals(&P, &before.admin)
        .unwrap_or_else(|_| panic!("{name}: approvals"));
    // A re-root is co-signed by the key its own state names as active (§2.1).
    let signer = match &change {
        Change::Reroot { state, .. } => &state.signer,
        _ => &before.signer,
    };
    signed
        .verify_cosign(signer)
        .unwrap_or_else(|_| panic!("{name}: co-signature"));
    assert!(signed.verify_cosign(&before.standby).is_err(), "{name}");
    match &change {
        Change::Binding { peer_id, .. } => {
            let device = before
                .members
                .iter()
                .map(|m| (&m.peer_id, &m.device))
                .chain(before.hubs.iter().map(|h| (&h.peer_id, &h.device)))
                .find(|(id, _)| *id == peer_id)
                .expect("the machine is listed")
                .1;
            signed.verify_device(device).expect("the device signature");
            assert!(
                signed.approvals.is_empty(),
                "{name}: a binding has no token"
            );
        }
        _ => assert!(signed.device_sig.is_none(), "{name}"),
    }

    // One flipped bit in the body: every signature over it fails.
    let mut other = signed.clone();
    other.body.epoch ^= 1;
    assert!(other.verify_cosign(signer).is_err(), "{name}");
    if !other.approvals.is_empty() {
        assert!(other.verify_approvals(&P, &before.admin).is_err(), "{name}");
    }
    after
}

#[test]
fn cv1_and_cv2_every_entry_byte_for_byte_with_its_signatures() {
    let cv1 = vector("tier1/cv1");
    let e0 = &cv1.get("objects").list()[0];
    let mut state = check("e0", e0, None);
    assert_eq!(e0.get("network_id").text(), e0.get("entry_id").text());

    let cv2 = vector("tier1/cv2");
    let mut kinds = Vec::new();
    for o in cv2.get("objects").list() {
        let name = o.get("name").text();
        state = check(name, o, Some(&state));
        kinds.push(Body::decode(&o.get("body").bytes()).unwrap().change_type);
    }
    assert_eq!(kinds, [1, 2, 3, 4, 5, 6, 7, 8, 0x0D], "one of each change");
}

#[test]
fn cv11_the_large_re_root_decodes_and_encodes_the_same() {
    let cv11 = vector("tier1/cv11");
    let big = cv11
        .get("objects")
        .list()
        .iter()
        .find(|o| o.get("name").text() == "big")
        .expect("the large entry");
    let bytes = big.get("signed_entry").bytes();
    assert_eq!(bytes.len() as u64, big.get("signed_entry_length").number());
    let signed = SignedEntry::decode(&bytes).expect("decodes");
    assert_eq!(hex(&signed.encode()), hex(&bytes));
    assert_eq!(hex(&signed.body.entry_id(&P)), big.get("entry_id").text());
    let Change::Reroot { state, .. } = signed.body.change(&P).expect("a re-root") else {
        panic!("not a re-root");
    };
    assert_eq!(state.members.len() as u64, big.get("members").number());
    assert_eq!(state.hash(&P), signed.body.state_hash);
    signed
        .verify_cosign(&state.signer)
        .expect("the co-signature");
}

#[test]
fn a_signed_entry_is_exact() {
    let cv2 = vector("tier1/cv2");
    let e1 = &cv2.get("objects").list()[0];
    let bytes = e1.get("signed_entry").bytes();
    let body_len = e1.get("body").bytes().len();

    let mut more = bytes.clone();
    more.push(0);
    assert_eq!(SignedEntry::decode(&more), Err(Malformed::Trailing));
    assert_eq!(
        SignedEntry::decode(&bytes[..bytes.len() - 1]),
        Err(Malformed::Short)
    );
    // Seven approvals: refused for the count, though the bytes for seven are not there.
    let mut seven = bytes.clone();
    seven[body_len] = 7;
    assert_eq!(SignedEntry::decode(&seven), Err(Malformed::Count));
    // The same approval twice, and two in descending order.
    let signed = SignedEntry::decode(&bytes).expect("decodes");
    let mut twice = signed.clone();
    twice.approvals.push(twice.approvals[0]);
    assert_eq!(SignedEntry::decode(&twice.encode()), Err(Malformed::Order));
    if signed.approvals.len() >= 2 {
        let mut swapped = signed.clone();
        swapped.approvals.swap(0, 1);
        assert_eq!(
            SignedEntry::decode(&swapped.encode()),
            Err(Malformed::Order)
        );
    }
    // A presence byte that is neither 0 nor 1.
    let mut odd = bytes.clone();
    let at = body_len + 1 + 65 * signed.approvals.len();
    odd[at] = 2;
    assert_eq!(SignedEntry::decode(&odd), Err(Malformed::Reserved));
    // A wrong version.
    let mut version = bytes.clone();
    version[1] = 2;
    assert_eq!(SignedEntry::decode(&version), Err(Malformed::Type));
    // An epoch of 2^62.
    let mut late = signed.clone();
    late.body.epoch = 1 << 62;
    assert_eq!(SignedEntry::decode(&late.encode()), Err(Malformed::Time));
}
