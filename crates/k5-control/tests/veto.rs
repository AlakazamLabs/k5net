//! The veto (§4.3) and the signer objection (§5.4): bytes and signatures. Two kinds of
//! test: objects made here under the vectors' keys (CV1's state), and the vetoes and
//! objections the reference built for its tier 2 cases (`ref/tier2-kb`, `ref/tier2-ks`),
//! read back. CV10 and CV16, the rows for these two objects, have case files of their
//! own; their bytes are checked here too once the reference has built them.

mod common;

use common::{hex, unhex, vector};
use ed25519_dalek::Signer as _;
use k5control::entry::{Change, SignedEntry};
use k5control::objects::{OBJECTION_LEN, Objection, VETO_LEN, Veto};
use k5control::sig::{FreshBytes, HybridSecret, Rnd};
use k5control::state::{Malformed, State};
use k5p_crypto::RustCrypto;

const P: RustCrypto = RustCrypto;

struct Counting(u64);

impl FreshBytes for Counting {
    fn fill(&mut self, out: &mut [u8; 32]) {
        self.0 += 1;
        out[..8].copy_from_slice(&self.0.to_le_bytes());
    }
}

fn e0() -> (State, [u8; 32]) {
    let cv1 = vector("tier1/cv1");
    let o = &cv1.get("objects").list()[0];
    (
        State::decode(&P, &o.get("state").bytes()).expect("e0"),
        o.get("entry_id").array(),
    )
}

/// A software token for these tests: an Ed25519 key and its key record.
fn token(seed: u8) -> (ed25519_dalek::SigningKey, [u8; 34]) {
    let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
    let mut record = [0u8; 34];
    record[0] = 1;
    record[1..33].copy_from_slice(&key.verifying_key().to_bytes());
    (key, record)
}

#[test]
fn a_veto_is_198_bytes_signed_by_the_vetoing_token() {
    let (state, network_id) = e0();
    let (key, by) = token(0x51);
    let mut veto = Veto {
        network_id,
        base: network_id,
        vetoed: state.admin[0],
        by,
        sig: [0; 64],
    };
    assert_eq!(veto.signed_part().len(), 134);
    veto.sig = key.sign(&veto.digest(&P)).to_bytes();
    let bytes = veto.encode();
    assert_eq!(bytes.len(), VETO_LEN);
    assert_eq!(&bytes[..2], &[0x17, 2], "type 0x17, version 2");
    let read = Veto::decode(&bytes).expect("decodes");
    assert_eq!(read, veto);
    assert_eq!(read.encode(), bytes);
    read.verify(&P).expect("the signature");

    // Every signed field is signed.
    for at in [2, 34, 66, 67, 100, 133] {
        let mut other = bytes.clone();
        other[at] ^= 0x40;
        if let Ok(other) = Veto::decode(&other) {
            assert!(other.verify(&P).is_err(), "byte {at}");
        }
    }
    // Exact, and its own type and version.
    assert_eq!(Veto::decode(&bytes[..197]), Err(Malformed::Short));
    let mut more = bytes.clone();
    more.push(0);
    assert_eq!(Veto::decode(&more), Err(Malformed::Trailing));
    let mut v1 = bytes.clone();
    v1[1] = 1;
    assert_eq!(
        Veto::decode(&v1),
        Err(Malformed::Type),
        "version 1 is not a veto"
    );
    // A key never vetoes itself; the recovery key (alg 3) never vetoes; alg 4 is no key.
    let mut own = veto;
    own.vetoed = own.by;
    assert_eq!(Veto::decode(&own.encode()), Err(Malformed::KeyRecord));
    let mut recovery = veto;
    recovery.by[0] = 3;
    assert_eq!(Veto::decode(&recovery.encode()), Err(Malformed::KeyRecord));
    let mut unknown = veto;
    unknown.vetoed[0] = 4;
    assert_eq!(Veto::decode(&unknown.encode()), Err(Malformed::KeyRecord));
    // The recovery key can be vetoed.
    let mut of_recovery = veto;
    of_recovery.vetoed[0] = 3;
    Veto::decode(&of_recovery.encode()).expect("a veto of an alg 3 record decodes");
}

#[test]
fn an_objection_is_signed_by_the_signer_key_it_names() {
    let (state, network_id) = e0();
    // The vectors' active signer key (seed 24 repeated) and standby (its own seed).
    let signer = HybridSecret::from_seed(&P, &[0x24; 32]).expect("a key pair");
    assert_eq!(signer.public(), &state.signer);
    // Version 2 (draft 65): the two approving key records, the first below the second.
    let (low, high) = (
        state.admin[0].min(state.admin[1]),
        state.admin[0].max(state.admin[1]),
    );
    let mut objection = Objection {
        network_id,
        entry_id: [0x77; 32],
        keys: [low, high],
        signer_ed: signer.public().ed,
        sig: Box::new([0; 3373]),
    };
    assert_eq!(objection.signed_part().len(), 166);
    assert_eq!(&objection.signed_part()[..2], &[0x14, 2]);
    objection.sig = signer
        .sign(
            b"k5r object",
            &objection.signed_part(),
            Rnd::fresh(&mut Counting(0)),
        )
        .expect("signs");
    let bytes = objection.encode();
    assert_eq!(bytes.len(), OBJECTION_LEN);
    assert_eq!(bytes.len(), 3539);
    let read = Objection::decode(&bytes).expect("decodes");
    assert_eq!(read, objection);
    assert_eq!(read.encode(), bytes);
    read.verify(&state.signer)
        .expect("under the active signer key");
    assert!(
        read.verify(&state.standby).is_err(),
        "it names the active key, not the standby"
    );

    // Another re-root, another network: not signed for those.
    for at in [2, 34] {
        let mut other = bytes.clone();
        other[at] ^= 1;
        let other = Objection::decode(&other).expect("decodes");
        assert!(other.verify(&state.signer).is_err(), "byte {at}");
    }
    // Naming the standby key while signed by the active one.
    let mut renamed = objection.clone();
    renamed.signer_ed = state.standby.ed;
    assert!(renamed.verify(&state.signer).is_err());
    assert!(renamed.verify(&state.standby).is_err());
    // A changed key record is not what was signed.
    let mut other = bytes.clone();
    other[66 + 33] ^= 1;
    if let Ok(other) = Objection::decode(&other) {
        assert!(other.verify(&state.signer).is_err(), "a key record");
    }
    assert_eq!(Objection::decode(&bytes[..3538]), Err(Malformed::Short));
    // Version 1 is refused: by its version byte, and at version 1's own length.
    let mut v1 = bytes.clone();
    v1[1] = 1;
    assert_eq!(Objection::decode(&v1), Err(Malformed::Type));
    let mut old = vec![0x14, 1];
    old.extend_from_slice(&bytes[2..66]);
    old.extend_from_slice(&bytes[134..]);
    assert_eq!(old.len(), 3471);
    assert_eq!(Objection::decode(&old), Err(Malformed::Type));
    let mut v3 = bytes.clone();
    v3[1] = 3;
    assert_eq!(Objection::decode(&v3), Err(Malformed::Type));
    // The two key records in descending order, and the same record twice: malformed.
    let mut swapped = objection.clone();
    swapped.keys = [high, low];
    assert_eq!(Objection::decode(&swapped.encode()), Err(Malformed::Order));
    let mut twice = objection.clone();
    twice.keys = [low, low];
    assert_eq!(Objection::decode(&twice.encode()), Err(Malformed::Order));
}

/// Every quoted run of hex in `text` that is exactly `len` bytes and starts with the
/// two bytes `start`: the objects of one kind in a vector file, wherever they stand.
fn objects_in(text: &str, start: &str, len: usize) -> Vec<Vec<u8>> {
    let mut found: Vec<Vec<u8>> = Vec::new();
    for piece in text.split('"') {
        if piece.len() == 2 * len
            && piece.starts_with(start)
            && piece.bytes().all(|b| b.is_ascii_hexdigit())
        {
            let bytes = unhex(piece);
            if !found.contains(&bytes) {
                found.push(bytes);
            }
        }
    }
    found
}

fn ref_file(name: &str) -> String {
    let path = format!(
        "{}/../../vectors/control/ref/{name}.json",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

#[test]
fn the_references_vetoes_decode_encode_and_verify() {
    let mut seen = 0;
    for name in [
        "tier2-kb/t2-kb-03",
        "tier2-kb/t2-kb-07",
        "tier2-kb/t2-kb-08",
        "tier2-kb/t2-kb-11",
        "tier2-kb/t2-kb-18",
        "tier2-kb/t2-kb-23",
        "tier2-ks/t2-ks-08",
        "tier2-ks/t2-ks-09",
    ] {
        let vetoes = objects_in(&ref_file(name), "1702", VETO_LEN);
        assert!(!vetoes.is_empty(), "{name}: it holds a veto");
        for bytes in vetoes {
            let veto = Veto::decode(&bytes).unwrap_or_else(|e| panic!("{name}: {e:?}"));
            assert_eq!(hex(&veto.encode()), hex(&bytes), "{name}");
            let network_id: [u8; 32] = vector(name).get("network_id").array();
            assert_eq!(
                veto.network_id, network_id,
                "{name}: the case's own network"
            );
            veto.verify(&P)
                .unwrap_or_else(|_| panic!("{name}: the vetoing token's signature"));
            assert_ne!(veto.by, veto.vetoed);
            if name.starts_with("tier2-kb/") {
                // No machine of these cases has a re-root before the case's own, so the
                // base is entry 0 (§4.3): its `entry_id`, the `network_id`.
                assert_eq!(veto.base, network_id, "{name}: the base is entry 0");
            }
            let mut other = veto;
            other.vetoed[1] ^= 1;
            assert!(
                other.verify(&P).is_err(),
                "{name}: the vetoed key is signed"
            );
            seen += 1;
        }
    }
    assert_eq!(seen, 8, "one veto in each of the eight files");
}

#[test]
fn the_references_objections_one_by_the_bases_signer_and_one_by_a_stranger() {
    let (state, _) = e0();
    let text = ref_file("tier2-kb/t2-kb-14");
    let network_id: [u8; 32] = vector("tier2-kb/t2-kb-14").get("network_id").array();
    let objections = objects_in(&text, "1402", OBJECTION_LEN);
    assert_eq!(objections.len(), 2);
    // The stranger's key: seed 4F repeated (the case format's BADOBJ line).
    let stranger = HybridSecret::from_seed(&P, &[0x4F; 32]).expect("a key pair");
    let mut by_signer = 0;
    let mut by_stranger = 0;
    for bytes in objections {
        let objection = Objection::decode(&bytes).expect("decodes");
        assert_eq!(hex(&objection.encode()), hex(&bytes));
        assert_eq!(objection.network_id, network_id);
        if objection.verify(&state.signer).is_ok() {
            assert!(objection.verify(&state.standby).is_err());
            by_signer += 1;
        } else {
            // Well signed, by a key that is neither signer key of the base.
            objection
                .verify(stranger.public())
                .expect("the stranger's own signature is good");
            assert!(objection.verify(&state.standby).is_err());
            by_stranger += 1;
        }
    }
    assert_eq!((by_signer, by_stranger), (1, 1));
}

/// The object of a reference file whose name begins with `start`.
fn named<'a>(file: &'a common::Json, start: &str) -> &'a common::Json {
    file.get("objects")
        .list()
        .iter()
        .find(|o| o.get("name").text().starts_with(start))
        .unwrap_or_else(|| panic!("no object named {start}..."))
}

#[test]
fn cv17_the_references_two_vetoes_and_the_two_it_must_refuse() {
    let (state, network_id) = e0();
    let file = vector("tier1/cv17");
    for (name, signed_by_p256) in [("v1", false), ("v2", true)] {
        let o = file
            .get("objects")
            .list()
            .iter()
            .find(|o| o.get("name").text() == name)
            .expect("the veto");
        let bytes = o.get("veto").bytes();
        assert_eq!(bytes.len(), VETO_LEN);
        let veto = Veto::decode(&bytes).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(hex(&veto.encode()), hex(&bytes), "{name}");
        assert_eq!(hex(&veto.signed_part()), o.get("bytes_0_134").text());
        assert_eq!(hex(&veto.digest(&P)), o.get("digest").text());
        assert_eq!(hex(&veto.sig), o.get("sig").text());
        assert_eq!(hex(&veto.vetoed), o.get("vetoed_record").text());
        assert_eq!(hex(&veto.by), o.get("by_record").text());
        assert_eq!((veto.network_id, veto.base), (network_id, network_id));
        assert_eq!(
            veto.by[0] == 2,
            signed_by_p256,
            "{name}: the signing token's alg"
        );
        assert!(state.admin.contains(&veto.by) && state.admin.contains(&veto.vetoed));
        veto.verify(&P)
            .unwrap_or_else(|_| panic!("{name}: the signature"));
    }
    // The P-256 veto with s replaced by n - s: it decodes, and its signature is refused.
    let high = Veto::decode(&named(&file, "v2 with s replaced").get("veto").bytes())
        .expect("its bytes are a veto's");
    assert!(high.verify(&P).is_err(), "s in the upper half");
    let v2 = Veto::decode(&named(&file, "v2").get("veto").bytes()).expect("v2");
    assert_eq!(high.sig[..32], v2.sig[..32], "the same r");
    assert_ne!(high.sig[32..], v2.sig[32..], "another s");
    // A key that vetoes itself: malformed, before any signature is looked at.
    assert_eq!(
        Veto::decode(&named(&file, "v1 with vetoed = by").get("veto").bytes()),
        Err(Malformed::KeyRecord)
    );
}

#[test]
fn cv10_the_re_root_naming_a_brand_new_signer_key_and_its_two_objections() {
    let file = vector("tier1/cv10");
    let rn = named(&file, "rn");
    let bytes = rn.get("signed_entry").bytes();
    let signed = SignedEntry::decode(&bytes).expect("rn decodes");
    assert_eq!(hex(&signed.encode()), hex(&bytes));
    let id = signed.body.entry_id(&P);
    assert_eq!(hex(&id), rn.get("entry_id").text());
    assert_eq!(
        hex(&signed.body.approval_digest(&P)),
        rn.get("approval_digest").text()
    );
    let Change::Reroot { state: new, .. } = signed.body.change(&P).expect("a re-root") else {
        panic!("not a re-root");
    };
    assert_eq!(new.hash(&P), signed.body.state_hash);
    assert_eq!(hex(&new.hash(&P)), rn.get("state_hash").text());
    // Its state names the brand-new key n1 (seed 4A repeated) as active, with gen 2,
    // and keeps the standby; n1 co-signs.
    let n1 = HybridSecret::from_seed(&P, &[0x4A; 32]).expect("a key pair");
    let (e0_state, network_id) = e0();
    assert_eq!(&new.signer, n1.public());
    assert_eq!(new.signer_gen, 2);
    assert_eq!(new.standby, e0_state.standby);
    signed.verify_cosign(&new.signer).expect("co-signed by n1");
    assert!(signed.verify_cosign(&e0_state.signer).is_err());
    // Two tokens of the base (the admin list has not changed since entry 0).
    assert_eq!(signed.approvals.len(), 2);
    signed
        .verify_approvals(&P, &e0_state.admin)
        .expect("tokA and tokB");

    for (name, key) in [("o1", &e0_state.signer), ("o2", &e0_state.standby)] {
        let o = file
            .get("objects")
            .list()
            .iter()
            .find(|o| o.get("name").text() == name)
            .expect("the objection");
        let bytes = o.get("objection").bytes();
        assert_eq!(bytes.len(), OBJECTION_LEN);
        let objection = Objection::decode(&bytes).expect("decodes");
        assert_eq!(hex(&objection.encode()), hex(&bytes), "{name}");
        assert_eq!(hex(&objection.signed_part()), o.get("bytes_0_166").text());
        assert_eq!(hex(&objection.sig[..64]), o.get("ed25519").text());
        assert_eq!(hex(&objection.sig[64..]), o.get("mldsa").text());
        assert_eq!(hex(&objection.signer_ed), o.get("signer_ed").text());
        assert_eq!((objection.network_id, objection.entry_id), (network_id, id));
        objection
            .verify(key)
            .unwrap_or_else(|_| panic!("{name}: under the key it names"));
        // Made here from the seed with the vectors' rnd: the reference's bytes.
        let seed = if name == "o1" { 0x24 } else { 0x25 };
        let signer = HybridSecret::from_seed(&P, &[seed; 32]).expect("a key pair");
        let made = signer
            .sign(b"k5r object", &objection.signed_part(), Rnd::fixed([0; 32]))
            .expect("signs");
        assert_eq!(
            hex(&made[..]),
            hex(&objection.sig[..]),
            "{name}: signed here"
        );
    }
    // One bit of the entry_id changed: the signature no longer verifies.
    let flipped = Objection::decode(&named(&file, "o1 with bit 0").get("objection").bytes())
        .expect("decodes");
    assert_ne!(flipped.entry_id, id);
    assert!(flipped.verify(&e0_state.signer).is_err());
}
