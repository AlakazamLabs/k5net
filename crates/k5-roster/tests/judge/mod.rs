//! The test harness: it BUILDS the real signed objects a vector case names, with the
//! fixed TEST keys of `vectors/control/inputs.json`, and prints a machine's log in the
//! case's format. None of this ships, and none of these keys is a key of any network.
//!
//! Every signature it makes is deterministic (the vectors' ML-DSA `rnd` of 32 zero
//! bytes, RFC 6979 for P-256), so the objects are the same bytes on every run, and each
//! token signature is also verified by a second library (AWS-LC) as it is made.

#![allow(dead_code)]

pub mod json;
pub mod noticecase;
pub mod rerootcase;
pub mod timecase;

use std::collections::BTreeMap;

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, ED25519, UnparsedPublicKey};
use blake2::digest::consts::U4;
use blake2::{Blake2b, Digest as _};
use ed25519_dalek::Signer as _;
use k5control::apply::apply;
use k5control::entry::{Approval, Body, Change, SignedEntry};
use k5control::sig::{FreshBytes, HybridSecret, Rnd, token_digest};
use k5control::state::{HybridPublic, Member, State, peer_id};
use k5p_crypto::{Provider, RustCrypto};
use p256::ecdsa::signature::hazmat::PrehashSigner as _;

pub const P: RustCrypto = RustCrypto;

/// The vectors' ML-DSA `rnd`: 32 zero bytes (§12). A TEST source; a machine's is the
/// operating system's.
struct VectorRnd;

impl FreshBytes for VectorRnd {
    fn fill(&mut self, out: &mut [u8; 32]) {
        *out = [0; 32];
    }
}

/// A hybrid TEST key pair from the seed of one byte repeated.
pub fn hybrid(seed: u8) -> HybridSecret {
    HybridSecret::from_seed(&P, &[seed; 32]).expect("a key pair")
}

/// A hybrid signature with the vectors' `rnd`.
pub fn hybrid_sign(key: &HybridSecret, label: &[u8], object: &[u8]) -> Box<[u8; 3373]> {
    key.sign(label, object, Rnd::fresh(&mut VectorRnd))
        .expect("signs")
}

/// The TEST tokens of `inputs.json`: tokA, tokB and tokD are Ed25519 (seeds 21, 22, 29
/// repeated), tokC is P-256 (scalar 23 repeated).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Token {
    A,
    B,
    C,
    D,
}

impl Token {
    fn seed(self) -> u8 {
        match self {
            Token::A => 0x21,
            Token::B => 0x22,
            Token::C => 0x23,
            Token::D => 0x29,
        }
    }

    /// Its 34-byte key record.
    pub fn record(self) -> [u8; 34] {
        let mut record = [0u8; 34];
        if self == Token::C {
            let key = p256::ecdsa::SigningKey::from_slice(&[self.seed(); 32]).expect("a scalar");
            record[0] = 2;
            record[1..].copy_from_slice(key.verifying_key().to_sec1_point(true).as_bytes());
        } else {
            let key = ed25519_dalek::SigningKey::from_bytes(&[self.seed(); 32]);
            record[0] = 1;
            record[1..33].copy_from_slice(&key.verifying_key().to_bytes());
        }
        record
    }

    /// Signs `HASH(label ‖ object)` as a token does (§1), and has AWS-LC verify the
    /// signature before it is used.
    pub fn sign(self, label: &[u8], object: &[u8]) -> [u8; 64] {
        let digest = token_digest(&P, label, object);
        let mut sig = [0u8; 64];
        if self == Token::C {
            let key = p256::ecdsa::SigningKey::from_slice(&[self.seed(); 32]).expect("a scalar");
            let made: p256::ecdsa::Signature = key.sign_prehash(&digest).expect("signs");
            // The host puts the signature in low-s form (§1).
            sig.copy_from_slice(&made.normalize_s().to_bytes());
            let point = key.verifying_key().to_sec1_point(false);
            let message = [label, object].concat();
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point.as_bytes())
                .verify(&message, &sig)
                .expect("AWS-LC verifies the harness's P-256 signature");
        } else {
            let key = ed25519_dalek::SigningKey::from_bytes(&[self.seed(); 32]);
            sig = key.sign(&digest).to_bytes();
            UnparsedPublicKey::new(&ED25519, &key.verifying_key().to_bytes()[..])
                .verify(&digest, &sig)
                .expect("AWS-LC verifies the harness's Ed25519 signature");
        }
        sig
    }
}

/// Who co-signs an entry the harness builds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoSigner {
    /// The active signer key (seed 24).
    Active,
    /// The standby signer key (seed 25).
    Standby,
    /// A signer key no state names (seed 5E).
    Stranger,
    /// alpha's device key (seed 26).
    AlphaDevice,
}

impl CoSigner {
    fn key(self) -> HybridSecret {
        hybrid(match self {
            CoSigner::Active => 0x24,
            CoSigner::Standby => 0x25,
            CoSigner::Stranger => 0x5E,
            CoSigner::AlphaDevice => 0x26,
        })
    }
}

/// A static key pair's public halves: `S` from an X25519 secret of one byte repeated,
/// `ekS` from an ML-KEM seed (`d ‖ z`) of one byte repeated.
pub fn static_keys(x25519: u8, mlkem: u8) -> ([u8; 32], Box<[u8; 1184]>) {
    let s = P.dh_public(&[x25519; 32]);
    let pair = P.kem_keygen(&[mlkem; 64]);
    (s, Box::new(pair.ek))
}

/// Signs an entry 0 whose body a case has changed, as a network's birth is signed
/// (§2.2): one approval by each token key (`alg 1` or `2`) of the admin list it
/// carries, in the list's order, and the co-signature of the active signer (seed 24).
/// `sign` signs for the key record it is given. A machine judges an entry 0 whole at
/// every start (`k5roster::log::judge_birth`), so a second network's birth has to be a
/// real one.
pub fn found(
    birth: &mut SignedEntry,
    born: &State,
    sign: impl Fn(&[u8; 34], &[u8], &[u8]) -> [u8; 64],
) {
    let bytes = birth.body.encode();
    birth.approvals = born
        .admin
        .iter()
        .enumerate()
        .filter(|(_, record)| matches!(record[0], 1 | 2))
        .map(|(at, record)| {
            Approval::Indexed(at as u8, sign(record, birth.body.approval_label(), &bytes))
        })
        .collect();
    birth.device_sig = None;
    birth.cosign = None;
    birth.cosign = Some(hybrid_sign(
        &CoSigner::Active.key(),
        b"k5r cosign",
        &birth.cosign_object(),
    ));
}

/// The active signer's co-signature over `entry` as it stands.
fn cosign_again(entry: &mut SignedEntry) {
    entry.cosign = None;
    entry.cosign = Some(hybrid_sign(
        &CoSigner::Active.key(),
        b"k5r cosign",
        &entry.cosign_object(),
    ));
}

/// CV1's entry 0 with one thing wrong among its SIGNATURES, the body left as it is (so
/// its `entry_id`, the network's id, is the good one's): what is wrong, the entry, and
/// the reason a machine gives.
///
/// The co-signature covers the approvals and the device signature (§2.2), so an entry
/// whose approvals were touched fails its co-signature too. The three variants that
/// touch them are therefore CO-SIGNED AGAIN as they stand, by the active signer: what
/// a signer that co-signed a short birth would have made. Only the check named stands
/// between each and a machine.
pub fn bad_births(good: &SignedEntry) -> Vec<(&'static str, SignedEntry, k5roster::log::Why)> {
    use k5roster::log::Why;
    let Ok(Change::Birth(born)) = good.body.change(&P) else {
        panic!("CV1's entry 0 is a birth");
    };
    let mut out = Vec::new();
    // One of its three approvals is not there.
    let mut bad = good.clone();
    bad.approvals.pop();
    cosign_again(&mut bad);
    out.push(("an approval missing", bad, Why::Approvals));
    // Its first approval is the same token's, made over another body.
    let mut bad = good.clone();
    let token = [Token::A, Token::B, Token::C, Token::D]
        .into_iter()
        .find(|t| t.record() == born.admin[0])
        .expect("the first key of CV1's admin list is a token of the inputs");
    let mut other = good.body.clone();
    other.state_hash[0] ^= 1;
    bad.approvals[0] = Approval::Indexed(0, token.sign(other.approval_label(), &other.encode()));
    cosign_again(&mut bad);
    out.push(("an approval over another body", bad, Why::Approvals));
    // No co-signature.
    let mut bad = good.clone();
    bad.cosign = None;
    out.push(("no co-signature", bad, Why::CoSignature));
    // A co-signature by the standby key it lists, not the active one.
    let mut bad = good.clone();
    bad.cosign = Some(hybrid_sign(
        &CoSigner::Standby.key(),
        b"k5r cosign",
        &bad.cosign_object(),
    ));
    out.push(("a co-signature by the standby key", bad, Why::CoSignature));
    // A device signature, which a birth has none of.
    let mut bad = good.clone();
    bad.device_sig = Some(hybrid_sign(
        &CoSigner::AlphaDevice.key(),
        b"k5r device",
        &bad.body.encode(),
    ));
    cosign_again(&mut bad);
    out.push(("a device signature", bad, Why::DeviceSignature));
    out
}

/// A signed entry on a parent: the body, the approvals by `tokens` in ascending order
/// of their place in the parent's admin list, a device signature if `device` is given,
/// and the co-signature.
pub fn signed_entry(
    parent: &State,
    body: Body,
    tokens: &[Token],
    device: Option<&HybridSecret>,
    cosigner: CoSigner,
) -> SignedEntry {
    let bytes = body.encode();
    let mut approvals: Vec<(u8, [u8; 64])> = tokens
        .iter()
        .map(|token| {
            let record = token.record();
            let index = parent
                .admin
                .iter()
                .position(|r| r == &record)
                .expect("the token is in the parent's admin list");
            (index as u8, token.sign(body.approval_label(), &bytes))
        })
        .collect();
    approvals.sort_by_key(|(index, _)| *index);
    let mut entry = SignedEntry {
        body,
        approvals: approvals
            .into_iter()
            .map(|(index, sig)| Approval::Indexed(index, sig))
            .collect(),
        device_sig: device.map(|key| hybrid_sign(key, b"k5r device", &bytes)),
        cosign: None,
    };
    entry.cosign = Some(hybrid_sign(
        &cosigner.key(),
        b"k5r cosign",
        &entry.cosign_object(),
    ));
    entry
}

/// The 8 hex digits of a log case's STATE line (vectors/control/README.md): BLAKE2b
/// with a 4-byte output over the text
/// `([('alpha', 'ka'), ('bravo', 'kb')], ['charlie'])`.
pub fn state_text_hash(members: &[(String, String)], removed: &[String]) -> String {
    let members: Vec<String> = members
        .iter()
        .map(|(name, key)| format!("('{name}', '{key}')"))
        .collect();
    let removed: Vec<String> = removed.iter().map(|name| format!("'{name}'")).collect();
    let text = format!("([{}], [{}])", members.join(", "), removed.join(", "));
    json::hex(&Blake2b::<U4>::digest(text.as_bytes()))
}

/// The world of the log cases: the state after CV2's e1 (their `e0`), the two real
/// entries that lead to it, and the names of things.
pub struct World {
    /// CV1's entry 0 and CV2's e1, as the reference built them.
    pub chain: Vec<SignedEntry>,
    /// The state after them.
    pub state: State,
    /// A member's name for each `peer_id` the cases name.
    pub names: BTreeMap<[u8; 16], String>,
    /// A key name (`ka`, `kd`) for each static key `S`.
    pub key_names: BTreeMap<[u8; 32], String>,
}

fn name_bytes(name: &str) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[..name.len()].copy_from_slice(name.as_bytes());
    out
}

impl World {
    pub fn new() -> World {
        let cv1 = json::vector("tier1/cv1");
        let cv2 = json::vector("tier1/cv2");
        let e0 = &cv1.get("objects").list()[0];
        let e1 = &cv2.get("objects").list()[0];
        let chain = vec![
            SignedEntry::decode(&e0.get("signed_entry").bytes()).expect("CV1's e0"),
            SignedEntry::decode(&e1.get("signed_entry").bytes()).expect("CV2's e1"),
        ];
        let state = State::decode(&P, &e1.get("state").bytes()).expect("the state after e1");
        let mut names = BTreeMap::new();
        for member in &state.members {
            let name: Vec<u8> = member
                .name
                .iter()
                .copied()
                .take_while(|b| *b != 0)
                .collect();
            let name = String::from_utf8(name).expect("an ASCII name");
            if ["alpha", "bravo", "charlie"].contains(&name.as_str()) {
                names.insert(member.peer_id, name);
            }
        }
        assert_eq!(names.len(), 3, "alpha, bravo and charlie are members");
        let mut key_names = BTreeMap::new();
        for (key, x25519, mlkem) in [
            ("ka", 0x36, 0x46),
            ("kb", 0x37, 0x47),
            ("kc", 0x3D, 0x4D),
            ("ka2", 0x56, 0x66),
            ("kd", 0x91, 0xA1),
            ("kx", 0x92, 0xA2),
            ("ky", 0x93, 0xA3),
            ("kw", 0x94, 0xA4),
        ] {
            key_names.insert(static_keys(x25519, mlkem).0, key.to_string());
        }
        World {
            chain,
            state,
            names,
            key_names,
        }
    }

    /// The static keys a key name stands for.
    pub fn key(&self, key: &str) -> ([u8; 32], Box<[u8; 1184]>) {
        let (x25519, mlkem) = match key {
            "ka" => (0x36, 0x46),
            "kb" => (0x37, 0x47),
            "kc" => (0x3D, 0x4D),
            "ka2" => (0x56, 0x66),
            "kd" => (0x91, 0xA1),
            "kx" => (0x92, 0xA2),
            "ky" => (0x93, 0xA3),
            "kw" => (0x94, 0xA4),
            other => panic!("no key named {other}"),
        };
        static_keys(x25519, mlkem)
    }

    /// The device TEST key of a member the cases name.
    pub fn device(&self, name: &str) -> HybridSecret {
        hybrid(match name {
            "alpha" => 0x26,
            "bravo" => 0x27,
            "charlie" => 0x2D,
            "delta" => 0x71,
            "xray" => 0x72,
            "yoke" => 0x73,
            "zulu" => 0x74,
            "whisky" => 0x75,
            // The new device keys of a `rekey` (vectors/control/README.md).
            "bravo2" => 0x2F,
            "alpha2" => 0x30,
            other => panic!("no member named {other}"),
        })
    }

    /// The record of a member the cases add: one the world has already (its own record
    /// again), or a new member of the README's table, with the static keys `key` names.
    pub fn member(&mut self, name: &str, key: &str) -> Member {
        if let Some(member) = self
            .state
            .members
            .iter()
            .find(|m| m.name == name_bytes(name))
        {
            return member.clone();
        }
        let n: u8 = match name {
            "delta" => 1,
            "xray" => 2,
            "yoke" => 3,
            "zulu" => 4,
            "whisky" => 5,
            other => panic!("no new member named {other}"),
        };
        let device: HybridPublic = self.device(name).public().clone();
        let (s, ek_s) = self.key(key);
        let mut v6 = [0u8; 16];
        v6[..6].copy_from_slice(&[0x20, 0x01, 0x00, 0x02, 0x00, 0x00]);
        v6[7] = 0x20 + n;
        v6[15] = 1;
        let id = peer_id(&P, &device);
        self.names.insert(id, name.to_string());
        Member {
            peer_id: id,
            name: name_bytes(name),
            role: 2,
            v4: [198, 18, 0, 20 + n],
            v6,
            device,
            s,
            ek_s,
            counter: 0,
            suites: 1,
        }
    }

    /// The `peer_id` of a member by its name, in `state`.
    pub fn id_in(&self, state: &State, name: &str) -> [u8; 16] {
        state
            .members
            .iter()
            .find(|m| m.name == name_bytes(name))
            .map(|m| m.peer_id)
            .or_else(|| {
                self.names
                    .iter()
                    .find(|(_, n)| n.as_str() == name)
                    .map(|(id, _)| *id)
            })
            .unwrap_or_else(|| panic!("no member named {name}"))
    }

    /// The named members of `state` with their key names, sorted by name, and the named
    /// members it lists as removed, sorted: the two lists of a STATE line's hash.
    pub fn named(&self, state: &State) -> (Vec<(String, String)>, Vec<String>) {
        let mut members: Vec<(String, String)> = state
            .members
            .iter()
            .filter_map(|m| {
                let name = self.names.get(&m.peer_id)?;
                let key = self
                    .key_names
                    .get(&m.s)
                    .expect("a static key the cases name");
                Some((name.clone(), key.clone()))
            })
            .collect();
        members.sort();
        let mut removed: Vec<String> = state
            .removed
            .iter()
            .filter_map(|id| self.names.get(id).cloned())
            .collect();
        removed.sort();
        (members, removed)
    }
}

/// A two-token re-root (tokA, tokB) on `prev` with `state` as its state, co-signed by
/// the active signer key: its bytes and its id. `time` 1000, `base_epoch` 0.
pub fn two_token_reroot(
    network_id: [u8; 32],
    prev: [u8; 32],
    epoch: u64,
    state: &State,
) -> (Vec<u8>, [u8; 32]) {
    let change = Change::Reroot {
        lower: false,
        time: 1000,
        base_epoch: 0,
        vetoes: Vec::new(),
        state: Box::new(state.clone()),
    };
    let (change_type, bytes) = change.encode();
    let body = Body {
        network_id,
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
    (entry.encode(), entry.body.entry_id(&P))
}

/// NEG-CN32 variant 4: a machine that holds what `log` holds (frozen, with branches
/// kept) is given a two-token re-root of the base above its head: accepted, and the
/// freeze ends.
pub fn a_reroot_is_still_accepted(log: &k5roster::log::Log, world: &World, epoch: u64) {
    use k5roster::reroot::{Did, Machine};
    assert!(log.frozen().is_some(), "the variant begins frozen");
    let fresh = Machine::start(&P, world.chain.clone(), None).expect("a machine");
    let mut saved = fresh.saved();
    saved.log = log.saved();
    let mut machine = Machine::restore(&P, &saved, None).expect("what the log saved restores");
    assert_eq!(machine.log().frozen(), log.frozen());
    let network_id = world.chain[0].body.entry_id(&P);
    let e1 = world.chain[1].body.entry_id(&P);
    let (bytes, id) = two_token_reroot(network_id, e1, epoch, &world.state);
    assert_eq!(machine.give(&P, &bytes), [Did::Apply(id)]);
    assert_eq!(machine.log().frozen(), None, "the freeze ends");
    assert_eq!(machine.log().head(), id);
    assert_eq!(machine.log().last_reroot(), id);
    assert_eq!(*machine.log().state(), world.state);
    assert_eq!(machine.log().in_memory_only(), 0);
    assert!(
        machine.log().saved().kept.is_empty(),
        "every branch is closed"
    );
}

/// The state a change gives, or the parent's own when the change does not apply (the
/// entry is then refused whatever hash it carries).
pub fn state_after(parent: &State, change: &Change) -> State {
    apply(&P, parent, change).unwrap_or_else(|_| parent.clone())
}
