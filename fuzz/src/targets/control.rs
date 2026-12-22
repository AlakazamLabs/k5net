//! The control plane's targets (`k5-control`): its decoders on raw bytes, a change
//! applied to a state, and its signature verifiers against a second one.
//!
//! What decodes must encode back to the same bytes: one byte string per meaning. And
//! for a signature the failure that matters is accepting too much, which no test of
//! good signatures shows; so every input's verdict here is compared with AWS-LC's.

use std::sync::OnceLock;

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, ED25519, ML_DSA_65, UnparsedPublicKey};
use k5control::apply::apply;
use k5control::entry::{Change, SignedEntry};
use k5control::file;
use k5control::frames::{Frame, Session, carried_on};
use k5control::objects::{Heartbeat, Invite, Notice, Pass};
use k5control::sig::{
    FreshBytes, HybridSecret, MLDSA_SIG_LEN, Rnd, TOKEN_SIG_LEN, mldsa_verify, token_verify,
};
use k5control::state::State;
use k5p_crypto::RustCrypto;

use crate::mutate::Shape;
use crate::reach::{self, Reached};
use crate::{Target, corpus};

const P: RustCrypto = RustCrypto;

fn state(d: &[u8]) {
    let Ok(s) = State::decode(&P, d) else { return };
    assert_eq!(
        s.encode(),
        d,
        "a state that decodes encodes to the same bytes"
    );
    let _ = s.hash(&P);
    reach::hit(Reached::ControlState);
}

fn entry(d: &[u8]) {
    let Ok(e) = SignedEntry::decode(d) else {
        return;
    };
    assert_eq!(
        e.encode(),
        d,
        "a signed entry that decodes encodes to the same bytes"
    );
    let _ = (e.body.entry_id(&P), e.cosign_object());
    reach::hit(Reached::ControlEntry);
    if let Ok(change) = e.body.change(&P) {
        let (change_type, bytes) = change.encode();
        assert_eq!(change_type, e.body.change_type);
        reach::hit(Reached::ControlChange);
        assert_eq!(
            bytes, e.body.change,
            "a change that decodes encodes the same"
        );
    }
}

fn objects(d: &[u8]) {
    if let Ok(o) = Heartbeat::decode(d) {
        assert_eq!(o.encode(), d);
        reach::hit(Reached::ControlObject);
    }
    if let Ok(o) = Notice::decode(d) {
        assert_eq!(o.encode(), d);
        let _ = o.verify(&P);
    }
    if let Ok(o) = Pass::decode(d) {
        assert_eq!(o.encode(), d);
    }
    if let Ok(o) = Invite::decode(d) {
        assert_eq!(o.encode(), d);
    }
}

/// A control frame: the first byte is the `ctype`, the rest the body.
fn frames(d: &[u8]) {
    let Some((ctype, body)) = d.split_first() else {
        return;
    };
    let Ok(frame) = Frame::decode(*ctype, body) else {
        return;
    };
    let (back, bytes) = frame.encode();
    assert_eq!(back, *ctype, "a frame keeps its ctype");
    assert!(
        bytes == body,
        "a frame that decodes encodes to the same bytes"
    );
    assert!(Frame::known(*ctype));
    let _ = carried_on(*ctype, Session::Restricted);
    reach::hit(Reached::ControlFrame);
}

/// One body for each of a few frames, with its `ctype` in front.
fn frame_seeds() -> Vec<Vec<u8>> {
    let with = |ctype: u8, body: Vec<u8>| {
        let mut seed = vec![ctype];
        seed.extend(body);
        seed
    };
    vec![
        with(0x10, vec![0; 89]),
        with(0x11, vec![0; 42]),
        with(0x12, vec![1; 300]),
        with(
            0x14,
            [&[3u8, 0, 0, 0, 1, 2, 3][..], &[2, 0, 0, 0, 4, 5]].concat(),
        ),
        with(0x18, vec![0; 33]),
        with(0x1E, vec![1; 9]),
        with(0x1F, vec![0]),
        with(0x25, Vec::new()),
        with(0x26, [&[6u8; 32][..], &300_000u32.to_le_bytes()].concat()),
        with(
            0x27,
            [&[1u8][..], &[6; 32], &[0, 0x80, 0, 0], &[7; 40]].concat(),
        ),
        with(0x2A, [&[8u8; 8][..], &[4]].concat()),
    ]
}

fn files(d: &[u8]) {
    let Ok(messages) = file::read(d) else { return };
    // Any valid cut reads; written again it is the exporter's cut, which reads the same.
    let written = file::write(&messages).expect("what was read fits a file");
    assert_eq!(file::read(&written).expect("reads"), messages);
    reach::hit(Reached::ControlFile);
    let _ = file::import(&P, messages);
}

/// The states of the vector files, small enough to apply to on every input.
fn parents() -> &'static [State] {
    static STATES: OnceLock<Vec<State>> = OnceLock::new();
    STATES.get_or_init(|| {
        corpus::control(1000, |b| b.len() < 40_000 && b.starts_with(&[0x20, 1]))
            .iter()
            .filter_map(|b| State::decode(&P, b).ok())
            .take(12)
            .collect()
    })
}

fn applied(d: &[u8]) {
    let Ok(e) = SignedEntry::decode(d) else {
        return;
    };
    let Ok(change) = e.body.change(&P) else {
        return;
    };
    if matches!(change, Change::Birth(_) | Change::Reroot { .. }) {
        return;
    }
    for parent in parents() {
        if let Ok(after) = apply(&P, parent, &change) {
            after
                .well_formed(&P)
                .expect("an applied change gives a well-formed state");
            let bytes = after.encode();
            assert_eq!(State::decode(&P, &bytes).as_ref(), Ok(&after));
            reach::hit(Reached::ControlApplied);
        }
    }
}

struct Counter(u64);

impl FreshBytes for Counter {
    fn fill(&mut self, out: &mut [u8; 32]) {
        self.0 += 1;
        out[..8].copy_from_slice(&self.0.to_le_bytes());
    }
}

const MLDSA_MESSAGE: &[u8] = b"k5r heartbeatthe fuzz target's object";

/// A key pair and one good ML-DSA-65 signature of [`MLDSA_MESSAGE`].
fn mldsa_world() -> &'static (HybridSecret, [u8; MLDSA_SIG_LEN]) {
    static WORLD: OnceLock<(HybridSecret, [u8; MLDSA_SIG_LEN])> = OnceLock::new();
    WORLD.get_or_init(|| {
        let signer = HybridSecret::from_seed(&P, &[0x24; 32]).expect("a key pair");
        let hybrid = signer
            .sign(
                b"k5r heartbeat",
                b"the fuzz target's object",
                Rnd::fresh(&mut Counter(0)),
            )
            .expect("signs");
        let mut sig = [0u8; MLDSA_SIG_LEN];
        sig.copy_from_slice(&hybrid[64..]);
        (signer, sig)
    })
}

fn mldsa_differential(d: &[u8]) {
    let Ok(sig) = <&[u8; MLDSA_SIG_LEN]>::try_from(d) else {
        return;
    };
    let (signer, good) = mldsa_world();
    let key = &signer.public().mldsa;
    let ours = mldsa_verify(key, MLDSA_MESSAGE, sig).is_ok();
    let theirs = UnparsedPublicKey::new(&ML_DSA_65, &key[..])
        .verify(MLDSA_MESSAGE, d)
        .is_ok();
    assert_eq!(
        ours, theirs,
        "this verifier and AWS-LC differ on an ML-DSA-65 signature"
    );
    assert!(
        !ours || sig == good,
        "a signature other than the one made verifies"
    );
    if ours {
        reach::hit(Reached::ControlMldsaAccepted);
    }
}

/// Entry 0 of the vectors: the admin list's key records, the body its tokens approved,
/// and each approval.
struct Tokens {
    body: Vec<u8>,
    digest: [u8; 32],
    approvals: Vec<([u8; 34], [u8; TOKEN_SIG_LEN])>,
}

fn tokens() -> &'static Tokens {
    static TOKENS: OnceLock<Tokens> = OnceLock::new();
    TOKENS.get_or_init(|| {
        corpus::control(1000, |b| b.starts_with(&[1, 1]))
            .iter()
            .find_map(|b| {
                let e = SignedEntry::decode(b).ok()?;
                let Ok(Change::Birth(state)) = e.body.change(&P) else {
                    return None;
                };
                let approvals = e
                    .approvals
                    .iter()
                    .filter_map(|a| match a {
                        k5control::entry::Approval::Indexed(i, sig) => {
                            Some((*state.admin.get(usize::from(*i))?, *sig))
                        }
                        k5control::entry::Approval::Keyed(..) => None,
                    })
                    .collect();
                Some(Tokens {
                    body: e.body.encode(),
                    digest: e.body.approval_digest(&P),
                    approvals,
                })
            })
            .expect("the vectors hold an entry 0")
    })
}

/// Half of the P-256 group order, rounded down: the largest low `s`.
const P256_HALF_ORDER: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b, 0xcf, 0x42, 0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31, 0x92, 0xa8,
];

fn token_differential(d: &[u8]) {
    let Ok(sig) = <&[u8; TOKEN_SIG_LEN]>::try_from(d) else {
        return;
    };
    let t = tokens();
    let approved = [&b"k5r approve"[..], &t.body].concat();
    for (record, _) in &t.approvals {
        let ours = token_verify(record, &t.digest, sig).is_ok();
        match record[0] {
            // Ed25519: this verifier is strict, so it accepts no more than AWS-LC does.
            1 | 3 => {
                let theirs = UnparsedPublicKey::new(&ED25519, &record[1..33])
                    .verify(&t.digest, d)
                    .is_ok();
                assert!(
                    !ours || theirs,
                    "an Ed25519 signature verifies here and not there"
                );
                if ours {
                    reach::hit(Reached::ControlTokenEd25519);
                }
            }
            // P-256: the same verdict whenever s is in the lower half; never accepted
            // here when it is not. AWS-LC hashes the message itself and takes the point
            // uncompressed, so it is asked only when this side accepts or s is low.
            2 => {
                let low = sig[32..] <= P256_HALF_ORDER[..];
                assert!(!ours || low, "a high-s P-256 signature verifies");
                let Some(point) = uncompressed(&record[1..]) else {
                    assert!(!ours, "a signature verifies under a key that is no point");
                    continue;
                };
                let theirs = UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &point[..])
                    .verify(&approved, d)
                    .is_ok();
                assert_eq!(
                    ours,
                    theirs && low,
                    "this verifier and AWS-LC differ on P-256"
                );
                if ours {
                    reach::hit(Reached::ControlTokenP256);
                }
            }
            _ => assert!(!ours),
        }
    }
}

/// The uncompressed form of a compressed P-256 point, by this workspace's own check of
/// the record (the shape check a state makes).
fn uncompressed(compressed: &[u8]) -> Option<Vec<u8>> {
    k5control::keys::p256_uncompressed(compressed)
}

/// Every target of this file.
pub fn targets() -> Vec<Target> {
    vec![
        Target {
            name: "control_frames",
            what: "a control frame's body by its ctype: decode, the lengths and codes, encode back the same",
            run: frames,
            seeds: frame_seeds,
            shape: Shape {
                fields: &[(0, 1), (1, 8), (9, 32), (41, 8)],
                lengths: &[1, 10, 34, 43, 90],
                max_len: 8_192,
            },
            max_alloc: 1024 * 1024,
        },
        Target {
            name: "control_state",
            what: "a roster state: decode, the shape rules, encode back the same",
            run: state,
            seeds: || corpus::control(1000, |b| b.len() < 40_000 && b.starts_with(&[0x20, 1])),
            shape: Shape {
                fields: &[
                    (0, 2),
                    (2, 11),
                    (15, 1),
                    (16, 34),
                    (118, 4),
                    (4139, 2),
                    (4141, 16),
                ],
                lengths: &[34_593, 34_595, 15, 4139],
                max_len: 48_000,
            },
            max_alloc: 8 * 1024 * 1024,
        },
        Target {
            name: "control_entry",
            what: "a signed entry and its change: decode and encode agree",
            run: entry,
            seeds: || corpus::control(200, |b| b.len() < 60_000 && SignedEntry::decode(b).is_ok()),
            shape: Shape {
                fields: &[
                    (0, 2),
                    (2, 32),
                    (34, 8),
                    (42, 32),
                    (74, 1),
                    (75, 4),
                    (79, 16),
                ],
                lengths: &[111, 112, 6895, 3486],
                max_len: 64_000,
            },
            max_alloc: 8 * 1024 * 1024,
        },
        Target {
            name: "control_objects",
            what: "heartbeat, notice, pass, invite: decode and encode agree",
            run: objects,
            seeds: || {
                corpus::control(100, |b| {
                    Heartbeat::decode(b).is_ok()
                        || Notice::decode(b).is_ok()
                        || Pass::decode(b).is_ok()
                        || Invite::decode(b).is_ok()
                })
            },
            shape: Shape {
                fields: &[
                    (0, 2),
                    (2, 32),
                    (34, 8),
                    (42, 8),
                    (66, 1),
                    (67, 34),
                    (127, 2),
                ],
                lengths: &[3459, 165, 263, 3708, 3607, 164, 264],
                max_len: 4096,
            },
            max_alloc: 256 * 1024,
        },
        Target {
            name: "control_file",
            what: "control messages in a file: any valid cut reads, and reads the same once rewritten; large entries in parts",
            run: files,
            seeds: || corpus::control(14, |b| b.len() < 70_000 && file::read(b).is_ok()),
            shape: Shape {
                fields: &[(0, 4), (4, 1), (5, 1), (6, 2), (8, 2), (10, 2), (12, 2)],
                lengths: &[14, 13, 15, 0, 50],
                max_len: 72_000,
            },
            max_alloc: 4 * 1024 * 1024,
        },
        Target {
            name: "control_apply",
            what: "a change applied to each state of the vectors: what applies gives a well-formed state that decodes",
            run: applied,
            seeds: || {
                // The states are read before any input is measured.
                let _ = parents();
                corpus::control(200, |b| b.len() < 20_000 && SignedEntry::decode(b).is_ok())
            },
            shape: Shape {
                fields: &[
                    (74, 1),
                    (75, 4),
                    (79, 16),
                    (95, 32),
                    (127, 1),
                    (129, 4),
                    (3349, 8),
                ],
                lengths: &[111, 6895, 3486],
                max_len: 24_000,
            },
            max_alloc: 64 * 1024 * 1024,
        },
        Target {
            name: "control_mldsa_differential",
            what: "ML-DSA-65 verification against AWS-LC: the same verdict on every changed signature, and none but the one made verifies",
            run: mldsa_differential,
            seeds: || vec![mldsa_world().1.to_vec()],
            shape: Shape {
                // The challenge; coefficients of z; the hint's positions and counts.
                fields: &[
                    (0, 48),
                    (48, 10),
                    (1648, 10),
                    (3238, 10),
                    (3248, 55),
                    (3303, 6),
                    (3308, 1),
                ],
                lengths: &[MLDSA_SIG_LEN],
                max_len: MLDSA_SIG_LEN,
            },
            max_alloc: 1024 * 1024,
        },
        Target {
            name: "control_token_differential",
            what: "token signatures against AWS-LC: strict Ed25519 accepts no more; P-256 the same verdict for low s, never high s",
            run: token_differential,
            seeds: || {
                tokens()
                    .approvals
                    .iter()
                    .map(|(_, sig)| sig.to_vec())
                    .collect()
            },
            shape: Shape {
                fields: &[(0, 32), (32, 32), (32, 1), (63, 1)],
                lengths: &[TOKEN_SIG_LEN],
                max_len: TOKEN_SIG_LEN,
            },
            max_alloc: 1024 * 1024,
        },
    ]
}
