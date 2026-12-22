//! The signer's target (`k5-signer`): a signer that has caught up is given any bytes
//! as a submission, and then the same bytes with one bit of the change turned.
//!
//! The failure that matters is the one that freezes a fleet: two different bodies
//! co-signed for one position. Whatever it is given, the signer must not do that; what
//! it co-signs must verify under its key; and the same body again must get the same
//! bytes back.

use std::sync::OnceLock;

use k5control::entry::{Change, SignedEntry};
use k5control::sig::{FreshBytes, HybridSecret};
use k5p_crypto::RustCrypto;
use k5roster::reroot::Machine;
use k5signer::{Code, Records, Signer, Via};

use crate::mutate::Shape;
use crate::reach::{self, Reached};
use crate::{Target, corpus};

const P: RustCrypto = RustCrypto;

/// A counter in place of the operating system's bytes: every signature fresh, and
/// every run the same.
struct Counter(u64);

impl FreshBytes for Counter {
    fn fill(&mut self, out: &mut [u8; 32]) {
        self.0 += 1;
        out[..8].copy_from_slice(&self.0.to_le_bytes());
    }
}

/// The vectors' chain (entry 0 and the entry on it) and the TEST signer key that
/// co-signed it.
fn world() -> &'static (Vec<SignedEntry>, HybridSecret) {
    static WORLD: OnceLock<(Vec<SignedEntry>, HybridSecret)> = OnceLock::new();
    WORLD.get_or_init(|| {
        let entries: Vec<SignedEntry> = corpus::control(200, |b| b.len() < 60_000)
            .iter()
            .filter_map(|b| SignedEntry::decode(b).ok())
            .collect();
        let birth = entries
            .iter()
            .find(|e| matches!(e.body.change(&P), Ok(Change::Birth(_))))
            .expect("the vectors hold an entry 0")
            .clone();
        let id = birth.body.entry_id(&P);
        let first = entries
            .iter()
            .find(|e| e.body.prev == id && e.body.epoch == 1)
            .expect("the vectors hold an entry on entry 0")
            .clone();
        // The vectors' active signer key: the seed of the byte 24 repeated.
        let key = HybridSecret::from_seed(&P, &[0x24; 32]).expect("a key pair");
        first
            .verify_cosign(key.public())
            .expect("the vectors' chain is co-signed by that key");
        (vec![birth, first], key)
    })
}

/// One body the signer co-signed in a run.
struct Signed {
    id: [u8; 32],
    prev: [u8; 32],
    reroot: bool,
    bytes: Vec<u8>,
}

fn submit(d: &[u8]) {
    let (chain, key) = world();
    let machine = Machine::start(&P, chain.clone(), None).expect("the vectors' chain replays");
    let mut signer = Signer::start(machine, Some(Records::default()), 1000);
    let hub = signer.machine().log().state().hubs[0].peer_id;
    let head = signer.machine().log().head();
    signer.hub_answers(&P, hub, head, &[]);
    assert!(signer.caught_up());
    let mut fresh = Counter(0);
    // The submission; another body for the same position (one bit of the change
    // turned, if the bytes are long enough to have one); and the first again.
    let mut other = d.to_vec();
    if let Some(byte) = other.get_mut(80) {
        *byte ^= 1;
    }
    let mut signed: Vec<Signed> = Vec::new();
    for bytes in [d, &other[..], d] {
        let answer = signer.submit(&P, key, &mut fresh, bytes, Via::Network);
        if answer.code != Code::Accepted {
            continue;
        }
        let entry_bytes = answer.entry.expect("code 0 carries the entry");
        let entry = SignedEntry::decode(&entry_bytes).expect("what it co-signed decodes");
        entry
            .verify_cosign(key.public())
            .expect("its co-signature verifies under its key");
        let id = entry.body.entry_id(&P);
        let reroot = matches!(entry.body.change(&P), Ok(Change::Reroot { .. }));
        if let Some(before) = signed.iter().find(|s| s.id == id) {
            assert!(answer.again, "the same body again is the stored answer");
            assert!(before.bytes == entry_bytes, "and the same bytes");
        } else {
            assert!(!answer.again);
            assert!(
                !signed
                    .iter()
                    .any(|s| s.prev == entry.body.prev && s.reroot == reroot),
                "two different bodies co-signed for one position"
            );
            signed.push(Signed {
                id,
                prev: entry.body.prev,
                reroot,
                bytes: entry_bytes,
            });
            reach::hit(Reached::SignerCosigned);
        }
    }
}

/// This file's targets.
pub fn targets() -> Vec<Target> {
    vec![Target {
        name: "signer_submit",
        what: "a caught-up signer given any bytes as a submission, another body for the position, and the first again: never two bodies for one position",
        run: submit,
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
        max_alloc: 16 * 1024 * 1024,
    }]
}
