//! X25519 and the whole K5P handshake through `k5-p-crypto`'s providers (`--kex`).
//!
//! Rows:
//! - `dh_public` and `dh`: one X25519 operation through `Provider`, per provider;
//! - `handshake`: one complete restricted handshake, both ends in one thread (INIT built,
//!   its mac1 checked, opened, RESP built, opened by the initiator, CONF opened by the
//!   responder): every X25519, ML-KEM-768, hash, KDF and AEAD operation both machines do;
//! - `aws-lc+dalek`: the `aws-lc` provider with X25519 taken from `x25519-dalek`
//!   instead, so the X25519 choice is measured alone, everything else held the same.
//!
//! Correctness first, and it fails loudly: every provider's handshake must end with the
//! same transcript hash and session secrets on both ends, and the same across providers
//! (the inputs are fixed).

use std::hint::black_box;

use k5p::handshake::*;
use k5p::wire::*;
use k5p_crypto::providers::{AwsLc, Ring, RustCrypto};
use k5p_crypto::{
    AeadAlg, CryptoError, DH_LEN, KEM_CT_LEN, KEM_DK_LEN, KEM_EK_LEN, KEM_ENCAPS_SEED_LEN,
    KEM_KEYGEN_SEED_LEN, KEY_LEN, KemKeyPair, NONCE_LEN, Provider, TAG_LEN, XNONCE_LEN, Zeroizing,
};

use crate::harness::{self, Cfg};

const NETWORK: [u8; 32] = [0x09; 32];
const S_I: [u8; 32] = [0x01; 32];
const S_R: [u8; 32] = [0x02; 32];
const BK: [u8; 32] = [0x12; 32];

/// `aws-lc` for everything but X25519, which comes from the development provider
/// (`x25519-dalek`).
#[derive(Clone, Copy, Default)]
pub struct AwsLcDalek;

impl Provider for AwsLcDalek {
    fn hash(&self, parts: &[&[u8]]) -> [u8; KEY_LEN] {
        AwsLc.hash(parts)
    }
    fn hkdf_extract(&self, salt: &[u8], ikm: &[u8]) -> Zeroizing<[u8; KEY_LEN]> {
        AwsLc.hkdf_extract(salt, ikm)
    }
    fn hkdf_expand(
        &self,
        prk: &[u8; KEY_LEN],
        info: &[u8],
        out: &mut [u8],
    ) -> Result<(), CryptoError> {
        AwsLc.hkdf_expand(prk, info, out)
    }
    fn hmac(&self, key: &[u8], parts: &[&[u8]]) -> [u8; KEY_LEN] {
        AwsLc.hmac(key, parts)
    }
    fn mac(&self, key: &[u8], parts: &[&[u8]]) -> Result<[u8; TAG_LEN], CryptoError> {
        AwsLc.mac(key, parts)
    }
    fn aead_seal(
        &self,
        alg: AeadAlg,
        key: &[u8; KEY_LEN],
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
    ) -> [u8; TAG_LEN] {
        AwsLc.aead_seal(alg, key, nonce, aad, buf)
    }
    fn aead_open(
        &self,
        alg: AeadAlg,
        key: &[u8; KEY_LEN],
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), CryptoError> {
        AwsLc.aead_open(alg, key, nonce, aad, buf, tag)
    }
    fn xaead_seal(
        &self,
        key: &[u8; KEY_LEN],
        nonce: &[u8; XNONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
    ) -> [u8; TAG_LEN] {
        AwsLc.xaead_seal(key, nonce, aad, buf)
    }
    fn xaead_open(
        &self,
        key: &[u8; KEY_LEN],
        nonce: &[u8; XNONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), CryptoError> {
        AwsLc.xaead_open(key, nonce, aad, buf, tag)
    }
    fn dh_public(&self, sk: &[u8; DH_LEN]) -> [u8; DH_LEN] {
        RustCrypto.dh_public(sk)
    }
    fn dh(
        &self,
        sk: &[u8; DH_LEN],
        pk: &[u8; DH_LEN],
    ) -> Result<Zeroizing<[u8; DH_LEN]>, CryptoError> {
        RustCrypto.dh(sk, pk)
    }
    fn kem_keygen(&self, seed: &[u8; KEM_KEYGEN_SEED_LEN]) -> KemKeyPair {
        AwsLc.kem_keygen(seed)
    }
    fn kem_encaps(
        &self,
        ek: &[u8; KEM_EK_LEN],
        randomness: &[u8; KEM_ENCAPS_SEED_LEN],
    ) -> Result<([u8; KEM_CT_LEN], Zeroizing<[u8; KEY_LEN]>), CryptoError> {
        AwsLc.kem_encaps(ek, randomness)
    }
    fn kem_decaps(&self, dk: &[u8; KEM_DK_LEN], ct: &[u8; KEM_CT_LEN]) -> Zeroizing<[u8; KEY_LEN]> {
        AwsLc.kem_decaps(dk, ct)
    }
}

/// What a handshake ends with: the transcript hash and the two directions' secrets, as
/// both ends computed them.
type Outcome = ([u8; 32], [u8; 32], [u8; 32]);

/// One complete restricted handshake, both ends; `s_r_pub` is the responder's static
/// public key (known to both in advance).
fn handshake<P: Provider>(p: &P, s_r_pub: &[u8; 32]) -> Outcome {
    let p1 = Payload1 {
        roster_epoch: 7,
        roster_head: [0x1A; 8],
        pair_key_id: [0; 8],
        lanes_offered: 2,
        join: false,
        invite_id: [0; 8],
    };
    let hs = InitiatorHandshake::start(
        p,
        Suite::AesGcm,
        &NETWORK,
        Zeroizing::new(S_I),
        s_r_pub,
        p1,
        InitRandom {
            sender_index: 0x0D0C_0B0A,
            e_i: Zeroizing::new([0x03; 32]),
            kem_seed: Zeroizing::new([0x05; 64]),
        },
    )
    .expect("an INIT is built");
    let init = Init::parse(hs.init()).expect("INIT parses");
    assert!(
        mac1_is_valid(p, s_r_pub, init.mac1_input(), &init.mac1()),
        "mac1"
    );
    let opened = open_init(p, &NETWORK, &S_R, &init).expect("INIT opens");
    let choice = RespChoice {
        kind: PrincipalKind::Member,
        principal: [0x77; 16],
        psk: None,
        lanes_agreed: 2,
        roster_epoch: 7,
        roster_head: [0x1A; 8],
        bk: &BK,
        biscuit_no: 1,
        previous_static: false,
        submitted_static: false,
        behind_on_roster: false,
    };
    let resp = answer_init(
        p,
        opened,
        &choice,
        RespRandom {
            sender_index: 0x1110_0F0E,
            e_r: Zeroizing::new([0x04; 32]),
            kem_randomness: Zeroizing::new([0x08; 32]),
        },
    )
    .expect("a RESP is built");
    let done = hs
        .finish(p, &resp, &InitiatorPsk::None)
        .expect("the initiator accepts");
    let conf = open_conf(p, &BK, &done.conf).expect("the responder opens its biscuit");
    assert_eq!(conf.th, done.th, "both ends hold the same transcript");
    assert_eq!(conf.secrets.c_i2r[..], done.secrets.c_i2r[..]);
    assert_eq!(conf.secrets.c_r2i[..], done.secrets.c_r2i[..]);
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    a.copy_from_slice(&done.secrets.c_i2r[..]);
    b.copy_from_slice(&done.secrets.c_r2i[..]);
    (done.th, a, b)
}

pub struct KexRow {
    pub provider: &'static str,
    pub op: &'static str,
    pub ns: Vec<f64>,
}

impl KexRow {
    pub fn median_us(&self) -> f64 {
        let n = self.ns.len();
        let m = if n % 2 == 1 {
            self.ns[n / 2]
        } else {
            (self.ns[n / 2 - 1] + self.ns[n / 2]) / 2.0
        };
        m / 1e3
    }
}

fn rows_for<P: Provider>(p: &P, name: &'static str, cfg: &Cfg, out: &mut Vec<KexRow>) {
    let s_r_pub = p.dh_public(&S_R);
    let mut sk = [0x31u8; 32];
    let (_, ns) = harness::measure(cfg, &mut || {
        sk[0] = sk[0].wrapping_add(1);
        black_box(p.dh_public(black_box(&sk)));
    });
    out.push(KexRow {
        provider: name,
        op: "dh_public",
        ns,
    });
    let peer = p.dh_public(&[0x44; 32]);
    let (_, ns) = harness::measure(cfg, &mut || {
        sk[0] = sk[0].wrapping_add(1);
        black_box(
            p.dh(black_box(&sk), black_box(&peer))
                .expect("a valid point"),
        );
    });
    out.push(KexRow {
        provider: name,
        op: "dh",
        ns,
    });
    let (_, ns) = harness::measure(cfg, &mut || {
        black_box(handshake(p, black_box(&s_r_pub)));
    });
    out.push(KexRow {
        provider: name,
        op: "handshake",
        ns,
    });
}

/// Checks, then times. Exits the process non-zero on a check that fails.
pub fn run(cfg: &Cfg) -> Vec<KexRow> {
    let want = handshake(&RustCrypto, &RustCrypto.dh_public(&S_R));
    for (name, got) in [
        ("ring", handshake(&Ring, &Ring.dh_public(&S_R))),
        ("aws-lc", handshake(&AwsLc, &AwsLc.dh_public(&S_R))),
        (
            "aws-lc+dalek",
            handshake(&AwsLcDalek, &AwsLcDalek.dh_public(&S_R)),
        ),
    ] {
        if got != want {
            eprintln!(
                "KEX CHECK FAILED: {name}'s handshake differs from the development provider's"
            );
            std::process::exit(1);
        }
    }
    println!("KEX CHECKS PASSED: four providers, the same transcript and secrets");
    let mut out = Vec::new();
    rows_for(&RustCrypto, "rustcrypto", cfg, &mut out);
    rows_for(&Ring, "ring", cfg, &mut out);
    rows_for(&AwsLc, "aws-lc", cfg, &mut out);
    rows_for(&AwsLcDalek, "aws-lc+dalek", cfg, &mut out);
    out
}

pub fn print(rows: &[KexRow]) {
    println!(
        "{:<14} {:<10} {:>12} {:>12} {:>12}",
        "provider", "op", "median us", "min us", "max us"
    );
    for r in rows {
        println!(
            "{:<14} {:<10} {:>12.2} {:>12.2} {:>12.2}",
            r.provider,
            r.op,
            r.median_us(),
            r.ns[0] / 1e3,
            r.ns[r.ns.len() - 1] / 1e3
        );
    }
    println!("=== BEGIN KEX CSV ===");
    println!("provider,op,us_median,us_min,us_max,rounds");
    for r in rows {
        println!(
            "{},{},{:.3},{:.3},{:.3},{}",
            r.provider,
            r.op,
            r.median_us(),
            r.ns[0] / 1e3,
            r.ns[r.ns.len() - 1] / 1e3,
            r.ns.len()
        );
    }
    println!("=== END KEX CSV ===");
}
