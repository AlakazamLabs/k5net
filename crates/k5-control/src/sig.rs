//! Signatures (§1): a token's signature over a 32-byte digest, and the hybrid signature
//! (Ed25519 then ML-DSA-65) of a signer or a device.
//!
//! - **Ed25519 is verified strictly, everywhere** ([`ed25519_verify`]): the library's
//!   `verify_strict`, and nothing else. The other half of §1's rule, that the public key
//!   is a canonical encoding of a point not of small order, is a rule of the state
//!   ([`crate::keys::ed25519_well_formed`]).
//! - **ML-DSA-65 is the algorithm itself** (not the pre-hashed form), with an empty
//!   context string, from the library's portable code.
//! - **Signing is hedged:** [`HybridSecret::sign`] takes an [`Rnd`], and the only way to
//!   make one outside tests is [`Rnd::fresh`], from a source of fresh bytes. The chosen
//!   `rnd` the vectors use exists only for tests (`vector-rnd`).
//! - **ECDSA P-256 (`alg 2`):** the digest is the message hash as it is; the signature
//!   is exactly 64 bytes `r ‖ s`; and **`s` must be in the lower half**, which this file
//!   checks itself before the library is asked (`p256` 0.14.0 does not).

use ecdsa::signature::hazmat::PrehashVerifier as _;
use ed25519_dalek::ed25519::signature::Signer as _;
use k5p_crypto::{CryptoError, Provider, Zeroizing};
use libcrux_ml_dsa::ml_dsa_65::{
    MLDSA65Signature, MLDSA65SigningKey, MLDSA65VerificationKey, portable,
};
use zeroize::Zeroize;

use crate::state::{HybridPublic, KEY_RECORD_LEN, MLDSA_PK_LEN};

/// The length of an Ed25519 or an ECDSA P-256 signature.
pub const TOKEN_SIG_LEN: usize = 64;
/// The length of an ML-DSA-65 signature.
pub const MLDSA_SIG_LEN: usize = 3309;
/// The length of a hybrid signature: Ed25519's 64 bytes, then ML-DSA-65's 3,309.
pub const HYBRID_SIG_LEN: usize = TOKEN_SIG_LEN + MLDSA_SIG_LEN;

/// A signature did not verify, or could not be judged. It says no more than that.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BadSignature;

/// §1: what a token signs: `HASH(label ‖ object bytes)`.
pub fn token_digest<P: Provider>(p: &P, label: &[u8], object: &[u8]) -> [u8; 32] {
    p.hash(&[label, object])
}

/// Strict Ed25519 verification (§1): `S` below the group order, `R` a canonical encoding
/// of a point not of small order, and the equation as written with no cofactor.
pub fn ed25519_verify(
    key: &[u8; 32],
    message: &[u8],
    signature: &[u8; TOKEN_SIG_LEN],
) -> Result<(), BadSignature> {
    let key = ed25519_dalek::VerifyingKey::from_bytes(key).map_err(|_| BadSignature)?;
    let signature = ed25519_dalek::Signature::from_bytes(signature);
    key.verify_strict(message, &signature)
        .map_err(|_| BadSignature)
}

/// A token's (or the recovery key's) signature over a digest, under its key record.
///
/// `alg 1` and `alg 3`: Ed25519 over the digest. `alg 2`: ECDSA P-256 with the digest as
/// the message hash.
pub fn token_verify(
    record: &[u8; KEY_RECORD_LEN],
    digest: &[u8; 32],
    signature: &[u8; TOKEN_SIG_LEN],
) -> Result<(), BadSignature> {
    match record[0] {
        1 | 3 if record[33] == 0 => {
            let mut key = [0u8; 32];
            key.copy_from_slice(&record[1..33]);
            ed25519_verify(&key, digest, signature)
        }
        2 => p256_verify(&record[1..], digest, signature),
        _ => Err(BadSignature),
    }
}

/// Half of the P-256 group order, rounded down, big-endian: the largest `s` of a
/// signature in low-`s` form.
const P256_HALF_ORDER: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b, 0xcf, 0x42, 0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31, 0x92, 0xa8,
];

/// ECDSA P-256 over a 32-byte digest (§1): `key` is the compressed point of a key
/// record, the signature is `r ‖ s`, each 32 bytes big-endian, and a signature whose `s`
/// is in the upper half is refused before anything else is looked at.
pub fn p256_verify(
    key: &[u8],
    digest: &[u8; 32],
    signature: &[u8; TOKEN_SIG_LEN],
) -> Result<(), BadSignature> {
    // Big-endian numbers of one length compare as their bytes do.
    if signature[32..] > P256_HALF_ORDER[..] {
        return Err(BadSignature);
    }
    if key.len() != 33 || !matches!(key[0], 2 | 3) {
        return Err(BadSignature);
    }
    let key =
        ecdsa::VerifyingKey::<p256::NistP256>::from_sec1_bytes(key).map_err(|_| BadSignature)?;
    let signature =
        ecdsa::Signature::<p256::NistP256>::from_slice(signature).map_err(|_| BadSignature)?;
    key.verify_prehash(digest, &signature)
        .map_err(|_| BadSignature)
}

/// `label ‖ object`, the message of a hybrid signature.
fn labelled(label: &[u8], object: &[u8]) -> Vec<u8> {
    let mut message = Vec::with_capacity(label.len() + object.len());
    message.extend_from_slice(label);
    message.extend_from_slice(object);
    message
}

/// ML-DSA-65 itself (FIPS 204's ML-DSA.Verify, not the pre-hashed form) with an empty
/// context string, by the library's portable code. The one place it is called.
pub fn mldsa_verify(
    key: &[u8; MLDSA_PK_LEN],
    message: &[u8],
    signature: &[u8; MLDSA_SIG_LEN],
) -> Result<(), BadSignature> {
    portable::verify(
        &MLDSA65VerificationKey::new(*key),
        message,
        b"",
        &MLDSA65Signature::new(*signature),
    )
    .map_err(|_| BadSignature)
}

/// A hybrid signature over `label ‖ object`: **both** parts must verify (§1).
pub fn hybrid_verify(
    key: &HybridPublic,
    label: &[u8],
    object: &[u8],
    signature: &[u8; HYBRID_SIG_LEN],
) -> Result<(), BadSignature> {
    let message = labelled(label, object);
    let mut ed = [0u8; TOKEN_SIG_LEN];
    ed.copy_from_slice(&signature[..TOKEN_SIG_LEN]);
    let mut mldsa = [0u8; MLDSA_SIG_LEN];
    mldsa.copy_from_slice(&signature[TOKEN_SIG_LEN..]);
    // Both are checked whatever the first says: the answer is one bit either way.
    let ed_ok = ed25519_verify(&key.ed, &message, &ed).is_ok();
    let mldsa_ok = mldsa_verify(&key.mldsa, &message, &mldsa).is_ok();
    if ed_ok && mldsa_ok {
        Ok(())
    } else {
        Err(BadSignature)
    }
}

/// Where fresh bytes come from: in a running machine, the operating system's generator
/// and nothing else.
pub trait FreshBytes {
    /// Fills `out` with 32 bytes that were never used before.
    fn fill(&mut self, out: &mut [u8; 32]);
}

/// The 32-byte `rnd` of one ML-DSA signature (§1: a signer MUST sign hedged). It cannot
/// be made from bytes a caller chose, except in tests.
pub struct Rnd(Zeroizing<[u8; 32]>);

impl Rnd {
    /// A fresh `rnd` for one signature.
    pub fn fresh(source: &mut dyn FreshBytes) -> Self {
        let mut bytes = Zeroizing::new([0u8; 32]);
        source.fill(&mut bytes);
        Rnd(bytes)
    }

    /// A chosen `rnd`: the vectors' 32 zero bytes. Tests only; a build that ships does
    /// not have this function (`scripts/check.sh` checks the feature is off there).
    #[cfg(any(test, feature = "vector-rnd"))]
    pub fn fixed(bytes: [u8; 32]) -> Self {
        Rnd(Zeroizing::new(bytes))
    }
}

/// The ML-DSA-65 signing key, wiped when dropped.
struct MldsaSecret(Box<MLDSA65SigningKey>);

impl Drop for MldsaSecret {
    fn drop(&mut self) {
        self.0.as_mut_slice().zeroize();
    }
}

/// A hybrid key pair made from one seed (§1): a software signer key or device key.
pub struct HybridSecret {
    ed: ed25519_dalek::SigningKey,
    mldsa: MldsaSecret,
    public: HybridPublic,
}

impl HybridSecret {
    /// §1: the two keys never share a secret. The Ed25519 private key is
    /// `HKDF-Expand(HKDF-Extract("", seed), "k5p ed25519", 32)`, and the ML-DSA-65 key
    /// pair is FIPS 204's key generation from
    /// `HKDF-Expand(HKDF-Extract("", seed), "k5p ml-dsa", 32)`.
    pub fn from_seed<P: Provider>(p: &P, seed: &[u8; 32]) -> Result<Self, CryptoError> {
        let prk = p.hkdf_extract(b"", seed);
        let mut ed_seed = Zeroizing::new([0u8; 32]);
        p.hkdf_expand(&prk, b"k5p ed25519", &mut ed_seed[..])?;
        let mut mldsa_seed = Zeroizing::new([0u8; 32]);
        p.hkdf_expand(&prk, b"k5p ml-dsa", &mut mldsa_seed[..])?;
        let ed = ed25519_dalek::SigningKey::from_bytes(&ed_seed);
        let pair = portable::generate_key_pair(*mldsa_seed);
        let mut mldsa_public = Box::new([0u8; MLDSA_PK_LEN]);
        mldsa_public.copy_from_slice(pair.verification_key.as_slice());
        let public = HybridPublic {
            ed: ed.verifying_key().to_bytes(),
            mldsa: mldsa_public,
        };
        Ok(HybridSecret {
            ed,
            mldsa: MldsaSecret(Box::new(pair.signing_key)),
            public,
        })
    }

    /// The public half.
    pub fn public(&self) -> &HybridPublic {
        &self.public
    }

    /// Signs `label ‖ object` with both keys: Ed25519's 64 bytes, then ML-DSA-65's
    /// 3,309 (the algorithm itself, an empty context, hedged with `rnd`).
    pub fn sign(
        &self,
        label: &[u8],
        object: &[u8],
        rnd: Rnd,
    ) -> Result<Box<[u8; HYBRID_SIG_LEN]>, BadSignature> {
        let message = labelled(label, object);
        let ed = self.ed.sign(&message).to_bytes();
        let mldsa =
            portable::sign(&self.mldsa.0, &message, b"", *rnd.0).map_err(|_| BadSignature)?;
        let mut out = Box::new([0u8; HYBRID_SIG_LEN]);
        out[..TOKEN_SIG_LEN].copy_from_slice(&ed);
        out[TOKEN_SIG_LEN..].copy_from_slice(mldsa.as_slice());
        Ok(out)
    }
}
