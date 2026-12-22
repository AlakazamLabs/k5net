//! The `ring` provider: AES-256-GCM, ChaCha20-Poly1305, SHA-256, HMAC and HKDF from
//! `ring`; the primitives `ring` doesn't offer from the development provider's crates.

use zeroize::Zeroizing;

use crate::{
    AeadAlg, CryptoError, DH_LEN, HKDF_MAX_OUT, KEM_CT_LEN, KEM_DK_LEN, KEM_EK_LEN,
    KEM_ENCAPS_SEED_LEN, KEM_KEYGEN_SEED_LEN, KEY_LEN, KemKeyPair, NONCE_LEN, Provider, TAG_LEN,
    XNONCE_LEN, shared::Shared,
};

/// The `ring` provider (`ring` 0.17, assembly behind Rust).
///
/// | Primitive | Code |
/// |---|---|
/// | SHA-256, HMAC-SHA-256, HKDF-SHA-256 | `ring` |
/// | AES-256-GCM, ChaCha20-Poly1305 | `ring` |
/// | keyed BLAKE2s, XChaCha20-Poly1305 | `blake2`, `chacha20poly1305` (`ring` has neither) |
/// | X25519 | `x25519-dalek` (`ring` takes no X25519 secret key from bytes) |
/// | ML-KEM-768 | `libcrux-ml-kem`, portable (`ring` has no ML-KEM) |
///
/// Each AEAD call sets up the key schedule from the key it is given; `ring` does that on
/// the stack, with no allocation. [`Provider::aead_key`] returns `None` (its default):
/// `ring` 0.17.14's key types have no `Drop` that wipes them, and wiping their memory
/// would need `unsafe`, so no key schedule of `ring`'s outlives a call.
#[derive(Clone, Copy, Debug, Default)]
pub struct Ring;

/// An HKDF output length for `ring`'s `expand`.
struct Len(usize);

impl ring::hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

fn aead_key(alg: AeadAlg, key: &[u8; KEY_LEN]) -> ring::aead::LessSafeKey {
    let a = match alg {
        AeadAlg::Aes256Gcm => &ring::aead::AES_256_GCM,
        AeadAlg::ChaCha20Poly1305 => &ring::aead::CHACHA20_POLY1305,
    };
    let k = ring::aead::UnboundKey::new(a, key).expect("the key is 32 bytes");
    ring::aead::LessSafeKey::new(k)
}

impl Provider for Ring {
    fn hash(&self, parts: &[&[u8]]) -> [u8; KEY_LEN] {
        let mut c = ring::digest::Context::new(&ring::digest::SHA256);
        for p in parts {
            c.update(p);
        }
        let mut out = [0u8; KEY_LEN];
        out.copy_from_slice(c.finish().as_ref());
        out
    }

    fn hkdf_extract(&self, salt: &[u8], ikm: &[u8]) -> Zeroizing<[u8; KEY_LEN]> {
        // HKDF-Extract is HMAC with the salt as the key (RFC 5869 §2.2). `ring` keeps the
        // pseudorandom key inside its own type, so it is computed here as that HMAC.
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, salt);
        let mut out = Zeroizing::new([0u8; KEY_LEN]);
        out.copy_from_slice(ring::hmac::sign(&key, ikm).as_ref());
        out
    }

    fn hkdf_expand(
        &self,
        prk: &[u8; KEY_LEN],
        info: &[u8],
        out: &mut [u8],
    ) -> Result<(), CryptoError> {
        if out.len() > HKDF_MAX_OUT {
            return Err(CryptoError);
        }
        let prk = ring::hkdf::Prk::new_less_safe(ring::hkdf::HKDF_SHA256, prk);
        let info = [info];
        prk.expand(&info, Len(out.len()))
            .and_then(|okm| okm.fill(out))
            .map_err(|_| CryptoError)
    }

    fn hmac(&self, key: &[u8], parts: &[&[u8]]) -> [u8; KEY_LEN] {
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key);
        let mut c = ring::hmac::Context::with_key(&key);
        for p in parts {
            c.update(p);
        }
        let mut out = [0u8; KEY_LEN];
        out.copy_from_slice(c.sign().as_ref());
        out
    }

    fn mac(&self, key: &[u8], parts: &[&[u8]]) -> Result<[u8; TAG_LEN], CryptoError> {
        Shared.mac(key, parts)
    }

    fn aead_seal(
        &self,
        alg: AeadAlg,
        key: &[u8; KEY_LEN],
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
    ) -> [u8; TAG_LEN] {
        let tag = aead_key(alg, key)
            .seal_in_place_separate_tag(
                ring::aead::Nonce::assume_unique_for_key(*nonce),
                ring::aead::Aad::from(aad),
                buf,
            )
            .expect("sealing fails only for inputs longer than the cipher's limit");
        let mut out = [0u8; TAG_LEN];
        out.copy_from_slice(tag.as_ref());
        out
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
        aead_key(alg, key)
            .open_in_place_separate_tag(
                ring::aead::Nonce::assume_unique_for_key(*nonce),
                ring::aead::Aad::from(aad),
                ring::aead::Tag::from(*tag),
                buf,
                0..,
            )
            .map(|_| ())
            .map_err(|_| CryptoError)
    }

    fn xaead_seal(
        &self,
        key: &[u8; KEY_LEN],
        nonce: &[u8; XNONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
    ) -> [u8; TAG_LEN] {
        Shared.xaead_seal(key, nonce, aad, buf)
    }

    fn xaead_open(
        &self,
        key: &[u8; KEY_LEN],
        nonce: &[u8; XNONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), CryptoError> {
        Shared.xaead_open(key, nonce, aad, buf, tag)
    }

    fn dh_public(&self, sk: &[u8; DH_LEN]) -> [u8; DH_LEN] {
        Shared.dh_public(sk)
    }

    fn dh(
        &self,
        sk: &[u8; DH_LEN],
        pk: &[u8; DH_LEN],
    ) -> Result<Zeroizing<[u8; DH_LEN]>, CryptoError> {
        Shared.dh(sk, pk)
    }

    fn kem_keygen(&self, seed: &[u8; KEM_KEYGEN_SEED_LEN]) -> KemKeyPair {
        Shared.kem_keygen(seed)
    }

    fn kem_encaps(
        &self,
        ek: &[u8; KEM_EK_LEN],
        randomness: &[u8; KEM_ENCAPS_SEED_LEN],
    ) -> Result<([u8; KEM_CT_LEN], Zeroizing<[u8; KEY_LEN]>), CryptoError> {
        Shared.kem_encaps(ek, randomness)
    }

    fn kem_decaps(&self, dk: &[u8; KEM_DK_LEN], ct: &[u8; KEM_CT_LEN]) -> Zeroizing<[u8; KEY_LEN]> {
        Shared.kem_decaps(dk, ct)
    }
}
