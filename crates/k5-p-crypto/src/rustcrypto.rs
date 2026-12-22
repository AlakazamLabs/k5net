//! The development provider: SHA-256, HMAC, HKDF, AES-256-GCM and ChaCha20-Poly1305 from
//! the RustCrypto crates. Built only with the `dev-provider` feature.

use aes_gcm::aead::KeyInit;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::shared::{Shared, open_with, seal_with};

use crate::{
    AeadAlg, CryptoError, DH_LEN, HKDF_MAX_OUT, KEM_CT_LEN, KEM_DK_LEN, KEM_EK_LEN,
    KEM_ENCAPS_SEED_LEN, KEM_KEYGEN_SEED_LEN, KEY_LEN, KemKeyPair, NONCE_LEN, Provider, TAG_LEN,
    XNONCE_LEN,
};

/// The development provider (feature `dev-provider`): SHA-256, HMAC, HKDF and both AEADs
/// from the RustCrypto crates, and the rest from the crates every provider shares. The
/// test vectors and the fuzzing ran on it first. A binary that ships is built without it.
#[derive(Clone, Copy, Debug, Default)]
pub struct RustCrypto;

impl Provider for RustCrypto {
    fn hash(&self, parts: &[&[u8]]) -> [u8; KEY_LEN] {
        let mut h = Sha256::new();
        for p in parts {
            h.update(p);
        }
        let mut out = [0u8; KEY_LEN];
        out.copy_from_slice(h.finalize().as_slice());
        out
    }

    fn hkdf_extract(&self, salt: &[u8], ikm: &[u8]) -> Zeroizing<[u8; KEY_LEN]> {
        let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), ikm);
        let mut out = Zeroizing::new([0u8; KEY_LEN]);
        out.copy_from_slice(prk.as_slice());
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
        let hk = Hkdf::<Sha256>::from_prk(prk).map_err(|_| CryptoError)?;
        hk.expand(info, out).map_err(|_| CryptoError)
    }

    fn hmac(&self, key: &[u8], parts: &[&[u8]]) -> [u8; KEY_LEN] {
        let mut m =
            <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC takes a key of any length");
        for p in parts {
            m.update(p);
        }
        let mut out = [0u8; KEY_LEN];
        out.copy_from_slice(m.finalize().into_bytes().as_slice());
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
        match alg {
            AeadAlg::Aes256Gcm => {
                let c = aes_gcm::Aes256Gcm::new_from_slice(key).expect("the key is 32 bytes");
                seal_with(&c, nonce, aad, buf)
            }
            AeadAlg::ChaCha20Poly1305 => {
                let c = chacha20poly1305::ChaCha20Poly1305::new_from_slice(key)
                    .expect("the key is 32 bytes");
                seal_with(&c, nonce, aad, buf)
            }
        }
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
        match alg {
            AeadAlg::Aes256Gcm => {
                let c = aes_gcm::Aes256Gcm::new_from_slice(key).expect("the key is 32 bytes");
                open_with(&c, nonce, aad, buf, tag)
            }
            AeadAlg::ChaCha20Poly1305 => {
                let c = chacha20poly1305::ChaCha20Poly1305::new_from_slice(key)
                    .expect("the key is 32 bytes");
                open_with(&c, nonce, aad, buf, tag)
            }
        }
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
