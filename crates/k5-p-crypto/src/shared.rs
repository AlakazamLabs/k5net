//! The primitives every provider takes from the same crates: keyed BLAKE2s (`blake2`),
//! XChaCha20-Poly1305 (`chacha20poly1305`), ML-KEM-768 (`libcrux-ml-kem`, portable), and
//! X25519 from `x25519-dalek` for the providers whose library gives none. Always built,
//! whatever features are on: the fast providers' libraries lack these, so a binary that
//! ships carries them.

use blake2::digest::Mac;
use blake2::digest::consts::U16;
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use libcrux_ml_kem::mlkem768::{self, MlKem768Ciphertext, MlKem768PrivateKey, MlKem768PublicKey};
use zeroize::Zeroizing;

use crate::{
    CryptoError, DH_LEN, KEM_CT_LEN, KEM_DK_LEN, KEM_EK_LEN, KEM_ENCAPS_SEED_LEN,
    KEM_KEYGEN_SEED_LEN, KEY_LEN, KemKeyPair, TAG_LEN, XNONCE_LEN,
};

/// The shared primitives. Its methods have the [`crate::Provider`] methods' names,
/// arguments and meaning.
///
/// ML-KEM-768 always runs `libcrux-ml-kem`'s portable implementation, on every platform:
/// the portable path, the one its authors' proofs mostly cover.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Shared;

pub(crate) fn seal_with<A: AeadInOut>(
    cipher: &A,
    nonce: &[u8],
    aad: &[u8],
    buf: &mut [u8],
) -> [u8; TAG_LEN] {
    let n: &chacha20poly1305::aead::Nonce<A> = nonce
        .try_into()
        .expect("the nonce length is fixed by the caller's array type");
    let tag = cipher
        .encrypt_inout_detached(n, aad, buf.into())
        .expect("sealing fails only for inputs longer than the cipher's limit");
    let mut out = [0u8; TAG_LEN];
    out.copy_from_slice(tag.as_slice());
    out
}

pub(crate) fn open_with<A: AeadInOut>(
    cipher: &A,
    nonce: &[u8],
    aad: &[u8],
    buf: &mut [u8],
    tag: &[u8; TAG_LEN],
) -> Result<(), CryptoError> {
    let n: &chacha20poly1305::aead::Nonce<A> = nonce
        .try_into()
        .expect("the nonce length is fixed by the caller's array type");
    let t: &chacha20poly1305::aead::Tag<A> = tag[..]
        .try_into()
        .expect("the tag length is fixed by the caller's array type");
    cipher
        .decrypt_inout_detached(n, aad, buf.into(), t)
        .map_err(|_| CryptoError)
}

// Which of these a build calls depends on its providers (AWS-LC has its own X25519).
#[allow(dead_code)]
impl Shared {
    pub(crate) fn mac(&self, key: &[u8], parts: &[&[u8]]) -> Result<[u8; TAG_LEN], CryptoError> {
        if key.is_empty() || key.len() > 32 {
            return Err(CryptoError);
        }
        let mut m =
            <blake2::Blake2sMac<U16> as KeyInit>::new_from_slice(key).map_err(|_| CryptoError)?;
        for p in parts {
            m.update(p);
        }
        let mut out = [0u8; TAG_LEN];
        out.copy_from_slice(m.finalize().into_bytes().as_slice());
        Ok(out)
    }

    pub(crate) fn xaead_seal(
        &self,
        key: &[u8; KEY_LEN],
        nonce: &[u8; XNONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
    ) -> [u8; TAG_LEN] {
        let c =
            chacha20poly1305::XChaCha20Poly1305::new_from_slice(key).expect("the key is 32 bytes");
        seal_with(&c, nonce, aad, buf)
    }

    pub(crate) fn xaead_open(
        &self,
        key: &[u8; KEY_LEN],
        nonce: &[u8; XNONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), CryptoError> {
        let c =
            chacha20poly1305::XChaCha20Poly1305::new_from_slice(key).expect("the key is 32 bytes");
        open_with(&c, nonce, aad, buf, tag)
    }

    pub(crate) fn dh_public(&self, sk: &[u8; DH_LEN]) -> [u8; DH_LEN] {
        let secret = x25519_dalek::StaticSecret::from(*sk);
        x25519_dalek::PublicKey::from(&secret).to_bytes()
    }

    pub(crate) fn dh(
        &self,
        sk: &[u8; DH_LEN],
        pk: &[u8; DH_LEN],
    ) -> Result<Zeroizing<[u8; DH_LEN]>, CryptoError> {
        let secret = x25519_dalek::StaticSecret::from(*sk);
        let shared = secret.diffie_hellman(&x25519_dalek::PublicKey::from(*pk));
        let out = Zeroizing::new(shared.to_bytes());
        // An all-zero output is what every low-order point gives.
        if crate::ct_eq(&out[..], &[0u8; DH_LEN]) {
            return Err(CryptoError);
        }
        Ok(out)
    }

    pub(crate) fn kem_keygen(&self, seed: &[u8; KEM_KEYGEN_SEED_LEN]) -> KemKeyPair {
        let pair = mlkem768::portable::generate_key_pair(*seed);
        KemKeyPair {
            ek: *pair.pk(),
            dk: Zeroizing::new(*pair.sk()),
        }
    }

    pub(crate) fn kem_encaps(
        &self,
        ek: &[u8; KEM_EK_LEN],
        randomness: &[u8; KEM_ENCAPS_SEED_LEN],
    ) -> Result<([u8; KEM_CT_LEN], Zeroizing<[u8; KEY_LEN]>), CryptoError> {
        let public = MlKem768PublicKey::from(ek);
        if !mlkem768::portable::validate_public_key(&public) {
            return Err(CryptoError);
        }
        let (ct, ss) = mlkem768::portable::encapsulate(&public, *randomness);
        Ok((*ct.as_slice(), Zeroizing::new(ss)))
    }

    pub(crate) fn kem_decaps(
        &self,
        dk: &[u8; KEM_DK_LEN],
        ct: &[u8; KEM_CT_LEN],
    ) -> Zeroizing<[u8; KEY_LEN]> {
        let private = MlKem768PrivateKey::from(dk);
        let ciphertext = MlKem768Ciphertext::from(ct);
        Zeroizing::new(mlkem768::portable::decapsulate(&private, &ciphertext))
    }
}
