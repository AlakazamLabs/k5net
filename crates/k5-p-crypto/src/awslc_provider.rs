//! The `aws-lc` provider: AES-256-GCM, ChaCha20-Poly1305, SHA-256, HMAC, HKDF and X25519
//! from AWS-LC through `aws-lc-rs`; the primitives it doesn't offer from the development
//! provider's crates.

use zeroize::Zeroizing;

use crate::{
    AeadAlg, AeadKey, AeadKeyInner, CryptoError, DH_LEN, HKDF_MAX_OUT, KEM_CT_LEN, KEM_DK_LEN,
    KEM_EK_LEN, KEM_ENCAPS_SEED_LEN, KEM_KEYGEN_SEED_LEN, KEY_LEN, KemKeyPair, NONCE_LEN, Provider,
    TAG_LEN, XNONCE_LEN, shared::Shared,
};

use aws_lc_rs::{aead, agreement, digest, hkdf, hmac};

/// The `aws-lc` provider (`aws-lc-rs` 1.19 over `aws-lc-sys` 0.47: C and assembly behind
/// Rust).
///
/// | Primitive | Code |
/// |---|---|
/// | SHA-256, HMAC-SHA-256, HKDF-SHA-256 | AWS-LC |
/// | AES-256-GCM, ChaCha20-Poly1305 | AWS-LC |
/// | X25519 | AWS-LC |
/// | keyed BLAKE2s, XChaCha20-Poly1305 | `blake2`, `chacha20poly1305` (`aws-lc-rs` offers neither) |
/// | ML-KEM-768 | `libcrux-ml-kem`, portable (`aws-lc-rs` makes ML-KEM keys only from its own randomness) |
///
/// [`Provider::aead_seal`] and [`Provider::aead_open`] set the key up from the key they
/// are given, and `aws-lc-rs` allocates that context with AWS-LC's own allocator
/// (`OPENSSL_malloc`, outside Rust's) on every call. A key set up once by
/// [`Provider::aead_key`] ([`AeadKey`]) allocates nothing per call, and AWS-LC wipes it
/// when it is dropped. See the crate's README.
#[derive(Clone, Copy, Debug, Default)]
pub struct AwsLc;

/// An HKDF output length for `aws-lc-rs`'s `expand`.
struct Len(usize);

impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

fn aead_key(alg: AeadAlg, key: &[u8; KEY_LEN]) -> aead::LessSafeKey {
    let a = match alg {
        AeadAlg::Aes256Gcm => &aead::AES_256_GCM,
        AeadAlg::ChaCha20Poly1305 => &aead::CHACHA20_POLY1305,
    };
    let k = aead::UnboundKey::new(a, key)
        .expect("the key is 32 bytes; an allocation failure inside AWS-LC is fatal");
    aead::LessSafeKey::new(k)
}

impl Provider for AwsLc {
    fn hash(&self, parts: &[&[u8]]) -> [u8; KEY_LEN] {
        let mut c = digest::Context::new(&digest::SHA256);
        for p in parts {
            c.update(p);
        }
        let mut out = [0u8; KEY_LEN];
        out.copy_from_slice(c.finish().as_ref());
        out
    }

    fn hkdf_extract(&self, salt: &[u8], ikm: &[u8]) -> Zeroizing<[u8; KEY_LEN]> {
        // HKDF-Extract is HMAC with the salt as the key (RFC 5869 §2.2). `aws-lc-rs` keeps
        // the pseudorandom key inside its own type, so it is computed here as that HMAC.
        let key = hmac::Key::new(hmac::HMAC_SHA256, salt);
        let mut out = Zeroizing::new([0u8; KEY_LEN]);
        out.copy_from_slice(hmac::sign(&key, ikm).as_ref());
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
        let prk = hkdf::Prk::new_less_safe(hkdf::HKDF_SHA256, prk);
        let info = [info];
        prk.expand(&info, Len(out.len()))
            .and_then(|okm| okm.fill(out))
            .map_err(|_| CryptoError)
    }

    fn hmac(&self, key: &[u8], parts: &[&[u8]]) -> [u8; KEY_LEN] {
        let key = hmac::Key::new(hmac::HMAC_SHA256, key);
        let mut c = hmac::Context::with_key(&key);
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
                aead::Nonce::assume_unique_for_key(*nonce),
                aead::Aad::from(aad),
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
                aead::Nonce::assume_unique_for_key(*nonce),
                aead::Aad::from(aad),
                &tag[..],
                buf,
            )
            .map(|_| ())
            .map_err(|_| CryptoError)
    }

    fn aead_key(&self, alg: AeadAlg, key: &[u8; KEY_LEN]) -> Option<AeadKey> {
        Some(AeadKey::new(alg, AeadKeyInner::AwsLc(aead_key(alg, key))))
    }

    fn aead_seal_with(
        &self,
        key: &AeadKey,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<[u8; TAG_LEN], CryptoError> {
        // The one variant there is when this provider is built is its own.
        let AeadKeyInner::AwsLc(k) = key.inner();
        // Sealing fails only for an input longer than the cipher's limit: an error the
        // caller sees, not a panic in a data loop.
        let tag = k
            .seal_in_place_separate_tag(
                aead::Nonce::assume_unique_for_key(*nonce),
                aead::Aad::from(aad),
                buf,
            )
            .map_err(|_| CryptoError)?;
        let mut out = [0u8; TAG_LEN];
        out.copy_from_slice(tag.as_ref());
        Ok(out)
    }

    fn aead_open_with(
        &self,
        key: &AeadKey,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), CryptoError> {
        let AeadKeyInner::AwsLc(k) = key.inner();
        k.open_in_place_separate_tag(
            aead::Nonce::assume_unique_for_key(*nonce),
            aead::Aad::from(aad),
            &tag[..],
            buf,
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
        let secret = agreement::PrivateKey::from_private_key(&agreement::X25519, sk)
            .expect("every 32-byte string is an X25519 secret key");
        let public = secret
            .compute_public_key()
            .expect("an X25519 public key is computed for every secret key");
        let mut out = [0u8; DH_LEN];
        out.copy_from_slice(public.as_ref());
        out
    }

    fn dh(
        &self,
        sk: &[u8; DH_LEN],
        pk: &[u8; DH_LEN],
    ) -> Result<Zeroizing<[u8; DH_LEN]>, CryptoError> {
        let secret = agreement::PrivateKey::from_private_key(&agreement::X25519, sk)
            .map_err(|_| CryptoError)?;
        let peer = agreement::UnparsedPublicKey::new(&agreement::X25519, &pk[..]);
        // AWS-LC refuses an all-zero output itself (RFC 7748 §6.1); the check below is
        // the interface's own, the same in every provider.
        let out = agreement::agree(&secret, peer, CryptoError, |s| {
            let mut out = Zeroizing::new([0u8; DH_LEN]);
            if s.len() != DH_LEN {
                return Err(CryptoError);
            }
            out.copy_from_slice(s);
            Ok(out)
        })?;
        if crate::ct_eq(&out[..], &[0u8; DH_LEN]) {
            return Err(CryptoError);
        }
        Ok(out)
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
