//! The cipher-provider interface for K5P and its providers.
//!
//! > Experimental. K5P is a new protocol that has not had an outside security review.
//! > Don't rely on it to protect anything that matters until it has.
//!
//! [`Provider`] is every primitive `spec/k5p-v1.md` §1 names, and nothing else. A provider
//! holds no state and draws no randomness: every random input is an argument, so a caller
//! can replay any computation exactly.
//!
//! # Providers
//!
//! - `RustCrypto` (feature `dev-provider`): the development provider, all Rust. **For
//!   testing and development only: it is not a supported production provider.** The test
//!   vectors and the fuzzing ran on it first. A binary that ships is built without it,
//!   and the gate checks that no shipped binary enables it.
//! - `Ring` (feature `ring`): AES-GCM, ChaCha20-Poly1305, SHA-256, HMAC and HKDF from
//!   `ring`.
//! - `AwsLc` (feature `aws-lc`): the same and X25519, from AWS-LC through `aws-lc-rs`.
//! - `Selected`: one of those built in, chosen at start-up for the CPU
//!   (`Selected::for_this_machine`, from the cipher benchmark, `bench/cipher/REPORT.md`).
//!
//! With no provider feature on, the crate is the [`Provider`] interface alone.
//!
//! What each fast provider takes from the development provider's crates (the primitives
//! its library lacks) is in its own documentation and the README.
//!
//! # A cfg for tests: `k5p_crypto_test_provider`
//!
//! Built with `--cfg k5p_crypto_test_provider="ring"` (or `"aws-lc"`, with that feature
//! on), the name `RustCrypto` at this crate's root names that provider instead of the
//! development one, so that every test written against `RustCrypto` (k5-p's vectors, the
//! fuzz targets) runs unchanged under it. The development provider keeps its own name
//! in [`providers`]. Only the repository's gate sets it; a build that ships never does.

#![forbid(unsafe_code)]

use core::fmt;

#[cfg(feature = "aws-lc")]
mod awslc_provider;
#[cfg(feature = "ring")]
mod ring_provider;
#[cfg(feature = "dev-provider")]
mod rustcrypto;
// With no provider feature on, the crate is the interface alone (what a library that only
// names `Provider` needs): no provider, no choice of one.
#[cfg(any(feature = "ring", feature = "aws-lc", feature = "dev-provider"))]
mod select;
#[cfg(any(feature = "ring", feature = "aws-lc", feature = "dev-provider"))]
mod shared;

#[cfg(feature = "aws-lc")]
pub use awslc_provider::AwsLc;
#[cfg(feature = "ring")]
pub use ring_provider::Ring;
#[cfg(any(feature = "ring", feature = "aws-lc", feature = "dev-provider"))]
pub use select::{Choice, Cpu, Selected};
pub use zeroize::Zeroizing;

/// The development provider, under a name the test cfg never changes.
#[cfg(feature = "dev-provider")]
use rustcrypto::RustCrypto as RustCryptoDev;

#[cfg(all(
    feature = "dev-provider",
    not(any(k5p_crypto_test_provider = "ring", k5p_crypto_test_provider = "aws-lc"))
))]
pub use rustcrypto::RustCrypto;

#[cfg(k5p_crypto_test_provider = "ring")]
pub use ring_provider::Ring as RustCrypto;

#[cfg(k5p_crypto_test_provider = "aws-lc")]
pub use awslc_provider::AwsLc as RustCrypto;

#[cfg(all(
    k5p_crypto_test_provider,
    not(any(k5p_crypto_test_provider = "ring", k5p_crypto_test_provider = "aws-lc"))
))]
compile_error!("k5p_crypto_test_provider takes \"ring\" or \"aws-lc\"");

#[cfg(all(k5p_crypto_test_provider = "ring", not(feature = "ring")))]
compile_error!("k5p_crypto_test_provider = \"ring\" needs the `ring` feature");

#[cfg(all(k5p_crypto_test_provider = "aws-lc", not(feature = "aws-lc")))]
compile_error!("k5p_crypto_test_provider = \"aws-lc\" needs the `aws-lc` feature");

/// Every provider under its own name, whatever the test cfg says.
pub mod providers {
    #[cfg(feature = "aws-lc")]
    pub use crate::awslc_provider::AwsLc;
    #[cfg(feature = "ring")]
    pub use crate::ring_provider::Ring;
    #[cfg(feature = "dev-provider")]
    pub use crate::rustcrypto::RustCrypto;
    #[cfg(any(feature = "ring", feature = "aws-lc", feature = "dev-provider"))]
    pub use crate::select::Selected;
}

/// Length of a SHA-256 output, of an HKDF pseudorandom key, and of every symmetric key.
pub const KEY_LEN: usize = 32;
/// Length of an AEAD tag and of a [`Provider::mac`] output.
pub const TAG_LEN: usize = 16;
/// Length of an AEAD nonce.
pub const NONCE_LEN: usize = 12;
/// Length of the nonce of the cookie seal.
pub const XNONCE_LEN: usize = 24;
/// Length of an X25519 key or shared secret.
pub const DH_LEN: usize = 32;
/// Length of an ML-KEM-768 encapsulation key.
pub const KEM_EK_LEN: usize = 1184;
/// Length of an ML-KEM-768 decapsulation key.
pub const KEM_DK_LEN: usize = 2400;
/// Length of an ML-KEM-768 ciphertext.
pub const KEM_CT_LEN: usize = 1088;
/// Length of the seed an ML-KEM-768 key pair is generated from.
pub const KEM_KEYGEN_SEED_LEN: usize = 64;
/// Length of the randomness an ML-KEM-768 encapsulation uses.
pub const KEM_ENCAPS_SEED_LEN: usize = 32;
/// The longest output [`Provider::hkdf_expand`] can produce.
pub const HKDF_MAX_OUT: usize = 255 * 32;

/// A cryptographic operation refused its input: a tag that doesn't verify, a public value
/// that fails its check, or a length the primitive can't take.
///
/// It says nothing more, on purpose: which of these happened is not for a peer to learn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CryptoError;

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("cryptographic check failed")
    }
}

impl std::error::Error for CryptoError {}

/// The AEAD of a suite (`spec/k5p-v1.md` §1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AeadAlg {
    /// Suite 1: AES-256-GCM.
    Aes256Gcm,
    /// Suite 2: ChaCha20-Poly1305.
    ChaCha20Poly1305,
}

/// An ML-KEM-768 key pair.
pub struct KemKeyPair {
    /// The encapsulation key, which travels sealed in INIT.
    pub ek: [u8; KEM_EK_LEN],
    /// The decapsulation key. It is wiped when dropped.
    pub dk: Zeroizing<[u8; KEM_DK_LEN]>,
}

impl fmt::Debug for KemKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The decapsulation key is a secret: it is never printed.
        f.debug_struct("KemKeyPair").finish_non_exhaustive()
    }
}

/// An AEAD key set up once, for one algorithm, by one provider: its key schedule (and
/// whatever else the library keeps for a key) made when the key is, and used for every
/// packet after, so that a lane key allocates nothing per packet.
///
/// Made only by [`Provider::aead_key`], and only by a provider that can hold a key that
/// is wiped when it is dropped: today `AwsLc` (and `Selected` when it holds `AwsLc`).
/// AWS-LC wipes the context the key lives in when it frees it: `aws-lc-rs` 1.19.0 frees
/// an `EVP_AEAD_CTX` with `EVP_AEAD_CTX_free` (`src/ptr.rs`), which calls `OPENSSL_free`,
/// which in `aws-lc-sys` 0.47.0 (`aws-lc/crypto/mem.c`) runs `OPENSSL_cleanse` over the
/// whole block, the key schedule included (it lies inside the context,
/// `union evp_aead_ctx_st_state`). Not when a program has replaced AWS-LC's allocator
/// (`CRYPTO_set_mem_functions`), which nothing in k5net does outside a test.
///
/// Opaque: it prints nothing of the key. Each provider uses only its own keys; given
/// another's, [`Provider::aead_open_with`] refuses and [`Provider::aead_seal_with`] wipes
/// the buffer (their documentation says how).
pub struct AeadKey {
    alg: AeadAlg,
    #[cfg_attr(not(feature = "aws-lc"), allow(dead_code))]
    inner: AeadKeyInner,
}

/// One variant per provider that can hold a key. With none built in there is no
/// variant, and no `AeadKey` can exist.
pub(crate) enum AeadKeyInner {
    /// `aws-lc-rs`'s key: an `EVP_AEAD_CTX` that AWS-LC allocated and wipes when freed.
    #[cfg(feature = "aws-lc")]
    AwsLc(aws_lc_rs::aead::LessSafeKey),
}

impl AeadKey {
    /// The algorithm the key was set up for.
    pub fn alg(&self) -> AeadAlg {
        self.alg
    }

    #[cfg(feature = "aws-lc")]
    pub(crate) fn new(alg: AeadAlg, inner: AeadKeyInner) -> Self {
        AeadKey { alg, inner }
    }

    #[cfg(feature = "aws-lc")]
    pub(crate) fn inner(&self) -> &AeadKeyInner {
        &self.inner
    }
}

impl fmt::Debug for AeadKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // A key is never printed.
        f.debug_struct("AeadKey")
            .field("alg", &self.alg)
            .finish_non_exhaustive()
    }
}

/// The primitives of `spec/k5p-v1.md` §1.
///
/// Every method is a pure function of its arguments.
pub trait Provider {
    /// `HASH`: SHA-256 of the concatenation of `parts`.
    fn hash(&self, parts: &[&[u8]]) -> [u8; KEY_LEN];

    /// `HKDF-Extract`: the pseudorandom key for `salt` and `ikm`.
    fn hkdf_extract(&self, salt: &[u8], ikm: &[u8]) -> Zeroizing<[u8; KEY_LEN]>;

    /// `HKDF-Expand` with SHA-256, filling `out`.
    ///
    /// Refuses an `out` longer than [`HKDF_MAX_OUT`].
    fn hkdf_expand(
        &self,
        prk: &[u8; KEY_LEN],
        info: &[u8],
        out: &mut [u8],
    ) -> Result<(), CryptoError>;

    /// `HMAC`: HMAC-SHA-256 of the concatenation of `parts` under `key`.
    fn hmac(&self, key: &[u8], parts: &[&[u8]]) -> [u8; KEY_LEN];

    /// `MAC`: keyed BLAKE2s with a 16-byte output, over the concatenation of `parts`.
    ///
    /// Refuses a key that is empty or longer than 32 bytes.
    fn mac(&self, key: &[u8], parts: &[&[u8]]) -> Result<[u8; TAG_LEN], CryptoError>;

    /// `AEAD` seal, in place: `buf` holds the plaintext and receives the ciphertext; the
    /// tag is returned.
    fn aead_seal(
        &self,
        alg: AeadAlg,
        key: &[u8; KEY_LEN],
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
    ) -> [u8; TAG_LEN];

    /// `AEAD` open, in place: `buf` holds the ciphertext and receives the plaintext.
    ///
    /// On a tag that doesn't verify, `buf` must not be used.
    fn aead_open(
        &self,
        alg: AeadAlg,
        key: &[u8; KEY_LEN],
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), CryptoError>;

    /// Sets `key` up for `alg` once, if this provider can hold a key that is wiped when
    /// it is dropped ([`AeadKey`]). `None` otherwise (the default): the caller then uses
    /// [`aead_seal`](Self::aead_seal) and [`aead_open`](Self::aead_open), which set the
    /// key up for each call.
    fn aead_key(&self, alg: AeadAlg, key: &[u8; KEY_LEN]) -> Option<AeadKey> {
        let _ = (alg, key);
        None
    }

    /// `AEAD` seal, in place, with a key set up by this provider's
    /// [`aead_key`](Self::aead_key): the same output as [`aead_seal`](Self::aead_seal)
    /// with the key's algorithm and the raw key, byte for byte.
    ///
    /// Given a key another provider made (a programming error), or an input the
    /// cipher can't seal, it returns an error and nothing must be sent: `buf` then holds
    /// no ciphertext. The default, for a provider that makes no keys, only refuses:
    /// a seal that can fail returns an error and never panics.
    fn aead_seal_with(
        &self,
        key: &AeadKey,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<[u8; TAG_LEN], CryptoError> {
        let _ = (key, nonce, aad, buf);
        Err(CryptoError)
    }

    /// `AEAD` open, in place, with a key set up by this provider's
    /// [`aead_key`](Self::aead_key): the same as [`aead_open`](Self::aead_open) with the
    /// key's algorithm and the raw key.
    ///
    /// Given a key another provider made (a programming error), it refuses with
    /// [`CryptoError`] and leaves `buf` as it was. The default, for a provider that makes
    /// no keys, does only that.
    fn aead_open_with(
        &self,
        key: &AeadKey,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), CryptoError> {
        let _ = (key, nonce, aad, buf, tag);
        Err(CryptoError)
    }

    /// `XAEAD` seal (XChaCha20-Poly1305), in place.
    fn xaead_seal(
        &self,
        key: &[u8; KEY_LEN],
        nonce: &[u8; XNONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
    ) -> [u8; TAG_LEN];

    /// `XAEAD` open (XChaCha20-Poly1305), in place.
    fn xaead_open(
        &self,
        key: &[u8; KEY_LEN],
        nonce: &[u8; XNONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), CryptoError>;

    /// The X25519 public key of a secret key.
    fn dh_public(&self, sk: &[u8; DH_LEN]) -> [u8; DH_LEN];

    /// `DH`: X25519. An all-zero output is refused, which also refuses every low-order
    /// point.
    fn dh(
        &self,
        sk: &[u8; DH_LEN],
        pk: &[u8; DH_LEN],
    ) -> Result<Zeroizing<[u8; DH_LEN]>, CryptoError>;

    /// `KEM.KeyGen`: an ML-KEM-768 key pair from 64 bytes of randomness.
    fn kem_keygen(&self, seed: &[u8; KEM_KEYGEN_SEED_LEN]) -> KemKeyPair;

    /// `KEM.Encaps`: a ciphertext and shared secret for `ek`, from 32 bytes of randomness.
    ///
    /// Refuses an `ek` that fails the FIPS 203 input check.
    fn kem_encaps(
        &self,
        ek: &[u8; KEM_EK_LEN],
        randomness: &[u8; KEM_ENCAPS_SEED_LEN],
    ) -> Result<([u8; KEM_CT_LEN], Zeroizing<[u8; KEY_LEN]>), CryptoError>;

    /// `KEM.Decaps`: the shared secret of a ciphertext. A ciphertext that was not made for
    /// this key gives a secret unrelated to the sender's, never an error.
    fn kem_decaps(&self, dk: &[u8; KEM_DK_LEN], ct: &[u8; KEM_CT_LEN]) -> Zeroizing<[u8; KEY_LEN]>;
}

/// Compares two byte strings in time that depends only on their lengths.
///
/// Strings of different lengths are unequal.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

/// The README, whose Quick Start is compiled and run as a doctest (it needs a provider).
#[cfg(all(
    doctest,
    any(feature = "ring", feature = "aws-lc", feature = "dev-provider")
))]
#[doc = include_str!("../README.md")]
pub struct ReadmeDoctests;
