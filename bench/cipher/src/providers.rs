//! One small trait over every AEAD provider measured, and the list of them.
//!
//! Each provider is wrapped as directly as its API allows: seal in place with
//! the tag returned separately, open in place with the tag passed separately.
//! Keys are set up once (as K5P does per session key); the nonce changes per
//! packet. AEGIS has no separate key schedule, so its per-packet cost includes
//! its state initialisation, which is inherent to the cipher.

use crate::harness;

/// Tag length used everywhere (K5P uses 16-byte tags).
pub const TAG_LEN: usize = 16;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Suite {
    Aes256Gcm,
    ChaCha20Poly1305,
    Aegis128L,
    Aegis256,
}

impl Suite {
    pub fn name(self) -> &'static str {
        match self {
            Suite::Aes256Gcm => "aes-256-gcm",
            Suite::ChaCha20Poly1305 => "chacha20-poly1305",
            Suite::Aegis128L => "aegis-128l",
            Suite::Aegis256 => "aegis-256",
        }
    }

    pub fn key_len(self) -> usize {
        match self {
            Suite::Aes256Gcm | Suite::ChaCha20Poly1305 | Suite::Aegis256 => 32,
            Suite::Aegis128L => 16,
        }
    }

    pub fn nonce_len(self) -> usize {
        match self {
            Suite::Aes256Gcm | Suite::ChaCha20Poly1305 => 12,
            Suite::Aegis128L => 16,
            Suite::Aegis256 => 32,
        }
    }
}

/// A provider's implementation of one suite.
pub trait Aead: Sized {
    const PROVIDER: &'static str;
    /// What code actually runs, for the results ("pure Rust", "assembly", "C").
    const BUILD: &'static str;
    const SUITE: Suite;
    /// Panics on a wrong key length: a benchmark bug, and it must fail loudly.
    fn new(key: &[u8]) -> Self;
    fn seal(&self, nonce: &[u8], aad: &[u8], buf: &mut [u8]) -> [u8; TAG_LEN];
    /// Returns false when the tag does not verify.
    fn open(&self, nonce: &[u8], aad: &[u8], buf: &mut [u8], tag: &[u8; TAG_LEN]) -> bool;
}

/// Object-safe form for the correctness checks (not used in timed loops).
pub trait DynAead {
    fn seal(&self, nonce: &[u8], aad: &[u8], buf: &mut [u8]) -> [u8; TAG_LEN];
    fn open(&self, nonce: &[u8], aad: &[u8], buf: &mut [u8], tag: &[u8; TAG_LEN]) -> bool;
}

impl<T: Aead> DynAead for T {
    fn seal(&self, nonce: &[u8], aad: &[u8], buf: &mut [u8]) -> [u8; TAG_LEN] {
        Aead::seal(self, nonce, aad, buf)
    }
    fn open(&self, nonce: &[u8], aad: &[u8], buf: &mut [u8], tag: &[u8; TAG_LEN]) -> bool {
        Aead::open(self, nonce, aad, buf, tag)
    }
}

pub struct Entry {
    pub provider: &'static str,
    pub build: &'static str,
    pub suite: Suite,
    pub make: fn(&[u8]) -> Box<dyn DynAead>,
    /// Monomorphised timing loop for this provider (no dynamic dispatch inside).
    pub bench: fn(&harness::Cfg) -> Vec<harness::Row>,
}

fn make_boxed<T: Aead + 'static>(key: &[u8]) -> Box<dyn DynAead> {
    Box::new(T::new(key))
}

fn entry<T: Aead + 'static>() -> Entry {
    Entry {
        provider: T::PROVIDER,
        build: T::BUILD,
        suite: T::SUITE,
        make: make_boxed::<T>,
        bench: harness::bench::<T>,
    }
}

/// Every provider and suite in this build, in report order.
pub fn all() -> Vec<Entry> {
    vec![
        entry::<RcAes256Gcm>(),
        entry::<RingAes256Gcm>(),
        entry::<AwsLcAes256Gcm>(),
        entry::<RcChaCha20Poly1305>(),
        entry::<RingChaCha20Poly1305>(),
        entry::<AwsLcChaCha20Poly1305>(),
        entry::<Aegis128L>(),
        entry::<Aegis256>(),
        entry::<K5pRcAes256Gcm>(),
        entry::<K5pRingAes256Gcm>(),
        entry::<K5pAwsLcAes256Gcm>(),
        entry::<K5pRcChaCha20Poly1305>(),
        entry::<K5pRingChaCha20Poly1305>(),
        entry::<K5pAwsLcChaCha20Poly1305>(),
    ]
}

// ---------------------------------------------------------------- RustCrypto

macro_rules! rustcrypto {
    ($name:ident, $ty:ty, $suite:expr, $build:expr) => {
        pub struct $name($ty);

        impl Aead for $name {
            const PROVIDER: &'static str = "rustcrypto";
            const BUILD: &'static str = $build;
            const SUITE: Suite = $suite;

            fn new(key: &[u8]) -> Self {
                use aes_gcm::aead::KeyInit;
                Self(
                    <$ty>::new_from_slice(key)
                        .expect(concat!(stringify!($name), ": bad key length")),
                )
            }

            #[inline]
            fn seal(&self, nonce: &[u8], aad: &[u8], buf: &mut [u8]) -> [u8; TAG_LEN] {
                use aes_gcm::aead::AeadInOut;
                let n: &aes_gcm::aead::Nonce<$ty> = nonce
                    .try_into()
                    .expect(concat!(stringify!($name), ": bad nonce length"));
                let tag = self
                    .0
                    .encrypt_inout_detached(n, aad, buf.into())
                    .expect(concat!(stringify!($name), ": seal failed"));
                let mut out = [0u8; TAG_LEN];
                out.copy_from_slice(tag.as_slice());
                out
            }

            #[inline]
            fn open(&self, nonce: &[u8], aad: &[u8], buf: &mut [u8], tag: &[u8; TAG_LEN]) -> bool {
                use aes_gcm::aead::AeadInOut;
                let n: &aes_gcm::aead::Nonce<$ty> = nonce
                    .try_into()
                    .expect(concat!(stringify!($name), ": bad nonce length"));
                let t: &aes_gcm::aead::Tag<$ty> = tag[..].try_into().expect("tag length");
                self.0.decrypt_inout_detached(n, aad, buf.into(), t).is_ok()
            }
        }
    };
}

rustcrypto!(
    RcAes256Gcm,
    aes_gcm::Aes256Gcm,
    Suite::Aes256Gcm,
    "pure Rust (aes + ghash/polyval; CPU intrinsics chosen at run time)"
);
rustcrypto!(
    RcChaCha20Poly1305,
    chacha20poly1305::ChaCha20Poly1305,
    Suite::ChaCha20Poly1305,
    "pure Rust (chacha20 + poly1305; SIMD chosen at run time on x86)"
);

// ---------------------------------------------------------------- ring

macro_rules! ring_aead {
    ($name:ident, $alg:expr, $suite:expr) => {
        pub struct $name(ring::aead::LessSafeKey);

        impl Aead for $name {
            const PROVIDER: &'static str = "ring";
            const BUILD: &'static str = "assembly behind Rust (BoringSSL-derived perlasm)";
            const SUITE: Suite = $suite;

            fn new(key: &[u8]) -> Self {
                let k = ring::aead::UnboundKey::new($alg, key)
                    .expect(concat!(stringify!($name), ": bad key length"));
                Self(ring::aead::LessSafeKey::new(k))
            }

            #[inline]
            fn seal(&self, nonce: &[u8], aad: &[u8], buf: &mut [u8]) -> [u8; TAG_LEN] {
                let n = ring::aead::Nonce::try_assume_unique_for_key(nonce)
                    .expect(concat!(stringify!($name), ": bad nonce length"));
                let tag = self
                    .0
                    .seal_in_place_separate_tag(n, ring::aead::Aad::from(aad), buf)
                    .expect(concat!(stringify!($name), ": seal failed"));
                let mut out = [0u8; TAG_LEN];
                out.copy_from_slice(tag.as_ref());
                out
            }

            #[inline]
            fn open(&self, nonce: &[u8], aad: &[u8], buf: &mut [u8], tag: &[u8; TAG_LEN]) -> bool {
                let n = ring::aead::Nonce::try_assume_unique_for_key(nonce)
                    .expect(concat!(stringify!($name), ": bad nonce length"));
                self.0
                    .open_in_place_separate_tag(
                        n,
                        ring::aead::Aad::from(aad),
                        ring::aead::Tag::from(*tag),
                        buf,
                        0..,
                    )
                    .is_ok()
            }
        }
    };
}

ring_aead!(RingAes256Gcm, &ring::aead::AES_256_GCM, Suite::Aes256Gcm);
ring_aead!(
    RingChaCha20Poly1305,
    &ring::aead::CHACHA20_POLY1305,
    Suite::ChaCha20Poly1305
);

// ---------------------------------------------------------------- aws-lc-rs

macro_rules! awslc_aead {
    ($name:ident, $alg:expr, $suite:expr) => {
        pub struct $name(aws_lc_rs::aead::LessSafeKey);

        impl Aead for $name {
            const PROVIDER: &'static str = "aws-lc-rs";
            const BUILD: &'static str = "C and assembly behind Rust (AWS-LC via aws-lc-sys)";
            const SUITE: Suite = $suite;

            fn new(key: &[u8]) -> Self {
                let k = aws_lc_rs::aead::UnboundKey::new($alg, key)
                    .expect(concat!(stringify!($name), ": bad key length"));
                Self(aws_lc_rs::aead::LessSafeKey::new(k))
            }

            #[inline]
            fn seal(&self, nonce: &[u8], aad: &[u8], buf: &mut [u8]) -> [u8; TAG_LEN] {
                let n = aws_lc_rs::aead::Nonce::try_assume_unique_for_key(nonce)
                    .expect(concat!(stringify!($name), ": bad nonce length"));
                let tag = self
                    .0
                    .seal_in_place_separate_tag(n, aws_lc_rs::aead::Aad::from(aad), buf)
                    .expect(concat!(stringify!($name), ": seal failed"));
                let mut out = [0u8; TAG_LEN];
                out.copy_from_slice(tag.as_ref());
                out
            }

            #[inline]
            fn open(&self, nonce: &[u8], aad: &[u8], buf: &mut [u8], tag: &[u8; TAG_LEN]) -> bool {
                let n = aws_lc_rs::aead::Nonce::try_assume_unique_for_key(nonce)
                    .expect(concat!(stringify!($name), ": bad nonce length"));
                self.0
                    .open_in_place_separate_tag(n, aws_lc_rs::aead::Aad::from(aad), &tag[..], buf)
                    .is_ok()
            }
        }
    };
}

awslc_aead!(
    AwsLcAes256Gcm,
    &aws_lc_rs::aead::AES_256_GCM,
    Suite::Aes256Gcm
);
awslc_aead!(
    AwsLcChaCha20Poly1305,
    &aws_lc_rs::aead::CHACHA20_POLY1305,
    Suite::ChaCha20Poly1305
);

// ---------------------------------------------------------------- AEGIS (benchmark only)

#[cfg(not(feature = "aegis-pure-rust"))]
const AEGIS_PROVIDER: &str = "aegis-c";
#[cfg(not(feature = "aegis-pure-rust"))]
const AEGIS_BUILD: &str = "C behind Rust (bundled libaegis, cc -O3, run-time CPU dispatch)";

#[cfg(feature = "aegis-pure-rust")]
const AEGIS_PROVIDER: &str = "aegis-rust";
#[cfg(all(
    feature = "aegis-pure-rust",
    any(target_arch = "x86_64", target_arch = "aarch64"),
    target_feature = "aes"
))]
const AEGIS_BUILD: &str = "pure Rust, hardware AES (compile-time target_feature=aes)";
#[cfg(all(
    feature = "aegis-pure-rust",
    not(all(
        any(target_arch = "x86_64", target_arch = "aarch64"),
        target_feature = "aes"
    ))
))]
const AEGIS_BUILD: &str =
    "pure Rust, SOFTWARE AES (target_feature=aes not enabled at compile time)";

macro_rules! aegis_aead {
    ($name:ident, $module:ident, $ty:ident, $suite:expr) => {
        pub struct $name(aegis::$module::Key);

        impl Aead for $name {
            const PROVIDER: &'static str = AEGIS_PROVIDER;
            const BUILD: &'static str = AEGIS_BUILD;
            const SUITE: Suite = $suite;

            fn new(key: &[u8]) -> Self {
                Self(
                    key.try_into()
                        .expect(concat!(stringify!($name), ": bad key length")),
                )
            }

            #[inline]
            fn seal(&self, nonce: &[u8], aad: &[u8], buf: &mut [u8]) -> [u8; TAG_LEN] {
                let n: &aegis::$module::Nonce = nonce
                    .try_into()
                    .expect(concat!(stringify!($name), ": bad nonce length"));
                aegis::$module::$ty::<TAG_LEN>::new(&self.0, n).encrypt_in_place(buf, aad)
            }

            #[inline]
            fn open(&self, nonce: &[u8], aad: &[u8], buf: &mut [u8], tag: &[u8; TAG_LEN]) -> bool {
                let n: &aegis::$module::Nonce = nonce
                    .try_into()
                    .expect(concat!(stringify!($name), ": bad nonce length"));
                aegis::$module::$ty::<TAG_LEN>::new(&self.0, n)
                    .decrypt_in_place(buf, tag, aad)
                    .is_ok()
            }
        }
    };
}

aegis_aead!(Aegis128L, aegis128l, Aegis128L, Suite::Aegis128L);
aegis_aead!(Aegis256, aegis256, Aegis256, Suite::Aegis256);

// ---------------------------------------------------------------- k5-p-crypto's providers

// The same libraries through `k5_p_crypto::Provider`, as K5P calls them: the interface
// takes the raw key on every call, so each packet pays for its key set-up (and, in
// aws-lc-rs, an allocation). The rows above set the key up once. The difference between
// a `k5p-*` row and its library's row is that cost.
macro_rules! k5p_aead {
    ($name:ident, $prov:expr, $pname:expr, $alg:expr, $suite:expr) => {
        pub struct $name([u8; 32]);

        impl Aead for $name {
            const PROVIDER: &'static str = $pname;
            const BUILD: &'static str = "k5-p-crypto Provider (the key set up on every call)";
            const SUITE: Suite = $suite;

            fn new(key: &[u8]) -> Self {
                Self(
                    key.try_into()
                        .expect(concat!(stringify!($name), ": bad key length")),
                )
            }

            #[inline]
            fn seal(&self, nonce: &[u8], aad: &[u8], buf: &mut [u8]) -> [u8; TAG_LEN] {
                use k5p_crypto::Provider;
                let n: &[u8; 12] = nonce
                    .try_into()
                    .expect(concat!(stringify!($name), ": bad nonce length"));
                $prov.aead_seal($alg, &self.0, n, aad, buf)
            }

            #[inline]
            fn open(&self, nonce: &[u8], aad: &[u8], buf: &mut [u8], tag: &[u8; TAG_LEN]) -> bool {
                use k5p_crypto::Provider;
                let n: &[u8; 12] = nonce
                    .try_into()
                    .expect(concat!(stringify!($name), ": bad nonce length"));
                $prov.aead_open($alg, &self.0, n, aad, buf, tag).is_ok()
            }
        }
    };
}

use k5p_crypto::AeadAlg;
use k5p_crypto::providers::{AwsLc as K5pAwsLc, Ring as K5pRing, RustCrypto as K5pRc};

k5p_aead!(
    K5pRcAes256Gcm,
    K5pRc,
    "k5p-rustcrypto",
    AeadAlg::Aes256Gcm,
    Suite::Aes256Gcm
);
k5p_aead!(
    K5pRingAes256Gcm,
    K5pRing,
    "k5p-ring",
    AeadAlg::Aes256Gcm,
    Suite::Aes256Gcm
);
k5p_aead!(
    K5pAwsLcAes256Gcm,
    K5pAwsLc,
    "k5p-aws-lc",
    AeadAlg::Aes256Gcm,
    Suite::Aes256Gcm
);
k5p_aead!(
    K5pRcChaCha20Poly1305,
    K5pRc,
    "k5p-rustcrypto",
    AeadAlg::ChaCha20Poly1305,
    Suite::ChaCha20Poly1305
);
k5p_aead!(
    K5pRingChaCha20Poly1305,
    K5pRing,
    "k5p-ring",
    AeadAlg::ChaCha20Poly1305,
    Suite::ChaCha20Poly1305
);
k5p_aead!(
    K5pAwsLcChaCha20Poly1305,
    K5pAwsLc,
    "k5p-aws-lc",
    AeadAlg::ChaCha20Poly1305,
    Suite::ChaCha20Poly1305
);
