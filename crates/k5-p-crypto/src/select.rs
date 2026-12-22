//! The provider chosen at start-up (from the cipher benchmark, `bench/cipher/REPORT.md`),
//! and a [`Provider`] that dispatches to it.

use core::fmt;

use zeroize::Zeroizing;

use crate::{
    AeadAlg, AeadKey, CryptoError, DH_LEN, KEM_CT_LEN, KEM_DK_LEN, KEM_EK_LEN, KEM_ENCAPS_SEED_LEN,
    KEM_KEYGEN_SEED_LEN, KEY_LEN, KemKeyPair, NONCE_LEN, Provider, TAG_LEN, XNONCE_LEN,
};

/// One of the providers built into this binary, chosen when the program starts.
///
/// A plain value: copying it copies the choice. Every [`Provider`] method is a `match` on
/// it and then the chosen provider's own method, so its outputs are that provider's,
/// byte for byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Selected {
    /// The development provider (feature `dev-provider`; not in a binary that ships).
    #[cfg(feature = "dev-provider")]
    RustCrypto,
    /// The `ring` provider.
    #[cfg(feature = "ring")]
    Ring,
    /// The `aws-lc` provider.
    #[cfg(feature = "aws-lc")]
    AwsLc,
}

/// A choice of provider and the reason for it, for `doctor` and `status`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Choice {
    /// The provider.
    pub provider: Selected,
    /// Why it was chosen, in a few words.
    pub reason: &'static str,
}

impl fmt::Display for Selected {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl Selected {
    /// Every provider built into this binary, the development provider first.
    pub const ALL: &'static [Selected] = &[
        #[cfg(feature = "dev-provider")]
        Selected::RustCrypto,
        #[cfg(feature = "ring")]
        Selected::Ring,
        #[cfg(feature = "aws-lc")]
        Selected::AwsLc,
    ];

    /// The provider's name: `rustcrypto`, `ring` or `aws-lc`.
    pub fn name(self) -> &'static str {
        match self {
            #[cfg(feature = "dev-provider")]
            Selected::RustCrypto => "rustcrypto",
            #[cfg(feature = "ring")]
            Selected::Ring => "ring",
            #[cfg(feature = "aws-lc")]
            Selected::AwsLc => "aws-lc",
        }
    }

    /// The provider of that name, if it is built into this binary.
    pub fn from_name(name: &str) -> Option<Selected> {
        Selected::ALL.iter().copied().find(|s| s.name() == name)
    }

    /// The provider a program starts with: [`Selected::for_this_machine`], except in a
    /// build with the test cfg `k5p_crypto_test_provider` (lib.rs, "A cfg for tests"),
    /// where it is the provider that cfg names, whatever the CPU. So a test that runs a
    /// whole daemon or data loop under each provider forces the choice instead of
    /// depending on the machine it runs on.
    pub fn at_start_up() -> Choice {
        #[cfg(k5p_crypto_test_provider = "ring")]
        {
            Choice {
                provider: Selected::Ring,
                reason: "forced by the test cfg k5p_crypto_test_provider",
            }
        }
        #[cfg(k5p_crypto_test_provider = "aws-lc")]
        {
            Choice {
                provider: Selected::AwsLc,
                reason: "forced by the test cfg k5p_crypto_test_provider",
            }
        }
        #[cfg(not(any(k5p_crypto_test_provider = "ring", k5p_crypto_test_provider = "aws-lc")))]
        {
            Selected::for_this_machine()
        }
    }

    /// The provider the cipher benchmark chooses for this machine: [`Selected::for_cpu`] of
    /// [`Cpu::this_machine`].
    pub fn for_this_machine() -> Choice {
        Selected::for_cpu(Cpu::this_machine())
    }

    /// The provider the cipher benchmark chooses for a CPU, among those built in:
    ///
    /// - `aws-lc` on x86-64 with VAES and VPCLMULQDQ, and on Apple silicon;
    /// - `ring` everywhere else, which includes x86-64 without VAES;
    /// - when the chosen one isn't built in, the other fast one, and the development
    ///   provider only when neither is.
    ///
    /// A pure function of its argument, so every branch can be tested on any machine.
    pub fn for_cpu(cpu: Cpu) -> Choice {
        let (want_awslc, why) = match cpu {
            Cpu::X86_64 { vaes: true } => (true, "x86-64 with VAES and VPCLMULQDQ"),
            Cpu::X86_64 { vaes: false } => (false, "x86-64 without VAES and VPCLMULQDQ"),
            Cpu::AppleSilicon => (true, "Apple silicon"),
            Cpu::Other => (false, "neither x86-64 nor Apple silicon"),
        };
        pick(want_awslc, why, ring(), awslc())
    }
}

/// What the choice of provider depends on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cpu {
    /// An x86-64 CPU; `vaes` is whether it has both VAES and VPCLMULQDQ.
    X86_64 {
        /// VAES and VPCLMULQDQ, both.
        vaes: bool,
    },
    /// An Apple silicon CPU (aarch64, Apple).
    AppleSilicon,
    /// Anything else.
    Other,
}

impl Cpu {
    /// The CPU this program runs on (on x86-64, checked at run time).
    pub fn this_machine() -> Cpu {
        #[cfg(target_arch = "x86_64")]
        {
            Cpu::X86_64 {
                vaes: std::arch::is_x86_feature_detected!("vaes")
                    && std::arch::is_x86_feature_detected!("vpclmulqdq"),
            }
        }
        #[cfg(all(target_arch = "aarch64", target_vendor = "apple"))]
        {
            Cpu::AppleSilicon
        }
        #[cfg(not(any(
            target_arch = "x86_64",
            all(target_arch = "aarch64", target_vendor = "apple")
        )))]
        {
            Cpu::Other
        }
    }
}

/// The choice, given what is wanted and what is built in.
fn pick(
    want_awslc: bool,
    why: &'static str,
    ring: Option<Selected>,
    awslc: Option<Selected>,
) -> Choice {
    let order = if want_awslc {
        [awslc, ring]
    } else {
        [ring, awslc]
    };
    for (i, s) in order.into_iter().enumerate() {
        if let Some(provider) = s {
            return Choice {
                provider,
                reason: if i == 0 {
                    why
                } else {
                    "the provider this machine's CPU would get is not built in"
                },
            };
        }
    }
    Choice {
        provider: fallback(),
        reason: "no fast provider is built in",
    }
}

/// The provider when no fast one is built in. This module is built only with at least
/// one provider (lib.rs), so without the development provider this is never reached.
fn fallback() -> Selected {
    #[cfg(feature = "dev-provider")]
    {
        Selected::RustCrypto
    }
    #[cfg(not(feature = "dev-provider"))]
    {
        unreachable!("a fast provider is built in whenever the development provider is not")
    }
}

fn ring() -> Option<Selected> {
    #[cfg(feature = "ring")]
    {
        Some(Selected::Ring)
    }
    #[cfg(not(feature = "ring"))]
    {
        None
    }
}

fn awslc() -> Option<Selected> {
    #[cfg(feature = "aws-lc")]
    {
        Some(Selected::AwsLc)
    }
    #[cfg(not(feature = "aws-lc"))]
    {
        None
    }
}

/// Calls the chosen provider's method.
macro_rules! dispatch {
    ($self:ident, $p:ident => $e:expr) => {
        match $self {
            #[cfg(feature = "dev-provider")]
            Selected::RustCrypto => {
                let $p = &crate::RustCryptoDev;
                $e
            }
            #[cfg(feature = "ring")]
            Selected::Ring => {
                let $p = &crate::Ring;
                $e
            }
            #[cfg(feature = "aws-lc")]
            Selected::AwsLc => {
                let $p = &crate::AwsLc;
                $e
            }
        }
    };
}

impl Provider for Selected {
    fn hash(&self, parts: &[&[u8]]) -> [u8; KEY_LEN] {
        dispatch!(self, p => p.hash(parts))
    }

    fn hkdf_extract(&self, salt: &[u8], ikm: &[u8]) -> Zeroizing<[u8; KEY_LEN]> {
        dispatch!(self, p => p.hkdf_extract(salt, ikm))
    }

    fn hkdf_expand(
        &self,
        prk: &[u8; KEY_LEN],
        info: &[u8],
        out: &mut [u8],
    ) -> Result<(), CryptoError> {
        dispatch!(self, p => p.hkdf_expand(prk, info, out))
    }

    fn hmac(&self, key: &[u8], parts: &[&[u8]]) -> [u8; KEY_LEN] {
        dispatch!(self, p => p.hmac(key, parts))
    }

    fn mac(&self, key: &[u8], parts: &[&[u8]]) -> Result<[u8; TAG_LEN], CryptoError> {
        dispatch!(self, p => p.mac(key, parts))
    }

    fn aead_seal(
        &self,
        alg: AeadAlg,
        key: &[u8; KEY_LEN],
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
    ) -> [u8; TAG_LEN] {
        dispatch!(self, p => p.aead_seal(alg, key, nonce, aad, buf))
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
        dispatch!(self, p => p.aead_open(alg, key, nonce, aad, buf, tag))
    }

    fn aead_key(&self, alg: AeadAlg, key: &[u8; KEY_LEN]) -> Option<AeadKey> {
        dispatch!(self, p => p.aead_key(alg, key))
    }

    fn aead_seal_with(
        &self,
        key: &AeadKey,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<[u8; TAG_LEN], CryptoError> {
        dispatch!(self, p => p.aead_seal_with(key, nonce, aad, buf))
    }

    fn aead_open_with(
        &self,
        key: &AeadKey,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), CryptoError> {
        dispatch!(self, p => p.aead_open_with(key, nonce, aad, buf, tag))
    }

    fn xaead_seal(
        &self,
        key: &[u8; KEY_LEN],
        nonce: &[u8; XNONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
    ) -> [u8; TAG_LEN] {
        dispatch!(self, p => p.xaead_seal(key, nonce, aad, buf))
    }

    fn xaead_open(
        &self,
        key: &[u8; KEY_LEN],
        nonce: &[u8; XNONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), CryptoError> {
        dispatch!(self, p => p.xaead_open(key, nonce, aad, buf, tag))
    }

    fn dh_public(&self, sk: &[u8; DH_LEN]) -> [u8; DH_LEN] {
        dispatch!(self, p => p.dh_public(sk))
    }

    fn dh(
        &self,
        sk: &[u8; DH_LEN],
        pk: &[u8; DH_LEN],
    ) -> Result<Zeroizing<[u8; DH_LEN]>, CryptoError> {
        dispatch!(self, p => p.dh(sk, pk))
    }

    fn kem_keygen(&self, seed: &[u8; KEM_KEYGEN_SEED_LEN]) -> KemKeyPair {
        dispatch!(self, p => p.kem_keygen(seed))
    }

    fn kem_encaps(
        &self,
        ek: &[u8; KEM_EK_LEN],
        randomness: &[u8; KEM_ENCAPS_SEED_LEN],
    ) -> Result<([u8; KEM_CT_LEN], Zeroizing<[u8; KEY_LEN]>), CryptoError> {
        dispatch!(self, p => p.kem_encaps(ek, randomness))
    }

    fn kem_decaps(&self, dk: &[u8; KEM_DK_LEN], ct: &[u8; KEM_CT_LEN]) -> Zeroizing<[u8; KEY_LEN]> {
        dispatch!(self, p => p.kem_decaps(dk, ct))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every branch of the fallback, with stand-ins for "built in", on any machine.
    #[cfg(feature = "dev-provider")]
    #[test]
    fn pick_takes_the_wanted_one_then_the_other_then_the_development_one() {
        // Stand-ins: the variants that exist in this build; the fallback is about which
        // slot is filled, not which provider is in it.
        let a = Some(Selected::RustCrypto);
        let b = Some(Selected::RustCrypto);
        assert_eq!(pick(true, "w", b, a).reason, "w");
        assert_eq!(pick(false, "w", b, a).reason, "w");
        assert_eq!(
            pick(true, "w", b, None).reason,
            "the provider this machine's CPU would get is not built in"
        );
        assert_eq!(
            pick(false, "w", None, a).reason,
            "the provider this machine's CPU would get is not built in"
        );
        let none = pick(true, "w", None, None);
        assert_eq!(none.provider, Selected::RustCrypto);
        assert_eq!(none.reason, "no fast provider is built in");
    }

    #[cfg(all(feature = "ring", feature = "aws-lc"))]
    #[test]
    fn each_cpu_gets_the_benchmarked_provider() {
        let r = Some(Selected::Ring);
        let w = Some(Selected::AwsLc);
        assert_eq!(
            Selected::for_cpu(Cpu::X86_64 { vaes: true }).provider,
            Selected::AwsLc
        );
        assert_eq!(
            Selected::for_cpu(Cpu::X86_64 { vaes: false }).provider,
            Selected::Ring
        );
        assert_eq!(
            Selected::for_cpu(Cpu::AppleSilicon).provider,
            Selected::AwsLc
        );
        assert_eq!(Selected::for_cpu(Cpu::Other).provider, Selected::Ring);
        assert_eq!(pick(true, "w", r, None).provider, Selected::Ring);
        assert_eq!(pick(false, "w", None, w).provider, Selected::AwsLc);
    }
}
