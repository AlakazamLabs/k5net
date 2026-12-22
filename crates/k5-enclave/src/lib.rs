//! The Mac approver's key (control §1): a P-256 key made in the Mac's Secure
//! Enclave, kept as the blob that Enclave wrapped it in, signing a 32-byte digest only
//! after Touch ID.
//!
//! > Experimental. K5P is a new protocol that has not had an outside security review.
//! > Don't rely on it to protect anything that matters until it has.
//!
//! - [`der`] (every system): the Enclave's DER signature as control §1's `r ‖ s` with
//!   `s` in the lower half, and its public key as a key record (`alg 2`, the compressed
//!   point).
//! - `enclave` (macOS only): [`here`]'s `enroll`, `load`, `sign` and `decrypt`, and
//!   [`encrypt`] (the standby signer key's seed, sealed to an Enclave key's public
//!   half), hand-written FFI to Security, CoreFoundation and LocalAuthentication. On
//!   other systems they return [`Error::Unsupported`]. `decrypt` opens a sealed seed
//!   after the key's access control (Touch ID in the program), with a fresh `LAContext`
//!   each time: the switch to the standby key (re-root part 2) is its one caller.
//! - [`asuser`] and [`frame`] (every system): when the program runs as root (`sudo`),
//!   the Enclave operation runs in a child process as the user who ran sudo, since root
//!   has no enrolled fingers. [`enroll`], [`load`], [`sign`] and [`decrypt`] take the
//!   [`Runner`] that says where: in this process, or in that child.
//!
//! This crate signs the digest it is given. **What that digest is, and the prompt's
//! text, are built by the approver** (`k5net approve`, in k5-net) from the object's own
//! bytes, never taken from its caller: README.md says how, and which process shows the
//! prompt.
//!
//! # Feature `dev-no-biometry`
//!
//! Tests only: `Access::TestPrivateKeyUse` and `Access::TestUserPresence`, the
//! access controls of the headless tests (a Mac with no Touch ID and nobody at it). Off
//! by default, and a release build with it on does not compile.

#![deny(unsafe_op_in_unsafe_fn)]
#![cfg_attr(not(target_os = "macos"), forbid(unsafe_code))]

#[cfg(all(feature = "dev-no-biometry", not(debug_assertions)))]
compile_error!(
    "the `dev-no-biometry` feature is for tests only: it must never be on in a release build"
);

pub mod asuser;
pub mod der;
pub mod frame;

#[cfg(target_os = "macos")]
mod enclave;
#[cfg(target_os = "macos")]
mod sys;

pub use asuser::Runner;
#[cfg(target_os = "macos")]
pub use enclave::encrypt;

/// The Enclave operations in this process: what [`asuser::serve`] calls in the child,
/// and what a [`Runner::Here`] calls. In a process run as root a key of the enrolled
/// fingers can be neither made nor used (the module [`asuser`] says why).
pub mod here {
    #[cfg(target_os = "macos")]
    pub use crate::enclave::{decrypt, enroll, load, sign};
    #[cfg(not(target_os = "macos"))]
    pub use crate::unsupported::{decrypt, enroll, load, sign};
}

/// What [`enroll`] made: the blob and the public key.
#[derive(Clone, PartialEq, Eq)]
pub struct Enrolled {
    /// The key wrapped by this Mac's Enclave (`kSecAttrTokenOID`). Usable only by this
    /// Mac's Enclave, and only with its access control.
    pub blob: Vec<u8>,
    /// The public key, X9.63 (`04 ‖ x ‖ y`).
    pub public: [u8; 65],
}

impl std::fmt::Debug for Enrolled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The blob is a handle to a key: its length only.
        f.debug_struct("Enrolled")
            .field("blob_len", &self.blob.len())
            .finish_non_exhaustive()
    }
}

/// Makes a P-256 key in this Mac's Secure Enclave with `access`'s access control, where
/// `run` says ([`here::enroll`]): never permanent, never exportable. Its blob and public
/// key.
pub fn enroll(run: &Runner, access: Access) -> Result<Enrolled, Error> {
    run.enroll(access)
}

/// Gives `blob` back to the Enclave and judges it, where `run` says ([`here::load`]):
/// the restored key's public key must be `expected`, and its access control the one
/// `access` makes. No prompt, nothing signed.
pub fn load(run: &Runner, blob: &[u8], expected: &[u8; 65], access: Access) -> Result<(), Error> {
    run.load(blob, expected, access)
}

/// The Enclave's signature over `digest` with the key of `blob`, after its access
/// control with `reason` as the prompt's text, where `run` says ([`here::sign`]): `r ‖
/// s`, `s` in the lower half. A fresh `LAContext` for each signature.
pub fn sign(
    run: &Runner,
    blob: &[u8],
    expected: &[u8; 65],
    access: Access,
    reason: &str,
    digest: &[u8; 32],
) -> Result<[u8; 64], Error> {
    run.sign(blob, expected, access, reason, digest)
}

/// What [`encrypt`] sealed to the key of `blob`, opened after its access control with
/// `reason` as the prompt's text, where `run` says ([`here::decrypt`]). A fresh
/// `LAContext` for each decrypt.
pub fn decrypt(
    run: &Runner,
    blob: &[u8],
    expected: &[u8; 65],
    access: Access,
    reason: &str,
    ciphertext: &[u8],
) -> Result<Vec<u8>, Error> {
    run.decrypt(blob, expected, access, reason, ciphertext)
}

/// `kSecAccessControlUserPresence` (Security/SecAccessControl.h): Touch ID or the login
/// password. The default approver key's ([`Access::TouchIdOrPassword`]), and the refusal
/// test's.
pub const USER_PRESENCE: usize = 1 << 0;
/// `kSecAccessControlBiometryAny`: any finger, enrolled now or later. Never used.
pub const BIOMETRY_ANY: usize = 1 << 1;
/// `kSecAccessControlBiometryCurrentSet`: the fingers enrolled when the key is made; a
/// finger added or removed later makes the key unusable.
pub const BIOMETRY_CURRENT_SET: usize = 1 << 3;
/// `kSecAccessControlDevicePasscode`: the login password. Never used.
pub const DEVICE_PASSCODE: usize = 1 << 4;
/// `kSecAccessControlPrivateKeyUsage`: the key signs inside the Enclave.
pub const PRIVATE_KEY_USAGE: usize = 1 << 30;

/// The access control of an approver's key: what the Enclave asks for before each
/// signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    /// The stricter choice, per key (`--unlock touch-id`): Touch ID with the fingers
    /// enrolled when the key was made (`biometryCurrentSet`: a finger added later kills
    /// the key), for the key's private-key use. No fallback to the login password.
    /// Never `biometryAny` or `devicePasscode`.
    TouchId,
    /// The default (the owner's ruling): Touch ID or the
    /// Mac's login password (`userPresence`), for the key's private-key use. A finger
    /// added or removed does not kill it, and the dialog offers "Use Password". Its flags
    /// are the refusal test's (`TestUserPresence`); k5-net's key file tells the two apart
    /// by its access byte.
    TouchIdOrPassword,
    /// Tests only: private-key use alone, no person (the headless Macs have no Touch
    /// ID, and a key with biometry can't even be made there, error -25293).
    #[cfg(feature = "dev-no-biometry")]
    TestPrivateKeyUse,
    /// Tests only: user presence, so that a signature with no one there is refused:
    /// the refusal path a cancel takes.
    #[cfg(feature = "dev-no-biometry")]
    TestUserPresence,
}

impl Access {
    /// Its `SecAccessControlCreateFlags`.
    pub fn flags(self) -> usize {
        match self {
            Access::TouchId => BIOMETRY_CURRENT_SET | PRIVATE_KEY_USAGE,
            Access::TouchIdOrPassword => USER_PRESENCE | PRIVATE_KEY_USAGE,
            #[cfg(feature = "dev-no-biometry")]
            Access::TestPrivateKeyUse => PRIVATE_KEY_USAGE,
            #[cfg(feature = "dev-no-biometry")]
            Access::TestUserPresence => USER_PRESENCE | PRIVATE_KEY_USAGE,
        }
    }

    /// Its byte in a frame ([`frame`]) and in k5-net's key files: 0 Touch ID, 3 Touch ID
    /// or the password, 1 and 2 the tests' accesses.
    pub fn byte(self) -> u8 {
        match self {
            Access::TouchId => 0,
            Access::TouchIdOrPassword => 3,
            #[cfg(feature = "dev-no-biometry")]
            Access::TestPrivateKeyUse => 1,
            #[cfg(feature = "dev-no-biometry")]
            Access::TestUserPresence => 2,
        }
    }

    /// The access of a byte: `None` for one this build does not know (a build without
    /// the test feature knows the two real ones alone).
    pub fn from_byte(b: u8) -> Option<Access> {
        match b {
            0 => Some(Access::TouchId),
            3 => Some(Access::TouchIdOrPassword),
            #[cfg(feature = "dev-no-biometry")]
            1 => Some(Access::TestPrivateKeyUse),
            #[cfg(feature = "dev-no-biometry")]
            2 => Some(Access::TestUserPresence),
            _ => None,
        }
    }

    /// Whether the prompt may be shown: yes for a real approver; in the tests, never
    /// (nothing may wait for a person who is not there).
    pub fn interaction(self) -> bool {
        match self {
            Access::TouchId | Access::TouchIdOrPassword => true,
            #[cfg(feature = "dev-no-biometry")]
            Access::TestPrivateKeyUse | Access::TestUserPresence => false,
        }
    }
}

/// Why the Enclave made, loaded or signed nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// This system has no Secure Enclave approver (only macOS has one here).
    Unsupported,
    /// The key could not be made (with the framework's error).
    Create {
        /// The error's domain.
        domain: String,
        /// Its code.
        code: i64,
    },
    /// The key made gave no blob (`kSecAttrTokenOID`), so it can't be kept.
    NoBlob,
    /// The blob could not be given back to the Enclave (with the framework's error).
    Load {
        /// The error's domain.
        domain: String,
        /// Its code.
        code: i64,
    },
    /// The key restored from the blob is not the one the record names: another blob,
    /// or a new key made in its place. Nothing is signed with it.
    NotThisKey,
    /// The key has no public key the framework gives in X9.63 form.
    NoPublicKey,
    /// The restored key's access control could not be read back.
    NoAccessControl,
    /// The restored key's access control is not the one the approver's key must have.
    AccessControl,
    /// No `LAContext` could be made.
    NoContext,
    /// The Enclave signed nothing: Touch ID was cancelled or failed (`touch_id`: the
    /// error is LocalAuthentication's), or another error.
    Refused {
        /// The error is LocalAuthentication's (a cancel, a failed match, no person).
        touch_id: bool,
        /// The error's domain.
        domain: String,
        /// Its code.
        code: i64,
    },
    /// Nothing was encrypted (with the framework's error): the public key or the
    /// algorithm was refused.
    Encrypt {
        /// The error's domain.
        domain: String,
        /// Its code.
        code: i64,
    },
    /// The Enclave decrypted nothing: Touch ID was cancelled or failed (`touch_id`: the
    /// error is LocalAuthentication's), the ciphertext was not sealed to this key or was
    /// changed, or another error.
    Decrypt {
        /// The error is LocalAuthentication's (a cancel, a failed match, no person).
        touch_id: bool,
        /// The error's domain.
        domain: String,
        /// Its code.
        code: i64,
    },
    /// The Enclave's signature is not strict DER of a P-256 signature.
    Der(der::Refused),
    /// CoreFoundation could not make an object.
    Memory,
    /// The program runs as root and there is no user to run the Enclave operation as
    /// (`asuser::run_as`), or the helper was asked to run as root: why, and what to do.
    AsUser(String),
    /// The Enclave helper (the child process) did not start, or answered nothing that
    /// reads as an answer: how.
    Child(String),
    /// A frame named an access this build does not know.
    UnknownAccess(u8),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Unsupported => write!(f, "this system has no Secure Enclave approver"),
            Error::Create { domain, code } => {
                write!(f, "the Enclave made no key ({domain} {code})")
            }
            Error::NoBlob => write!(f, "the key made gave no blob to keep"),
            Error::Load { domain, code } => {
                write!(
                    f,
                    "the Enclave did not take the blob back ({domain} {code})"
                )
            }
            Error::NotThisKey => write!(
                f,
                "the key restored from the blob is not the one its record names (another \
                 blob, or a new key in its place): nothing is signed with it"
            ),
            Error::NoPublicKey => write!(f, "the key gives no public key"),
            Error::NoAccessControl => write!(f, "the key's access control can't be read back"),
            Error::AccessControl => write!(
                f,
                "the key's access control is not the one its key file names (Touch ID with \
                 the enrolled fingers, or Touch ID or the password, for private-key use): \
                 nothing is signed with it"
            ),
            Error::NoContext => write!(f, "no LocalAuthentication context could be made"),
            Error::Refused {
                touch_id: true,
                domain,
                code,
            } => write!(
                f,
                "Touch ID was cancelled or did not match ({domain} {code}): nothing was signed"
            ),
            Error::Refused { domain, code, .. } => {
                write!(f, "the Enclave signed nothing ({domain} {code})")
            }
            Error::Encrypt { domain, code } => {
                write!(f, "nothing was encrypted ({domain} {code})")
            }
            Error::Decrypt {
                touch_id: true,
                domain,
                code,
            } => write!(
                f,
                "Touch ID was cancelled or did not match ({domain} {code}): nothing was \
                 decrypted"
            ),
            Error::Decrypt { domain, code, .. } => write!(
                f,
                "the Enclave decrypted nothing: not sealed to this key, or changed ({domain} \
                 {code})"
            ),
            Error::Der(r) => write!(f, "the Enclave's signature is not a P-256 signature: {r:?}"),
            Error::Memory => write!(f, "out of memory"),
            Error::AsUser(why) => write!(f, "no user to ask the Enclave as: {why}"),
            Error::Child(why) => write!(f, "the Enclave helper failed: {why}"),
            Error::UnknownAccess(b) => write!(
                f,
                "an access byte {b} this build does not know (a build without the test \
                 feature knows Touch ID alone)"
            ),
        }
    }
}

impl std::error::Error for Error {}

#[cfg(not(target_os = "macos"))]
mod unsupported {
    use super::{Access, Enrolled, Error};

    /// Only macOS has a Secure Enclave approver.
    pub fn enroll(_access: Access) -> Result<Enrolled, Error> {
        Err(Error::Unsupported)
    }

    /// Only macOS has a Secure Enclave approver.
    pub fn load(_blob: &[u8], _expected: &[u8; 65], _access: Access) -> Result<(), Error> {
        Err(Error::Unsupported)
    }

    /// Only macOS has a Secure Enclave approver.
    pub fn encrypt(_public: &[u8; 65], _plaintext: &[u8]) -> Result<Vec<u8>, Error> {
        Err(Error::Unsupported)
    }

    /// Only macOS has a Secure Enclave approver.
    pub fn decrypt(
        _blob: &[u8],
        _expected: &[u8; 65],
        _access: Access,
        _reason: &str,
        _ciphertext: &[u8],
    ) -> Result<Vec<u8>, Error> {
        Err(Error::Unsupported)
    }

    /// Only macOS has a Secure Enclave approver.
    pub fn sign(
        _blob: &[u8],
        _expected: &[u8; 65],
        _access: Access,
        _reason: &str,
        _digest: &[u8; 32],
    ) -> Result<[u8; 64], Error> {
        Err(Error::Unsupported)
    }
}

#[cfg(not(target_os = "macos"))]
pub use unsupported::encrypt;

#[cfg(test)]
mod tests {
    use super::*;

    /// Each access's flags, as the owner ruled them: Touch ID only
    /// is `biometryCurrentSet`, the default is `userPresence`; both for private-key use
    /// alone, and neither ever `biometryAny` or `devicePasscode`.
    #[test]
    fn each_access_has_its_flags() {
        assert_eq!(
            Access::TouchId.flags(),
            BIOMETRY_CURRENT_SET | PRIVATE_KEY_USAGE
        );
        assert_eq!(
            Access::TouchIdOrPassword.flags(),
            USER_PRESENCE | PRIVATE_KEY_USAGE
        );
        for a in [Access::TouchId, Access::TouchIdOrPassword] {
            assert_eq!(a.flags() & (BIOMETRY_ANY | DEVICE_PASSCODE), 0, "{a:?}");
            assert!(a.interaction(), "{a:?}");
        }
    }

    /// The bytes: 0 Touch ID, 3 Touch ID or the password, in every build; each reads
    /// back as itself; a byte no access has is none.
    #[test]
    fn each_access_has_its_byte() {
        assert_eq!(Access::TouchId.byte(), 0);
        assert_eq!(Access::TouchIdOrPassword.byte(), 3);
        for a in [Access::TouchId, Access::TouchIdOrPassword] {
            assert_eq!(Access::from_byte(a.byte()), Some(a));
        }
        for b in [4, 9, 255] {
            assert_eq!(Access::from_byte(b), None);
        }
        #[cfg(not(feature = "dev-no-biometry"))]
        for b in [1, 2] {
            assert_eq!(
                Access::from_byte(b),
                None,
                "a test access in a build without it"
            );
        }
    }
}
