//! The macOS frameworks this crate calls, declared by hand: CoreFoundation, Security,
//! LocalAuthentication and the Objective-C runtime (for `LAContext`). Only what is used.
//!
//! **`kSecAttrTokenOID` is linked as the symbol it is** (Security exports it; Apple
//! documents it nowhere). If a later macOS drops it, this crate stops linking: it never
//! falls back to a load without it, which would make a NEW key in the Enclave and sign
//! with that (the silent-new-key trap, README.md).

#![allow(non_upper_case_globals, non_camel_case_types)]

use std::ffi::{c_char, c_void};

pub type CFTypeRef = *const c_void;
pub type CFAllocatorRef = *const c_void;
pub type CFStringRef = *const c_void;
pub type CFDataRef = *const c_void;
pub type CFDictionaryRef = *const c_void;
pub type CFErrorRef = *const c_void;
pub type CFBooleanRef = *const c_void;
pub type CFNumberRef = *const c_void;
pub type CFIndex = isize;
pub type CFTypeID = usize;
pub type CFOptionFlags = usize;
pub type Boolean = u8;
pub type SecKeyRef = *const c_void;
pub type SecAccessControlRef = *const c_void;

/// `kCFNumberSInt32Type`.
pub const kCFNumberSInt32Type: CFIndex = 3;
/// `kCFStringEncodingUTF8`.
pub const kCFStringEncodingUTF8: u32 = 0x0800_0100;

/// The callbacks `CFDictionaryCreate` takes for CF-typed keys: a version and five
/// function pointers.
#[repr(C)]
pub struct CFDictionaryKeyCallBacks {
    _words: [usize; 6],
}

/// The callbacks `CFDictionaryCreate` takes for CF-typed values: a version and four
/// function pointers.
#[repr(C)]
pub struct CFDictionaryValueCallBacks {
    _words: [usize; 5],
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    pub static kCFAllocatorDefault: CFAllocatorRef;
    /// The allocator that frees nothing: a CFData made with it over a caller's bytes
    /// neither copies them nor frees them.
    pub static kCFAllocatorNull: CFAllocatorRef;
    pub static kCFBooleanFalse: CFBooleanRef;
    pub static kCFTypeDictionaryKeyCallBacks: CFDictionaryKeyCallBacks;
    pub static kCFTypeDictionaryValueCallBacks: CFDictionaryValueCallBacks;

    pub fn CFRelease(cf: CFTypeRef);
    pub fn CFEqual(a: CFTypeRef, b: CFTypeRef) -> Boolean;
    pub fn CFGetTypeID(cf: CFTypeRef) -> CFTypeID;

    pub fn CFDataCreate(alloc: CFAllocatorRef, bytes: *const u8, length: CFIndex) -> CFDataRef;
    pub fn CFDataCreateWithBytesNoCopy(
        alloc: CFAllocatorRef,
        bytes: *const u8,
        length: CFIndex,
        deallocator: CFAllocatorRef,
    ) -> CFDataRef;
    pub fn CFDataGetLength(data: CFDataRef) -> CFIndex;
    pub fn CFDataGetBytePtr(data: CFDataRef) -> *const u8;
    pub fn CFDataGetTypeID() -> CFTypeID;

    pub fn CFDictionaryCreate(
        alloc: CFAllocatorRef,
        keys: *const *const c_void,
        values: *const *const c_void,
        count: CFIndex,
        key_callbacks: *const CFDictionaryKeyCallBacks,
        value_callbacks: *const CFDictionaryValueCallBacks,
    ) -> CFDictionaryRef;
    pub fn CFDictionaryGetValue(dict: CFDictionaryRef, key: *const c_void) -> *const c_void;

    pub fn CFNumberCreate(
        alloc: CFAllocatorRef,
        kind: CFIndex,
        value: *const c_void,
    ) -> CFNumberRef;

    pub fn CFStringCreateWithBytes(
        alloc: CFAllocatorRef,
        bytes: *const u8,
        length: CFIndex,
        encoding: u32,
        external: Boolean,
    ) -> CFStringRef;
    pub fn CFStringGetLength(s: CFStringRef) -> CFIndex;
    pub fn CFStringGetMaximumSizeForEncoding(length: CFIndex, encoding: u32) -> CFIndex;
    pub fn CFStringGetCString(
        s: CFStringRef,
        buffer: *mut c_char,
        size: CFIndex,
        encoding: u32,
    ) -> Boolean;

    pub fn CFErrorGetCode(err: CFErrorRef) -> CFIndex;
    pub fn CFErrorGetDomain(err: CFErrorRef) -> CFStringRef;
}

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    pub static kSecAttrKeyType: CFStringRef;
    pub static kSecAttrKeyTypeECSECPrimeRandom: CFStringRef;
    pub static kSecAttrKeySizeInBits: CFStringRef;
    pub static kSecAttrTokenID: CFStringRef;
    pub static kSecAttrTokenIDSecureEnclave: CFStringRef;
    /// Undocumented, exported: the token's own handle of a key, which for the Secure
    /// Enclave is the key wrapped by that Enclave (the blob). See the module's note.
    pub static kSecAttrTokenOID: CFStringRef;
    pub static kSecAttrIsPermanent: CFStringRef;
    pub static kSecPrivateKeyAttrs: CFStringRef;
    pub static kSecAttrAccessControl: CFStringRef;
    pub static kSecAttrAccessibleWhenUnlockedThisDeviceOnly: CFStringRef;
    pub static kSecUseAuthenticationContext: CFStringRef;
    pub static kSecKeyAlgorithmECDSASignatureDigestX962SHA256: CFStringRef;
    pub static kSecAttrKeyClass: CFStringRef;
    pub static kSecAttrKeyClassPublic: CFStringRef;
    /// ECIES: an ephemeral P-256 key, the cofactor ECDH with the recipient's, ANSI X9.63
    /// KDF over SHA-256, AES-GCM, with a variable IV (the IV from the KDF too, not
    /// zeros).
    pub static kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM: CFStringRef;

    pub fn SecKeyCreateRandomKey(parameters: CFDictionaryRef, error: *mut CFErrorRef) -> SecKeyRef;
    pub fn SecKeyCopyPublicKey(key: SecKeyRef) -> SecKeyRef;
    pub fn SecKeyCopyExternalRepresentation(key: SecKeyRef, error: *mut CFErrorRef) -> CFDataRef;
    pub fn SecKeyCopyAttributes(key: SecKeyRef) -> CFDictionaryRef;
    pub fn SecKeyCreateSignature(
        key: SecKeyRef,
        algorithm: CFStringRef,
        data: CFDataRef,
        error: *mut CFErrorRef,
    ) -> CFDataRef;
    pub fn SecKeyCreateWithData(
        data: CFDataRef,
        attributes: CFDictionaryRef,
        error: *mut CFErrorRef,
    ) -> SecKeyRef;
    pub fn SecKeyCreateEncryptedData(
        key: SecKeyRef,
        algorithm: CFStringRef,
        plaintext: CFDataRef,
        error: *mut CFErrorRef,
    ) -> CFDataRef;
    pub fn SecKeyCreateDecryptedData(
        key: SecKeyRef,
        algorithm: CFStringRef,
        ciphertext: CFDataRef,
        error: *mut CFErrorRef,
    ) -> CFDataRef;
    pub fn SecAccessControlCreateWithFlags(
        alloc: CFAllocatorRef,
        protection: CFTypeRef,
        flags: CFOptionFlags,
        error: *mut CFErrorRef,
    ) -> SecAccessControlRef;
}

#[link(name = "LocalAuthentication", kind = "framework")]
unsafe extern "C" {
    /// `LAErrorDomain`: the domain of a Touch ID refusal (a cancel, a failed match).
    /// Named here also so that the framework, and with it `LAContext`, is linked.
    pub static LAErrorDomain: CFStringRef;
}

/// An Objective-C selector.
pub type Sel = *const c_void;
/// An Objective-C object or class.
pub type Id = *mut c_void;

#[link(name = "objc")]
unsafe extern "C" {
    pub fn objc_getClass(name: *const c_char) -> Id;
    pub fn sel_registerName(name: *const c_char) -> Sel;
    /// Never called as declared: always through a pointer of the exact type of the
    /// method it sends (on arm64 `objc_msgSend` is not variadic for the callee).
    pub fn objc_msgSend();
}
