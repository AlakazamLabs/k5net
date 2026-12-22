//! The Secure Enclave key itself (macOS): made, loaded from its blob, and asked to sign.
//!
//! Every call into Apple's frameworks is in this file and `sys.rs`. What each step does:
//! - **[`enroll`]** makes a P-256 key in the Enclave (`kSecAttrTokenIDSecureEnclave`),
//!   **not permanent** (no keychain item: a command-line tool with no provisioning
//!   profile can't keep one, error -34018), with the access control of its [`Access`]
//!   and the protection `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`. It reads back
//!   the key's token handle (`kSecAttrTokenOID`: the key wrapped by this Mac's Enclave,
//!   the blob) and its public key. The private key never leaves the Enclave: the blob is
//!   useless to any other Mac's.
//! - **[`load`]** gives the blob back to the Enclave by `kSecAttrTokenOID`, then refuses
//!   unless (1) the restored public key is the one the caller expects, and (2) the
//!   restored key's access control, read back, is the one its [`Access`] makes. A load
//!   with no token handle would make a NEW key; check (1) is what catches it.
//! - **[`sign`]** loads the key with a FRESH `LAContext` whose `localizedReason` is the
//!   text the caller built (the Touch ID prompt), asks the Enclave for an ECDSA signature
//!   over the 32-byte digest as the message hash
//!   (`kSecKeyAlgorithmECDSASignatureDigestX962SHA256`), and turns its DER into `r ‖ s`
//!   with `s` in the lower half. Any error, a cancel or a failed match among them, is a
//!   refusal: nothing is signed.
//! - **[`encrypt`]** (the standby signer key's seed, `k5net standby create`) encrypts to
//!   an Enclave key's PUBLIC half, given as its X9.63 bytes: ECIES with the cofactor
//!   variant, the X9.63 KDF over SHA-256 and AES-GCM with a variable IV
//!   (`kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM`). It needs no
//!   Enclave and no prompt: only the Enclave key's private half, behind its access
//!   control, opens it. The plaintext is handed over without a copy by CoreFoundation
//!   (a CFData over the caller's bytes that frees nothing), so the caller's buffer, which
//!   it wipes, is the only one this code makes; what Security does inside is its own.
//!   There is no decrypt here for a real key: the switch to the standby is a later job.
//!   The headless tests' build (`dev-no-biometry`) has `decrypt`, with a fresh
//!   `LAContext`, to show that what was sealed opens to the seed.

use std::ffi::{CString, c_char, c_void};
use std::ptr;

use crate::der;
use crate::sys::*;
use crate::{Access, Enrolled, Error};

/// A CoreFoundation object this code owns: released when dropped.
struct Cf(CFTypeRef);

impl Cf {
    /// Takes ownership of a `Create` or `Copy` result; `None` for a null one.
    fn own(p: CFTypeRef) -> Option<Cf> {
        // Never `then_some(Cf(p))`: that makes a `Cf` of a null pointer and drops it,
        // and CFRelease(NULL) traps.
        if p.is_null() { None } else { Some(Cf(p)) }
    }

    fn get(&self) -> CFTypeRef {
        self.0
    }
}

impl Drop for Cf {
    fn drop(&mut self) {
        // SAFETY: `self.0` is a non-null object this code got from a Create or Copy
        // function, so it holds one reference, released once here.
        unsafe { CFRelease(self.0) }
    }
}

/// An error out of a framework call, owned: its domain and code.
fn take_error(err: CFErrorRef) -> (String, i64) {
    if err.is_null() {
        return ("no error object".into(), 0);
    }
    let err = Cf(err);
    // SAFETY: `err` is a valid CFError the framework handed over (owned above); the
    // domain is a CFString it holds, read before `err` is released.
    let (domain, code) = unsafe {
        (
            string(CFErrorGetDomain(err.get())),
            CFErrorGetCode(err.get()) as i64,
        )
    };
    (domain, code)
}

/// A CFString's text (not owned; borrowed for the call).
///
/// # Safety
/// `s` is null or a valid CFString.
unsafe fn string(s: CFStringRef) -> String {
    if s.is_null() {
        return String::new();
    }
    // SAFETY: `s` is a valid CFString (the caller's promise); the buffer is as large as
    // CoreFoundation says the UTF-8 form can be, plus the terminating zero.
    unsafe {
        let len = CFStringGetLength(s);
        let size = CFStringGetMaximumSizeForEncoding(len, kCFStringEncodingUTF8) + 1;
        let mut buf = vec![0u8; size.max(1) as usize];
        if CFStringGetCString(
            s,
            buf.as_mut_ptr() as *mut c_char,
            size,
            kCFStringEncodingUTF8,
        ) == 0
        {
            return String::new();
        }
        let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
        String::from_utf8_lossy(&buf[..end]).into_owned()
    }
}

/// A CFString of `text`, owned.
fn cf_string(text: &str) -> Option<Cf> {
    // SAFETY: the bytes are a valid UTF-8 slice of the stated length, copied by
    // CoreFoundation (not external).
    Cf::own(unsafe {
        CFStringCreateWithBytes(
            kCFAllocatorDefault,
            text.as_ptr(),
            text.len() as CFIndex,
            kCFStringEncodingUTF8,
            0,
        )
    })
}

/// A CFData of `bytes`, owned.
fn cf_data(bytes: &[u8]) -> Option<Cf> {
    // SAFETY: the pointer and length are a valid slice, copied by CoreFoundation.
    Cf::own(unsafe { CFDataCreate(kCFAllocatorDefault, bytes.as_ptr(), bytes.len() as CFIndex) })
}

/// A CFData's bytes, copied.
///
/// # Safety
/// `d` is a valid CFData.
unsafe fn data_bytes(d: CFDataRef) -> Vec<u8> {
    // SAFETY: `d` is a valid CFData (the caller's promise): its byte pointer is valid
    // for its length while `d` lives, which it does for this call.
    unsafe {
        let len = CFDataGetLength(d) as usize;
        let p = CFDataGetBytePtr(d);
        if p.is_null() || len == 0 {
            return Vec::new();
        }
        std::slice::from_raw_parts(p, len).to_vec()
    }
}

/// A CFNumber of `n`, owned.
fn number(n: i32) -> Result<Cf, Error> {
    // SAFETY: a valid pointer to an i32, copied by CoreFoundation.
    Cf::own(unsafe {
        CFNumberCreate(
            kCFAllocatorDefault,
            kCFNumberSInt32Type,
            &n as *const i32 as *const c_void,
        )
    })
    .ok_or(Error::Memory)
}

/// A dictionary of CF keys to CF values, owned. Each value is retained by it.
fn dict(pairs: &[(CFTypeRef, CFTypeRef)]) -> Option<Cf> {
    let keys: Vec<*const c_void> = pairs.iter().map(|(k, _)| *k).collect();
    let values: Vec<*const c_void> = pairs.iter().map(|(_, v)| *v).collect();
    // SAFETY: both arrays hold `pairs.len()` valid CF objects; the standard CF type
    // callbacks retain each key and value, so the dictionary outlives the caller's
    // references safely.
    Cf::own(unsafe {
        CFDictionaryCreate(
            kCFAllocatorDefault,
            keys.as_ptr(),
            values.as_ptr(),
            pairs.len() as CFIndex,
            &kCFTypeDictionaryKeyCallBacks,
            &kCFTypeDictionaryValueCallBacks,
        )
    })
}

/// The access control an [`Access`] makes, owned.
fn access_control(access: Access) -> Result<Cf, Error> {
    let mut err: CFErrorRef = ptr::null();
    // SAFETY: the protection is Security's own constant, the flags a plain number, and
    // `err` a valid place for an error.
    let acl = unsafe {
        SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            access.flags(),
            &mut err,
        )
    };
    Cf::own(acl).ok_or_else(|| {
        let (domain, code) = take_error(err);
        Error::Create { domain, code }
    })
}

/// A key's public half in X9.63 form (`04 ‖ x ‖ y`).
fn public_x963(key: CFTypeRef) -> Result<[u8; 65], Error> {
    // SAFETY: `key` is a valid SecKey; the public key is a Copy result, owned.
    let public = Cf::own(unsafe { SecKeyCopyPublicKey(key) }).ok_or(Error::NoPublicKey)?;
    let mut err: CFErrorRef = ptr::null();
    // SAFETY: `public` is a valid SecKey and `err` a valid place for an error.
    let data = Cf::own(unsafe { SecKeyCopyExternalRepresentation(public.get(), &mut err) })
        .ok_or_else(|| {
            take_error(err);
            Error::NoPublicKey
        })?;
    // SAFETY: `data` is a valid CFData (the Copy result above).
    let bytes = unsafe { data_bytes(data.get()) };
    let mut out = [0u8; 65];
    if bytes.len() != 65 || bytes[0] != 4 {
        return Err(Error::NoPublicKey);
    }
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// The value of `attr` in a key's attributes, if it is there (owned dictionary kept
/// alive by the caller's `attrs`).
fn attribute(attrs: &Cf, attr: CFStringRef) -> CFTypeRef {
    // SAFETY: `attrs` is a valid dictionary and `attr` a CF string key; the value is
    // borrowed from the dictionary, which the caller keeps.
    unsafe { CFDictionaryGetValue(attrs.get(), attr) }
}

/// Makes a P-256 key in this Mac's Secure Enclave with `access`'s access control:
/// never permanent, never exportable. Its blob and public key.
pub fn enroll(access: Access) -> Result<Enrolled, Error> {
    enroll_in(access, access.interaction())
}

fn enroll_in(access: Access, interaction: bool) -> Result<Enrolled, Error> {
    // A context of its own, so that a test's key is made with nothing shown either.
    let context = Context::new("make a k5net approver key", interaction)?;
    let acl = access_control(access)?;
    let bits = number(256)?;
    // SAFETY: Security's and CoreFoundation's constants, read as the values they are.
    let private = unsafe {
        dict(&[
            (kSecAttrIsPermanent, kCFBooleanFalse),
            (kSecAttrAccessControl, acl.get()),
        ])
    }
    .ok_or(Error::Memory)?;
    // SAFETY: as above.
    let params = unsafe {
        dict(&[
            (kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom),
            (kSecAttrKeySizeInBits, bits.get()),
            (kSecAttrTokenID, kSecAttrTokenIDSecureEnclave),
            (kSecPrivateKeyAttrs, private.get()),
            (kSecUseAuthenticationContext, context.0 as CFTypeRef),
        ])
    }
    .ok_or(Error::Memory)?;
    let mut err: CFErrorRef = ptr::null();
    // SAFETY: `params` is a valid dictionary and `err` a valid place for an error.
    let key =
        Cf::own(unsafe { SecKeyCreateRandomKey(params.get(), &mut err) }).ok_or_else(|| {
            let (domain, code) = take_error(err);
            Error::Create { domain, code }
        })?;
    // SAFETY: `key` is a valid SecKey; its attributes are a Copy result, owned.
    let attrs = Cf::own(unsafe { SecKeyCopyAttributes(key.get()) }).ok_or(Error::NoBlob)?;
    // SAFETY: the token handle's key, Security's own constant.
    let oid = attribute(&attrs, unsafe { kSecAttrTokenOID });
    // SAFETY: `oid` is checked non-null and to be a CFData before it is read.
    let blob = unsafe {
        if oid.is_null() || CFGetTypeID(oid) != CFDataGetTypeID() {
            return Err(Error::NoBlob);
        }
        data_bytes(oid)
    };
    if blob.is_empty() {
        return Err(Error::NoBlob);
    }
    let public = public_x963(key.get())?;
    Ok(Enrolled { blob, public })
}

/// A fresh `LAContext` (one per signature), owned: its `localizedReason` is `reason`,
/// and in the headless tests' access modes it may not show anything.
struct Context(Id);

impl Context {
    fn new(reason: &str, interaction: bool) -> Result<Context, Error> {
        let class = CString::new("LAContext").map_err(|_| Error::Memory)?;
        // SAFETY: a valid C string; LocalAuthentication is linked (sys.rs), so the class
        // exists, and a null result is refused.
        let cls = unsafe { objc_getClass(class.as_ptr()) };
        if cls.is_null() {
            return Err(Error::NoContext);
        }
        // SAFETY: `+alloc` and `-init` take no argument and return an object: sent
        // through a pointer of exactly that type. The result is owned (+1).
        let ctx = unsafe {
            let send: unsafe extern "C" fn(Id, Sel) -> Id =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            let obj = send(cls, sel("alloc")?);
            if obj.is_null() {
                return Err(Error::NoContext);
            }
            send(obj, sel("init")?)
        };
        if ctx.is_null() {
            return Err(Error::NoContext);
        }
        let ctx = Context(ctx);
        let text = cf_string(reason).ok_or(Error::Memory)?;
        // SAFETY: `-setLocalizedReason:` takes one object (an NSString; a CFString is
        // the same object, toll-free bridged) and returns nothing; the context copies
        // it. `-setInteractionNotAllowed:` takes one BOOL (a C bool on arm64).
        unsafe {
            let set_obj: unsafe extern "C" fn(Id, Sel, CFTypeRef) =
                std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            set_obj(ctx.0, sel("setLocalizedReason:")?, text.get());
            if !interaction {
                let set_bool: unsafe extern "C" fn(Id, Sel, bool) =
                    std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
                set_bool(ctx.0, sel("setInteractionNotAllowed:")?, true);
            }
        }
        Ok(ctx)
    }
}

impl Drop for Context {
    fn drop(&mut self) {
        // SAFETY: `-release` takes no argument and returns nothing; `self.0` is the
        // object `-init` returned (+1), released once.
        unsafe {
            if let Ok(s) = sel("release") {
                let send: unsafe extern "C" fn(Id, Sel) =
                    std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
                send(self.0, s);
            }
        }
    }
}

fn sel(name: &str) -> Result<Sel, Error> {
    let c = CString::new(name).map_err(|_| Error::Memory)?;
    // SAFETY: a valid C string; selectors are registered for the process's life.
    Ok(unsafe { sel_registerName(c.as_ptr()) })
}

/// The key of `blob` given back to the Enclave by its token handle, owned.
fn restore(blob: &[u8], context: Option<&Context>) -> Result<Cf, Error> {
    let blob = cf_data(blob).ok_or(Error::Memory)?;
    let bits = number(256)?;
    // SAFETY: Security's and CoreFoundation's constants, read as the values they are.
    let private =
        unsafe { dict(&[(kSecAttrIsPermanent, kCFBooleanFalse)]) }.ok_or(Error::Memory)?;
    // SAFETY: as above. The token handle is ALWAYS given: without it this call makes a
    // new key (and SecKeyCreateWithData without it gives a new key too).
    let mut pairs = unsafe {
        vec![
            (kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom),
            (kSecAttrKeySizeInBits, bits.get()),
            (kSecAttrTokenID, kSecAttrTokenIDSecureEnclave),
            (kSecAttrTokenOID, blob.get()),
            (kSecPrivateKeyAttrs, private.get()),
        ]
    };
    if let Some(c) = context {
        // SAFETY: Security's constant; the context is a valid object kept by the caller.
        pairs.push((unsafe { kSecUseAuthenticationContext }, c.0 as CFTypeRef));
    }
    let params = dict(&pairs).ok_or(Error::Memory)?;
    let mut err: CFErrorRef = ptr::null();
    // SAFETY: `params` is a valid dictionary and `err` a valid place for an error.
    Cf::own(unsafe { SecKeyCreateRandomKey(params.get(), &mut err) }).ok_or_else(|| {
        let (domain, code) = take_error(err);
        Error::Load { domain, code }
    })
}

/// The restored key, judged: its public key is `expected`, and its access control is
/// the one `access` makes.
fn judged(key: &Cf, expected: &[u8; 65], access: Access) -> Result<(), Error> {
    if &public_x963(key.get())? != expected {
        return Err(Error::NotThisKey);
    }
    // SAFETY: `key` is a valid SecKey; its attributes are a Copy result, owned.
    let attrs =
        Cf::own(unsafe { SecKeyCopyAttributes(key.get()) }).ok_or(Error::NoAccessControl)?;
    // SAFETY: Security's constant.
    let acl = attribute(&attrs, unsafe { kSecAttrAccessControl });
    if acl.is_null() {
        return Err(Error::NoAccessControl);
    }
    let want = access_control(access)?;
    // SAFETY: both are valid access-control objects (one borrowed from `attrs`, kept).
    if unsafe { CFEqual(acl, want.get()) } == 0 {
        return Err(Error::AccessControl);
    }
    Ok(())
}

/// `plaintext` encrypted to the P-256 public key `public` (X9.63, `04 ‖ x ‖ y`): ECIES,
/// cofactor, X9.63 KDF over SHA-256, AES-GCM, variable IV (the module's header). No
/// Enclave and no prompt are needed; only the private half opens it.
pub fn encrypt(public: &[u8; 65], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
    if public[0] != 4 {
        return Err(Error::NoPublicKey);
    }
    let key_data = cf_data(public).ok_or(Error::Memory)?;
    let bits = number(256)?;
    // SAFETY: Security's constants, read as the values they are.
    let attrs = unsafe {
        dict(&[
            (kSecAttrKeyType, kSecAttrKeyTypeECSECPrimeRandom),
            (kSecAttrKeyClass, kSecAttrKeyClassPublic),
            (kSecAttrKeySizeInBits, bits.get()),
        ])
    }
    .ok_or(Error::Memory)?;
    let mut err: CFErrorRef = ptr::null();
    // SAFETY: `key_data` is a valid CFData, `attrs` a valid dictionary and `err` a valid
    // place for an error.
    let key = Cf::own(unsafe { SecKeyCreateWithData(key_data.get(), attrs.get(), &mut err) })
        .ok_or_else(|| {
            let (domain, code) = take_error(err);
            Error::Encrypt { domain, code }
        })?;
    // SAFETY: the pointer and length are a valid slice, which outlives `plain` (dropped
    // at the end of this function); kCFAllocatorNull frees nothing, so CoreFoundation
    // neither copies nor frees the caller's bytes.
    let plain = Cf::own(unsafe {
        CFDataCreateWithBytesNoCopy(
            kCFAllocatorDefault,
            plaintext.as_ptr(),
            plaintext.len() as CFIndex,
            kCFAllocatorNull,
        )
    })
    .ok_or(Error::Memory)?;
    let mut err: CFErrorRef = ptr::null();
    // SAFETY: `key` is a valid public SecKey, the algorithm Security's constant, `plain`
    // a valid CFData and `err` a valid place for an error.
    let sealed = Cf::own(unsafe {
        SecKeyCreateEncryptedData(
            key.get(),
            kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM,
            plain.get(),
            &mut err,
        )
    })
    .ok_or_else(|| {
        let (domain, code) = take_error(err);
        Error::Encrypt { domain, code }
    })?;
    drop(plain);
    // SAFETY: `sealed` is a valid CFData (the Create result above).
    let out = unsafe { data_bytes(sealed.get()) };
    if out.is_empty() {
        return Err(Error::Encrypt {
            domain: "empty ciphertext".into(),
            code: 0,
        });
    }
    Ok(out)
}

/// What [`encrypt`] sealed to the key of `blob`, opened by that key inside the Enclave
/// after its access control (Touch ID with the enrolled fingers in the program: a touch
/// for EVERY decrypt, never one for a session), with a fresh `LAContext` whose prompt is
/// `reason`. The key is judged first, as [`load`] judges it. Every error is a refusal:
/// nothing is decrypted.
pub fn decrypt(
    blob: &[u8],
    expected: &[u8; 65],
    access: Access,
    reason: &str,
    ciphertext: &[u8],
) -> Result<Vec<u8>, Error> {
    let context = Context::new(reason, access.interaction())?;
    let key = restore(blob, Some(&context))?;
    judged(&key, expected, access)?;
    let sealed = cf_data(ciphertext).ok_or(Error::Memory)?;
    let mut err: CFErrorRef = ptr::null();
    // SAFETY: `key` is a valid SecKey, the algorithm Security's constant, `sealed` a
    // valid CFData and `err` a valid place for an error.
    let plain = Cf::own(unsafe {
        SecKeyCreateDecryptedData(
            key.get(),
            kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA256AESGCM,
            sealed.get(),
            &mut err,
        )
    })
    .ok_or_else(|| {
        let (domain, code) = take_error(err);
        // SAFETY: LocalAuthentication's constant.
        let la = unsafe { string(LAErrorDomain) };
        Error::Decrypt {
            touch_id: domain == la,
            domain,
            code,
        }
    })?;
    // SAFETY: `plain` is a valid CFData (the Create result above).
    Ok(unsafe { data_bytes(plain.get()) })
}

/// Gives `blob` back to the Enclave and judges it: the restored key's public key must be
/// `expected`, and its access control, read back, the one `access` makes. No prompt,
/// nothing signed. For a check of the files at load and in the tests.
pub fn load(blob: &[u8], expected: &[u8; 65], access: Access) -> Result<(), Error> {
    let key = restore(blob, None)?;
    judged(&key, expected, access)
}

/// The Enclave's signature over `digest` (the message hash itself) with the key of
/// `blob`, after Touch ID with `reason` as the prompt's text: `r ‖ s`, `s` in the lower
/// half. The key is loaded with a fresh `LAContext` and judged first, as [`load`] judges
/// it. Every error is a refusal: nothing is signed.
pub fn sign(
    blob: &[u8],
    expected: &[u8; 65],
    access: Access,
    reason: &str,
    digest: &[u8; 32],
) -> Result<[u8; 64], Error> {
    let context = Context::new(reason, access.interaction())?;
    let key = restore(blob, Some(&context))?;
    judged(&key, expected, access)?;
    let message = cf_data(digest).ok_or(Error::Memory)?;
    let mut err: CFErrorRef = ptr::null();
    // SAFETY: `key` is a valid SecKey, the algorithm Security's constant, `message` a
    // valid CFData and `err` a valid place for an error.
    let sig = Cf::own(unsafe {
        SecKeyCreateSignature(
            key.get(),
            kSecKeyAlgorithmECDSASignatureDigestX962SHA256,
            message.get(),
            &mut err,
        )
    })
    .ok_or_else(|| {
        let (domain, code) = take_error(err);
        // SAFETY: LocalAuthentication's constant.
        let la = unsafe { string(LAErrorDomain) };
        Error::Refused {
            touch_id: domain == la,
            domain,
            code,
        }
    })?;
    // SAFETY: `sig` is a valid CFData (the Create result above).
    let der = unsafe { data_bytes(sig.get()) };
    der::der_to_low_s(&der).map_err(Error::Der)
}
