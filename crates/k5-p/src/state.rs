//! The handshake's symmetric state (`spec/k5p-v1.md` §3).
//!
//! A [`SymmetricState`] is plain data. A receiver works on a clone and keeps it only when
//! the whole message has passed every check, so a forged message never disturbs a
//! handshake in progress.

use k5p_crypto::{AeadAlg, CryptoError, KEY_LEN, NONCE_LEN, Provider, TAG_LEN, Zeroizing};
use zeroize::Zeroize;

use crate::wire::{Suite, VERSION};

/// The AEAD of a suite.
pub fn aead_of(suite: Suite) -> AeadAlg {
    match suite {
        Suite::AesGcm => AeadAlg::Aes256Gcm,
        Suite::ChaChaPoly => AeadAlg::ChaCha20Poly1305,
    }
}

/// The protocol name that the transcript starts from (§3).
pub fn protocol_name(suite: Suite) -> &'static str {
    match suite {
        Suite::AesGcm => "K5P_IKhfs_psk2_25519+MLKEM768_AESGCM_SHA256/2",
        Suite::ChaChaPoly => "K5P_IKhfs_psk2_25519+MLKEM768_ChaChaPoly_SHA256/2",
    }
}

/// `HKDF(salt, ikm, out)`: `HKDF-Expand(HKDF-Extract(salt, ikm), info = "", out)` (§1).
pub fn hkdf<P: Provider>(
    p: &P,
    salt: &[u8],
    ikm: &[u8],
    out: &mut [u8],
) -> Result<(), CryptoError> {
    let prk = p.hkdf_extract(salt, ikm);
    p.hkdf_expand(&prk, b"", out)
}

/// A handshake nonce: four zero bytes, then the counter as 8 little-endian bytes (§3).
pub fn counter_nonce(n: u64) -> [u8; NONCE_LEN] {
    let mut nonce = [0u8; NONCE_LEN];
    nonce[4..].copy_from_slice(&n.to_le_bytes());
    nonce
}

/// The chaining key, the transcript hash, and the current AEAD key with its counter (§3).
#[derive(Clone)]
pub struct SymmetricState {
    suite: Suite,
    ck: [u8; KEY_LEN],
    h: [u8; KEY_LEN],
    k: Option<[u8; KEY_LEN]>,
    n: u64,
}

impl Drop for SymmetricState {
    fn drop(&mut self) {
        self.ck.zeroize();
        if let Some(k) = self.k.as_mut() {
            k.zeroize();
        }
    }
}

impl core::fmt::Debug for SymmetricState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // The chaining key and the AEAD key are secrets: they are never printed.
        f.debug_struct("SymmetricState")
            .field("suite", &self.suite)
            .field("has_key", &self.k.is_some())
            .field("n", &self.n)
            .finish_non_exhaustive()
    }
}

impl SymmetricState {
    /// Test hook: whether a handshake key `k` is held (after the first `MixKey`).
    #[cfg(feature = "test-hooks")]
    pub(crate) fn holds_k(&self) -> bool {
        self.k.is_some()
    }

    /// The state both sides start from: the protocol name, then the prologue, then the
    /// responder's static key (§3, "Initialisation").
    pub fn new<P: Provider>(p: &P, suite: Suite, network_id: &[u8; 32], s_r: &[u8; 32]) -> Self {
        let h = p.hash(&[protocol_name(suite).as_bytes()]);
        let mut st = SymmetricState {
            suite,
            ck: h,
            h,
            k: None,
            n: 0,
        };
        st.mix_hash(p, &[b"k5p1", &[VERSION, suite.byte()], network_id]);
        st.mix_hash(p, &[s_r]);
        st
    }

    /// Rebuilds a state from the chaining key and transcript hash a biscuit carried
    /// (§4.4). It has no AEAD key: the responder only derives session keys from it.
    pub fn from_biscuit(suite: Suite, ck: [u8; KEY_LEN], h: [u8; KEY_LEN]) -> Self {
        SymmetricState {
            suite,
            ck,
            h,
            k: None,
            n: 0,
        }
    }

    /// The suite.
    pub fn suite(&self) -> Suite {
        self.suite
    }

    /// The chaining key. A secret.
    pub fn ck(&self) -> &[u8; KEY_LEN] {
        &self.ck
    }

    /// The transcript hash.
    pub fn h(&self) -> &[u8; KEY_LEN] {
        &self.h
    }

    /// `MixHash(x)`: `h = HASH(h ‖ x)`, where `x` is the concatenation of `parts`.
    pub fn mix_hash<P: Provider>(&mut self, p: &P, parts: &[&[u8]]) {
        let mut all: Vec<&[u8]> = Vec::with_capacity(parts.len() + 1);
        let h = self.h;
        all.push(&h);
        all.extend_from_slice(parts);
        self.h = p.hash(&all);
    }

    /// `MixKey(x)`: `(ck, k) = HKDF(salt = ck, ikm = x, out = 64)`, and the counter
    /// returns to 0.
    pub fn mix_key<P: Provider>(&mut self, p: &P, x: &[u8]) -> Result<(), CryptoError> {
        let mut out = Zeroizing::new([0u8; 64]);
        hkdf(p, &self.ck, x, &mut out[..])?;
        self.ck.copy_from_slice(&out[..32]);
        let mut k = [0u8; KEY_LEN];
        k.copy_from_slice(&out[32..]);
        self.set_key(k);
        Ok(())
    }

    /// `MixKeyAndHash(x)`: `(ck, t, k) = HKDF(salt = ck, ikm = x, out = 96)`, then
    /// `MixHash(t)`, and the counter returns to 0.
    pub fn mix_key_and_hash<P: Provider>(&mut self, p: &P, x: &[u8]) -> Result<(), CryptoError> {
        let mut out = Zeroizing::new([0u8; 96]);
        hkdf(p, &self.ck, x, &mut out[..])?;
        self.ck.copy_from_slice(&out[..32]);
        let mut t = [0u8; KEY_LEN];
        t.copy_from_slice(&out[32..64]);
        self.mix_hash(p, &[&t]);
        let mut k = [0u8; KEY_LEN];
        k.copy_from_slice(&out[64..]);
        self.set_key(k);
        Ok(())
    }

    fn set_key(&mut self, mut k: [u8; KEY_LEN]) {
        if let Some(old) = self.k.as_mut() {
            old.zeroize();
        }
        self.k = Some(k);
        k.zeroize();
        self.n = 0;
    }

    /// `EncryptAndHash(p)`: seals `plaintext` under the current key with the transcript
    /// hash as associated data, mixes the result in, and returns it (ciphertext, then
    /// tag).
    ///
    /// Refused if no key has been mixed in yet: the handshake never seals without one.
    pub fn encrypt_and_hash<P: Provider>(
        &mut self,
        p: &P,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let k = self.k.ok_or(CryptoError)?;
        let mut out = Vec::with_capacity(plaintext.len() + TAG_LEN);
        out.extend_from_slice(plaintext);
        let tag = p.aead_seal(
            aead_of(self.suite),
            &k,
            &counter_nonce(self.n),
            &self.h,
            &mut out,
        );
        out.extend_from_slice(&tag);
        self.n += 1;
        self.mix_hash(p, &[&out]);
        Ok(out)
    }

    /// `DecryptAndHash(c)`: opens `sealed` (ciphertext, then tag) under the current key
    /// with the transcript hash as associated data, mixes `sealed` in, and returns the
    /// plaintext.
    ///
    /// On a tag that doesn't verify the state is left as it was, and the caller drops
    /// the message.
    pub fn decrypt_and_hash<P: Provider>(
        &mut self,
        p: &P,
        sealed: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let k = self.k.ok_or(CryptoError)?;
        if sealed.len() < TAG_LEN {
            return Err(CryptoError);
        }
        let (ct, tag) = sealed.split_at(sealed.len() - TAG_LEN);
        let tag: &[u8; TAG_LEN] = tag.try_into().map_err(|_| CryptoError)?;
        let mut plain = Zeroizing::new(ct.to_vec());
        p.aead_open(
            aead_of(self.suite),
            &k,
            &counter_nonce(self.n),
            &self.h,
            &mut plain[..],
            tag,
        )?;
        self.n += 1;
        self.mix_hash(p, &[sealed]);
        Ok(plain)
    }
}
