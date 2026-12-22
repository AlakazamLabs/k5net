//! Keys derived outside the symmetric state: the MAC and cookie keys, the biscuit key,
//! the session's secrets, lane keys and the key update (`spec/k5p-v1.md` §4.1 to §4.8,
//! §7).

use k5p_crypto::{AeadAlg, AeadKey, CryptoError, KEY_LEN, NONCE_LEN, Provider, TAG_LEN, Zeroizing};

use crate::state::hkdf;
use crate::wire::Suite;

/// A 32-byte secret that is wiped when dropped.
pub type Secret = Zeroizing<[u8; KEY_LEN]>;

fn expand<P: Provider>(p: &P, prk: &[u8; KEY_LEN], info: &[&[u8]]) -> Result<Secret, CryptoError> {
    let info: Vec<u8> = info.concat();
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    p.hkdf_expand(prk, &info, &mut out[..])?;
    Ok(out)
}

/// The key of INIT's and a cookie request's `mac1`: `HASH("k5p mac1" ‖ S_r)` (§4.1).
///
/// It is made from a public key, so it is not a secret: it shows only that the sender
/// knows who it is talking to.
pub fn mac1_key<P: Provider>(p: &P, s_r: &[u8; 32]) -> [u8; KEY_LEN] {
    p.hash(&[b"k5p mac1", s_r])
}

/// The key of the cookie seal: `HASH("k5p cookie" ‖ S_r)` (§4.6).
pub fn cookie_seal_key<P: Provider>(p: &P, s_r: &[u8; 32]) -> [u8; KEY_LEN] {
    p.hash(&[b"k5p cookie", s_r])
}

/// The cookie of a source address: `MAC(rk, addr[16] ‖ port[2])`, the port little-endian
/// (§4.6).
pub fn cookie<P: Provider>(
    p: &P,
    rk: &[u8; KEY_LEN],
    addr: &[u8; 16],
    port: u16,
) -> Result<[u8; 16], CryptoError> {
    p.mac(rk, &[addr, &port.to_le_bytes()])
}

/// `rmk`, the key of RESP's `mac1`: `HKDF-Expand(ck, "k5p resp mac", 32)`, from the
/// chaining key as it stands after INIT (§4.1 step 8, §4.2).
pub fn resp_mac_key<P: Provider>(
    p: &P,
    ck_after_init: &[u8; KEY_LEN],
) -> Result<Secret, CryptoError> {
    expand(p, ck_after_init, &[b"k5p resp mac"])
}

/// The key of RESP fragments' `fmac`: `HKDF-Expand(rmk, "k5p resp frag", 32)` (§4.8).
pub fn resp_fragment_key<P: Provider>(p: &P, rmk: &[u8; KEY_LEN]) -> Result<Secret, CryptoError> {
    expand(p, rmk, &[b"k5p resp frag"])
}

/// The biscuit key for one suite: `HKDF-Expand(bk, "k5p bk" ‖ suite[1], 32)` (§4.4).
pub fn biscuit_key<P: Provider>(
    p: &P,
    bk: &[u8; KEY_LEN],
    suite: Suite,
) -> Result<Secret, CryptoError> {
    expand(p, bk, &[b"k5p bk", &[suite.byte()]])
}

/// What a finished handshake gives: one secret for each direction, and the exporter
/// (§4.5).
pub struct SessionSecrets {
    /// The initiator-to-responder secret.
    pub c_i2r: Secret,
    /// The responder-to-initiator secret.
    pub c_r2i: Secret,
    /// The exporter secret.
    pub exporter: Secret,
}

/// `(c_i2r, c_r2i, exporter) = HKDF(salt = ck, ikm = th, out = 96)` (§4.5).
pub fn session_secrets<P: Provider>(
    p: &P,
    ck: &[u8; KEY_LEN],
    th: &[u8; KEY_LEN],
) -> Result<SessionSecrets, CryptoError> {
    let mut out = Zeroizing::new([0u8; 96]);
    hkdf(p, ck, th, &mut out[..])?;
    let mut c_i2r = Zeroizing::new([0u8; KEY_LEN]);
    let mut c_r2i = Zeroizing::new([0u8; KEY_LEN]);
    let mut exporter = Zeroizing::new([0u8; KEY_LEN]);
    c_i2r.copy_from_slice(&out[..32]);
    c_r2i.copy_from_slice(&out[32..64]);
    exporter.copy_from_slice(&out[64..]);
    Ok(SessionSecrets {
        c_i2r,
        c_r2i,
        exporter,
    })
}

/// A lane's secret at phase 0: `HKDF-Expand(c_d, "k5p lane" ‖ L[1], 32)` (§4.5).
pub fn lane_secret<P: Provider>(
    p: &P,
    c_d: &[u8; KEY_LEN],
    lane: u8,
) -> Result<Secret, CryptoError> {
    expand(p, c_d, &[b"k5p lane", &[lane]])
}

/// The lane secret of the next phase: `HKDF-Expand(ls, "k5p ku", 32)` (§7).
pub fn next_lane_secret<P: Provider>(p: &P, ls: &[u8; KEY_LEN]) -> Result<Secret, CryptoError> {
    expand(p, ls, &[b"k5p ku"])
}

/// The key and IV one lane uses in one direction during one phase.
///
/// When the provider can hold a key set up once that is wiped when dropped (`AwsLc`,
/// `k5p_crypto::AeadKey`), the lane key holds that one too, made
/// when the lane key is derived, and every packet uses it. It is the only holder: a
/// [`SealBlock`](crate::handle::SealBlock) shares the lane key itself, never a copy.
pub struct LaneKey {
    /// The AEAD key.
    pub key: Secret,
    /// The IV that a packet's counter is combined with.
    pub iv: [u8; NONCE_LEN],
    /// The key set up once by the provider, if it makes one.
    prepared: Option<AeadKey>,
}

impl LaneKey {
    /// Whether the provider set the key up once ([`Provider::aead_key`]).
    pub fn is_prepared(&self) -> bool {
        self.prepared.is_some()
    }

    /// `AEAD` seal of a transport packet under this key: with the prepared key if there
    /// is one, else with the raw key. The same bytes either way.
    pub(crate) fn seal<P: Provider>(
        &self,
        p: &P,
        alg: AeadAlg,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<[u8; TAG_LEN], CryptoError> {
        match &self.prepared {
            Some(k) => p.aead_seal_with(k, nonce, aad, buf),
            None => Ok(p.aead_seal(alg, &self.key, nonce, aad, buf)),
        }
    }

    /// `AEAD` open of a transport packet under this key, as [`seal`](Self::seal).
    pub(crate) fn open<P: Provider>(
        &self,
        p: &P,
        alg: AeadAlg,
        nonce: &[u8; NONCE_LEN],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; TAG_LEN],
    ) -> Result<(), CryptoError> {
        match &self.prepared {
            Some(k) => p.aead_open_with(k, nonce, aad, buf, tag),
            None => p.aead_open(alg, &self.key, nonce, aad, buf, tag),
        }
    }
}

/// `key = HKDF-Expand(ls, "k5p key", 32)` and `iv = HKDF-Expand(ls, "k5p iv", 12)`
/// (§4.5). No prepared key: for one-off uses (CONF's tag, the vectors).
pub fn lane_key<P: Provider>(p: &P, ls: &[u8; KEY_LEN]) -> Result<LaneKey, CryptoError> {
    let key = expand(p, ls, &[b"k5p key"])?;
    let mut iv = [0u8; NONCE_LEN];
    p.hkdf_expand(ls, b"k5p iv", &mut iv)?;
    Ok(LaneKey {
        key,
        iv,
        prepared: None,
    })
}

/// [`lane_key`], with the key set up once for `alg` if the provider makes such keys: what
/// a lane uses for its packets.
pub fn lane_key_for<P: Provider>(
    p: &P,
    alg: AeadAlg,
    ls: &[u8; KEY_LEN],
) -> Result<LaneKey, CryptoError> {
    let mut k = lane_key(p, ls)?;
    k.prepared = p.aead_key(alg, &k.key);
    Ok(k)
}

/// A transport packet's nonce: `iv XOR (0x00000000 ‖ counter)`, the counter as 8
/// little-endian bytes (§6).
pub fn transport_nonce(iv: &[u8; NONCE_LEN], counter: u64) -> [u8; NONCE_LEN] {
    let mut nonce = *iv;
    for (n, c) in nonce[4..].iter_mut().zip(counter.to_le_bytes()) {
        *n ^= c;
    }
    nonce
}
