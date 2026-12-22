//! The pair key (`spec/k5p-v1.md` §8.2 to §8.6): the frames of the exchange and the keys
//! it derives.
//!
//! For each pair, the machine with the smaller `peer_id` is the refresher (R) and the
//! other is the other (O). The roles never change.

use k5p_crypto::{CryptoError, KEM_CT_LEN, KEM_EK_LEN, KEY_LEN, Provider, Zeroizing, ct_eq};

use crate::keys::Secret;
use crate::wire::WireError;

/// `PK1`, from R: a new exchange.
pub const CTYPE_PK1: u8 = 0x01;
/// `PK2`, from O: its answer.
pub const CTYPE_PK2: u8 = 0x02;
/// `PK3`, from R: the confirmation.
pub const CTYPE_PK3: u8 = 0x03;
/// `PK_REQ`, from O: "please start an exchange".
pub const CTYPE_PK_REQ: u8 = 0x04;
/// `PK_ACK`, from O: "I committed this exchange".
pub const CTYPE_PK_ACK: u8 = 0x05;
/// `PK_PING` (draft 51).
pub const CTYPE_PK_PING: u8 = 0x06;

/// The length of an exchange id.
pub const XID_LEN: usize = 8;
/// The length of a tag.
pub const PAIR_TAG_LEN: usize = 32;

/// The body of one pair-key frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Frame {
    /// `PK1`: the exchange id and R's ciphertext to O's static KEM key.
    Pk1 {
        /// The exchange id.
        xid: [u8; XID_LEN],
        /// `ct_R`.
        ct_r: Box<[u8; KEM_CT_LEN]>,
    },
    /// `PK2`: the exchange id, O's ciphertext to R's static KEM key, and O's tag.
    Pk2 {
        /// The exchange id.
        xid: [u8; XID_LEN],
        /// `ct_O`.
        ct_o: Box<[u8; KEM_CT_LEN]>,
        /// `tag_O`.
        tag_o: [u8; PAIR_TAG_LEN],
    },
    /// `PK3`: the exchange id and R's tag.
    Pk3 {
        /// The exchange id.
        xid: [u8; XID_LEN],
        /// `tag_R`.
        tag_r: [u8; PAIR_TAG_LEN],
    },
    /// `PK_REQ`: empty.
    PkReq,
    /// `PK_ACK`: the id of the exchange O committed.
    PkAck {
        /// The exchange id.
        xid: [u8; XID_LEN],
    },
    /// `PK_PING`: empty. Sent only by §8.5's rule (a restricted session became
    /// Established beside a current session that counts); nothing is done on receipt.
    PkPing,
}

fn take<const N: usize>(b: &[u8], at: usize) -> [u8; N] {
    let mut out = [0u8; N];
    out.copy_from_slice(&b[at..at + N]);
    out
}

impl Frame {
    /// The frame's `ctype`.
    pub fn ctype(&self) -> u8 {
        match self {
            Frame::Pk1 { .. } => CTYPE_PK1,
            Frame::Pk2 { .. } => CTYPE_PK2,
            Frame::Pk3 { .. } => CTYPE_PK3,
            Frame::PkReq => CTYPE_PK_REQ,
            Frame::PkAck { .. } => CTYPE_PK_ACK,
            Frame::PkPing => CTYPE_PK_PING,
        }
    }

    /// The body of the control message that carries it.
    pub fn body(&self) -> Vec<u8> {
        match self {
            Frame::Pk1 { xid, ct_r } => [&xid[..], &ct_r[..]].concat(),
            Frame::Pk2 { xid, ct_o, tag_o } => [&xid[..], &ct_o[..], &tag_o[..]].concat(),
            Frame::Pk3 { xid, tag_r } => [&xid[..], &tag_r[..]].concat(),
            Frame::PkReq | Frame::PkPing => Vec::new(),
            Frame::PkAck { xid } => xid.to_vec(),
        }
    }

    /// Decodes a joined control message of a pair-key `ctype`. The body's length must
    /// be exactly the frame's.
    pub fn decode(ctype: u8, body: &[u8]) -> Result<Self, WireError> {
        let want = match ctype {
            CTYPE_PK1 => XID_LEN + KEM_CT_LEN,
            CTYPE_PK2 => XID_LEN + KEM_CT_LEN + PAIR_TAG_LEN,
            CTYPE_PK3 => XID_LEN + PAIR_TAG_LEN,
            CTYPE_PK_REQ | CTYPE_PK_PING => 0,
            CTYPE_PK_ACK => XID_LEN,
            _ => return Err(WireError::Type),
        };
        if body.len() != want {
            return Err(WireError::Length);
        }
        Ok(match ctype {
            CTYPE_PK1 => Frame::Pk1 {
                xid: take(body, 0),
                ct_r: Box::new(take(body, XID_LEN)),
            },
            CTYPE_PK2 => Frame::Pk2 {
                xid: take(body, 0),
                ct_o: Box::new(take(body, XID_LEN)),
                tag_o: take(body, XID_LEN + KEM_CT_LEN),
            },
            CTYPE_PK3 => Frame::Pk3 {
                xid: take(body, 0),
                tag_r: take(body, XID_LEN),
            },
            CTYPE_PK_REQ => Frame::PkReq,
            CTYPE_PK_PING => Frame::PkPing,
            _ => Frame::PkAck { xid: take(body, 0) },
        })
    }
}

/// Everything an exchange binds into its key (§8.2).
pub struct Binding<'a> {
    /// The transcript hash of the session the exchange runs in.
    pub th: &'a [u8; KEY_LEN],
    /// R's `peer_id`.
    pub peer_id_r: &'a [u8; 16],
    /// O's `peer_id`.
    pub peer_id_o: &'a [u8; 16],
    /// R's static ML-KEM encapsulation key, as the roster had it when the exchange began.
    pub ek_r: &'a [u8; KEM_EK_LEN],
    /// O's static ML-KEM encapsulation key, likewise.
    pub ek_o: &'a [u8; KEM_EK_LEN],
    /// `ct_R`.
    pub ct_r: &'a [u8; KEM_CT_LEN],
    /// `ct_O`.
    pub ct_o: &'a [u8; KEM_CT_LEN],
}

/// What an exchange derives: the pair key and the key of its two tags. `pm` itself is
/// erased as soon as these exist.
pub struct PairKeys {
    /// The pair key: the handshake `psk`.
    pub pair_key: Secret,
    /// The key of `tag_O` and `tag_R`, used for nothing else.
    pub tag_key: Secret,
}

/// `pm`, then `pair_key` and `tag_key` (§8.2).
pub fn derive<P: Provider>(
    p: &P,
    binding: &Binding<'_>,
    ss_r: &[u8; KEY_LEN],
    ss_o: &[u8; KEY_LEN],
) -> Result<PairKeys, CryptoError> {
    let pm = pair_master(p, binding, ss_r, ss_o)?;
    from_master(p, &pm)
}

/// `pm = HKDF-Expand(HKDF-Extract(salt = th, ikm = ss_R ‖ ss_O), "k5p pair" ‖ …, 32)`.
pub fn pair_master<P: Provider>(
    p: &P,
    binding: &Binding<'_>,
    ss_r: &[u8; KEY_LEN],
    ss_o: &[u8; KEY_LEN],
) -> Result<Secret, CryptoError> {
    let mut ikm = Zeroizing::new([0u8; 2 * KEY_LEN]);
    ikm[..KEY_LEN].copy_from_slice(ss_r);
    ikm[KEY_LEN..].copy_from_slice(ss_o);
    let prk = p.hkdf_extract(binding.th, &ikm[..]);
    let info = [
        &b"k5p pair"[..],
        binding.peer_id_r,
        binding.peer_id_o,
        &p.hash(&[binding.ek_r]),
        &p.hash(&[binding.ek_o]),
        &p.hash(&[binding.ct_r]),
        &p.hash(&[binding.ct_o]),
    ]
    .concat();
    let mut pm = Zeroizing::new([0u8; KEY_LEN]);
    p.hkdf_expand(&prk, &info, &mut pm[..])?;
    Ok(pm)
}

/// `pair_key = HKDF-Expand(pm, "k5p pair psk", 32)` and
/// `tag_key = HKDF-Expand(pm, "k5p pair tag", 32)`.
pub fn from_master<P: Provider>(p: &P, pm: &[u8; KEY_LEN]) -> Result<PairKeys, CryptoError> {
    let mut pair_key = Zeroizing::new([0u8; KEY_LEN]);
    let mut tag_key = Zeroizing::new([0u8; KEY_LEN]);
    p.hkdf_expand(pm, b"k5p pair psk", &mut pair_key[..])?;
    p.hkdf_expand(pm, b"k5p pair tag", &mut tag_key[..])?;
    Ok(PairKeys { pair_key, tag_key })
}

/// `tag_O = HMAC(tag_key, "k5p pair O" ‖ xid)`.
pub fn tag_o<P: Provider>(
    p: &P,
    tag_key: &[u8; KEY_LEN],
    xid: &[u8; XID_LEN],
) -> [u8; PAIR_TAG_LEN] {
    p.hmac(tag_key, &[b"k5p pair O", xid])
}

/// `tag_R = HMAC(tag_key, "k5p pair R" ‖ xid)`.
pub fn tag_r<P: Provider>(
    p: &P,
    tag_key: &[u8; KEY_LEN],
    xid: &[u8; XID_LEN],
) -> [u8; PAIR_TAG_LEN] {
    p.hmac(tag_key, &[b"k5p pair R", xid])
}

/// Whether a received tag is the expected one, in constant time.
pub fn tag_matches(expected: &[u8; PAIR_TAG_LEN], received: &[u8; PAIR_TAG_LEN]) -> bool {
    ct_eq(expected, received)
}

/// `pair_key_id = HASH("k5p pkid" ‖ pair_key)[0..8]`: how a handshake names the key.
pub fn pair_key_id<P: Provider>(p: &P, pair_key: &[u8; KEY_LEN]) -> [u8; 8] {
    take(&p.hash(&[b"k5p pkid", pair_key]), 0)
}

/// Which of two machines is the refresher: the one with the smaller `peer_id`.
pub fn is_refresher(mine: &[u8; 16], theirs: &[u8; 16]) -> bool {
    mine < theirs
}
