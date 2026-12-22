//! The join key (`spec/k5p-v1.md` §4.9): what a one-time join code gives the handshake.
//!
//! A join is the ordinary handshake to a hub, keyed by the code. The exchange that
//! follows it belongs to the control plane.

use k5p_crypto::{CryptoError, KEY_LEN, Provider, Zeroizing};

use crate::keys::Secret;

/// The length of a join code, after it has been cleaned up.
pub const CODE_LEN: usize = 20;

/// The Crockford base32 alphabet: the digits and the letters without I, L, O and U.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Cleans up a join code as a person typed it: upper case, `I` and `L` read as `1`, `O`
/// as `0`, hyphens and spaces removed. Returns `None` unless exactly 20 characters of
/// the alphabet remain.
pub fn normalize_code(typed: &str) -> Option<[u8; CODE_LEN]> {
    let mut code = [0u8; CODE_LEN];
    let mut n = 0;
    for c in typed.bytes() {
        let c = match c.to_ascii_uppercase() {
            b'-' | b' ' => continue,
            b'I' | b'L' => b'1',
            b'O' => b'0',
            other => other,
        };
        if !ALPHABET.contains(&c) || n == CODE_LEN {
            return None;
        }
        code[n] = c;
        n += 1;
    }
    (n == CODE_LEN).then_some(code)
}

/// `invite_id = HASH("k5p invite id" ‖ network_id ‖ code)[0..8]`.
pub fn invite_id<P: Provider>(p: &P, network_id: &[u8; 32], code: &[u8; CODE_LEN]) -> [u8; 8] {
    let h = p.hash(&[b"k5p invite id", network_id, code]);
    let mut id = [0u8; 8];
    id.copy_from_slice(&h[..8]);
    id
}

/// `join_psk = HKDF-Expand(HKDF-Extract(salt = network_id, ikm = code),
/// "k5p join psk" ‖ invite_id, 32)`.
pub fn join_psk<P: Provider>(
    p: &P,
    network_id: &[u8; 32],
    code: &[u8; CODE_LEN],
    invite_id: &[u8; 8],
) -> Result<Secret, CryptoError> {
    let prk = p.hkdf_extract(network_id, code);
    let info = [&b"k5p join psk"[..], invite_id].concat();
    let mut psk = Zeroizing::new([0u8; KEY_LEN]);
    p.hkdf_expand(&prk, &info, &mut psk[..])?;
    Ok(psk)
}
