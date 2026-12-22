//! Key records and the shape checks of public keys (§1).

use crate::state::{KEY_RECORD_LEN, Malformed};

/// §1: a key record of the admin list is `alg[1]` then 33 bytes. `alg 1`: an Ed25519
/// key then `0x00`. `alg 2`: a compressed P-256 point. `alg 3`: the recovery key, an
/// Ed25519 key then `0x00`. Any other `alg` is malformed (`alg 4` is reserved).
pub fn record_well_formed(record: &[u8; KEY_RECORD_LEN]) -> Result<(), Malformed> {
    match record[0] {
        1 | 3 => {
            if record[33] != 0 {
                return Err(Malformed::KeyRecord);
            }
            let mut ed = [0u8; 32];
            ed.copy_from_slice(&record[1..33]);
            ed25519_well_formed(&ed).map_err(|_| Malformed::KeyRecord)
        }
        2 => p256_well_formed(&record[1..]),
        _ => Err(Malformed::KeyRecord),
    }
}

/// §1 (draft 30): an Ed25519 public key in a state is the canonical encoding of a point
/// that is not of small order. Signatures are then checked with `verify_strict`.
pub fn ed25519_well_formed(key: &[u8; 32]) -> Result<(), Malformed> {
    let point = ed25519_dalek::VerifyingKey::from_bytes(key).map_err(|_| Malformed::KeyRecord)?;
    // `from_bytes` decompresses; a non-canonical encoding decompresses to a point whose
    // canonical bytes differ from what was given.
    if point.to_bytes() != *key || point.is_weak() {
        return Err(Malformed::KeyRecord);
    }
    Ok(())
}

/// §1 (draft 31): a P-256 key record is the compressed encoding (first byte `02` or
/// `03`) of a point on the curve.
pub fn p256_well_formed(sec1: &[u8]) -> Result<(), Malformed> {
    if sec1.len() != 33 || !matches!(sec1[0], 2 | 3) {
        return Err(Malformed::KeyRecord);
    }
    p256::PublicKey::from_sec1_bytes(sec1)
        .map(|_| ())
        .map_err(|_| Malformed::KeyRecord)
}

/// The uncompressed encoding (`04 ‖ x ‖ y`, 65 bytes) of a P-256 key record's point, for
/// a tool or a test that needs it in that form; `None` if the record is no point.
pub fn p256_uncompressed(sec1: &[u8]) -> Option<Vec<u8>> {
    use p256::elliptic_curve::sec1::ToSec1Point as _;
    p256_well_formed(sec1).ok()?;
    let point = p256::PublicKey::from_sec1_bytes(sec1).ok()?;
    Some(point.to_sec1_point(false).as_bytes().to_vec())
}
