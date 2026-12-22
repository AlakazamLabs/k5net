//! The flow table's keyed hash: SipHash-1-3 over a flow key's five words, under a
//! per-table random key. Someone inside the tunnel chooses the flows it sends; without
//! the key it can't aim many flows at one place in the table. (SipHash-1-3 is the round
//! count Rust's own `HashMap` uses for the same job.)

#[inline]
fn round(v: &mut [u64; 4]) {
    v[0] = v[0].wrapping_add(v[1]);
    v[1] = v[1].rotate_left(13) ^ v[0];
    v[0] = v[0].rotate_left(32);
    v[2] = v[2].wrapping_add(v[3]);
    v[3] = v[3].rotate_left(16) ^ v[2];
    v[0] = v[0].wrapping_add(v[3]);
    v[3] = v[3].rotate_left(21) ^ v[0];
    v[2] = v[2].wrapping_add(v[1]);
    v[1] = v[1].rotate_left(17) ^ v[2];
    v[2] = v[2].rotate_left(32);
}

/// SipHash-c-d of the bytes of `words` (each little-endian), under `key`.
fn sip<const C: usize, const D: usize>(key: &[u8; 16], words: &[u64]) -> u64 {
    let mut k = [0u8; 8];
    k.copy_from_slice(&key[..8]);
    let k0 = u64::from_le_bytes(k);
    k.copy_from_slice(&key[8..]);
    let k1 = u64::from_le_bytes(k);
    let mut v = [
        k0 ^ 0x736f_6d65_7073_6575,
        k1 ^ 0x646f_7261_6e64_6f6d,
        k0 ^ 0x6c79_6765_6e65_7261,
        k1 ^ 0x7465_6462_7974_6573,
    ];
    for &m in words {
        v[3] ^= m;
        for _ in 0..C {
            round(&mut v);
        }
        v[0] ^= m;
    }
    let b = ((words.len() as u64 * 8) & 0xff) << 56;
    v[3] ^= b;
    for _ in 0..C {
        round(&mut v);
    }
    v[0] ^= b;
    v[2] ^= 0xff;
    for _ in 0..D {
        round(&mut v);
    }
    v[0] ^ v[1] ^ v[2] ^ v[3]
}

/// The hash of a flow key's words.
pub(crate) fn flow_hash(key: &[u8; 16], words: &[u64; 5]) -> u64 {
    sip::<1, 3>(key, words)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The same function with SipHash-2-4's rounds against the standard library's
    /// SipHash-2-4, on many keys and inputs: the rounds, the key schedule and the final
    /// block are SipHash's.
    #[test]
    #[allow(deprecated)]
    fn the_rounds_are_siphash() {
        use std::hash::{Hasher, SipHasher};
        let mut x = 0x0123_4567_89ab_cdef_u64;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for n in 0..=5 {
            for _ in 0..50 {
                let mut key = [0u8; 16];
                key[..8].copy_from_slice(&next().to_le_bytes());
                key[8..].copy_from_slice(&next().to_le_bytes());
                let words: Vec<u64> = (0..n).map(|_| next()).collect();
                let mut h = SipHasher::new_with_keys(
                    u64::from_le_bytes(key[..8].try_into().unwrap()),
                    u64::from_le_bytes(key[8..].try_into().unwrap()),
                );
                for w in &words {
                    h.write(&w.to_le_bytes());
                }
                assert_eq!(sip::<2, 4>(&key, &words), h.finish());
            }
        }
        // And 1-3 is another function.
        let key = [7u8; 16];
        let w = [1, 2, 3, 4, 5];
        assert_ne!(flow_hash(&key, &w), sip::<2, 4>(&key, &w));
        assert_ne!(flow_hash(&key, &w), flow_hash(&[8u8; 16], &w));
    }
}
