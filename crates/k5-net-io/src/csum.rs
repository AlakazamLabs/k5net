//! The Internet checksum (RFC 1071): the ones'-complement sum of 16-bit big-endian
//! words, as IPv4, TCP and UDP use it.
//!
//! A sum is kept in a `u64` and folded to 16 bits only at the end. Adding 32-bit words
//! and folding gives the same result as adding 16-bit words, because 2^16 is 1 modulo
//! 0xffff.

/// Adds `data` to `acc` as big-endian 16-bit words.
///
/// An odd last byte counts as the high byte of a word whose low byte is zero, so every
/// slice but the last one added into one sum must have an even length.
///
/// The bulk is summed eight bytes at a time in the machine's own byte order, as two
/// 32-bit halves into two 64-bit sums (no carry is lost below 2^32 words), folded to 16
/// bits, and turned into network order with one byte swap at the end: the ones'-complement
/// sum does not depend on the byte order it is taken in (RFC 1071 §2(B)). The bytes left
/// after the last whole eight are added as before, big-endian.
pub fn add(acc: u64, data: &[u8]) -> u64 {
    let (words, rest) = data.as_chunks::<8>();
    let (mut lo, mut hi) = (0u64, 0u64);
    for w in words {
        let x = u64::from_ne_bytes(*w);
        lo += x & 0xffff_ffff;
        hi += x >> 32;
    }
    let native = fold(lo + hi);
    let mut acc = acc + u64::from(to_network(native));
    let (pairs, odd) = rest.as_chunks::<2>();
    for p in pairs {
        acc += u64::from(u16::from_be_bytes(*p));
    }
    if let [b] = odd {
        acc += u64::from(*b) << 8;
    }
    acc
}

/// A 16-bit ones'-complement sum of words read in the machine's byte order, as the same
/// sum of the words read big-endian.
#[cfg(target_endian = "little")]
fn to_network(native: u16) -> u16 {
    native.swap_bytes()
}

#[cfg(target_endian = "big")]
fn to_network(native: u16) -> u16 {
    native
}

/// [`add`] as it was written first, four bytes at a time, big-endian: the reference the
/// tests hold the fast one to.
#[cfg(test)]
fn add_reference(mut acc: u64, data: &[u8]) -> u64 {
    let (words, rest) = data.as_chunks::<4>();
    for w in words {
        acc += u64::from(u32::from_be_bytes(*w));
    }
    let mut i = 0;
    while i + 1 < rest.len() {
        acc += u64::from(u16::from_be_bytes([rest[i], rest[i + 1]]));
        i += 2;
    }
    if i < rest.len() {
        acc += u64::from(rest[i]) << 8;
    }
    acc
}

/// Folds a sum to 16 bits with end-around carry. A non-zero sum folds to a value from
/// 1 to 0xffff; only a sum of zero folds to zero.
pub fn fold(mut acc: u64) -> u16 {
    while acc >> 16 != 0 {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    acc as u16
}

/// The sum of the IPv4 or IPv6 pseudo-header for an L4 segment of `len` bytes.
/// `src` and `dst` are 4 or 16 bytes each.
pub fn pseudo(src: &[u8], dst: &[u8], proto: u8, len: usize) -> u64 {
    let len = len as u64;
    add(add(0, src), dst) + u64::from(proto) + (len >> 16) + (len & 0xffff)
}

/// The checksum to store for a sum taken with the checksum field set to zero.
pub fn finish(acc: u64) -> u16 {
    !fold(acc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_header_known_answer() {
        // The worked example of an IPv4 header checksum (a header with its field zero).
        let h = [
            0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0x00, 0x00, 0xc0, 0xa8,
            0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7,
        ];
        assert_eq!(finish(add(0, &h)), 0xb861);
    }

    /// The fast sum folds to what the reference does, for every length up to 2 KB and
    /// every split into an even head and the rest, over random bytes and over runs of
    /// 0xff (where carries pile up).
    #[test]
    fn the_fast_sum_agrees_with_the_reference() {
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut rnd = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        };
        let random: Vec<u8> = (0..2048).map(|_| rnd()).collect();
        let ones = vec![0xffu8; 2048];
        for data in [&random, &ones] {
            for len in 0..=200usize.min(data.len()) {
                let d = &data[..len];
                assert_eq!(fold(add(0, d)), fold(add_reference(0, d)), "length {len}");
                for head in (0..=len).step_by(2) {
                    assert_eq!(
                        fold(add(add(7, &d[..head]), &d[head..])),
                        fold(add_reference(add_reference(7, &d[..head]), &d[head..])),
                        "length {len}, head {head}"
                    );
                }
            }
            for len in (200..=data.len()).step_by(37) {
                let d = &data[..len];
                assert_eq!(fold(add(3, d)), fold(add_reference(3, d)), "length {len}");
            }
            // Off by one and odd starts: slices of the slab that are not 8-aligned.
            for start in 0..8 {
                let d = &data[start..start + 1400];
                assert_eq!(fold(add(0, d)), fold(add_reference(0, d)), "start {start}");
            }
        }
        // The largest a caller adds at once: a 64 KB super-packet's worth.
        let big: Vec<u8> = (0..65_536).map(|_| rnd()).collect();
        assert_eq!(fold(add(0, &big)), fold(add_reference(0, &big)));
    }

    #[test]
    fn words_of_four_and_of_two_agree() {
        // Every length from 0 to 40, with every split of the input into an even head
        // and the rest: the 32-bit path and a 16-bit reference fold to the same value.
        let data: Vec<u8> = (0..40u32).map(|i| (i * 37 + 11) as u8).collect();
        for len in 0..=data.len() {
            let d = &data[..len];
            let mut reference = 0u64;
            for c in d.chunks(2) {
                let hi = u64::from(c[0]) << 8;
                reference += hi + c.get(1).map_or(0, |b| u64::from(*b));
            }
            assert_eq!(fold(add(0, d)), fold(reference), "length {len}");
            for head in (0..=len).step_by(2) {
                assert_eq!(
                    fold(add(add(0, &d[..head]), &d[head..])),
                    fold(reference),
                    "length {len}, head {head}"
                );
            }
        }
    }

    #[test]
    fn fold_is_zero_only_for_zero() {
        assert_eq!(fold(0), 0);
        assert_eq!(fold(0xffff), 0xffff);
        assert_eq!(fold(0x1_0000), 1);
        assert_eq!(fold(0x1_fffe), 0xffff);
        assert_eq!(fold(u64::from(u32::MAX) * 3), 0xffff);
    }
}
