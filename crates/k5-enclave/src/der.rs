//! The plain parts, on every system: an ECDSA P-256 signature from the DER the Security
//! framework gives to control §1's `r ‖ s` with `s` in the lower half, and a public key
//! from its uncompressed X9.63 form to the compressed point of a key record.

/// The P-256 group order `n`, big-endian.
pub const P256_ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

/// `n / 2`, rounded down, big-endian: the largest `s` in the lower half.
pub const P256_HALF_ORDER: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xde, 0x73, 0x7d, 0x56, 0xd3, 0x8b, 0xcf, 0x42, 0x79, 0xdc, 0xe5, 0x61, 0x7e, 0x31, 0x92, 0xa8,
];

/// Why a DER signature or a public key was refused. It says no more than which.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// Not one strict DER `SEQUENCE { INTEGER r, INTEGER s }`, nothing after it.
    Der,
    /// `r` or `s` is zero, or not below the group order.
    Range,
    /// Not 65 bytes of `04 ‖ x ‖ y`.
    Point,
}

/// `a - b` for two 32-byte big-endian numbers with `a >= b`.
fn sub(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let mut d = i16::from(a[i]) - i16::from(b[i]) - borrow;
        borrow = 0;
        if d < 0 {
            d += 256;
            borrow = 1;
        }
        out[i] = d as u8;
    }
    out
}

/// One DER INTEGER at the start of `b`: its value as 32 bytes big-endian, and what
/// follows it. Strict: the shortest form, positive, at most 32 bytes of value.
fn integer(b: &[u8]) -> Result<([u8; 32], &[u8]), Refused> {
    let [0x02, len, rest @ ..] = b else {
        return Err(Refused::Der);
    };
    let len = usize::from(*len);
    if len == 0 || len > 33 || rest.len() < len {
        return Err(Refused::Der);
    }
    let (v, after) = rest.split_at(len);
    // Negative, or a leading zero that is not needed: not DER.
    if v[0] & 0x80 != 0 || (len > 1 && v[0] == 0 && v[1] & 0x80 == 0) {
        return Err(Refused::Der);
    }
    // 33 bytes only for a 32-byte value whose top bit is set, behind its zero.
    if len == 33 && v[0] != 0 {
        return Err(Refused::Der);
    }
    let v = if len == 33 { &v[1..] } else { v };
    let mut out = [0u8; 32];
    out[32 - v.len()..].copy_from_slice(v);
    Ok((out, after))
}

/// A DER ECDSA signature (`SEQUENCE { INTEGER r, INTEGER s }`, as `SecKeyCreateSignature`
/// gives it) as control §1's 64 bytes: `r ‖ s`, each 32 bytes big-endian, with `s` put in
/// the lower half (`n − s`) if it is in the upper. Refused: anything that is not strict
/// DER, trailing bytes, and an `r` or `s` that is zero or not below `n`.
pub fn der_to_low_s(der: &[u8]) -> Result<[u8; 64], Refused> {
    // At most 2 + 2 × (2 + 33) bytes: the length fits in one byte, the short form.
    let [0x30, len, body @ ..] = der else {
        return Err(Refused::Der);
    };
    if usize::from(*len) != body.len() || *len >= 0x80 {
        return Err(Refused::Der);
    }
    let (r, rest) = integer(body)?;
    let (s, rest) = integer(rest)?;
    if !rest.is_empty() {
        return Err(Refused::Der);
    }
    for v in [&r, &s] {
        if v == &[0u8; 32] || v[..] >= P256_ORDER[..] {
            return Err(Refused::Range);
        }
    }
    // Big-endian numbers of one length compare as their bytes do.
    let s = if s[..] > P256_HALF_ORDER[..] {
        sub(&P256_ORDER, &s)
    } else {
        s
    };
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&r);
    out[32..].copy_from_slice(&s);
    Ok(out)
}

/// A public key's uncompressed X9.63 form (`04 ‖ x ‖ y`, what
/// `SecKeyCopyExternalRepresentation` gives for a P-256 public key) as its compressed
/// point: `02` for an even `y`, `03` for an odd one, then `x`. Whether the point is on
/// the curve is not judged here: the key record built from it is (control §1, the
/// verifier's own check).
pub fn compress(x963: &[u8]) -> Result<[u8; 33], Refused> {
    if x963.len() != 65 || x963[0] != 0x04 {
        return Err(Refused::Point);
    }
    let mut out = [0u8; 33];
    out[0] = 0x02 | (x963[64] & 1);
    out[1..].copy_from_slice(&x963[1..33]);
    Ok(out)
}

/// The 34-byte key record of control §1 for a P-256 key: `alg 2`, then the compressed
/// point.
pub fn key_record(x963: &[u8]) -> Result<[u8; 34], Refused> {
    let point = compress(x963)?;
    let mut out = [0u8; 34];
    out[0] = 2;
    out[1..].copy_from_slice(&point);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn der(r: &[u8], s: &[u8]) -> Vec<u8> {
        let mut b = vec![0x30, (4 + r.len() + s.len()) as u8, 0x02, r.len() as u8];
        b.extend_from_slice(r);
        b.extend_from_slice(&[0x02, s.len() as u8]);
        b.extend_from_slice(s);
        b
    }

    #[test]
    fn half_the_order_is_the_order_halved() {
        // 2 × half + 1 = n.
        let mut twice = [0u8; 32];
        let mut carry = 1u16;
        for i in (0..32).rev() {
            let v = u16::from(P256_HALF_ORDER[i]) * 2 + carry;
            twice[i] = v as u8;
            carry = v >> 8;
        }
        assert_eq!(carry, 0);
        assert_eq!(twice, P256_ORDER);
    }

    #[test]
    fn a_low_s_signature_is_taken_as_it_is() {
        let r = [0x11u8; 32];
        let s = [0x22u8; 32];
        let got = der_to_low_s(&der(&r, &s)).unwrap();
        assert_eq!(&got[..32], &r);
        assert_eq!(&got[32..], &s);
        // s = n/2 exactly is in the lower half.
        let got = der_to_low_s(&der(&r, &P256_HALF_ORDER)).unwrap();
        assert_eq!(&got[32..], &P256_HALF_ORDER);
    }

    #[test]
    fn a_high_s_is_put_in_the_lower_half() {
        // s = n/2 + 1, the smallest in the upper half (its top byte is 0x7f: no zero in
        // front in DER).
        let mut s = P256_HALF_ORDER;
        s[31] += 1;
        let got = der_to_low_s(&der(&[0x01], &s)).unwrap();
        assert_eq!(got[..31], [0u8; 31]);
        assert_eq!(got[31], 1);
        assert_eq!(
            &got[32..],
            &P256_HALF_ORDER,
            "n - (n/2 + 1) = n/2 (n is odd)"
        );
        // s = n - 1 becomes 1.
        let mut s = P256_ORDER;
        s[31] -= 1;
        let mut s_der = vec![0u8];
        s_der.extend_from_slice(&s);
        let got = der_to_low_s(&der(&[0x01], &s_der)).unwrap();
        let mut one = [0u8; 32];
        one[31] = 1;
        assert_eq!(&got[32..], &one);
    }

    #[test]
    fn short_integers_are_padded_on_the_left() {
        let got = der_to_low_s(&der(&[0x7f], &[0x01, 0x02])).unwrap();
        let mut want = [0u8; 64];
        want[31] = 0x7f;
        want[62] = 0x01;
        want[63] = 0x02;
        assert_eq!(got, want);
        // A value with its top bit set takes one zero byte in front.
        let got = der_to_low_s(&der(&[0x00, 0x80], &[0x05])).unwrap();
        assert_eq!(got[31], 0x80);
        assert_eq!(got[63], 0x05);
    }

    #[test]
    fn what_is_not_strict_der_is_refused() {
        let r = [0x11u8; 32];
        let s = [0x22u8; 32];
        let good = der(&r, &s);
        // Trailing bytes, a wrong outer length, a wrong tag.
        let mut b = good.clone();
        b.push(0);
        assert_eq!(der_to_low_s(&b), Err(Refused::Der));
        let mut b = good.clone();
        b[1] += 1;
        assert_eq!(der_to_low_s(&b), Err(Refused::Der));
        let mut b = good.clone();
        b[0] = 0x31;
        assert_eq!(der_to_low_s(&b), Err(Refused::Der));
        let mut b = good.clone();
        b[2] = 0x03;
        assert_eq!(der_to_low_s(&b), Err(Refused::Der));
        // A leading zero that is not needed, a negative number, an empty integer.
        assert_eq!(der_to_low_s(&der(&[0x00, 0x11], &s)), Err(Refused::Der));
        assert_eq!(der_to_low_s(&der(&[0x81], &s)), Err(Refused::Der));
        assert_eq!(der_to_low_s(&der(&[], &s)), Err(Refused::Der));
        // Too long a value.
        let mut long = vec![0x01];
        long.extend_from_slice(&[0u8; 32]);
        assert_eq!(der_to_low_s(&der(&long, &s)), Err(Refused::Der));
        // Nothing at all, and a lone sequence.
        assert_eq!(der_to_low_s(&[]), Err(Refused::Der));
        assert_eq!(der_to_low_s(&[0x30, 0x00]), Err(Refused::Der));
    }

    #[test]
    fn zero_and_values_from_the_order_up_are_refused() {
        let s = [0x22u8; 32];
        assert_eq!(der_to_low_s(&der(&[0x00], &s)), Err(Refused::Range));
        let mut n = vec![0u8];
        n.extend_from_slice(&P256_ORDER);
        assert_eq!(der_to_low_s(&der(&n, &s)), Err(Refused::Range));
        assert_eq!(der_to_low_s(&der(&[0x01], &n)), Err(Refused::Range));
        assert_eq!(der_to_low_s(&der(&[0x01], &[0x00])), Err(Refused::Range));
    }

    #[test]
    fn a_point_is_compressed_by_the_parity_of_y() {
        let mut p = [0u8; 65];
        p[0] = 4;
        p[1..33].copy_from_slice(&[0xab; 32]);
        p[64] = 0x10;
        let c = compress(&p).unwrap();
        assert_eq!(c[0], 0x02);
        assert_eq!(&c[1..], &[0xab; 32]);
        p[64] = 0x11;
        assert_eq!(compress(&p).unwrap()[0], 0x03);
        let r = key_record(&p).unwrap();
        assert_eq!(r[0], 2);
        assert_eq!(r[1], 0x03);
        p[0] = 3;
        assert_eq!(compress(&p), Err(Refused::Point));
        assert_eq!(compress(&p[..64]), Err(Refused::Point));
    }
}
