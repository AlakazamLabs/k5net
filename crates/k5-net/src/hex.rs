//! Lower-case hexadecimal, for the key file and the peer file.

/// `bytes` as lower-case hexadecimal.
pub fn encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(char::from(DIGITS[usize::from(b >> 4)]));
        s.push(char::from(DIGITS[usize::from(b & 15)]));
    }
    s
}

/// Exactly `N` bytes from `2 * N` hexadecimal digits (either case), or `None`.
pub fn decode<const N: usize>(s: &str) -> Option<[u8; N]> {
    let s = s.as_bytes();
    if s.len() != 2 * N {
        return None;
    }
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    let mut out = [0u8; N];
    for (o, [hi, lo]) in out.iter_mut().zip(s.as_chunks::<2>().0) {
        *o = (digit(*hi)? << 4) | digit(*lo)?;
    }
    Some(out)
}

/// Any number of bytes from an even number of hexadecimal digits (either case), or
/// `None`.
pub fn decode_vec(s: &str) -> Option<Vec<u8>> {
    let s = s.as_bytes();
    if !s.len().is_multiple_of(2) {
        return None;
    }
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    s.as_chunks::<2>()
        .0
        .iter()
        .map(|[hi, lo]| Some((digit(*hi)? << 4) | digit(*lo)?))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips_and_refuses_the_rest() {
        let b: Vec<u8> = (0..=255).collect();
        let s = encode(&b);
        assert_eq!(&s[..8], "00010203");
        assert_eq!(decode::<256>(&s).unwrap().to_vec(), b);
        assert_eq!(decode::<2>("A0fF"), Some([0xa0, 0xff]));
        assert_eq!(decode::<2>("a0f"), None, "too short");
        assert_eq!(decode::<2>("a0f00"), None, "too long");
        assert_eq!(decode::<2>("a0fg"), None, "not a digit");
        assert_eq!(decode::<1>("+1"), None);
        assert_eq!(decode::<0>(""), Some([]));
    }
}
