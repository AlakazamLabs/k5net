//! The relay envelope (`spec/k5p-relay-v1.md` §1): `type = 0x08`, `sub`, `path_id[8]`, then
//! a whole K5P packet. Not sealed and not authenticated: it only tells a hub where the
//! packet goes.

/// The envelope's packet type (the first byte).
pub const TYPE: u8 = 0x08;
/// `sub` for a K5P packet. `0x01` is reserved (§8); every other value is dropped too.
pub const SUB_K5P: u8 = 0x00;
/// The bytes in front of the inner packet: 10 more than the same packet sent direct.
pub const HEADER: usize = 10;
/// The shortest envelope a hub forwards (§4 step 1): the header and K5P's shortest
/// packet (16 bytes, K5P §4).
pub const MIN_LEN: usize = HEADER + 16;

/// A path id: 8 random bytes from a hub (§2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PathId(pub [u8; 8]);

/// Why an envelope was not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The first byte is not `0x08`.
    NotEnvelope,
    /// Shorter than [`MIN_LEN`].
    Short,
    /// `sub` is not `0x00` (§8: `0x01` is reserved, the rest undefined).
    Sub,
    /// At a peer: the inner packet is itself an envelope (§1).
    Nested,
}

/// An envelope, read where it lies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Envelope<'a> {
    /// The path id it was sent under.
    pub path_id: PathId,
    /// The inner K5P packet.
    pub inner: &'a [u8],
}

/// What a hub reads (§4 step 1): at least 26 bytes, `sub` 0. It reads nothing past byte
/// 10 (RL4).
pub fn parse_at_hub(datagram: &[u8]) -> Result<Envelope<'_>, Refused> {
    if datagram.first() != Some(&TYPE) {
        return Err(Refused::NotEnvelope);
    }
    if datagram.len() < MIN_LEN {
        return Err(Refused::Short);
    }
    if datagram[1] != SUB_K5P {
        return Err(Refused::Sub);
    }
    let mut id = [0u8; 8];
    id.copy_from_slice(&datagram[2..HEADER]);
    Ok(Envelope {
        path_id: PathId(id),
        inner: &datagram[HEADER..],
    })
}

/// What a peer reads (§4, peer steps 2 and 3): as a hub does, and an inner packet that is
/// itself an envelope is dropped (§1).
pub fn parse_at_peer(datagram: &[u8]) -> Result<Envelope<'_>, Refused> {
    let e = parse_at_hub(datagram)?;
    if e.inner[0] == TYPE {
        return Err(Refused::Nested);
    }
    Ok(e)
}

/// Writes the envelope's header for `path_id` into `out[..HEADER]`; the inner packet goes
/// after it. `out` must be at least [`HEADER`] long.
pub fn write_header(path_id: PathId, out: &mut [u8]) {
    out[0] = TYPE;
    out[1] = SUB_K5P;
    out[2..HEADER].copy_from_slice(&path_id.0);
}

/// The whole envelope of `inner` under `path_id`, as a new vector.
pub fn wrap(path_id: PathId, inner: &[u8]) -> Vec<u8> {
    let mut v = vec![0u8; HEADER + inner.len()];
    write_header(path_id, &mut v);
    v[HEADER..].copy_from_slice(inner);
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_ten_bytes_more() {
        let inner = [0x06u8; 32];
        let id = PathId([0x42; 8]);
        let e = wrap(id, &inner);
        assert_eq!(e.len(), inner.len() + 10);
        assert_eq!(
            &e[..10],
            &[8, 0, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x42]
        );
        let p = parse_at_peer(&e).unwrap();
        assert_eq!(p.path_id, id);
        assert_eq!(p.inner, &inner[..]);
        assert_eq!(parse_at_hub(&e).unwrap(), p);
    }

    /// EN1 (the parts a parser decides): shorter than 26 bytes, `sub` 0x01 and any other
    /// non-zero `sub`; EN10's third case: an inner envelope, dropped at a peer only.
    #[test]
    fn short_reserved_sub_and_nested_are_refused() {
        let mut e = wrap(PathId([1; 8]), &[0x06; 16]);
        assert_eq!(e.len(), 26);
        assert!(parse_at_hub(&e).is_ok());
        assert_eq!(parse_at_hub(&e[..25]), Err(Refused::Short));
        for sub in [1u8, 2, 0x80, 0xFF] {
            e[1] = sub;
            assert_eq!(parse_at_hub(&e), Err(Refused::Sub), "sub {sub}");
        }
        e[1] = 0;
        e[10] = TYPE;
        assert!(parse_at_hub(&e).is_ok(), "a hub reads nothing past byte 10");
        assert_eq!(parse_at_peer(&e), Err(Refused::Nested));
        e[0] = 0x06;
        assert_eq!(parse_at_hub(&e), Err(Refused::NotEnvelope));
        assert_eq!(parse_at_hub(&[]), Err(Refused::NotEnvelope));
    }
}
