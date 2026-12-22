//! What a relayed packet's source is called (`spec/k5p-relay-v1.md` §5): a 16-byte name in
//! place of an address, given to K5P as an address with port 0.
//!
//! - `addr[0] = 0xFF`: never IPv4-mapped, and no real source (multicast, RFC 4291 §2.7);
//! - `addr[1..8]` = `HASH("k5p relay pair" ‖ hub ‖ peer)[0..7]`: the pair, so K5P's "/64"
//!   (the lowest source level, the verified budget, the per-source caps of reassembly and
//!   the seen-set, and the wrong-tag count) is shared by every path of one peer through
//!   one hub;
//! - `addr[8..16]` = `HASH("k5p relay source" ‖ hub ‖ path_id)[0..8]`: the path, so the
//!   cookie and the duplicate filter's first source are each path's own.
//!
//! `peer` is the peer the path set names: the sender at the receiver, the receiver at the
//! sender. `path_id` is the id the packet arrived under at the receiver, or the `send_id`
//! it is sent under at the sender.

use k5p_crypto::Provider;

use crate::envelope::PathId;
use crate::frames::PeerId;

/// The first byte of every name.
pub const FIRST: u8 = 0xFF;

/// The name of a relayed source.
pub fn name<P: Provider>(p: &P, hub: &PeerId, peer: &PeerId, path_id: &PathId) -> [u8; 16] {
    let pair = p.hash(&[b"k5p relay pair", hub, peer]);
    let path = p.hash(&[b"k5p relay source", hub, &path_id.0]);
    let mut a = [0u8; 16];
    a[0] = FIRST;
    a[1..8].copy_from_slice(&pair[..7]);
    a[8..16].copy_from_slice(&path[..8]);
    a
}

/// True if `addr` (16 bytes, IPv4 as `::ffff:a.b.c.d`) begins `FF`: a relayed source's
/// name, or a multicast address. A datagram that came outside an envelope from such an
/// address is dropped before K5P sees it (§5; K5P §4).
pub fn is_name_or_multicast(addr: &[u8; 16]) -> bool {
    addr[0] == FIRST
}

#[cfg(test)]
mod tests {
    use k5p_crypto::RustCrypto;

    use super::*;

    /// EV4's shape (its bytes are read from the reference's vectors in tests/vectors.rs): `FF`,
    /// the seven bytes of the pair, the eight of the path; a second lane's path of the
    /// same pair shares the first 8 bytes; another peer's doesn't.
    #[test]
    fn the_layout_shares_the_pair_and_not_the_path() {
        let p = RustCrypto;
        let hub = [0x41; 16];
        let a = [0xA0; 16];
        let c = [0xC0; 16];
        let n1 = name(&p, &hub, &a, &PathId([0x42; 8]));
        let n2 = name(&p, &hub, &a, &PathId([0x52; 8]));
        let n3 = name(&p, &hub, &c, &PathId([0x42; 8]));
        assert_eq!(n1[0], 0xFF);
        assert_eq!(n1[..8], n2[..8], "one pair, one /64");
        assert_ne!(n1[8..], n2[8..], "each path its own");
        assert_ne!(n1[1..8], n3[1..8], "another peer, another pair");
        assert_eq!(
            n1[8..],
            n3[8..],
            "the path half depends on the hub and the id only"
        );
        let pair = p.hash(&[b"k5p relay pair", &hub, &a]);
        let path = p.hash(&[b"k5p relay source", &hub, &[0x42; 8]]);
        assert_eq!(&n1[1..8], &pair[..7]);
        assert_eq!(&n1[8..], &path[..8]);
        assert!(is_name_or_multicast(&n1));
        let mapped = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 198, 18, 0, 1];
        assert!(
            !is_name_or_multicast(&mapped),
            "an IPv4-mapped address begins 00"
        );
        let mut mc = [0u8; 16];
        mc[0] = 0xFF;
        mc[1] = 0x02;
        assert!(is_name_or_multicast(&mc));
    }
}
