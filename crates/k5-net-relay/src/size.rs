//! A relayed path's size (`spec/k5p-relay-v1.md` §5, `k5p-paths-v1.md` §8): the largest K5P
//! packet it carries; each leg's datagram is 10 bytes more.

use crate::envelope::HEADER;

/// The sizes the path rules probe (Paths §8).
pub const SIZES: [u16; 6] = [1232, 1408, 1440, 1472, 4000, 8944];
/// The smallest size in the list: a relayed path is never given less.
pub const FLOOR: u16 = 1232;
/// The longest datagram a hub forwards toward a leg whose confirmed size is below it
/// (§4 step 5): 1312 (Paths §8's floor) plus the envelope.
pub const FORWARD_FLOOR: u16 = 1312 + HEADER as u16;
/// The smallest `size` a peer takes in a grant (§3).
pub const MIN_GRANTED: u16 = 548;

/// The hub's figure for a set whose legs toward A and B are confirmed at `toward_a` and
/// `toward_b`: the largest listed size at most `min − 10`, and at least [`FLOOR`].
pub fn hub_figure(toward_a: u16, toward_b: u16) -> u16 {
    let room = toward_a.min(toward_b).saturating_sub(HEADER as u16);
    SIZES
        .iter()
        .copied()
        .filter(|s| *s <= room)
        .max()
        .unwrap_or(FLOOR)
}

/// The longest datagram the hub forwards toward a leg confirmed at `toward` (§4 step 5).
pub fn forward_limit(toward: u16) -> u16 {
    toward.max(FORWARD_FLOOR)
}

/// True if a datagram of `len` bytes toward a leg confirmed at `toward` goes with "don't
/// fragment" clear (IPv4) or fragmented at the source (IPv6), as Paths §8 does at its
/// floor (§4 step 6).
pub fn needs_fragmenting(len: usize, toward: u16) -> bool {
    len > usize::from(toward)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// EV7's figures.
    #[test]
    fn the_hubs_figure() {
        assert_eq!(hub_figure(1472, 1472), 1440);
        assert_eq!(hub_figure(1472, 1232), 1232, "the floor of the list");
        assert_eq!(hub_figure(8944, 1472), 1440);
        assert_eq!(hub_figure(1232, 1232), 1232, "legs just validated");
        assert_eq!(hub_figure(8944, 8944), 4000);
        assert_eq!(hub_figure(0, 0), 1232);
    }

    /// EN11: toward a leg confirmed at 1232, 1322 bytes go (with "don't fragment" clear),
    /// 1323 don't.
    #[test]
    fn the_forwarding_limit() {
        assert_eq!(forward_limit(1232), 1322);
        assert!(1322 <= forward_limit(1232) && 1323 > forward_limit(1232));
        assert!(needs_fragmenting(1322, 1232));
        assert_eq!(forward_limit(1472), 1472);
        assert!(!needs_fragmenting(1472, 1472));
    }
}
