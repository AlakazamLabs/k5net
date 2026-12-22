//! ECN passed through the tunnel: RFC 6040's normal mode, as pure functions
//! over IP headers.
//!
//! **Sending** ([`outer_tos`]): the outer header's ECN field is the inner packet's, copied
//! (RFC 6040 §4.1, normal mode, CE included). The outer DSCP is 0: the inner DSCP is not
//! copied out.
//!
//! **Receiving** ([`decapsulate`]): the inner packet's ECN field becomes the cell of RFC
//! 6040 Figure 4 at its row (the arriving inner field) and column (the arriving outer
//! field), or the packet is dropped where the figure says so:
//!
//! | inner \ outer | Not-ECT | ECT(0) | ECT(1) | CE |
//! |---|---|---|---|---|
//! | **Not-ECT** | Not-ECT | Not-ECT (!!!) | Not-ECT (!!!) | drop (!!!) |
//! | **ECT(0)** | ECT(0) | ECT(0) | ECT(1) | CE |
//! | **ECT(1)** | ECT(1) | ECT(1) (!) | ECT(1) | CE |
//! | **CE** | CE | CE | CE (!!!) | CE |
//!
//! The cells marked (!!!) and (!) are the figure's "currently unused" combinations: our
//! own sender never makes them (it copies the inner field out), so seeing one means the
//! path or someone on it changed the outer field. Each of the sixteen cases is counted
//! ([`EcnCounts`]). An IPv4 header's checksum is updated when its ECN field changes (RFC
//! 1624, equation 3); IPv6 has none.

/// An ECN field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ecn {
    /// `00`: the transport is not ECN-capable.
    NotEct = 0,
    /// `01`.
    Ect1 = 1,
    /// `10`.
    Ect0 = 2,
    /// `11`: congestion experienced.
    Ce = 3,
}

impl Ecn {
    /// The field of the bottom two bits of `tos`.
    pub const fn of(tos: u8) -> Ecn {
        match tos & 3 {
            0 => Ecn::NotEct,
            1 => Ecn::Ect1,
            2 => Ecn::Ect0,
            _ => Ecn::Ce,
        }
    }

    /// Its two bits.
    pub const fn bits(self) -> u8 {
        self as u8
    }

    /// All four, in the order of their bits.
    pub const ALL: [Ecn; 4] = [Ecn::NotEct, Ecn::Ect1, Ecn::Ect0, Ecn::Ce];
}

/// The ECN field of an IPv4 or IPv6 header, or `None` if `pkt` doesn't start with one.
pub fn ip_ecn(pkt: &[u8]) -> Option<Ecn> {
    match version(pkt)? {
        4 => Some(Ecn::of(pkt[1])),
        _ => Some(Ecn::of(pkt[1] >> 4)),
    }
}

/// 4 or 6 if `pkt` holds a whole fixed header of that version.
fn version(pkt: &[u8]) -> Option<u8> {
    let v = pkt.first()? >> 4;
    let ok = match v {
        4 => {
            let ihl = usize::from(pkt[0] & 0x0f) * 4;
            ihl >= 20 && pkt.len() >= ihl
        }
        6 => pkt.len() >= 40,
        _ => false,
    };
    ok.then_some(v)
}

/// The outer header's TOS (IPv4) or traffic class (IPv6) for a packet carrying `inner`:
/// the inner ECN field, with DSCP 0 (module documentation). 0 if `inner` is not an IP
/// packet.
pub fn outer_tos(inner: &[u8]) -> u8 {
    ip_ecn(inner).map_or(0, Ecn::bits)
}

/// RFC 6040 Figure 4: the inner field after decapsulation, or `None` to drop.
pub const fn decap_ecn(inner: Ecn, outer: Ecn) -> Option<Ecn> {
    match (inner, outer) {
        (Ecn::NotEct, Ecn::Ce) => None,
        (Ecn::NotEct, _) => Some(Ecn::NotEct),
        (Ecn::Ect0, Ecn::Ect1) => Some(Ecn::Ect1),
        (i, Ecn::NotEct | Ecn::Ect0) => Some(i),
        (Ecn::Ect1, Ecn::Ect1) => Some(Ecn::Ect1),
        (_, Ecn::Ce) | (Ecn::Ce, _) => Some(Ecn::Ce),
    }
}

/// True for the figure's "currently unused" cells, (!!!) and (!).
pub const fn unusual(inner: Ecn, outer: Ecn) -> bool {
    matches!(
        (inner, outer),
        (Ecn::NotEct, Ecn::Ect0 | Ecn::Ect1 | Ecn::Ce)
            | (Ecn::Ect1, Ecn::Ect0)
            | (Ecn::Ce, Ecn::Ect1)
    )
}

/// Counts of what decapsulation saw.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EcnCounts {
    /// Packets by (arriving inner field, arriving outer field), indexed by their bits.
    pub cells: [[u64; 4]; 4],
    /// Packets that were not IP (left as they were).
    pub not_ip: u64,
}

impl EcnCounts {
    /// The packets seen with this inner and outer field.
    pub fn get(&self, inner: Ecn, outer: Ecn) -> u64 {
        self.cells[usize::from(inner.bits())][usize::from(outer.bits())]
    }

    /// Packets dropped: Not-ECT inside, CE outside.
    pub fn dropped(&self) -> u64 {
        self.get(Ecn::NotEct, Ecn::Ce)
    }

    /// Packets in the unusual cells, the drops included.
    pub fn unusual(&self) -> u64 {
        let mut n = 0;
        for i in Ecn::ALL {
            for o in Ecn::ALL {
                if unusual(i, o) {
                    n += self.get(i, o);
                }
            }
        }
        n
    }
}

/// What to do with a packet after decapsulation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decap {
    /// Write it to the TUN (its ECN field may have changed).
    Forward,
    /// Drop it (Not-ECT inside, CE outside).
    Drop,
}

/// Decapsulates `inner`, which arrived in an outer header with TOS or traffic class
/// `outer_tos` (module documentation), and counts the case. A packet that is not IP is
/// forwarded unchanged and counted as such.
pub fn decapsulate(outer_tos: u8, inner: &mut [u8], counts: &mut EcnCounts) -> Decap {
    let Some(i) = ip_ecn(inner) else {
        counts.not_ip += 1;
        return Decap::Forward;
    };
    let o = Ecn::of(outer_tos);
    counts.cells[usize::from(i.bits())][usize::from(o.bits())] += 1;
    match decap_ecn(i, o) {
        None => Decap::Drop,
        Some(e) => {
            if e != i {
                set_ecn(inner, e);
            }
            Decap::Forward
        }
    }
}

/// One's-complement sum of two 16-bit values, folded.
fn add1c(a: u16, b: u16) -> u16 {
    let s = u32::from(a) + u32::from(b);
    ((s & 0xffff) + (s >> 16)) as u16
}

/// Sets `pkt`'s ECN field to `e`, updating an IPv4 header's checksum. False (and nothing
/// changes) if `pkt` doesn't start with an IP header.
pub fn set_ecn(pkt: &mut [u8], e: Ecn) -> bool {
    match version(pkt) {
        Some(4) => {
            let old = u16::from_be_bytes([pkt[0], pkt[1]]);
            pkt[1] = (pkt[1] & 0xfc) | e.bits();
            let new = u16::from_be_bytes([pkt[0], pkt[1]]);
            let hc = u16::from_be_bytes([pkt[10], pkt[11]]);
            // RFC 1624, equation 3: HC' = ~(~HC + ~m + m').
            let sum = add1c(add1c(!hc, !old), new);
            pkt[10..12].copy_from_slice(&(!sum).to_be_bytes());
            true
        }
        Some(_) => {
            pkt[1] = (pkt[1] & 0xcf) | (e.bits() << 4);
            true
        }
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::tests::{v4, v6};

    /// The Internet checksum of `b`, from scratch: an independent function.
    fn checksum(b: &[u8]) -> u16 {
        let mut sum: u64 = 0;
        for c in b.chunks(2) {
            let w = if c.len() == 2 {
                u16::from_be_bytes([c[0], c[1]])
            } else {
                u16::from_be_bytes([c[0], 0])
            };
            sum += u64::from(w);
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn with_checksum(mut p: Vec<u8>) -> Vec<u8> {
        let ihl = usize::from(p[0] & 0x0f) * 4;
        p[10..12].fill(0);
        let c = checksum(&p[..ihl]);
        p[10..12].copy_from_slice(&c.to_be_bytes());
        p
    }

    /// Every row of RFC 6040 Figure 4, by name.
    #[test]
    fn every_cell_of_figure_4() {
        use Ecn::*;
        let want = [
            (NotEct, [Some(NotEct), Some(NotEct), Some(NotEct), None]),
            (Ect0, [Some(Ect0), Some(Ect0), Some(Ect1), Some(Ce)]),
            (Ect1, [Some(Ect1), Some(Ect1), Some(Ect1), Some(Ce)]),
            (Ce, [Some(Ce), Some(Ce), Some(Ce), Some(Ce)]),
        ];
        // Columns in the figure's order: Not-ECT, ECT(0), ECT(1), CE.
        let cols = [NotEct, Ect0, Ect1, Ce];
        let mut unusual_cells = 0;
        for (inner, row) in want {
            for (outer, out) in cols.iter().zip(row) {
                assert_eq!(decap_ecn(inner, *outer), out, "{inner:?} in {outer:?}");
                unusual_cells += usize::from(unusual(inner, *outer));
            }
        }
        assert_eq!(unusual_cells, 5, "four (!!!) and one (!)");
    }

    /// The same table through `decapsulate` on real IPv4 and IPv6 packets: the field
    /// after, the verdict, the IPv4 checksum (against an independent checksum), and
    /// every case counted once.
    #[test]
    fn decapsulation_changes_the_field_fixes_the_checksum_and_counts() {
        let mut counts = EcnCounts::default();
        for inner in Ecn::ALL {
            for outer in Ecn::ALL {
                for v in [4, 6] {
                    let mut p = if v == 4 {
                        with_checksum(v4(0xb8 | inner.bits(), 17, 0x4000, &[1, 2, 3, 4]))
                    } else {
                        v6(0xb8 | inner.bits(), 17, &[1, 2, 3, 4])
                    };
                    let before = p.clone();
                    let d = decapsulate(0xa0 | outer.bits(), &mut p, &mut counts);
                    match decap_ecn(inner, outer) {
                        None => {
                            assert_eq!(d, Decap::Drop);
                            assert_eq!(p, before);
                        }
                        Some(e) => {
                            assert_eq!(d, Decap::Forward);
                            assert_eq!(ip_ecn(&p), Some(e));
                            // Only the ECN bits (and the checksum) changed; DSCP kept.
                            assert_eq!(parse_dscp(&p), 46);
                            if v == 4 {
                                assert_eq!(checksum(&p[..20]), 0, "the checksum verifies");
                                assert_eq!(p, with_checksum(p.clone()));
                            }
                        }
                    }
                }
            }
        }
        for i in Ecn::ALL {
            for o in Ecn::ALL {
                assert_eq!(counts.get(i, o), 2, "{i:?} in {o:?}");
            }
        }
        assert_eq!(counts.dropped(), 2);
        assert_eq!(counts.unusual(), 10);
        let mut junk = [0x55u8; 30];
        assert_eq!(decapsulate(3, &mut junk, &mut counts), Decap::Forward);
        assert_eq!(counts.not_ip, 1);
    }

    fn parse_dscp(p: &[u8]) -> u8 {
        crate::packet::parse(p).dscp
    }

    /// The incremental checksum against the independent one, on many headers with
    /// options and every change of field.
    #[test]
    fn the_ipv4_checksum_after_an_ecn_change_matches_a_full_one() {
        let mut x = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for _ in 0..2000 {
            let words = 5 + (next() % 11) as usize;
            let mut p: Vec<u8> = (0..words * 4 + 8).map(|_| next() as u8).collect();
            p[0] = 0x40 | words as u8;
            let mut p = with_checksum(p);
            let e = Ecn::of(next() as u8);
            assert!(set_ecn(&mut p, e));
            assert_eq!(ip_ecn(&p), Some(e));
            assert_eq!(checksum(&p[..words * 4]), 0);
            assert_eq!(p, with_checksum(p.clone()));
        }
        assert!(!set_ecn(&mut [0x45; 19], Ecn::Ce));
        assert!(!set_ecn(&mut [0x60; 39], Ecn::Ce));
    }

    #[test]
    fn the_outer_field_copies_the_inner_ecn_and_no_dscp() {
        for e in Ecn::ALL {
            assert_eq!(outer_tos(&v4(0xb8 | e.bits(), 6, 0, &[0; 20])), e.bits());
            assert_eq!(outer_tos(&v6(0xb8 | e.bits(), 6, &[0; 20])), e.bits());
        }
        assert_eq!(outer_tos(&[0x45]), 0);
    }
}
