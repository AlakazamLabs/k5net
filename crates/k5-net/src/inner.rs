//! An inner packet and the path it is to cross (`spec/k5p-paths-v1.md` §8).
//!
//! - **The inner size** a path of size `s` carries is `s − 32` (16 bytes of K5P header, 16
//!   of tag), and never below 1280: on a path whose confirmed size is below 1312 (the
//!   floor), packets up to 1312 bytes are sent anyway, with "don't fragment" clear, and
//!   left to the network to fragment ([`inner_max`], [`df_for_path`]).
//! - **An inner packet that doesn't fit** ([`plan`]):
//!   - IPv6, or IPv4 with "don't fragment" set: dropped, and an ICMP "packet too big"
//!     (IPv6) or "fragmentation needed" (IPv4) is sent back to its source with the size
//!     that fits ([`icmp_too_big`]), at most 10 a second per peer ([`RateLimit`]);
//!   - IPv4 without "don't fragment": fragmented as IPv4 fragments it ([`fragment_v4`]).
//!
//! No ICMP is sent about an ICMP error, a fragment other than the first, or a packet from
//! an unspecified or multicast source (RFC 1812 §4.3.2.7, RFC 4443 §2.4).

use k5net_io::Df;
use k5net_io::csum;

/// K5P's bytes around an inner packet: a 16-byte header and a 16-byte tag.
pub const OVERHEAD: usize = 32;
/// The floor: the transport packet every path is made to carry, fragmented if need be.
/// It is 1280 (IPv6's minimum) plus [`OVERHEAD`].
pub const FLOOR: usize = 1312;
/// The most "too big" messages sent a second, per peer.
pub const ICMP_PER_SECOND: u32 = 10;
/// The longest ICMP message built: IPv4's minimum reassembly size (576) and IPv6's
/// minimum MTU (1280) bound the two kinds.
pub const ICMP_MAX: usize = 1280;

/// A path confirmed below this can't be relied on for a whole INIT or RESP: K5P's
/// `small_path` mark is set for it, and the handshake goes as fragments
/// (`spec/k5p-paths-v1.md` §8, `spec/k5p-v1.md` §4.8).
pub const WHOLE_HANDSHAKE: usize = 1408;

/// Whether K5P's `small_path` mark is set for a path of confirmed size `path_size`.
pub fn small_path(path_size: usize) -> bool {
    path_size < WHOLE_HANDSHAKE
}

/// The largest inner packet a path of confirmed size `path_size` carries.
pub fn inner_max(path_size: usize) -> usize {
    path_size.max(FLOOR) - OVERHEAD
}

/// Whether data packets on a path of confirmed size `path_size` are sent with "don't
/// fragment". Below the floor they are not, all of them: each is at most [`FLOOR`] bytes,
/// and one need for the whole path costs no socket switch from packet to packet. At or
/// above the floor every packet fits the confirmed size and goes with DF set, which the
/// spec requires above 1312 bytes.
pub fn df_for_path(path_size: usize) -> Df {
    if path_size < FLOOR {
        Df::Clear
    } else {
        Df::Set
    }
}

/// What to do with an inner packet longer than the path carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TooBig {
    /// Drop it and send this ICMP message back.
    Icmp,
    /// Drop it and send nothing: no ICMP is owed (an ICMP error, a later fragment, an
    /// unspecified or multicast source), or it is not an IP packet.
    Drop,
    /// IPv4 without "don't fragment": fragment it.
    Fragment,
}

/// What to do with `pkt`, an inner packet longer than the path carries.
pub fn plan(pkt: &[u8]) -> TooBig {
    match pkt.first().map(|b| b >> 4) {
        Some(4) if pkt.len() >= 20 => {
            let hl = usize::from(pkt[0] & 15) * 4;
            if hl < 20 || pkt.len() < hl {
                return TooBig::Drop;
            }
            let frag = u16::from_be_bytes([pkt[6], pkt[7]]);
            if frag & 0x4000 == 0 {
                return TooBig::Fragment;
            }
            if !v4_icmp_owed(pkt, hl) {
                return TooBig::Drop;
            }
            TooBig::Icmp
        }
        Some(6) if pkt.len() >= 40 => {
            if !v6_icmp_owed(pkt) {
                return TooBig::Drop;
            }
            TooBig::Icmp
        }
        _ => TooBig::Drop,
    }
}

fn v4_icmp_owed(pkt: &[u8], hl: usize) -> bool {
    let src = &pkt[12..16];
    let dst = &pkt[16..20];
    let offset = u16::from_be_bytes([pkt[6], pkt[7]]) & 0x1fff;
    if offset != 0 || src == [0; 4] || src[0] >= 224 || dst[0] >= 224 || dst == [255; 4] {
        return false;
    }
    // Not about an ICMP error: destination unreachable (3), source quench (4), redirect
    // (5), time exceeded (11), parameter problem (12).
    if pkt[9] == 1 {
        let Some(&ty) = pkt.get(hl) else {
            return false;
        };
        if matches!(ty, 3 | 4 | 5 | 11 | 12) {
            return false;
        }
    }
    true
}

fn v6_icmp_owed(pkt: &[u8]) -> bool {
    let src = &pkt[8..24];
    if src == [0; 16] || src[0] == 0xff {
        return false;
    }
    // An ICMPv6 error (type below 128) right after the fixed header gets none. Behind
    // extension headers a type is not looked for; such a packet gets one.
    !(pkt[6] == 58 && pkt.get(40).is_some_and(|ty| *ty < 128))
}

/// Writes into `out` the ICMP message that tells `pkt`'s source the largest packet that
/// fits is `mtu` bytes, and returns its length, or `None` if [`plan`] owes none or `out`
/// is shorter than [`ICMP_MAX`]. It comes from `pkt`'s destination address, and quotes as
/// much of `pkt` as the minimum sizes allow.
pub fn icmp_too_big(pkt: &[u8], mtu: usize, out: &mut [u8]) -> Option<usize> {
    if plan(pkt) != TooBig::Icmp || out.len() < ICMP_MAX {
        return None;
    }
    let mtu = u16::try_from(mtu).ok()?;
    // IPv4: "fragmentation needed" (3, 4), the size in the last two bytes of the header;
    // IPv6: "packet too big" (2, 0), the size in all four.
    Some(icmp_error(pkt, (3, 4), (2, 0), u32::from(mtu), out))
}

/// Writes into `out` the ICMP "administratively prohibited" message about `pkt`, a packet
/// the access rules refused (`spec/k5net-policy-v1.md` §3.2: IPv4 type 3 code 13, IPv6
/// type 1 code 1), and returns its length; `None` if none is owed (`pkt` is an ICMP
/// error, a fragment other than the first, from an unspecified or multicast source, or
/// not an IP packet), or `out` is shorter than [`ICMP_MAX`]. It comes from `pkt`'s
/// destination address and goes to its source, quoting as much of `pkt` as the minimum
/// sizes allow.
pub fn icmp_prohibited(pkt: &[u8], out: &mut [u8]) -> Option<usize> {
    if out.len() < ICMP_MAX {
        return None;
    }
    let owed = match pkt.first().map(|b| b >> 4) {
        Some(4) if pkt.len() >= 20 => {
            let hl = usize::from(pkt[0] & 15) * 4;
            hl >= 20 && pkt.len() >= hl && v4_icmp_owed(pkt, hl)
        }
        Some(6) if pkt.len() >= 40 => v6_icmp_owed(pkt),
        _ => false,
    };
    owed.then(|| icmp_error(pkt, (3, 13), (1, 1), 0, out))
}

/// The ICMP error about `pkt` (a whole IPv4 or IPv6 header present, `out` at least
/// [`ICMP_MAX`]): type and code `v4` or `v6` by its version, `field` in the four bytes
/// after the checksum (IPv4 keeps only the low 16 bits, at the end), from `pkt`'s
/// destination to its source.
fn icmp_error(pkt: &[u8], v4: (u8, u8), v6: (u8, u8), field: u32, out: &mut [u8]) -> usize {
    if pkt[0] >> 4 == 4 {
        // IPv4 header (20), ICMP header (8), then the quote, in 576 bytes at most.
        let quote = pkt.len().min(576 - 28);
        let total = 28 + quote;
        let o = &mut out[..total];
        o.fill(0);
        o[0] = 0x45;
        o[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        o[8] = 64;
        o[9] = 1;
        o[12..16].copy_from_slice(&pkt[16..20]);
        o[16..20].copy_from_slice(&pkt[12..16]);
        let ip = csum::finish(csum::add(0, &o[..20]));
        o[10..12].copy_from_slice(&ip.to_be_bytes());
        o[20] = v4.0;
        o[21] = v4.1;
        o[26..28].copy_from_slice(&(field as u16).to_be_bytes());
        o[28..].copy_from_slice(&pkt[..quote]);
        let c = csum::finish(csum::add(0, &o[20..]));
        o[22..24].copy_from_slice(&c.to_be_bytes());
        total
    } else {
        // IPv6 header (40), ICMPv6 header (8), then the quote, in 1280 bytes at most.
        let quote = pkt.len().min(1280 - 48);
        let total = 48 + quote;
        let len = 8 + quote;
        let o = &mut out[..total];
        o.fill(0);
        o[0] = 0x60;
        o[4..6].copy_from_slice(&(len as u16).to_be_bytes());
        o[6] = 58;
        o[7] = 64;
        o[8..24].copy_from_slice(&pkt[24..40]);
        o[24..40].copy_from_slice(&pkt[8..24]);
        o[40] = v6.0;
        o[41] = v6.1;
        o[44..48].copy_from_slice(&field.to_be_bytes());
        o[48..].copy_from_slice(&pkt[..quote]);
        let sum = csum::pseudo(&o[8..24], &o[24..40], 58, len);
        let c = csum::finish(csum::add(sum, &o[40..]));
        o[42..44].copy_from_slice(&c.to_be_bytes());
        total
    }
}

/// Cuts `pkt`, an IPv4 packet, into fragments of at most `max` bytes, as IPv4 does
/// (RFC 791): the header on each, the data in multiples of 8 bytes, "more fragments" on
/// all but the last (and on the last too if `pkt` was itself a fragment with it set),
/// the offsets counted from `pkt`'s own. Options that are not to be copied (the copy bit
/// clear) are replaced by no-operation options after the first fragment, which keeps
/// the header's length. Each fragment is written into `buf` (at least `max` bytes) and
/// handed to `emit`. Returns how many there were, or `None` if `pkt` is not an IPv4
/// packet that may be fragmented to `max` (DF set, `max` too small for its header and 8
/// bytes, or a length that doesn't match the header's).
pub fn fragment_v4(
    pkt: &[u8],
    max: usize,
    buf: &mut [u8],
    mut emit: impl FnMut(&[u8]),
) -> Option<usize> {
    if pkt.len() < 20 || pkt[0] >> 4 != 4 {
        return None;
    }
    let hl = usize::from(pkt[0] & 15) * 4;
    let total = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
    let flags = u16::from_be_bytes([pkt[6], pkt[7]]);
    if hl < 20 || total != pkt.len() || total < hl || flags & 0x4000 != 0 || buf.len() < max {
        return None;
    }
    let step = max.checked_sub(hl)? & !7;
    if step == 0 {
        return None;
    }
    let more = flags & 0x2000 != 0;
    let base = usize::from(flags & 0x1fff);
    let data = &pkt[hl..];
    let mut n = 0;
    let mut at = 0;
    while at < data.len() || (n == 0 && data.is_empty()) {
        let len = step.min(data.len() - at);
        let last = at + len == data.len();
        let o = &mut buf[..hl + len];
        o[..hl].copy_from_slice(&pkt[..hl]);
        if n > 0 {
            strip_uncopied_options(&mut o[20..hl]);
        }
        o[hl..].copy_from_slice(&data[at..at + len]);
        o[2..4].copy_from_slice(&((hl + len) as u16).to_be_bytes());
        let off = base + at / 8;
        let mf = if !last || more { 0x2000 } else { 0 };
        o[6..8].copy_from_slice(&((off as u16 & 0x1fff) | mf).to_be_bytes());
        o[10..12].fill(0);
        let c = csum::finish(csum::add(0, &o[..hl]));
        o[10..12].copy_from_slice(&c.to_be_bytes());
        emit(o);
        n += 1;
        at += len;
        if data.is_empty() {
            break;
        }
    }
    Some(n)
}

/// Replaces each IPv4 option whose copy bit is clear by no-operation bytes (RFC 791:
/// such options appear in the first fragment only).
fn strip_uncopied_options(opts: &mut [u8]) {
    let mut i = 0;
    while i < opts.len() {
        match opts[i] {
            0 => break,
            1 => i += 1,
            ty => {
                let len = opts.get(i + 1).map_or(0, |l| usize::from(*l));
                let end = if len < 2 {
                    opts.len()
                } else {
                    (i + len).min(opts.len())
                };
                if ty & 0x80 == 0 {
                    opts[i..end].fill(1);
                }
                i = end;
            }
        }
    }
}

/// A token bucket of [`ICMP_PER_SECOND`] tokens, refilled at that rate.
#[derive(Clone, Copy, Debug)]
pub struct RateLimit {
    /// Thousandths of a token.
    milli: u64,
    at_ms: u64,
}

impl RateLimit {
    /// A full bucket.
    pub fn new(now_ms: u64) -> RateLimit {
        RateLimit {
            milli: u64::from(ICMP_PER_SECOND) * 1000,
            at_ms: now_ms,
        }
    }

    /// Takes a token if there is one.
    pub fn take(&mut self, now_ms: u64) -> bool {
        let full = u64::from(ICMP_PER_SECOND) * 1000;
        let gained = now_ms.saturating_sub(self.at_ms) * u64::from(ICMP_PER_SECOND);
        self.milli = (self.milli + gained).min(full);
        self.at_ms = self.at_ms.max(now_ms);
        if self.milli >= 1000 {
            self.milli -= 1000;
            true
        } else {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(df: bool, proto: u8, payload: &[u8]) -> Vec<u8> {
        let mut p = vec![0u8; 20];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
        p[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
        if df {
            p[6] = 0x40;
        }
        p[8] = 64;
        p[9] = proto;
        p[12..16].copy_from_slice(&[198, 18, 0, 1]);
        p[16..20].copy_from_slice(&[198, 18, 1, 1]);
        let c = csum::finish(csum::add(0, &p));
        p[10..12].copy_from_slice(&c.to_be_bytes());
        p.extend_from_slice(payload);
        p
    }

    fn v6(nh: u8, payload: &[u8]) -> Vec<u8> {
        let mut p = vec![0u8; 40];
        p[0] = 0x60;
        p[4..6].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        p[6] = nh;
        p[7] = 64;
        p[8..24].copy_from_slice(&[0x20, 0x01, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        p[24..40].copy_from_slice(&[0x20, 0x01, 0, 2, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        p.extend_from_slice(payload);
        p
    }

    fn sum_ok(data: &[u8], start: u64) -> bool {
        csum::fold(csum::add(start, data)) == 0xffff
    }

    #[test]
    fn sizes_and_the_floor() {
        assert_eq!(inner_max(1232), 1280);
        assert_eq!(inner_max(1312), 1280);
        assert_eq!(inner_max(1440), 1408);
        assert_eq!(inner_max(8944), 8912);
        assert_eq!(df_for_path(1232), Df::Clear);
        assert_eq!(df_for_path(1311), Df::Clear);
        assert_eq!(df_for_path(1312), Df::Set);
        assert_eq!(df_for_path(1472), Df::Set);
    }

    #[test]
    fn icmpv4_fragmentation_needed() {
        let pkt = v4(true, 17, &[9; 1500]);
        assert_eq!(plan(&pkt), TooBig::Icmp);
        let mut out = [0u8; ICMP_MAX];
        let n = icmp_too_big(&pkt, 1280, &mut out).unwrap();
        let m = &out[..n];
        assert_eq!(n, 576);
        assert!(sum_ok(&m[..20], 0), "IP header checksum");
        assert!(sum_ok(&m[20..], 0), "ICMP checksum");
        assert_eq!((m[9], m[20], m[21]), (1, 3, 4));
        assert_eq!(u16::from_be_bytes([m[26], m[27]]), 1280);
        assert_eq!(&m[12..16], &pkt[16..20], "from the packet's destination");
        assert_eq!(&m[16..20], &pkt[12..16], "to its source");
        assert_eq!(&m[28..], &pkt[..548], "the quote");
    }

    #[test]
    fn icmpv6_packet_too_big() {
        let pkt = v6(17, &[9; 1400]);
        assert_eq!(plan(&pkt), TooBig::Icmp);
        let mut out = [0u8; ICMP_MAX];
        let n = icmp_too_big(&pkt, 1280, &mut out).unwrap();
        let m = &out[..n];
        assert_eq!(n, 1280);
        assert_eq!((m[6], m[40], m[41]), (58, 2, 0));
        assert_eq!(u32::from_be_bytes(m[44..48].try_into().unwrap()), 1280);
        let ps = csum::pseudo(&m[8..24], &m[24..40], 58, n - 40);
        assert!(sum_ok(&m[40..], ps), "ICMPv6 checksum");
        assert_eq!(&m[8..24], &pkt[24..40]);
        assert_eq!(&m[48..], &pkt[..1232]);
    }

    /// Policy §3.2: "administratively prohibited", IPv4 3/13 and IPv6 1/1, from the
    /// refused packet's destination to its source, with valid checksums; none about an
    /// ICMP error, a later fragment, a multicast or unspecified source, or what is not IP.
    #[test]
    fn icmp_administratively_prohibited() {
        let mut out = [0u8; ICMP_MAX];
        let pkt = v4(false, 6, &[7; 40]);
        let n = icmp_prohibited(&pkt, &mut out).unwrap();
        let m = &out[..n];
        assert_eq!(n, 28 + pkt.len());
        assert!(sum_ok(&m[..20], 0), "IP header checksum");
        assert!(sum_ok(&m[20..], 0), "ICMP checksum");
        assert_eq!((m[9], m[20], m[21]), (1, 3, 13));
        assert_eq!(&m[24..28], &[0; 4]);
        assert_eq!(&m[12..16], &pkt[16..20], "from the packet's destination");
        assert_eq!(&m[16..20], &pkt[12..16], "to its source");
        assert_eq!(&m[28..], &pkt[..]);
        let pkt = v6(17, &[9; 1400]);
        let n = icmp_prohibited(&pkt, &mut out).unwrap();
        let m = &out[..n];
        assert_eq!(n, 1280);
        assert_eq!((m[6], m[40], m[41]), (58, 1, 1));
        assert_eq!(&m[44..48], &[0; 4]);
        let ps = csum::pseudo(&m[8..24], &m[24..40], 58, n - 40);
        assert!(sum_ok(&m[40..], ps), "ICMPv6 checksum");
        assert_eq!(&m[8..24], &pkt[24..40]);
        assert_eq!(&m[24..40], &pkt[8..24]);
        // None owed.
        assert!(icmp_prohibited(&v4(true, 1, &[3, 1, 0, 0, 0, 0, 0, 0]), &mut out).is_none());
        assert!(icmp_prohibited(&v6(58, &[1, 0, 0, 0, 0, 0, 0, 0]), &mut out).is_none());
        let mut later = v4(false, 17, &[0; 100]);
        later[7] = 10;
        assert!(icmp_prohibited(&later, &mut out).is_none());
        let mut mc = v6(17, &[0; 100]);
        mc[8] = 0xff;
        assert!(icmp_prohibited(&mc, &mut out).is_none());
        assert!(icmp_prohibited(&[0x45; 10], &mut out).is_none());
        assert!(icmp_prohibited(&[], &mut out).is_none());
        assert!(icmp_prohibited(&v4(true, 17, &[0; 10]), &mut [0u8; 100]).is_none());
    }

    #[test]
    fn no_icmp_where_none_is_owed() {
        let mut out = [0u8; ICMP_MAX];
        // About an ICMP error, both families.
        let err4 = v4(true, 1, &[3, 4, 0, 0, 0, 0, 0, 0]);
        assert_eq!(plan(&err4), TooBig::Drop);
        assert!(icmp_too_big(&err4, 1280, &mut out).is_none());
        let echo4 = v4(true, 1, &[8, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(plan(&echo4), TooBig::Icmp);
        assert_eq!(plan(&v6(58, &[1, 0, 0, 0])), TooBig::Drop);
        assert_eq!(plan(&v6(58, &[128, 0, 0, 0])), TooBig::Icmp);
        // A later fragment with DF can't exist; one without DF is fragmented again.
        let mut later = v4(false, 17, &[0; 100]);
        later[7] = 10;
        assert_eq!(plan(&later), TooBig::Fragment);
        // An unspecified or multicast source.
        let mut zero = v4(true, 17, &[0; 100]);
        zero[12..16].fill(0);
        assert_eq!(plan(&zero), TooBig::Drop);
        let mut mc = v6(17, &[0; 100]);
        mc[8] = 0xff;
        assert_eq!(plan(&mc), TooBig::Drop);
        // Not IP, or cut short.
        assert_eq!(plan(&[0x45; 10]), TooBig::Drop);
        assert_eq!(plan(&[0x20; 60]), TooBig::Drop);
        assert_eq!(plan(&[]), TooBig::Drop);
        assert!(icmp_too_big(&v4(true, 17, &[0; 10]), 1280, &mut [0u8; 100]).is_none());
    }

    #[test]
    fn ipv4_fragments_rebuild_the_packet() {
        let payload: Vec<u8> = (0..3000u32).map(|i| (i * 31) as u8).collect();
        let pkt = v4(false, 17, &payload);
        assert_eq!(plan(&pkt), TooBig::Fragment);
        let mut buf = [0u8; 1280];
        let mut frags = Vec::new();
        let n = fragment_v4(&pkt, 1280, &mut buf, |f| frags.push(f.to_vec())).unwrap();
        assert_eq!(n, 3);
        let mut rebuilt = vec![0u8; payload.len()];
        for (k, f) in frags.iter().enumerate() {
            assert!(f.len() <= 1280);
            assert!(sum_ok(&f[..20], 0), "fragment {k}'s header checksum");
            assert_eq!(usize::from(u16::from_be_bytes([f[2], f[3]])), f.len());
            assert_eq!(&f[4..6], &pkt[4..6], "the same id");
            let w = u16::from_be_bytes([f[6], f[7]]);
            assert_eq!(w & 0x2000 != 0, k < 2, "more fragments");
            let off = usize::from(w & 0x1fff) * 8;
            if k < 2 {
                assert_eq!((f.len() - 20) % 8, 0);
            }
            rebuilt[off..off + f.len() - 20].copy_from_slice(&f[20..]);
        }
        assert_eq!(rebuilt, payload);
        // DF set, or a size with no room for 8 bytes after the header: refused.
        assert!(fragment_v4(&v4(true, 17, &payload), 1280, &mut buf, |_| ()).is_none());
        assert!(fragment_v4(&pkt, 27, &mut buf, |_| ()).is_none());
        // A length that doesn't match the header.
        assert!(fragment_v4(&pkt[..2000], 1280, &mut buf, |_| ()).is_none());
    }

    #[test]
    fn a_fragment_is_fragmented_from_its_own_offset_and_keeps_more_fragments() {
        let mut pkt = v4(false, 17, &[5; 2000]);
        pkt[6] = 0x20; // more fragments
        pkt[7] = 100; // offset 800 bytes
        let mut buf = [0u8; 1000];
        let mut words = Vec::new();
        fragment_v4(&pkt, 1000, &mut buf, |f| {
            words.push(u16::from_be_bytes([f[6], f[7]]))
        })
        .unwrap();
        assert_eq!(words.len(), 3);
        assert!(words.iter().all(|w| w & 0x2000 != 0), "MF kept on the last");
        assert_eq!(words[0] & 0x1fff, 100);
        assert_eq!(words[1] & 0x1fff, 100 + 976 / 8);
    }

    #[test]
    fn options_not_copied_are_replaced_after_the_first_fragment() {
        // A 24-byte header: record route (7, not copied) of 3 bytes and an end.
        let mut pkt = v4(false, 17, &[]);
        pkt[0] = 0x46;
        pkt.splice(20..20, [7u8, 3, 4, 0]);
        pkt.extend_from_slice(&[1; 100]);
        let len = pkt.len() as u16;
        pkt[2..4].copy_from_slice(&len.to_be_bytes());
        let mut buf = [0u8; 64];
        let mut opts = Vec::new();
        fragment_v4(&pkt, 64, &mut buf, |f| opts.push(f[20..24].to_vec())).unwrap();
        assert_eq!(opts[0], [7, 3, 4, 0]);
        assert!(opts[1..].iter().all(|o| *o == [1, 1, 1, 0]));
    }

    #[test]
    fn ten_a_second() {
        let mut r = RateLimit::new(1000);
        assert_eq!((0..20).filter(|_| r.take(1000)).count(), 10);
        assert!(!r.take(1050));
        assert!(r.take(1100), "one more after 100 ms");
        assert_eq!(
            (0..20).filter(|_| r.take(5000)).count(),
            10,
            "never above 10"
        );
    }
}
