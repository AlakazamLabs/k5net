//! The bytes of this file's messages: the probe's plaintext (§2) and the bodies of the
//! control frames `CAND`, `CAND_ACK` and `REPORT` (§7). K5P seals them; the control
//! frame's container (K5P §8.1) is K5P's.
//!
//! Every parser refuses malformed input with an error and never panics; every builder's
//! output parses back to the value it was built from.

use crate::addr::{ADDR_LEN, Addr};

/// `CAND` (§7.1).
pub const CTYPE_CAND: u8 = 0x30;
/// `CAND_ACK` (§7.1).
pub const CTYPE_CAND_ACK: u8 = 0x31;
/// `REPORT` (§7.3).
pub const CTYPE_REPORT: u8 = 0x33;
/// The first and last `ctype` of this file (`0x32` and `0x34`-`0x37` are unused).
pub const CTYPES: core::ops::RangeInclusive<u8> = 0x30..=0x37;

/// A request's kind byte.
pub const KIND_REQUEST: u8 = 1;
/// A response's kind byte.
pub const KIND_RESPONSE: u8 = 2;
/// The smallest request plaintext, and every response's.
pub const PROBE_MIN: usize = 48;
/// K5P's bytes around a plaintext: a 16-byte header and a 16-byte tag.
pub const SEAL_OVERHEAD: usize = 32;
/// The smallest probe on the wire: 16 header, 48 plaintext, 16 tag.
pub const PROBE_WIRE_MIN: usize = PROBE_MIN + SEAL_OVERHEAD;
/// The most records in a `CAND` (§7.1).
pub const CAND_MAX: usize = 32;
/// The most records in a `CAND` on a limited session (§7.1).
pub const CAND_MAX_LIMITED: usize = 4;
/// The most records in a `REPORT` (§7.3).
pub const REPORT_MAX: usize = 16;
/// A candidate record on the wire.
pub const RECORD_LEN: usize = 20;
/// A report record on the wire.
pub const REPORT_RECORD_LEN: usize = 24;
/// The most lane records in a `REPORT` (§7.3, draft 10).
pub const REPORT_LANES_MAX: usize = 8;
/// A lane record on the wire.
pub const REPORT_LANE_LEN: usize = 20;

/// Why some bytes were refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Malformed {
    /// Too short, too long, or a length that its count doesn't give.
    Length,
    /// A kind byte this file doesn't define.
    Kind,
    /// A reserved byte that is not zero.
    Reserved,
    /// A count outside its range.
    Count,
}

/// A probe's plaintext (§2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Probe {
    /// A request, padded with zeros to `len` bytes of plaintext.
    Request {
        /// Random, new for every request.
        token: [u8; 8],
        /// The sender's name for this path (§7.2), zeros if it has none.
        tag: [u8; 4],
        /// The whole plaintext's length: at least 48, a multiple of 16.
        len: usize,
    },
    /// A response.
    Response {
        /// The request's token.
        token: [u8; 8],
        /// The request's tag.
        tag: [u8; 4],
        /// Where the request came from, as the responder saw it (zeros on a relayed path).
        observed: Addr,
        /// The length of the K5P packet the request arrived in.
        req_len: u16,
    },
}

impl Probe {
    /// The plaintext's length.
    pub fn len(&self) -> usize {
        match self {
            Probe::Request { len, .. } => *len,
            Probe::Response { .. } => PROBE_MIN,
        }
    }

    /// Never true: a probe has at least 48 bytes. (For the `len` convention.)
    pub fn is_empty(&self) -> bool {
        false
    }

    /// The K5P packet this plaintext makes: 32 bytes more.
    pub fn wire_len(&self) -> usize {
        self.len() + SEAL_OVERHEAD
    }

    /// Writes the plaintext into `out`, which must hold [`len`](Self::len) bytes, and
    /// returns that length. Returns `None` (and writes nothing) if `out` is too short or a
    /// request's `len` is not a valid size.
    pub fn encode(&self, out: &mut [u8]) -> Option<usize> {
        let n = self.len();
        if out.len() < n || n < PROBE_MIN || !n.is_multiple_of(16) {
            return None;
        }
        let o = &mut out[..n];
        o.fill(0);
        match self {
            Probe::Request { token, tag, .. } => {
                o[0] = KIND_REQUEST;
                o[4..12].copy_from_slice(token);
                o[12..16].copy_from_slice(tag);
            }
            Probe::Response {
                token,
                tag,
                observed,
                req_len,
            } => {
                o[0] = KIND_RESPONSE;
                o[4..12].copy_from_slice(token);
                o[12..16].copy_from_slice(tag);
                o[16..34].copy_from_slice(&observed.to_bytes());
                o[34..36].copy_from_slice(&req_len.to_le_bytes());
            }
        }
        Some(n)
    }

    /// The plaintext as a new vector (tests and fuzzing; the data loop uses
    /// [`encode`](Self::encode) into its own buffer).
    pub fn to_vec(&self) -> Vec<u8> {
        let mut v = vec![0u8; self.len().max(PROBE_MIN)];
        let n = self.encode(&mut v).unwrap_or(0);
        v.truncate(n);
        v
    }

    /// Reads a plaintext. Refused: shorter than 48 bytes, not a multiple of 16 (K5P pads
    /// every plaintext so), another `kind`, a non-zero reserved byte, a response that is
    /// not exactly 48 bytes. A request's padding is not read.
    pub fn parse(p: &[u8]) -> Result<Probe, Malformed> {
        if p.len() < PROBE_MIN || !p.len().is_multiple_of(16) {
            return Err(Malformed::Length);
        }
        if p[1..4] != [0, 0, 0] {
            return Err(Malformed::Reserved);
        }
        let mut token = [0u8; 8];
        token.copy_from_slice(&p[4..12]);
        let mut tag = [0u8; 4];
        tag.copy_from_slice(&p[12..16]);
        match p[0] {
            KIND_REQUEST => Ok(Probe::Request {
                token,
                tag,
                len: p.len(),
            }),
            KIND_RESPONSE => {
                if p.len() != PROBE_MIN {
                    return Err(Malformed::Length);
                }
                if p[36..48].iter().any(|b| *b != 0) {
                    return Err(Malformed::Reserved);
                }
                let mut a = [0u8; ADDR_LEN];
                a.copy_from_slice(&p[16..34]);
                Ok(Probe::Response {
                    token,
                    tag,
                    observed: Addr::from_bytes(&a),
                    req_len: u16::from_le_bytes([p[34], p[35]]),
                })
            }
            _ => Err(Malformed::Kind),
        }
    }
}

/// A candidate's kind (§7.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CandKind {
    /// An interface address.
    Host,
    /// An address seen from outside.
    Reflexive,
}

impl CandKind {
    /// The wire byte.
    pub fn byte(self) -> u8 {
        match self {
            CandKind::Host => 1,
            CandKind::Reflexive => 2,
        }
    }

    /// The kind a wire byte names, if any.
    pub fn from_byte(b: u8) -> Option<CandKind> {
        match b {
            1 => Some(CandKind::Host),
            2 => Some(CandKind::Reflexive),
            _ => None,
        }
    }
}

/// One record of a `CAND`, as on the wire: its kind byte is kept as it came, because a
/// record of unknown kind is skipped, not refused (§7.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Record {
    /// 1 host, 2 reflexive, anything else unknown.
    pub kind: u8,
    /// The lane whose socket has this address.
    pub lane: u8,
    /// The address.
    pub addr: Addr,
}

/// A `CAND` body (§7.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cand {
    /// Starts at 1 in each session; +1 whenever the list changes.
    pub generation: u32,
    /// At most 32.
    pub records: Vec<Record>,
}

impl Cand {
    /// The body's bytes. `None` if there are more than 32 records.
    pub fn to_bytes(&self) -> Option<Vec<u8>> {
        if self.records.len() > CAND_MAX {
            return None;
        }
        let mut b = Vec::with_capacity(8 + RECORD_LEN * self.records.len());
        b.extend_from_slice(&self.generation.to_le_bytes());
        b.push(self.records.len() as u8);
        b.extend_from_slice(&[0, 0, 0]);
        for r in &self.records {
            b.push(r.kind);
            b.push(r.lane);
            b.extend_from_slice(&r.addr.to_bytes());
        }
        Some(b)
    }

    /// Reads a body. Refused: `n` above 32, non-zero reserved bytes, a length other than
    /// `8 + 20 n`.
    pub fn parse(b: &[u8]) -> Result<Cand, Malformed> {
        if b.len() < 8 {
            return Err(Malformed::Length);
        }
        let generation = u32::from_le_bytes([b[0], b[1], b[2], b[3]]);
        let n = usize::from(b[4]);
        if n > CAND_MAX {
            return Err(Malformed::Count);
        }
        if b[5..8] != [0, 0, 0] {
            return Err(Malformed::Reserved);
        }
        if b.len() != 8 + RECORD_LEN * n {
            return Err(Malformed::Length);
        }
        let mut records = Vec::with_capacity(n);
        for r in b[8..].as_chunks::<RECORD_LEN>().0 {
            let mut a = [0u8; ADDR_LEN];
            a.copy_from_slice(&r[2..]);
            records.push(Record {
                kind: r[0],
                lane: r[1],
                addr: Addr::from_bytes(&a),
            });
        }
        Ok(Cand {
            generation,
            records,
        })
    }
}

/// A `CAND_ACK` body: the `gen` acknowledged.
pub fn cand_ack(generation: u32) -> [u8; 4] {
    generation.to_le_bytes()
}

/// Reads a `CAND_ACK` body: exactly 4 bytes.
pub fn parse_cand_ack(b: &[u8]) -> Result<u32, Malformed> {
    let b: [u8; 4] = b.try_into().map_err(|_| Malformed::Length)?;
    Ok(u32::from_le_bytes(b))
}

/// One record of a `REPORT` (§7.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReportRecord {
    /// The sender's tag for the path.
    pub tag: [u8; 4],
    /// Non-probe packets that authenticated on that path since the tag was first seen.
    pub rx_packets: u64,
    /// Their bytes.
    pub rx_bytes: u64,
    /// Bytes a second over the last second.
    pub rx_rate: u32,
}

/// One lane record of a `REPORT` (§7.3, draft 10): for one lane of the session the
/// report is sealed under, the highest counter that had authenticated there a moment ago
/// (`settled`), and how many packets with a counter at or below it have been accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LaneRecord {
    /// The lane.
    pub lane: u8,
    /// The highest counter as it stood 250 to 500 ms before the report was made.
    pub settled: u64,
    /// Packets accepted on the lane with a counter at or below `settled`.
    pub count: u64,
}

/// A `REPORT` body (§7.3): 1 to 16 tag records, then 0 to 8 lane records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    /// The tag records.
    pub records: Vec<ReportRecord>,
    /// The lane records.
    pub lanes: Vec<LaneRecord>,
}

impl Report {
    /// The body's bytes: `n[1] m[1] reserved[2]`, the `n` tag records, the `m` lane
    /// records. `None` for no tag records, more than 16, or more than 8 lane records.
    pub fn to_bytes(&self) -> Option<Vec<u8>> {
        let (n, m) = (self.records.len(), self.lanes.len());
        if n == 0 || n > REPORT_MAX || m > REPORT_LANES_MAX {
            return None;
        }
        let mut b = Vec::with_capacity(4 + REPORT_RECORD_LEN * n + REPORT_LANE_LEN * m);
        b.extend_from_slice(&[n as u8, m as u8, 0, 0]);
        for r in &self.records {
            b.extend_from_slice(&r.tag);
            b.extend_from_slice(&r.rx_packets.to_le_bytes());
            b.extend_from_slice(&r.rx_bytes.to_le_bytes());
            b.extend_from_slice(&r.rx_rate.to_le_bytes());
        }
        for l in &self.lanes {
            b.extend_from_slice(&[l.lane, 0, 0, 0]);
            b.extend_from_slice(&l.settled.to_le_bytes());
            b.extend_from_slice(&l.count.to_le_bytes());
        }
        Some(b)
    }

    /// Reads a body. Refused: `n` of 0 or above 16, `m` above 8, non-zero reserved bytes
    /// (in the header or in a lane record), a length other than `4 + 24 n + 20 m`.
    pub fn parse(b: &[u8]) -> Result<Report, Malformed> {
        if b.len() < 4 {
            return Err(Malformed::Length);
        }
        let (n, m) = (usize::from(b[0]), usize::from(b[1]));
        if n == 0 || n > REPORT_MAX || m > REPORT_LANES_MAX {
            return Err(Malformed::Count);
        }
        if b[2..4] != [0, 0] {
            return Err(Malformed::Reserved);
        }
        if b.len() != 4 + REPORT_RECORD_LEN * n + REPORT_LANE_LEN * m {
            return Err(Malformed::Length);
        }
        let u64_at = |r: &[u8], i: usize| {
            let mut x = [0u8; 8];
            x.copy_from_slice(&r[i..i + 8]);
            u64::from_le_bytes(x)
        };
        let (tags, lanes) = b[4..].split_at(REPORT_RECORD_LEN * n);
        let records = tags
            .as_chunks::<REPORT_RECORD_LEN>()
            .0
            .iter()
            .map(|r| ReportRecord {
                tag: [r[0], r[1], r[2], r[3]],
                rx_packets: u64_at(r, 4),
                rx_bytes: u64_at(r, 12),
                rx_rate: u32::from_le_bytes([r[20], r[21], r[22], r[23]]),
            })
            .collect();
        let mut out = Vec::with_capacity(m);
        for l in lanes.as_chunks::<REPORT_LANE_LEN>().0 {
            if l[1..4] != [0, 0, 0] {
                return Err(Malformed::Reserved);
            }
            out.push(LaneRecord {
                lane: l[0],
                settled: u64_at(l, 4),
                count: u64_at(l, 12),
            });
        }
        Ok(Report {
            records,
            lanes: out,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_request_and_a_response_round_trip() {
        let r = Probe::Request {
            token: [0x31; 8],
            tag: [0x32; 4],
            len: 64,
        };
        let b = r.to_vec();
        assert_eq!(b.len(), 64);
        assert_eq!(Probe::parse(&b), Ok(r));
        let s = Probe::Response {
            token: [0x31; 8],
            tag: [0x32; 4],
            observed: Addr::v4([192, 0, 2, 1], 51820),
            req_len: 80,
        };
        assert_eq!(Probe::parse(&s.to_vec()), Ok(s));
    }

    #[test]
    fn a_bad_size_is_not_encoded() {
        let bad = Probe::Request {
            token: [0; 8],
            tag: [0; 4],
            len: 50,
        };
        assert_eq!(bad.encode(&mut [0u8; 64]), None);
        assert!(bad.to_vec().is_empty());
    }
}
