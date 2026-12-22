//! The relay's control frames (`spec/k5p-relay-v1.md` §3), carried in K5P control frames
//! on a normal session between a peer and a hub. Each body has one exact length and its
//! reserved bytes are zero; anything else is refused whole.

use crate::envelope::PathId;

/// `RELAY_OPEN`, peer to hub.
pub const RELAY_OPEN: u8 = 0x38;
/// `RELAY_GRANT`, hub to each of the two peers.
pub const RELAY_GRANT: u8 = 0x39;
/// `RELAY_REFUSE`, hub to the peer that asked.
pub const RELAY_REFUSE: u8 = 0x3A;
/// `RELAY_CLOSE`, either way.
pub const RELAY_CLOSE: u8 = 0x3B;
/// `RELAY_SIZE`, hub to peer.
pub const RELAY_SIZE: u8 = 0x3C;

/// The most lanes a path set has (§3).
pub const MAX_LANES: usize = 4;

/// A machine's `peer_id`.
pub type PeerId = [u8; 16];

/// A path set's number (§2): 4 random bytes per hub process, then a 4-byte counter.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SetNo(pub [u8; 8]);

impl SetNo {
    /// The 4 bytes drawn when the hub process started.
    pub fn process(&self) -> [u8; 4] {
        [self.0[0], self.0[1], self.0[2], self.0[3]]
    }

    /// The counter (little-endian, as every integer).
    pub fn counter(&self) -> u32 {
        u32::from_le_bytes([self.0[4], self.0[5], self.0[6], self.0[7]])
    }
}

/// `RELAY_REFUSE`'s codes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Code {
    /// 1: that peer isn't a member this hub admits.
    NotAdmitted = 1,
    /// 2: no rule lets the two talk.
    MayNotTalk = 2,
    /// 3: that peer has no session with this hub.
    NoSession = 3,
    /// 4: a limit is reached.
    Limit = 4,
}

impl Code {
    fn from_u8(b: u8) -> Option<Code> {
        Some(match b {
            1 => Code::NotAdmitted,
            2 => Code::MayNotTalk,
            3 => Code::NoSession,
            4 => Code::Limit,
            _ => return None,
        })
    }
}

/// One lane's two ids, as the peer receiving the grant holds them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LaneIds {
    /// What this peer writes in envelopes to the other peer.
    pub send_id: PathId,
    /// What envelopes from the other peer carry.
    pub recv_id: PathId,
}

/// A relay frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Frame {
    /// `RELAY_OPEN`.
    Open {
        /// The peer's own number for this request, never 0.
        req: u32,
        /// The other peer.
        peer: PeerId,
        /// 1..4.
        lanes: u8,
    },
    /// `RELAY_GRANT`.
    Grant {
        /// The request's number to the peer that asked; 0 to the other.
        req: u32,
        /// The other end.
        peer: PeerId,
        /// 1..4.
        lanes: u8,
        /// The hub's figure for the path's size (§5).
        size: u16,
        /// The set's number.
        set_no: SetNo,
        /// Per lane; only the first `lanes` are meaningful (the rest are zero).
        ids: [LaneIds; MAX_LANES],
    },
    /// `RELAY_REFUSE`.
    Refuse {
        /// The request's number.
        req: u32,
        /// Why.
        code: Code,
    },
    /// `RELAY_CLOSE`.
    Close {
        /// The other end of the path set.
        peer: PeerId,
        /// The set's number.
        set_no: SetNo,
    },
    /// `RELAY_SIZE`.
    Size {
        /// The other end.
        peer: PeerId,
        /// The hub's figure.
        size: u16,
        /// The set's number.
        set_no: SetNo,
    },
}

/// Why a frame was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Malformed {
    /// Not one of the relay's `ctype`s (`0x3D`-`0x3F` are unused, §8).
    Ctype,
    /// The body's length is not the one its fields give.
    Length,
    /// A reserved byte is not zero.
    Reserved,
    /// A field is outside its range (`req` 0 in an open, `lanes` outside 1..4, an unknown
    /// refusal code).
    Range,
}

const ZERO_IDS: [LaneIds; MAX_LANES] = [LaneIds {
    send_id: PathId([0; 8]),
    recv_id: PathId([0; 8]),
}; MAX_LANES];

fn arr<const N: usize>(b: &[u8]) -> [u8; N] {
    let mut a = [0u8; N];
    a.copy_from_slice(&b[..N]);
    a
}

impl Frame {
    /// This frame's `ctype`.
    pub fn ctype(&self) -> u8 {
        match self {
            Frame::Open { .. } => RELAY_OPEN,
            Frame::Grant { .. } => RELAY_GRANT,
            Frame::Refuse { .. } => RELAY_REFUSE,
            Frame::Close { .. } => RELAY_CLOSE,
            Frame::Size { .. } => RELAY_SIZE,
        }
    }

    /// True for a relay `ctype` (`0x38`-`0x3C`).
    pub fn is_relay(ctype: u8) -> bool {
        (RELAY_OPEN..=RELAY_SIZE).contains(&ctype)
    }

    /// The body.
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(32 + 16 * MAX_LANES);
        match *self {
            Frame::Open { req, peer, lanes } => {
                b.extend_from_slice(&req.to_le_bytes());
                b.extend_from_slice(&peer);
                b.push(lanes);
                b.extend_from_slice(&[0; 3]);
            }
            Frame::Grant {
                req,
                peer,
                lanes,
                size,
                set_no,
                ids,
            } => {
                b.extend_from_slice(&req.to_le_bytes());
                b.extend_from_slice(&peer);
                b.push(lanes);
                b.push(0);
                b.extend_from_slice(&size.to_le_bytes());
                b.extend_from_slice(&set_no.0);
                for l in ids.iter().take(usize::from(lanes).min(MAX_LANES)) {
                    b.extend_from_slice(&l.send_id.0);
                    b.extend_from_slice(&l.recv_id.0);
                }
            }
            Frame::Refuse { req, code } => {
                b.extend_from_slice(&req.to_le_bytes());
                b.push(code as u8);
            }
            Frame::Close { peer, set_no } => {
                b.extend_from_slice(&peer);
                b.extend_from_slice(&set_no.0);
            }
            Frame::Size { peer, size, set_no } => {
                b.extend_from_slice(&peer);
                b.extend_from_slice(&size.to_le_bytes());
                b.extend_from_slice(&[0; 2]);
                b.extend_from_slice(&set_no.0);
            }
        }
        b
    }

    /// Reads a body of `ctype`.
    pub fn decode(ctype: u8, b: &[u8]) -> Result<Frame, Malformed> {
        let lanes_ok = |l: u8| (1..=MAX_LANES as u8).contains(&l);
        match ctype {
            RELAY_OPEN => {
                if b.len() != 24 {
                    return Err(Malformed::Length);
                }
                if b[21..24] != [0; 3] {
                    return Err(Malformed::Reserved);
                }
                let req = u32::from_le_bytes(arr(b));
                if req == 0 || !lanes_ok(b[20]) {
                    return Err(Malformed::Range);
                }
                Ok(Frame::Open {
                    req,
                    peer: arr(&b[4..]),
                    lanes: b[20],
                })
            }
            RELAY_GRANT => {
                if b.len() < 32 {
                    return Err(Malformed::Length);
                }
                let lanes = b[20];
                if !lanes_ok(lanes) {
                    return Err(Malformed::Range);
                }
                if b.len() != 32 + 16 * usize::from(lanes) {
                    return Err(Malformed::Length);
                }
                if b[21] != 0 {
                    return Err(Malformed::Reserved);
                }
                let mut ids = ZERO_IDS;
                for (i, l) in ids.iter_mut().take(usize::from(lanes)).enumerate() {
                    let o = 32 + 16 * i;
                    l.send_id = PathId(arr(&b[o..]));
                    l.recv_id = PathId(arr(&b[o + 8..]));
                }
                Ok(Frame::Grant {
                    req: u32::from_le_bytes(arr(b)),
                    peer: arr(&b[4..]),
                    lanes,
                    size: u16::from_le_bytes(arr(&b[22..])),
                    set_no: SetNo(arr(&b[24..])),
                    ids,
                })
            }
            RELAY_REFUSE => {
                if b.len() != 5 {
                    return Err(Malformed::Length);
                }
                Ok(Frame::Refuse {
                    req: u32::from_le_bytes(arr(b)),
                    code: Code::from_u8(b[4]).ok_or(Malformed::Range)?,
                })
            }
            RELAY_CLOSE => {
                if b.len() != 24 {
                    return Err(Malformed::Length);
                }
                Ok(Frame::Close {
                    peer: arr(b),
                    set_no: SetNo(arr(&b[16..])),
                })
            }
            RELAY_SIZE => {
                if b.len() != 28 {
                    return Err(Malformed::Length);
                }
                if b[18..20] != [0; 2] {
                    return Err(Malformed::Reserved);
                }
                Ok(Frame::Size {
                    peer: arr(b),
                    size: u16::from_le_bytes(arr(&b[16..])),
                    set_no: SetNo(arr(&b[20..])),
                })
            }
            _ => Err(Malformed::Ctype),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(n: u8) -> [LaneIds; MAX_LANES] {
        let mut a = ZERO_IDS;
        for (i, l) in a.iter_mut().take(usize::from(n)).enumerate() {
            l.send_id = PathId([0x42 + i as u8; 8]);
            l.recv_id = PathId([0x43 + i as u8; 8]);
        }
        a
    }

    #[test]
    fn every_frame_round_trips_at_its_exact_length() {
        let set_no = SetNo([0x44; 8]);
        let frames = [
            (
                Frame::Open {
                    req: 7,
                    peer: [0xB0; 16],
                    lanes: 2,
                },
                24,
            ),
            (
                Frame::Grant {
                    req: 7,
                    peer: [0xB0; 16],
                    lanes: 2,
                    size: 1440,
                    set_no,
                    ids: ids(2),
                },
                64,
            ),
            (
                Frame::Refuse {
                    req: 7,
                    code: Code::Limit,
                },
                5,
            ),
            (
                Frame::Close {
                    peer: [0xB0; 16],
                    set_no,
                },
                24,
            ),
            (
                Frame::Size {
                    peer: [0xB0; 16],
                    size: 1232,
                    set_no,
                },
                28,
            ),
        ];
        for (f, len) in frames {
            let b = f.encode();
            assert_eq!(b.len(), len, "{f:?}");
            assert_eq!(Frame::decode(f.ctype(), &b), Ok(f));
            assert!(Frame::is_relay(f.ctype()));
            // One byte more or less: refused.
            let mut longer = b.clone();
            longer.push(0);
            assert!(Frame::decode(f.ctype(), &longer).is_err());
            assert!(Frame::decode(f.ctype(), &b[..b.len() - 1]).is_err());
        }
        // The layout of an open: req little-endian, then the peer, lanes, three zeros.
        let b = frames[0].0.encode();
        assert_eq!(&b[..4], &[7, 0, 0, 0]);
        assert_eq!(b[20], 2);
        // A grant's size is little-endian at 22, set_no at 24, the ids from 32.
        let g = frames[1].0.encode();
        assert_eq!(&g[22..24], &1440u16.to_le_bytes());
        assert_eq!(&g[24..32], &[0x44; 8]);
        assert_eq!(&g[32..40], &[0x42; 8]);
        assert_eq!(&g[40..48], &[0x43; 8]);
        assert_eq!(set_no.counter(), u32::from_le_bytes([0x44; 4]));
    }

    #[test]
    fn reserved_bytes_ranges_and_unused_ctypes_are_refused() {
        let open = Frame::Open {
            req: 1,
            peer: [1; 16],
            lanes: 1,
        }
        .encode();
        for i in 21..24 {
            let mut b = open.clone();
            b[i] = 1;
            assert_eq!(Frame::decode(RELAY_OPEN, &b), Err(Malformed::Reserved));
        }
        let mut b = open.clone();
        b[..4].copy_from_slice(&[0; 4]);
        assert_eq!(
            Frame::decode(RELAY_OPEN, &b),
            Err(Malformed::Range),
            "req 0"
        );
        for lanes in [0u8, 5, 255] {
            let mut b = open.clone();
            b[20] = lanes;
            assert_eq!(Frame::decode(RELAY_OPEN, &b), Err(Malformed::Range));
        }
        let mut g = Frame::Grant {
            req: 0,
            peer: [1; 16],
            lanes: 1,
            size: 1232,
            set_no: SetNo([1; 8]),
            ids: ids(1),
        }
        .encode();
        g[21] = 1;
        assert_eq!(Frame::decode(RELAY_GRANT, &g), Err(Malformed::Reserved));
        g[21] = 0;
        g[20] = 2;
        assert_eq!(
            Frame::decode(RELAY_GRANT, &g),
            Err(Malformed::Length),
            "two lanes need 64 bytes"
        );
        for code in [0u8, 5, 0xFF] {
            assert_eq!(
                Frame::decode(RELAY_REFUSE, &[1, 0, 0, 0, code]),
                Err(Malformed::Range)
            );
        }
        let mut s = Frame::Size {
            peer: [1; 16],
            size: 1232,
            set_no: SetNo([1; 8]),
        }
        .encode();
        s[19] = 1;
        assert_eq!(Frame::decode(RELAY_SIZE, &s), Err(Malformed::Reserved));
        for c in [0x3Du8, 0x3E, 0x3F, 0x37] {
            assert_eq!(Frame::decode(c, &open), Err(Malformed::Ctype));
            assert!(!Frame::is_relay(c));
        }
    }
}
