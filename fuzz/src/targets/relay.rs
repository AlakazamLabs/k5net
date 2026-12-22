//! Target 40: `k5-net-relay`'s envelope and frames on arbitrary bytes, and a hub's
//! forwarding rule on arbitrary datagrams. Plain code, so the target runs on every
//! platform.
//!
//! The input's first byte picks a relay `ctype` for the frame half; the rest is used both
//! as a datagram and as a frame body. Besides the driver's oracles (no panic, a time bound,
//! an allocation bound):
//! - **an envelope that parses is exactly its header and its inner packet**: wrapping what
//!   was read gives back the input; a peer never takes an inner envelope;
//! - **a frame that decodes is canonical**: encoding it gives back the body;
//! - **the hub forwards only on an id it issued** (RL1), from the source it was told is
//!   the sender's, and nothing it does reads past byte 10 but the length (RL4): the same
//!   datagram with other bytes after byte 10, of the same length, gets the same decision.

use k5net_relay::envelope::{self, Refused};
use k5net_relay::frames::{Frame, PeerId};
use k5net_relay::hub::{self, Hub, HubView, Random};

use crate::Target;
use crate::mutate::Shape;
use crate::reach::{Reached, hit};

const A: PeerId = [0xA0; 16];
const B: PeerId = [0xB0; 16];

struct Seq(u64);
impl Random for Seq {
    fn fill(&mut self, buf: &mut [u8]) {
        for b in buf.chunks_mut(8) {
            self.0 += 1;
            let x = self.0.to_le_bytes();
            b.copy_from_slice(&x[..b.len()]);
        }
    }
}

struct Two;
impl HubView for Two {
    fn admitted_member(&self, p: &PeerId) -> bool {
        *p == A || *p == B
    }
    fn may_talk(&self, _: &PeerId, _: &PeerId) -> bool {
        true
    }
    fn normal_lanes(&self, _: &PeerId) -> Option<u8> {
        Some(4)
    }
    fn any_session(&self, _: &PeerId) -> bool {
        true
    }
    fn confirmed_size(&self, _: &PeerId) -> u16 {
        1472
    }
}

fn relay(data: &[u8]) {
    let Some((&pick, rest)) = data.split_first() else {
        return;
    };
    // The envelope, at a hub and at a peer.
    match envelope::parse_at_hub(rest) {
        Ok(e) => {
            hit(Reached::RelayEnvelope);
            assert_eq!(envelope::wrap(e.path_id, e.inner), rest);
            match envelope::parse_at_peer(rest) {
                Ok(p) => assert_eq!(p, e),
                Err(r) => {
                    assert_eq!(r, Refused::Nested);
                    assert_eq!(e.inner[0], envelope::TYPE);
                }
            }
        }
        Err(_) => {
            hit(Reached::RelayRefused);
            assert!(envelope::parse_at_peer(rest).is_err());
        }
    }
    // A frame of a relay ctype (or one beside them).
    let ctype = 0x37 + (pick % 10);
    if let Ok(f) = Frame::decode(ctype, rest) {
        hit(Reached::RelayFrame);
        assert_eq!(f.ctype(), ctype);
        assert_eq!(f.encode(), rest, "decoded frames are canonical");
    }
    // A hub with one set of four lanes; the datagram as it came, and with its ids patched
    // to a real one by the pick's low bits.
    let mut rng = Seq(0);
    let mut h = Hub::new(hub::Config::default(), &mut rng);
    let out = h.frame(
        &A,
        true,
        &Frame::Open {
            req: 1,
            peer: B,
            lanes: 4,
        },
        0,
        &Two,
        &mut rng,
    );
    let Some((_, Frame::Grant { ids, .. })) = out.first() else {
        panic!("the set is made");
    };
    let mut dg = rest.to_vec();
    if pick & 0x80 != 0 && dg.len() >= envelope::HEADER {
        let l = usize::from(pick & 3);
        let id = if pick & 4 == 0 {
            ids[l].send_id
        } else {
            ids[l].recv_id
        };
        dg[2..10].copy_from_slice(&id.0);
    }
    let from_a = pick & 0x40 != 0;
    let mut ok = |p: &PeerId| (*p == A) == from_a;
    let mut leg = |_: &PeerId| Some(1232u16);
    let first = h.forward(&dg, 1, &mut ok, &mut leg);
    if let Ok(f) = first {
        hit(Reached::RelayForwarded);
        assert!(h.alive(&f.ticket));
        assert!(dg[0] == envelope::TYPE && dg[1] == 0 && dg.len() >= envelope::MIN_LEN);
        assert!(dg.len() <= 1322);
    }
    // RL4: the bytes after the header change nothing.
    if dg.len() > envelope::HEADER {
        let mut other = dg.clone();
        for b in &mut other[envelope::HEADER..] {
            *b ^= 0x5A;
        }
        let again = h.forward(&other, 1, &mut ok, &mut leg);
        assert_eq!(
            first.map(|f| (f.to, f.lane, f.fragment)),
            again.map(|f| (f.to, f.lane, f.fragment))
        );
    }
}

fn seeds() -> Vec<Vec<u8>> {
    let mut v = Vec::new();
    // An envelope under a real id from A, and one from elsewhere; a short one; `sub` 1; an
    // inner envelope.
    let mut e = vec![0xC0];
    e.extend(envelope::wrap(envelope::PathId([0; 8]), &[0x06; 48]));
    v.push(e.clone());
    e[0] = 0x80;
    v.push(e.clone());
    v.push(e[..20].to_vec());
    let mut s = e.clone();
    s[2] = 1;
    v.push(s);
    let mut n = e.clone();
    n[11] = envelope::TYPE;
    v.push(n);
    // Each frame's body, under its own ctype.
    let set_no = k5net_relay::frames::SetNo([0x44; 8]);
    let frames = [
        Frame::Open {
            req: 7,
            peer: B,
            lanes: 2,
        },
        Frame::Grant {
            req: 7,
            peer: B,
            lanes: 1,
            size: 1440,
            set_no,
            ids: [k5net_relay::frames::LaneIds {
                send_id: envelope::PathId([0x42; 8]),
                recv_id: envelope::PathId([0x43; 8]),
            }; 4],
        },
        Frame::Refuse {
            req: 7,
            code: k5net_relay::frames::Code::Limit,
        },
        Frame::Close { peer: B, set_no },
        Frame::Size {
            peer: B,
            size: 1232,
            set_no,
        },
    ];
    for f in frames {
        let mut x = vec![f.ctype() - 0x37];
        x.extend(f.encode());
        v.push(x);
    }
    v
}

/// Target 40.
pub fn targets() -> Vec<Target> {
    vec![Target {
        name: "relay_envelope",
        what: "k5-net-relay: the envelope and the relay frames on arbitrary bytes, canonical when taken; a hub forwards only on its ids and reads nothing past byte 10",
        run: relay,
        seeds,
        shape: Shape {
            fields: &[(0, 1), (1, 1), (2, 1), (3, 8), (11, 1)],
            lengths: &[1, 11, 25, 27, 64, 1323, 1400],
            max_len: 2048,
        },
        max_alloc: 64 * 1024,
    }]
}
