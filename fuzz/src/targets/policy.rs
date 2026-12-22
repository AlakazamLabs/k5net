//! Target 41: the packet policy's form check (`k5net-policy-v1.md` §3.1, a total parser)
//! and its engine (`k5net_daemon::policy`), on arbitrary bytes.
//!
//! The input is a sequence of packets, each `[flags] [len, 2 bytes] [len bytes]`: the
//! flags' low bit is the direction (in or out), the next two the session's peer (A, C, a
//! hub, or a stranger), and bit 3 moves the clock 11 seconds before the packet. Each packet
//! is parsed for both directions, then given to one machine's engine (B of §8's fixed
//! state) as its flags say.
//!
//! Besides the driver's oracles:
//! - the parser is a pure function: the same bytes, the same answer;
//! - what passes lies inside the bytes: its stated length is at most what was given, and
//!   `hdr_end` at most that; a later fragment names no protocol;
//! - a packet that passes has the addresses §3.1 step 2 requires;
//! - the engine passes nothing the parser drops, nothing from a peer that is not a member,
//!   and nothing that is not TCP, UDP or ICMP.

use k5net_daemon::policy::engine::{Engine, Verdict};
use k5net_daemon::policy::flow::Limits;
use k5net_daemon::policy::form::{self, Addrs, Dir, Ip, Upper};
use k5net_daemon::policy::{Member, Party, PeerId, Rule, Rules};

use crate::Target;
use crate::mutate::Shape;
use crate::reach::{Reached, hit};

const A: PeerId = [0xA0; 16];
const B: PeerId = [0xB0; 16];
const C: PeerId = [0xC0; 16];
const D: PeerId = [0xD0; 16];
const H: PeerId = [0x41; 16];
const X: PeerId = [0x77; 16];

const A4: [u8; 4] = [198, 18, 0, 90];
const B4: [u8; 4] = [198, 18, 0, 10];
const C4: [u8; 4] = [198, 18, 0, 91];

fn v6(last: u8) -> [u8; 16] {
    [0x20, 0x01, 0, 2, 0, 0, 0, last, 0, 0, 0, 0, 0, 0, 0, 1]
}

fn member(role: u8, last: u8) -> Member {
    Member {
        role,
        v4: [198, 18, 0, last],
        v6: v6(last),
        suspended: false,
    }
}

fn rules() -> Rules {
    let r = |from, to, proto, lo, hi| Rule {
        from,
        to,
        proto,
        port_lo: lo,
        port_hi: hi,
    };
    Rules::new(
        vec![
            r(Party::Role(1), Party::Any, 6, 22, 22),
            r(Party::Role(4), Party::Role(2), 6, 443, 443),
            r(Party::Role(1), Party::Any, 1, 0, 0),
            r(Party::Member(A), Party::Member(B), 17, 5000, 5010),
            r(Party::Role(4), Party::Role(2), 0, 8443, 8443),
        ],
        [
            (A, member(1, 90)),
            (B, member(2, 10)),
            (C, member(4, 91)),
            (D, member(5, 92)),
        ],
    )
}

fn addrs(peer: &PeerId) -> Addrs {
    let (v4, last) = if *peer == C { (C4, 91) } else { (A4, 90) };
    Addrs {
        peer_v4: v4,
        peer_v6: v6(last),
        my_v4: B4,
        my_v6: v6(10),
    }
}

fn step2_holds(p: &form::Packet, dir: Dir, a: &Addrs) -> bool {
    let is = |ip: Ip, v4: [u8; 4], v6: [u8; 16]| match ip {
        Ip::V4(x) => x == v4,
        Ip::V6(x) => x[..8] == v6[..8],
    };
    match dir {
        Dir::In => is(p.src, a.peer_v4, a.peer_v6) && is(p.dst, a.my_v4, a.my_v6),
        Dir::Out => is(p.src, a.my_v4, a.my_v6) && is(p.dst, a.peer_v4, a.peer_v6),
    }
}

fn policy(data: &[u8]) {
    let mut engine = Engine::new(B, Limits::default());
    engine.set_rules(rules(), 0);
    let mut now = 0u64;
    let mut rest = data;
    while rest.len() >= 3 {
        let flags = rest[0];
        let len = usize::from(u16::from_be_bytes([rest[1], rest[2]])).min(rest.len() - 3);
        let pkt = &rest[3..3 + len];
        rest = &rest[3 + len..];
        let dir = if flags & 1 == 0 { Dir::In } else { Dir::Out };
        let peer = [A, C, H, X][usize::from((flags >> 1) & 3)];
        if flags & 8 != 0 {
            now += 11_000;
        }
        now += 1;
        let a = addrs(&peer);
        for d in [Dir::In, Dir::Out] {
            let first = form::parse(pkt, d, &a);
            assert_eq!(first, form::parse(pkt, d, &a), "the parser is a function");
            match first {
                Ok(p) => {
                    assert!(p.len <= pkt.len(), "its length lies inside the bytes");
                    assert!(p.hdr_end <= p.len, "hdr_end lies inside the packet");
                    assert_eq!(p.upper == Upper::Later, p.proto.is_none());
                    assert!(step2_holds(&p, d, &a), "step 2 held");
                }
                Err(_) => hit(Reached::PolicyFormDrop),
            }
        }
        let parsed = form::parse(pkt, dir, &a);
        match engine.check(now, &peer, dir, pkt) {
            Verdict::Pass => {
                hit(Reached::PolicyPass);
                assert!(peer == A || peer == C, "only a member's packets pass");
                let p = parsed.expect("the engine passes nothing the parser drops");
                if p.upper == Upper::Later {
                    hit(Reached::PolicyFragmentPassed);
                }
            }
            Verdict::Drop(_) => hit(Reached::PolicyRefused),
        }
    }
}

fn ip4(src: [u8; 4], dst: [u8; 4], proto: u8, frag: u16, upper: &[u8]) -> Vec<u8> {
    let total = 20 + upper.len();
    let mut p = vec![0x45, 0];
    p.extend_from_slice(&(total as u16).to_be_bytes());
    p.extend_from_slice(&[0x12, 0x34]);
    p.extend_from_slice(&frag.to_be_bytes());
    p.extend_from_slice(&[64, proto, 0, 0]);
    p.extend_from_slice(&src);
    p.extend_from_slice(&dst);
    p.extend_from_slice(upper);
    p
}

fn ip6(src: [u8; 16], dst: [u8; 16], nh: u8, rest: &[u8]) -> Vec<u8> {
    let mut p = vec![0x60, 0, 0, 0];
    p.extend_from_slice(&(rest.len() as u16).to_be_bytes());
    p.extend_from_slice(&[nh, 64]);
    p.extend_from_slice(&src);
    p.extend_from_slice(&dst);
    p.extend_from_slice(rest);
    p
}

fn tcp(sport: u16, dport: u16, flags: u8, payload: usize) -> Vec<u8> {
    let mut t = vec![0u8; 20 + payload];
    t[0..2].copy_from_slice(&sport.to_be_bytes());
    t[2..4].copy_from_slice(&dport.to_be_bytes());
    t[12] = 0x50;
    t[13] = flags;
    t
}

fn udp(sport: u16, dport: u16, payload: usize) -> Vec<u8> {
    let mut u = vec![0u8; 8 + payload];
    u[0..2].copy_from_slice(&sport.to_be_bytes());
    u[2..4].copy_from_slice(&dport.to_be_bytes());
    u
}

fn icmp(ty: u8, id: u16, rest: &[u8]) -> Vec<u8> {
    let mut i = vec![ty, 0, 0, 0];
    i.extend_from_slice(&id.to_be_bytes());
    i.extend_from_slice(&[0, 1]);
    i.extend_from_slice(rest);
    i
}

/// One packet of a sequence: flags, length, bytes.
fn rec(flags: u8, pkt: &[u8]) -> Vec<u8> {
    let mut v = vec![flags];
    v.extend_from_slice(&(pkt.len() as u16).to_be_bytes());
    v.extend_from_slice(pkt);
    v
}

fn seeds() -> Vec<Vec<u8>> {
    let mut v = Vec::new();
    // A's SSH connection and B's answer (AV1).
    v.push(
        [
            rec(0, &ip4(A4, B4, 6, 0, &tcp(40000, 22, 0x02, 0))),
            rec(1, &ip4(B4, A4, 6, 0, &tcp(22, 40000, 0x12, 0))),
            rec(0, &ip4(A4, B4, 6, 0, &tcp(40000, 22, 0x10, 8))),
        ]
        .concat(),
    );
    // A UDP flow, its fragmented answer, and an ICMP error quoting it (AV4, AV10, AV6).
    let av4 = ip4(A4, B4, 17, 0, &udp(40000, 5005, 0));
    v.push(
        [
            rec(0, &av4),
            rec(1, &ip4(B4, A4, 17, 0x2000, &udp(5005, 40000, 64))),
            rec(1, &ip4(B4, A4, 17, 9, &[0; 24])),
            rec(
                1,
                &ip4(
                    B4,
                    A4,
                    1,
                    0,
                    &icmp(3, 3, &ip4(A4, B4, 17, 0, &udp(40000, 5005, 0))),
                ),
            ),
        ]
        .concat(),
    );
    // C: refused on 22, allowed on 443 (AN1, AV2); a ping from A (AV3).
    v.push(
        [
            rec(2, &ip4(C4, B4, 6, 0, &tcp(1, 22, 0x02, 0))),
            rec(2, &ip4(C4, B4, 6, 0, &tcp(1, 443, 0x02, 0))),
            rec(0, &ip4(A4, B4, 1, 0, &icmp(8, 7, &[0; 8]))),
            rec(1, &ip4(B4, A4, 1, 0, &icmp(0, 7, &[0; 8]))),
        ]
        .concat(),
    );
    // IPv6: a destination-options header, a first fragment and a later one, a routing
    // header; a hub's packet; a stranger's; the clock moved past a fragment's life.
    let mut dopt = vec![6, 0, 0, 0, 0, 0, 0, 0];
    dopt.extend_from_slice(&tcp(2, 22, 0x02, 0));
    let mut first = vec![60, 0, 0, 1, 0, 0, 0, 9, 6, 0, 0, 0, 0, 0, 0, 0];
    first.extend_from_slice(&tcp(3, 22, 0x02, 16));
    let mut later = vec![6, 0, 0, 0x28, 0, 0, 0, 9];
    later.extend_from_slice(&[0; 16]);
    let mut rh = vec![6, 0, 0, 1, 0, 0, 0, 0];
    rh.extend_from_slice(&tcp(4, 22, 0x02, 0));
    v.push(
        [
            rec(0, &ip6(v6(90), v6(10), 60, &dopt)),
            rec(0, &ip6(v6(90), v6(10), 44, &first)),
            rec(0, &ip6(v6(90), v6(10), 44, &later)),
            rec(8, &ip6(v6(90), v6(10), 44, &later)),
            rec(0, &ip6(v6(90), v6(10), 43, &rh)),
            rec(4, &ip4([0; 4], B4, 6, 0, &tcp(1, 22, 0x02, 0))),
            rec(6, &ip4(A4, B4, 6, 0, &tcp(1, 22, 0x02, 0))),
            rec(0, &ip4(A4, B4, 47, 0, &[0; 8])),
        ]
        .concat(),
    );
    v
}

/// Target 41.
pub fn targets() -> Vec<Target> {
    vec![Target {
        name: "policy_form",
        what: "k5-net's packet policy: the form check of policy §3.1 as a total parser, and one machine's engine over a sequence of packets; nothing passes that the parser drops or that is not a member's",
        run: policy,
        seeds,
        shape: Shape {
            fields: &[
                (0, 1),
                (1, 2),
                (3, 1),
                (5, 2),
                (9, 1),
                (12, 4),
                (16, 4),
                (23, 1),
                (36, 1),
            ],
            lengths: &[3, 23, 43, 63, 83, 200, 1300],
            max_len: 4096,
        },
        max_alloc: 1024 * 1024,
    }]
}
