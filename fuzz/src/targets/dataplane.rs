//! Target 20 (Linux and macOS): the data loop's receive path, from a UDP datagram to the TUN:
//! K5P opens it, the loop tells the path manager it authenticated (a probe or a frame of
//! the paths range is acted on), checks the inner packet's length and source and the
//! access rules, sets its ECN field from the outer header, puts it back in the receive
//! batch, and the batch is coalesced and written.
//!
//! Each input builds machine B as a real `k5-net` data loop (a stand-in TUN that keeps
//! what is written, a UDP socket on loopback) and machine A as a K5P endpoint, with a
//! pair key both already hold, so the first handshake makes a normal session. Then the
//! script: A seals inner packets (UDP or TCP, IPv4 or IPv6, from A's inner address or
//! another), or a path probe or a frame of the paths range (`0x30`-`0x37`) with arbitrary
//! bytes, and the harness hands B its datagrams in batches, as they are, again, with a
//! byte changed, or as raw bytes, and lets time pass.
//!
//! Besides the driver's oracles: every packet written to the TUN, taken apart again, is
//! one A sealed from its own inner address, written once, with checksums that verify by
//! this file's own function; and every such packet handed to B unchanged, with no time
//! passing between its sealing and its delivery, is written. B's sockets talk only to
//! the harness's own socket on loopback: nothing is sent anywhere else. B's path manager
//! never has a Validated path to A (A answers no probe), so B seals no IP packet, and
//! A's address is never one B's path manager probes from a list (it is loopback, and
//! B's own IP). The target builds k5-net without `dev-static-peers`, as a release does:
//! A is B's peer by its hint (paths §9), with no stand-in list or relayed path.
//!
//! **Two lanes**: B runs lanes 0 and 1, each with its own socket and TUN
//! stand-in, sharing one endpoint; K5P agrees 2 (A offers 2). A seals each inner packet
//! on lane 0 or 1 (`op / 6` bit 8), and each batch is handed to B's lane 0 or 1 (the
//! delivery's second byte): a packet's lane is its lane byte, not the socket it arrived
//! on (K5P §6), so either lane opens either. What all of B's lanes wrote is checked as
//! one.

use std::collections::{BTreeSet, VecDeque};
use std::io::{self, IoSlice};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use k5net_daemon::Peer;
use k5net_daemon::dataplane::{Dataplane, Settings, source_of};
use k5net_daemon::keyfile::NodeKey;
use k5net_daemon::node::run::Plane;
use k5net_daemon::node::{Party, PolicyMember, Rule};
use k5net_io::{PacketSink, PacketSource, Split, VNET_HDR_LEN, VnetHdr};
use k5p::endpoint::{ControlOut, Endpoint, IpOut, Output};
use k5p::exchange::{KeyStore, StoredKey};
use k5p::gate::RealGate;
use k5p::session::{Kind, Slot};
use k5p::wire::Class;
use k5p_crypto::{Provider, Zeroizing};

use crate::Target;
use crate::mutate::Shape;
use crate::reach::{Reached, hit};
use crate::world::{Counting, NETWORK, P, endpoint, member, next_record, record, who};

pub(crate) const A_INNER4: [u8; 4] = [198, 18, 0, 1];
pub(crate) const B_INNER4: [u8; 4] = [198, 18, 0, 2];
pub(crate) const A_INNER6: [u8; 16] = [0x20, 0x01, 0, 2, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 1];
pub(crate) const B_INNER6: [u8; 16] = [0x20, 0x01, 0, 2, 0, 0, 0, 5, 0, 0, 0, 0, 0, 0, 0, 2];
pub(crate) const PAIR_KEY: [u8; 32] = [0x55; 32];

/// A TUN that hands over nothing and keeps what is written.
#[derive(Default)]
struct Sink {
    written: Vec<Vec<u8>>,
}

impl PacketSource for Sink {
    fn read_packet(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        Err(io::ErrorKind::WouldBlock.into())
    }
}

impl PacketSink for Sink {
    fn write_packet(&mut self, parts: &[IoSlice<'_>]) -> io::Result<usize> {
        let b: Vec<u8> = parts.iter().flat_map(|p| p.iter().copied()).collect();
        let n = b.len();
        self.written.push(b);
        Ok(n)
    }
}

// ---- an independent checksum ------------------------------------------------------------

fn ones(parts: &[&[u8]]) -> u16 {
    let mut s: u32 = 0;
    let mut high = true;
    for part in parts {
        for &b in *part {
            s += if high {
                u32::from(b) << 8
            } else {
                u32::from(b)
            };
            high = !high;
            if s > 0xffff {
                s = (s & 0xffff) + (s >> 16);
            }
        }
    }
    s as u16
}

fn pseudo(src: &[u8], dst: &[u8], proto: u8, len: usize) -> Vec<u8> {
    let mut p = src.to_vec();
    p.extend_from_slice(dst);
    if src.len() == 4 {
        p.extend_from_slice(&[0, proto]);
        p.extend_from_slice(&(len as u16).to_be_bytes());
    } else {
        p.extend_from_slice(&(len as u32).to_be_bytes());
        p.extend_from_slice(&[0, 0, 0, proto]);
    }
    p
}

/// (header length, protocol, source, destination) of an IPv4 or IPv6 packet.
fn ip(p: &[u8]) -> (usize, u8, &[u8], &[u8]) {
    if p[0] >> 4 == 6 {
        (40, p[6], &p[8..24], &p[24..40])
    } else {
        (usize::from(p[0] & 15) * 4, p[9], &p[12..16], &p[16..20])
    }
}

fn sums_ok(p: &[u8]) -> bool {
    let (hl, proto, s, d) = ip(p);
    (p[0] >> 4 == 6 || ones(&[&p[..hl]]) == 0xffff)
        && ones(&[&pseudo(s, d, proto, p.len() - hl), &p[hl..]]) == 0xffff
}

/// An inner packet: UDP or TCP, IPv4 or IPv6, from A's inner address or another, with
/// `serial` at the start of its payload, then `data`. Every checksum is full.
pub(crate) fn inner(
    tcp: bool,
    v6: bool,
    own_source: bool,
    seq: u32,
    serial: u32,
    data: &[u8],
) -> Vec<u8> {
    let (src, dst): (&[u8], &[u8]) = if v6 {
        (&A_INNER6, &B_INNER6)
    } else {
        (&A_INNER4, &B_INNER4)
    };
    let mut src = src.to_vec();
    if !own_source {
        let last = src.len() - 1;
        src[last] = 9;
    }
    let proto = if tcp { 6 } else { 17 };
    let mut l4 = vec![0u8; if tcp { 20 } else { 8 }];
    l4[0..2].copy_from_slice(&40000u16.to_be_bytes());
    l4[2..4].copy_from_slice(&443u16.to_be_bytes());
    l4.extend_from_slice(&serial.to_be_bytes());
    l4.extend_from_slice(data);
    if tcp {
        l4[4..8].copy_from_slice(&seq.to_be_bytes());
        l4[12] = 5 << 4;
        l4[13] = 0x10;
        l4[14..16].copy_from_slice(&512u16.to_be_bytes());
    } else {
        let len = l4.len() as u16;
        l4[4..6].copy_from_slice(&len.to_be_bytes());
    }
    let mut p = if v6 {
        let mut h = vec![0u8; 40];
        h[0] = 0x60;
        h[4..6].copy_from_slice(&(l4.len() as u16).to_be_bytes());
        h[6] = proto;
        h[7] = 64;
        h[8..24].copy_from_slice(&src);
        h[24..40].copy_from_slice(dst);
        h
    } else {
        let mut h = vec![0u8; 20];
        h[0] = 0x45;
        h[2..4].copy_from_slice(&((20 + l4.len()) as u16).to_be_bytes());
        h[4..6].copy_from_slice(&(serial as u16).to_be_bytes());
        h[6] = 0x40;
        h[8] = 64;
        h[9] = proto;
        h[12..16].copy_from_slice(&src);
        h[16..20].copy_from_slice(dst);
        let c = !ones(&[&h]);
        h[10..12].copy_from_slice(&c.to_be_bytes());
        h
    };
    let at = if tcp { 16 } else { 6 };
    let c = !ones(&[&pseudo(&src, dst, proto, l4.len()), &l4]);
    let c = if c == 0 && !tcp { 0xffff } else { c };
    l4[at..at + 2].copy_from_slice(&c.to_be_bytes());
    p.extend_from_slice(&l4);
    p
}

/// The serial a written packet carries.
fn serial_of(p: &[u8]) -> Option<u32> {
    let (hl, proto, _, _) = ip(p);
    let l4 = if proto == 6 {
        usize::from(*p.get(hl + 12)? >> 4) * 4
    } else {
        8
    };
    Some(u32::from_be_bytes(
        p.get(hl + l4..hl + l4 + 4)?.try_into().ok()?,
    ))
}

type B = Dataplane<Sink, Counting>;

/// B's lanes.
const LANES: usize = 2;

struct World {
    a: Endpoint<RealGate>,
    ea: Counting,
    /// B's lanes, lane 0 first.
    b: Vec<B>,
    a_sock: UdpSocket,
    a_addr: SocketAddr,
    b_addrs: Vec<SocketAddr>,
    now: u64,
    buf: Vec<u8>,
    /// Datagrams A's socket has received.
    a_got: u64,
}

impl World {
    fn new() -> World {
        let (wa, wb) = (who(true), who(false));
        let a_sock = UdpSocket::bind("127.0.0.1:0").expect("a loopback socket");
        a_sock.set_nonblocking(true).unwrap();
        let a_addr = a_sock.local_addr().unwrap();
        let stored = || KeyStore::new(Some(StoredKey::loaded(&P, Zeroizing::new(PAIR_KEY))), None);
        let mut ea = Counting::new(0xA0);
        let mut a = endpoint(&wa, false, RealGate::new(), &mut ea);
        a.set_member(member(&wb), stored());
        let key = NodeKey {
            peer_id: wb.peer_id,
            static_secret: Zeroizing::new(wb.secret),
            kem_seed: Zeroizing::new(wb.kem_seed),
            pairs: Default::default(),
            hints: Default::default(),
            next: None,
            version: 3,
        };
        let lo = ["127.0.0.1:0".parse().unwrap()];
        let mut settings = Settings::new(NETWORK, k5net_io::GroConfig::ALL);
        settings.lanes = LANES as u8;
        let mut b = Dataplane::new(
            &key,
            settings,
            Sink::default(),
            &lo,
            vec![],
            Counting::new(0xB0),
            0,
        )
        .expect("the data loop");
        let peer = Peer {
            id: wa.peer_id,
            static_key: P.dh_public(&wa.secret),
            kem_key: Box::new(P.kem_keygen(&wa.kem_seed).ek),
            endpoint: a_addr,
            also: Vec::new(),
            inner: vec![IpAddr::from(A_INNER4), IpAddr::from(A_INNER6)],
            path_size: 1472,
        };
        b.add_peer_with_keys(peer, stored(), 0)
            .expect("A as a peer");
        // The access rules (`spec/k5net-policy-v1.md` §3), as a node gives them: any
        // member to any member on every port, A and B with their inner addresses. Every
        // packet B opens goes through the receiver's check; A's from its own address,
        // TCP or UDP, pass it (a release build checks every packet, and refuses all
        // before the rules come).
        let rules = [Rule {
            from: Party::Any,
            to: Party::Any,
            proto: 0,
            port_lo: 0,
            port_hi: 65535,
        }];
        let members = [
            PolicyMember {
                peer: wa.peer_id,
                name: [0; 32],
                role: 2,
                v4: A_INNER4,
                v6: A_INNER6,
                suspended: false,
            },
            PolicyMember {
                peer: wb.peer_id,
                name: [0; 32],
                role: 2,
                v4: B_INNER4,
                v6: B_INNER6,
                suspended: false,
            },
        ];
        b.observer().policy(&rules, &members, 0);
        let mut bs = vec![b];
        for _ in 1..LANES {
            let lane = bs[0]
                .add_lane(Sink::default(), &lo, 0)
                .expect("another lane");
            bs.push(lane);
        }
        let b_addrs = bs.iter().map(|l| l.local_addrs()[0]).collect();
        World {
            a,
            ea,
            b: bs,
            a_sock,
            a_addr,
            b_addrs,
            now: 0,
            buf: vec![0u8; 65536],
            a_got: 0,
        }
    }

    /// Hands B's lane 0 these datagrams as one received batch.
    fn give_b(&mut self, datagrams: &[Vec<u8>]) {
        self.give_lane(0, datagrams);
    }

    /// Hands B's lane `lane` these datagrams as one received batch.
    fn give_lane(&mut self, lane: usize, datagrams: &[Vec<u8>]) {
        let batch: Vec<(&[u8], SocketAddr)> =
            datagrams.iter().map(|d| (&d[..], self.a_addr)).collect();
        let taken = self.b[lane].receive_datagrams(&batch, self.now);
        assert_eq!(taken, datagrams.len(), "the receive batch has room");
    }

    /// Datagrams all of B's sockets have sent.
    fn b_sent(&self) -> u64 {
        self.b
            .iter()
            .map(|l| l.udp_stats().0.map_or(0, |s| s.sent))
            .sum()
    }

    /// Delivers what B sent to A's socket to A, and A's answers to B, until both are
    /// quiet. Every datagram B's socket has sent is waited for (at most 5 s): on Linux
    /// loopback hands it over at once, on macOS a moment later.
    fn settle(&mut self) {
        for _ in 0..16 {
            let mut to_b = Vec::new();
            let sent = self.b_sent();
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                let (n, from) = match self.a_sock.recv_from(&mut self.buf) {
                    Ok(r) => r,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        if self.a_got >= sent {
                            break;
                        }
                        assert!(Instant::now() < deadline, "B's datagrams never reached A");
                        std::thread::yield_now();
                        continue;
                    }
                    Err(e) => panic!("A's socket: {e}"),
                };
                self.a_got += 1;
                assert!(self.b_addrs.contains(&from), "only B talks to A's socket");
                let out =
                    self.a
                        .datagram_in(&P, &self.buf[..n], source_of(from), self.now, &mut self.ea);
                to_b.extend(out.send.into_iter().map(|d| d.bytes));
            }
            if to_b.is_empty() {
                return;
            }
            self.give_b(&to_b);
        }
    }

    fn normal(&self) -> bool {
        let wb = who(false);
        let wa = who(true);
        matches!(
            self.a.session(&wb.peer_id, Slot::Current),
            Some((_, Kind::Normal))
        ) && matches!(
            self.b[0].endpoint().session(&wa.peer_id, Slot::Current),
            Some((_, Kind::Normal))
        )
    }
}

/// What the script has done with one sealed packet.
struct Sealed {
    serial: u32,
    /// From A's own inner address: B must deliver it.
    valid: bool,
    /// How many time steps had passed when it was sealed.
    epoch: u32,
}

fn dataplane_receive(d: &[u8]) {
    let mut w = World::new();
    let mut out = Output::default();
    let b_id = who(false).peer_id;
    w.a.connect(&P, &b_id, 0, &mut w.ea, &mut out)
        .expect("A starts");
    let first: Vec<Vec<u8>> = out.send.into_iter().map(|d| d.bytes).collect();
    w.give_b(&first);
    w.settle();
    assert!(w.normal(), "a normal session from the stored pair key");

    let mut queue: VecDeque<(Vec<u8>, Option<Sealed>)> = VecDeque::new();
    let mut history: VecDeque<Vec<u8>> = VecDeque::new();
    let mut sealed: BTreeSet<u32> = BTreeSet::new();
    let mut expected: BTreeSet<u32> = BTreeSet::new();
    let mut epoch = 0u32;
    let mut serial = 0u32;
    let mut seq = 1000u32;
    let mut rest = d;
    let deliver = |w: &mut World,
                   lane: usize,
                   batch: Vec<(Vec<u8>, Option<Sealed>)>,
                   history: &mut VecDeque<Vec<u8>>,
                   expected: &mut BTreeSet<u32>,
                   epoch: u32| {
        let bytes: Vec<Vec<u8>> = batch.iter().map(|(b, _)| b.clone()).collect();
        for (b, s) in batch {
            if let Some(s) = s
                && s.valid
                && s.epoch == epoch
            {
                expected.insert(s.serial);
            }
            if history.len() == 8 {
                history.pop_front();
            }
            history.push_back(b);
        }
        w.give_lane(lane, &bytes);
        w.settle();
    };
    while let Some((op, bytes)) = next_record(&mut rest, 1200) {
        match op % 6 {
            // A seals an inner packet; `op / 6` says which (1: TCP, 2: IPv6, 4: from
            // another source than A's).
            0 => {
                let f = op / 6;
                let (tcp, v6, own) = (f & 1 != 0, f & 2 != 0, f & 4 == 0);
                let lane = u8::from(f & 8 != 0);
                serial += 1;
                let pkt = inner(tcp, v6, own, seq, serial, bytes);
                if tcp {
                    seq = seq.wrapping_add(4 + bytes.len() as u32);
                }
                let mut padded = pkt.clone();
                padded.resize(pkt.len().next_multiple_of(16), 0);
                let mut out = Output::default();
                let ip = IpOut {
                    class: Class::Ip,
                    lane,
                    packet: &padded,
                };
                let sent = w.a.send_ip(&P, &b_id, &ip, w.now, &mut w.ea, &mut out);
                let mut datagrams = out.send.into_iter().map(|d| d.bytes);
                if sent.is_ok() {
                    let data = datagrams.next().expect("the sealed packet");
                    sealed.insert(serial);
                    queue.push_back((
                        data,
                        Some(Sealed {
                            serial,
                            valid: own,
                            epoch,
                        }),
                    ));
                }
                // Anything else (a handshake REKEY_AFTER started) goes at once.
                let others: Vec<Vec<u8>> = datagrams.collect();
                if !others.is_empty() {
                    w.give_b(&others);
                    w.settle();
                }
            }
            // Deliver the next few, as one batch.
            1 => {
                let n =
                    (usize::from(bytes.first().copied().unwrap_or(0)) % 16 + 1).min(queue.len());
                let batch: Vec<_> = queue.drain(..n).collect();
                let lane = usize::from(bytes.get(1).copied().unwrap_or(0)) % LANES;
                deliver(&mut w, lane, batch, &mut history, &mut expected, epoch);
            }
            // Deliver one already delivered again.
            2 => {
                if !history.is_empty() {
                    let at = usize::from(bytes.first().copied().unwrap_or(0)) % history.len();
                    let again = history[at].clone();
                    w.give_b(&[again]);
                    w.settle();
                }
            }
            // Deliver the next one with a byte changed.
            3 => {
                if let Some((mut b, _)) = queue.pop_front() {
                    let at = usize::from(bytes.first().copied().unwrap_or(0)) % b.len();
                    b[at] ^= bytes.get(1).copied().unwrap_or(1) | 1;
                    w.give_b(&[b]);
                    w.settle();
                }
            }
            // Raw bytes, as a datagram (`op / 6` = 0); A seals them as a path probe
            // (1), or as a control frame of the paths range (2: `ctype` 0x30 + the
            // first byte's low three bits) on its session (paths draft 7 §2, §7).
            4 => {
                let f = op / 6;
                let a_session = w.a.session(&b_id, Slot::Current).map(|(i, _)| i);
                let mut out = Output::default();
                match (f % 3, a_session) {
                    (1, Some(sess)) => {
                        let mut pt = bytes.to_vec();
                        pt.resize(pt.len().next_multiple_of(16).max(48), 0);
                        if w.a
                            .seal_probe(&P, &b_id, sess, 0, &pt, w.now, &mut out)
                            .is_ok()
                        {
                            hit(Reached::DataplaneProbe);
                        }
                    }
                    (2, Some(_)) => {
                        let ctype = 0x30 + bytes.first().copied().unwrap_or(0) % 8;
                        let body = bytes.get(1..).unwrap_or(&[]);
                        let _ = w.a.send_control(
                            &P,
                            &b_id,
                            &ControlOut { ctype, body },
                            w.now,
                            &mut w.ea,
                            &mut out,
                        );
                    }
                    _ => {
                        w.give_b(&[bytes.to_vec()]);
                        w.settle();
                        continue;
                    }
                }
                let datagrams: Vec<Vec<u8>> = out.send.into_iter().map(|d| d.bytes).collect();
                if !datagrams.is_empty() {
                    w.give_b(&datagrams);
                    w.settle();
                }
            }
            // Time passes.
            _ => {
                epoch += 1;
                w.now += u64::from(bytes.first().copied().unwrap_or(1)) * 10;
                for l in &mut w.b {
                    l.poll(w.now).expect("a pass of the loop");
                }
                let out = w.a.tick(&P, w.now, &mut w.ea);
                let datagrams: Vec<Vec<u8>> = out.send.into_iter().map(|d| d.bytes).collect();
                if !datagrams.is_empty() {
                    w.give_b(&datagrams);
                }
                w.settle();
            }
        }
    }
    let batch: Vec<_> = queue.drain(..).collect();
    deliver(&mut w, 0, batch, &mut history, &mut expected, epoch);

    // What reached the TUN, on either lane.
    let mut seen = BTreeSet::new();
    let mut written = Vec::new();
    for (l, lane) in w.b.iter_mut().enumerate() {
        let got = std::mem::take(&mut lane.tun_mut().written);
        if l > 0 && !got.is_empty() {
            hit(Reached::DataplaneLane);
        }
        written.extend(got);
    }
    for wr in &written {
        let h = VnetHdr::parse(wr).expect("the loop writes a virtio header");
        let pkt = &wr[VNET_HDR_LEN..];
        let s = Split::new(&h, pkt, 65535).expect("what the loop wrote splits");
        if s.count() > 1 {
            hit(Reached::DataplaneCoalesced);
        }
        for i in 0..s.count() {
            let mut seg = vec![0u8; s.seg_len(i)];
            s.write(pkt, i, &mut seg);
            assert!(sums_ok(&seg), "a written packet's checksums verify");
            let n = serial_of(&seg).expect("a packet A sealed");
            assert!(
                sealed.contains(&n),
                "a packet A never sealed reached the TUN"
            );
            assert!(seen.insert(n), "packet {n} was written twice");
            let (_, _, src, _) = ip(&seg);
            assert!(
                src == A_INNER4 || src == A_INNER6,
                "a packet from another source than A's reached the TUN"
            );
            hit(Reached::DataplaneWritten);
        }
    }
    let missing: Vec<_> = expected.difference(&seen).collect();
    assert!(
        missing.is_empty(),
        "sealed and delivered whole, never written: {missing:?}"
    );
    // Lane 0's view holds the shared counters; each other lane adds its own.
    let st = w.b[1..]
        .iter()
        .fold(w.b[0].stats(), |acc, l| acc.plus(l.lane_stats()));
    if w.b[0].endpoint().counters().dropped > 0 || st.bad_source > 0 || st.bad_inner > 0 {
        hit(Reached::DataplaneDropped);
    }
    // The path manager in the loop: B never validated a path to A, so it sealed no IP
    // packet; what it heard of the paths range was acted on.
    assert_eq!(st.sealed, 0, "B sealed an IP packet with no Validated path");
    let (pc, ps) = w.b[0].path_stats();
    if pc.probe_malformed + pc.response_unmatched + pc.request_refused + pc.requests_answered > 0 {
        hit(Reached::DataplaneProbe);
    }
    if ps.cand_static + pc.report_refused + pc.report_unknown_tag + pc.ctype_unknown + pc.cand_stale
        > 0
    {
        hit(Reached::DataplanePaths);
    }
}

fn dataplane_seeds() -> Vec<Vec<u8>> {
    let deliver = |n: u8| record(1, &[n]);
    let udp4 = |data: &[u8]| record(0, data);
    let tcp4 = |data: &[u8]| record(6, data);
    let udp6 = |data: &[u8]| record(12, data);
    let foreign = |data: &[u8]| record(24, data);
    let mut s1 = Vec::new();
    for k in 0..4u8 {
        s1.extend(udp4(&[k; 100]));
    }
    s1.extend(deliver(3));
    // Four TCP segments of one flow, adjacent and of one size: coalesced at B.
    let mut s2 = Vec::new();
    for _ in 0..4 {
        s2.extend(tcp4(&[0x33; 1200]));
    }
    s2.extend(deliver(3));
    // Replays, a changed byte, raw bytes, a foreign source, IPv6, time.
    let mut s3 = Vec::new();
    s3.extend(udp6(&[1; 64]));
    s3.extend(foreign(&[2; 64]));
    s3.extend(udp4(&[3; 64]));
    s3.extend(deliver(1));
    s3.extend(record(2, &[0]));
    s3.extend(record(3, &[20, 4]));
    s3.extend(record(4, &[6, 0, 0, 0, 1, 2, 3, 4]));
    s3.extend(record(5, &[200]));
    s3.extend(udp4(&[5; 300]));
    s3.extend(deliver(7));
    // The paths range: a probe request, a malformed probe, a CAND, a REPORT, an unused
    // ctype (paths draft 7).
    let probe = |data: &[u8]| record(10, data);
    let frame = |data: &[u8]| record(16, data);
    let mut s4 = Vec::new();
    let mut req = vec![1u8, 0, 0, 0];
    req.extend_from_slice(&[0x31; 8]);
    req.extend_from_slice(&[0; 36]);
    s4.extend(probe(&req));
    s4.extend(probe(&[3; 48]));
    let mut cand = vec![0u8, 1, 0, 0, 0, 1, 0, 0, 0];
    cand.extend_from_slice(&[1, 0]);
    cand.extend_from_slice(&[0; 10]);
    cand.extend_from_slice(&[0xff, 0xff, 198, 18, 9, 9, 0x10, 0x27]);
    s4.extend(frame(&cand));
    s4.extend(frame(&[3, 1, 0, 0, 0, 0xEE, 0xEE, 0xEE, 0xEE]));
    s4.extend(frame(&[2, 0, 0, 0, 0]));
    s4.extend(udp4(&[6; 64]));
    s4.extend(deliver(2));
    // Lane 1: packets A seals on lane 1, handed to B's lane 1, and one on lane 0 handed
    // to lane 1 too (a packet's lane is its lane byte).
    let lane1 = |data: &[u8]| record(48, data);
    let mut s5 = Vec::new();
    s5.extend(lane1(&[7; 200]));
    s5.extend(lane1(&[8; 200]));
    s5.extend(udp4(&[9; 200]));
    s5.extend(record(1, &[2, 1]));
    vec![s1, s2, s3, s4, s5]
}

/// Target 20.
pub fn targets() -> Vec<Target> {
    vec![Target {
        name: "dataplane_receive",
        what: "k5-net: datagrams into a data loop, opened, checked, coalesced and written; only what A sealed from its own address reaches the TUN, once, and all of it",
        run: dataplane_receive,
        seeds: dataplane_seeds,
        shape: Shape {
            fields: &[(0, 1), (1, 2), (3, 1), (4, 1)],
            lengths: &[3, 4, 7, 103, 1203],
            max_len: 16_384,
        },
        max_alloc: 256 * 1024 * 1024,
    }]
}
