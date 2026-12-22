//! Helpers shared by the data-loop tests: inner packets with checksums computed apart
//! from k5-net-io's, a stand-in TUN, a UDP forwarder between the two loops, and two
//! loops that know each other. Nothing here allocates once set up, unless it records.

#![allow(dead_code)]

use std::collections::VecDeque;
use std::io::{self, IoSlice};
use std::net::{IpAddr, SocketAddr, UdpSocket};

use k5net_daemon::Peer;
use k5net_daemon::dataplane::{Dataplane, Settings};
use k5net_daemon::keyfile::NodeKey;
use k5net_daemon::random::OsEntropy;
use k5net_io::{PacketSink, PacketSource, Split, VNET_HDR_LEN, VnetHdr};
use k5p::session::{Kind, Slot};
use k5p_crypto::RustCrypto;

/// The ones'-complement sum of the bytes of `parts` as one stream, folded as it goes.
pub fn ones_sum(parts: &[&[u8]]) -> u16 {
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

pub fn pseudo(src: &[u8], dst: &[u8], proto: u8, len: usize) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(src);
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

/// (IPv6, IP header length, protocol).
pub fn ip_info(p: &[u8]) -> (bool, usize, u8) {
    if p[0] >> 4 == 6 {
        (true, 40, p[6])
    } else {
        (false, usize::from(p[0] & 15) * 4, p[9])
    }
}

pub fn addrs(p: &[u8]) -> (&[u8], &[u8]) {
    if p[0] >> 4 == 6 {
        (&p[8..24], &p[24..40])
    } else {
        (&p[12..16], &p[16..20])
    }
}

/// Every checksum of a TCP or UDP packet verifies.
pub fn sums_ok(p: &[u8]) -> bool {
    let (v6, hl, proto) = ip_info(p);
    let (s, d) = addrs(p);
    let l4 = &p[hl..];
    (v6 || ones_sum(&[&p[..hl]]) == 0xffff)
        && ones_sum(&[&pseudo(s, d, proto, l4.len()), l4]) == 0xffff
}

/// Recomputes every checksum of a TCP or UDP packet.
pub fn fix(p: &mut [u8]) {
    let (v6, hl, proto) = ip_info(p);
    if !v6 {
        p[10] = 0;
        p[11] = 0;
        let c = !ones_sum(&[&p[..hl]]);
        p[10..12].copy_from_slice(&c.to_be_bytes());
    }
    let off = hl + if proto == 6 { 16 } else { 6 };
    p[off] = 0;
    p[off + 1] = 0;
    let (s, d) = addrs(p);
    let ps = pseudo(s, d, proto, p.len() - hl);
    let mut c = !ones_sum(&[&ps, &p[hl..]]);
    if proto == 17 && c == 0 {
        c = 0xffff;
    }
    p[off..off + 2].copy_from_slice(&c.to_be_bytes());
}

pub const ACK: u8 = 0x10;
pub const PSH: u8 = 0x08;

/// The inner addresses: A is .1 and ::1, B is .2 and ::2.
pub fn inner_of(a: bool, v6: bool) -> IpAddr {
    match (v6, a) {
        (false, true) => "198.18.0.1".parse().unwrap(),
        (false, false) => "198.18.0.2".parse().unwrap(),
        (true, true) => "2001:2:0:5::1".parse().unwrap(),
        (true, false) => "2001:2:0:5::2".parse().unwrap(),
    }
}

fn octets(a: IpAddr) -> Vec<u8> {
    match a {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    }
}

/// One flow's fixed fields.
#[derive(Clone, Debug)]
pub struct Flow {
    pub v6: bool,
    pub tcp: bool,
    pub src: Vec<u8>,
    pub dst: Vec<u8>,
    pub sport: u16,
    pub dport: u16,
    pub df: bool,
}

impl Flow {
    /// A flow from A to B (`a_to_b`) or back.
    pub fn new(v6: bool, tcp: bool, a_to_b: bool) -> Flow {
        Flow {
            v6,
            tcp,
            src: octets(inner_of(a_to_b, v6)),
            dst: octets(inner_of(!a_to_b, v6)),
            sport: 40000,
            dport: 443,
            df: true,
        }
    }

    pub fn ip_hlen(&self) -> usize {
        if self.v6 { 40 } else { 20 }
    }

    pub fn l4_hlen(&self) -> usize {
        if self.tcp { 20 } else { 8 }
    }

    /// A packet; `partial`: the L4 checksum holds only the pseudo-header sum.
    pub fn packet(&self, id: u16, seq: u32, flags: u8, payload: &[u8], partial: bool) -> Vec<u8> {
        let ip_hlen = self.ip_hlen();
        let l4_len = self.l4_hlen() + payload.len();
        let mut p = vec![0u8; ip_hlen];
        let proto = if self.tcp { 6 } else { 17 };
        if self.v6 {
            p[0] = 0x60;
            p[4..6].copy_from_slice(&(l4_len as u16).to_be_bytes());
            p[6] = proto;
            p[7] = 64;
            p[8..24].copy_from_slice(&self.src);
            p[24..40].copy_from_slice(&self.dst);
        } else {
            p[0] = 0x45;
            p[2..4].copy_from_slice(&((ip_hlen + l4_len) as u16).to_be_bytes());
            p[4..6].copy_from_slice(&id.to_be_bytes());
            p[6] = if self.df { 0x40 } else { 0 };
            p[8] = 64;
            p[9] = proto;
            p[12..16].copy_from_slice(&self.src);
            p[16..20].copy_from_slice(&self.dst);
        }
        let l4 = p.len();
        if self.tcp {
            let mut t = [0u8; 20];
            t[0..2].copy_from_slice(&self.sport.to_be_bytes());
            t[2..4].copy_from_slice(&self.dport.to_be_bytes());
            t[4..8].copy_from_slice(&seq.to_be_bytes());
            t[8..12].copy_from_slice(&1_000_000u32.to_be_bytes());
            t[12] = 5 << 4;
            t[13] = flags;
            t[14..16].copy_from_slice(&512u16.to_be_bytes());
            p.extend_from_slice(&t);
        } else {
            p.extend_from_slice(&self.sport.to_be_bytes());
            p.extend_from_slice(&self.dport.to_be_bytes());
            p.extend_from_slice(&(l4_len as u16).to_be_bytes());
            p.extend_from_slice(&[0, 0]);
        }
        p.extend_from_slice(payload);
        fix(&mut p);
        if partial {
            let off = l4 + if self.tcp { 16 } else { 6 };
            let c = ones_sum(&[&pseudo(&self.src, &self.dst, proto, l4_len)]);
            p[off..off + 2].copy_from_slice(&c.to_be_bytes());
        }
        p
    }

    /// One packet with a zero virtio header, as a TUN without offloads hands it over.
    pub fn read(&self, id: u16, seq: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
        let mut v = vec![0u8; VNET_HDR_LEN];
        v.extend_from_slice(&self.packet(id, seq, flags, payload, false));
        v
    }

    /// A TSO or USO super-packet as the kernel hands it to a TUN reader.
    pub fn super_packet(&self, id: u16, seq: u32, flags: u8, payload: &[u8], gso: u16) -> Vec<u8> {
        let gso_type: u8 = match (self.tcp, self.v6) {
            (true, false) => 1,
            (true, true) => 4,
            (false, _) => 5,
        };
        let mut v = vec![1u8, gso_type];
        let hlen = (self.ip_hlen() + self.l4_hlen()) as u16;
        let off: u16 = if self.tcp { 16 } else { 6 };
        for x in [hlen, gso, self.ip_hlen() as u16, off] {
            v.extend_from_slice(&x.to_ne_bytes());
        }
        v.extend_from_slice(&self.packet(id, seq, flags, payload, true));
        v
    }
}

/// The packets one TUN write carried: a super-packet cut back into its segments.
pub fn unpack(written: &[u8]) -> Vec<Vec<u8>> {
    let h = VnetHdr::parse(written).expect("a virtio header");
    let pkt = &written[VNET_HDR_LEN..];
    let s = Split::new(&h, pkt, 65535).expect("a packet the coalescer made splits");
    (0..s.count())
        .map(|i| {
            let mut b = vec![0u8; s.seg_len(i)];
            s.write(pkt, i, &mut b);
            b
        })
        .collect()
}

/// The L4 payload of a TCP or UDP packet, and its TCP sequence number.
pub fn payload(p: &[u8]) -> (u32, &[u8]) {
    let (_, hl, proto) = ip_info(p);
    if proto == 6 {
        let seq = u32::from_be_bytes(p[hl + 4..hl + 8].try_into().unwrap());
        (seq, &p[hl + usize::from(p[hl + 12] >> 4) * 4..])
    } else {
        (0, &p[hl + 8..])
    }
}

/// A TUN stand-in: queued reads, and every write kept, its parts joined.
#[derive(Default)]
pub struct FakeTun {
    pub input: VecDeque<Vec<u8>>,
    pub written: Vec<Vec<u8>>,
}

impl PacketSource for FakeTun {
    fn read_packet(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let p = self.input.pop_front().ok_or(io::ErrorKind::WouldBlock)?;
        buf[..p.len()].copy_from_slice(&p);
        Ok(p.len())
    }
}

impl PacketSink for FakeTun {
    fn write_packet(&mut self, parts: &[IoSlice<'_>]) -> io::Result<usize> {
        let b: Vec<u8> = parts.iter().flat_map(|p| p.iter().copied()).collect();
        let n = b.len();
        self.written.push(b);
        Ok(n)
    }
}

impl FakeTun {
    /// Every inner packet written so far, super-packets cut back into segments, and the
    /// writes forgotten.
    pub fn take(&mut self) -> Vec<Vec<u8>> {
        self.written.drain(..).flat_map(|w| unpack(&w)).collect()
    }

    /// Every packet written so far, each written alone with a zero virtio header (ICMP,
    /// fragments), and the writes forgotten.
    pub fn take_raw(&mut self) -> Vec<Vec<u8>> {
        self.written
            .drain(..)
            .map(|w| {
                assert_eq!(w[..VNET_HDR_LEN], [0; VNET_HDR_LEN], "written alone");
                w[VNET_HDR_LEN..].to_vec()
            })
            .collect()
    }
}

/// A UDP forwarder between the two loops' sockets: each loop reaches the other through
/// it, so every datagram passes through it, and the test can keep, replay, change or
/// drop one. It allocates nothing unless `keep` is set.
pub struct Proxy {
    pub sock: UdpSocket,
    pub a: SocketAddr,
    pub b: SocketAddr,
    /// Keep a copy of each transport packet (type 6) from A to B.
    pub keep: bool,
    pub kept: Vec<Vec<u8>>,
    /// Keep A's transport packets to B and don't forward them (the test hands them over
    /// itself); everything else goes on.
    pub capture: bool,
    /// Keep A's relay envelopes to B (first byte `0x08`: A is a hub) and don't forward
    /// them (the test hands them over itself); everything else goes on.
    pub capture_relay: bool,
    /// Keep a copy of each relay envelope (first byte `0x08`) from B to A, forwarded as
    /// usual, in `kept_from_b`.
    pub keep_from_b: bool,
    /// Keep a copy of every transport packet from A to B whatever its first byte's high
    /// bits (its type, the low three, is 6), forwarded as usual, in `kept_transport`.
    pub keep_transport: bool,
    pub kept_transport: Vec<Vec<u8>>,
    /// As `keep_transport`, and not forwarded: the test hands it on itself.
    pub capture_transport: bool,
    pub kept_from_b: Vec<Vec<u8>>,
    /// Drop everything, both ways: the path through this forwarder is cut.
    pub cut: bool,
    /// While cut, still keep a copy of each transport packet from A to B in `kept`
    /// (a test can hand one over later, as if it had been held up on the way).
    pub keep_cut: bool,
    /// Drop every datagram longer than this, both ways (0: none): a link whose MTU is
    /// this plus the IPv4 and UDP headers, with "don't fragment" set.
    pub max_len: usize,
    /// Datagrams dropped for their length.
    pub too_long: u64,
    /// Drop one in this many of A's transport packets to B that are longer than 600
    /// bytes and not probes (0: none): loss on A's data, and nothing else.
    pub drop_data_every: u64,
    /// Drop every transport packet from B (type 6, not a probe) longer than this (0:
    /// none): the large control frames one machine sends, such as a pair-key exchange's
    /// `PK2` (K5P §8.2), while its small data and frames go on.
    pub drop_long_from_b: usize,
    data_seen: u64,
    buf: Box<[u8]>,
    pub forwarded: u64,
    /// Datagrams received from A and from B, and sent to A and to B (injected ones too).
    pub from_a: u64,
    pub from_b: u64,
    pub to_a: u64,
    pub to_b: u64,
    /// Datagrams dropped while cut, or captured.
    pub dropped: u64,
    /// Datagrams received from A and from B by their first byte (K5P §4's type: 1 INIT,
    /// 2 RESP, 3 cookie reply, 4 CONF, 5 fragment, 6 transport, 7 cookie request), cut or
    /// not: what each put on the wire.
    pub types_from_a: [u64; 8],
    pub types_from_b: [u64; 8],
    /// Relay envelopes (first byte `0x08`) from B, by the K5P type of the packet inside
    /// (its first byte, after the envelope's 10, low three bits), cut or not; and of
    /// those, the transport packets that are not probes (`flags` bit 2 clear): data and
    /// control frames.
    pub relayed_from_b: [u64; 8],
    pub relayed_data_from_b: u64,
    /// Of those from B, the initiator's handshake messages: INITs, cookie requests and
    /// INIT fragments (not a responder's RESP fragments).
    pub relayed_init_from_b: u64,
    /// The same of relay envelopes from A.
    pub relayed_from_a: [u64; 8],
    /// Keep a copy of each relay envelope from A to B, forwarded as usual, in
    /// `kept_relayed_from_a`.
    pub keep_relayed_from_a: bool,
    pub kept_relayed_from_a: Vec<Vec<u8>>,
    /// Drop every relay envelope from A to B whose packet inside is a transport packet
    /// that is not a probe: a box on the leg that passes probes and drops the rest (relay
    /// §11, EB6).
    pub drop_relayed_data_to_b: bool,
    /// Drop every relay envelope from A to B, probes too: a relayed path to B through A
    /// (a hub) that never validates, while A's own session packets to B go on.
    pub drop_relayed_to_b: bool,
    /// While set, the `receiver_index` (bytes 4 to 8) of every transport packet from B
    /// (first byte 6, not in an envelope): which of A's sessions it is for.
    pub keep_index_from_b: bool,
    pub index_from_b: Vec<u32>,
    /// Hold every datagram this many milliseconds of the clock [`Proxy::pump_at`] is
    /// given (0: none): a slow link, each way.
    pub delay_ms: u64,
    held: std::collections::VecDeque<(u64, SocketAddr, Vec<u8>)>,
    clock: u64,
    /// Path probes from B outside an envelope (a transport packet with `flags` bit 2):
    /// B's requests and responses on its session with A itself, cut or not.
    pub probes_from_b: u64,
}

impl Proxy {
    pub fn new() -> Proxy {
        Self::at(0)
    }

    /// A forwarder on loopback port `port` (0: any).
    pub fn at(port: u16) -> Proxy {
        let sock = UdpSocket::bind(("127.0.0.1", port)).unwrap();
        sock.set_nonblocking(true).unwrap();
        let none: SocketAddr = "127.0.0.1:9".parse().unwrap();
        Proxy {
            sock,
            a: none,
            b: none,
            keep: false,
            kept: Vec::new(),
            capture: false,
            capture_relay: false,
            keep_from_b: false,
            keep_transport: false,
            kept_transport: Vec::new(),
            capture_transport: false,
            kept_from_b: Vec::new(),
            cut: false,
            keep_cut: false,
            max_len: 0,
            too_long: 0,
            drop_data_every: 0,
            drop_long_from_b: 0,
            data_seen: 0,
            types_from_a: [0; 8],
            types_from_b: [0; 8],
            relayed_from_b: [0; 8],
            relayed_from_a: [0; 8],
            keep_relayed_from_a: false,
            kept_relayed_from_a: Vec::new(),
            relayed_data_from_b: 0,
            relayed_init_from_b: 0,
            drop_relayed_data_to_b: false,
            drop_relayed_to_b: false,
            keep_index_from_b: false,
            index_from_b: Vec::new(),
            delay_ms: 0,
            held: std::collections::VecDeque::new(),
            clock: 0,
            probes_from_b: 0,
            buf: vec![0u8; 65536].into_boxed_slice(),
            forwarded: 0,
            from_a: 0,
            from_b: 0,
            to_a: 0,
            to_b: 0,
            dropped: 0,
        }
    }

    pub fn addr(&self) -> SocketAddr {
        self.sock.local_addr().unwrap()
    }

    /// Forwards everything waiting.
    /// [`pump`](Self::pump) at `now` of the test's clock: what [`delay_ms`](Self::delay_ms)
    /// held and is due goes on first.
    pub fn pump_at(&mut self, now: u64) {
        self.clock = now;
        while self.held.front().is_some_and(|h| h.0 <= now) {
            let (_, to, bytes) = self.held.pop_front().unwrap();
            self.sock.send_to(&bytes, to).unwrap();
            self.forwarded += 1;
        }
        self.pump();
    }

    pub fn pump(&mut self) {
        loop {
            let (n, from) = match self.sock.recv_from(&mut self.buf) {
                Ok(r) => r,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return,
                Err(e) => panic!("proxy receive: {e}"),
            };
            let ty = usize::from(self.buf[0] & 7);
            // A relay envelope's packet: its K5P type and whether it is a probe.
            let inner = (self.buf[0] == 0x08 && n > 11)
                .then(|| (usize::from(self.buf[10] & 7), self.buf[11] & 4 != 0));
            if from == self.a {
                self.types_from_a[ty] += 1;
                if let Some((t, _)) = inner {
                    self.relayed_from_a[t] += 1;
                    if self.keep_relayed_from_a {
                        self.kept_relayed_from_a.push(self.buf[..n].to_vec());
                    }
                }
            } else if from == self.b {
                self.types_from_b[ty] += 1;
                if self.buf[0] & 7 == 6 && n > 1 && self.buf[1] & 4 != 0 {
                    self.probes_from_b += 1;
                }
                if self.keep_index_from_b && self.buf[0] & 7 == 6 && n >= 8 {
                    self.index_from_b.push(u32::from_le_bytes([
                        self.buf[4],
                        self.buf[5],
                        self.buf[6],
                        self.buf[7],
                    ]));
                }
                if let Some((t, probe)) = inner {
                    self.relayed_from_b[t] += 1;
                    if t == 6 && !probe {
                        self.relayed_data_from_b += 1;
                    }
                    if t == 1 || t == 7 || (t == 5 && n > 12 && self.buf[12] == 1) {
                        self.relayed_init_from_b += 1;
                    }
                }
            }
            if self.max_len > 0 && n > self.max_len && (from == self.a || from == self.b) {
                self.too_long += 1;
                if from == self.a {
                    self.from_a += 1;
                } else {
                    self.from_b += 1;
                }
                continue;
            }
            let to = if from == self.a {
                self.from_a += 1;
                if self.cut {
                    if self.keep_cut && self.buf[0] == 6 {
                        self.kept.push(self.buf[..n].to_vec());
                    }
                    self.dropped += 1;
                    continue;
                }
                // A transport packet's `flags` byte (offset 1) has bit 2 for a probe.
                if self.drop_data_every > 0 && self.buf[0] == 6 && n > 600 && self.buf[1] & 4 == 0 {
                    self.data_seen += 1;
                    if self.data_seen.is_multiple_of(self.drop_data_every) {
                        self.dropped += 1;
                        continue;
                    }
                }
                if self.drop_relayed_to_b && inner.is_some() {
                    self.dropped += 1;
                    continue;
                }
                if self.drop_relayed_data_to_b && inner.is_some_and(|(t, probe)| t == 6 && !probe) {
                    self.dropped += 1;
                    continue;
                }
                if self.capture_relay && self.buf[0] == 0x08 {
                    self.kept.push(self.buf[..n].to_vec());
                    self.dropped += 1;
                    continue;
                }
                if (self.keep_transport || self.capture_transport) && self.buf[0] & 7 == 6 {
                    self.kept_transport.push(self.buf[..n].to_vec());
                    if self.capture_transport {
                        self.dropped += 1;
                        continue;
                    }
                }
                if (self.keep || self.capture) && self.buf[0] == 6 {
                    self.kept.push(self.buf[..n].to_vec());
                    if self.capture {
                        self.dropped += 1;
                        continue;
                    }
                }
                self.to_b += 1;
                self.b
            } else if from == self.b {
                self.from_b += 1;
                if self.keep_from_b && self.buf[0] == 0x08 {
                    self.kept_from_b.push(self.buf[..n].to_vec());
                }
                if self.cut
                    || (self.drop_long_from_b > 0
                        && self.buf[0] == 6
                        && self.buf[1] & 4 == 0
                        && n > self.drop_long_from_b)
                {
                    self.dropped += 1;
                    continue;
                }
                self.to_a += 1;
                self.a
            } else {
                continue;
            };
            if self.delay_ms > 0 {
                self.held
                    .push_back((self.clock + self.delay_ms, to, self.buf[..n].to_vec()));
                continue;
            }
            self.sock.send_to(&self.buf[..n], to).unwrap();
            self.forwarded += 1;
        }
    }

    /// Sends `bytes` to B as if A had.
    pub fn inject_to_b(&mut self, bytes: &[u8]) {
        self.sock.send_to(bytes, self.b).unwrap();
        self.to_b += 1;
    }

    /// Sends `bytes` to A as if B had: from this forwarder's address, where A sees B.
    pub fn inject_to_a(&mut self, bytes: &[u8]) {
        self.sock.send_to(bytes, self.a).unwrap();
        self.to_a += 1;
    }
}

pub type Loop<T> = Dataplane<T, OsEntropy>;

/// Two loops that know each other through one or two [`Proxy`]s (two paths), on
/// loopback, and the clock.
///
/// On loopback every socket has the same IP address, and the path rules compare IP
/// addresses, so each loop is given an address map (`Dataplane::set_address_map`): A is
/// 198.19.0.1 and B 198.19.0.2, at the real ports; each sees the other at the forwarders'
/// ports.
pub struct World<T> {
    pub a: Loop<T>,
    pub b: Loop<T>,
    pub a_id: [u8; 16],
    pub b_id: [u8; 16],
    pub proxy: Proxy,
    /// The second path, if there is one.
    pub proxy2: Option<Proxy>,
    pub now: u64,
    /// After each step, poll on (at the same instant) until every datagram sent has been
    /// received ([`World::catch_up`]). On by default; a test that counts passes turns it
    /// off.
    pub sync: bool,
    /// The loops send to each other's sockets directly, with no forwarder between them
    /// ([`World::direct`]): what crosses keeps its outer TOS, which a forwarder loses.
    pub direct: bool,
    /// Each machine's key, A's and B's (what a restart starts from).
    pub key_a: Option<NodeKey>,
    pub key_b: Option<NodeKey>,
    /// What A was made with, for [`World::restart_a`].
    settings: Settings,
    path_size: usize,
}

pub const NETWORK: [u8; 32] = [7; 32];

/// The path address of machine A (`a`) or B at `port`.
pub fn path_addr(a: bool, port: u16) -> SocketAddr {
    let ip = if a { [198, 19, 0, 1] } else { [198, 19, 0, 2] };
    SocketAddr::from((ip, port))
}

fn peer(key: &NodeKey, at: &[SocketAddr], a: bool, path_size: usize) -> Peer {
    let p = RustCrypto;
    Peer {
        id: key.peer_id,
        static_key: key.static_public(&p),
        kem_key: Box::new(key.kem(&p).ek),
        endpoint: at[0],
        also: at[1..].to_vec(),
        inner: vec![inner_of(a, false), inner_of(a, true)],
        path_size,
    }
}

impl<T: PacketSource + PacketSink> World<T> {
    /// Two loops over `tun_a` and `tun_b`, with paths of up to `path_size` both ways,
    /// through one forwarder.
    pub fn new(tun_a: T, tun_b: T, path_size: usize, settings: Settings) -> World<T> {
        Self::with_paths(tun_a, tun_b, path_size, settings, 1)
    }

    /// The same through `paths` forwarders (1 or 2): each is a path of its own.
    pub fn with_paths(
        tun_a: T,
        tun_b: T,
        path_size: usize,
        settings: Settings,
        paths: usize,
    ) -> World<T> {
        let (ka, kb) = (NodeKey::generate().unwrap(), NodeKey::generate().unwrap());
        Self::of_keys(tun_a, tun_b, path_size, settings, paths, ka, kb, None)
    }

    /// The same from these keys (a key file's, next keys and all), B's record of A naming
    /// `a_as_seen` (a static key and a KEM key) instead of A's current ones if given: a
    /// roster that has applied A's binding while A's loop has not.
    #[allow(clippy::too_many_arguments)]
    pub fn of_keys(
        tun_a: T,
        tun_b: T,
        path_size: usize,
        settings: Settings,
        paths: usize,
        ka: NodeKey,
        kb: NodeKey,
        a_as_seen: Option<([u8; 32], Box<[u8; k5p_crypto::KEM_EK_LEN]>)>,
    ) -> World<T> {
        let lo = ["127.0.0.1:0".parse().unwrap()];
        let mut proxy = Proxy::new();
        let mut proxy2 = (paths > 1).then(Proxy::new);
        let ports: Vec<u16> = std::iter::once(&proxy)
            .chain(proxy2.iter())
            .map(|p| p.addr().port())
            .collect();
        let b_at: Vec<SocketAddr> = ports.iter().map(|p| path_addr(false, *p)).collect();
        let a_at: Vec<SocketAddr> = ports.iter().map(|p| path_addr(true, *p)).collect();
        let mut a = Dataplane::new(
            &ka,
            settings.clone(),
            tun_a,
            &lo,
            vec![peer(&kb, &b_at, false, path_size)],
            OsEntropy,
            0,
        )
        .unwrap();
        let mut a_peer = peer(&ka, &a_at, true, path_size);
        if let Some((s, ek)) = a_as_seen {
            a_peer.static_key = s;
            a_peer.kem_key = ek;
        }
        let mut b = Dataplane::new(
            &kb,
            settings.clone(),
            tun_b,
            &lo,
            vec![a_peer],
            OsEntropy,
            0,
        )
        .unwrap();
        let (ra, rb) = (a.local_addrs()[0], b.local_addrs()[0]);
        for p in std::iter::once(&mut proxy).chain(proxy2.iter_mut()) {
            p.a = ra;
            p.b = rb;
        }
        let real: Vec<SocketAddr> = std::iter::once(&proxy)
            .chain(proxy2.iter())
            .map(Proxy::addr)
            .collect();
        let mut map_a = vec![(ra, path_addr(true, ra.port()))];
        let mut map_b = vec![(rb, path_addr(false, rb.port()))];
        for (r, port) in real.iter().zip(&ports) {
            map_a.push((*r, path_addr(false, *port)));
            map_b.push((*r, path_addr(true, *port)));
        }
        a.set_address_map(map_a, 0);
        b.set_address_map(map_b, 0);
        World {
            a,
            b,
            a_id: ka.peer_id,
            b_id: kb.peer_id,
            proxy,
            proxy2,
            now: 0,
            sync: true,
            direct: false,
            key_a: Some(ka),
            key_b: Some(kb),
            settings,
            path_size,
        }
    }

    /// B as A's loop was given it (`a` false), or A as B's was: to add it again after a
    /// `Forget`.
    pub fn peer_of(&self, a: bool) -> Peer {
        let key = if a { &self.key_a } else { &self.key_b };
        let key = key.as_ref().expect("the machine's key");
        let at: Vec<SocketAddr> = std::iter::once(&self.proxy)
            .chain(self.proxy2.iter())
            .map(|p| path_addr(a, p.addr().port()))
            .collect();
        peer(key, &at, a, self.path_size)
    }

    /// A restarts: its loop is dropped (a process gone) and made again from `key`, as a
    /// daemon makes it from its key file (the static key, and the pair keys it holds),
    /// with a new socket and a new TUN, at the same clock. B goes on as it was. Not for a
    /// [`World::direct`] world.
    pub fn restart_a(&mut self, key: &NodeKey, tun: T) {
        let kb = self.key_b.as_ref().expect("B's key");
        let ports: Vec<u16> = std::iter::once(&self.proxy)
            .chain(self.proxy2.iter())
            .map(|p| p.addr().port())
            .collect();
        let b_at: Vec<SocketAddr> = ports.iter().map(|p| path_addr(false, *p)).collect();
        let lo = ["127.0.0.1:0".parse().unwrap()];
        let mut a = Dataplane::new(
            key,
            self.settings.clone(),
            tun,
            &lo,
            vec![peer(kb, &b_at, false, self.path_size)],
            OsEntropy,
            self.now,
        )
        .unwrap();
        let ra = a.local_addrs()[0];
        let mut map_a = vec![(ra, path_addr(true, ra.port()))];
        for p in std::iter::once(&mut self.proxy).chain(self.proxy2.iter_mut()) {
            p.a = ra;
            // The new loop's socket counts from 0: so do the forwarder's counts of what
            // it carried to and from A ([`World::catch_up`] compares them), else every
            // step would wait out its second for datagrams the old loop took.
            p.from_a = 0;
            p.to_a = 0;
            map_a.push((p.addr(), path_addr(false, p.addr().port())));
        }
        a.set_address_map(map_a, self.now);
        self.a = a;
    }

    /// Two loops whose paths go straight to each other's sockets, with no forwarder (the
    /// forwarder of [`World::new`] exists but carries nothing): so the outer TOS each
    /// datagram is sent with arrives with it.
    pub fn direct(tun_a: T, tun_b: T, path_size: usize, settings: Settings) -> World<T> {
        let mut w = Self::new(tun_a, tun_b, path_size, settings);
        let (ra, rb) = (w.a.local_addrs()[0], w.b.local_addrs()[0]);
        let pa = path_addr(true, ra.port());
        let pb = path_addr(false, rb.port());
        // Each sees the other at the other's own socket. The peers' addresses were the
        // forwarder's path address: map that one to the real socket too.
        let fwd = w.proxy.addr().port();
        w.a.set_address_map(vec![(ra, pa), (rb, path_addr(false, fwd))], 0);
        w.b.set_address_map(vec![(rb, pb), (ra, path_addr(true, fwd))], 0);
        w.direct = true;
        w
    }

    /// One pass of each loop, the forwarders after each; then, if `sync`, [`catch_up`].
    ///
    /// [`catch_up`]: World::catch_up
    pub fn step(&mut self) {
        self.pass();
        if self.sync {
            self.catch_up();
        }
    }

    /// The forwarders forward what is waiting, and nothing else runs.
    pub fn pass_only(&mut self) {
        self.pump();
    }

    fn pump(&mut self) {
        self.proxy.pump();
        if let Some(p) = self.proxy2.as_mut() {
            p.pump();
        }
    }

    fn pass(&mut self) {
        self.a.poll(self.now).unwrap();
        self.pump();
        self.b.poll(self.now).unwrap();
        self.pump();
    }

    /// Polls both loops and the forwarders again, at the same instant, until every
    /// datagram each loop sent has reached a forwarder and every one a forwarder sent has
    /// reached its loop (at most 1 s; the test's own checks then decide). On Linux
    /// loopback hands a datagram over at once, so this costs nothing; on macOS it does so
    /// a moment later, and a test that expects a packet across in one step would race it.
    pub fn catch_up(&mut self) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(1);
        loop {
            let sent = |l: &Loop<T>| l.udp_stats().0.map_or(0, |s| s.sent);
            let got = |l: &Loop<T>| l.udp_stats().0.map_or(0, |s| s.received);
            let sum = |f: fn(&Proxy) -> u64| f(&self.proxy) + self.proxy2.as_ref().map_or(0, f);
            let done = if self.direct {
                got(&self.b) >= sent(&self.a) && got(&self.a) >= sent(&self.b)
            } else {
                sum(|p| p.from_a) >= sent(&self.a)
                    && sum(|p| p.from_b) >= sent(&self.b)
                    && got(&self.a) >= sum(|p| p.to_a)
                    && got(&self.b) >= sum(|p| p.to_b)
            };
            if done || std::time::Instant::now() > deadline {
                return;
            }
            std::thread::sleep(std::time::Duration::from_micros(100));
            self.pass();
        }
    }

    /// `n` passes, the clock moving `ms` before each.
    pub fn run(&mut self, n: usize, ms: u64) {
        for _ in 0..n {
            self.now += ms;
            self.step();
        }
    }

    /// Both ends have a normal session as current.
    pub fn normal(&self) -> bool {
        let n = |l: &Loop<T>, p: &[u8; 16]| {
            matches!(
                l.endpoint().session(p, Slot::Current),
                Some((_, Kind::Normal))
            )
        };
        n(&self.a, &self.b_id) && n(&self.b, &self.a_id)
    }

    /// Both ends have a Validated direct path to the other.
    pub fn paths_ready(&self) -> bool {
        self.a.path_ready(&self.b_id, self.now) && self.b.path_ready(&self.a_id, self.now)
    }

    /// A starts the handshake, and the loops run (1 ms a pass, at most 30 s of the
    /// clock) until both have a normal session (first a restricted one, then the pair-key
    /// exchange, then a session under the new pair key, `spec/k5p-v1.md` §8.5) and a
    /// Validated direct path to each other (`spec/k5p-paths-v1.md` §3).
    pub fn establish(&mut self) {
        self.a.connect(&self.b_id, self.now).unwrap();
        let until = self.now + 30_000;
        while !(self.normal() && self.paths_ready()) {
            assert!(
                self.now < until,
                "no normal session and validated paths after 30 s: A {:?} {:?} B {:?} {:?}",
                self.a.stats(),
                self.a.path_stats(),
                self.b.stats(),
                self.b.path_stats()
            );
            self.run(1, 1);
        }
        // Let the last ACKs and the restricted session's end settle.
        self.run(50, 1);
    }
}

/// A loopback address whose port and the `n - 1` after it are free now (lane `l`'s
/// socket goes at the first plus `l`, the static peers' convention).
pub fn free_ports(n: usize) -> SocketAddr {
    // Below every system's ephemeral range (Linux 32768-60999, macOS 49152-65535), so no
    // socket bound to port 0 anywhere can be handed one of them between this probe and
    // the lanes' own binds; and each call in this process takes the next block, so two
    // tests running at once never pick the same ports (seen: AddrInUse on lane 1).
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let start = (std::process::id() % 1000) * 10;
    for _ in 0..200 {
        let off = NEXT.fetch_add(n as u32, std::sync::atomic::Ordering::Relaxed);
        let base = (20_000 + (start + off) % 12_000) as u16;
        let all: Vec<_> = (0..n)
            .map(|l| UdpSocket::bind(("127.0.0.1", base + l as u16)))
            .collect();
        if all.iter().all(Result::is_ok) {
            return SocketAddr::from(([127, 0, 0, 1], base));
        }
    }
    panic!("no {n} consecutive free ports on loopback");
}

/// Two machines of several lanes each, straight between their sockets (lane `l` of each
/// at its first port plus `l`), stepped on one thread: each pass polls every lane of A,
/// then every lane of B. On loopback every socket shares one IP, so each machine is given
/// one of its own by an address map, as [`World`] does.
pub struct Lanes<T> {
    pub a: Vec<Loop<T>>,
    pub b: Vec<Loop<T>>,
    pub a_id: [u8; 16],
    pub b_id: [u8; 16],
    pub now: u64,
}

impl<T: PacketSource + PacketSink> Lanes<T> {
    /// A with `na` lanes and B with `nb` (each `Settings::lanes` set to its count), each
    /// lane over a TUN `tun()` makes.
    pub fn new(
        na: usize,
        nb: usize,
        path_size: usize,
        settings: Settings,
        mut tun: impl FnMut() -> T,
    ) -> Lanes<T> {
        let (ka, kb) = (NodeKey::generate().unwrap(), NodeKey::generate().unwrap());
        let (ra, rb) = (free_ports(na), free_ports(nb));
        let at = |base: SocketAddr, l: usize| SocketAddr::new(base.ip(), base.port() + l as u16);
        let mut sa = settings.clone();
        sa.lanes = na as u8;
        let mut sb = settings;
        sb.lanes = nb as u8;
        let mut a0 = Dataplane::new(
            &ka,
            sa,
            tun(),
            &[ra],
            vec![peer(&kb, &[path_addr(false, rb.port())], false, path_size)],
            OsEntropy,
            0,
        )
        .unwrap();
        let mut b0 = Dataplane::new(
            &kb,
            sb,
            tun(),
            &[rb],
            vec![peer(&ka, &[path_addr(true, ra.port())], true, path_size)],
            OsEntropy,
            0,
        )
        .unwrap();
        let mut a = Vec::new();
        for l in 1..na {
            a.push(a0.add_lane(tun(), &[at(ra, l)], 0).unwrap());
        }
        let mut b = Vec::new();
        for l in 1..nb {
            b.push(b0.add_lane(tun(), &[at(rb, l)], 0).unwrap());
        }
        let mut map = Vec::new();
        for l in 0..na.max(nb) {
            let (x, y) = (at(ra, l), at(rb, l));
            map.push((x, path_addr(true, x.port())));
            map.push((y, path_addr(false, y.port())));
        }
        a0.set_address_map(map.clone(), 0);
        b0.set_address_map(map, 0);
        a.insert(0, a0);
        b.insert(0, b0);
        Lanes {
            a,
            b,
            a_id: ka.peer_id,
            b_id: kb.peer_id,
            now: 0,
        }
    }

    /// One pass of every lane, then a moment for loopback to hand datagrams over.
    pub fn step(&mut self) {
        for l in self.a.iter_mut().chain(self.b.iter_mut()) {
            l.poll(self.now).unwrap();
        }
    }

    /// `n` passes, the clock moving `ms` before each, each pass repeated at the same
    /// instant until nothing moves (loopback hands a datagram over at once on Linux, a
    /// moment later on macOS).
    pub fn run(&mut self, n: usize, ms: u64) {
        for _ in 0..n {
            self.now += ms;
            for _ in 0..50 {
                let before: u64 = self.received();
                self.step();
                if self.received() == before && !self.in_flight() {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_micros(50));
            }
        }
    }

    fn received(&self) -> u64 {
        self.a
            .iter()
            .chain(self.b.iter())
            .map(|l| l.udp_stats().0.map_or(0, |s| s.received))
            .sum()
    }

    fn in_flight(&self) -> bool {
        let sent: u64 = self
            .a
            .iter()
            .chain(self.b.iter())
            .map(|l| l.udp_stats().0.map_or(0, |s| s.sent))
            .sum();
        sent > self.received()
    }

    /// Lane `lane` of A has a Validated direct path of its own to B (or of B to A).
    pub fn lane_ready(&self, a_side: bool, lane: u8) -> bool {
        let (l, peer) = if a_side {
            (&self.a[0], &self.b_id)
        } else {
            (&self.b[0], &self.a_id)
        };
        l.paths_of(peer, self.now).iter().any(|v| {
            v.lane == lane
                && v.table == k5net_path::Table::Pair
                && matches!(v.via, k5net_path::Via::Direct { .. })
                && v.state == k5net_path::State::Validated
        })
    }

    /// A starts the handshake, and the lanes run until both have a normal session and
    /// every lane of the smaller count has its own Validated path both ways (at most
    /// 30 s of the clock). Every 10 ms `poke` is given each lane's TUN (A's, then B's) to
    /// make a packet: paths are probed only while the session has traffic (paths §3).
    pub fn establish_with(&mut self, mut poke: impl FnMut(&mut T, bool, usize)) {
        self.a[0].connect(&self.b_id, self.now).unwrap();
        let n = self.a.len().min(self.b.len()) as u8;
        let until = self.now + 30_000;
        loop {
            let normal = |l: &Loop<T>, p: &[u8; 16]| {
                matches!(
                    l.endpoint().session(p, Slot::Current),
                    Some((_, Kind::Normal))
                )
            };
            let up = normal(&self.a[0], &self.b_id)
                && normal(&self.b[0], &self.a_id)
                && (0..n).all(|l| self.lane_ready(true, l) && self.lane_ready(false, l));
            if up {
                break;
            }
            if self.now.is_multiple_of(10) {
                for (l, lane) in self.a.iter_mut().enumerate() {
                    poke(lane.tun_mut(), true, l);
                }
                for (l, lane) in self.b.iter_mut().enumerate() {
                    poke(lane.tun_mut(), false, l);
                }
            }
            assert!(
                self.now < until,
                "lanes not up after 30 s: A {:?} {:?} B {:?}",
                self.a[0].stats(),
                self.a[0].paths_of(&self.b_id, self.now),
                self.b[0].paths_of(&self.a_id, self.now)
            );
            self.run(1, 1);
        }
        self.run(50, 1);
    }
}

impl Lanes<FakeTun> {
    /// [`Lanes::establish_with`], each lane making a small UDP packet of a flow of its own
    /// (port 9) every 10 ms; what they carried is taken from every TUN at the end.
    pub fn establish(&mut self) {
        self.establish_with(|tun, a_to_b, lane| {
            let mut f = Flow::new(false, false, a_to_b);
            f.sport = 9;
            f.dport = 9;
            tun.input.push_back(f.read(lane as u16, 0, 0, &[0; 32]));
        });
        self.run(20, 10);
        for l in self.a.iter_mut().chain(self.b.iter_mut()) {
            l.tun_mut().take();
        }
    }
}

/// Two machines of `n` lanes each, lane `l` of each reaching lane `l` of the other only
/// through a forwarder of its own (`proxies[l]`), so that a test can cut one lane's path
/// alone, or hold up what is sent on it. Stepped on one thread as [`Lanes`] is.
pub struct ProxiedLanes<T> {
    pub a: Vec<Loop<T>>,
    pub b: Vec<Loop<T>>,
    pub proxies: Vec<Proxy>,
    pub a_id: [u8; 16],
    pub b_id: [u8; 16],
    pub now: u64,
}

impl<T: PacketSource + PacketSink> ProxiedLanes<T> {
    /// A and B with `n` lanes each (`Settings::lanes` set to it), each lane over a TUN
    /// `tun()` makes. Lane `l`'s forwarder is at the forwarders' first port plus `l`,
    /// where each side's static peer convention puts the other's lane `l`.
    pub fn new(n: usize, path_size: usize, settings: Settings, mut tun: impl FnMut() -> T) -> Self {
        let (ka, kb) = (NodeKey::generate().unwrap(), NodeKey::generate().unwrap());
        let (ra, rb, rp) = (free_ports(n), free_ports(n), free_ports(n));
        let at = |base: SocketAddr, l: usize| SocketAddr::new(base.ip(), base.port() + l as u16);
        let mut sa = settings.clone();
        sa.lanes = n as u8;
        let mut sb = settings;
        sb.lanes = n as u8;
        let mut a0 = Dataplane::new(
            &ka,
            sa,
            tun(),
            &[ra],
            vec![peer(&kb, &[path_addr(false, rp.port())], false, path_size)],
            OsEntropy,
            0,
        )
        .unwrap();
        let mut b0 = Dataplane::new(
            &kb,
            sb,
            tun(),
            &[rb],
            vec![peer(&ka, &[path_addr(true, rp.port())], true, path_size)],
            OsEntropy,
            0,
        )
        .unwrap();
        let mut a = Vec::new();
        let mut b = Vec::new();
        for l in 1..n {
            a.push(a0.add_lane(tun(), &[at(ra, l)], 0).unwrap());
            b.push(b0.add_lane(tun(), &[at(rb, l)], 0).unwrap());
        }
        let mut proxies = Vec::new();
        let (mut map_a, mut map_b) = (Vec::new(), Vec::new());
        for l in 0..n {
            let mut p = Proxy::at(at(rp, l).port());
            p.a = at(ra, l);
            p.b = at(rb, l);
            map_a.push((p.a, path_addr(true, p.a.port())));
            map_a.push((p.addr(), path_addr(false, p.addr().port())));
            map_b.push((p.b, path_addr(false, p.b.port())));
            map_b.push((p.addr(), path_addr(true, p.addr().port())));
            proxies.push(p);
        }
        a0.set_address_map(map_a, 0);
        b0.set_address_map(map_b, 0);
        a.insert(0, a0);
        b.insert(0, b0);
        ProxiedLanes {
            a,
            b,
            proxies,
            a_id: ka.peer_id,
            b_id: kb.peer_id,
            now: 0,
        }
    }

    fn sum(&self, f: fn(&Proxy) -> u64) -> u64 {
        self.proxies.iter().map(f).sum()
    }

    fn sent(l: &[Loop<T>]) -> u64 {
        l.iter()
            .map(|x| x.udp_stats().0.map_or(0, |s| s.sent))
            .sum()
    }

    fn got(l: &[Loop<T>]) -> u64 {
        l.iter()
            .map(|x| x.udp_stats().0.map_or(0, |s| s.received))
            .sum()
    }

    fn pump(&mut self) {
        for p in &mut self.proxies {
            p.pump();
        }
    }

    /// Every lane of A, the forwarders, every lane of B, the forwarders; repeated at the
    /// same instant until every datagram sent has reached a forwarder and every one a
    /// forwarder sent has reached its loop, and nothing more moves (at most 50 rounds).
    pub fn step(&mut self) {
        for _ in 0..50 {
            let before = (
                Self::got(&self.a) + Self::got(&self.b),
                self.sum(|p| p.forwarded),
            );
            for l in &mut self.a {
                l.poll(self.now).unwrap();
            }
            self.pump();
            for l in &mut self.b {
                l.poll(self.now).unwrap();
            }
            self.pump();
            let settled = self.sum(|p| p.from_a) >= Self::sent(&self.a)
                && self.sum(|p| p.from_b) >= Self::sent(&self.b)
                && Self::got(&self.a) >= self.sum(|p| p.to_a)
                && Self::got(&self.b) >= self.sum(|p| p.to_b);
            let after = (
                Self::got(&self.a) + Self::got(&self.b),
                self.sum(|p| p.forwarded),
            );
            if settled && after == before {
                return;
            }
            std::thread::sleep(std::time::Duration::from_micros(50));
        }
    }

    /// `n` steps, the clock moving `ms` before each.
    pub fn run(&mut self, n: usize, ms: u64) {
        for _ in 0..n {
            self.now += ms;
            self.step();
        }
    }

    /// Lane `lane` of A has a Validated direct path of its own to B.
    pub fn a_lane_ready(&self, lane: u8) -> bool {
        Self::ready(&self.a[0], &self.b_id, lane, self.now)
    }

    fn ready(l: &Loop<T>, peer: &[u8; 16], lane: u8, now: u64) -> bool {
        l.paths_of(peer, now).iter().any(|v| {
            v.lane == lane
                && v.table == k5net_path::Table::Pair
                && matches!(v.via, k5net_path::Via::Direct { .. })
                && v.state == k5net_path::State::Validated
        })
    }
}

impl ProxiedLanes<FakeTun> {
    /// A starts the handshake, and the lanes run (each lane making a small UDP packet of
    /// a flow of its own, port 9, every 10 ms: paths are probed only while the session
    /// has traffic) until both have a normal session and every lane a Validated path of
    /// its own both ways (at most 30 s of the clock); what they carried is taken from
    /// every TUN at the end.
    pub fn establish(&mut self) {
        self.a[0].connect(&self.b_id, self.now).unwrap();
        let n = self.a.len() as u8;
        let until = self.now + 30_000;
        loop {
            let normal = |l: &Loop<FakeTun>, p: &[u8; 16]| {
                matches!(
                    l.endpoint().session(p, Slot::Current),
                    Some((_, Kind::Normal))
                )
            };
            let up = normal(&self.a[0], &self.b_id)
                && normal(&self.b[0], &self.a_id)
                && (0..n).all(|l| {
                    Self::ready(&self.a[0], &self.b_id, l, self.now)
                        && Self::ready(&self.b[0], &self.a_id, l, self.now)
                });
            if up {
                break;
            }
            if self.now.is_multiple_of(10) {
                for (a_to_b, side) in [(true, &mut self.a), (false, &mut self.b)] {
                    for (l, lane) in side.iter_mut().enumerate() {
                        let mut f = Flow::new(false, false, a_to_b);
                        f.sport = 9;
                        f.dport = 9;
                        lane.tun_mut()
                            .input
                            .push_back(f.read(l as u16, 0, 0, &[0; 32]));
                    }
                }
            }
            assert!(
                self.now < until,
                "lanes not up after 30 s: A {:?} {:?} B {:?}",
                self.a[0].stats(),
                self.a[0].paths_of(&self.b_id, self.now),
                self.b[0].paths_of(&self.a_id, self.now)
            );
            self.run(1, 1);
        }
        self.run(20, 10);
        for l in self.a.iter_mut().chain(self.b.iter_mut()) {
            l.tun_mut().take();
        }
    }
}
