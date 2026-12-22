//! The feature probes: TUN creation and offload flags, what the kernel hands
//! a TUN reader (TX), what it accepts from a TUN writer (RX), UDP GSO/GRO on
//! loopback, and sendmmsg/recvmmsg.

use crate::Report;
use crate::pkt::*;
use crate::sys::*;
use std::collections::BTreeSet;
use std::os::raw::{c_int, c_void};
use std::time::{Duration, Instant};

pub const IFF_TUN: i16 = 0x0001;
pub const IFF_MULTI_QUEUE: i16 = 0x0100;
pub const IFF_NO_PI: i16 = 0x1000;
pub const IFF_VNET_HDR: i16 = 0x4000;

pub const TUN_F_CSUM: u32 = 0x01;
pub const TUN_F_TSO4: u32 = 0x02;
pub const TUN_F_TSO6: u32 = 0x04;
pub const TUN_F_TSO_ECN: u32 = 0x08;
pub const TUN_F_UFO: u32 = 0x10;
pub const TUN_F_USO4: u32 = 0x20;
pub const TUN_F_USO6: u32 = 0x40;

pub const MTU: usize = 1420;
const VNET: i16 = IFF_TUN | IFF_NO_PI | IFF_VNET_HDR;

pub fn offload_name(f: u32) -> String {
    if f == 0 {
        return "0".into();
    }
    let names = [
        (TUN_F_CSUM, "CSUM"),
        (TUN_F_TSO4, "TSO4"),
        (TUN_F_TSO6, "TSO6"),
        (TUN_F_TSO_ECN, "TSO_ECN"),
        (TUN_F_UFO, "UFO"),
        (TUN_F_USO4, "USO4"),
        (TUN_F_USO6, "USO6"),
    ];
    let mut v: Vec<String> = names
        .iter()
        .filter(|(b, _)| f & b != 0)
        .map(|(_, n)| n.to_string())
        .collect();
    let rest = f & !0x7f;
    if rest != 0 {
        v.push(format!("{rest:#x}"));
    }
    v.join("|")
}

fn feature_names(f: u32) -> String {
    let names = [
        (0x0001, "TUN"),
        (0x0002, "TAP"),
        (0x0010, "NAPI"),
        (0x0020, "NAPI_FRAGS"),
        (0x0040, "NO_CARRIER"),
        (0x0100, "MULTI_QUEUE"),
        (0x0200, "ATTACH_QUEUE"),
        (0x0400, "DETACH_QUEUE"),
        (0x0800, "PERSIST"),
        (0x1000, "NO_PI"),
        (0x2000, "ONE_QUEUE"),
        (0x4000, "VNET_HDR"),
        (0x8000, "TUN_EXCL"),
    ];
    names
        .iter()
        .filter(|(b, _)| f & b != 0)
        .map(|(_, n)| *n)
        .collect::<Vec<_>>()
        .join("|")
}

pub fn open_tun(name: &str, flags: i16) -> Result<Fd, String> {
    let fd = cvt(unsafe { libc::open(c"/dev/net/tun".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) })
        .map(Fd)
        .map_err(|e| format!("open /dev/net/tun: {e}"))?;
    let mut r = IfReq::new(name);
    r.data[0..2].copy_from_slice(&flags.to_ne_bytes());
    ioctl_ptr(fd.0, TUNSETIFF, &mut r)
        .map_err(|e| format!("TUNSETIFF {name} flags {flags:#06x}: {e}"))?;
    Ok(fd)
}

pub fn set_offload(fd: c_int, f: u32) -> Result<(), Errno> {
    ioctl_val(fd, TUNSETOFFLOAD, f as libc::c_ulong).map(|_| ())
}

/// A TUN device on 198.18.<idx>.1/24 and 2001:2:0:<idx>::1/64 (the IETF
/// benchmarking ranges, RFC 2544 and RFC 5180); the peer
/// k5net would route to is .2 / ::2. Gone when dropped.
pub struct Tun {
    pub fd: Fd,
    pub name: String,
    pub idx: u8,
    pub vnet: bool,
}

impl Tun {
    pub fn new(idx: u8, flags: i16) -> Result<Tun, String> {
        let name = format!("k5t{idx}");
        let fd = open_tun(&name, flags)?;
        Ok(Tun {
            fd,
            name,
            idx,
            vnet: flags & IFF_VNET_HDR != 0,
        })
    }
    pub fn local4(&self) -> [u8; 4] {
        [198, 18, self.idx, 1]
    }
    pub fn peer4(&self) -> [u8; 4] {
        [198, 18, self.idx, 2]
    }
    pub fn local6(&self) -> [u8; 16] {
        let mut a = [0u8; 16];
        a[0] = 0x20;
        a[1] = 0x01;
        a[3] = 0x02;
        a[7] = self.idx;
        a[15] = 1;
        a
    }
    pub fn peer6(&self) -> [u8; 16] {
        let mut a = self.local6();
        a[15] = 2;
        a
    }
    pub fn ends(&self, v6: bool) -> (Vec<u8>, Vec<u8>) {
        if v6 {
            (self.local6().to_vec(), self.peer6().to_vec())
        } else {
            (self.local4().to_vec(), self.peer4().to_vec())
        }
    }
    /// MTU, up, IPv4. IPv6 is separate so its failure can be reported alone.
    pub fn configure4(&self) -> Result<(), String> {
        set_mtu(&self.name, MTU as i32)?;
        set_up(&self.name)?;
        set_ipv4(&self.name, self.local4(), 24)
    }
    pub fn configure6(&self) -> Result<(), String> {
        set_ipv6(&self.name, self.local6(), 64)
    }
    /// One packet, or None after `ms` with nothing to read.
    pub fn read(&self, buf: &mut [u8], ms: c_int) -> Result<Option<usize>, String> {
        if !poll_in(self.fd.0, ms).map_err(|e| format!("poll {}: {e}", self.name))? {
            return Ok(None);
        }
        let n = read(self.fd.0, buf).map_err(|e| format!("read {}: {e}", self.name))?;
        Ok(Some(n))
    }
    pub fn split<'a>(&self, b: &'a [u8]) -> (Vnet, &'a [u8]) {
        if self.vnet {
            (Vnet::parse(&b[..VNET_LEN]), &b[VNET_LEN..])
        } else {
            (Vnet::default(), b)
        }
    }
    pub fn write_pkt(&self, vh: Vnet, pkt: &[u8]) -> Result<usize, Errno> {
        let mut b = Vec::with_capacity(VNET_LEN + pkt.len());
        if self.vnet {
            b.extend_from_slice(&vh.bytes());
        }
        b.extend_from_slice(pkt);
        write(self.fd.0, &b)
    }
}

/// Capabilities the bench needs to know about.
#[derive(Default)]
pub struct Caps {
    pub tun: bool,
    pub uso: bool,
}

pub struct Conn {
    pub sock: Fd,
    pub cport: u16,
    pub cisn: u32,
    pub mss: u16,
}

pub struct TcpTx {
    pub data_pkts: usize,
    pub max_ip_len: usize,
    pub gso: BTreeSet<String>,
    pub gso_sizes: BTreeSet<u16>,
    pub bytes: usize,
    pub conn: Conn,
}

/// The kernel's TCP over the TUN, with this process as the far end: complete a
/// handshake by hand, have the socket send 64 KiB, and look at what the TUN
/// reader gets (super-packets with gso_type TCPV4/6, or MTU-sized ones).
pub fn tcp_tx(t: &Tun, v6: bool, port: u16) -> Result<TcpTx, String> {
    let (local, peer) = t.ends(v6);
    let dom = if v6 { libc::AF_INET6 } else { libc::AF_INET };
    let s = socket(dom, libc::SOCK_STREAM | libc::SOCK_NONBLOCK)
        .map_err(|e| format!("tcp socket: {e}"))?;
    match connect(s.0, Addr::of(&peer, port)) {
        Err(e) if e.0 == libc::EINPROGRESS => {}
        Ok(()) => return Err("non-blocking connect completed at once".into()),
        Err(e) => return Err(format!("connect: {e}")),
    }
    let mut buf = vec![0u8; 70000];
    let deadline = Instant::now() + Duration::from_secs(2);
    let syn = loop {
        if Instant::now() > deadline {
            return Err("no SYN read from the TUN within 2 s".into());
        }
        let Some(n) = t.read(&mut buf, 100)? else {
            continue;
        };
        let (_, p) = t.split(&buf[..n]);
        if let Some(ip) = parse_ip(p)
            && ip.proto == 6
            && let Some(tcp) = parse_tcp(&p[ip.l4..])
            && tcp.dport == port
            && tcp.flags & TCP_SYN != 0
            && tcp.flags & TCP_ACK == 0
        {
            break tcp;
        }
    };
    let mss = syn.mss.ok_or("SYN without an MSS option")?;
    // SYN-ACK: MSS 1380, NOP, window scale 7. No timestamps, no SACK.
    let opts = [2, 4, 0x05, 0x64, 1, 3, 3, 7];
    let seg = tcp_seg(
        &peer,
        &local,
        port,
        syn.sport,
        1000,
        syn.seq.wrapping_add(1),
        TCP_SYN | TCP_ACK,
        65535,
        &opts,
        &[],
        false,
    );
    let mut pkt = ip_hdr(&peer, &local, 6, seg.len());
    pkt.extend_from_slice(&seg);
    t.write_pkt(Vnet::default(), &pkt)
        .map_err(|e| format!("write SYN-ACK to TUN: {e}"))?;
    if !poll_ev(s.0, libc::POLLOUT, 2000).map_err(|e| format!("poll connect: {e}"))? {
        return Err("connect did not complete within 2 s of the SYN-ACK".into());
    }
    let so_err = getsockopt_int(s.0, libc::SOL_SOCKET, libc::SO_ERROR)
        .map_err(|e| format!("SO_ERROR: {e}"))?;
    if so_err != 0 {
        return Err(format!("connect failed: {}", Errno(so_err)));
    }
    let data: Vec<u8> = (0..65536u32).map(|i| (i % 253) as u8).collect();
    let mut sent = 0;
    while sent < data.len() {
        match send(s.0, &data[sent..], libc::MSG_DONTWAIT) {
            Ok(n) => sent += n,
            Err(e) if e.0 == libc::EAGAIN => break,
            Err(e) => return Err(format!("tcp send: {e}")),
        }
    }
    let mut r = TcpTx {
        data_pkts: 0,
        max_ip_len: 0,
        gso: BTreeSet::new(),
        gso_sizes: BTreeSet::new(),
        bytes: 0,
        conn: Conn {
            sock: s,
            cport: syn.sport,
            cisn: syn.seq,
            mss,
        },
    };
    let base = syn.seq.wrapping_add(1);
    let end = Instant::now() + Duration::from_millis(400);
    while Instant::now() < end {
        let Some(n) = t.read(&mut buf, 50)? else {
            continue;
        };
        let (vh, p) = t.split(&buf[..n]);
        let Some(ip) = parse_ip(p) else { continue };
        if ip.proto != 6 {
            continue;
        }
        let Some(tcp) = parse_tcp(&p[ip.l4..]) else {
            continue;
        };
        if tcp.dport != port || tcp.sport != syn.sport {
            continue;
        }
        let pl = p.len() - ip.l4 - tcp.hlen;
        if pl == 0 {
            continue;
        }
        r.data_pkts += 1;
        r.max_ip_len = r.max_ip_len.max(p.len());
        r.gso.insert(gso_name(vh.gso_type));
        if vh.gso_size != 0 {
            r.gso_sizes.insert(vh.gso_size);
        }
        r.bytes = r.bytes.max(tcp.seq.wrapping_sub(base) as usize + pl);
    }
    Ok(r)
}

pub struct RxRes {
    pub write: Result<usize, Errno>,
    pub got: usize,
    pub matched: bool,
}

/// k5net's RX direction for TCP: write one coalesced segment (gso_type
/// TCPV4/6, NEEDS_CSUM) into the TUN on an established connection and check
/// the socket reads exactly those bytes.
pub fn tcp_rx_gso(t: &Tun, v6: bool, port: u16, c: &Conn, segs: usize) -> Result<RxRes, String> {
    let (local, peer) = t.ends(v6);
    let mss = c.mss as usize;
    let payload: Vec<u8> = (0..segs * mss).map(|i| (i * 7 % 251) as u8).collect();
    let seg = tcp_seg(
        &peer,
        &local,
        port,
        c.cport,
        1001,
        c.cisn.wrapping_add(1),
        TCP_ACK | TCP_PSH,
        512,
        &[],
        &payload,
        true,
    );
    let mut pkt = ip_hdr(&peer, &local, 6, seg.len());
    let iphl = pkt.len();
    pkt.extend_from_slice(&seg);
    let vh = Vnet {
        flags: VNET_F_NEEDS_CSUM,
        gso_type: if v6 { GSO_TCPV6 } else { GSO_TCPV4 },
        hdr_len: (iphl + 20) as u16,
        gso_size: mss as u16,
        csum_start: iphl as u16,
        csum_offset: 16,
    };
    let w = t.write_pkt(vh, &pkt);
    let mut got = Vec::new();
    if w.is_ok() {
        let mut b = vec![0u8; 70000];
        let end = Instant::now() + Duration::from_secs(1);
        while got.len() < payload.len() && Instant::now() < end {
            if !poll_in(c.sock.0, 100).map_err(|e| format!("poll tcp: {e}"))? {
                continue;
            }
            match recv(c.sock.0, &mut b, libc::MSG_DONTWAIT) {
                Ok(0) => return Err("tcp peer closed".into()),
                Ok(n) => got.extend_from_slice(&b[..n]),
                Err(e) if e.0 == libc::EAGAIN => {}
                Err(e) => return Err(format!("tcp recv: {e}")),
            }
        }
    }
    Ok(RxRes {
        write: w,
        got: got.len(),
        matched: got == payload,
    })
}

pub struct UdpTx {
    pub send: Result<usize, Errno>,
    pub pkts: usize,
    pub gso: BTreeSet<String>,
    pub gso_sizes: BTreeSet<u16>,
    pub payload: usize,
    pub max_ip_len: usize,
}

/// A UDP GSO send (UDP_SEGMENT=seg, n segments) routed into the TUN: one
/// UDP_L4 super-packet (USO) or n segmented packets?
pub fn udp_tx(t: &Tun, v6: bool, port: u16, seg: u16, n: usize) -> Result<UdpTx, String> {
    let (_, peer) = t.ends(v6);
    let dom = if v6 { libc::AF_INET6 } else { libc::AF_INET };
    let s = socket(dom, libc::SOCK_DGRAM).map_err(|e| format!("udp socket: {e}"))?;
    setsockopt_int(s.0, SOL_UDP, UDP_SEGMENT, seg as c_int)
        .map_err(|e| format!("UDP_SEGMENT: {e}"))?;
    let data = vec![0x5au8; seg as usize * n];
    let mut r = UdpTx {
        send: sendto(s.0, &data, Addr::of(&peer, port)),
        pkts: 0,
        gso: BTreeSet::new(),
        gso_sizes: BTreeSet::new(),
        payload: 0,
        max_ip_len: 0,
    };
    if r.send.is_err() {
        return Ok(r);
    }
    let mut buf = vec![0u8; 70000];
    let end = Instant::now() + Duration::from_millis(300);
    while Instant::now() < end {
        let Some(k) = t.read(&mut buf, 50)? else {
            continue;
        };
        let (vh, p) = t.split(&buf[..k]);
        let Some(ip) = parse_ip(p) else { continue };
        if ip.proto != 17 {
            continue;
        }
        let Some((_, dport)) = udp_ports(&p[ip.l4..]) else {
            continue;
        };
        if dport != port {
            continue;
        }
        r.pkts += 1;
        r.payload += p.len() - ip.l4 - 8;
        r.max_ip_len = r.max_ip_len.max(p.len());
        r.gso.insert(gso_name(vh.gso_type));
        if vh.gso_size != 0 {
            r.gso_sizes.insert(vh.gso_size);
        }
    }
    Ok(r)
}

pub struct UdpRx {
    pub write: Result<usize, Errno>,
    pub dgrams: Vec<Rx>,
}

/// k5net's RX direction for UDP: write one UDP_L4 GSO packet into the TUN for
/// a local socket (with or without UDP_GRO) and see what the socket reads.
pub fn udp_rx_gso(
    t: &Tun,
    v6: bool,
    port: u16,
    seg: u16,
    n: usize,
    gro: bool,
) -> Result<UdpRx, String> {
    let (local, peer) = t.ends(v6);
    let dom = if v6 { libc::AF_INET6 } else { libc::AF_INET };
    let r = socket(dom, libc::SOCK_DGRAM).map_err(|e| format!("udp socket: {e}"))?;
    bind(r.0, Addr::of(&local, port)).map_err(|e| format!("bind: {e}"))?;
    if gro {
        setsockopt_int(r.0, SOL_UDP, UDP_GRO, 1).map_err(|e| format!("UDP_GRO: {e}"))?;
    }
    let payload: Vec<u8> = (0..seg as usize * n).map(|i| (i % 249) as u8).collect();
    let u = udp_dgram(&peer, &local, 40000, port, &payload, true);
    let mut pkt = ip_hdr(&peer, &local, 17, u.len());
    let iphl = pkt.len();
    pkt.extend_from_slice(&u);
    let vh = Vnet {
        flags: VNET_F_NEEDS_CSUM,
        gso_type: GSO_UDP_L4,
        hdr_len: (iphl + 8) as u16,
        gso_size: seg,
        csum_start: iphl as u16,
        csum_offset: 6,
    };
    let w = t.write_pkt(vh, &pkt);
    let dgrams = if w.is_ok() {
        drain(r.0, payload.len(), 1000)?
    } else {
        Vec::new()
    };
    Ok(UdpRx { write: w, dgrams })
}

/// Read datagrams until `want` bytes have arrived (then 50 ms more for
/// strays) or `ms` pass.
pub fn drain(fd: c_int, want: usize, ms: u64) -> Result<Vec<Rx>, String> {
    let mut out = Vec::new();
    let mut got = 0;
    let mut buf = vec![0u8; 70000];
    let deadline = Instant::now() + Duration::from_millis(ms);
    loop {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let wait = if got >= want {
            50
        } else {
            (deadline - now).as_millis().min(100) as c_int
        };
        if !poll_in(fd, wait).map_err(|e| format!("poll: {e}"))? {
            if got >= want {
                break;
            }
            continue;
        }
        match recv_gro(fd, &mut buf, libc::MSG_DONTWAIT) {
            Ok(rx) => {
                if rx.trunc {
                    return Err(format!("datagram truncated at {} bytes", rx.len));
                }
                got += rx.len;
                out.push(rx);
            }
            Err(e) if e.0 == libc::EAGAIN => {}
            Err(e) => return Err(format!("recvmsg: {e}")),
        }
    }
    Ok(out)
}

/// "41 dgrams [1200 B x40, 500 B x1], GRO cmsg [none], 48500 B"
pub fn describe(d: &[Rx]) -> String {
    let mut sizes: Vec<(usize, usize)> = Vec::new();
    for rx in d {
        match sizes.iter_mut().find(|(s, _)| *s == rx.len) {
            Some(e) => e.1 += 1,
            None => sizes.push((rx.len, 1)),
        }
    }
    let gro: BTreeSet<String> = d
        .iter()
        .map(|rx| {
            rx.gro
                .map(|g| format!("gso_size {g}"))
                .unwrap_or_else(|| "none".into())
        })
        .collect();
    let total: usize = d.iter().map(|rx| rx.len).sum();
    let sz: Vec<String> = sizes.iter().map(|(s, c)| format!("{s} B x{c}")).collect();
    format!(
        "{} dgrams [{}], GRO cmsg [{}], {} B",
        d.len(),
        sz.join(", "),
        gro.into_iter().collect::<Vec<_>>().join(", "),
        total
    )
}

fn set_str<T: std::fmt::Display>(s: &BTreeSet<T>) -> String {
    s.iter()
        .map(|x| x.to_string())
        .collect::<Vec<_>>()
        .join(",")
}

fn res_str<T: std::fmt::Display>(r: &Result<T, Errno>) -> String {
    match r {
        Ok(v) => format!("ok ({v})"),
        Err(e) => e.to_string(),
    }
}

pub fn run_all(rep: &mut Report, kv: (u32, u32)) -> Caps {
    let caps = tun_probes(rep, kv);
    // 6. UDP GSO/GRO on loopback, and 7. sendmmsg/recvmmsg: no TUN needed.
    if let Err(e) = set_up("lo") {
        rep.unexpected(format!("lo up: {e}"));
        return caps;
    }
    for v6 in [false, true] {
        lo_udp(rep, v6, kv);
    }
    mmsg(rep);
    caps
}

fn tun_probes(rep: &mut Report, kv: (u32, u32)) -> Caps {
    let k62 = kv >= (6, 2);
    let mut caps = Caps::default();
    const A_IOCTL: &str = "TUN setup";

    // 1. The TUN driver's feature bits.
    let fd = match cvt(unsafe {
        libc::open(c"/dev/net/tun".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC)
    }) {
        Ok(fd) => Fd(fd),
        Err(e) => {
            rep.row(A_IOCTL, "open /dev/net/tun", "no", &e.to_string());
            rep.unexpected(format!("cannot open /dev/net/tun: {e}"));
            return caps;
        }
    };
    let mut feat: u32 = 0;
    match ioctl_ptr(fd.0, TUNGETFEATURES, &mut feat) {
        Ok(_) => {
            rep.row(
                A_IOCTL,
                "TUNGETFEATURES",
                "yes",
                &format!("{feat:#06x} = {}", feature_names(feat)),
            );
            for (bit, n) in [
                (0x4000u32, "VNET_HDR"),
                (0x1000, "NO_PI"),
                (0x0100, "MULTI_QUEUE"),
            ] {
                if feat & bit == 0 {
                    rep.unexpected(format!("TUN driver lacks IFF_{n}"));
                }
            }
        }
        Err(e) => {
            rep.row(A_IOCTL, "TUNGETFEATURES", "no", &e.to_string());
            rep.unexpected(format!("TUNGETFEATURES: {e}"));
        }
    }
    drop(fd);

    // 2. A TUN with a virtio-net header, and its header size.
    match Tun::new(1, VNET) {
        Ok(t) => {
            let mut sz: c_int = 0;
            let d = match ioctl_ptr(t.fd.0, TUNGETVNETHDRSZ, &mut sz) {
                Ok(_) => format!("created; TUNGETVNETHDRSZ = {sz}"),
                Err(e) => format!("created; TUNGETVNETHDRSZ: {e}"),
            };
            rep.row(
                A_IOCTL,
                "TUNSETIFF IFF_TUN|IFF_NO_PI|IFF_VNET_HDR",
                "yes",
                &d,
            );
            if sz as usize != VNET_LEN {
                rep.unexpected(format!("vnet header size {sz}, spike assumes {VNET_LEN}"));
            }
        }
        Err(e) => {
            rep.row(
                A_IOCTL,
                "TUNSETIFF IFF_TUN|IFF_NO_PI|IFF_VNET_HDR",
                "no",
                &e,
            );
            rep.unexpected(format!("cannot create a TUN with IFF_VNET_HDR: {e}"));
            return caps;
        }
    }

    // Multi-queue: two fds on one device (one per k5net worker thread).
    match open_tun("k5mq", VNET | IFF_MULTI_QUEUE)
        .and_then(|a| open_tun("k5mq", VNET | IFF_MULTI_QUEUE).map(|b| (a, b)))
    {
        Ok(_) => rep.row(
            A_IOCTL,
            "IFF_MULTI_QUEUE, 2 queues on one device",
            "yes",
            "both TUNSETIFF calls ok",
        ),
        Err(e) => {
            rep.row(A_IOCTL, "IFF_MULTI_QUEUE, 2 queues on one device", "no", &e);
            rep.unexpected(format!("multi-queue TUN: {e}"));
        }
    }

    // 3. TUNSETOFFLOAD, each combination on a fresh device.
    let full = TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6 | TUN_F_USO4 | TUN_F_USO6;
    let combos: [(u32, Option<bool>, &str); 13] = [
        (0, Some(true), ""),
        (TUN_F_CSUM, Some(true), ""),
        (TUN_F_CSUM | TUN_F_TSO4, Some(true), ""),
        (TUN_F_CSUM | TUN_F_TSO6, Some(true), ""),
        (TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6, Some(true), ""),
        (
            TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6 | TUN_F_TSO_ECN,
            Some(true),
            "",
        ),
        (TUN_F_CSUM | TUN_F_UFO, None, "legacy UFO"),
        (TUN_F_CSUM | TUN_F_USO4, None, "USO4 alone"),
        (TUN_F_CSUM | TUN_F_USO6, None, "USO6 alone"),
        (
            TUN_F_CSUM | TUN_F_USO4 | TUN_F_USO6,
            Some(k62),
            "kernel 6.2+",
        ),
        (full, Some(k62), "the set k5net wants; kernel 6.2+"),
        (
            TUN_F_TSO4 | TUN_F_TSO6,
            Some(false),
            "control: TSO without CSUM",
        ),
        (0x80, Some(false), "control: undefined bit"),
    ];
    let mut accepted = Vec::new();
    for (i, (f, expect, note)) in combos.iter().enumerate() {
        let feature = format!(
            "TUNSETOFFLOAD {}{}",
            offload_name(*f),
            if note.is_empty() {
                String::new()
            } else {
                format!(" ({note})")
            }
        );
        let t = match Tun::new(100 + i as u8, VNET) {
            Ok(t) => t,
            Err(e) => {
                rep.row("TUN offload", &feature, "error", &e);
                rep.unexpected(e);
                continue;
            }
        };
        let r = set_offload(t.fd.0, *f);
        let ok = r.is_ok();
        if ok {
            accepted.push(*f);
        }
        rep.row(
            "TUN offload",
            &feature,
            if ok { "yes" } else { "no" },
            &res_str(&r.map(|_| "accepted")),
        );
        if let Some(want) = expect
            && *want != ok
        {
            rep.unexpected(format!(
                "{feature}: expected {}, got {}",
                if *want { "accepted" } else { "refused" },
                res_str(&r.map(|_| "accepted"))
            ));
        }
    }
    caps.tun = true;
    caps.uso = accepted.contains(&full);
    let tso_set = TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6;
    let best = if caps.uso { full } else { tso_set };
    if !accepted.contains(&best) {
        rep.unexpected("no usable offload set for the functional probes".into());
        return caps;
    }

    // 4 + 5. What the TUN reader gets (TX), and what a TUN writer may send (RX).
    let configs = [(10u8, 0u32), (11, TUN_F_CSUM), (12, best)];
    for (idx, off) in configs {
        let on = offload_name(off);
        let t = match Tun::new(idx, VNET) {
            Ok(t) => t,
            Err(e) => {
                rep.unexpected(e);
                continue;
            }
        };
        if let Err(e) = set_offload(t.fd.0, off) {
            rep.unexpected(format!(
                "TUNSETOFFLOAD {on} refused on the functional device: {e}"
            ));
            continue;
        }
        if let Err(e) = t.configure4() {
            rep.unexpected(format!("configure {on}: {e}"));
            continue;
        }
        let have6 = match t.configure6() {
            Ok(()) => true,
            Err(e) => {
                rep.row(
                    "TUN TX",
                    &format!("IPv6 address on TUN (offload {on})"),
                    "no",
                    &e,
                );
                rep.unexpected(format!("IPv6 on the TUN: {e}"));
                false
            }
        };
        let tso_on = off & TUN_F_TSO4 != 0;
        let uso_on = off & TUN_F_USO4 != 0;
        for v6 in [false, true] {
            if v6 && !have6 {
                continue;
            }
            let fam = if v6 { "v6" } else { "v4" };
            let tport = if v6 { 5006 } else { 5004 };
            let want_gso = if v6 { "TCPV6" } else { "TCPV4" };
            // TCP: kernel -> TUN reader.
            let feature = format!("TCP TX {fam}, offload {on}");
            match tcp_tx(&t, v6, tport) {
                Ok(r) => {
                    let tso = r.gso.contains(want_gso);
                    let d = format!(
                        "{} data pkts in 400 ms, largest IP pkt {} B (MTU {MTU}), gso_type {{{}}}, gso_size {{{}}}, {} of 65536 B seen, peer MSS {}",
                        r.data_pkts,
                        r.max_ip_len,
                        set_str(&r.gso),
                        set_str(&r.gso_sizes),
                        r.bytes,
                        r.conn.mss
                    );
                    rep.row(
                        "TUN TX",
                        &feature,
                        if tso {
                            "yes (TSO super-packets)"
                        } else {
                            "no TSO (MTU-sized)"
                        },
                        &d,
                    );
                    if r.data_pkts == 0 {
                        rep.unexpected(format!("{feature}: no data packets"));
                    } else if tso_on && !(tso && r.max_ip_len > MTU) {
                        rep.unexpected(format!(
                            "{feature}: TSO accepted but no TSO super-packet seen"
                        ));
                    } else if !tso_on && (r.max_ip_len > MTU || r.gso.iter().any(|g| g != "NONE")) {
                        rep.unexpected(format!("{feature}: GSO packets without TSO"));
                    }
                    // TCP: TUN writer -> kernel, one coalesced GSO segment.
                    let feature = format!(
                        "TCP RX {fam}: write gso_type {want_gso} (10 x MSS) into TUN, offload {on}"
                    );
                    match tcp_rx_gso(&t, v6, tport, &r.conn, 10) {
                        Ok(x) => {
                            let ok = x.write.is_ok() && x.matched;
                            let d = format!(
                                "write {}, socket read {} of {} B, bytes match: {}",
                                res_str(&x.write),
                                x.got,
                                10 * r.conn.mss as usize,
                                x.matched
                            );
                            rep.row("TUN RX", &feature, if ok { "yes" } else { "no" }, &d);
                            if !ok {
                                rep.unexpected(format!("{feature}: {d}"));
                            }
                        }
                        Err(e) => {
                            rep.row("TUN RX", &feature, "error", &e);
                            rep.unexpected(format!("{feature}: {e}"));
                        }
                    }
                }
                Err(e) => {
                    rep.row("TUN TX", &feature, "error", &e);
                    rep.unexpected(format!("{feature}: {e}"));
                }
            }
            // UDP: a GSO send routed into the TUN.
            let uport = if v6 { 7006 } else { 7004 };
            let feature = format!("UDP GSO TX {fam} (10 x 1200 B) into TUN, offload {on}");
            match udp_tx(&t, v6, uport, 1200, 10) {
                Ok(r) => {
                    let d = format!(
                        "send {}, TUN read {} pkts, gso_type {{{}}}, gso_size {{{}}}, payload {} B, largest IP pkt {} B",
                        res_str(&r.send),
                        r.pkts,
                        set_str(&r.gso),
                        set_str(&r.gso_sizes),
                        r.payload,
                        r.max_ip_len
                    );
                    let uso = r.send.is_ok() && r.pkts == 1 && r.gso.contains("UDP_L4");
                    let acc = if uso {
                        "yes (one USO super-packet)"
                    } else if r.send.is_ok() {
                        "segmented by kernel"
                    } else {
                        "send refused"
                    };
                    rep.row("TUN TX", &feature, acc, &d);
                    let sane = match &r.send {
                        Ok(_) => r.payload == 12000 && (r.pkts == 1 || r.pkts == 10),
                        Err(e) => e.0 == libc::EIO && off & TUN_F_CSUM == 0,
                    };
                    if !sane || (uso_on && !uso) || (!uso_on && uso) {
                        rep.unexpected(format!("{feature}: {d}"));
                    }
                }
                Err(e) => {
                    rep.row("TUN TX", &feature, "error", &e);
                    rep.unexpected(format!("{feature}: {e}"));
                }
            }
            // UDP: TUN writer -> kernel, one UDP_L4 GSO packet.
            for gro in [false, true] {
                let rport = (if v6 { 7106 } else { 7104 }) + gro as u16 * 100;
                let feature = format!(
                    "UDP RX {fam}: write gso_type UDP_L4 (10 x 1200 B) into TUN, receiver {}, offload {on}",
                    if gro { "UDP_GRO on" } else { "plain" }
                );
                match udp_rx_gso(&t, v6, rport, 1200, 10, gro) {
                    Ok(x) => {
                        let total: usize = x.dgrams.iter().map(|d| d.len).sum();
                        let ok = x.write.is_ok() && total == 12000;
                        let d = format!(
                            "write {}, socket got {}",
                            res_str(&x.write),
                            describe(&x.dgrams)
                        );
                        rep.row("TUN RX", &feature, if ok { "yes" } else { "no" }, &d);
                        let plain_ok = gro || x.dgrams.iter().all(|d| d.len == 1200);
                        if (k62 && !ok) || (x.write.is_ok() && !ok) || !plain_ok {
                            rep.unexpected(format!("{feature}: {d}"));
                        }
                    }
                    Err(e) => {
                        rep.row("TUN RX", &feature, "error", &e);
                        rep.unexpected(format!("{feature}: {e}"));
                    }
                }
            }
        }
    }

    caps
}

fn lo_addr(v6: bool) -> Vec<u8> {
    if v6 {
        let mut a = vec![0u8; 16];
        a[15] = 1;
        a
    } else {
        vec![127, 0, 0, 1]
    }
}

fn udp_bound(v6: bool) -> Result<(Fd, Addr), String> {
    let ip = lo_addr(v6);
    let dom = if v6 { libc::AF_INET6 } else { libc::AF_INET };
    let s = socket(dom, libc::SOCK_DGRAM).map_err(|e| format!("udp socket: {e}"))?;
    bind(s.0, Addr::of(&ip, 0)).map_err(|e| format!("bind loopback: {e}"))?;
    let p = local_port(s.0).map_err(|e| format!("getsockname: {e}"))?;
    Ok((s, Addr::of(&ip, p)))
}

fn lo_udp(rep: &mut Report, v6: bool, kv: (u32, u32)) {
    let fam = if v6 { "v6" } else { "v4" };
    if let Err(e) = lo_udp_inner(rep, v6, kv) {
        rep.row("UDP lo", &format!("loopback UDP {fam}"), "error", &e);
        rep.unexpected(format!("loopback UDP {fam}: {e}"));
    }
}

fn lo_udp_inner(rep: &mut Report, v6: bool, kv: (u32, u32)) -> Result<(), String> {
    let fam = if v6 { "v6" } else { "v4" };
    let a = "UDP lo";
    let (rx, rx_addr) = udp_bound(v6)?;
    let (tx, _) = udp_bound(v6)?;
    let seg = 1200usize;
    let msg: Vec<u8> = (0..40 * seg + 500).map(|i| (i % 241) as u8).collect();
    let want = format!("41 dgrams [{seg} B x40, 500 B x1]");

    // UDP_SEGMENT as a socket option.
    let r = setsockopt_int(tx.0, SOL_UDP, UDP_SEGMENT, seg as c_int);
    rep.row(
        a,
        &format!("setsockopt UDP_SEGMENT={seg} ({fam})"),
        if r.is_ok() { "yes" } else { "no" },
        &res_str(&r.map(|_| "accepted")),
    );
    if let Err(e) = r {
        rep.unexpected(format!(
            "UDP_SEGMENT {fam}: {e} (kernel {}.{}; 4.18+ has it)",
            kv.0, kv.1
        ));
        return Ok(());
    }
    let s = sendto(tx.0, &msg, rx_addr);
    let d = drain(rx.0, msg.len(), 1000)?;
    let ok = s.is_ok() && describe(&d).starts_with(&want);
    rep.row(
        a,
        &format!("GSO send 40x{seg}+500 B (sockopt) -> plain receiver ({fam})"),
        if ok { "yes" } else { "no" },
        &format!("send {}, got {}", res_str(&s), describe(&d)),
    );
    if !ok {
        rep.unexpected(format!(
            "GSO sockopt send {fam}: send {}, got {}",
            res_str(&s),
            describe(&d)
        ));
    }

    // UDP_SEGMENT as a per-call cmsg.
    setsockopt_int(tx.0, SOL_UDP, UDP_SEGMENT, 0).map_err(|e| format!("UDP_SEGMENT=0: {e}"))?;
    let s = send_gso(tx.0, &msg, seg as u16, Some(rx_addr));
    let d = drain(rx.0, msg.len(), 1000)?;
    let ok = s.is_ok() && describe(&d).starts_with(&want);
    rep.row(
        a,
        &format!("GSO send 40x{seg}+500 B (cmsg) -> plain receiver ({fam})"),
        if ok { "yes" } else { "no" },
        &format!("send {}, got {}", res_str(&s), describe(&d)),
    );
    if !ok {
        rep.unexpected(format!(
            "GSO cmsg send {fam}: send {}, got {}",
            res_str(&s),
            describe(&d)
        ));
    }

    // UDP_GRO on a receiver.
    let (grx, grx_addr) = udp_bound(v6)?;
    let r = setsockopt_int(grx.0, SOL_UDP, UDP_GRO, 1);
    rep.row(
        a,
        &format!("setsockopt UDP_GRO=1 ({fam})"),
        if r.is_ok() { "yes" } else { "no" },
        &res_str(&r.map(|_| "accepted")),
    );
    if let Err(e) = r {
        rep.unexpected(format!(
            "UDP_GRO {fam}: {e} (kernel {}.{}; 5.0+ has it)",
            kv.0, kv.1
        ));
        return Ok(());
    }
    let s = send_gso(tx.0, &msg, seg as u16, Some(grx_addr));
    let d = drain(grx.0, msg.len(), 1000)?;
    let total: usize = d.iter().map(|x| x.len).sum();
    let ok = s.is_ok() && total == msg.len();
    let coalesced = d.len() < 41;
    rep.row(
        a,
        &format!("GSO send 40x{seg}+500 B -> UDP_GRO receiver ({fam})"),
        if ok && coalesced {
            "yes (coalesced)"
        } else if ok {
            "yes (not coalesced)"
        } else {
            "no"
        },
        &format!("send {}, got {}", res_str(&s), describe(&d)),
    );
    if !ok {
        rep.unexpected(format!(
            "GSO -> GRO {fam}: send {}, got {}",
            res_str(&s),
            describe(&d)
        ));
    }
    // Do segments carry the right bytes after coalescing? Rebuild and compare.
    let mut b = vec![0u8; 70000];
    let s = send_gso(tx.0, &msg, seg as u16, Some(grx_addr));
    let mut joined = Vec::new();
    let end = Instant::now() + Duration::from_secs(1);
    while joined.len() < msg.len() && Instant::now() < end {
        if poll_in(grx.0, 100).map_err(|e| format!("poll: {e}"))? {
            let rx =
                recv_gro(grx.0, &mut b, libc::MSG_DONTWAIT).map_err(|e| format!("recvmsg: {e}"))?;
            joined.extend_from_slice(&b[..rx.len]);
        }
    }
    if s.is_err() || joined != msg {
        rep.unexpected(format!(
            "GRO receiver {fam}: bytes differ from what was sent ({} of {} B)",
            joined.len(),
            msg.len()
        ));
    }

    // 41 ordinary sends to the GRO receiver: does loopback coalesce them?
    for c in msg.chunks(seg) {
        sendto(tx.0, c, grx_addr).map_err(|e| format!("plain send: {e}"))?;
    }
    let d = drain(grx.0, msg.len(), 1000)?;
    rep.row(
        a,
        &format!("41 plain sends -> UDP_GRO receiver ({fam})"),
        "info",
        &describe(&d),
    );

    // The largest number of segments one GSO send may carry.
    let mut max_ok = 0;
    let mut detail = Vec::new();
    for n in [64usize, 65, 128, 129] {
        let m = vec![1u8; n * 400];
        let r = send_gso(tx.0, &m, 400, Some(rx_addr));
        detail.push(format!("{n} segs: {}", res_str(&r.map(|_| "ok"))));
        if r.is_ok() {
            max_ok = n;
            drain(rx.0, m.len(), 1000)?;
        }
    }
    rep.row(
        a,
        &format!("max segments per GSO send ({fam})"),
        &max_ok.to_string(),
        &detail.join("; "),
    );
    if max_ok < 64 {
        rep.unexpected(format!("GSO max segments {fam}: {}", detail.join("; ")));
    }
    Ok(())
}

/// sendmmsg 32 datagrams, recvmmsg them back, compare.
fn mmsg(rep: &mut Report) {
    if let Err(e) = mmsg_inner(rep) {
        rep.row("Batching", "sendmmsg / recvmmsg", "error", &e);
        rep.unexpected(format!("sendmmsg/recvmmsg: {e}"));
    }
}

fn mmsg_inner(rep: &mut Report) -> Result<(), String> {
    const N: usize = 32;
    const L: usize = 1000;
    let (rx, rx_addr) = udp_bound(false)?;
    let (tx, _) = udp_bound(false)?;
    connect(tx.0, rx_addr).map_err(|e| format!("connect: {e}"))?;
    let data: Vec<u8> = (0..N * L)
        .map(|i| ((i / L) as u8).wrapping_mul(31).wrapping_add((i % L) as u8))
        .collect();
    let mut iov: Vec<libc::iovec> = data
        .chunks(L)
        .map(|c| libc::iovec {
            iov_base: c.as_ptr() as *mut c_void,
            iov_len: c.len(),
        })
        .collect();
    let mut msgs: Vec<libc::mmsghdr> = (0..N)
        .map(|i| {
            let mut m: libc::mmsghdr = unsafe { std::mem::zeroed() };
            m.msg_hdr.msg_iov = unsafe { iov.as_mut_ptr().add(i) };
            m.msg_hdr.msg_iovlen = 1;
            m
        })
        .collect();
    let sent = cvt(unsafe { libc::sendmmsg(tx.0, msgs.as_mut_ptr(), N as _, 0) })
        .map_err(|e| format!("sendmmsg: {e}"));
    rep.row(
        "Batching",
        &format!("sendmmsg {N} x {L} B"),
        if sent == Ok(N as c_int) { "yes" } else { "no" },
        &format!("{sent:?}"),
    );
    if sent != Ok(N as c_int) {
        return Err(format!("sendmmsg returned {sent:?}"));
    }
    let mut buf = vec![0u8; 64 * 2048];
    let mut riov: Vec<libc::iovec> = (0..64)
        .map(|i| libc::iovec {
            iov_base: unsafe { buf.as_mut_ptr().add(i * 2048) } as *mut c_void,
            iov_len: 2048,
        })
        .collect();
    let mut rmsgs: Vec<libc::mmsghdr> = (0..64)
        .map(|i| {
            let mut m: libc::mmsghdr = unsafe { std::mem::zeroed() };
            m.msg_hdr.msg_iov = unsafe { riov.as_mut_ptr().add(i) };
            m.msg_hdr.msg_iovlen = 1;
            m
        })
        .collect();
    let mut got: Vec<Vec<u8>> = Vec::new();
    let mut calls = 0;
    let end = Instant::now() + Duration::from_secs(1);
    while got.len() < N && Instant::now() < end {
        if !poll_in(rx.0, 100).map_err(|e| format!("poll: {e}"))? {
            continue;
        }
        let r = cvt(unsafe {
            libc::recvmmsg(
                rx.0,
                rmsgs.as_mut_ptr(),
                64,
                libc::MSG_DONTWAIT as _,
                std::ptr::null_mut(),
            )
        })
        .map_err(|e| format!("recvmmsg: {e}"))?;
        calls += 1;
        for m in rmsgs.iter().take(r as usize) {
            let p = m.msg_hdr.msg_iov;
            let s = unsafe {
                std::slice::from_raw_parts((*p).iov_base as *const u8, m.msg_len as usize)
            };
            got.push(s.to_vec());
        }
    }
    let ok = got.len() == N && got.iter().zip(data.chunks(L)).all(|(a, b)| a == b);
    rep.row(
        "Batching",
        &format!("recvmmsg (64 slots) of those {N}"),
        if ok { "yes" } else { "no" },
        &format!(
            "{} dgrams in {calls} call(s), bytes and order match: {ok}",
            got.len()
        ),
    );
    if !ok {
        return Err(format!("recvmmsg got {} dgrams, match {ok}", got.len()));
    }
    Ok(())
}
