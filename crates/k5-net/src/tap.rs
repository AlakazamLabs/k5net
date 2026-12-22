//! `k5net ping`'s echo: a TUN wrapper through which the daemon sends ICMP echo requests
//! into the tunnel as if this machine's kernel had, answers the peer daemon's, and takes
//! the replies back out before they reach the kernel.
//!
//! A request goes in at the next TUN read of a lane, from this machine's tunnel address
//! to the peer's, with [`MAGIC`] at the start of its payload, and crosses the tunnel as
//! any packet does: sealed, routed by the path manager, opened by the peer. **The peer's
//! daemon answers it** at its TUN write (a request with the magic never reaches the
//! peer's kernel): the answer goes in at the peer's next TUN read and comes back through
//! the tunnel, where this machine's wrapper sees an echo reply with this daemon's
//! identifier and keeps it (the kernel never sees it). So the round trip is the tunnel's
//! alone, both ways, on the path data uses, and it is measured whatever the peer's kernel
//! or firewall does with ICMP. An echo request without the magic (an ordinary `ping`)
//! goes to the kernel as any packet does.
//!
//! **Cost:** one relaxed atomic load per read; per write, a look at at most four header
//! bytes, past which an ordinary packet goes straight through. Nothing is allocated
//! unless a request with the magic is answered. While a ping of this machine's runs,
//! each write's first 58 bytes are copied to the stack and looked at, never more.

use std::collections::VecDeque;
use std::io::{self, IoSlice};
use std::net::IpAddr;
use std::os::fd::{AsFd, BorrowedFd};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use k5net_io::{PacketSink, PacketSource, VNET_HDR_LEN, csum};

/// The most requests and answers waiting to go in.
const MAX_WAITING: usize = 64;
/// The first bytes of a `k5net ping` request's payload: the peer's daemon answers a
/// request that has them, and only such a request.
pub const MAGIC: [u8; 8] = *b"k5netpng";

/// One reply taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reply {
    /// Its sequence number.
    pub seq: u16,
    /// When it arrived.
    pub at: Instant,
    /// Its source address (the peer's tunnel address).
    pub from: IpAddr,
}

/// What a ping and the lanes share.
#[derive(Default)]
pub struct Echo {
    pending: AtomicBool,
    waiting: Mutex<VecDeque<Vec<u8>>>,
    /// The identifier being watched for, plus 1 << 16; 0 when none.
    watch: AtomicU32,
    replies: Mutex<Vec<Reply>>,
    /// Requests of a peer's daemon answered.
    answered: std::sync::atomic::AtomicU64,
}

impl Echo {
    /// Nothing waiting, nothing watched.
    pub fn new() -> Arc<Echo> {
        Arc::new(Echo::default())
    }

    /// Watches for replies with `ident` (and forgets earlier ones).
    pub fn watch(&self, ident: u16) {
        self.replies
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        self.watch
            .store((1 << 16) | u32::from(ident), Ordering::Release);
    }

    /// Stops watching.
    pub fn unwatch(&self) {
        self.watch.store(0, Ordering::Release);
    }

    /// Queues a request packet (an IP packet) for lane 0's next TUN read. False if too
    /// many wait.
    pub fn send(&self, packet: Vec<u8>) -> bool {
        let mut w = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        if w.len() >= MAX_WAITING {
            return false;
        }
        w.push_back(packet);
        self.pending.store(true, Ordering::Release);
        true
    }

    /// The replies taken since [`watch`](Self::watch).
    pub fn replies(&self) -> Vec<Reply> {
        self.replies
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// How many requests of a peer's daemon this machine answered.
    pub fn answered(&self) -> u64 {
        self.answered.load(Ordering::Relaxed)
    }

    /// True if the write in `parts` is a `k5net ping` request (an echo request with
    /// [`MAGIC`]), which is answered here instead of reaching the kernel.
    fn answer(&self, parts: &[IoSlice<'_>]) -> bool {
        // The cheap test first: the IP version and protocol, and the ICMP type, at
        // their offsets in the first part or two, before anything is copied.
        let byte = |at: usize| -> Option<u8> {
            let mut at = at;
            for p in parts {
                if at < p.len() {
                    return Some(p[at]);
                }
                at -= p.len();
            }
            None
        };
        let h = VNET_HDR_LEN;
        let request = match byte(h).map(|b| b >> 4) {
            Some(4) => {
                byte(1) == Some(0)
                    && byte(h + 9) == Some(1)
                    && byte(h).is_some_and(|b| b & 15 == 5)
                    && byte(h + 20) == Some(8)
            }
            Some(6) => byte(1) == Some(0) && byte(h + 6) == Some(58) && byte(h + 40) == Some(128),
            _ => false,
        };
        if !request {
            return false;
        }
        let pkt: Vec<u8> = parts
            .iter()
            .flat_map(|p| p.iter().copied())
            .skip(h)
            .collect();
        let at = if pkt[0] >> 4 == 4 { 28 } else { 48 };
        if pkt.get(at..at + MAGIC.len()) != Some(&MAGIC[..]) {
            return false;
        }
        if let Some(reply) = answer(&pkt)
            && self.send(reply)
        {
            self.answered.fetch_add(1, Ordering::Relaxed);
        }
        true
    }

    fn take(&self, buf: &mut [u8]) -> Option<usize> {
        if !self.pending.load(Ordering::Acquire) {
            return None;
        }
        let mut w = self.waiting.lock().unwrap_or_else(PoisonError::into_inner);
        let p = w.pop_front();
        if w.is_empty() {
            self.pending.store(false, Ordering::Release);
        }
        let p = p?;
        let n = VNET_HDR_LEN + p.len();
        if n > buf.len() {
            return None;
        }
        buf[..VNET_HDR_LEN].fill(0);
        buf[VNET_HDR_LEN..n].copy_from_slice(&p);
        Some(n)
    }

    /// True if the write in `parts` is a reply being watched for (recorded).
    fn caught(&self, parts: &[IoSlice<'_>]) -> bool {
        let w = self.watch.load(Ordering::Acquire);
        if w == 0 {
            return false;
        }
        let mut head = [0u8; VNET_HDR_LEN + 48];
        let mut n = 0;
        for p in parts {
            let k = p.len().min(head.len() - n);
            head[n..n + k].copy_from_slice(&p[..k]);
            n += k;
            if n == head.len() {
                break;
            }
        }
        // A coalesced write (a GSO type in the virtio header) is never an echo.
        if n < VNET_HDR_LEN || head[1] != 0 {
            return false;
        }
        let Some((ident, seq, from)) = echo_reply(&head[VNET_HDR_LEN..n]) else {
            return false;
        };
        if u32::from(ident) | (1 << 16) != w {
            return false;
        }
        self.replies
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Reply {
                seq,
                at: Instant::now(),
                from,
            });
        true
    }
}

/// The identifier, sequence number and source of an ICMP or ICMPv6 echo reply, from its
/// first bytes; `None` for anything else.
pub fn echo_reply(p: &[u8]) -> Option<(u16, u16, IpAddr)> {
    match p.first()? >> 4 {
        4 => {
            let ihl = usize::from(p[0] & 15) * 4;
            if ihl < 20 || p.len() < ihl + 8 || p[9] != 1 || p[ihl] != 0 {
                return None;
            }
            let src: [u8; 4] = p[12..16].try_into().ok()?;
            Some((
                u16::from_be_bytes([p[ihl + 4], p[ihl + 5]]),
                u16::from_be_bytes([p[ihl + 6], p[ihl + 7]]),
                IpAddr::from(src),
            ))
        }
        6 => {
            if p.len() < 48 || p[6] != 58 || p[40] != 129 {
                return None;
            }
            let src: [u8; 16] = p[8..24].try_into().ok()?;
            Some((
                u16::from_be_bytes([p[44], p[45]]),
                u16::from_be_bytes([p[46], p[47]]),
                IpAddr::from(src),
            ))
        }
        _ => None,
    }
}

/// An ICMP (IPv4) or ICMPv6 echo request from `src` to `dst` (one family), with every
/// checksum filled in. `None` if the families differ.
pub fn echo_request(
    src: IpAddr,
    dst: IpAddr,
    ident: u16,
    seq: u16,
    payload: &[u8],
) -> Option<Vec<u8>> {
    let icmp_len = 8 + payload.len();
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            let total = 20 + icmp_len;
            let mut p = vec![0u8; total];
            p[0] = 0x45;
            p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
            p[4..6].copy_from_slice(&seq.to_be_bytes());
            p[8] = 64;
            p[9] = 1;
            p[12..16].copy_from_slice(&s.octets());
            p[16..20].copy_from_slice(&d.octets());
            let c = csum::finish(csum::add(0, &p[..20]));
            p[10..12].copy_from_slice(&c.to_be_bytes());
            p[20] = 8;
            p[24..26].copy_from_slice(&ident.to_be_bytes());
            p[26..28].copy_from_slice(&seq.to_be_bytes());
            p[28..].copy_from_slice(payload);
            let c = csum::finish(csum::add(0, &p[20..]));
            p[22..24].copy_from_slice(&c.to_be_bytes());
            Some(p)
        }
        (IpAddr::V6(s), IpAddr::V6(d)) => {
            let mut p = vec![0u8; 40 + icmp_len];
            p[0] = 0x60;
            p[4..6].copy_from_slice(&(icmp_len as u16).to_be_bytes());
            p[6] = 58;
            p[7] = 64;
            p[8..24].copy_from_slice(&s.octets());
            p[24..40].copy_from_slice(&d.octets());
            p[40] = 128;
            p[44..46].copy_from_slice(&ident.to_be_bytes());
            p[46..48].copy_from_slice(&seq.to_be_bytes());
            p[48..].copy_from_slice(payload);
            let sum = csum::pseudo(&s.octets(), &d.octets(), 58, icmp_len);
            let c = csum::finish(csum::add(sum, &p[40..]));
            p[42..44].copy_from_slice(&c.to_be_bytes());
            Some(p)
        }
        _ => None,
    }
}

/// The reply a kernel makes to an echo request: addresses swapped, the type changed,
/// the checksums made again. For tests' stand-in TUNs, which have no kernel behind them.
pub fn answer(request: &[u8]) -> Option<Vec<u8>> {
    match request.first()? >> 4 {
        4 if request.len() >= 28 && request[9] == 1 && request[20] == 8 => {
            let src = IpAddr::from(<[u8; 4]>::try_from(&request[12..16]).ok()?);
            let dst = IpAddr::from(<[u8; 4]>::try_from(&request[16..20]).ok()?);
            let ident = u16::from_be_bytes([request[24], request[25]]);
            let seq = u16::from_be_bytes([request[26], request[27]]);
            let mut p = echo_request(dst, src, ident, seq, &request[28..])?;
            p[20] = 0;
            p[22..24].fill(0);
            let c = csum::finish(csum::add(0, &p[20..]));
            p[22..24].copy_from_slice(&c.to_be_bytes());
            Some(p)
        }
        6 if request.len() >= 48 && request[6] == 58 && request[40] == 128 => {
            let src = IpAddr::from(<[u8; 16]>::try_from(&request[8..24]).ok()?);
            let dst = IpAddr::from(<[u8; 16]>::try_from(&request[24..40]).ok()?);
            let ident = u16::from_be_bytes([request[44], request[45]]);
            let seq = u16::from_be_bytes([request[46], request[47]]);
            let mut p = echo_request(dst, src, ident, seq, &request[48..])?;
            p[40] = 129;
            p[42..44].fill(0);
            let (IpAddr::V6(s), IpAddr::V6(d)) = (dst, src) else {
                return None;
            };
            let sum = csum::pseudo(&s.octets(), &d.octets(), 58, p.len() - 40);
            let c = csum::finish(csum::add(sum, &p[40..]));
            p[42..44].copy_from_slice(&c.to_be_bytes());
            Some(p)
        }
        _ => None,
    }
}

/// A TUN with the echo between it and the data loop.
pub struct Tap<T> {
    inner: T,
    echo: Arc<Echo>,
}

impl<T> Tap<T> {
    /// `inner`, with `echo`.
    pub fn new(inner: T, echo: Arc<Echo>) -> Tap<T> {
        Tap { inner, echo }
    }

    /// The TUN inside.
    pub fn inner(&self) -> &T {
        &self.inner
    }

    /// The TUN inside.
    pub fn inner_mut(&mut self) -> &mut T {
        &mut self.inner
    }
}

impl<T: PacketSource> PacketSource for Tap<T> {
    fn read_packet(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let Some(n) = self.echo.take(buf) {
            return Ok(n);
        }
        self.inner.read_packet(buf)
    }

    fn calls(&self) -> Option<k5net_io::DeviceCalls> {
        self.inner.calls()
    }

    fn reopen(&mut self) -> io::Result<Option<(String, String)>> {
        self.inner.reopen()
    }
}

impl<T: PacketSink> PacketSink for Tap<T> {
    fn write_packet(&mut self, parts: &[IoSlice<'_>]) -> io::Result<usize> {
        if self.echo.caught(parts) || self.echo.answer(parts) {
            return Ok(parts.iter().map(|p| p.len()).sum());
        }
        self.inner.write_packet(parts)
    }

    fn flush(&mut self) -> usize {
        self.inner.flush()
    }
}

impl<T: AsFd> AsFd for Tap<T> {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.inner.as_fd()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sum_ok(data: &[u8], pseudo: u64) -> bool {
        csum::fold(csum::add(pseudo, data)) == 0xffff
    }

    #[test]
    fn requests_and_answers_have_good_checksums_and_read_back() {
        let pairs: [(IpAddr, IpAddr); 2] = [
            ("198.18.0.1".parse().unwrap(), "198.18.0.2".parse().unwrap()),
            (
                "2001:2:0:5::1".parse().unwrap(),
                "2001:2:0:5::2".parse().unwrap(),
            ),
        ];
        for (a, b) in pairs {
            let req = echo_request(a, b, 0x1234, 7, &[9; 24]).unwrap();
            let rep = answer(&req).unwrap();
            assert_eq!(echo_reply(&rep), Some((0x1234, 7, b)));
            assert_eq!(echo_reply(&req), None, "a request is not a reply");
            for p in [&req, &rep] {
                match a {
                    IpAddr::V4(_) => {
                        assert!(sum_ok(&p[..20], 0));
                        assert!(sum_ok(&p[20..], 0));
                    }
                    IpAddr::V6(_) => {
                        let ps = csum::pseudo(&p[8..24], &p[24..40], 58, p.len() - 40);
                        assert!(sum_ok(&p[40..], ps));
                    }
                }
            }
        }
        assert!(
            echo_request(
                "198.18.0.1".parse().unwrap(),
                "2001:2::1".parse().unwrap(),
                1,
                1,
                &[]
            )
            .is_none()
        );
        assert!(answer(&[0x45; 10]).is_none());
        assert_eq!(echo_reply(&[]), None);
    }

    #[derive(Default)]
    struct Sink {
        reads: VecDeque<Vec<u8>>,
        writes: Vec<Vec<u8>>,
    }
    impl PacketSource for Sink {
        fn read_packet(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            let p = self.reads.pop_front().ok_or(io::ErrorKind::WouldBlock)?;
            buf[..p.len()].copy_from_slice(&p);
            Ok(p.len())
        }
    }
    impl PacketSink for Sink {
        fn write_packet(&mut self, parts: &[IoSlice<'_>]) -> io::Result<usize> {
            self.writes
                .push(parts.iter().flat_map(|p| p.iter().copied()).collect());
            Ok(0)
        }
    }

    #[test]
    fn requests_go_in_first_and_only_watched_replies_are_kept() {
        let echo = Echo::new();
        let mut t = Tap::new(Sink::default(), echo.clone());
        t.inner_mut().reads.push_back(vec![1, 2, 3]);
        let (a, b): (IpAddr, IpAddr) =
            ("198.18.0.1".parse().unwrap(), "198.18.0.2".parse().unwrap());
        let req = echo_request(a, b, 5, 1, &[0; 8]).unwrap();
        assert!(echo.send(req.clone()));
        let mut buf = [0u8; 256];
        let n = t.read_packet(&mut buf).unwrap();
        assert_eq!(&buf[..VNET_HDR_LEN], &[0; VNET_HDR_LEN]);
        assert_eq!(&buf[VNET_HDR_LEN..n], &req[..]);
        assert_eq!(t.read_packet(&mut buf).unwrap(), 3, "then the TUN's own");
        // A reply while nothing is watched goes to the kernel; once watched, it is kept,
        // split across parts as the loop writes it; another identifier goes through.
        let rep = answer(&req).unwrap();
        let hdr = [0u8; VNET_HDR_LEN];
        let parts = [
            IoSlice::new(&hdr),
            IoSlice::new(&rep[..30]),
            IoSlice::new(&rep[30..]),
        ];
        t.write_packet(&parts).unwrap();
        assert_eq!(t.inner().writes.len(), 1);
        echo.watch(5);
        t.write_packet(&parts).unwrap();
        assert_eq!(t.inner().writes.len(), 1, "kept");
        let other = answer(&echo_request(a, b, 6, 1, &[0; 8]).unwrap()).unwrap();
        t.write_packet(&[IoSlice::new(&hdr), IoSlice::new(&other)])
            .unwrap();
        assert_eq!(t.inner().writes.len(), 2);
        // A coalesced write is never looked into.
        let mut gso = hdr;
        gso[1] = 1;
        t.write_packet(&[IoSlice::new(&gso), IoSlice::new(&rep)])
            .unwrap();
        assert_eq!(t.inner().writes.len(), 3);
        let r = echo.replies();
        assert_eq!(r.len(), 1);
        assert_eq!((r[0].seq, r[0].from), (1, b));
        echo.unwatch();
        t.write_packet(&parts).unwrap();
        assert_eq!(t.inner().writes.len(), 4);
    }

    #[test]
    fn a_request_with_the_magic_is_answered_here_and_others_go_to_the_kernel() {
        let echo = Echo::new();
        let mut t = Tap::new(Sink::default(), echo.clone());
        let hdr = [0u8; VNET_HDR_LEN];
        let mut payload = MAGIC.to_vec();
        payload.extend_from_slice(&[7; 40]);
        for (a, b) in [
            (
                "198.18.0.1".parse::<IpAddr>().unwrap(),
                "198.18.0.2".parse::<IpAddr>().unwrap(),
            ),
            (
                "2001:2:0:5::1".parse().unwrap(),
                "2001:2:0:5::2".parse().unwrap(),
            ),
        ] {
            let req = echo_request(a, b, 9, 4, &payload).unwrap();
            // Split across parts the way the loop writes.
            t.write_packet(&[
                IoSlice::new(&hdr),
                IoSlice::new(&req[..5]),
                IoSlice::new(&req[5..]),
            ])
            .unwrap();
            assert!(t.inner().writes.is_empty(), "never reaches the kernel");
            let mut buf = [0u8; 256];
            let n = t.read_packet(&mut buf).unwrap();
            let reply = &buf[VNET_HDR_LEN..n];
            assert_eq!(
                echo_reply(reply),
                Some((9, 4, b)),
                "answered from b's address"
            );
            // An ordinary ping goes to the kernel.
            let plain = echo_request(a, b, 9, 5, &[7; 48]).unwrap();
            t.write_packet(&[IoSlice::new(&hdr), IoSlice::new(&plain)])
                .unwrap();
            assert_eq!(t.inner().writes.len(), 1);
            t.inner_mut().writes.clear();
        }
        assert_eq!(echo.answered(), 2);
        // Not an echo at all: straight through, nothing parsed past the header bytes.
        t.write_packet(&[
            IoSlice::new(&hdr),
            IoSlice::new(&[0x45, 0, 0, 20, 0, 0, 0, 0, 64, 17]),
        ])
        .unwrap();
        assert_eq!(t.inner().writes.len(), 1);
    }
}
