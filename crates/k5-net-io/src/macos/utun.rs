//! The macOS utun device: `socket(PF_SYSTEM, SOCK_DGRAM, SYSPROTO_CONTROL)`, `CTLIOCGINFO`
//! for `com.apple.net.utun_control`, then `connect` with unit 0, so the kernel picks the
//! next free `utunN`; the name is read back with `UTUN_OPT_IFNAME`. Making one needs
//! root. The device goes away when its descriptor is closed.
//!
//! **Packets.** Each read and each write is one packet, after a 4-byte prefix: the
//! packet's address family in network byte order ([`crate::bsd`]). A read is one
//! `readv` with the prefix in its own buffer and the packet where the batch wants it; a
//! write is one `writev` with the prefix in front of the packet's parts. utun has no
//! offloads, so nothing is split or coalesced: a [`Utun`] reads into a [`TxBatch`] and
//! writes from [`write_packets`] through the same traits a Linux TUN queue does, with a
//! zero virtio header in front of every packet read, and refuses a write whose virtio
//! header is not zero (a coalesced packet), which makes [`write_packets`] write that
//! group's packets one by one and stop coalescing that kind. Use [`Utun::gro`] for the
//! coalescer, and none of that happens.
//!
//! **Batches** come from looping the system call: [`TxBatch::fill`] reads until the
//! device has nothing more (`EWOULDBLOCK`) or the batch is full, and [`write_packets`]
//! writes each packet in turn.
//!
//! **Addresses, MTU and link state** by ioctl, on a datagram socket of the right family:
//! one IPv4 address (`SIOCAIFADDR`, point to point: its destination is itself, or the far
//! end's address), one IPv6 address (`SIOCAIFADDR_IN6`, with infinite lifetimes and no
//! duplicate address detection; with or without a far end), the MTU (`SIOCSIFMTU`), and
//! up (`SIOCSIFFLAGS`). Routes through it are added by a `PF_ROUTE` socket
//! ([`super::route`]). Nothing is shelled out.
//!
//! [`TxBatch`]: crate::TxBatch
//! [`TxBatch::fill`]: crate::TxBatch::fill

use std::io::{self, IoSlice};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};

use libc::c_int;

use super::sys::{
    self, CtlInfo, IFNAMSIZ, IfAliasReq, IfReq, IfReqOp, In6AliasReq, In6IfReq, X_MAX,
};
use crate::batch::{PacketSink, PacketSource, WriteReport, write_packets};
use crate::bsd::{self, PREFIX_LEN, SockAddr};
use crate::gro::{Coalescer, GroConfig, MAX_PARTS, Packets};
use crate::vnet::VNET_HDR_LEN;

/// The kernel control a utun is made through.
pub const UTUN_CONTROL_NAME: &str = "com.apple.net.utun_control";

/// `ND6_INFINITE_LIFETIME`, `<netinet6/nd6.h>`.
const INFINITE: u32 = 0xffff_ffff;
/// `IN6_IFF_NODAD`, `<netinet6/in6_var.h>`.
const IN6_IFF_NODAD: c_int = 0x20;
/// `IN6_IFF_TENTATIVE`, `IN6_IFF_DUPLICATED` and `IN6_IFF_DETACHED`: an address that
/// can't be used yet, or at all.
pub const IN6_IFF_UNUSABLE: c_int = 0x02 | 0x04 | 0x08;

/// Counters of a utun, since it was opened.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UtunStats {
    /// Packets read.
    pub reads: u64,
    /// Reads dropped: shorter than the prefix, an unknown family, or a family that is
    /// not the packet's IP version.
    pub bad_reads: u64,
    /// Writes made.
    pub writes: u64,
    /// Writes that failed, or were refused here (a coalesced packet, or one that is
    /// neither IPv4 nor IPv6).
    pub write_errors: u64,
    /// Read system calls made (`readv`, or `recvmsg_x` when batched), the ones that found
    /// nothing included.
    pub read_calls: u64,
    /// Of those, the ones that found nothing (`EWOULDBLOCK`).
    pub empty_reads: u64,
    /// Of those, the ones that read 0 bytes: the socket's read side had ended
    /// ([`bsd::read_utun_packet`]).
    pub closed_reads: u64,
    /// Times [`bsd::SKIP_MAX`] malformed reads in a row ended a read.
    pub skipped_out: u64,
    /// Write system calls made (`writev`, or `sendmsg_x` when batched).
    pub write_calls: u64,
    /// Times the kernel refused a batched call, which turned batching off for good.
    pub batch_refused: u64,
}

/// Batched reads and writes ([`Utun::set_batched`]): one `recvmsg_x` or `sendmsg_x` for
/// up to [`X_MAX`] packets, each with its family prefix.
struct Batched {
    /// Bytes a message may hold: the prefix and an MTU's packet.
    msg: usize,
    rslab: Box<[u8]>,
    rlens: [usize; X_MAX],
    rflags: [c_int; X_MAX],
    rn: usize,
    rnext: usize,
    wslab: Box<[u8]>,
    wlens: [usize; X_MAX],
    wn: usize,
}

/// A utun device: a non-blocking file descriptor, for one lane thread's poll loop.
pub struct Utun {
    fd: OwnedFd,
    name: String,
    stats: UtunStats,
    batched: Option<Box<Batched>>,
    reopener: Option<Reopener>,
}

/// What makes a fresh utun for [`Utun::reopen`], set up as the one it replaces (its MTU,
/// its addresses, up, and the routes through it): its descriptor.
pub type Reopener = Box<dyn FnMut() -> io::Result<OwnedFd> + Send>;

fn if_req(name: &str) -> io::Result<IfReq> {
    if name.is_empty() || name.len() >= IFNAMSIZ || name.as_bytes().contains(&0) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut r = IfReq {
        name: [0; IFNAMSIZ],
        data: [0; 16],
    };
    r.name[..name.len()].copy_from_slice(name.as_bytes());
    Ok(r)
}

fn mask4(prefix: u8) -> [u8; 4] {
    u32::MAX
        .checked_shl(32 - u32::from(prefix))
        .unwrap_or(0)
        .to_be_bytes()
}

fn mask6(prefix: u8) -> [u8; 16] {
    u128::MAX
        .checked_shl(128 - u32::from(prefix))
        .unwrap_or(0)
        .to_be_bytes()
}

impl Utun {
    /// Makes a utun (the kernel picks its number), non-blocking. Fails with `EPERM`
    /// unless run as root.
    pub fn open() -> io::Result<Utun> {
        let fd = sys::socket(libc::PF_SYSTEM, libc::SOCK_DGRAM, libc::SYSPROTO_CONTROL)?;
        let mut info = CtlInfo {
            ctl_id: 0,
            ctl_name: [0; 96],
        };
        info.ctl_name[..UTUN_CONTROL_NAME.len()].copy_from_slice(UTUN_CONTROL_NAME.as_bytes());
        sys::ctl_info(&fd, &mut info)?;
        sys::connect_ctl(&fd, info.ctl_id, 0)?;
        let name = sys::utun_name(&fd)?;
        sys::set_nonblocking(&fd)?;
        Ok(Utun {
            fd,
            name,
            stats: UtunStats::default(),
            batched: None,
            reopener: None,
        })
    }

    /// A utun opened elsewhere (the root helper's, handed over by `fdpass`): its
    /// descriptor, made non-blocking, and its name read from it.
    pub fn from_fd(fd: OwnedFd) -> io::Result<Utun> {
        let name = sys::utun_name(&fd)?;
        sys::set_nonblocking(&fd)?;
        Ok(Utun {
            fd,
            name,
            stats: UtunStats::default(),
            batched: None,
            reopener: None,
        })
    }

    /// Gives it what makes a fresh utun when its read side has ended ([`Utun::reopen`]).
    pub fn set_reopener(&mut self, r: Reopener) {
        self.reopener = Some(r);
    }

    /// Replaces this utun with a fresh one from the reopener (`Ok(None)` without one):
    /// the old descriptor is closed first, so that its unit, and with it its name, is
    /// free for the new one (the kernel gives the lowest free unit); then the reopener
    /// makes the new one, and this takes its descriptor and reads its name. Returns the
    /// old name and the new. If the reopener fails, this holds `/dev/null` (every read
    /// of it is 0 bytes, a failed read) until the next reopen. The counters go on.
    pub fn reopen(&mut self) -> io::Result<Option<(String, String)>> {
        let Some(mut make) = self.reopener.take() else {
            return Ok(None);
        };
        let old = self.name.clone();
        let stand_in = OwnedFd::from(std::fs::File::open("/dev/null")?);
        drop(std::mem::replace(&mut self.fd, stand_in));
        let made = make();
        self.reopener = Some(make);
        let fd = made?;
        let name = sys::utun_name(&fd)?;
        sys::set_nonblocking(&fd)?;
        self.fd = fd;
        self.name = name;
        if self.batched.is_some() {
            self.set_batched(true)?;
        }
        Ok(Some((old, self.name.clone())))
    }

    /// Its descriptor, to hand over: the utun lives until every copy of it is closed.
    pub fn into_fd(self) -> OwnedFd {
        self.fd
    }

    /// The device's name (`utunN`).
    pub fn name(&self) -> &str {
        &self.name
    }

    /// What may be coalesced on writes to it: nothing.
    pub fn gro(&self) -> GroConfig {
        GroConfig::OFF
    }

    /// The device's interface index (`if_nametoindex`), which routes through it name
    /// (`route::add_route`).
    pub fn index(&self) -> io::Result<u32> {
        sys::if_index(&self.name)
    }

    /// The counters.
    pub fn stats(&self) -> UtunStats {
        self.stats
    }

    /// Reads and writes up to [`X_MAX`] packets a system call (`recvmsg_x`, `sendmsg_x`
    /// on the kernel-control socket), if the kernel takes them there: the first refusal
    /// turns batching off for good and is counted (`batch_refused`). Reads are cut to
    /// the MTU the device has now (a longer packet is counted as a bad read), so set the
    /// MTU first. Writes wait in the batch until it is full or [`PacketSink::flush`].
    /// Off (`on` false) flushes nothing: call `flush` first.
    pub fn set_batched(&mut self, on: bool) -> io::Result<()> {
        if !on {
            self.batched = None;
            return Ok(());
        }
        let msg = PREFIX_LEN + self.mtu()? as usize;
        self.batched = Some(Box::new(Batched {
            msg,
            rslab: vec![0u8; msg * X_MAX].into_boxed_slice(),
            rlens: [0; X_MAX],
            rflags: [0; X_MAX],
            rn: 0,
            rnext: 0,
            wslab: vec![0u8; msg * X_MAX].into_boxed_slice(),
            wlens: [0; X_MAX],
            wn: 0,
        }));
        Ok(())
    }

    /// True while reads and writes are batched.
    pub fn is_batched(&self) -> bool {
        self.batched.is_some()
    }

    /// A batched call the kernel refused: batching goes off for good.
    fn refused(e: &io::Error) -> bool {
        matches!(
            e.raw_os_error(),
            Some(libc::EOPNOTSUPP | libc::ENOTSUP | libc::EINVAL | libc::ENOSYS)
        )
    }

    /// The next packet of the batched reads, or `None` with batching refused (read one
    /// by one then).
    fn read_batched(&mut self, pkt: &mut [u8]) -> Option<io::Result<usize>> {
        loop {
            let b = self.batched.as_mut()?;
            if b.rnext == b.rn {
                b.rn = 0;
                b.rnext = 0;
                self.stats.read_calls += 1;
                let r =
                    sys::recv_x_plain(&self.fd, &mut b.rslab, b.msg, &mut b.rlens, &mut b.rflags);
                match r {
                    Ok(0) => {
                        self.stats.empty_reads += 1;
                        return Some(Err(io::ErrorKind::WouldBlock.into()));
                    }
                    Ok(n) => b.rn = n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        self.stats.empty_reads += 1;
                        return Some(Err(e));
                    }
                    Err(e) if Self::refused(&e) => {
                        self.stats.batch_refused += 1;
                        self.batched = None;
                        return None;
                    }
                    Err(e) => return Some(Err(e)),
                }
            }
            let i = b.rnext;
            b.rnext += 1;
            let n = b.rlens[i].min(b.msg);
            let at = i * b.msg;
            let body = n.saturating_sub(PREFIX_LEN);
            let mut prefix = [0u8; PREFIX_LEN];
            if n < PREFIX_LEN || b.rflags[i] & libc::MSG_TRUNC != 0 || body > pkt.len() {
                self.stats.bad_reads += 1;
                continue;
            }
            prefix.copy_from_slice(&b.rslab[at..at + PREFIX_LEN]);
            pkt[..body].copy_from_slice(&b.rslab[at + PREFIX_LEN..at + n]);
            if bsd::read_prefix(prefix, &pkt[..body]).is_err() {
                self.stats.bad_reads += 1;
                continue;
            }
            self.stats.reads += 1;
            return Some(Ok(body));
        }
    }

    /// Sends the batched writes; returns how many packets were lost.
    fn flush_batched(&mut self) -> usize {
        let Some(b) = self.batched.as_mut() else {
            return 0;
        };
        let total = b.wn;
        let mut done = 0;
        let mut tries = 0;
        while done < total && tries < 2 {
            tries += 1;
            let mut iov = [IoSlice::new(&[]); X_MAX];
            for (k, v) in iov.iter_mut().enumerate().take(total).skip(done) {
                let at = k * b.msg;
                *v = IoSlice::new(&b.wslab[at..at + b.wlens[k]]);
            }
            self.stats.write_calls += 1;
            match sys::send_x_plain(&self.fd, &iov[done..total]) {
                Ok(n) => done += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => tries -= 1,
                Err(e) if Self::refused(&e) && done == 0 => {
                    self.stats.batch_refused += 1;
                    // One by one, then batching off.
                    let (fd, b) = (&self.fd, self.batched.take().expect("batched"));
                    let mut lost = 0;
                    for k in 0..total {
                        let at = k * b.msg;
                        self.stats.write_calls += 1;
                        match sys::writev(fd, &[IoSlice::new(&b.wslab[at..at + b.wlens[k]])]) {
                            Ok(_) => self.stats.writes += 1,
                            Err(_) => {
                                self.stats.write_errors += 1;
                                lost += 1;
                            }
                        }
                    }
                    return lost;
                }
                Err(_) => break,
            }
        }
        let b = self.batched.as_mut().expect("batched");
        b.wn = 0;
        self.stats.writes += done as u64;
        let lost = total - done;
        self.stats.write_errors += lost as u64;
        lost
    }

    /// Queues one packet (parts after a zero virtio header) in the batched writes.
    fn write_batched(&mut self, parts: &[IoSlice<'_>]) -> io::Result<usize> {
        let einval = || io::Error::from_raw_os_error(libc::EINVAL);
        let Some((hdr, body)) = parts.split_first() else {
            return Err(einval());
        };
        if hdr.len() != VNET_HDR_LEN || hdr.iter().any(|b| *b != 0) || body.len() > MAX_PARTS {
            return Err(einval());
        }
        let first = body.iter().find(|p| !p.is_empty()).ok_or_else(einval)?;
        let prefix = bsd::prefix_for(first).ok_or_else(einval)?;
        let len: usize = body.iter().map(|p| p.len()).sum();
        let full = {
            let b = self.batched.as_mut().expect("batched");
            if PREFIX_LEN + len > b.msg {
                return Err(io::Error::from_raw_os_error(libc::EMSGSIZE));
            }
            let at = b.wn * b.msg;
            b.wslab[at..at + PREFIX_LEN].copy_from_slice(&prefix);
            let mut o = at + PREFIX_LEN;
            for p in body {
                b.wslab[o..o + p.len()].copy_from_slice(p);
                o += p.len();
            }
            b.wlens[b.wn] = PREFIX_LEN + len;
            b.wn += 1;
            b.wn == X_MAX
        };
        if full {
            self.flush_batched();
        }
        Ok(len)
    }

    /// Reads one packet into `buf` after a zero virtio header, as a Linux TUN without
    /// offloads hands it over. Returns the virtio header's and the packet's bytes.
    /// `WouldBlock` when there is none. A malformed read (module documentation) is
    /// counted and skipped; a read of 0 bytes is an error of kind `UnexpectedEof`, and
    /// every outcome is counted ([`bsd::read_utun_packet`]).
    pub fn read_packet(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.len() <= VNET_HDR_LEN {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let (hdr, pkt) = buf.split_at_mut(VNET_HDR_LEN);
        hdr.fill(0);
        if let Some(r) = self.read_batched(pkt) {
            return r.map(|body| VNET_HDR_LEN + body);
        }
        let mut c = bsd::UtunReads::default();
        let fd = &self.fd;
        let r = bsd::read_utun_packet(
            |prefix, pkt| sys::read_prefixed(fd, prefix, pkt),
            pkt,
            &mut c,
        );
        let s = &mut self.stats;
        s.read_calls += c.read_calls;
        s.reads += c.reads;
        s.bad_reads += c.bad_reads;
        s.empty_reads += c.empty_reads;
        s.closed_reads += c.closed_reads;
        s.skipped_out += c.skipped_out;
        match r {
            Ok(body) => Ok(VNET_HDR_LEN + body),
            // Said with what the descriptor is now: whether it is still this utun's
            // kernel-control socket, what it holds and its flags (macOS 26's loop read 0
            // bytes again and again; this says from what).
            Err(e) if e.kind() != io::ErrorKind::WouldBlock => Err(io::Error::new(
                e.kind(),
                format!("{e}; {}", self.describe(c.last_len)),
            )),
            Err(e) => Err(e),
        }
    }

    /// What the descriptor is now, for a read that went wrong: its number, the name the
    /// kernel gives its utun now, its type, pending error, bytes waiting and flags, and
    /// the length the last malformed read returned.
    fn describe(&self, last_len: u64) -> String {
        let fd = &self.fd;
        let show = |r: io::Result<c_int>| r.map_or_else(|e| e.to_string(), |v| format!("{v:#x}"));
        format!(
            "descriptor {} (opened as {}): utun name now {}, SO_TYPE {}, SO_ERROR {}, FIONREAD {}, F_GETFL {}, last malformed read {last_len} bytes",
            fd.as_raw_fd(),
            self.name,
            sys::utun_name(fd).unwrap_or_else(|e| e.to_string()),
            show(sys::getsockopt_int(fd, libc::SOL_SOCKET, libc::SO_TYPE)),
            show(sys::getsockopt_int(fd, libc::SOL_SOCKET, libc::SO_ERROR)),
            show(sys::bytes_waiting(fd)),
            show(sys::status_flags(fd)),
        )
    }

    /// Writes one packet given as a virtio header and then the packet's parts (one
    /// `writev`, the family prefix first). The header must be zero: utun takes no
    /// super-packets; anything else is refused with an error of kind `InvalidInput`
    /// (`EINVAL`), as is a packet that is neither IPv4 nor IPv6. Returns the packet's
    /// bytes written.
    pub fn write_parts(&mut self, parts: &[IoSlice<'_>]) -> io::Result<usize> {
        if self.batched.is_some() {
            let r = self.write_batched(parts);
            if r.is_err() {
                self.stats.write_errors += 1;
            }
            return r;
        }
        let r = self.write_inner(parts);
        match &r {
            Ok(_) => self.stats.writes += 1,
            Err(_) => self.stats.write_errors += 1,
        }
        r
    }

    fn write_inner(&mut self, parts: &[IoSlice<'_>]) -> io::Result<usize> {
        let einval = || io::Error::from_raw_os_error(libc::EINVAL);
        let Some((hdr, body)) = parts.split_first() else {
            return Err(einval());
        };
        if hdr.len() != VNET_HDR_LEN || hdr.iter().any(|b| *b != 0) || body.len() > MAX_PARTS {
            return Err(einval());
        }
        let first = body.iter().find(|p| !p.is_empty()).ok_or_else(einval)?;
        let prefix = bsd::prefix_for(first).ok_or_else(einval)?;
        let mut iov = [IoSlice::new(&[]); MAX_PARTS + 1];
        iov[0] = IoSlice::new(&prefix);
        for (d, s) in iov[1..].iter_mut().zip(body) {
            *d = IoSlice::new(s);
        }
        loop {
            self.stats.write_calls += 1;
            match sys::writev(&self.fd, &iov[..1 + body.len()]) {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                r => return Ok(r?.saturating_sub(PREFIX_LEN)),
            }
        }
    }

    /// Writes `pkts` with `gro` (see [`write_packets`]); with [`Utun::gro`], one by one.
    pub fn write_batch<P: Packets + ?Sized>(
        &mut self,
        pkts: &P,
        gro: &mut Coalescer,
    ) -> WriteReport {
        write_packets(pkts, gro, self)
    }

    /// Sets the MTU.
    pub fn set_mtu(&self, mtu: u32) -> io::Result<()> {
        let s = sys::socket(libc::AF_INET, libc::SOCK_DGRAM, 0)?;
        let mut r = if_req(&self.name)?;
        let mtu = c_int::try_from(mtu).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        r.data[..4].copy_from_slice(&mtu.to_ne_bytes());
        sys::ioctl_ifreq(&s, IfReqOp::SetMtu, &mut r)
    }

    /// The link's MTU, read back by `SIOCGIFMTU`.
    pub fn mtu(&self) -> io::Result<u32> {
        link_mtu(&self.name)
    }

    /// True if the link is up (`IFF_UP`, read back by `SIOCGIFFLAGS`).
    pub fn is_up(&self) -> io::Result<bool> {
        Ok(link_flags(&self.name)? & libc::IFF_UP != 0)
    }

    /// Brings the link up.
    pub fn set_up(&self) -> io::Result<()> {
        self.set_link(true)
    }

    /// Takes the link down.
    pub fn set_down(&self) -> io::Result<()> {
        self.set_link(false)
    }

    fn set_link(&self, up: bool) -> io::Result<()> {
        let s = sys::socket(libc::AF_INET, libc::SOCK_DGRAM, 0)?;
        let mut r = if_req(&self.name)?;
        sys::ioctl_ifreq(&s, IfReqOp::GetFlags, &mut r)?;
        let bits = (libc::IFF_UP | libc::IFF_RUNNING) as i16;
        let old = i16::from_ne_bytes([r.data[0], r.data[1]]);
        let flags = if up { old | bits } else { old & !bits };
        r.data[..2].copy_from_slice(&flags.to_ne_bytes());
        sys::ioctl_ifreq(&s, IfReqOp::SetFlags, &mut r)
    }

    /// Adds an IPv4 address with its prefix length. utun is point to point: the
    /// destination is the address itself, as other utun users set it, and the prefix is
    /// routed through the device by [`super::route::add_route`].
    pub fn set_ipv4(&self, addr: Ipv4Addr, prefix: u8) -> io::Result<()> {
        self.set_ipv4_p2p(addr, addr, prefix)
    }

    /// Adds an IPv4 address with the far end `dest` and a prefix length. The kernel adds
    /// a route to `dest` through the device.
    pub fn set_ipv4_p2p(&self, addr: Ipv4Addr, dest: Ipv4Addr, prefix: u8) -> io::Result<()> {
        if prefix > 32 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let s = sys::socket(libc::AF_INET, libc::SOCK_DGRAM, 0)?;
        let sin = |ip: [u8; 4]| {
            let mut b = [0u8; 16];
            b.copy_from_slice(&SockAddr::new(&SocketAddr::from((ip, 0))).b[..16]);
            b
        };
        let mut r = IfAliasReq {
            name: if_req(&self.name)?.name,
            addr: sin(addr.octets()),
            dst: sin(dest.octets()),
            mask: sin(mask4(prefix)),
        };
        sys::ioctl_add_addr4(&s, &mut r)
    }

    /// Adds an IPv6 address with its prefix length, with infinite lifetimes and no
    /// duplicate address detection (`IN6_IFF_NODAD`: nothing else is on a utun's link,
    /// and an address under detection can't be used for a second or so).
    pub fn set_ipv6(&self, addr: Ipv6Addr, prefix: u8) -> io::Result<()> {
        self.add_ipv6(addr, None, prefix)
    }

    /// Adds an IPv6 address with the far end `dest` (the prefix is then 128, as the
    /// kernel requires of a destination); the kernel adds a route to `dest` through the
    /// device.
    pub fn set_ipv6_p2p(&self, addr: Ipv6Addr, dest: Ipv6Addr) -> io::Result<()> {
        self.add_ipv6(addr, Some(dest), 128)
    }

    fn add_ipv6(&self, addr: Ipv6Addr, dest: Option<Ipv6Addr>, prefix: u8) -> io::Result<()> {
        if prefix > 128 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let s = sys::socket(libc::AF_INET6, libc::SOCK_DGRAM, 0)?;
        let sin6 = |ip: Ipv6Addr| SockAddr::new(&SocketAddr::V6(SocketAddrV6::new(ip, 0, 0, 0))).b;
        let mut r = In6AliasReq {
            name: if_req(&self.name)?.name,
            addr: sin6(addr),
            dst: dest.map_or([0; 28], sin6),
            mask: sin6(Ipv6Addr::from(mask6(prefix))),
            flags: IN6_IFF_NODAD,
            expire: 0,
            preferred: 0,
            vltime: INFINITE,
            pltime: INFINITE,
        };
        sys::ioctl_add_addr6(&s, &mut r)
    }
}

impl PacketSource for Utun {
    fn read_packet(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        Utun::read_packet(self, buf)
    }

    fn reopen(&mut self) -> io::Result<Option<(String, String)>> {
        Utun::reopen(self)
    }

    fn calls(&self) -> Option<crate::DeviceCalls> {
        let s = self.stats();
        Some(crate::DeviceCalls {
            read_calls: s.read_calls,
            empty_reads: s.empty_reads,
            write_calls: s.write_calls,
        })
    }
}

impl PacketSink for Utun {
    fn write_packet(&mut self, parts: &[IoSlice<'_>]) -> io::Result<usize> {
        self.write_parts(parts)
    }

    fn flush(&mut self) -> usize {
        self.flush_batched()
    }
}

impl AsFd for Utun {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

impl AsRawFd for Utun {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

/// The MTU of link `name`, by `SIOCGIFMTU`.
pub fn link_mtu(name: &str) -> io::Result<u32> {
    let s = sys::socket(libc::AF_INET, libc::SOCK_DGRAM, 0)?;
    let mut r = if_req(name)?;
    sys::ioctl_ifreq(&s, IfReqOp::GetMtu, &mut r)?;
    let mtu = c_int::from_ne_bytes([r.data[0], r.data[1], r.data[2], r.data[3]]);
    u32::try_from(mtu).map_err(|_| io::Error::from(io::ErrorKind::InvalidData))
}

/// The flags (`IFF_*`) of link `name`, by `SIOCGIFFLAGS`.
pub fn link_flags(name: &str) -> io::Result<c_int> {
    let s = sys::socket(libc::AF_INET, libc::SOCK_DGRAM, 0)?;
    let mut r = if_req(name)?;
    sys::ioctl_ifreq(&s, IfReqOp::GetFlags, &mut r)?;
    Ok(c_int::from(u16::from_ne_bytes([r.data[0], r.data[1]])))
}

/// The first IPv4 address of link `name`, by `SIOCGIFADDR`; `None` if it has none
/// (`EADDRNOTAVAIL`).
pub fn ipv4_addr(name: &str) -> io::Result<Option<Ipv4Addr>> {
    let s = sys::socket(libc::AF_INET, libc::SOCK_DGRAM, 0)?;
    let mut r = if_req(name)?;
    match sys::ioctl_ifreq(&s, IfReqOp::GetAddr, &mut r) {
        Ok(()) => {}
        Err(e) if e.raw_os_error() == Some(libc::EADDRNOTAVAIL) => return Ok(None),
        Err(e) => return Err(e),
    }
    match bsd::decode(&r.data, 16) {
        Some(SocketAddr::V4(a)) => Ok(Some(*a.ip())),
        _ => Err(io::ErrorKind::InvalidData.into()),
    }
}

/// The flags (`IN6_IFF_*`) of IPv6 address `addr` on link `name`, by
/// `SIOCGIFAFLAG_IN6`; `None` if the link doesn't have it (`EADDRNOTAVAIL`).
pub fn ipv6_addr_flags(name: &str, addr: Ipv6Addr) -> io::Result<Option<c_int>> {
    let s = sys::socket(libc::AF_INET6, libc::SOCK_DGRAM, 0)?;
    let mut r = In6IfReq {
        name: if_req(name)?.name,
        data: [0; 272],
    };
    r.data[..28]
        .copy_from_slice(&SockAddr::new(&SocketAddr::V6(SocketAddrV6::new(addr, 0, 0, 0))).b);
    match sys::ioctl_addr6_flags(&s, &mut r) {
        Ok(()) => Ok(Some(c_int::from_ne_bytes([
            r.data[0], r.data[1], r.data[2], r.data[3],
        ]))),
        Err(e) if e.raw_os_error() == Some(libc::EADDRNOTAVAIL) => Ok(None),
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The daemon's own read path, its buffers and calls (`TxBatch::fill`, then
    /// `Utun::read_packet`, then one `readv` of the 4-byte prefix and a 65535-byte body,
    /// `SUPER_LEN` less the virtio header), on an `AF_UNIX` datagram pair standing in for
    /// the utun's kernel-control socket: a 52-byte datagram (the prefix and a 48-byte IPv4
    /// packet, as a macOS 26 utun handed over to a probe) is one packet; with nothing
    /// waiting, a would-block; with its read side ended, a read of 0 bytes, which is an
    /// error saying what the descriptor is (here: not a utun), every call counted.
    #[test]
    fn the_daemons_read_path_reads_a_datagram_and_says_a_read_of_nothing() {
        use std::os::unix::net::UnixDatagram;

        use crate::batch::{Layout, TxBatch};
        let (a, b) = UnixDatagram::pair().unwrap();
        b.set_nonblocking(true).unwrap();
        // The same socket, to end its read side later.
        let same = b.try_clone().unwrap();
        let mut u = Utun {
            fd: OwnedFd::from(b),
            name: "stand-in".into(),
            stats: UtunStats::default(),
            batched: None,
            reopener: None,
        };
        let mut ip = vec![
            0x45u8, 0, 0, 48, 0, 1, 0, 0, 64, 1, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
        ];
        ip.extend_from_slice(&[8, 0, 0, 0, 0, 1, 0, 1]);
        ip.resize(48, 0x5A);
        let mut d = bsd::AF_INET.to_be_bytes().to_vec();
        d.extend_from_slice(&ip);
        assert_eq!(a.send(&d).unwrap(), 52);
        let mut batch = TxBatch::new(Layout::new(16, 16, 16, 2048).unwrap(), 8);
        assert_eq!(batch.fill(&mut u).unwrap(), 1);
        assert_eq!(batch.inner(0), &ip[..]);
        // The fill reads on until the socket has nothing: one packet, one would-block.
        let s = u.stats();
        assert_eq!((s.read_calls, s.reads, s.empty_reads), (2, 1, 1));
        assert_eq!(batch.fill(&mut u).unwrap(), 0);
        assert_eq!((u.stats().read_calls, u.stats().empty_reads), (3, 2));
        // Its read side ended (`shutdown(SHUT_RD)`: every read is then 0 bytes, as the
        // mini's utun was; macOS answers a closed peer with `ECONNRESET` instead).
        same.shutdown(std::net::Shutdown::Read).unwrap();
        let e = batch.fill(&mut u).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof, "{e}");
        let said = e.to_string();
        assert!(
            said.contains("read 0 bytes") && said.contains("(opened as stand-in)"),
            "{said}"
        );
        assert_eq!((u.stats().read_calls, u.stats().closed_reads), (4, 1));
    }

    #[test]
    fn masks_follow_the_prefix() {
        assert_eq!(mask4(0), [0, 0, 0, 0]);
        assert_eq!(mask4(24), [255, 255, 255, 0]);
        assert_eq!(mask4(32), [255; 4]);
        assert_eq!(mask6(0), [0; 16]);
        assert_eq!(mask6(64)[..9], [255, 255, 255, 255, 255, 255, 255, 255, 0]);
        assert_eq!(mask6(128), [255; 16]);
    }

    #[test]
    fn link_reads_see_the_loopback_device_and_refuse_bad_names() {
        assert!(link_mtu("lo0").unwrap() >= 1280);
        assert_ne!(link_flags("lo0").unwrap() & libc::IFF_UP, 0);
        assert_eq!(ipv4_addr("lo0").unwrap(), Some(Ipv4Addr::LOCALHOST));
        assert!(
            ipv6_addr_flags("lo0", Ipv6Addr::LOCALHOST)
                .unwrap()
                .is_some()
        );
        assert_eq!(
            ipv6_addr_flags("lo0", "2001:2::9".parse().unwrap()).unwrap(),
            None
        );
        for n in ["", "sixteen-bytes-xx", "a\0b"] {
            assert_eq!(
                link_mtu(n).unwrap_err().kind(),
                io::ErrorKind::InvalidInput,
                "{n:?}"
            );
        }
    }

    /// Making a utun needs root: a compute job (not root) is refused with EPERM.
    #[test]
    fn opening_without_root_is_refused() {
        if !sys::is_root() {
            let e = Utun::open().err().expect("refused without root");
            assert_eq!(e.raw_os_error(), Some(libc::EPERM));
        }
    }
}
