//! One UDP socket of a lane port: `UDP_SEGMENT` sends and `UDP_GRO` receives, or
//! `sendmmsg` and `recvmmsg` where those are missing, chosen when the socket is made.
//!
//! **"Don't fragment", per packet** (`spec/k5p-paths-v1.md` §8). Each packet of a
//! [`TxBatch`] carries a [`Df`] need, and the socket is switched to it before the packet
//! is sent. Linux has no per-packet control for IPv4 UDP, so the switch is a socket
//! option, made only when the need changes from one run of packets to the next, and
//! counted (`UdpStats::df_switches`). The state belongs to the socket, not to a handle:
//! every handle on one socket ([`Udp::try_clone`]) shares one record of it behind a
//! lock, and a send holds that lock from the switch until the packets are handed to the
//! kernel, so a lane sending from another lane's socket can never send in the state the
//! other asked for.
//!
//! - **[`Df::Set`], the state a socket is made in.** `IP_MTU_DISCOVER = IP_PMTUDISC_PROBE`
//!   (IPv4) or `IPV6_MTU_DISCOVER = IPV6_PMTUDISC_PROBE` with no fragment size
//!   (`IPV6_MTU = 0`): DF is set on every IPv4 packet, nothing is fragmented at the
//!   source, and the kernel's path-MTU cache is ignored, so an outer ICMP about size
//!   changes nothing, as the spec says. A packet larger than the device allows is refused
//!   by the kernel (`EMSGSIZE`), counted and dropped.
//! - **[`Df::Clear`]**, the floor of a path below 1312 bytes. `IP_PMTUDISC_OMIT` (IPv4):
//!   DF clear, so a router may fragment, still ignoring ICMP. `IPV6_PMTUDISC_OMIT` with
//!   `IPV6_MTU = 1280` (IPv6): the kernel fragments at the source to the size every IPv6
//!   link carries. (Under `PROBE` or `DO` Linux never fragments an IPv6 datagram at the
//!   source, whatever `IPV6_DONTFRAG` says; measured, see the tests.) These packets are
//!   sent with `sendmmsg`, never GSO: the kernel refuses a GSO segment longer than the
//!   fragment size (`EINVAL`), and that error must not be read as a GSO failure.
//! - `IPV6_DONTFRAG` stays 0: under `PROBE` it adds nothing, and under `OMIT` it would
//!   refuse what is to be fragmented.
//!
//! **Sending.** [`Udp::send`] walks a [`TxBatch`] in order and sends the packets that are
//! for this socket's address family and not sent yet. With GSO, each run of consecutive
//! packets to one address whose sizes are equal (the last may be shorter) is one
//! `sendmsg` with a `UDP_SEGMENT` control message: at most 128 packets (the measured
//! kernel limit) and 65507 bytes a run. Without GSO, packets go up to 64 at a time with
//! `sendmmsg`.
//!
//! **TOS and traffic class, per packet** (ECN, RFC 6040). Each packet of a [`TxBatch`]
//! carries the outer TOS (IPv4) or traffic class (IPv6) to send it with
//! ([`TxBatch::set_tos`]; 0 by default, which sends no control message and leaves the
//! socket's default, 0). A packet whose value is not 0 is sent with an `IP_TOS` or
//! `IPV6_TCLASS` control message: one per GSO send, which applies to every segment, so a
//! GSO run is also packets of one value; one per message with `sendmmsg`, so its runs
//! are not broken by it. Every socket asks for the value of what it receives
//! (`IP_RECVTOS`, `IPV6_RECVTCLASS`), and each datagram of an [`RxBatch`] carries it
//! ([`RxBatch::tos`]): the kernel's GRO never merges datagrams whose TOS differs, so
//! every datagram of a train has the train's.
//!
//! **A GSO send that fails** with `EIO` (a device that can't checksum, as a TUN without
//! CSUM was measured to do) or `EINVAL` is counted, and its packets are sent once more
//! with `sendmmsg`. After `EIO`, or after `EINVAL` when that resend went through whole,
//! the socket uses `sendmmsg` from then on (counted). `EINVAL` followed by `EMSGSIZE` on
//! the resend was a size problem, not a GSO one, and GSO stays on. Nothing is retried
//! more than that.

use std::io::{self, IoSlice};
use std::net::SocketAddr;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use super::sys::{self, AddrBuf, MMSG_MAX, Recv};
use crate::batch::{Df, GRO_LEN, RxBatch, TxBatch};

/// The most segments one GSO send carries (129 is refused with `EINVAL`, measured on
/// kernel 6.8).
pub const GSO_MAX_SEGMENTS: usize = 128;
/// The most bytes one GSO send carries: the largest UDP payload over IPv4.
pub const GSO_MAX_BYTES: usize = 65507;

/// What a socket may use, if the kernel has it. Both are on by default; turning one off
/// forces the `sendmmsg` or `recvmmsg` fallback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UdpOptions {
    /// `UDP_SEGMENT` sends.
    pub gso: bool,
    /// `UDP_GRO` receives.
    pub gro: bool,
}

impl Default for UdpOptions {
    fn default() -> Self {
        UdpOptions {
            gso: true,
            gro: true,
        }
    }
}

/// Counters of a socket, since it was made.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UdpStats {
    /// GSO sends that went through.
    pub gso_sends: u64,
    /// `sendmmsg` calls that sent at least one packet.
    pub mmsg_sends: u64,
    /// Plain `sendmsg` calls (a run of one packet).
    pub single_sends: u64,
    /// Packets sent.
    pub sent: u64,
    /// Packets dropped because they were larger than the path allows (`EMSGSIZE`).
    pub too_big: u64,
    /// Packets dropped for another send error.
    pub send_errors: u64,
    /// GSO sends that failed with `EIO` or `EINVAL`.
    pub gso_errors: u64,
    /// The socket stopped using GSO after one (0 or 1).
    pub gso_turned_off: u64,
    /// recvmmsg calls that received something.
    pub recv_calls: u64,
    /// Datagrams received.
    pub received: u64,
    /// Messages that held more than one datagram (GRO trains).
    pub trains: u64,
    /// Messages dropped because they were cut short (`MSG_TRUNC`).
    pub truncated: u64,
    /// Times the socket's "don't fragment" state was switched (one or two socket
    /// options each).
    pub df_switches: u64,
    /// Messages received without a TOS or traffic-class control message (counted, and
    /// read as 0).
    pub tos_missing: u64,
    /// Messages received without the local address they arrived at (`IP_PKTINFO`,
    /// `IPV6_PKTINFO`).
    pub local_missing: u64,
}

/// A socket's kernel buffers, in bytes, as the kernel reports them ([`Udp::buffers`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Buffers {
    /// The send buffer (`SO_SNDBUF`).
    pub send: usize,
    /// The receive buffer (`SO_RCVBUF`).
    pub recv: usize,
}

/// What one [`Udp::send`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SendReport {
    /// Packets sent.
    pub sent: usize,
    /// Packets dropped (too big, or another error).
    pub dropped: usize,
    /// The socket's buffer was full: the packets not yet sent are still marked so, for a
    /// later `send` once the socket is writable.
    pub blocked: bool,
    /// The send was stopped by `ENOBUFS` with the socket possibly writable (macOS; never
    /// on Linux, where a full socket says `EAGAIN` and poll(2) agrees).
    pub no_buffers: bool,
}

/// A UDP socket of one address family, non-blocking.
pub struct Udp {
    fd: OwnedFd,
    /// The last [`Udp::recv`] stopped with its batch full, not with the socket empty.
    last_full: bool,
    v6: bool,
    /// The socket's "don't fragment" state, shared by every handle on it.
    df: Arc<Mutex<Df>>,
    gso: bool,
    gro: bool,
    local: SocketAddr,
    stats: UdpStats,
    /// Send errors made to order (soak tests, feature `inject`).
    inject: crate::inject::Inject,
}

/// Whether a failed GSO send turns GSO off, given its errno and what the resend of the
/// same packets with `sendmmsg` did. See the module documentation.
pub(crate) fn gso_off_after(errno: Option<i32>, resend: &SendReport) -> bool {
    match errno {
        Some(libc::EIO) => true,
        Some(libc::EINVAL) => resend.dropped == 0 && !resend.blocked,
        _ => false,
    }
}

fn fatal(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::EBADF | libc::ENOTSOCK | libc::EFAULT)
    )
}

// `IP_PMTUDISC_*` and `IPV6_PMTUDISC_*` (linux/in.h, linux/in6.h): the same values.
const PMTUDISC_PROBE: i32 = 3;
const PMTUDISC_OMIT: i32 = 5;

/// Puts a socket in one of the two "don't fragment" states (module documentation).
fn apply_df(fd: &OwnedFd, v6: bool, df: Df) -> io::Result<()> {
    let disc = match df {
        Df::Set => PMTUDISC_PROBE,
        Df::Clear => PMTUDISC_OMIT,
    };
    if v6 {
        let frag = match df {
            Df::Set => 0,
            Df::Clear => IPV6_MIN_MTU,
        };
        sys::setsockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_MTU, frag)?;
        sys::setsockopt_int(fd, libc::IPPROTO_IPV6, libc::IPV6_MTU_DISCOVER, disc)
    } else {
        sys::setsockopt_int(fd, libc::IPPROTO_IP, libc::IP_MTU_DISCOVER, disc)
    }
}

/// The size every IPv6 link carries (RFC 8200 §5): what a [`Df::Clear`] packet is
/// fragmented to at the source.
pub const IPV6_MIN_MTU: i32 = 1280;

enum Run {
    Done,
    Blocked,
}

impl Udp {
    /// A socket bound to `addr`, in the [`Df::Set`] state, with GSO and GRO if `opts`
    /// allows them and the kernel accepts them (each probed once, here, with
    /// `setsockopt`).
    pub fn bind(addr: SocketAddr, opts: UdpOptions) -> io::Result<Udp> {
        let v6 = addr.is_ipv6();
        let fd = sys::socket(
            if v6 { libc::AF_INET6 } else { libc::AF_INET },
            libc::SOCK_DGRAM,
        )?;
        if v6 {
            sys::setsockopt_int(&fd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 1)?;
            sys::setsockopt_int(&fd, libc::IPPROTO_IPV6, libc::IPV6_DONTFRAG, 0)?;
        }
        apply_df(&fd, v6, Df::Set)?;
        if v6 {
            sys::setsockopt_int(&fd, libc::IPPROTO_IPV6, libc::IPV6_RECVTCLASS, 1)?;
            sys::setsockopt_int(&fd, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, 1)?;
        } else {
            sys::setsockopt_int(&fd, libc::IPPROTO_IP, libc::IP_RECVTOS, 1)?;
            sys::setsockopt_int(&fd, libc::IPPROTO_IP, libc::IP_PKTINFO, 1)?;
        }
        sys::bind(&fd, &addr)?;
        // GSO: a segment size can be set (and is set back to none; each send carries
        // its own as a control message).
        let gso = opts.gso
            && sys::setsockopt_int(&fd, sys::SOL_UDP, sys::UDP_SEGMENT, 1200).is_ok()
            && sys::setsockopt_int(&fd, sys::SOL_UDP, sys::UDP_SEGMENT, 0).is_ok();
        let gro = opts.gro && sys::setsockopt_int(&fd, sys::SOL_UDP, sys::UDP_GRO, 1).is_ok();
        let local = sys::local_addr(&fd)?;
        Ok(Udp {
            last_full: false,
            fd,
            v6,
            df: Arc::new(Mutex::new(Df::Set)),
            gso,
            gro,
            local,
            stats: UdpStats::default(),
            inject: crate::inject::Inject::default(),
        })
    }

    /// True if the last [`recv`](Self::recv) stopped because its batch was full, so the
    /// socket may hold more; false if it stopped with the socket empty.
    pub fn recv_was_full(&self) -> bool {
        self.last_full
    }

    /// The address it is bound to.
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// A second handle on the same socket (`dup`), for another thread to send from: it
    /// has this one's GSO and GRO choices and counts on its own. The "don't fragment"
    /// state is the socket's, and both handles share one record of it behind a lock that
    /// each send holds from the switch to the system call (module documentation), so
    /// sends from the two at once never race on it.
    pub fn try_clone(&self) -> io::Result<Udp> {
        Ok(Udp {
            last_full: false,
            fd: self.fd.try_clone()?,
            v6: self.v6,
            df: Arc::clone(&self.df),
            gso: self.gso,
            gro: self.gro,
            local: self.local,
            stats: UdpStats::default(),
            inject: crate::inject::Inject::default(),
        })
    }

    /// Sets the kernel's send and receive buffers of the socket (`None` leaves one as it
    /// is), and returns both as the kernel then reports them (Linux reports twice what was
    /// set, the bookkeeping included). Each is set with `SO_SNDBUFFORCE` or
    /// `SO_RCVBUFFORCE` first, which a process with `CAP_NET_ADMIN` may use beyond
    /// `net.core.wmem_max` and `rmem_max`; without it, with `SO_SNDBUF` or `SO_RCVBUF`,
    /// which the kernel caps there. A UDP socket's send buffer holds its packets until
    /// the device has sent them, so a small one keeps the waiting in the caller's own
    /// queues (`k5-net-traffic`); a large receive buffer rides out a burst while
    /// the reader is busy.
    pub fn set_buffers(&mut self, send: Option<usize>, recv: Option<usize>) -> io::Result<Buffers> {
        for (want, force, plain) in [
            (send, libc::SO_SNDBUFFORCE, libc::SO_SNDBUF),
            (recv, libc::SO_RCVBUFFORCE, libc::SO_RCVBUF),
        ] {
            if let Some(n) = want {
                let n = i32::try_from(n).unwrap_or(i32::MAX);
                if sys::setsockopt_int(&self.fd, libc::SOL_SOCKET, force, n).is_err() {
                    sys::setsockopt_int(&self.fd, libc::SOL_SOCKET, plain, n)?;
                }
            }
        }
        self.buffers()
    }

    /// The send and receive buffers as the kernel reports them.
    pub fn buffers(&self) -> io::Result<Buffers> {
        let get =
            |name| sys::getsockopt_int(&self.fd, libc::SOL_SOCKET, name).map(|v| v.max(0) as usize);
        Ok(Buffers {
            send: get(libc::SO_SNDBUF)?,
            recv: get(libc::SO_RCVBUF)?,
        })
    }

    /// It sends with GSO (else with `sendmmsg`).
    pub fn gso(&self) -> bool {
        self.gso
    }

    /// It receives with GRO.
    pub fn gro(&self) -> bool {
        self.gro
    }

    /// The counters.
    pub fn stats(&self) -> UdpStats {
        self.stats
    }

    /// The "don't fragment" state the socket was last switched to.
    pub fn df(&self) -> Df {
        *self.df.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The "don't fragment" state as the kernel reports it, or `None` if its options are
    /// not one of the two states of the module documentation. IPv6's fragment size
    /// (`IPV6_MTU`) can't be read back on an unconnected socket; the tests check it by
    /// what the kernel then does with a 1312-byte datagram.
    pub fn kernel_df(&self) -> io::Result<Option<Df>> {
        let disc = if self.v6 {
            if sys::getsockopt_int(&self.fd, libc::IPPROTO_IPV6, libc::IPV6_DONTFRAG)? != 0 {
                return Ok(None);
            }
            sys::getsockopt_int(&self.fd, libc::IPPROTO_IPV6, libc::IPV6_MTU_DISCOVER)?
        } else {
            sys::getsockopt_int(&self.fd, libc::IPPROTO_IP, libc::IP_MTU_DISCOVER)?
        };
        // The IPv4 and IPv6 values are the same numbers.
        Ok(match disc {
            PMTUDISC_PROBE => Some(Df::Set),
            PMTUDISC_OMIT => Some(Df::Clear),
            _ => None,
        })
    }

    /// Takes the socket's "don't fragment" lock and switches the socket to `df` if it is
    /// not in it already (counted). The caller sends while it holds what this returns.
    fn hold_df<'a>(&mut self, state: &'a Mutex<Df>, df: Df) -> io::Result<MutexGuard<'a, Df>> {
        let mut g = state.lock().unwrap_or_else(PoisonError::into_inner);
        if *g != df {
            apply_df(&self.fd, self.v6, df)?;
            *g = df;
            self.stats.df_switches += 1;
        }
        #[cfg(test)]
        df_check::after_switch(self, df);
        Ok(g)
    }

    /// Fails the socket's next `count` send system calls with `errno`, as if the kernel
    /// had (`ENOBUFS`, `EAGAIN`): soak tests only (`crate::inject`).
    #[cfg(feature = "inject")]
    pub fn inject_send_errors(&mut self, errno: i32, count: u32) {
        self.inject.set(errno, count);
    }

    /// Sends one datagram to `to` with `df`, for what doesn't come from a [`TxBatch`]:
    /// handshake messages, control segments, ICMP-sized one-offs. `Ok(false)` if the
    /// socket's buffer is full (the datagram is not sent). A datagram the kernel refuses
    /// for its size is counted and returned as an error of kind `InvalidInput`
    /// (`EMSGSIZE`).
    pub fn send_to(&mut self, bytes: &[u8], to: SocketAddr, df: Df) -> io::Result<bool> {
        if to.is_ipv6() != self.v6 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let state = Arc::clone(&self.df);
        let _held = self.hold_df(&state, df)?;
        let addr = AddrBuf::new(&to);
        let iov = [IoSlice::new(bytes)];
        loop {
            let r = match self.inject.take() {
                Some(e) => Err(e),
                None => sys::send_segments(&self.fd, &addr, &iov, None, 0),
            };
            match r {
                Ok(_) => {
                    self.stats.sent += 1;
                    self.stats.single_sends += 1;
                    return Ok(true);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
                Err(e) => {
                    if e.raw_os_error() == Some(libc::EMSGSIZE) {
                        self.stats.too_big += 1;
                    } else {
                        self.stats.send_errors += 1;
                    }
                    return Err(e);
                }
            }
        }
    }

    /// Sends the packets of `batch` that are for this socket's address family and not
    /// sent yet, at most `max_segments` (1 to 128) in one GSO send. See the module
    /// documentation. Returns an error only for one that means the socket itself is
    /// unusable (`EBADF`, `ENOTSOCK`, `EFAULT`).
    pub fn send(&mut self, batch: &mut TxBatch, max_segments: usize) -> io::Result<SendReport> {
        self.send_filtered(batch, None, max_segments)
    }

    /// [`send`](Self::send), for the packets whose socket number is `via` only
    /// (`TxBatch::set_via`): one of several sockets sending one batch.
    pub fn send_via(
        &mut self,
        batch: &mut TxBatch,
        via: u8,
        max_segments: usize,
    ) -> io::Result<SendReport> {
        self.send_filtered(batch, Some(via), max_segments)
    }

    /// Sends `bufs` to `to` with `df`, each its own datagram, from where they lie (no
    /// copy): a hub forwarding what it received ([`RxBatch`] slots). One GSO send when the
    /// socket has GSO, `df` is [`Df::Set`], there are two or more, every one but the last
    /// is as long as the first and the last no longer, and they are at most
    /// [`GSO_MAX_SEGMENTS`] and [`GSO_MAX_BYTES`] together (the caller cuts its runs so);
    /// otherwise `sendmmsg`, as few calls as the kernel allows. A GSO send the kernel
    /// refuses with `EIO` or `EINVAL` is sent again datagram by datagram, as
    /// [`send`](Self::send) does. `blocked`: the socket's buffer was full, and the
    /// datagrams after `sent + dropped` were not sent. Returns an error only for one that
    /// means the socket itself is unusable.
    pub fn send_run(
        &mut self,
        bufs: &[IoSlice<'_>],
        to: SocketAddr,
        df: Df,
    ) -> io::Result<SendReport> {
        let mut rep = SendReport::default();
        if bufs.is_empty() {
            return Ok(rep);
        }
        if to.is_ipv6() != self.v6 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let state = Arc::clone(&self.df);
        let _held = self.hold_df(&state, df)?;
        let addr = AddrBuf::new(&to);
        let n = bufs.len();
        let len0 = bufs[0].len();
        let shaped = n <= GSO_MAX_SEGMENTS
            && bufs.iter().map(|b| b.len()).sum::<usize>() <= GSO_MAX_BYTES
            && bufs[..n - 1].iter().all(|b| b.len() == len0)
            && bufs[n - 1].len() <= len0
            && len0 <= usize::from(u16::MAX);
        if self.gso && df == Df::Set && n > 1 && shaped {
            let res = loop {
                let r = match self.inject.take() {
                    Some(e) => Err(e),
                    None => sys::send_segments(&self.fd, &addr, bufs, Some(len0 as u16), 0),
                };
                match r {
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    r => break r,
                }
            };
            match res {
                Ok(_) => {
                    rep.sent = n;
                    self.stats.sent += n as u64;
                    self.stats.gso_sends += 1;
                    return Ok(rep);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    rep.blocked = true;
                    return Ok(rep);
                }
                Err(e) if matches!(e.raw_os_error(), Some(libc::EIO | libc::EINVAL)) => {
                    self.stats.gso_errors += 1;
                    let again = self.send_run_mmsg(bufs, &addr)?;
                    if gso_off_after(e.raw_os_error(), &again) {
                        self.gso = false;
                        self.stats.gso_turned_off = 1;
                    }
                    return Ok(again);
                }
                Err(e) if fatal(&e) => return Err(e),
                Err(e) => {
                    if e.raw_os_error() == Some(libc::EMSGSIZE) {
                        self.stats.too_big += n as u64;
                    } else {
                        self.stats.send_errors += n as u64;
                    }
                    rep.dropped = n;
                    return Ok(rep);
                }
            }
        }
        self.send_run_mmsg(bufs, &addr)
    }

    /// [`send_run`](Self::send_run) without GSO: `sendmmsg`, one datagram a message, all
    /// to `to`. A datagram the kernel refuses is dropped and counted, and the rest tried.
    fn send_run_mmsg(&mut self, bufs: &[IoSlice<'_>], to: &AddrBuf) -> io::Result<SendReport> {
        let mut rep = SendReport::default();
        let addrs = [*to; MMSG_MAX];
        let tos = [0u8; MMSG_MAX];
        let mut at = 0;
        while at < bufs.len() {
            let k = (bufs.len() - at).min(MMSG_MAX);
            let res = match self.inject.take() {
                Some(e) => Err(e),
                None => sys::sendmmsg(&self.fd, &addrs[..k], &bufs[at..at + k], &tos[..k]),
            };
            match res {
                Ok(0) => {
                    rep.blocked = true;
                    return Ok(rep);
                }
                Ok(sent) => {
                    rep.sent += sent;
                    self.stats.sent += sent as u64;
                    self.stats.mmsg_sends += 1;
                    at += sent;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    rep.blocked = true;
                    return Ok(rep);
                }
                Err(e) if fatal(&e) => return Err(e),
                Err(e) => {
                    if e.raw_os_error() == Some(libc::EMSGSIZE) {
                        self.stats.too_big += 1;
                    } else {
                        self.stats.send_errors += 1;
                    }
                    rep.dropped += 1;
                    at += 1;
                }
            }
        }
        Ok(rep)
    }

    fn send_filtered(
        &mut self,
        batch: &mut TxBatch,
        via: Option<u8>,
        max_segments: usize,
    ) -> io::Result<SendReport> {
        let cap = max_segments.clamp(1, GSO_MAX_SEGMENTS);
        let mut rep = SendReport::default();
        let n = batch.send_len();
        let v6 = self.v6;
        let mine = move |b: &TxBatch, i: usize| {
            b.pending_dest(i)
                .filter(|d| d.is_ipv6() == v6 && via.is_none_or(|v| b.via_at(i) == v))
        };
        let state = Arc::clone(&self.df);
        let mut i = 0;
        while i < n {
            let Some(dest) = mine(batch, i) else {
                i += 1;
                continue;
            };
            let df = batch.df_at(i);
            let held = self.hold_df(&state, df)?;
            let run = if self.gso && df == Df::Set {
                let len0 = batch.wire_len(i);
                let tos = batch.tos_at(i);
                let (mut j, mut bytes) = (i + 1, len0);
                while j < n && j - i < cap {
                    if mine(batch, j) != Some(dest)
                        || batch.df_at(j) != df
                        || batch.tos_at(j) != tos
                    {
                        break;
                    }
                    let l = batch.wire_len(j);
                    if l > len0 || bytes + l > GSO_MAX_BYTES {
                        break;
                    }
                    bytes += l;
                    j += 1;
                    if l < len0 {
                        break;
                    }
                }
                self.send_gso(batch, i, j, &dest, &mut rep)?
            } else {
                let mut idx = [0usize; MMSG_MAX];
                let mut k = 0;
                let mut j = i;
                while j < n && k < MMSG_MAX {
                    if mine(batch, j).is_some() {
                        if batch.df_at(j) != df {
                            break;
                        }
                        idx[k] = j;
                        k += 1;
                    }
                    j += 1;
                }
                self.send_mmsg(batch, &idx[..k], &mut rep)?
            };
            drop(held);
            if let Run::Blocked = run {
                rep.blocked = true;
                return Ok(rep);
            }
            // The run's packets are done now (it returned above if it was blocked), and
            // the walk skips them.
            i += 1;
        }
        Ok(rep)
    }

    fn send_gso(
        &mut self,
        batch: &mut TxBatch,
        i: usize,
        j: usize,
        dest: &SocketAddr,
        rep: &mut SendReport,
    ) -> io::Result<Run> {
        let to = AddrBuf::new(dest);
        let count = j - i;
        let mut iov = [IoSlice::new(&[]); GSO_MAX_SEGMENTS];
        for (k, slot) in (i..j).enumerate() {
            iov[k] = IoSlice::new(batch.wire(slot));
        }
        let segment = (count > 1).then(|| batch.wire_len(i) as u16);
        let tos = batch.tos_at(i);
        let res = loop {
            let r = match self.inject.take() {
                Some(e) => Err(e),
                None => sys::send_segments(&self.fd, &to, &iov[..count], segment, tos),
            };
            match r {
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                r => break r,
            }
        };
        match res {
            Ok(_) => {
                for k in i..j {
                    batch.mark_sent(k);
                }
                rep.sent += count;
                self.stats.sent += count as u64;
                if segment.is_some() {
                    self.stats.gso_sends += 1;
                } else {
                    self.stats.single_sends += 1;
                }
                Ok(Run::Done)
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(Run::Blocked),
            Err(e)
                if segment.is_some()
                    && matches!(e.raw_os_error(), Some(libc::EIO | libc::EINVAL)) =>
            {
                self.stats.gso_errors += 1;
                let mut idx = [0usize; GSO_MAX_SEGMENTS];
                for (k, slot) in (i..j).enumerate() {
                    idx[k] = slot;
                }
                let mut again = SendReport::default();
                let mut run = Run::Done;
                for chunk in idx[..count].chunks(MMSG_MAX) {
                    if let Run::Blocked = self.send_mmsg(batch, chunk, &mut again)? {
                        again.blocked = true;
                        run = Run::Blocked;
                        break;
                    }
                }
                if gso_off_after(e.raw_os_error(), &again) {
                    self.gso = false;
                    self.stats.gso_turned_off = 1;
                }
                rep.sent += again.sent;
                rep.dropped += again.dropped;
                Ok(run)
            }
            Err(e) if fatal(&e) => Err(e),
            Err(e) => {
                if e.raw_os_error() == Some(libc::EMSGSIZE) {
                    self.stats.too_big += count as u64;
                } else {
                    self.stats.send_errors += count as u64;
                }
                for k in i..j {
                    batch.mark_done(k);
                }
                rep.dropped += count;
                Ok(Run::Done)
            }
        }
    }

    /// Sends packets `idx` (at most `MMSG_MAX`) one datagram each, with as few
    /// `sendmmsg` calls as the kernel allows. A packet the kernel refuses is dropped and
    /// counted, and the rest are tried.
    fn send_mmsg(
        &mut self,
        batch: &mut TxBatch,
        idx: &[usize],
        rep: &mut SendReport,
    ) -> io::Result<Run> {
        let mut addrs = [AddrBuf::EMPTY; MMSG_MAX];
        let mut tos = [0u8; MMSG_MAX];
        let mut at = 0;
        while at < idx.len() {
            let mut bufs = [IoSlice::new(&[]); MMSG_MAX];
            let todo = &idx[at..];
            for (k, slot) in todo.iter().enumerate() {
                let dest = batch
                    .pending_dest(*slot)
                    .expect("send_mmsg is given only packets still to send");
                addrs[k] = AddrBuf::new(&dest);
                bufs[k] = IoSlice::new(batch.wire(*slot));
                tos[k] = batch.tos_at(*slot);
            }
            let k = todo.len();
            let res = match self.inject.take() {
                Some(e) => Err(e),
                None => sys::sendmmsg(&self.fd, &addrs[..k], &bufs[..k], &tos[..k]),
            };
            match res {
                Ok(0) => return Ok(Run::Blocked),
                Ok(sent) => {
                    for slot in &todo[..sent] {
                        batch.mark_sent(*slot);
                    }
                    rep.sent += sent;
                    self.stats.sent += sent as u64;
                    self.stats.mmsg_sends += 1;
                    at += sent;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(Run::Blocked),
                Err(e) if fatal(&e) => return Err(e),
                Err(e) => {
                    if e.raw_os_error() == Some(libc::EMSGSIZE) {
                        self.stats.too_big += 1;
                    } else {
                        self.stats.send_errors += 1;
                    }
                    batch.mark_done(todo[0]);
                    rep.dropped += 1;
                    at += 1;
                }
            }
        }
        Ok(Run::Done)
    }

    /// Empties `rx`, then receives into it until nothing is waiting or it is full.
    /// Returns how many datagrams it now holds (zero when nothing was waiting). With GRO,
    /// a message holding a train of datagrams is cut into them at the segment size the
    /// kernel gives. A message cut short is dropped and counted.
    pub fn recv(&mut self, rx: &mut RxBatch) -> io::Result<usize> {
        rx.clear();
        let mut drained = false;
        let msg = if self.gro { GRO_LEN } else { rx.plain_len() };
        let slots = rx.slab_mut().len() / msg;
        let mut used = 0;
        let mut out = [Recv::EMPTY; MMSG_MAX];
        while used < slots && rx.has_room() {
            let want = (slots - used).min(MMSG_MAX);
            let slab = &mut rx.slab_mut()[used * msg..(used + want) * msg];
            let got = match sys::recvmmsg(&self.fd, slab, msg, &mut out[..want]) {
                Ok(r) => r,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    drained = true;
                    break;
                }
                Err(e) => {
                    if rx.is_empty() {
                        return Err(e);
                    }
                    break;
                }
            };
            if got == 0 {
                drained = true;
                break;
            }
            self.stats.recv_calls += 1;
            for (k, o) in out[..got].iter().enumerate() {
                let base = (used + k) * msg;
                if o.flags & libc::MSG_TRUNC != 0 {
                    self.stats.truncated += 1;
                    continue;
                }
                let Some(from) = o.addr.get() else {
                    continue;
                };
                let ctrl = &o.ctrl.b[..o.ctrl_len];
                let seg = if self.gro { sys::gro_size(ctrl) } else { None };
                let tos = sys::recv_tos(ctrl, self.v6).unwrap_or_else(|| {
                    self.stats.tos_missing += 1;
                    0
                });
                let local = sys::recv_dst(ctrl, self.v6);
                if local.is_none() {
                    self.stats.local_missing += 1;
                }
                let seg = seg
                    .map(usize::from)
                    .filter(|s| *s > 0 && *s < o.len)
                    .unwrap_or(o.len);
                if seg < o.len {
                    self.stats.trains += 1;
                }
                if o.len == 0 {
                    if rx.push(base, 0, from, tos, local) {
                        self.stats.received += 1;
                    }
                    continue;
                }
                let mut off = 0;
                while off < o.len {
                    let l = seg.min(o.len - off);
                    if !rx.push(base + off, l, from, tos, local) {
                        break;
                    }
                    self.stats.received += 1;
                    off += l;
                }
            }
            used += got;
            if got < want {
                drained = true;
                break;
            }
        }
        self.last_full = !drained;
        Ok(rx.len())
    }
}

impl AsFd for Udp {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.fd.as_fd()
    }
}

impl AsRawFd for Udp {
    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }
}

/// A check, in this crate's tests only, that the socket is in the state a send asked
/// for at the moment it sends: after the switch, the thread yields (widening the window
/// in which another handle's thread could switch the socket), then reads the state back
/// from the kernel. Off unless a test turns it on.
#[cfg(test)]
pub(crate) mod df_check {
    use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

    use super::{Df, Udp};

    /// The local port of the socket checked (0: none), so that other tests running at
    /// the same time are not.
    pub(crate) static PORT: AtomicU32 = AtomicU32::new(0);
    pub(crate) static CHECKED: AtomicU64 = AtomicU64::new(0);
    pub(crate) static WRONG: AtomicU64 = AtomicU64::new(0);

    pub(crate) fn after_switch(u: &Udp, df: Df) {
        if PORT.load(Ordering::Relaxed) != u32::from(u.local.port()) {
            return;
        }
        std::thread::yield_now();
        CHECKED.fetch_add(1, Ordering::Relaxed);
        if u.kernel_df().ok().flatten() != Some(df) {
            WRONG.fetch_add(1, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Two threads send from two handles on one socket, one always in [`Df::Set`] and
    /// the other always in [`Df::Clear`] (a lane sending from lane 0's socket on a path
    /// below the floor, while lane 0 sends on its own). At every send, read back from
    /// the kernel after a yield, the socket is in the state that send asked for, and
    /// both handles did switch it. Without the shared lock the other thread switches the
    /// socket in that window.
    #[test]
    fn two_handles_on_one_socket_never_send_in_the_others_state() {
        use std::sync::atomic::Ordering;
        for addr in ["127.0.0.1:0", "[::1]:0"] {
            let addr: SocketAddr = addr.parse().unwrap();
            let sink = Udp::bind(addr, UdpOptions::default()).unwrap();
            let to = sink.local_addr();
            let a = Udp::bind(addr, UdpOptions::default()).unwrap();
            let b = a.try_clone().unwrap();
            df_check::WRONG.store(0, Ordering::Relaxed);
            df_check::CHECKED.store(0, Ordering::Relaxed);
            df_check::PORT.store(u32::from(a.local_addr().port()), Ordering::Relaxed);
            let run = |mut u: Udp, df: Df| {
                std::thread::spawn(move || {
                    for _ in 0..2000 {
                        // A full receive buffer only makes a send return false.
                        let _ = u.send_to(&[7; 200], to, df).unwrap();
                    }
                    u.stats().df_switches
                })
            };
            let (ta, tb) = (run(a, Df::Set), run(b, Df::Clear));
            let (sa, sb) = (ta.join().unwrap(), tb.join().unwrap());
            df_check::PORT.store(0, Ordering::Relaxed);
            assert_eq!(df_check::CHECKED.load(Ordering::Relaxed), 4000, "{addr}");
            assert_eq!(
                df_check::WRONG.load(Ordering::Relaxed),
                0,
                "{addr}: a send went in the other handle's state"
            );
            // b switched first (the socket starts Set); then each switches back and forth.
            assert!(sb >= 1 && sa + sb >= 1, "{addr}: {sa} {sb}");
            drop(sink);
        }
    }

    #[test]
    fn a_socket_on_the_unspecified_address_says_where_each_datagram_arrived() {
        for (any, to) in [("0.0.0.0:0", "127.0.0.1"), ("[::]:0", "::1")] {
            let mut u = Udp::bind(any.parse().unwrap(), UdpOptions::default()).unwrap();
            let port = u.local_addr().port();
            let dest: SocketAddr = SocketAddr::new(to.parse().unwrap(), port);
            let lo: SocketAddr = SocketAddr::new(to.parse().unwrap(), 0);
            let mut s = Udp::bind(lo, UdpOptions::default()).unwrap();
            for _ in 0..3 {
                assert!(s.send_to(&[9; 64], dest, Df::Set).unwrap());
            }
            let mut rx = RxBatch::new(1 << 20, 2048);
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            let mut got = 0;
            while got < 3 {
                assert!(
                    std::time::Instant::now() < deadline,
                    "{any}: nothing arrived"
                );
                let n = u.recv(&mut rx).unwrap();
                for i in 0..n {
                    assert_eq!(rx.local(i), Some(dest.ip()), "{any}: arrived at {to}");
                }
                got += n;
            }
            assert_eq!(u.stats().local_missing, 0);
        }
    }

    #[test]
    fn eio_turns_gso_off_and_einval_only_if_the_resend_went_through() {
        let whole = SendReport {
            sent: 3,
            dropped: 0,
            blocked: false,
            no_buffers: false,
        };
        let too_big = SendReport {
            sent: 0,
            dropped: 3,
            blocked: false,
            no_buffers: false,
        };
        let blocked = SendReport {
            sent: 1,
            dropped: 0,
            blocked: true,
            no_buffers: false,
        };
        assert!(gso_off_after(Some(libc::EIO), &whole));
        assert!(gso_off_after(Some(libc::EIO), &too_big));
        assert!(gso_off_after(Some(libc::EINVAL), &whole));
        assert!(!gso_off_after(Some(libc::EINVAL), &too_big));
        assert!(!gso_off_after(Some(libc::EINVAL), &blocked));
        assert!(!gso_off_after(Some(libc::EMSGSIZE), &whole));
        assert!(!gso_off_after(None, &whole));
    }

    #[test]
    fn sockets_start_with_dont_fragment_and_are_one_family() {
        for addr in ["127.0.0.1:0", "[::1]:0"] {
            let u = Udp::bind(addr.parse().unwrap(), UdpOptions::default()).unwrap();
            assert_eq!(u.kernel_df().unwrap(), Some(Df::Set), "{addr}");
            assert_eq!(u.df(), Df::Set);
            assert_eq!(u.stats().df_switches, 0);
            assert_eq!(u.local_addr().is_ipv6(), addr.starts_with('['));
            assert_ne!(u.local_addr().port(), 0);
        }
        let v6 = Udp::bind("[::1]:0".parse().unwrap(), UdpOptions::default()).unwrap();
        assert_eq!(
            sys::getsockopt_int(&v6, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY).unwrap(),
            1
        );
    }

    /// The evidence that IPv6's Clear state fragments at 1280: with `IPV6_MTU = 1280` and
    /// `PROBE` (which never fragments), loopback (MTU 65536) refuses 1312 bytes and takes
    /// 1280 minus the headers; with the fragment size back at 0 it takes 1312. So when
    /// `OMIT` with that size sends 1312 bytes that arrive whole (a loopback test), the
    /// kernel fragmented them at the source.
    #[test]
    fn an_ipv6_fragment_size_of_1280_holds_under_probe() {
        let mut a = Udp::bind("[::1]:0".parse().unwrap(), UdpOptions::default()).unwrap();
        let b = Udp::bind("[::1]:0".parse().unwrap(), UdpOptions::default()).unwrap();
        sys::setsockopt_int(&a.fd, libc::IPPROTO_IPV6, libc::IPV6_MTU, IPV6_MIN_MTU).unwrap();
        let e = a.send_to(&[0; 1312], b.local_addr(), Df::Set).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::EMSGSIZE));
        // And DONTFRAG on with the fragment size at 0 changes nothing under PROBE.
        sys::setsockopt_int(&a.fd, libc::IPPROTO_IPV6, libc::IPV6_DONTFRAG, 1).unwrap();
        assert_eq!(a.kernel_df().unwrap(), None, "not one of the two states");
        sys::setsockopt_int(&a.fd, libc::IPPROTO_IPV6, libc::IPV6_DONTFRAG, 0).unwrap();
        assert_eq!(a.stats().too_big, 1);
        // 1280 less the IPv6 header (40) and the UDP header (8).
        assert!(a.send_to(&[0; 1232], b.local_addr(), Df::Set).unwrap());
        sys::setsockopt_int(&a.fd, libc::IPPROTO_IPV6, libc::IPV6_MTU, 0).unwrap();
        assert!(a.send_to(&[0; 1312], b.local_addr(), Df::Set).unwrap());
    }

    #[test]
    fn buffers_are_set_and_read_back() {
        let mut u = Udp::bind("127.0.0.1:0".parse().unwrap(), UdpOptions::default()).unwrap();
        let before = u.buffers().unwrap();
        assert!(before.send > 0 && before.recv > 0);
        // A small send buffer: the kernel keeps at least its minimum (4608 bytes on 6.x)
        // and reports twice what it was given.
        let small = u.set_buffers(Some(8192), None).unwrap();
        assert!(small.send >= 4096 && small.send <= 2 * 8192, "{small:?}");
        assert!(
            small.send < before.send,
            "smaller than the default: {before:?} {small:?}"
        );
        assert_eq!(
            small.recv, before.recv,
            "the receive buffer was left as it was"
        );
        // A receive buffer set larger: at least what it was (capped at rmem_max without
        // CAP_NET_ADMIN).
        let big = u.set_buffers(None, Some(4 << 20)).unwrap();
        assert!(big.recv >= before.recv, "{before:?} {big:?}");
        assert_eq!(big.send, small.send);
        // And the socket still sends and receives.
        let v = Udp::bind("127.0.0.1:0".parse().unwrap(), UdpOptions::default()).unwrap();
        assert!(u.send_to(&[7; 100], v.local_addr(), Df::Set).unwrap());
    }

    #[test]
    fn options_off_force_the_fallback() {
        let u = Udp::bind(
            "127.0.0.1:0".parse().unwrap(),
            UdpOptions {
                gso: false,
                gro: false,
            },
        )
        .unwrap();
        assert!(!u.gso() && !u.gro());
        // A socket moves to another thread (a lane thread owns it).
        std::thread::spawn(move || assert!(!u.gso()))
            .join()
            .unwrap();
    }
}
