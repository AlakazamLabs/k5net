//! One UDP socket of a lane port on macOS: `sendmsg_x` and `recvmsg_x`, up to
//! [`X_MAX`] datagrams a call, or plain `sendmsg` and `recvmsg` one datagram a call where
//! those don't work, chosen when the socket is made.
//!
//! **The batched calls are private to XNU** (their declarations, from the XNU sources,
//! are in `sys.rs`). So [`Udp::bind`] probes them once, before the socket is used: on a
//! throwaway pair of sockets of the same family on loopback, it sends two datagrams to
//! the other socket with one `sendmsg_x` (a destination per message, as the data loop
//! sends) and receives them with `recvmsg_x`, and checks their lengths, their bytes and
//! their source. Each call that passes is used; one that fails is replaced by its plain
//! call for the socket's whole life. The probe is never repeated per packet. A
//! `recvmsg_x` that is checked works only if the probe's `sendmsg_x` got its datagrams
//! there, so a failed `sendmsg_x` is followed by plain sends for the receive check.
//!
//! **An error from a batched call later** that says the call itself is the problem
//! (`ENOSYS`, `EOPNOTSUPP`, `ENOTSUP`) switches that socket to the plain call for good,
//! and is counted (`UdpStats::x_send_errors`, `x_recv_errors`, `send_x_off`,
//! `recv_x_off`); the packets of that call are sent again with the plain call. An
//! `EINVAL` from `sendmsg_x` is counted, and its packets are sent again one by one: if
//! that went through whole, `sendmsg_x` is turned off; if not, the fault was in the
//! packets (the plain call refused them too) and it stays on. An `EINVAL` from
//! `recvmsg_x` turns it off too (nothing that arrives can make the call invalid), and the
//! receive goes on with `recvmsg`. Nothing is retried more than that.
//!
//! **"Don't fragment"** is a socket option on both families here (`set_df`, in the
//! module above): each packet of a [`TxBatch`] carries a [`Df`] need, and the socket is
//! switched only when the need changes from one run of packets to the next, counted
//! (`UdpStats::df_switches`). So a run (one `sendmsg_x`) is packets of one need; the
//! need is per packet, the switch per run. IPv6 could carry it per datagram as control
//! messages instead; the data loop's need changes only when a path's size crosses the
//! floor, so the switches are rare and both families are handled alike.
//!
//! **TOS and traffic class, per packet** (ECN, RFC 6040). Each packet of a [`TxBatch`]
//! carries the outer TOS or traffic class to send it with ([`TxBatch::set_tos`]; 0, the
//! default, sends no control message). Any other value goes as an `IP_TOS` or
//! `IPV6_TCLASS` control message with that datagram. Every socket asks for the value of
//! what arrives (`IP_RECVTOS`, `IPV6_RECVTCLASS`) and each datagram of an [`RxBatch`]
//! carries it ([`RxBatch::tos`]). The batched calls are private, so whether they carry
//! control messages is part of the probe at set-up, each way on its own: `sendmsg_x`
//! with a value to a plain `recvmsg`, and a plain `sendmsg` with a value to
//! `recvmsg_x`. A batched call that drops the value is kept for what it can carry: a
//! `sendmsg_x` that doesn't carry it still sends the packets whose value is 0, and the
//! others go one `sendmsg` each; a `recvmsg_x` that doesn't is replaced by `recvmsg`,
//! since what arrives can't be sorted first. Each is counted
//! (`UdpStats::x_send_tos_probe_failed`, `x_recv_tos_probe_failed`).
//!
//! **Sizes.** The socket's send buffer is set to 64 KB, so any datagram the data loop
//! makes can be sent (on macOS the send buffer is also the largest datagram a UDP socket
//! sends, 9216 bytes by default), and its receive buffer to 1 MB (a lane's receive
//! batch).
//!
//! **Full.** macOS answers a send it can't queue with `ENOBUFS` as often as with
//! `EAGAIN`; both leave the packets marked unsent, as a would-block does on Linux, and
//! [`SendReport::no_buffers`] says which it was. **They differ in what poll(2) says
//! next:** after `EAGAIN` the socket is not writable until it can take more; after
//! `ENOBUFS` it may well be writable at once. XNU's flow advisory, which marks a socket
//! not writable while the interface queue in front of it is full and wakes it when the
//! queue drains, is for connected UDP sockets only (`udp_output`, "Enable flow advisory
//! only when connected"), and these sockets are not connected. So a caller waits for
//! writability after `EAGAIN`, and for a short time after `ENOBUFS`. (Measured on a
//! utun whose queue was full: an unconnected socket's sends were never refused, the
//! datagrams were dropped; a connected one was refused with `ENOBUFS` after 1,026, and
//! poll(2) then said it was not writable: `tests/utun_host.rs`.)

use std::io::{self, IoSlice};
use std::net::SocketAddr;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use super::sys::{self, Recv};
use crate::batch::{Df, RxBatch, TxBatch};
use crate::bsd::{self, SockAddr};

pub use super::sys::X_MAX;

/// What a socket may use, if the probe finds it works. Both are on by default; turning
/// one off forces the plain call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UdpOptions {
    /// `sendmsg_x` sends.
    pub send_x: bool,
    /// `recvmsg_x` receives.
    pub recv_x: bool,
}

impl Default for UdpOptions {
    fn default() -> Self {
        UdpOptions {
            send_x: true,
            recv_x: true,
        }
    }
}

/// A socket's kernel buffers, in bytes, as the kernel reports them ([`Udp::buffers`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Buffers {
    /// The send buffer (`SO_SNDBUF`).
    pub send: usize,
    /// The receive buffer (`SO_RCVBUF`).
    pub recv: usize,
}

/// Counters of a socket, since it was made.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UdpStats {
    /// `sendmsg_x` calls that sent at least one packet.
    pub x_sends: u64,
    /// Plain `sendmsg` calls for packets of a batch.
    pub plain_sends: u64,
    /// `sendmsg` calls for one-off datagrams ([`Udp::send_to`]).
    pub single_sends: u64,
    /// Packets sent.
    pub sent: u64,
    /// Packets dropped because they were larger than the path allows (`EMSGSIZE`).
    pub too_big: u64,
    /// Packets dropped for another send error.
    pub send_errors: u64,
    /// `sendmsg_x` calls that failed with an error of the call itself.
    pub x_send_errors: u64,
    /// The socket stopped using `sendmsg_x` (0 or 1).
    pub send_x_off: u64,
    /// `recvmsg_x` calls that received something.
    pub x_recvs: u64,
    /// Plain `recvmsg` calls that received a datagram.
    pub plain_recvs: u64,
    /// `recvmsg_x` calls that failed with an error of the call itself.
    pub x_recv_errors: u64,
    /// The socket stopped using `recvmsg_x` (0 or 1).
    pub recv_x_off: u64,
    /// Sends stopped by `ENOBUFS` (the interface's queue, not the socket's buffer).
    pub no_buffers: u64,
    /// Datagrams received.
    pub received: u64,
    /// Datagrams dropped because they were longer than a receive message.
    pub truncated: u64,
    /// Datagrams dropped because the kernel gave no source address the crate reads.
    pub no_source: u64,
    /// Times the socket's "don't fragment" state was switched (one or two socket
    /// options each).
    pub df_switches: u64,
    /// `sendmsg_x` was asked for and failed its probe at set-up (0 or 1): the socket
    /// sends one datagram a call (see [`SetupWarning`]).
    pub send_x_probe_failed: u64,
    /// `recvmsg_x` was asked for and failed its probe at set-up (0 or 1).
    pub recv_x_probe_failed: u64,
    /// The plain calls did not carry a TOS or traffic class in the probe at set-up (0 or
    /// 1): the socket can't pass ECN.
    pub tos_probe_failed: u64,
    /// `sendmsg_x` works but did not carry a TOS or traffic class in the probe (0 or 1):
    /// packets with one go one `sendmsg` each.
    pub x_send_tos_probe_failed: u64,
    /// `recvmsg_x` works but did not carry a TOS or traffic class in the probe (0 or 1):
    /// the socket receives with `recvmsg`.
    pub x_recv_tos_probe_failed: u64,
    /// Datagrams received without a TOS or traffic-class control message (read as 0).
    pub tos_missing: u64,
    /// Messages received without the local address they arrived at (`IP_RECVDSTADDR`,
    /// `IPV6_PKTINFO`).
    pub local_missing: u64,
}

/// A batched call that was asked for and failed its probe when the socket was made:
/// correct, but slower. The caller logs it once, at set-up
/// ([`Udp::setup_warning`]), and shows the counters (`UdpStats::send_x_probe_failed`,
/// `recv_x_probe_failed`); this crate logs nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SetupWarning {
    /// The socket is IPv6.
    pub v6: bool,
    /// `sendmsg_x` fell back to `sendmsg`.
    pub send_x: bool,
    /// `recvmsg_x` fell back to `recvmsg`.
    pub recv_x: bool,
}

impl SetupWarning {
    /// The warning for a socket of family `v6` that asked for `opts` and whose probe
    /// found `(send_x, recv_x)` working; `None` if nothing asked for fell back.
    pub fn after_probe(v6: bool, opts: UdpOptions, found: (bool, bool)) -> Option<SetupWarning> {
        let w = SetupWarning {
            v6,
            send_x: opts.send_x && !found.0,
            recv_x: opts.recv_x && !found.1,
        };
        (w.send_x || w.recv_x).then_some(w)
    }
}

impl std::fmt::Display for SetupWarning {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let calls = match (self.send_x, self.recv_x) {
            (true, true) => "sendmsg_x and recvmsg_x",
            (true, false) => "sendmsg_x",
            _ => "recvmsg_x",
        };
        write!(
            f,
            "{} UDP socket: {calls} failed the probe on loopback; it moves one datagram per \
             call (correct, slower). Is the loopback interface missing this family, or \
             blocked by pf?",
            if self.v6 { "IPv6" } else { "IPv4" }
        )
    }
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
    /// It was `ENOBUFS` that stopped the send (module documentation): poll(2) may say
    /// the socket is writable already.
    pub no_buffers: bool,
}

/// A UDP socket of one address family, non-blocking.
pub struct Udp {
    fd: OwnedFd,
    /// The last [`Udp::recv`] stopped with its batch full, not with the socket empty.
    last_full: bool,
    v6: bool,
    /// The socket's "don't fragment" state, shared by every handle on it: a send holds
    /// the lock from the switch to the system call, so two handles' threads never race
    /// on it.
    df: Arc<Mutex<Df>>,
    send_x: bool,
    recv_x: bool,
    /// `sendmsg_x` carries a TOS (the probe).
    x_send_tos: bool,
    local: SocketAddr,
    stats: UdpStats,
    /// Send errors made to order (soak tests, feature `inject`).
    inject: crate::inject::Inject,
    warning: Option<SetupWarning>,
    /// The byte after each receive message (`bsd::received_len`).
    spare: [u8; X_MAX],
}

enum Run {
    Done,
    Blocked,
}

/// A send stopped by a full socket or queue: counted, and `ENOBUFS` said so in the report.
fn blocked(e: &io::Error, rep: &mut SendReport, stats: &mut UdpStats) -> Run {
    if no_buffers(e) {
        rep.no_buffers = true;
        stats.no_buffers += 1;
    }
    Run::Blocked
}

/// An error that means the socket itself is unusable.
fn fatal(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::EBADF | libc::ENOTSOCK | libc::EFAULT)
    )
}

/// The send would block: the socket's buffer or the interface's queue is full.
fn full(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::WouldBlock || no_buffers(e)
}

/// The interface's queue is full (`ENOBUFS`).
fn no_buffers(e: &io::Error) -> bool {
    e.raw_os_error() == Some(libc::ENOBUFS)
}

/// An error that says the batched call itself doesn't work here.
pub(crate) fn x_unsupported(errno: Option<i32>) -> bool {
    matches!(errno, Some(libc::ENOSYS | libc::EOPNOTSUPP | libc::ENOTSUP))
}

/// Whether a failed `sendmsg_x` turns it off, given its errno and what the plain resend
/// of the same packets did. See the module documentation.
pub(crate) fn send_x_off_after(errno: Option<i32>, resend: &SendReport) -> bool {
    if x_unsupported(errno) {
        return true;
    }
    errno == Some(libc::EINVAL) && resend.dropped == 0 && !resend.blocked
}

/// What the probe of the module documentation found for one family.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Probe {
    /// `sendmsg_x` works.
    pub send_x: bool,
    /// `recvmsg_x` works.
    pub recv_x: bool,
    /// The plain calls carry a TOS or traffic class.
    pub tos: bool,
    /// `sendmsg_x` carries one.
    pub x_send_tos: bool,
    /// `recvmsg_x` carries one.
    pub x_recv_tos: bool,
}

/// The probe of the module documentation, on a pair of throwaway loopback sockets:
/// whether `sendmsg_x` and `recvmsg_x` work for this family, and which calls carry a TOS
/// or traffic class. Any failure to set up the pair (no loopback of that family, say) is
/// "nothing works".
pub(crate) fn probe(v6: bool) -> Probe {
    let Ok((send_x, recv_x)) = probe_pair(v6) else {
        return Probe::default();
    };
    let tos = probe_tos(v6).unwrap_or_default();
    Probe {
        send_x,
        recv_x,
        tos: tos.0,
        x_send_tos: send_x && tos.1,
        x_recv_tos: recv_x && tos.2,
    }
}

/// Asks a socket for the TOS or traffic class of what it receives.
fn recv_tos_on(s: &OwnedFd, v6: bool) -> io::Result<()> {
    if v6 {
        sys::setsockopt_int(s, libc::IPPROTO_IPV6, libc::IPV6_RECVTCLASS, 1)
    } else {
        sys::setsockopt_int(s, libc::IPPROTO_IP, libc::IP_RECVTOS, 1)
    }
}

/// A pair of non-blocking sockets of one family on loopback, the second asking for the
/// TOS of what it receives, and their addresses.
fn loopback_pair(v6: bool) -> io::Result<(OwnedFd, OwnedFd, SocketAddr, SocketAddr)> {
    let lo: SocketAddr = if v6 {
        "[::1]:0".parse().expect("an address")
    } else {
        "127.0.0.1:0".parse().expect("an address")
    };
    let fam = if v6 { libc::AF_INET6 } else { libc::AF_INET };
    let mk = || -> io::Result<OwnedFd> {
        let s = sys::socket(fam, libc::SOCK_DGRAM, 0)?;
        sys::bind(&s, &lo)?;
        sys::set_nonblocking(&s)?;
        Ok(s)
    };
    let (a, b) = (mk()?, mk()?);
    recv_tos_on(&b, v6)?;
    let (la, lb) = (sys::local_addr(&a)?, sys::local_addr(&b)?);
    Ok((a, b, la, lb))
}

/// Receives one datagram with `recvmsg` or (if `x`) `recvmsg_x` within a second, and
/// returns its TOS, or `None` if nothing came or it had none.
fn recv_one_tos(b: &OwnedFd, v6: bool, x: bool) -> io::Result<Option<u8>> {
    let mut buf = [0u8; 128];
    let mut spare = [0u8; 1];
    let mut out = [Recv::EMPTY; 1];
    let until = Instant::now() + Duration::from_secs(1);
    loop {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() || !sys::poll_readable(&[b.as_fd()], left.as_millis() as i32)? {
            return Ok(None);
        }
        let got = if x {
            match sys::recv_x(b, &mut buf, 128, &mut spare, &mut out) {
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => 0,
                Err(_) => return Ok(None),
            }
        } else {
            match sys::recvmsg_one(b, &mut buf, &mut spare, &mut out[0]) {
                Ok(()) => 1,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => 0,
                Err(e) => return Err(e),
            }
        };
        if got == 1 {
            return Ok(bsd::recv_tos(out[0].control(), v6));
        }
    }
}

/// The TOS half of the probe: whether (plain to plain, `sendmsg_x` to plain, plain to
/// `recvmsg_x`) a datagram's TOS or traffic class arrives as it was sent, each with
/// ECT(0) (2) or ECT(1) (1).
fn probe_tos(v6: bool) -> io::Result<(bool, bool, bool)> {
    let (a, b, _, lb) = loopback_pair(v6)?;
    let to = SockAddr::new(&lb);
    let d = [0x5a_u8; 40];
    let plain = sys::sendmsg_to(&a, &to, &[IoSlice::new(&d)], 2).is_ok()
        && recv_one_tos(&b, v6, false)? == Some(2);
    let x_send = matches!(sys::send_x(&a, &[to], &[IoSlice::new(&d)], &[1]), Ok(1))
        && recv_one_tos(&b, v6, false)? == Some(1);
    let x_recv = sys::sendmsg_to(&a, &to, &[IoSlice::new(&d)], 2).is_ok()
        && recv_one_tos(&b, v6, true)? == Some(2);
    Ok((plain, x_send, x_recv))
}

fn probe_pair(v6: bool) -> io::Result<(bool, bool)> {
    let lo: SocketAddr = if v6 {
        "[::1]:0".parse().expect("an address")
    } else {
        "127.0.0.1:0".parse().expect("an address")
    };
    let fam = if v6 { libc::AF_INET6 } else { libc::AF_INET };
    let mk = || -> io::Result<OwnedFd> {
        let s = sys::socket(fam, libc::SOCK_DGRAM, 0)?;
        sys::bind(&s, &lo)?;
        sys::set_nonblocking(&s)?;
        Ok(s)
    };
    let (a, b) = (mk()?, mk()?);
    let (la, lb) = (sys::local_addr(&a)?, sys::local_addr(&b)?);
    let to = SockAddr::new(&lb);
    let d0 = [0x6b_u8; 37];
    let d1 = [0x35_u8; 101];
    let bufs = [IoSlice::new(&d0), IoSlice::new(&d1)];
    let send_ok = matches!(sys::send_x(&a, &[to, to], &bufs, &[0, 0]), Ok(2));
    if !send_ok {
        for b in &bufs {
            sys::sendmsg_to(&a, &to, std::slice::from_ref(b), 0)?;
        }
    }
    let mut slab = [0u8; 2 * 128];
    let mut spare = [0u8; 2];
    let mut out = [Recv::EMPTY; 2];
    let mut got = 0;
    let until = Instant::now() + Duration::from_secs(1);
    while got < 2 {
        let left = until.saturating_duration_since(Instant::now());
        if left.is_zero() || !sys::poll_readable(&[b.as_fd()], left.as_millis() as i32)? {
            return Ok((send_ok, false));
        }
        match sys::recv_x(
            &b,
            &mut slab[got * 128..],
            128,
            &mut spare[got..],
            &mut out[got..],
        ) {
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(_) => return Ok((send_ok, false)),
        }
    }
    let ok = |k: usize, d: &[u8]| {
        out[k].len == d.len()
            && &slab[k * 128..k * 128 + d.len()] == d
            && out[k].addr.get(out[k].addr.len as usize) == Some(la)
    };
    Ok((send_ok, ok(0, &d0) && ok(1, &d1)))
}

impl Udp {
    /// A socket bound to `addr`, in the [`Df::Set`] state, with `sendmsg_x` and
    /// `recvmsg_x` if `opts` allows them and the probe finds they work (module
    /// documentation).
    pub fn bind(addr: SocketAddr, opts: UdpOptions) -> io::Result<Udp> {
        let v6 = addr.is_ipv6();
        let fd = sys::socket(
            if v6 { libc::AF_INET6 } else { libc::AF_INET },
            libc::SOCK_DGRAM,
            0,
        )?;
        if v6 {
            sys::setsockopt_int(&fd, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 1)?;
        }
        sys::setsockopt_int(&fd, libc::SOL_SOCKET, libc::SO_SNDBUF, 64 << 10)?;
        sys::setsockopt_int(&fd, libc::SOL_SOCKET, libc::SO_RCVBUF, 1 << 20)?;
        super::set_df(&fd, v6, Df::Set)?;
        recv_tos_on(&fd, v6)?;
        // The local address each datagram arrives at.
        if v6 {
            sys::setsockopt_int(&fd, libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO, 1)?;
        } else {
            sys::setsockopt_int(&fd, libc::IPPROTO_IP, libc::IP_RECVDSTADDR, 1)?;
        }
        sys::bind(&fd, &addr)?;
        sys::set_nonblocking(&fd)?;
        let local = sys::local_addr(&fd)?;
        let found = probe(v6);
        let warning = SetupWarning::after_probe(v6, opts, (found.send_x, found.recv_x));
        let send_x = opts.send_x && found.send_x;
        let recv_x = opts.recv_x && found.recv_x;
        let stats = UdpStats {
            send_x_probe_failed: u64::from(warning.is_some_and(|w| w.send_x)),
            recv_x_probe_failed: u64::from(warning.is_some_and(|w| w.recv_x)),
            tos_probe_failed: u64::from(!found.tos),
            x_send_tos_probe_failed: u64::from(send_x && !found.x_send_tos),
            x_recv_tos_probe_failed: u64::from(recv_x && !found.x_recv_tos),
            ..UdpStats::default()
        };
        Ok(Udp {
            last_full: false,
            fd,
            v6,
            df: Arc::new(Mutex::new(Df::Set)),
            send_x,
            // A recvmsg_x that loses the TOS is replaced (module documentation).
            recv_x: recv_x && found.x_recv_tos,
            x_send_tos: found.x_send_tos,
            local,
            stats,
            inject: crate::inject::Inject::default(),
            warning,
            spare: [0; X_MAX],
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
    /// has this one's choices and counts on its own. The "don't fragment" state is the
    /// socket's, and both handles share one record of it behind a lock that each send
    /// holds from the switch to the system call, so sends from the two at once never race
    /// on it.
    pub fn try_clone(&self) -> io::Result<Udp> {
        Ok(Udp {
            last_full: false,
            fd: self.fd.try_clone()?,
            v6: self.v6,
            df: Arc::clone(&self.df),
            send_x: self.send_x,
            recv_x: self.recv_x,
            x_send_tos: self.x_send_tos,
            local: self.local,
            stats: UdpStats::default(),
            inject: crate::inject::Inject::default(),
            warning: None,
            spare: [0; X_MAX],
        })
    }

    /// Sets the kernel's send and receive buffers of the socket (`None` leaves one as it
    /// is: 64 KB and 1 MB when made), and returns both as the kernel then reports them.
    /// macOS caps each at `kern.ipc.maxsockbuf`, and refuses a value above it. A UDP
    /// socket's send buffer holds its packets until the interface has taken them, so a
    /// small one keeps the waiting in the caller's own queues.
    pub fn set_buffers(&mut self, send: Option<usize>, recv: Option<usize>) -> io::Result<Buffers> {
        for (want, name) in [(send, libc::SO_SNDBUF), (recv, libc::SO_RCVBUF)] {
            if let Some(n) = want {
                let n = i32::try_from(n).unwrap_or(i32::MAX);
                sys::setsockopt_int(&self.fd, libc::SOL_SOCKET, name, n)?;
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

    /// It sends with `sendmsg_x` (else with `sendmsg`).
    pub fn send_x(&self) -> bool {
        self.send_x
    }

    /// It receives with `recvmsg_x` (else with `recvmsg`).
    pub fn recv_x(&self) -> bool {
        self.recv_x
    }

    /// The counters.
    pub fn stats(&self) -> UdpStats {
        self.stats
    }

    /// The batched calls asked for that failed their probe when the socket was made, for
    /// the caller to log once; `None` when every call asked for works.
    pub fn setup_warning(&self) -> Option<SetupWarning> {
        self.warning
    }

    /// The "don't fragment" state the socket was last switched to.
    pub fn df(&self) -> Df {
        *self.df.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The "don't fragment" state as the kernel reports it, or `None` if its options are
    /// not one of the two states.
    pub fn kernel_df(&self) -> io::Result<Option<Df>> {
        super::df(&self.fd, self.v6)
    }

    /// Takes the socket's "don't fragment" lock and switches the socket to `df` if it is
    /// not in it already (counted). The caller sends while it holds what this returns.
    fn hold_df<'a>(&mut self, state: &'a Mutex<Df>, df: Df) -> io::Result<MutexGuard<'a, Df>> {
        let mut g = state.lock().unwrap_or_else(PoisonError::into_inner);
        if *g != df {
            super::set_df(&self.fd, self.v6, df)?;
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
    /// for its size is counted and returned as an error (`EMSGSIZE`).
    pub fn send_to(&mut self, bytes: &[u8], to: SocketAddr, df: Df) -> io::Result<bool> {
        if to.is_ipv6() != self.v6 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let state = Arc::clone(&self.df);
        let _held = self.hold_df(&state, df)?;
        let addr = SockAddr::new(&to);
        let iov = [IoSlice::new(bytes)];
        loop {
            let r = match self.inject.take() {
                Some(e) => Err(e),
                None => sys::sendmsg_to(&self.fd, &addr, &iov, 0),
            };
            match r {
                Ok(_) => {
                    self.stats.sent += 1;
                    self.stats.single_sends += 1;
                    return Ok(true);
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if full(&e) => return Ok(false),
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

    /// Sends `bufs` to `to` with `df`, each its own datagram, from where they lie (no
    /// copy): a hub forwarding what it received. macOS has no GSO; one `sendmsg` a
    /// datagram. `blocked` (and `no_buffers` for `ENOBUFS`): the socket could take no
    /// more, and the datagrams after `sent + dropped` were not sent. A datagram the
    /// kernel refuses otherwise is dropped and counted, and the rest tried. Returns an
    /// error only for one that means the socket itself is unusable.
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
        let addr = SockAddr::new(&to);
        let mut at = 0;
        while at < bufs.len() {
            let r = match self.inject.take() {
                Some(e) => Err(e),
                None => sys::sendmsg_to(&self.fd, &addr, &bufs[at..=at], 0),
            };
            match r {
                Ok(_) => {
                    rep.sent += 1;
                    self.stats.sent += 1;
                    self.stats.single_sends += 1;
                    at += 1;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if full(&e) => {
                    rep.blocked = true;
                    rep.no_buffers = no_buffers(&e);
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

    /// Sends the packets of `batch` that are for this socket's address family and not
    /// sent yet, at most `max_per_call` (1 to [`X_MAX`]) in one `sendmsg_x`. Runs are
    /// packets of one "don't fragment" need, in order, to any destinations. Returns an
    /// error only for one that means the socket itself is unusable (`EBADF`,
    /// `ENOTSOCK`, `EFAULT`).
    pub fn send(&mut self, batch: &mut TxBatch, max_per_call: usize) -> io::Result<SendReport> {
        self.send_filtered(batch, None, max_per_call)
    }

    /// [`send`](Self::send), for the packets whose socket number is `via` only
    /// (`TxBatch::set_via`): one of several sockets sending one batch.
    pub fn send_via(
        &mut self,
        batch: &mut TxBatch,
        via: u8,
        max_per_call: usize,
    ) -> io::Result<SendReport> {
        self.send_filtered(batch, Some(via), max_per_call)
    }

    fn send_filtered(
        &mut self,
        batch: &mut TxBatch,
        via: Option<u8>,
        max_per_call: usize,
    ) -> io::Result<SendReport> {
        let cap = max_per_call.clamp(1, X_MAX);
        let mut rep = SendReport::default();
        let n = batch.send_len();
        let v6 = self.v6;
        let mine = move |b: &TxBatch, i: usize| {
            b.pending_dest(i)
                .filter(|d| d.is_ipv6() == v6 && via.is_none_or(|v| b.via_at(i) == v))
        };
        let state = Arc::clone(&self.df);
        let mut i = 0;
        // Whether packet `k` may go in a `sendmsg_x`: one with a TOS only if the call
        // carries it (module documentation).
        let x_ok = |s: &Udp, b: &TxBatch, k: usize| s.send_x && (s.x_send_tos || b.tos_at(k) == 0);
        while i < n {
            if mine(batch, i).is_none() {
                i += 1;
                continue;
            }
            let df = batch.df_at(i);
            let x = x_ok(self, batch, i);
            let held = self.hold_df(&state, df)?;
            let mut idx = [0usize; X_MAX];
            let mut k = 0;
            let mut j = i;
            while j < n && k < cap {
                if mine(batch, j).is_some() {
                    if batch.df_at(j) != df || x_ok(self, batch, j) != x {
                        break;
                    }
                    idx[k] = j;
                    k += 1;
                }
                j += 1;
            }
            let run = if x {
                self.send_run_x(batch, &idx[..k], &mut rep)?
            } else {
                self.send_run_plain(batch, &idx[..k], &mut rep)?
            };
            drop(held);
            if let Run::Blocked = run {
                rep.blocked = true;
                return Ok(rep);
            }
            // The run's packets are done now, and the walk skips them.
            i += 1;
        }
        Ok(rep)
    }

    /// Sends packets `idx` (at most [`X_MAX`]) with as few `sendmsg_x` calls as the
    /// kernel allows. A packet the kernel refuses is dropped and counted, and the rest
    /// are tried.
    fn send_run_x(
        &mut self,
        batch: &mut TxBatch,
        idx: &[usize],
        rep: &mut SendReport,
    ) -> io::Result<Run> {
        let mut addrs = [SockAddr::EMPTY; X_MAX];
        let mut tos = [0u8; X_MAX];
        let mut at = 0;
        while at < idx.len() {
            let mut bufs = [IoSlice::new(&[]); X_MAX];
            let todo = &idx[at..];
            for (k, slot) in todo.iter().enumerate() {
                let dest = batch
                    .pending_dest(*slot)
                    .expect("send_run_x is given only packets still to send");
                addrs[k] = SockAddr::new(&dest);
                bufs[k] = IoSlice::new(batch.wire(*slot));
                tos[k] = batch.tos_at(*slot);
            }
            let k = todo.len();
            let r = match self.inject.take() {
                Some(e) => Err(e),
                None => sys::send_x(&self.fd, &addrs[..k], &bufs[..k], &tos[..k]),
            };
            match r {
                Ok(0) => return Ok(Run::Blocked),
                Ok(sent) => {
                    for slot in &todo[..sent] {
                        batch.mark_sent(*slot);
                    }
                    rep.sent += sent;
                    self.stats.sent += sent as u64;
                    self.stats.x_sends += 1;
                    at += sent;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if full(&e) => return Ok(blocked(&e, rep, &mut self.stats)),
                Err(e) if fatal(&e) => return Err(e),
                Err(e)
                    if x_unsupported(e.raw_os_error())
                        || e.raw_os_error() == Some(libc::EINVAL) =>
                {
                    self.stats.x_send_errors += 1;
                    let mut again = SendReport::default();
                    let run = self.send_run_plain(batch, todo, &mut again)?;
                    if let Run::Blocked = run {
                        again.blocked = true;
                    }
                    if send_x_off_after(e.raw_os_error(), &again) {
                        self.send_x = false;
                        self.stats.send_x_off = 1;
                    }
                    rep.sent += again.sent;
                    rep.dropped += again.dropped;
                    rep.no_buffers |= again.no_buffers;
                    return Ok(run);
                }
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

    /// Sends packets `idx` one `sendmsg` each.
    fn send_run_plain(
        &mut self,
        batch: &mut TxBatch,
        idx: &[usize],
        rep: &mut SendReport,
    ) -> io::Result<Run> {
        for slot in idx {
            let dest = batch
                .pending_dest(*slot)
                .expect("send_run_plain is given only packets still to send");
            let to = SockAddr::new(&dest);
            let res = loop {
                let tos = batch.tos_at(*slot);
                let r = match self.inject.take() {
                    Some(e) => Err(e),
                    None => sys::sendmsg_to(&self.fd, &to, &[IoSlice::new(batch.wire(*slot))], tos),
                };
                match r {
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    r => break r,
                }
            };
            match res {
                Ok(_) => {
                    rep.sent += 1;
                    self.stats.sent += 1;
                    self.stats.plain_sends += 1;
                    batch.mark_sent(*slot);
                }
                Err(e) if full(&e) => return Ok(blocked(&e, rep, &mut self.stats)),
                Err(e) if fatal(&e) => return Err(e),
                Err(e) => {
                    if e.raw_os_error() == Some(libc::EMSGSIZE) {
                        self.stats.too_big += 1;
                    } else {
                        self.stats.send_errors += 1;
                    }
                    rep.dropped += 1;
                    batch.mark_done(*slot);
                }
            }
        }
        Ok(Run::Done)
    }

    /// Empties `rx`, then receives into it until nothing is waiting or it is full.
    /// Returns how many datagrams it now holds (zero when nothing was waiting). Each
    /// datagram goes into a message of [`RxBatch::plain_len`] bytes; one longer than that
    /// is dropped and counted (`truncated`).
    pub fn recv(&mut self, rx: &mut RxBatch) -> io::Result<usize> {
        rx.clear();
        let mut drained = false;
        let msg = rx.plain_len();
        let slots = rx.slab_mut().len() / msg;
        let mut used = 0;
        let mut out = [Recv::EMPTY; X_MAX];
        while used < slots && rx.has_room() {
            let want = (slots - used).min(X_MAX).min(rx.room());
            let got = if self.recv_x {
                let slab = &mut rx.slab_mut()[used * msg..(used + want) * msg];
                match sys::recv_x(
                    &self.fd,
                    slab,
                    msg,
                    &mut self.spare[..want],
                    &mut out[..want],
                ) {
                    Ok(r) => r,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        drained = true;
                        break;
                    }
                    Err(e)
                        if x_unsupported(e.raw_os_error())
                            || e.raw_os_error() == Some(libc::EINVAL) =>
                    {
                        self.stats.x_recv_errors += 1;
                        self.recv_x = false;
                        self.stats.recv_x_off = 1;
                        continue;
                    }
                    Err(e) => {
                        if rx.is_empty() {
                            return Err(e);
                        }
                        break;
                    }
                }
            } else {
                let buf = &mut rx.slab_mut()[used * msg..(used + 1) * msg];
                let mut spare = [0u8; 1];
                match sys::recvmsg_one(&self.fd, buf, &mut spare, &mut out[0]) {
                    Ok(()) => 1,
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
                }
            };
            if got == 0 {
                drained = true;
                break;
            }
            if self.recv_x {
                self.stats.x_recvs += 1;
            } else {
                self.stats.plain_recvs += 1;
            }
            for (k, o) in out[..got].iter().enumerate() {
                let Some(len) = bsd::received_len(o.len, msg) else {
                    self.stats.truncated += 1;
                    continue;
                };
                let Some(from) = o.addr.get(o.addr.len as usize) else {
                    self.stats.no_source += 1;
                    continue;
                };
                let tos = bsd::recv_tos(o.control(), self.v6).unwrap_or_else(|| {
                    self.stats.tos_missing += 1;
                    0
                });
                let local = bsd::recv_dst(o.control(), self.v6);
                if local.is_none() {
                    self.stats.local_missing += 1;
                }
                if rx.push((used + k) * msg, len, from, tos, local) {
                    self.stats.received += 1;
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
    fn buffers_are_set_and_read_back() {
        let mut u = Udp::bind("127.0.0.1:0".parse().unwrap(), UdpOptions::default()).unwrap();
        let made = u.buffers().unwrap();
        assert_eq!(made.send, 64 << 10, "64 KB when made");
        assert_eq!(made.recv, 1 << 20, "1 MB when made");
        let small = u.set_buffers(Some(8192), None).unwrap();
        assert_eq!(
            small,
            Buffers {
                send: 8192,
                recv: 1 << 20
            }
        );
        let big = u.set_buffers(None, Some(2 << 20)).unwrap();
        assert_eq!(
            big,
            Buffers {
                send: 8192,
                recv: 2 << 20
            }
        );
        let v = Udp::bind("127.0.0.1:0".parse().unwrap(), UdpOptions::default()).unwrap();
        assert!(u.send_to(&[7; 100], v.local_addr(), Df::Set).unwrap());
    }

    #[test]
    fn the_call_itself_failing_turns_sendmsg_x_off_and_einval_only_if_the_resend_went_through() {
        let whole = SendReport {
            sent: 3,
            dropped: 0,
            blocked: false,
            no_buffers: false,
        };
        let refused = SendReport {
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
        for e in [libc::ENOSYS, libc::EOPNOTSUPP, libc::ENOTSUP] {
            assert!(send_x_off_after(Some(e), &whole));
            assert!(send_x_off_after(Some(e), &refused));
        }
        assert!(send_x_off_after(Some(libc::EINVAL), &whole));
        assert!(!send_x_off_after(Some(libc::EINVAL), &refused));
        assert!(!send_x_off_after(Some(libc::EINVAL), &blocked));
        assert!(!send_x_off_after(Some(libc::EMSGSIZE), &whole));
        assert!(!send_x_off_after(None, &whole));
        assert!(!x_unsupported(Some(libc::ENOBUFS)));
    }

    /// A call fell back only if it was asked for and the probe didn't find it.
    #[test]
    fn a_setup_warning_names_what_fell_back() {
        let all = UdpOptions::default();
        assert_eq!(SetupWarning::after_probe(false, all, (true, true)), None);
        let w = SetupWarning::after_probe(true, all, (false, true)).unwrap();
        assert_eq!((w.v6, w.send_x, w.recv_x), (true, true, false));
        assert!(
            w.to_string()
                .starts_with("IPv6 UDP socket: sendmsg_x failed"),
            "{w}"
        );
        let w = SetupWarning::after_probe(false, all, (false, false)).unwrap();
        assert!(w.to_string().contains("sendmsg_x and recvmsg_x"), "{w}");
        let none = UdpOptions {
            send_x: false,
            recv_x: false,
        };
        assert_eq!(SetupWarning::after_probe(false, none, (false, false)), None);
        let send_only = UdpOptions {
            send_x: true,
            recv_x: false,
        };
        let w = SetupWarning::after_probe(false, send_only, (true, false));
        assert_eq!(w, None, "recvmsg_x was not asked for");
    }

    /// On this kernel the probe finds both calls working, for both families; it is what
    /// a socket uses unless told not to.
    #[test]
    fn the_probe_finds_both_calls_and_sockets_use_them() {
        for v6 in [false, true] {
            let p = probe(v6);
            assert!(p.send_x && p.recv_x, "v6={v6}: {p:?}");
            // Whether the batched calls carry a TOS is what this node says; the plain
            // calls must, or ECN can't cross the tunnel on macOS.
            println!("probe v6={v6}: {p:?}");
            assert!(p.tos, "v6={v6}: the plain calls carry no TOS");
        }
        for addr in ["127.0.0.1:0", "[::1]:0"] {
            let u = Udp::bind(addr.parse().unwrap(), UdpOptions::default()).unwrap();
            assert!(u.send_x() && u.recv_x(), "{addr}");
            assert_eq!(u.kernel_df().unwrap(), Some(Df::Set), "{addr}");
            assert_eq!(u.df(), Df::Set);
            assert_eq!(u.local_addr().is_ipv6(), addr.starts_with('['));
            assert_ne!(u.local_addr().port(), 0);
            assert!(sys::is_nonblocking(&u).unwrap());
            let off = Udp::bind(
                addr.parse().unwrap(),
                UdpOptions {
                    send_x: false,
                    recv_x: false,
                },
            )
            .unwrap();
            assert!(!off.send_x() && !off.recv_x());
            // Nothing asked for fell back: no warning, counters zero, either way.
            assert_eq!(u.setup_warning(), None);
            assert_eq!(off.setup_warning(), None);
            assert_eq!(
                u.stats().send_x_probe_failed + u.stats().recv_x_probe_failed,
                0
            );
        }
        let v6 = Udp::bind("[::1]:0".parse().unwrap(), UdpOptions::default()).unwrap();
        assert_eq!(
            sys::getsockopt_int(&v6, libc::IPPROTO_IPV6, libc::IPV6_V6ONLY).unwrap(),
            1
        );
        assert!(sys::getsockopt_int(&v6, libc::SOL_SOCKET, libc::SO_SNDBUF).unwrap() >= 64 << 10);
        // A socket moves to another thread (a lane thread owns it).
        std::thread::spawn(move || assert!(v6.send_x()))
            .join()
            .unwrap();
    }

    /// When a batched call doesn't carry the TOS (forced here: the probe found both do on
    /// the nodes measured), the socket uses it only for what it can carry: `sendmsg_x`
    /// for packets with no TOS and one `sendmsg` each for the rest, and `recvmsg` in
    /// place of `recvmsg_x`. Every value arrives.
    #[test]
    fn a_batched_call_without_the_tos_is_used_only_for_what_it_carries() {
        struct Src(Vec<Vec<u8>>);
        impl crate::batch::PacketSource for Src {
            fn read_packet(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                let p = self.0.pop().ok_or(io::ErrorKind::WouldBlock)?;
                buf[..p.len()].copy_from_slice(&p);
                Ok(p.len())
            }
        }
        let tos = [0u8, 0, 2, 2, 0, 1, 3, 0];
        for lo in ["127.0.0.1:0", "[::1]:0"] {
            let mut a = Udp::bind(lo.parse().unwrap(), UdpOptions::default()).unwrap();
            let mut b = Udp::bind(lo.parse().unwrap(), UdpOptions::default()).unwrap();
            a.x_send_tos = false;
            b.recv_x = false;
            // Packets of 100 bytes of their index, after an empty virtio header.
            let pkts = (0..tos.len())
                .rev()
                .map(|i| {
                    let mut v = vec![0u8; 10];
                    v.extend_from_slice(&[i as u8; 100]);
                    v
                })
                .collect();
            let layout = crate::batch::Layout::new(16, 16, 16, 2048).unwrap();
            let mut tx = TxBatch::new(layout, 16);
            assert_eq!(tx.fill(&mut Src(pkts)).unwrap(), tos.len());
            for (i, t) in tos.iter().enumerate() {
                tx.set_dest(i, Some(b.local_addr()));
                tx.set_tos(i, *t);
            }
            let rep = a.send(&mut tx, X_MAX).unwrap();
            assert_eq!((rep.sent, rep.dropped), (tos.len(), 0));
            // Runs: [0, 0] batched, [2, 2] plain, [0] batched, [1, 3] plain, [0] batched.
            assert_eq!((a.stats().x_sends, a.stats().plain_sends), (3, 4), "{lo}");
            let mut rx = RxBatch::new(1 << 20, 2048);
            let mut got = 0;
            let deadline = Instant::now() + Duration::from_secs(5);
            while got < tos.len() {
                assert!(Instant::now() < deadline, "{lo}: only {got} datagrams");
                let n = b.recv(&mut rx).unwrap();
                for d in 0..n {
                    let i = usize::from(rx.datagram(d)[16]);
                    assert_eq!(rx.tos(d), tos[i], "{lo}: datagram {i}");
                }
                got += n;
                if n == 0 {
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
            assert!(b.stats().plain_recvs > 0 && b.stats().x_recvs == 0);
            assert_eq!(b.stats().tos_missing, 0);
        }
    }
}
