//! The system calls that have no safe wrapper in `std`, each behind a safe function that
//! builds every pointer it passes from borrows that outlive the call. This file holds
//! every `unsafe` block of the crate's Linux code.
//!
//! Each block's test is named in the crate's inventory (`lib.rs`).

use std::io::{self, IoSlice};
use std::mem::size_of;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

use libc::{c_int, c_uint, c_ulong, c_void};

// linux/if_tun.h, with the generic ioctl encoding of x86-64 and arm64.
const TUNSETIFF: c_ulong = 0x4004_54ca;
const TUNGETFEATURES: c_ulong = 0x8004_54cf;
const TUNSETOFFLOAD: c_ulong = 0x4004_54d0;
const TUNGETVNETHDRSZ: c_ulong = 0x8004_54d7;
const TUNSETVNETHDRSZ: c_ulong = 0x4004_54d8;

// linux/sockios.h
const SIOCGIFNAME: c_ulong = 0x8910;
const SIOCGIFFLAGS: c_ulong = 0x8913;
const SIOCSIFFLAGS: c_ulong = 0x8914;
const SIOCSIFADDR: c_ulong = 0x8916;
const SIOCSIFNETMASK: c_ulong = 0x891c;
const SIOCGIFMTU: c_ulong = 0x8921;
const SIOCSIFMTU: c_ulong = 0x8922;
const SIOCGIFINDEX: c_ulong = 0x8933;
const SIOCGIFTXQLEN: c_ulong = 0x8942;
const SIOCSIFTXQLEN: c_ulong = 0x8943;

// linux/udp.h
pub(crate) const SOL_UDP: c_int = 17;
pub(crate) const UDP_SEGMENT: c_int = 103;
pub(crate) const UDP_GRO: c_int = 104;

// The layout of a control message on 64-bit Linux: a `size_t` length, an `int` level and
// an `int` type, then the data, each message padded to a multiple of `size_t`.
const WORD: usize = size_of::<usize>();
const CMSG_HDR: usize = size_of::<libc::cmsghdr>();
const _: () = assert!(CMSG_HDR == WORD + 8, "cmsghdr is size_t, int, int");

const fn cmsg_align(n: usize) -> usize {
    (n + WORD - 1) & !(WORD - 1)
}

/// The control buffer of one message.
pub(crate) const CTRL_LEN: usize = 128;

/// A control-message buffer, aligned as `cmsghdr` needs.
#[derive(Clone, Copy)]
#[repr(C, align(8))]
pub(crate) struct Ctrl {
    pub b: [u8; CTRL_LEN],
}

impl Ctrl {
    pub(crate) const ZERO: Ctrl = Ctrl { b: [0; CTRL_LEN] };
}

/// Writes a control message of `level` and `ty` carrying `data` at byte `at` of `c`, and
/// returns where the next one goes (`at + CMSG_SPACE(data.len())`).
fn put_cmsg(c: &mut Ctrl, at: usize, level: c_int, ty: c_int, data: &[u8]) -> usize {
    let len = CMSG_HDR + data.len();
    let space = CMSG_HDR + cmsg_align(data.len());
    c.b[at..at + space].fill(0);
    c.b[at..at + WORD].copy_from_slice(&len.to_ne_bytes());
    c.b[at + WORD..at + WORD + 4].copy_from_slice(&level.to_ne_bytes());
    c.b[at + WORD + 4..at + WORD + 8].copy_from_slice(&ty.to_ne_bytes());
    c.b[at + CMSG_HDR..at + len].copy_from_slice(data);
    at + space
}

/// Writes a `UDP_SEGMENT` control message for segments of `size` bytes into `c`, and
/// returns its space (`CMSG_SPACE(2)`).
pub(crate) fn segment_cmsg(c: &mut Ctrl, size: u16) -> usize {
    put_cmsg(c, 0, SOL_UDP, UDP_SEGMENT, &size.to_ne_bytes())
}

/// Writes the control message that gives one send's TOS (`IP_TOS`, IPv4) or traffic class
/// (`IPV6_TCLASS`, IPv6) at byte `at` of `c`, as an `int`; returns where the next one goes.
pub(crate) fn tos_cmsg(c: &mut Ctrl, at: usize, v6: bool, tos: u8) -> usize {
    let (level, ty) = if v6 {
        (libc::IPPROTO_IPV6, libc::IPV6_TCLASS)
    } else {
        (libc::IPPROTO_IP, libc::IP_TOS)
    };
    put_cmsg(c, at, level, ty, &c_int::from(tos).to_ne_bytes())
}

/// The data of the first control message of `level` and `ty` in `ctrl`, if there is one
/// before anything malformed. Reads only inside `ctrl`, whatever it holds.
fn find_cmsg(ctrl: &[u8], level: c_int, ty: c_int) -> Option<&[u8]> {
    let mut at = 0;
    while at + CMSG_HDR <= ctrl.len() {
        let word = |i: usize| -> [u8; 4] { [ctrl[i], ctrl[i + 1], ctrl[i + 2], ctrl[i + 3]] };
        let mut len = [0u8; WORD];
        len.copy_from_slice(&ctrl[at..at + WORD]);
        let len = usize::from_ne_bytes(len);
        if len < CMSG_HDR || len > ctrl.len() - at {
            return None;
        }
        if c_int::from_ne_bytes(word(at + WORD)) == level
            && c_int::from_ne_bytes(word(at + WORD + 4)) == ty
        {
            return Some(&ctrl[at + CMSG_HDR..at + len]);
        }
        at += cmsg_align(len);
    }
    None
}

/// The segment size of a `UDP_GRO` control message in `ctrl`, if there is one. Reads only
/// inside `ctrl`, whatever it holds.
pub(crate) fn gro_size(ctrl: &[u8]) -> Option<u16> {
    let d = find_cmsg(ctrl, SOL_UDP, UDP_GRO)?;
    let size = c_int::from_ne_bytes(d.get(..4)?.try_into().ok()?);
    u16::try_from(size).ok()
}

/// The TOS (IPv4: an `IP_TOS` message of one byte) or traffic class (IPv6: an
/// `IPV6_TCLASS` message of one `int`) a datagram arrived with, from its control messages
/// in `ctrl` (the socket asked for them with `IP_RECVTOS` or `IPV6_RECVTCLASS`). Reads
/// only inside `ctrl`.
pub(crate) fn recv_tos(ctrl: &[u8], v6: bool) -> Option<u8> {
    if v6 {
        let d = find_cmsg(ctrl, libc::IPPROTO_IPV6, libc::IPV6_TCLASS)?;
        let v = c_int::from_ne_bytes(d.get(..4)?.try_into().ok()?);
        u8::try_from(v).ok()
    } else {
        find_cmsg(ctrl, libc::IPPROTO_IP, libc::IP_TOS)?
            .first()
            .copied()
    }
}

/// The local address a datagram arrived at, from its control messages in `ctrl` (the
/// socket asked for them with `IP_PKTINFO` or `IPV6_RECVPKTINFO`): IPv4, an `IP_PKTINFO`
/// message's `ipi_addr` (the header's destination, at byte 8 of `struct in_pktinfo`);
/// IPv6, an `IPV6_PKTINFO` message's `ipi6_addr` (its first 16 bytes). Reads only inside
/// `ctrl`.
pub(crate) fn recv_dst(ctrl: &[u8], v6: bool) -> Option<std::net::IpAddr> {
    if v6 {
        let d = find_cmsg(ctrl, libc::IPPROTO_IPV6, libc::IPV6_PKTINFO)?;
        let a: [u8; 16] = d.get(..16)?.try_into().ok()?;
        Some(Ipv6Addr::from(a).into())
    } else {
        let d = find_cmsg(ctrl, libc::IPPROTO_IP, libc::IP_PKTINFO)?;
        let a: [u8; 4] = d.get(8..12)?.try_into().ok()?;
        Some(Ipv4Addr::from(a).into())
    }
}

/// A socket address in the kernel's layout (`sockaddr_in` or `sockaddr_in6`), and its
/// length.
#[derive(Clone, Copy)]
#[repr(C, align(4))]
pub(crate) struct AddrBuf {
    pub b: [u8; 28],
    pub len: u32,
}

impl AddrBuf {
    pub(crate) const EMPTY: AddrBuf = AddrBuf { b: [0; 28], len: 0 };

    pub(crate) fn new(a: &SocketAddr) -> AddrBuf {
        let mut b = [0u8; 28];
        b[2..4].copy_from_slice(&a.port().to_be_bytes());
        let len = match a {
            SocketAddr::V4(a) => {
                b[..2].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
                b[4..8].copy_from_slice(&a.ip().octets());
                size_of::<libc::sockaddr_in>()
            }
            SocketAddr::V6(a) => {
                b[..2].copy_from_slice(&(libc::AF_INET6 as u16).to_ne_bytes());
                b[4..8].copy_from_slice(&a.flowinfo().to_ne_bytes());
                b[8..24].copy_from_slice(&a.ip().octets());
                b[24..28].copy_from_slice(&a.scope_id().to_ne_bytes());
                size_of::<libc::sockaddr_in6>()
            }
        };
        AddrBuf { b, len: len as u32 }
    }

    pub(crate) fn get(&self) -> Option<SocketAddr> {
        let b = &self.b;
        let port = u16::from_be_bytes([b[2], b[3]]);
        let w = |i: usize| [b[i], b[i + 1], b[i + 2], b[i + 3]];
        match c_int::from(u16::from_ne_bytes([b[0], b[1]])) {
            libc::AF_INET => Some(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::from(w(4)),
                port,
            ))),
            libc::AF_INET6 => {
                let mut ip = [0u8; 16];
                ip.copy_from_slice(&b[8..24]);
                Some(SocketAddr::V6(SocketAddrV6::new(
                    Ipv6Addr::from(ip),
                    port,
                    u32::from_ne_bytes(w(4)),
                    u32::from_ne_bytes(w(24)),
                )))
            }
            _ => None,
        }
    }
}

fn cvt(r: c_int) -> io::Result<c_int> {
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r)
    }
}

fn cvt_size(r: isize) -> io::Result<usize> {
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r as usize)
    }
}

/// Fills `buf` from the kernel's random number generator, `getrandom(2)` with no flags
/// (it blocks only until the generator is first seeded at boot).
pub(crate) fn getrandom(buf: &mut [u8]) -> io::Result<()> {
    let mut at = 0;
    while at < buf.len() {
        let rest = &mut buf[at..];
        // SAFETY: the kernel writes at most `rest.len()` bytes through the pointer, which
        // points at `rest`, exclusively borrowed for the call.
        match cvt_size(unsafe { libc::getrandom(rest.as_mut_ptr().cast(), rest.len(), 0) }) {
            Ok(n) => at += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// The CPU time the calling thread has used (`CLOCK_THREAD_CPUTIME_ID`).
pub(crate) fn thread_cpu_time() -> io::Result<std::time::Duration> {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: clock_gettime writes one `timespec` into `t`, a live local.
    cvt(unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &raw mut t) })?;
    Ok(std::time::Duration::new(t.tv_sec as u64, t.tv_nsec as u32))
}

/// `CLOCK_MONOTONIC` now: the clock every network namespace of a machine shares (without
/// a time namespace), so two processes in two namespaces can time one packet.
pub(crate) fn monotonic() -> io::Result<std::time::Duration> {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: clock_gettime writes one `timespec` into `t`, a live local.
    cvt(unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &raw mut t) })?;
    Ok(std::time::Duration::new(t.tv_sec as u64, t.tv_nsec as u32))
}

/// `CLOCK_BOOTTIME` now: monotonic, and counting the time the machine is suspended (K5P
/// §5's continuous clock).
pub(crate) fn continuous() -> io::Result<std::time::Duration> {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: clock_gettime writes one `timespec` into `t`, a live local.
    cvt(unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &raw mut t) })?;
    Ok(std::time::Duration::new(t.tv_sec as u64, t.tv_nsec as u32))
}

/// The most descriptors [`poll_readable`] and [`poll_ready`] wait on.
pub(crate) const POLL_MAX: usize = 8;

/// poll(2) for reading on `fds` (at most [`POLL_MAX`]) for at most `timeout_ms`
/// milliseconds (negative: no limit). True if one is readable (or has an error to read).
pub(crate) fn poll_readable(fds: &[BorrowedFd<'_>], timeout_ms: c_int) -> io::Result<bool> {
    poll_ready(fds, &[], timeout_ms)
}

/// poll(2) for reading on `read` and for writing on `write` (at most [`POLL_MAX`] in
/// all) for at most `timeout_ms` milliseconds (negative: no limit). True if one is ready
/// (or has an error to read).
pub(crate) fn poll_ready(
    read: &[BorrowedFd<'_>],
    write: &[BorrowedFd<'_>],
    timeout_ms: c_int,
) -> io::Result<bool> {
    let n = read.len() + write.len();
    if n > POLL_MAX {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut p = [libc::pollfd {
        fd: -1,
        events: 0,
        revents: 0,
    }; POLL_MAX];
    let asked = read
        .iter()
        .map(|f| (f, libc::POLLIN))
        .chain(write.iter().map(|f| (f, libc::POLLOUT)));
    for (q, (f, ev)) in p.iter_mut().zip(asked) {
        q.fd = f.as_raw_fd();
        q.events = ev;
    }
    loop {
        // SAFETY: the pointer is to `p`, a live local array of at least `n` pollfds,
        // exclusively borrowed for the call; poll writes only their `revents`.
        let r = unsafe { libc::poll(p.as_mut_ptr(), n as libc::nfds_t, timeout_ms) };
        match cvt(r) {
            Ok(n) => return Ok(n > 0),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

/// A non-blocking, close-on-exec socket.
pub(crate) fn socket(domain: c_int, ty: c_int) -> io::Result<OwnedFd> {
    // SAFETY: socket takes no pointers.
    let fd =
        cvt(unsafe { libc::socket(domain, ty | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC, 0) })?;
    // SAFETY: the kernel just returned `fd` from socket(2), so it is an open descriptor
    // that nothing else owns or will close.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// setsockopt with an `int` value.
pub(crate) fn setsockopt_int(
    fd: &impl AsRawFd,
    level: c_int,
    name: c_int,
    val: c_int,
) -> io::Result<()> {
    // SAFETY: the value points at `val`, a live `c_int`, and the length given is its size;
    // setsockopt only reads it.
    cvt(unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            level,
            name,
            (&raw const val).cast::<c_void>(),
            size_of::<c_int>() as libc::socklen_t,
        )
    })?;
    Ok(())
}

/// getsockopt with an `int` value.
pub(crate) fn getsockopt_int(fd: &impl AsRawFd, level: c_int, name: c_int) -> io::Result<c_int> {
    let mut val: c_int = 0;
    let mut len = size_of::<c_int>() as libc::socklen_t;
    // SAFETY: the kernel writes at most `len` bytes (the size of `val`) into `val` and the
    // length into `len`; both are live locals borrowed only for the call.
    cvt(unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            level,
            name,
            (&raw mut val).cast::<c_void>(),
            &raw mut len,
        )
    })?;
    Ok(val)
}

pub(crate) fn bind(fd: &impl AsRawFd, a: &SocketAddr) -> io::Result<()> {
    let buf = AddrBuf::new(a);
    // SAFETY: the address points at `buf.b`, which outlives the call, and its length
    // `buf.len` is no more than the 28 bytes of `buf.b`; bind only reads it.
    cvt(unsafe { libc::bind(fd.as_raw_fd(), buf.b.as_ptr().cast(), buf.len) })?;
    Ok(())
}

pub(crate) fn local_addr(fd: &impl AsRawFd) -> io::Result<SocketAddr> {
    let mut buf = AddrBuf::EMPTY;
    let mut len = buf.b.len() as libc::socklen_t;
    // SAFETY: the kernel writes at most `len` bytes (the size of `buf.b`) into `buf.b` and
    // the address's length into `len`; both are live locals borrowed only for the call.
    cvt(unsafe { libc::getsockname(fd.as_raw_fd(), buf.b.as_mut_ptr().cast(), &raw mut len) })?;
    buf.get()
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))
}

fn empty_msghdr() -> libc::msghdr {
    // SAFETY: msghdr is plain data (pointers, lengths and flags), for which all zeros is
    // a valid value: no name, no data, no control message.
    unsafe { std::mem::zeroed() }
}

/// True if `a` is an IPv6 address.
fn is_v6(a: &AddrBuf) -> bool {
    a.len as usize == size_of::<libc::sockaddr_in6>()
}

/// One sendmsg of the datagram made of `bufs` (in order) to `to`, with a `UDP_SEGMENT`
/// control message when `segment` is given, and a TOS or traffic-class one when `tos` is
/// not 0 (for every segment of the send).
pub(crate) fn send_segments(
    fd: &impl AsRawFd,
    to: &AddrBuf,
    bufs: &[IoSlice<'_>],
    segment: Option<u16>,
    tos: u8,
) -> io::Result<usize> {
    let mut ctrl = Ctrl::ZERO;
    let mut msg = empty_msghdr();
    msg.msg_name = to.b.as_ptr().cast_mut().cast();
    msg.msg_namelen = to.len;
    msg.msg_iov = bufs.as_ptr().cast_mut().cast::<libc::iovec>();
    msg.msg_iovlen = bufs.len() as _;
    let mut space = 0;
    if let Some(size) = segment {
        space = segment_cmsg(&mut ctrl, size);
    }
    if tos != 0 {
        space = tos_cmsg(&mut ctrl, space, is_v6(to), tos);
    }
    if space > 0 {
        msg.msg_control = ctrl.b.as_mut_ptr().cast();
        msg.msg_controllen = space as _;
    }
    // SAFETY: every pointer in `msg` points into `to`, `bufs` or `ctrl`, which all outlive
    // the call, with a length that matches what it points at. `IoSlice` is guaranteed to
    // be ABI-compatible with `iovec` on Unix. sendmsg only reads through them.
    cvt_size(unsafe { libc::sendmsg(fd.as_raw_fd(), &raw const msg, 0) })
}

/// The most messages one sendmmsg or recvmmsg call carries here.
pub(crate) const MMSG_MAX: usize = 64;

/// One sendmmsg: datagram `bufs[i]` to `addrs[i]` with TOS or traffic class `tos[i]` (a
/// control message when it is not 0), for as many as all three have (at most
/// `MMSG_MAX`). Returns how many were sent.
pub(crate) fn sendmmsg(
    fd: &impl AsRawFd,
    addrs: &[AddrBuf],
    bufs: &[IoSlice<'_>],
    tos: &[u8],
) -> io::Result<usize> {
    let mut msgs = [libc::mmsghdr {
        msg_hdr: empty_msghdr(),
        msg_len: 0,
    }; MMSG_MAX];
    let mut ctrls = [Ctrl::ZERO; MMSG_MAX];
    let mut n = 0;
    for ((((m, a), b), t), c) in msgs
        .iter_mut()
        .zip(addrs)
        .zip(bufs)
        .zip(tos)
        .zip(ctrls.iter_mut())
    {
        m.msg_hdr.msg_name = a.b.as_ptr().cast_mut().cast();
        m.msg_hdr.msg_namelen = a.len;
        m.msg_hdr.msg_iov = std::ptr::from_ref(b).cast_mut().cast::<libc::iovec>();
        m.msg_hdr.msg_iovlen = 1;
        if *t != 0 {
            let space = tos_cmsg(c, 0, is_v6(a), *t);
            m.msg_hdr.msg_control = c.b.as_mut_ptr().cast();
            m.msg_hdr.msg_controllen = space as _;
        }
        n += 1;
    }
    // SAFETY: the first `n` messages point at `addrs[i]`, at the one `IoSlice` `bufs[i]`
    // (ABI-compatible with `iovec`) and, when they have one, at their own control buffer
    // `ctrls[i]`, all borrowed for the call, with matching lengths; `n` is at most the
    // length of `msgs`. sendmmsg only reads through them.
    let r = cvt(unsafe { libc::sendmmsg(fd.as_raw_fd(), msgs.as_mut_ptr(), n as c_uint, 0) })?;
    Ok(r as usize)
}

/// What recvmmsg said about one message.
#[derive(Clone, Copy)]
pub(crate) struct Recv {
    pub len: usize,
    pub flags: c_int,
    pub addr: AddrBuf,
    pub ctrl: Ctrl,
    pub ctrl_len: usize,
}

impl Recv {
    pub(crate) const EMPTY: Recv = Recv {
        len: 0,
        flags: 0,
        addr: AddrBuf::EMPTY,
        ctrl: Ctrl::ZERO,
        ctrl_len: 0,
    };
}

/// One non-blocking recvmmsg into `slab`, cut into messages of `msg` bytes: message `i`
/// goes to `slab[i * msg..(i + 1) * msg]` and is described in `out[i]`. Receives at most
/// as many as `out` has room for, the slab holds, and `MMSG_MAX`. Returns how many.
pub(crate) fn recvmmsg(
    fd: &impl AsRawFd,
    slab: &mut [u8],
    msg: usize,
    out: &mut [Recv],
) -> io::Result<usize> {
    let n = out.len().min(MMSG_MAX).min(slab.len() / msg.max(1));
    let mut iovs = [libc::iovec {
        iov_base: std::ptr::null_mut(),
        iov_len: 0,
    }; MMSG_MAX];
    let mut msgs = [libc::mmsghdr {
        msg_hdr: empty_msghdr(),
        msg_len: 0,
    }; MMSG_MAX];
    // Every message's pointer is derived from this one, so none invalidates another.
    let base = slab.as_mut_ptr();
    for (i, ((iov, m), o)) in iovs
        .iter_mut()
        .zip(msgs.iter_mut())
        .zip(out.iter_mut())
        .enumerate()
        .take(n)
    {
        iov.iov_base = base.wrapping_add(i * msg).cast();
        iov.iov_len = msg;
        m.msg_hdr.msg_iov = std::ptr::from_mut(iov);
        m.msg_hdr.msg_iovlen = 1;
        m.msg_hdr.msg_name = o.addr.b.as_mut_ptr().cast();
        m.msg_hdr.msg_namelen = o.addr.b.len() as u32;
        m.msg_hdr.msg_control = o.ctrl.b.as_mut_ptr().cast();
        m.msg_hdr.msg_controllen = CTRL_LEN as _;
    }
    // SAFETY: each of the first `n` messages points at its own `msg`-byte chunk of `slab`
    // (n * msg <= slab.len()), at its own `iovs[i]`, and at the address and control
    // buffers of `out[i]`, all exclusively borrowed for the call, with lengths that match
    // them; `n` is at most the length of `msgs`. A null timeout means none.
    let r = cvt(unsafe {
        libc::recvmmsg(
            fd.as_raw_fd(),
            msgs.as_mut_ptr(),
            n as c_uint,
            libc::MSG_DONTWAIT,
            std::ptr::null_mut(),
        )
    })? as usize;
    for (o, m) in out.iter_mut().zip(&msgs).take(r) {
        o.len = m.msg_len as usize;
        o.flags = m.msg_hdr.msg_flags;
        o.addr.len = m.msg_hdr.msg_namelen;
        o.ctrl_len = m.msg_hdr.msg_controllen.min(CTRL_LEN);
    }
    Ok(r)
}

/// `struct ifreq`: the interface name, then a 24-byte union, kept as bytes.
#[repr(C)]
pub(crate) struct IfReq {
    pub name: [u8; 16],
    pub data: [u8; 24],
}

impl IfReq {
    /// For interface `name` (at most 15 bytes, checked by the caller).
    pub(crate) fn new(name: &str) -> IfReq {
        let mut r = IfReq {
            name: [0; 16],
            data: [0; 24],
        };
        r.name[..name.len()].copy_from_slice(name.as_bytes());
        r
    }

    /// The name the kernel wrote back.
    pub(crate) fn name(&self) -> String {
        let end = self.name.iter().position(|b| *b == 0).unwrap_or(16);
        String::from_utf8_lossy(&self.name[..end]).into_owned()
    }
}

/// The ioctls that take a `struct ifreq`.
#[derive(Clone, Copy, Debug)]
pub(crate) enum IfReqOp {
    TunSetIff,
    GetName,
    GetFlags,
    SetFlags,
    SetAddr,
    SetNetmask,
    GetMtu,
    SetMtu,
    GetIndex,
    GetTxQueueLen,
    SetTxQueueLen,
}

pub(crate) fn ioctl_ifreq(fd: &impl AsRawFd, op: IfReqOp, r: &mut IfReq) -> io::Result<()> {
    let req = match op {
        IfReqOp::TunSetIff => TUNSETIFF,
        IfReqOp::GetName => SIOCGIFNAME,
        IfReqOp::GetFlags => SIOCGIFFLAGS,
        IfReqOp::SetFlags => SIOCSIFFLAGS,
        IfReqOp::SetAddr => SIOCSIFADDR,
        IfReqOp::SetNetmask => SIOCSIFNETMASK,
        IfReqOp::GetMtu => SIOCGIFMTU,
        IfReqOp::SetMtu => SIOCSIFMTU,
        IfReqOp::GetIndex => SIOCGIFINDEX,
        IfReqOp::GetTxQueueLen => SIOCGIFTXQLEN,
        IfReqOp::SetTxQueueLen => SIOCSIFTXQLEN,
    };
    // SAFETY: every request in `IfReqOp` reads and writes one `struct ifreq` (40 bytes on
    // 64-bit Linux: a 16-byte name and a 24-byte union), and `r` is a live, exclusively
    // borrowed `IfReq` of exactly that layout.
    cvt(unsafe { libc::ioctl(fd.as_raw_fd(), req as _, std::ptr::from_mut(r)) })?;
    Ok(())
}

/// One recv(2) of a datagram into `buf`, with `flags` (`MSG_DONTWAIT`, `MSG_TRUNC`).
/// With `MSG_TRUNC` it returns the datagram's real length, which may be more than
/// `buf.len()` when it was cut short (netlink, and Unix datagram sockets since Linux 3.4).
pub(crate) fn recv(fd: &impl AsRawFd, buf: &mut [u8], flags: c_int) -> io::Result<usize> {
    // SAFETY: the kernel writes at most `buf.len()` bytes through the pointer, which
    // points at `buf`, exclusively borrowed for the call; MSG_TRUNC changes only the
    // return value, never how much is written.
    cvt_size(unsafe { libc::recv(fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), flags) })
}

/// Binds a netlink socket with port id 0, so the kernel gives it a port of its own
/// (`netlink_autobind`). Joining a group by socket option doesn't bind: an unbound socket
/// keeps port id 0, and the kernel skips every member whose port id equals the one a
/// notification excludes, which is 0 for a change made by `ioctl` or by a netlink request
/// without `NLM_F_ECHO` (`do_one_broadcast` in `net/netlink/af_netlink.c`). So an unbound
/// event socket receives nothing (measured: phase 2, job 6b).
pub(crate) fn bind_netlink(fd: &impl AsRawFd) -> io::Result<()> {
    // SAFETY: all zeros is a valid `sockaddr_nl` (family set below, port id 0, no groups).
    let mut a: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    a.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    // SAFETY: the address points at `a`, a live local, and the length given is its size;
    // bind only reads it.
    cvt(unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&raw const a).cast::<libc::sockaddr>(),
            size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    })?;
    Ok(())
}

/// A netlink socket's port id and groups (`getsockname`): 0 until it is bound.
pub(crate) fn netlink_port(fd: &impl AsRawFd) -> io::Result<(u32, u32)> {
    // SAFETY: all zeros is a valid `sockaddr_nl`.
    let mut a: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    let mut len = size_of::<libc::sockaddr_nl>() as libc::socklen_t;
    // SAFETY: the kernel writes at most `len` bytes (the size of `a`) into `a` and the
    // address's length into `len`; both are live locals borrowed only for the call.
    cvt(unsafe {
        libc::getsockname(
            fd.as_raw_fd(),
            (&raw mut a).cast::<libc::sockaddr>(),
            &raw mut len,
        )
    })?;
    if i32::from(a.nl_family) != libc::AF_NETLINK {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok((a.nl_pid, a.nl_groups))
}

/// One entry of `getifaddrs(3)`: an interface's name, its `IFF_*` flags, and one of its
/// IPv4 or IPv6 addresses (`None` for an entry of another family).
#[cfg(test)]
pub(crate) type IfAddr = (String, u32, Option<std::net::IpAddr>);

/// Every entry of `getifaddrs(3)` (an `AF_PACKET` entry for each interface, then one per
/// address), for tests to check the netlink dumps against.
#[cfg(test)]
pub(crate) fn interfaces() -> io::Result<Vec<IfAddr>> {
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs writes one pointer into `head`, a live local, and allocates the
    // list it points at, which is freed below.
    cvt(unsafe { libc::getifaddrs(&raw mut head) })?;
    let mut out = Vec::new();
    let mut p = head;
    while !p.is_null() {
        // SAFETY: `p` is `head` or an `ifa_next` of the list getifaddrs made, which stays
        // valid until freeifaddrs below. Each entry's `ifa_name` is a NUL-terminated
        // string, and its `ifa_addr`, when not null, a socket address whose family says
        // its type: `sockaddr_in` for AF_INET, `sockaddr_in6` for AF_INET6, read whole.
        let (entry, next) = unsafe {
            let e = &*p;
            let name = std::ffi::CStr::from_ptr(e.ifa_name)
                .to_string_lossy()
                .into_owned();
            let addr = if e.ifa_addr.is_null() {
                None
            } else {
                match i32::from((*e.ifa_addr).sa_family) {
                    libc::AF_INET => {
                        let s = &*e.ifa_addr.cast::<libc::sockaddr_in>();
                        Some(Ipv4Addr::from(u32::from_be(s.sin_addr.s_addr)).into())
                    }
                    libc::AF_INET6 => {
                        let s = &*e.ifa_addr.cast::<libc::sockaddr_in6>();
                        Some(Ipv6Addr::from(s.sin6_addr.s6_addr).into())
                    }
                    _ => None,
                }
            };
            ((name, e.ifa_flags, addr), e.ifa_next)
        };
        out.push(entry);
        p = next;
    }
    // SAFETY: `head` came from getifaddrs and is freed once; nothing above kept a pointer
    // into the list.
    unsafe { libc::freeifaddrs(head) };
    Ok(out)
}

/// Every IPv4 and IPv6 interface address with its prefix length, from `getifaddrs(3)`'s
/// `ifa_addr` and `ifa_netmask` (an address whose mask isn't one run of ones is left
/// out).
pub(crate) fn prefix_lengths() -> io::Result<Vec<(std::net::IpAddr, u8)>> {
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs writes one pointer into `head`, a live local, and allocates the
    // list it points at, which is freed below.
    cvt(unsafe { libc::getifaddrs(&raw mut head) })?;
    let mut out = Vec::new();
    let mut p = head;
    while !p.is_null() {
        // SAFETY: `p` is `head` or an `ifa_next` of the list getifaddrs made, which stays
        // valid until freeifaddrs below. Its `ifa_addr` and `ifa_netmask`, when not null,
        // are socket addresses whose family (the address's) says their type:
        // `sockaddr_in` for AF_INET, `sockaddr_in6` for AF_INET6, each read whole; the
        // mask is read as the address's family.
        let (entry, next) = unsafe {
            let e = &*p;
            let entry = if e.ifa_addr.is_null() || e.ifa_netmask.is_null() {
                None
            } else {
                match i32::from((*e.ifa_addr).sa_family) {
                    libc::AF_INET => {
                        let a = &*e.ifa_addr.cast::<libc::sockaddr_in>();
                        let m = &*e.ifa_netmask.cast::<libc::sockaddr_in>();
                        let mask = u32::from_be(m.sin_addr.s_addr);
                        (mask.leading_ones() + mask.trailing_zeros() == 32).then(|| {
                            (
                                Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr)).into(),
                                mask.leading_ones() as u8,
                            )
                        })
                    }
                    libc::AF_INET6 => {
                        let a = &*e.ifa_addr.cast::<libc::sockaddr_in6>();
                        let m = &*e.ifa_netmask.cast::<libc::sockaddr_in6>();
                        let mask = u128::from_be_bytes(m.sin6_addr.s6_addr);
                        (mask.leading_ones() + mask.trailing_zeros() == 128).then(|| {
                            (
                                Ipv6Addr::from(a.sin6_addr.s6_addr).into(),
                                mask.leading_ones() as u8,
                            )
                        })
                    }
                    _ => None,
                }
            };
            (entry, e.ifa_next)
        };
        out.extend(entry);
        p = next;
    }
    // SAFETY: `head` came from getifaddrs and is freed once; nothing above kept a pointer
    // into the list.
    unsafe { libc::freeifaddrs(head) };
    Ok(out)
}

/// `struct in6_ifreq`, for setting an IPv6 address.
#[repr(C)]
pub(crate) struct In6IfReq {
    pub addr: [u8; 16],
    pub prefixlen: u32,
    pub ifindex: c_int,
}

/// SIOCSIFADDR on an IPv6 socket.
pub(crate) fn ioctl_set_addr6(fd: &impl AsRawFd, r: &mut In6IfReq) -> io::Result<()> {
    // SAFETY: SIOCSIFADDR on an AF_INET6 socket reads one `struct in6_ifreq` (an address,
    // a `__u32` and an `int`), and `r` is a live `In6IfReq` of exactly that layout.
    cvt(unsafe { libc::ioctl(fd.as_raw_fd(), SIOCSIFADDR as _, std::ptr::from_mut(r)) })?;
    Ok(())
}

/// TUNGETFEATURES: the IFF_* flags this kernel's TUN supports.
pub(crate) fn tun_features(fd: &impl AsRawFd) -> io::Result<c_uint> {
    let mut f: c_uint = 0;
    // SAFETY: TUNGETFEATURES writes one `unsigned int` through its argument, which points
    // at the live local `f`.
    cvt(unsafe { libc::ioctl(fd.as_raw_fd(), TUNGETFEATURES as _, &raw mut f) })?;
    Ok(f)
}

/// TUNSETOFFLOAD: the offloads (TUN_F_*) the device may use towards us.
pub(crate) fn tun_set_offload(fd: &impl AsRawFd, flags: c_uint) -> io::Result<()> {
    // SAFETY: TUNSETOFFLOAD takes its argument by value and reads no memory.
    cvt(unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETOFFLOAD as _, c_ulong::from(flags)) })?;
    Ok(())
}

/// TUNSETVNETHDRSZ, then TUNGETVNETHDRSZ: the size the queue now uses.
pub(crate) fn tun_vnet_hdr_size(fd: &impl AsRawFd, size: c_int) -> io::Result<c_int> {
    let set = size;
    // SAFETY: TUNSETVNETHDRSZ reads one `int` through its argument, which points at the
    // live local `set`.
    cvt(unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETVNETHDRSZ as _, &raw const set) })?;
    let mut got: c_int = 0;
    // SAFETY: TUNGETVNETHDRSZ writes one `int` through its argument, which points at the
    // live local `got`.
    cvt(unsafe { libc::ioctl(fd.as_raw_fd(), TUNGETVNETHDRSZ as _, &raw mut got) })?;
    Ok(got)
}

// ---- the terminal: a prompt that does not echo (`k5net join`) ----------------------

/// A terminal's settings (`tcgetattr`).
pub(crate) fn tc_get(fd: &impl AsRawFd) -> io::Result<libc::termios> {
    // SAFETY: `termios` is plain old data (integers and arrays of them), for which all
    // zeros is a valid value.
    let mut t: libc::termios = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is a descriptor borrowed for the call; `t` is a valid, writable
    // `termios` that outlives it, and tcgetattr writes only within it.
    let r = unsafe { libc::tcgetattr(fd.as_raw_fd(), &mut t) };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(t)
}

/// Sets a terminal's settings now (`tcsetattr`, `TCSANOW`).
pub(crate) fn tc_set(fd: &impl AsRawFd, t: &libc::termios) -> io::Result<()> {
    // SAFETY: `fd` is a descriptor borrowed for the call; `t` is a valid `termios`
    // borrowed for it, which tcsetattr only reads.
    let r = unsafe { libc::tcsetattr(fd.as_raw_fd(), libc::TCSANOW, t) };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The signals that end a process at a terminal. During a hidden read (`tty`) each first
/// puts the terminal's settings back ([`hidden_arm`]).
pub(crate) const HIDDEN_SIGNALS: [c_int; 4] =
    [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGQUIT];

/// The terminal of the hidden read under way, or -1. Published (Release) after its
/// settings are written to [`HIDDEN_SAVED`], and set to -1 before they may change.
static HIDDEN_FD: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

/// One hidden read at a time: [`hidden_arm`] takes it, [`hidden_disarm`] gives it back.
static HIDDEN_BUSY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The settings the signal handler puts back.
struct SavedTermios(std::cell::UnsafeCell<std::mem::MaybeUninit<libc::termios>>);

// SAFETY: written only by `hidden_arm`, which holds `HIDDEN_BUSY`, while `HIDDEN_FD` is
// -1 (so no handler reads it); read by the handler only after an Acquire load of
// `HIDDEN_FD` that is not -1, which the write happens before.
unsafe impl Sync for SavedTermios {}

static HIDDEN_SAVED: SavedTermios =
    SavedTermios(std::cell::UnsafeCell::new(std::mem::MaybeUninit::uninit()));

extern "C" fn on_hidden_signal(sig: c_int) {
    let fd = HIDDEN_FD.load(std::sync::atomic::Ordering::Acquire);
    if fd >= 0 {
        // SAFETY: tcsetattr is async-signal-safe; it only reads the settings, which were
        // written before `fd` was published and are not written while it is (above).
        unsafe { libc::tcsetattr(fd, libc::TCSANOW, (*HIDDEN_SAVED.0.get()).as_ptr()) };
    }
    // The signal's own default action again, and the signal again: the process ends as
    // it would have, its terminal as it was.
    // SAFETY: an all-zero `sigaction` is a valid value of the C struct; with
    // `sa_sigaction` SIG_DFL it is the default action.
    let mut sa: libc::sigaction = unsafe { std::mem::zeroed() };
    sa.sa_sigaction = libc::SIG_DFL;
    // SAFETY: sigaction is async-signal-safe; it reads `sa`, a live local.
    unsafe { libc::sigaction(sig, &raw const sa, std::ptr::null_mut()) };
    // SAFETY: raise is async-signal-safe and takes the signal's number only.
    unsafe { libc::raise(sig) };
}

/// What a hidden read replaced: each of [`HIDDEN_SIGNALS`]' actions, to put back.
pub(crate) struct HiddenArmed {
    old: [libc::sigaction; 4],
}

/// Before a hidden read on `fd`, whose settings are `saved`: until [`hidden_disarm`], a
/// signal of [`HIDDEN_SIGNALS`] puts `saved` back on `fd`, then ends the process by its
/// default action. Refused while another hidden read is armed.
pub(crate) fn hidden_arm(fd: &impl AsRawFd, saved: &libc::termios) -> io::Result<HiddenArmed> {
    use std::sync::atomic::Ordering;
    if HIDDEN_BUSY.swap(true, Ordering::AcqRel) {
        return Err(io::Error::new(
            io::ErrorKind::ResourceBusy,
            "another hidden read is under way",
        ));
    }
    // SAFETY: this call holds `HIDDEN_BUSY` and `HIDDEN_FD` is -1, so no handler reads the
    // settings while they are written (`SavedTermios`).
    unsafe { (*HIDDEN_SAVED.0.get()).write(*saved) };
    HIDDEN_FD.store(fd.as_raw_fd(), Ordering::Release);
    // SAFETY: an all-zero `sigaction` is a valid value of the C struct; these are written
    // by sigaction below before they are read.
    let mut old: [libc::sigaction; 4] = unsafe { std::mem::zeroed() };
    for (i, &sig) in HIDDEN_SIGNALS.iter().enumerate() {
        // SAFETY: as above; filled in below before use.
        let mut sa: libc::sigaction = unsafe { std::mem::zeroed() };
        sa.sa_sigaction = on_hidden_signal as extern "C" fn(c_int) as usize;
        // SAFETY: sigemptyset writes the mask inside `sa`, a live local.
        let mut r = unsafe { libc::sigemptyset(&raw mut sa.sa_mask) };
        if r == 0 {
            // SAFETY: sigaction reads `sa` and writes the old action into `old[i]`, both
            // live.
            r = unsafe { libc::sigaction(sig, &raw const sa, &raw mut old[i]) };
        }
        if r != 0 {
            let e = io::Error::last_os_error();
            hidden_disarm_n(&old, i);
            return Err(e);
        }
    }
    Ok(HiddenArmed { old })
}

/// After a hidden read (its settings put back): the signals' actions as they were.
pub(crate) fn hidden_disarm(armed: HiddenArmed) {
    hidden_disarm_n(&armed.old, HIDDEN_SIGNALS.len());
}

fn hidden_disarm_n(old: &[libc::sigaction; 4], n: usize) {
    for (sig, sa) in HIDDEN_SIGNALS.iter().zip(old).take(n) {
        // SAFETY: sigaction reads `sa`, an action it gave back, and writes nothing.
        unsafe { libc::sigaction(*sig, sa, std::ptr::null_mut()) };
    }
    HIDDEN_FD.store(-1, std::sync::atomic::Ordering::Release);
    HIDDEN_BUSY.store(false, std::sync::atomic::Ordering::Release);
}

/// Tests only: a new pseudo-terminal, its master and the path of its other end
/// (`posix_openpt`, `grantpt`, `unlockpt`, and its name).
#[cfg(test)]
pub(crate) fn open_pty() -> io::Result<(OwnedFd, std::path::PathBuf)> {
    // SAFETY: posix_openpt takes flags only and returns a new descriptor, or -1.
    let m = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY) };
    if m < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `m` is a descriptor just made by posix_openpt and owned by nothing else.
    let master = unsafe { OwnedFd::from_raw_fd(m) };
    // SAFETY: grantpt takes the master's descriptor, borrowed for the call.
    if unsafe { libc::grantpt(master.as_raw_fd()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: unlockpt takes the master's descriptor, borrowed for the call.
    if unsafe { libc::unlockpt(master.as_raw_fd()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut buf = [0 as libc::c_char; 128];
    // SAFETY: `master` is a descriptor borrowed for the call; `buf` is writable for its
    // whole length, which is passed, and ptsname_r writes a NUL-terminated name within it.
    let r = unsafe { libc::ptsname_r(master.as_raw_fd(), buf.as_mut_ptr(), buf.len()) };
    if r != 0 {
        return Err(io::Error::from_raw_os_error(r));
    }
    // SAFETY: ptsname_r succeeded, so `buf` holds a NUL-terminated string.
    let name = unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) };
    let path = std::path::PathBuf::from(name.to_string_lossy().into_owned());
    Ok((master, path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn poll_sees_a_datagram_arrive() {
        use std::os::fd::AsFd;
        let a = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let b = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        assert!(!poll_readable(&[b.as_fd()], 0).unwrap(), "nothing yet");
        a.send_to(&[1, 2, 3], b.local_addr().unwrap()).unwrap();
        assert!(poll_readable(&[a.as_fd(), b.as_fd()], 5_000).unwrap());
        let many = [b.as_fd(); POLL_MAX + 1];
        assert_eq!(
            poll_readable(&many, 0).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    /// A full descriptor is not writable until its reader takes something; then it is,
    /// and a readable descriptor in the same call is seen too. (A pipe: its "full" is the
    /// same on both systems; a socket pair or TCP connection on macOS turns writable
    /// again on its own as buffers move or grow.)
    #[test]
    fn poll_sees_a_full_socket_become_writable() {
        use std::io::{Read, Write};
        use std::os::fd::AsFd;
        let (r, w) = pipe().unwrap();
        let (mut r, mut w) = (std::fs::File::from(r), std::fs::File::from(w));
        assert!(poll_ready(&[], &[w.as_fd()], 0).unwrap(), "empty: writable");
        let chunk = [7u8; 4096];
        let mut sent = 0usize;
        loop {
            match w.write(&chunk) {
                Ok(n) => sent += n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => panic!("{e}"),
            }
            assert!(sent < 1 << 26, "the pipe never filled");
        }
        assert!(
            !poll_ready(&[], &[w.as_fd()], 50).unwrap(),
            "full: not writable"
        );
        assert!(
            poll_ready(&[r.as_fd()], &[w.as_fd()], 0).unwrap(),
            "readable"
        );
        let mut b = vec![0u8; 1 << 16];
        while r.read(&mut b).is_ok_and(|n| n > 0) {}
        assert!(
            poll_ready(&[], &[w.as_fd()], 5_000).unwrap(),
            "drained: writable"
        );
        let many = [w.as_fd(); POLL_MAX];
        assert_eq!(
            poll_ready(&many, &[r.as_fd()], 0).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
    }

    #[test]
    fn the_monotonic_clock_moves_with_a_sleep() {
        let a = monotonic().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(20));
        let b = monotonic().unwrap();
        assert!(b - a >= std::time::Duration::from_millis(20), "{a:?} {b:?}");
    }

    #[test]
    fn thread_cpu_time_moves_with_work_and_not_with_sleep() {
        let t0 = thread_cpu_time().unwrap();
        let spin = std::time::Instant::now();
        while thread_cpu_time().unwrap() < t0 + std::time::Duration::from_millis(20) {
            assert!(
                spin.elapsed() < std::time::Duration::from_secs(10),
                "no CPU time"
            );
        }
        let t1 = thread_cpu_time().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(50));
        let t2 = thread_cpu_time().unwrap();
        assert!(
            t2 - t1 < std::time::Duration::from_millis(20),
            "a sleep is not CPU time"
        );
    }

    #[test]
    fn loopback_has_its_prefix_lengths() {
        let p = prefix_lengths().unwrap();
        assert!(
            p.contains(&("127.0.0.1".parse().unwrap(), 8)),
            "127.0.0.1/8: {p:?}"
        );
    }

    #[test]
    fn getrandom_fills_every_byte() {
        // 4096 bytes in two buffers: equal, or all zero, only by a failure.
        let (mut a, mut b) = ([0u8; 4096], [0u8; 4096]);
        getrandom(&mut a).unwrap();
        getrandom(&mut b).unwrap();
        assert_ne!(a, b);
        assert!(a.chunks(64).all(|c| c.iter().any(|x| *x != 0)));
        getrandom(&mut []).unwrap();
    }

    #[test]
    fn addresses_have_the_kernel_layout() {
        assert_eq!(std::mem::offset_of!(libc::sockaddr_in, sin_port), 2);
        assert_eq!(std::mem::offset_of!(libc::sockaddr_in, sin_addr), 4);
        assert_eq!(std::mem::offset_of!(libc::sockaddr_in6, sin6_flowinfo), 4);
        assert_eq!(std::mem::offset_of!(libc::sockaddr_in6, sin6_addr), 8);
        assert_eq!(std::mem::offset_of!(libc::sockaddr_in6, sin6_scope_id), 24);
        assert_eq!(size_of::<libc::sockaddr_in6>(), 28);
        assert_eq!(size_of::<IfReq>(), 40);
        assert_eq!(size_of::<In6IfReq>(), 24);
        for a in [
            "198.18.0.1:4500".parse::<SocketAddr>().unwrap(),
            "[2001:2::1]:65535".parse().unwrap(),
            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 9, 7, 3)),
        ] {
            assert_eq!(AddrBuf::new(&a).get(), Some(a));
        }
        assert_eq!(AddrBuf::EMPTY.get(), None);
    }

    /// The two reads of a link, by ioctl, on the loopback device every network namespace
    /// has (a compute job's too): its MTU and its flags.
    #[test]
    fn link_reads_by_ioctl_see_the_loopback_device() {
        let s = socket(libc::AF_INET, libc::SOCK_DGRAM).unwrap();
        let mut r = IfReq::new("lo");
        ioctl_ifreq(&s, IfReqOp::GetMtu, &mut r).unwrap();
        let mtu = c_int::from_ne_bytes(r.data[..4].try_into().unwrap());
        assert!(mtu >= 1280, "lo's MTU is {mtu}");
        let mut r = IfReq::new("lo");
        ioctl_ifreq(&s, IfReqOp::GetFlags, &mut r).unwrap();
        let flags = i16::from_ne_bytes([r.data[0], r.data[1]]);
        assert_ne!(i32::from(flags) & libc::IFF_LOOPBACK, 0, "IFF_LOOPBACK");
        let mut r = IfReq::new("k5-no-such");
        let e = ioctl_ifreq(&s, IfReqOp::GetMtu, &mut r).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::ENODEV));
        // The name back from the index (SIOCGIFNAME), and no name for an index no
        // interface has.
        let mut r = IfReq::new("lo");
        ioctl_ifreq(&s, IfReqOp::GetIndex, &mut r).unwrap();
        let index = c_int::from_ne_bytes(r.data[..4].try_into().unwrap());
        let mut r = IfReq::new("");
        r.data[..4].copy_from_slice(&index.to_ne_bytes());
        ioctl_ifreq(&s, IfReqOp::GetName, &mut r).unwrap();
        assert_eq!(r.name(), "lo");
        let mut r = IfReq::new("");
        r.data[..4].copy_from_slice(&0x7fff_fff0i32.to_ne_bytes());
        let e = ioctl_ifreq(&s, IfReqOp::GetName, &mut r).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::ENODEV));
    }

    /// recv with MSG_TRUNC gives a datagram's real length when it is cut short, and
    /// would-block with MSG_DONTWAIT when there is none.
    #[test]
    fn recv_reports_the_real_length() {
        let (a, b) = std::os::unix::net::UnixDatagram::pair().unwrap();
        a.send(&[7u8; 100]).unwrap();
        let mut buf = [0u8; 40];
        let n = recv(&b, &mut buf, libc::MSG_TRUNC | libc::MSG_DONTWAIT).unwrap();
        assert_eq!(n, 100);
        assert_eq!(buf, [7u8; 40]);
        a.send(&[8u8; 10]).unwrap();
        assert_eq!(recv(&b, &mut buf, libc::MSG_TRUNC).unwrap(), 10);
        let e = recv(&b, &mut buf, libc::MSG_DONTWAIT).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::WouldBlock);
    }

    /// A netlink socket has port id 0 until it is bound, and a port of its own after;
    /// joining a group by socket option doesn't bind it (the cause of the first host
    /// run's missing events). Needs no privilege.
    #[test]
    fn a_netlink_socket_has_a_port_only_once_bound() {
        let a = socket(libc::AF_NETLINK, libc::SOCK_RAW).unwrap();
        setsockopt_int(&a, 270, 1, 5).unwrap(); // SOL_NETLINK, NETLINK_ADD_MEMBERSHIP
        assert_eq!(netlink_port(&a).unwrap(), (0, 1 << 4), "unbound: port 0");
        let b = socket(libc::AF_NETLINK, libc::SOCK_RAW).unwrap();
        bind_netlink(&b).unwrap();
        setsockopt_int(&b, 270, 1, 5).unwrap();
        let (port, groups) = netlink_port(&b).unwrap();
        assert_ne!(port, 0, "bound: a port of its own");
        assert_eq!(groups, 1 << 4);
        assert!(bind_netlink(&b).is_err(), "bound twice");
        let u = socket(libc::AF_INET, libc::SOCK_DGRAM).unwrap();
        assert!(netlink_port(&u).is_err(), "not a netlink socket");
    }

    /// getifaddrs lists loopback: its link entry, up and running, and 127.0.0.1.
    #[test]
    fn interfaces_list_loopback() {
        let all = interfaces().unwrap();
        let lo: Vec<&IfAddr> = all.iter().filter(|e| e.0 == "lo").collect();
        assert!(lo.iter().any(|e| e.2.is_none()), "{lo:?}");
        assert!(
            lo.iter()
                .any(|e| e.2 == Some(Ipv4Addr::LOCALHOST.into()) && e.1 & 0x41 == 0x41),
            "{lo:?}"
        );
    }

    #[test]
    fn a_segment_control_message_parses_like_a_gro_one() {
        // The writer's layout read back by the reader, with the type changed to UDP_GRO
        // and an int's worth of data: what the kernel sends on a GRO receive.
        let mut c = Ctrl::ZERO;
        assert_eq!(segment_cmsg(&mut c, 1200), 24);
        assert_eq!(gro_size(&c.b[..24]), None, "UDP_SEGMENT is not UDP_GRO");
        let mut g = Ctrl::ZERO;
        g.b[..WORD].copy_from_slice(&(CMSG_HDR + 4).to_ne_bytes());
        g.b[WORD..WORD + 4].copy_from_slice(&SOL_UDP.to_ne_bytes());
        g.b[WORD + 4..WORD + 8].copy_from_slice(&UDP_GRO.to_ne_bytes());
        g.b[CMSG_HDR..CMSG_HDR + 4].copy_from_slice(&1200i32.to_ne_bytes());
        assert_eq!(gro_size(&g.b[..cmsg_align(CMSG_HDR + 4)]), Some(1200));
        // After another message.
        let mut two = Ctrl::ZERO;
        two.b[..24].copy_from_slice(&c.b[..24]);
        two.b[24..24 + 24].copy_from_slice(&g.b[..24]);
        assert_eq!(gro_size(&two.b[..48]), Some(1200));
        // Garbage of every length never reads outside the buffer.
        for len in 0..CTRL_LEN {
            let mut junk = Ctrl {
                b: [0xff; CTRL_LEN],
            };
            assert_eq!(gro_size(&junk.b[..len]), None);
            assert_eq!(recv_tos(&junk.b[..len], false), None);
            assert_eq!(recv_tos(&junk.b[..len], true), None);
            junk.b[..WORD].copy_from_slice(&1usize.to_ne_bytes());
            assert_eq!(gro_size(&junk.b[..len]), None);
            assert_eq!(recv_tos(&junk.b[..len], true), None);
        }
    }

    /// The TOS messages: a segment message then a traffic-class one (what a GSO send with
    /// a value writes) reads back; IPv4's receive message is one byte of `IP_TOS`, read
    /// as the kernel writes it; and a GRO message before it is skipped.
    #[test]
    fn tos_control_messages_write_and_read_back() {
        let mut c = Ctrl::ZERO;
        let at = segment_cmsg(&mut c, 1200);
        let end = tos_cmsg(&mut c, at, true, 0xb9);
        assert_eq!(end, 48, "two messages of CMSG_SPACE 24");
        assert_eq!(recv_tos(&c.b[..end], true), Some(0xb9));
        assert_eq!(recv_tos(&c.b[..end], false), None);
        // IPv4 on receive: IP_TOS with one byte, after a GRO message.
        let mut r = Ctrl::ZERO;
        let at = put_cmsg(&mut r, 0, SOL_UDP, UDP_GRO, &1200i32.to_ne_bytes());
        let end = put_cmsg(&mut r, at, libc::IPPROTO_IP, libc::IP_TOS, &[0x03]);
        assert_eq!(end, 48);
        assert_eq!(recv_tos(&r.b[..end], false), Some(3));
        assert_eq!(gro_size(&r.b[..end]), Some(1200));
        // What a send writes for IPv4 (an int) reads back too.
        let mut s = Ctrl::ZERO;
        let end = tos_cmsg(&mut s, 0, false, 2);
        assert_eq!(recv_tos(&s.b[..end], false), Some(2));
    }
}

// ---- the process: who it runs as, who is on a socket, signals, capabilities ------------

/// The effective user id of this process (`geteuid`).
pub(crate) fn geteuid() -> u32 {
    // SAFETY: geteuid takes no arguments, reads no memory and cannot fail.
    unsafe { libc::geteuid() }
}

/// The user id of the process at the other end of a connected Unix socket, as the kernel
/// recorded it when the connection was made (`SO_PEERCRED`).
pub(crate) fn peer_uid(fd: &impl AsRawFd) -> io::Result<u32> {
    let mut cred = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut len = size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: the kernel writes at most `len` bytes into `cred`, a live local `ucred`
    // whose size `len` holds, and writes the length it used back into `len`, a live local.
    cvt(unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&raw mut cred).cast::<c_void>(),
            &raw mut len,
        )
    })?;
    if len as usize != size_of::<libc::ucred>() {
        return Err(io::Error::other("SO_PEERCRED returned a short ucred"));
    }
    Ok(cred.uid)
}

/// A pipe, both ends non-blocking and close-on-exec (`pipe2`): (read end, write end).
pub(crate) fn pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds: [c_int; 2] = [-1, -1];
    // SAFETY: pipe2 writes two descriptors into `fds`, a live local array of two.
    cvt(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_NONBLOCK | libc::O_CLOEXEC) })?;
    // SAFETY: the kernel just returned both descriptors from pipe2(2); each is open and
    // nothing else owns or will close it.
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

/// Where the signal handler writes: the write end of the signal pipe, or -1.
static SIGNAL_FD: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

extern "C" fn on_signal(sig: c_int) {
    let fd = SIGNAL_FD.load(std::sync::atomic::Ordering::Relaxed);
    if fd < 0 {
        return;
    }
    // SAFETY: __errno_location returns this thread's errno, always valid to read and
    // write; it is saved and put back so that the interrupted code sees its own.
    let saved = unsafe { *libc::__errno_location() };
    let b = sig as u8;
    // SAFETY: write(2) is async-signal-safe; it reads one byte from `b`, a live local.
    // The pipe is non-blocking, so a full pipe loses the byte rather than block (a
    // signal is already waiting to be read then).
    unsafe { libc::write(fd, (&raw const b).cast::<c_void>(), 1) };
    // SAFETY: as above.
    unsafe { *libc::__errno_location() = saved };
}

/// Sends each of `signals` to a handler that writes its number, as one byte, to `fd` (a
/// non-blocking pipe's write end, kept open by the caller for the life of the process).
pub(crate) fn install_signal_pipe(fd: c_int, signals: &[c_int]) -> io::Result<()> {
    SIGNAL_FD.store(fd, std::sync::atomic::Ordering::Relaxed);
    for &sig in signals {
        // SAFETY: an all-zero `sigaction` is a valid value of the C struct (no handler,
        // an empty mask, no flags), filled in below before use.
        let mut sa: libc::sigaction = unsafe { std::mem::zeroed() };
        sa.sa_sigaction = on_signal as extern "C" fn(c_int) as usize;
        sa.sa_flags = libc::SA_RESTART;
        // SAFETY: sigemptyset writes the mask inside `sa`, a live local.
        cvt(unsafe { libc::sigemptyset(&raw mut sa.sa_mask) })?;
        // SAFETY: sigaction reads `sa`, a live local, and writes no old action (null).
        cvt(unsafe { libc::sigaction(sig, &raw const sa, std::ptr::null_mut()) })?;
    }
    Ok(())
}

// linux/capability.h
const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;

#[repr(C)]
struct CapHeader {
    version: u32,
    pid: c_int,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

/// The calling thread's (effective, permitted, inheritable) capability sets (`capget`).
pub(crate) fn capget() -> io::Result<(u64, u64, u64)> {
    let mut h = CapHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let mut d = [CapData::default(); 2];
    // SAFETY: capget reads the header `h` and writes two `CapData` (version 3) into `d`,
    // live locals of those sizes.
    cvt(unsafe { libc::syscall(libc::SYS_capget, &raw mut h, d.as_mut_ptr()) } as c_int)?;
    let join = |f: fn(&CapData) -> u32| u64::from(f(&d[0])) | (u64::from(f(&d[1])) << 32);
    Ok((
        join(|c| c.effective),
        join(|c| c.permitted),
        join(|c| c.inheritable),
    ))
}

/// Sets the calling thread's capability sets (`capset`). The kernel lets a thread only
/// narrow what it has.
pub(crate) fn capset(effective: u64, permitted: u64, inheritable: u64) -> io::Result<()> {
    let mut h = CapHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let split = |v: u64| [v as u32, (v >> 32) as u32];
    let (e, p, i) = (split(effective), split(permitted), split(inheritable));
    let d = [
        CapData {
            effective: e[0],
            permitted: p[0],
            inheritable: i[0],
        },
        CapData {
            effective: e[1],
            permitted: p[1],
            inheritable: i[1],
        },
    ];
    // SAFETY: capset reads the header `h` and two `CapData` (version 3) from `d`, live
    // locals of those sizes.
    cvt(unsafe { libc::syscall(libc::SYS_capset, &raw mut h, d.as_ptr()) } as c_int)?;
    Ok(())
}

/// `prctl` with integer arguments only (`PR_SET_NO_NEW_PRIVS`, `PR_CAPBSET_DROP`,
/// `PR_CAP_AMBIENT`).
pub(crate) fn prctl(option: c_int, a2: c_ulong, a3: c_ulong) -> io::Result<c_int> {
    // SAFETY: the options this is called with take integer arguments and read or write
    // no memory.
    cvt(unsafe { libc::prctl(option, a2, a3, 0 as c_ulong, 0 as c_ulong) })
}
