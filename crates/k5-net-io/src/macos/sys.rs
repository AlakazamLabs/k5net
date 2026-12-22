//! The macOS system calls that have no safe wrapper in `std`, each behind a safe function
//! that builds every pointer it passes from borrows that outlive the call. This file
//! holds every `unsafe` block of the crate's macOS code.
//!
//! The structures and request numbers are written out here, each with the XNU header it
//! comes from, and their sizes and offsets are checked by the tests below against what
//! the C compiler gave on a macOS 26.4 arm64 node (the probe of this job, recorded in
//! `crates/k5-net-io/HOST-TESTS-MACOS.md`). Each block's test is named in the crate's
//! inventory (`lib.rs`).

use std::ffi::{CStr, CString};
use std::io::{self, IoSlice};
use std::mem::size_of;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};

use std::time::Duration;

use libc::{c_int, c_uint, c_ulong, c_void};

use crate::bsd::{SOCKADDR_IN6_LEN, SockAddr};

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

// ---- randomness -------------------------------------------------------------------------

/// Fills `buf` from the kernel's random number generator, `getentropy(2)`, 256 bytes at
/// a time (its limit).
pub(crate) fn getentropy(buf: &mut [u8]) -> io::Result<()> {
    for chunk in buf.chunks_mut(256) {
        // SAFETY: the kernel writes exactly `chunk.len()` (at most 256) bytes through the
        // pointer, which points at `chunk`, exclusively borrowed for the call.
        cvt(unsafe { libc::getentropy(chunk.as_mut_ptr().cast(), chunk.len()) })?;
    }
    Ok(())
}

// ---- descriptors --------------------------------------------------------------------------

/// A close-on-exec socket. macOS has no `SOCK_CLOEXEC`, so the flag is set right after;
/// nothing in this process forks between the two.
pub(crate) fn socket(domain: c_int, ty: c_int, proto: c_int) -> io::Result<OwnedFd> {
    // SAFETY: socket takes no pointers.
    let fd = cvt(unsafe { libc::socket(domain, ty, proto) })?;
    // SAFETY: the kernel just returned `fd` from socket(2), so it is an open descriptor
    // that nothing else owns or will close.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: F_SETFD takes an integer argument and reads no memory.
    cvt(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) })?;
    Ok(fd)
}

/// Makes `fd` non-blocking (`O_NONBLOCK`).
pub(crate) fn set_nonblocking(fd: &impl AsRawFd) -> io::Result<()> {
    // SAFETY: F_GETFL takes no argument and reads no memory.
    let fl = cvt(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) })?;
    // SAFETY: F_SETFL takes an integer argument and reads no memory.
    cvt(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, fl | libc::O_NONBLOCK) })?;
    Ok(())
}

/// True if `fd` is close-on-exec.
#[cfg(test)]
pub(crate) fn is_cloexec(fd: &impl AsRawFd) -> io::Result<bool> {
    // SAFETY: F_GETFD takes no argument and reads no memory.
    let fl = cvt(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) })?;
    Ok(fl & libc::FD_CLOEXEC != 0)
}

/// True if this process runs as root (its effective user id is 0).
pub(crate) fn is_root() -> bool {
    // SAFETY: geteuid takes no arguments, reads no memory and cannot fail.
    unsafe { libc::geteuid() == 0 }
}

/// `fd`'s file status flags (`F_GETFL`).
pub(crate) fn status_flags(fd: &impl AsRawFd) -> io::Result<c_int> {
    // SAFETY: F_GETFL takes no argument and reads no memory.
    cvt(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) })
}

/// The bytes waiting to be read on socket `fd` (`FIONREAD`).
pub(crate) fn bytes_waiting(fd: &impl AsRawFd) -> io::Result<c_int> {
    let mut n: c_int = 0;
    // SAFETY: FIONREAD writes one int into `n`, a live local borrowed only for the call.
    cvt(unsafe { libc::ioctl(fd.as_raw_fd(), libc::FIONREAD, &raw mut n) })?;
    Ok(n)
}

/// True if `fd` is non-blocking.
#[cfg(test)]
pub(crate) fn is_nonblocking(fd: &impl AsRawFd) -> io::Result<bool> {
    // SAFETY: F_GETFL takes no argument and reads no memory.
    let fl = cvt(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) })?;
    Ok(fl & libc::O_NONBLOCK != 0)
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

// ---- socket options and addresses ---------------------------------------------------------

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
    let buf = SockAddr::new(a);
    // SAFETY: the address points at `buf.b`, which outlives the call, and its length
    // `buf.len` is no more than the 28 bytes of `buf.b`; bind only reads it.
    cvt(unsafe { libc::bind(fd.as_raw_fd(), buf.b.as_ptr().cast(), buf.len) })?;
    Ok(())
}

/// A blocking connect(2) to `a`.
pub(crate) fn connect(fd: &impl AsRawFd, a: &SocketAddr) -> io::Result<()> {
    let buf = SockAddr::new(a);
    loop {
        // SAFETY: the address points at `buf.b`, which outlives the call, and its length
        // `buf.len` is no more than the 28 bytes of `buf.b`; connect only reads it.
        match cvt(unsafe { libc::connect(fd.as_raw_fd(), buf.b.as_ptr().cast(), buf.len) }) {
            Ok(_) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

pub(crate) fn local_addr(fd: &impl AsRawFd) -> io::Result<SocketAddr> {
    let mut buf = SockAddr::EMPTY;
    let mut len = buf.b.len() as libc::socklen_t;
    // SAFETY: the kernel writes at most `len` bytes (the size of `buf.b`) into `buf.b` and
    // the address's length into `len`; both are live locals borrowed only for the call.
    cvt(unsafe { libc::getsockname(fd.as_raw_fd(), buf.b.as_mut_ptr().cast(), &raw mut len) })?;
    buf.get(len as usize)
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidData))
}

/// The index of interface `name` (`if_nametoindex(3)`), or `NotFound`.
pub(crate) fn if_index(name: &str) -> io::Result<u32> {
    let c = CString::new(name).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // SAFETY: the pointer is to `c`, a NUL-terminated string that outlives the call;
    // if_nametoindex only reads it.
    match unsafe { libc::if_nametoindex(c.as_ptr()) } {
        0 => Err(io::ErrorKind::NotFound.into()),
        i => Ok(i),
    }
}

/// The name of interface `index` (`if_indextoname(3)`), or `NotFound`.
pub(crate) fn if_name(index: u32) -> io::Result<String> {
    let mut buf = [0u8; IFNAMSIZ];
    // SAFETY: if_indextoname writes at most IFNAMSIZ bytes, a NUL-terminated name,
    // into the buffer the pointer points at, which is `buf` (IFNAMSIZ bytes, exclusively
    // borrowed for the call); it returns null and writes nothing useful on failure.
    let p = unsafe { libc::if_indextoname(index, buf.as_mut_ptr().cast()) };
    if p.is_null() {
        return Err(io::ErrorKind::NotFound.into());
    }
    let end = buf.iter().position(|b| *b == 0).unwrap_or(IFNAMSIZ);
    std::str::from_utf8(&buf[..end])
        .map(str::to_owned)
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))
}

/// The bytes of the sysctl named by `mib` (a read; nothing is set): its size first,
/// then the data, again if it grew in between (`ENOMEM`), at most four times.
pub(crate) fn sysctl_read(mib: &[c_int]) -> io::Result<Vec<u8>> {
    let n = libc::c_uint::try_from(mib.len())
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    for _ in 0..4 {
        let mut len: libc::size_t = 0;
        // SAFETY: the name points at `mib`, `n` integers that outlive the call (sysctl
        // only reads them despite the non-const pointer); with a null old pointer the
        // kernel writes only the size, into `len`, a live local; nothing new is set.
        cvt(unsafe {
            libc::sysctl(
                mib.as_ptr().cast_mut(),
                n,
                std::ptr::null_mut(),
                &raw mut len,
                std::ptr::null_mut(),
                0,
            )
        })?;
        // Room for what appears between the two calls.
        let mut buf = vec![0u8; len + len / 8 + 512];
        let mut got: libc::size_t = buf.len();
        // SAFETY: as above, and the kernel writes at most `got` bytes (the size of `buf`)
        // into `buf`, exclusively borrowed for the call, and the length into `got`.
        let r = unsafe {
            libc::sysctl(
                mib.as_ptr().cast_mut(),
                n,
                buf.as_mut_ptr().cast(),
                &raw mut got,
                std::ptr::null_mut(),
                0,
            )
        };
        match cvt(r) {
            Ok(_) => {
                buf.truncate(got.min(buf.len()));
                return Ok(buf);
            }
            Err(e) if e.raw_os_error() == Some(libc::ENOMEM) => {}
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::from_raw_os_error(libc::ENOMEM))
}

/// Every interface, with each of its IPv4 and IPv6 addresses (`getifaddrs(3)`); an
/// interface with no IP address appears once, with `None`.
pub(crate) fn interfaces() -> io::Result<Vec<(String, Option<IpAddr>)>> {
    let mut out: Vec<(String, Option<IpAddr>)> = Vec::new();
    for (name, _, addr) in interface_entries()? {
        if addr.is_some() || !out.iter().any(|(n, _)| *n == name) {
            out.push((name, addr));
        }
    }
    Ok(out)
}

/// Every entry of `getifaddrs(3)`: an interface's name, its `IFF_*` flags, and its IPv4
/// or IPv6 address (`None` for an entry of another family, such as its `AF_LINK` one).
/// An IPv6 address is as the list gives it, with any scope the kernel embeds in it.
pub(crate) fn interface_entries() -> io::Result<Vec<(String, u32, Option<IpAddr>)>> {
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs writes one pointer into `head`, a live local, and allocates the
    // list it points at, which is freed below.
    cvt(unsafe { libc::getifaddrs(&raw mut head) })?;
    let mut out = Vec::new();
    let mut p = head;
    while !p.is_null() {
        // SAFETY: `p` is `head` or an `ifa_next` of the list getifaddrs made, which stays
        // valid until freeifaddrs below. Each entry's `ifa_name` is a NUL-terminated
        // string, and its `ifa_addr`, when not null, a socket address of `sa_len` bytes
        // (of which at most 28 are read).
        let (entry, next) = unsafe {
            let e = &*p;
            let name = CStr::from_ptr(e.ifa_name).to_string_lossy().into_owned();
            let addr = if e.ifa_addr.is_null() {
                None
            } else {
                let len = usize::from((*e.ifa_addr).sa_len).min(SOCKADDR_IN6_LEN);
                let bytes = std::slice::from_raw_parts(e.ifa_addr.cast::<u8>(), len);
                crate::bsd::decode(bytes, len).map(|a| a.ip())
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
/// `ifa_addr` and `ifa_netmask` (Darwin's mask may be cut short, and its family unset:
/// it is read as the address's family, `pfroute::mask_len`).
pub(crate) fn prefix_lengths() -> io::Result<Vec<(IpAddr, u8)>> {
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs writes one pointer into `head`, a live local, and allocates the
    // list it points at, which is freed below.
    cvt(unsafe { libc::getifaddrs(&raw mut head) })?;
    let mut out = Vec::new();
    let mut p = head;
    while !p.is_null() {
        // SAFETY: `p` is `head` or an `ifa_next` of the list getifaddrs made, which stays
        // valid until freeifaddrs below. Its `ifa_addr` and `ifa_netmask`, when not null,
        // are socket addresses of `sa_len` bytes (of which at most 28 are read).
        let (entry, next) = unsafe {
            let e = &*p;
            let entry = if e.ifa_addr.is_null() || e.ifa_netmask.is_null() {
                None
            } else {
                let len = usize::from((*e.ifa_addr).sa_len).min(SOCKADDR_IN6_LEN);
                let addr = std::slice::from_raw_parts(e.ifa_addr.cast::<u8>(), len);
                let mlen = usize::from((*e.ifa_netmask).sa_len).min(SOCKADDR_IN6_LEN);
                let mask = std::slice::from_raw_parts(e.ifa_netmask.cast::<u8>(), mlen);
                crate::bsd::decode(addr, len).and_then(|a| {
                    crate::pfroute::mask_len(mask, a.is_ipv6())
                        .ok()
                        .map(|m| (a.ip(), m))
                })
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

/// `mach_timebase_info`'s answer: ticks times `numer / denom` are nanoseconds.
#[repr(C)]
struct Timebase {
    numer: u32,
    denom: u32,
}

unsafe extern "C" {
    fn mach_continuous_time() -> u64;
    fn mach_timebase_info(info: *mut Timebase) -> c_int;
}

/// The timebase, asked once.
static TIMEBASE: std::sync::OnceLock<(u64, u64)> = std::sync::OnceLock::new();

/// `mach_continuous_time` now, in nanoseconds (`mach_timebase_info`): monotonic, and
/// counting the time the machine is asleep, as Apple documents it (K5P §5's continuous
/// clock).
pub(crate) fn continuous() -> io::Result<Duration> {
    let &(numer, denom) = TIMEBASE.get_or_init(|| {
        let mut tb = Timebase { numer: 0, denom: 0 };
        // SAFETY: mach_timebase_info writes one `mach_timebase_info` into `tb`, a live
        // local of that layout (`#[repr(C)]`, two `u32`).
        let r = unsafe { mach_timebase_info(&raw mut tb) };
        if r != 0 || tb.numer == 0 || tb.denom == 0 {
            (0, 0)
        } else {
            (u64::from(tb.numer), u64::from(tb.denom))
        }
    });
    if denom == 0 {
        return Err(io::Error::other("mach_timebase_info failed"));
    }
    // SAFETY: mach_continuous_time takes nothing and returns a count.
    let ticks = unsafe { mach_continuous_time() };
    let ns = u128::from(ticks) * u128::from(numer) / u128::from(denom);
    Ok(Duration::from_nanos(ns as u64))
}

/// The CPU time the calling thread has used (`CLOCK_THREAD_CPUTIME_ID`).
pub(crate) fn thread_cpu_time() -> io::Result<Duration> {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: clock_gettime writes one `timespec` into `t`, a live local.
    cvt(unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &raw mut t) })?;
    Ok(Duration::new(t.tv_sec as u64, t.tv_nsec as u32))
}

/// The process's resident memory in bytes (`proc_pidinfo`, `PROC_PIDTASKINFO`), and the
/// CPU time all its threads have used (`getrusage(RUSAGE_SELF)`: user and system).
pub(crate) fn task_usage() -> io::Result<(u64, Duration)> {
    // SAFETY: proc_taskinfo is plain data (counters and sizes), for which all zeros is a
    // valid value.
    let mut info: libc::proc_taskinfo = unsafe { std::mem::zeroed() };
    let size = size_of::<libc::proc_taskinfo>() as c_int;
    // SAFETY: proc_pidinfo writes at most `size` bytes into `info`, a live local of that
    // size; getpid takes no arguments and cannot fail.
    let n = unsafe {
        libc::proc_pidinfo(
            libc::getpid(),
            libc::PROC_PIDTASKINFO,
            0,
            (&raw mut info).cast::<c_void>(),
            size,
        )
    };
    if n != size {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: rusage is plain data (two timevals and counters), for which all zeros is a
    // valid value.
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    // SAFETY: getrusage writes one `rusage` into `ru`, a live local.
    cvt(unsafe { libc::getrusage(libc::RUSAGE_SELF, &raw mut ru) })?;
    let tv = |t: libc::timeval| Duration::new(t.tv_sec as u64, t.tv_usec as u32 * 1000);
    Ok((info.pti_resident_size, tv(ru.ru_utime) + tv(ru.ru_stime)))
}

/// The process's physical footprint in bytes (`proc_pid_rusage`, `RUSAGE_INFO_V2`,
/// `ri_phys_footprint`): its dirty memory, compressed or not, which is what the system
/// charges the process for; memory a zone keeps clean for reuse is not in it.
pub(crate) fn phys_footprint() -> io::Result<u64> {
    // SAFETY: rusage_info_v2 is plain data (counters and sizes), for which all zeros is
    // a valid value.
    let mut info: libc::rusage_info_v2 = unsafe { std::mem::zeroed() };
    // SAFETY: with RUSAGE_INFO_V2, proc_pid_rusage writes one `rusage_info_v2` into the
    // buffer, here `info`, a live local of that type; getpid takes no arguments and
    // cannot fail.
    cvt(unsafe {
        libc::proc_pid_rusage(
            libc::getpid(),
            libc::RUSAGE_INFO_V2,
            (&raw mut info).cast::<libc::rusage_info_t>(),
        )
    })?;
    Ok(info.ri_phys_footprint)
}

// ---- one datagram: sendmsg and recvmsg --------------------------------------------------

fn empty_msghdr() -> libc::msghdr {
    // SAFETY: msghdr is plain data (pointers, lengths and flags), for which all zeros is
    // a valid value: no name, no data, no control message.
    unsafe { std::mem::zeroed() }
}

/// The control buffer of one message: room for a few messages of an `int`.
pub(crate) const CTRL_LEN: usize = 64;

/// A control-message buffer, aligned as `cmsghdr` needs (4 bytes on Darwin).
#[derive(Clone, Copy)]
#[repr(C, align(4))]
pub(crate) struct Ctrl {
    pub b: [u8; CTRL_LEN],
}

impl Ctrl {
    pub(crate) const ZERO: Ctrl = Ctrl { b: [0; CTRL_LEN] };
}

/// True if `a` is an IPv6 address.
fn is_v6(a: &SockAddr) -> bool {
    a.len as usize == SOCKADDR_IN6_LEN
}

/// One sendmsg of the datagram made of `bufs` (in order) to `to`, with an `IP_TOS` or
/// `IPV6_TCLASS` control message when `tos` is not 0.
pub(crate) fn sendmsg_to(
    fd: &impl AsRawFd,
    to: &SockAddr,
    bufs: &[IoSlice<'_>],
    tos: u8,
) -> io::Result<usize> {
    let mut ctrl = Ctrl::ZERO;
    let mut msg = empty_msghdr();
    msg.msg_name = to.b.as_ptr().cast_mut().cast();
    msg.msg_namelen = to.len;
    msg.msg_iov = bufs.as_ptr().cast_mut().cast::<libc::iovec>();
    msg.msg_iovlen = bufs.len() as c_int;
    if tos != 0 {
        let space = crate::bsd::put_tos(&mut ctrl.b, is_v6(to), tos);
        msg.msg_control = ctrl.b.as_mut_ptr().cast();
        msg.msg_controllen = space as libc::socklen_t;
    }
    // SAFETY: every pointer in `msg` points into `to`, `bufs` or `ctrl`, which outlive the
    // call, with a length that matches what it points at. `IoSlice` is guaranteed to be
    // ABI-compatible with `iovec` on Unix. sendmsg only reads through them.
    cvt_size(unsafe { libc::sendmsg(fd.as_raw_fd(), &raw const msg, 0) })
}

/// What a receive said about one message.
#[derive(Clone, Copy)]
pub(crate) struct Recv {
    /// The bytes copied (`msg_datalen` or recvmsg's return).
    pub len: usize,
    /// `msg_flags`.
    pub flags: c_int,
    /// The source address; its `len` is the `msg_namelen` the kernel wrote back.
    pub addr: SockAddr,
    /// The control messages; `ctrl_len` of them are the kernel's.
    pub ctrl: Ctrl,
    /// The `msg_controllen` the kernel wrote back.
    pub ctrl_len: usize,
}

impl Recv {
    pub(crate) const EMPTY: Recv = Recv {
        len: 0,
        flags: 0,
        addr: SockAddr::EMPTY,
        ctrl: Ctrl::ZERO,
        ctrl_len: 0,
    };

    /// The control messages the kernel wrote.
    pub(crate) fn control(&self) -> &[u8] {
        &self.ctrl.b[..self.ctrl_len.min(CTRL_LEN)]
    }
}

/// One recvmsg into `buf`, then the one byte of `spare` (so a datagram longer than `buf`
/// shows: [`crate::bsd::received_len`]).
pub(crate) fn recvmsg_one(
    fd: &impl AsRawFd,
    buf: &mut [u8],
    spare: &mut [u8; 1],
    out: &mut Recv,
) -> io::Result<()> {
    let mut iov = [
        libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        },
        libc::iovec {
            iov_base: spare.as_mut_ptr().cast(),
            iov_len: 1,
        },
    ];
    let mut msg = empty_msghdr();
    msg.msg_name = out.addr.b.as_mut_ptr().cast();
    msg.msg_namelen = SOCKADDR_IN6_LEN as libc::socklen_t;
    msg.msg_iov = iov.as_mut_ptr();
    msg.msg_iovlen = 2;
    msg.msg_control = out.ctrl.b.as_mut_ptr().cast();
    msg.msg_controllen = CTRL_LEN as libc::socklen_t;
    // SAFETY: `msg` points at the two `iov`s (which point at `buf` and `spare`, with their
    // lengths), at the 28-byte address buffer of `out` and at its `CTRL_LEN`-byte control
    // buffer, all exclusively borrowed for the call. recvmsg writes only inside them.
    let n = cvt_size(unsafe { libc::recvmsg(fd.as_raw_fd(), &raw mut msg, 0) })?;
    out.len = n;
    out.flags = msg.msg_flags;
    out.addr.len = msg.msg_namelen;
    out.ctrl_len = msg.msg_controllen as usize;
    Ok(())
}

// ---- many datagrams: sendmsg_x and recvmsg_x ----------------------------------------------

/// `struct msghdr_x`: a `msghdr` with one more field, the datagram's length. Private to
/// XNU, so not in the SDK or the `libc` crate: from apple-oss-distributions/xnu,
/// `bsd/sys/socket_private.h` (before xnu-8792, `bsd/sys/socket.h` under `#ifdef
/// PRIVATE`), with the two calls implemented in `bsd/kern/uipc_syscalls.c`
/// (`sendmsg_x`, `recvmsg_x`) and listed in `bsd/kern/syscalls.master`. The layout is
/// checked by `msghdr_x_has_the_layout_the_compiler_gave`.
///
/// ```c
/// struct msghdr_x {
///     void         *msg_name;       /* optional address */
///     socklen_t     msg_namelen;    /* size of address */
///     struct iovec *msg_iov;        /* scatter/gather array */
///     int           msg_iovlen;     /* # elements in msg_iov */
///     void         *msg_control;    /* ancillary data, see below */
///     socklen_t     msg_controllen; /* ancillary data buffer len */
///     int           msg_flags;      /* flags on received message */
///     size_t        msg_datalen;    /* byte length of buffer in msg_iov */
/// };
/// ssize_t recvmsg_x(int s, const struct msghdr_x *msgp, u_int cnt, int flags);
/// ssize_t sendmsg_x(int s, const struct msghdr_x *msgp, u_int cnt, int flags);
/// ```
///
/// Both calls return how many messages they moved, or -1 with `errno`. On receive the
/// kernel writes each message's `msg_datalen`, `msg_namelen` and `msg_flags`; it clips
/// `cnt` to `kern.ipc.maxsendmsgx` and `kern.ipc.maxrecvmsgx` (256 each on the probed
/// node).
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct MsghdrX {
    pub msg_name: *mut c_void,
    pub msg_namelen: libc::socklen_t,
    pub msg_iov: *mut libc::iovec,
    pub msg_iovlen: c_int,
    pub msg_control: *mut c_void,
    pub msg_controllen: libc::socklen_t,
    pub msg_flags: c_int,
    pub msg_datalen: usize,
}

impl MsghdrX {
    const EMPTY: MsghdrX = MsghdrX {
        msg_name: std::ptr::null_mut(),
        msg_namelen: 0,
        msg_iov: std::ptr::null_mut(),
        msg_iovlen: 0,
        msg_control: std::ptr::null_mut(),
        msg_controllen: 0,
        msg_flags: 0,
        msg_datalen: 0,
    };
}

// `recvmsg_x` is declared with a `const` pointer in XNU's header but writes through it;
// `*mut` here says so, and is the same in the C ABI.
unsafe extern "C" {
    fn sendmsg_x(s: c_int, msgp: *const MsghdrX, cnt: c_uint, flags: c_int) -> isize;
    fn recvmsg_x(s: c_int, msgp: *mut MsghdrX, cnt: c_uint, flags: c_int) -> isize;
}

/// The most messages one `sendmsg_x` or `recvmsg_x` carries here.
pub const X_MAX: usize = 64;

/// One `sendmsg_x`: datagram `bufs[i]` to `addrs[i]`, with an `IP_TOS` or `IPV6_TCLASS`
/// control message when `tos[i]` is not 0, for as many as all three have (at most
/// [`X_MAX`]). Returns how many were sent. (Whether the kernel honours the control
/// messages is the socket's probe's to find out: `macos::udp`.)
pub(crate) fn send_x(
    fd: &impl AsRawFd,
    addrs: &[SockAddr],
    bufs: &[IoSlice<'_>],
    tos: &[u8],
) -> io::Result<usize> {
    let mut msgs = [MsghdrX::EMPTY; X_MAX];
    let mut ctrls = [[0u32; crate::bsd::CMSG_INT_SPACE / 4]; X_MAX];
    let mut n = 0;
    for ((((m, a), b), t), c) in msgs
        .iter_mut()
        .zip(addrs)
        .zip(bufs)
        .zip(tos)
        .zip(ctrls.iter_mut())
    {
        m.msg_name = a.b.as_ptr().cast_mut().cast();
        m.msg_namelen = a.len;
        m.msg_iov = std::ptr::from_ref(b).cast_mut().cast::<libc::iovec>();
        m.msg_iovlen = 1;
        m.msg_datalen = b.len();
        if *t != 0 {
            let mut bytes = [0u8; crate::bsd::CMSG_INT_SPACE];
            let space = crate::bsd::put_tos(&mut bytes, is_v6(a), *t);
            for (w, q) in c.iter_mut().zip(bytes.as_chunks::<4>().0) {
                *w = u32::from_ne_bytes(*q);
            }
            m.msg_control = c.as_mut_ptr().cast();
            m.msg_controllen = space as libc::socklen_t;
        }
        n += 1;
    }
    // SAFETY: the first `n` messages point at `addrs[i]` (at most 28 bytes, as its length
    // says), at the one `IoSlice` `bufs[i]` (ABI-compatible with `iovec`) and, when they
    // have one, at their own 16-byte, 4-byte-aligned control buffer `ctrls[i]`, all
    // borrowed for the call; `n` is at most the length of `msgs`. sendmsg_x only reads
    // through them.
    cvt_size(unsafe { sendmsg_x(fd.as_raw_fd(), msgs.as_ptr(), n as c_uint, 0) })
}

/// One non-blocking `recvmsg_x` into `slab`, cut into messages of `msg` bytes: message
/// `i` goes to `slab[i * msg..(i + 1) * msg]`, then to `spare[i]`, and is described in
/// `out[i]`. Receives at most as many as `out` and `spare` have room for, the slab holds,
/// and [`X_MAX`]. Returns how many.
pub(crate) fn recv_x(
    fd: &impl AsRawFd,
    slab: &mut [u8],
    msg: usize,
    spare: &mut [u8],
    out: &mut [Recv],
) -> io::Result<usize> {
    let n = out
        .len()
        .min(spare.len())
        .min(X_MAX)
        .min(slab.len() / msg.max(1));
    let mut iovs = [libc::iovec {
        iov_base: std::ptr::null_mut(),
        iov_len: 0,
    }; 2 * X_MAX];
    let mut msgs = [MsghdrX::EMPTY; X_MAX];
    // Every pointer into the slab, the spare bytes and the iovecs is derived from one
    // base pointer each, so none invalidates another.
    let base = slab.as_mut_ptr();
    let sp = spare.as_mut_ptr();
    for (i, pair) in iovs.as_chunks_mut::<2>().0.iter_mut().enumerate().take(n) {
        pair[0].iov_base = base.wrapping_add(i * msg).cast();
        pair[0].iov_len = msg;
        pair[1].iov_base = sp.wrapping_add(i).cast();
        pair[1].iov_len = 1;
    }
    let iov_base = iovs.as_mut_ptr();
    for (i, (m, o)) in msgs.iter_mut().zip(out.iter_mut()).enumerate().take(n) {
        m.msg_iov = iov_base.wrapping_add(2 * i);
        m.msg_iovlen = 2;
        m.msg_name = o.addr.b.as_mut_ptr().cast();
        m.msg_namelen = SOCKADDR_IN6_LEN as libc::socklen_t;
        m.msg_control = o.ctrl.b.as_mut_ptr().cast();
        m.msg_controllen = CTRL_LEN as libc::socklen_t;
    }
    // SAFETY: each of the first `n` messages points at its own two `iovs`, which point at
    // its own `msg`-byte chunk of `slab` (n * msg <= slab.len()) and its own byte of
    // `spare` (n <= spare.len()), and at the 28-byte address buffer and the
    // `CTRL_LEN`-byte control buffer of `out[i]`, all exclusively borrowed for the call;
    // `n` is at most the length of `msgs`. recvmsg_x writes only inside them.
    let r = cvt_size(unsafe { recvmsg_x(fd.as_raw_fd(), msgs.as_mut_ptr(), n as c_uint, 0) })?;
    for (o, m) in out.iter_mut().zip(&msgs).take(r.min(n)) {
        o.len = m.msg_datalen;
        o.flags = m.msg_flags;
        o.addr.len = m.msg_namelen;
        o.ctrl_len = m.msg_controllen as usize;
    }
    Ok(r.min(n))
}

/// One non-blocking `recvmsg_x` on a connected datagram socket with no addresses or
/// control messages (a utun's kernel-control socket): message `i` into `slab[i * msg..(i +
/// 1) * msg]`, its length into `lens[i]` and its flags into `flags[i]`. At most as many
/// as `lens` and `flags` have room for, the slab holds, and [`X_MAX`]. Returns how many.
pub(crate) fn recv_x_plain(
    fd: &impl AsRawFd,
    slab: &mut [u8],
    msg: usize,
    lens: &mut [usize],
    flags: &mut [c_int],
) -> io::Result<usize> {
    let n = lens
        .len()
        .min(flags.len())
        .min(X_MAX)
        .min(slab.len() / msg.max(1));
    let mut iovs = [libc::iovec {
        iov_base: std::ptr::null_mut(),
        iov_len: 0,
    }; X_MAX];
    let mut msgs = [MsghdrX::EMPTY; X_MAX];
    let base = slab.as_mut_ptr();
    for (i, v) in iovs.iter_mut().enumerate().take(n) {
        v.iov_base = base.wrapping_add(i * msg).cast();
        v.iov_len = msg;
    }
    let iov_base = iovs.as_mut_ptr();
    for (i, m) in msgs.iter_mut().enumerate().take(n) {
        m.msg_iov = iov_base.wrapping_add(i);
        m.msg_iovlen = 1;
    }
    // SAFETY: each of the first `n` messages points at its own iovec, which points at its
    // own `msg`-byte chunk of `slab` (n * msg <= slab.len()), exclusively borrowed for the
    // call; no name or control buffer is given; `n` is at most the length of `msgs`.
    // recvmsg_x writes only inside the chunks and the message headers.
    let r = cvt_size(unsafe { recvmsg_x(fd.as_raw_fd(), msgs.as_mut_ptr(), n as c_uint, 0) })?;
    let r = r.min(n);
    for ((l, f), m) in lens.iter_mut().zip(flags.iter_mut()).zip(&msgs).take(r) {
        *l = m.msg_datalen;
        *f = m.msg_flags;
    }
    Ok(r)
}

/// One `sendmsg_x` on a connected datagram socket with no addresses or control messages
/// (a utun): one message per buffer of `bufs` (at most [`X_MAX`]). Returns how many were
/// sent.
pub(crate) fn send_x_plain(fd: &impl AsRawFd, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
    let mut msgs = [MsghdrX::EMPTY; X_MAX];
    let mut n = 0;
    for (m, b) in msgs.iter_mut().zip(bufs) {
        m.msg_iov = std::ptr::from_ref(b).cast_mut().cast::<libc::iovec>();
        m.msg_iovlen = 1;
        m.msg_datalen = b.len();
        n += 1;
    }
    // SAFETY: the first `n` messages each point at one `IoSlice` of `bufs`
    // (ABI-compatible with `iovec`), borrowed for the call, and at no name or control
    // buffer; `n` is at most the length of `msgs`. sendmsg_x only reads through them.
    cvt_size(unsafe { sendmsg_x(fd.as_raw_fd(), msgs.as_ptr(), n as c_uint, 0) })
}

// ---- kqueue and the thread's QoS class --------------------------------------------------

/// A new kqueue, close-on-exec.
pub(crate) fn kqueue() -> io::Result<OwnedFd> {
    // SAFETY: kqueue takes no arguments and returns a new descriptor or -1.
    let fd = cvt(unsafe { libc::kqueue() })?;
    // SAFETY: `fd` was just returned by kqueue and is owned by nothing else.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    // SAFETY: fcntl on a descriptor this function owns, with an int argument.
    cvt(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) })?;
    Ok(fd)
}

/// Adds a level-triggered read filter (`EVFILT_READ`, `EV_ADD`) for each of `fds` to
/// kqueue `kq` (at most [`POLL_MAX`]).
pub(crate) fn kqueue_add_read(kq: &impl AsRawFd, fds: &[BorrowedFd<'_>]) -> io::Result<()> {
    if fds.len() > POLL_MAX {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let empty = libc::kevent {
        ident: 0,
        filter: 0,
        flags: 0,
        fflags: 0,
        data: 0,
        udata: std::ptr::null_mut(),
    };
    let mut ch = [empty; POLL_MAX];
    for (c, f) in ch.iter_mut().zip(fds) {
        c.ident = f.as_raw_fd() as usize;
        c.filter = libc::EVFILT_READ;
        c.flags = libc::EV_ADD;
    }
    // SAFETY: `ch` is a live local array of at least `fds.len()` kevents, only read by
    // the call; no event list is given (0 events), and the timeout pointer is null.
    cvt(unsafe {
        libc::kevent(
            kq.as_raw_fd(),
            ch.as_ptr(),
            fds.len() as c_int,
            std::ptr::null_mut(),
            0,
            std::ptr::null(),
        )
    })?;
    Ok(())
}

/// Waits on kqueue `kq` for at most `timeout_ms` milliseconds (negative: no limit). True
/// if an event came.
pub(crate) fn kqueue_wait(kq: &impl AsRawFd, timeout_ms: c_int) -> io::Result<bool> {
    let ts = libc::timespec {
        tv_sec: libc::time_t::from(timeout_ms.max(0) / 1000),
        tv_nsec: libc::c_long::from((timeout_ms.max(0) % 1000) * 1_000_000),
    };
    let tp = if timeout_ms < 0 {
        std::ptr::null()
    } else {
        std::ptr::from_ref(&ts)
    };
    let mut ev = [libc::kevent {
        ident: 0,
        filter: 0,
        flags: 0,
        fflags: 0,
        data: 0,
        udata: std::ptr::null_mut(),
    }; POLL_MAX];
    loop {
        // SAFETY: no change list; the event list is `ev`, a live local array of POLL_MAX
        // kevents, exclusively borrowed; `tp` is null or points at `ts`, a live local.
        let r = unsafe {
            libc::kevent(
                kq.as_raw_fd(),
                std::ptr::null(),
                0,
                ev.as_mut_ptr(),
                POLL_MAX as c_int,
                tp,
            )
        };
        match cvt(r) {
            Ok(n) => return Ok(n > 0),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

/// `QOS_CLASS_USER_INTERACTIVE`, `<sys/qos.h>`.
pub(crate) const QOS_CLASS_USER_INTERACTIVE: c_uint = 0x21;

unsafe extern "C" {
    fn pthread_set_qos_class_self_np(qos_class: c_uint, relative_priority: c_int) -> c_int;
}

/// Puts the calling thread in QoS class `class` (`pthread_set_qos_class_self_np`), which
/// on Apple silicon decides, among other things, which cores the scheduler prefers.
pub(crate) fn set_qos_class_self(class: c_uint) -> io::Result<()> {
    // SAFETY: the call takes two plain integers and changes only the calling thread.
    let r = unsafe { pthread_set_qos_class_self_np(class, 0) };
    if r == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(r))
    }
}

// ---- utun: the kernel-control socket -------------------------------------------------------

/// `struct ctl_info`, xnu `bsd/sys/kern_control.h`: 100 bytes.
#[repr(C)]
pub(crate) struct CtlInfo {
    pub ctl_id: u32,
    pub ctl_name: [u8; 96],
}

/// `struct sockaddr_ctl`, xnu `bsd/sys/kern_control.h`: 32 bytes.
#[repr(C)]
pub(crate) struct SockaddrCtl {
    pub sc_len: u8,
    pub sc_family: u8,
    pub ss_sysaddr: u16,
    pub sc_id: u32,
    pub sc_unit: u32,
    pub sc_reserved: [u32; 5],
}

/// `CTLIOCGINFO`, `_IOWR('N', 3, struct ctl_info)`, xnu `bsd/sys/kern_control.h`.
pub(crate) const CTLIOCGINFO: c_ulong = 0xc064_4e03;
/// `UTUN_OPT_IFNAME`, xnu `bsd/net/if_utun.h` (not in the SDK).
pub(crate) const UTUN_OPT_IFNAME: c_int = 2;
/// `IFNAMSIZ`, `<net/if.h>`.
pub(crate) const IFNAMSIZ: usize = 16;

/// CTLIOCGINFO: the id of the kernel control named in `info.ctl_name`.
pub(crate) fn ctl_info(fd: &impl AsRawFd, info: &mut CtlInfo) -> io::Result<()> {
    // SAFETY: CTLIOCGINFO reads and writes one `struct ctl_info` (100 bytes: a u32 and a
    // 96-byte name), and `info` is a live, exclusively borrowed `CtlInfo` of exactly that
    // layout.
    cvt(unsafe { libc::ioctl(fd.as_raw_fd(), CTLIOCGINFO, std::ptr::from_mut(info)) })?;
    Ok(())
}

/// connect(2) a `PF_SYSTEM` socket to kernel control `id`, unit `unit` (0: the kernel
/// picks one).
pub(crate) fn connect_ctl(fd: &impl AsRawFd, id: u32, unit: u32) -> io::Result<()> {
    let sc = SockaddrCtl {
        sc_len: size_of::<SockaddrCtl>() as u8,
        sc_family: libc::AF_SYSTEM as u8,
        ss_sysaddr: libc::AF_SYS_CONTROL as u16,
        sc_id: id,
        sc_unit: unit,
        sc_reserved: [0; 5],
    };
    // SAFETY: the address points at `sc`, a live `sockaddr_ctl`, and the length given is
    // its size; connect only reads it.
    cvt(unsafe {
        libc::connect(
            fd.as_raw_fd(),
            (&raw const sc).cast(),
            size_of::<SockaddrCtl>() as libc::socklen_t,
        )
    })?;
    Ok(())
}

/// The utun's interface name (`UTUN_OPT_IFNAME`).
pub(crate) fn utun_name(fd: &impl AsRawFd) -> io::Result<String> {
    let mut buf = [0u8; IFNAMSIZ];
    let mut len = IFNAMSIZ as libc::socklen_t;
    // SAFETY: the kernel writes at most `len` bytes (the size of `buf`) into `buf` and the
    // name's length into `len`; both are live locals borrowed only for the call.
    cvt(unsafe {
        libc::getsockopt(
            fd.as_raw_fd(),
            libc::SYSPROTO_CONTROL,
            UTUN_OPT_IFNAME,
            buf.as_mut_ptr().cast(),
            &raw mut len,
        )
    })?;
    let end = buf
        .iter()
        .take(len as usize)
        .position(|b| *b == 0)
        .unwrap_or((len as usize).min(IFNAMSIZ));
    std::str::from_utf8(&buf[..end])
        .map(str::to_owned)
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))
}

/// One readv(2): the first [`crate::bsd::PREFIX_LEN`] bytes into `prefix`, the rest into
/// `buf`. Returns the bytes read, the prefix's included.
pub(crate) fn read_prefixed(
    fd: &impl AsRawFd,
    prefix: &mut [u8; 4],
    buf: &mut [u8],
) -> io::Result<usize> {
    let iov = [
        libc::iovec {
            iov_base: prefix.as_mut_ptr().cast(),
            iov_len: prefix.len(),
        },
        libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: buf.len(),
        },
    ];
    // SAFETY: readv writes at most `iov_len` bytes through each of the two iovecs, which
    // point at `prefix` and `buf`, both exclusively borrowed for the call.
    cvt_size(unsafe { libc::readv(fd.as_raw_fd(), iov.as_ptr(), 2) })
}

/// One writev(2) of `parts`, in order.
pub(crate) fn writev(fd: &impl AsRawFd, parts: &[IoSlice<'_>]) -> io::Result<usize> {
    // SAFETY: `IoSlice` is guaranteed to be ABI-compatible with `iovec` on Unix, and each
    // points at a slice borrowed for the call; writev only reads through them. The count
    // is the slice's length.
    cvt_size(unsafe {
        libc::writev(
            fd.as_raw_fd(),
            parts.as_ptr().cast::<libc::iovec>(),
            parts.len() as c_int,
        )
    })
}

// ---- interface ioctls -------------------------------------------------------------------

/// `struct ifreq`, `<net/if.h>`: the name, then a 16-byte union, kept as bytes. 32 bytes.
#[repr(C)]
pub(crate) struct IfReq {
    pub name: [u8; IFNAMSIZ],
    pub data: [u8; 16],
}

/// `struct ifaliasreq`, `<net/if.h>`: the name, then three `sockaddr_in` (address,
/// destination, mask). 64 bytes.
#[repr(C)]
pub(crate) struct IfAliasReq {
    pub name: [u8; IFNAMSIZ],
    pub addr: [u8; 16],
    pub dst: [u8; 16],
    pub mask: [u8; 16],
}

/// `struct in6_aliasreq`, `<netinet6/in6_var.h>`: the name, three `sockaddr_in6`
/// (address, destination, prefix mask), flags, then `struct in6_addrlifetime`. 128 bytes.
#[repr(C)]
pub(crate) struct In6AliasReq {
    pub name: [u8; IFNAMSIZ],
    pub addr: [u8; 28],
    pub dst: [u8; 28],
    pub mask: [u8; 28],
    pub flags: c_int,
    pub expire: i64,
    pub preferred: i64,
    pub vltime: u32,
    pub pltime: u32,
}

/// `struct in6_ifreq`, `<netinet6/in6_var.h>`: the name, then a 272-byte union (its
/// largest member is a statistics block), kept as bytes. 288 bytes.
#[repr(C, align(8))]
pub(crate) struct In6IfReq {
    pub name: [u8; IFNAMSIZ],
    pub data: [u8; 272],
}

// `<sys/sockio.h>`, as the compiler gave them on the probed node.
const SIOCSIFFLAGS: c_ulong = 0x8020_6910;
const SIOCGIFFLAGS: c_ulong = 0xc020_6911;
const SIOCGIFADDR: c_ulong = 0xc020_6921;
const SIOCGIFMTU: c_ulong = 0xc020_6933;
const SIOCSIFMTU: c_ulong = 0x8020_6934;
const SIOCAIFADDR: c_ulong = 0x8040_691a;
// `<netinet6/in6_var.h>`.
const SIOCAIFADDR_IN6: c_ulong = 0x8080_691a;
const SIOCGIFAFLAG_IN6: c_ulong = 0xc120_6949;

/// The ioctls that take a `struct ifreq`.
#[derive(Clone, Copy, Debug)]
pub(crate) enum IfReqOp {
    GetFlags,
    SetFlags,
    GetMtu,
    SetMtu,
    GetAddr,
}

pub(crate) fn ioctl_ifreq(fd: &impl AsRawFd, op: IfReqOp, r: &mut IfReq) -> io::Result<()> {
    let req = match op {
        IfReqOp::GetFlags => SIOCGIFFLAGS,
        IfReqOp::SetFlags => SIOCSIFFLAGS,
        IfReqOp::GetMtu => SIOCGIFMTU,
        IfReqOp::SetMtu => SIOCSIFMTU,
        IfReqOp::GetAddr => SIOCGIFADDR,
    };
    // SAFETY: every request in `IfReqOp` reads and writes one `struct ifreq` (32 bytes: a
    // 16-byte name and a 16-byte union; the size is encoded in each request number), and
    // `r` is a live, exclusively borrowed `IfReq` of exactly that layout.
    cvt(unsafe { libc::ioctl(fd.as_raw_fd(), req, std::ptr::from_mut(r)) })?;
    Ok(())
}

/// SIOCAIFADDR: adds an IPv4 address.
pub(crate) fn ioctl_add_addr4(fd: &impl AsRawFd, r: &mut IfAliasReq) -> io::Result<()> {
    // SAFETY: SIOCAIFADDR reads one `struct ifaliasreq` (64 bytes, encoded in the request
    // number), and `r` is a live `IfAliasReq` of exactly that layout.
    cvt(unsafe { libc::ioctl(fd.as_raw_fd(), SIOCAIFADDR, std::ptr::from_mut(r)) })?;
    Ok(())
}

/// SIOCAIFADDR_IN6 on an IPv6 socket: adds an IPv6 address.
pub(crate) fn ioctl_add_addr6(fd: &impl AsRawFd, r: &mut In6AliasReq) -> io::Result<()> {
    // SAFETY: SIOCAIFADDR_IN6 reads one `struct in6_aliasreq` (128 bytes, encoded in the
    // request number), and `r` is a live `In6AliasReq` of exactly that layout.
    cvt(unsafe { libc::ioctl(fd.as_raw_fd(), SIOCAIFADDR_IN6, std::ptr::from_mut(r)) })?;
    Ok(())
}

/// SIOCGIFAFLAG_IN6 on an IPv6 socket: the flags of the address in `r`, written back
/// into `r`'s first four bytes of data.
pub(crate) fn ioctl_addr6_flags(fd: &impl AsRawFd, r: &mut In6IfReq) -> io::Result<()> {
    // SAFETY: SIOCGIFAFLAG_IN6 reads and writes one `struct in6_ifreq` (288 bytes, encoded
    // in the request number), and `r` is a live, exclusively borrowed `In6IfReq` of
    // exactly that layout.
    cvt(unsafe { libc::ioctl(fd.as_raw_fd(), SIOCGIFAFLAG_IN6, std::ptr::from_mut(r)) })?;
    Ok(())
}

/// One datagram on a connected IPv6 UDP socket, with `IPV6_DONTFRAG` and
/// `IPV6_USE_MIN_MTU` given for this datagram alone as control messages. Tests only: the
/// sockets switch the options instead (see `macos::udp`).
#[cfg(test)]
pub(crate) fn send_v6_per_datagram(
    sock: &impl AsRawFd,
    bytes: &[u8],
    dontfrag: bool,
    min_mtu: bool,
) -> io::Result<usize> {
    use super::{IPV6_DONTFRAG, IPV6_USE_MIN_MTU};
    // Two control messages of one int each: a 12-byte header (length, level, type) and
    // 4 bytes of data, 4-byte aligned on Darwin.
    const HDR: usize = 12;
    const ONE: usize = HDR + 4;
    let mut ctrl = [0u32; 2 * ONE / 4];
    let mut put = |at: usize, ty: c_int, val: bool| {
        let w = at / 4;
        ctrl[w] = ONE as u32;
        ctrl[w + 1] = libc::IPPROTO_IPV6 as u32;
        ctrl[w + 2] = ty as u32;
        ctrl[w + 3] = u32::from(val);
    };
    put(0, IPV6_DONTFRAG, dontfrag);
    put(ONE, IPV6_USE_MIN_MTU, min_mtu);
    let mut iov = libc::iovec {
        iov_base: bytes.as_ptr().cast_mut().cast(),
        iov_len: bytes.len(),
    };
    let mut msg = empty_msghdr();
    msg.msg_iov = &raw mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = ctrl.as_mut_ptr().cast();
    msg.msg_controllen = (2 * ONE) as libc::socklen_t;
    // SAFETY: `msg` points at `iov` (which points into `bytes`) and at `ctrl`, all live
    // for the call, with lengths that match; the socket is connected, so there is no
    // name. sendmsg only reads through them.
    cvt_size(unsafe { libc::sendmsg(sock.as_raw_fd(), &raw const msg, 0) })
}

// ---- the process: who it runs as, who is on a socket, signals ---------------------------

/// The effective user id of this process (`geteuid`).
pub(crate) fn geteuid() -> u32 {
    // SAFETY: geteuid takes no arguments, reads no memory and cannot fail.
    unsafe { libc::geteuid() }
}

/// The effective user id of the process at the other end of a connected Unix socket, as
/// the kernel recorded it when the connection was made (`getpeereid`).
pub(crate) fn peer_uid(fd: &impl AsRawFd) -> io::Result<u32> {
    let mut uid: libc::uid_t = u32::MAX;
    let mut gid: libc::gid_t = u32::MAX;
    // SAFETY: getpeereid writes one `uid_t` and one `gid_t` into `uid` and `gid`, live
    // locals.
    cvt(unsafe { libc::getpeereid(fd.as_raw_fd(), &raw mut uid, &raw mut gid) })?;
    Ok(uid)
}

/// A pipe, both ends non-blocking and close-on-exec: (read end, write end). macOS has
/// no `pipe2`, so the flags are set right after; nothing in this process forks between.
pub(crate) fn pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds: [c_int; 2] = [-1, -1];
    // SAFETY: pipe writes two descriptors into `fds`, a live local array of two.
    cvt(unsafe { libc::pipe(fds.as_mut_ptr()) })?;
    // SAFETY: the kernel just returned both descriptors from pipe(2); each is open and
    // nothing else owns or will close it.
    let (r, w) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    for fd in [&r, &w] {
        set_nonblocking(fd)?;
        // SAFETY: F_SETFD takes an integer argument and reads no memory.
        cvt(unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) })?;
    }
    Ok((r, w))
}

/// Where the signal handler writes: the write end of the signal pipe, or -1.
static SIGNAL_FD: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(-1);

extern "C" fn on_signal(sig: c_int) {
    let fd = SIGNAL_FD.load(std::sync::atomic::Ordering::Relaxed);
    if fd < 0 {
        return;
    }
    // SAFETY: __error returns this thread's errno, always valid to read and write; it is
    // saved and put back so that the interrupted code sees its own.
    let saved = unsafe { *libc::__error() };
    let b = sig as u8;
    // SAFETY: write(2) is async-signal-safe; it reads one byte from `b`, a live local.
    // The pipe is non-blocking, so a full pipe loses the byte rather than block.
    unsafe { libc::write(fd, (&raw const b).cast::<c_void>(), 1) };
    // SAFETY: as above.
    unsafe { *libc::__error() = saved };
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
        // SAFETY: sigaction reads `sa`, a live local, and writes no old action (null).
        cvt(unsafe { libc::sigaction(sig, &raw const sa, std::ptr::null_mut()) })?;
    }
    Ok(())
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
    // SAFETY: `master` is a descriptor borrowed for the call. ptsname returns a pointer to
    // a static buffer or null; this test-only function is its one caller in the crate,
    // and the name is copied out before anything else runs on this thread.
    let p = unsafe { libc::ptsname(master.as_raw_fd()) };
    if p.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a non-null result of ptsname is a NUL-terminated string.
    let name = unsafe { std::ffi::CStr::from_ptr(p) };
    let path = std::path::PathBuf::from(name.to_string_lossy().into_owned());
    Ok((master, path))
}

#[cfg(test)]
mod tests {
    use std::mem::offset_of;
    use std::os::fd::AsFd;

    use super::*;

    /// The sizes and offsets the C compiler gave on a macOS 26.4 arm64 node, for every
    /// structure written out here.
    #[test]
    fn msghdr_x_has_the_layout_the_compiler_gave() {
        assert_eq!(size_of::<MsghdrX>(), 56);
        assert_eq!(offset_of!(MsghdrX, msg_name), 0);
        assert_eq!(offset_of!(MsghdrX, msg_namelen), 8);
        assert_eq!(offset_of!(MsghdrX, msg_iov), 16);
        assert_eq!(offset_of!(MsghdrX, msg_iovlen), 24);
        assert_eq!(offset_of!(MsghdrX, msg_control), 32);
        assert_eq!(offset_of!(MsghdrX, msg_controllen), 40);
        assert_eq!(offset_of!(MsghdrX, msg_flags), 44);
        assert_eq!(offset_of!(MsghdrX, msg_datalen), 48);
        // It is a msghdr with one more field: the first seven are where msghdr has them.
        assert_eq!(size_of::<libc::msghdr>(), 48);
        assert_eq!(offset_of!(libc::msghdr, msg_iov), 16);
        assert_eq!(offset_of!(libc::msghdr, msg_iovlen), 24);
        assert_eq!(offset_of!(libc::msghdr, msg_control), 32);
        assert_eq!(offset_of!(libc::msghdr, msg_controllen), 40);
        assert_eq!(offset_of!(libc::msghdr, msg_flags), 44);
        assert_eq!(size_of::<libc::iovec>(), 16);
        assert_eq!(size_of::<IoSlice<'_>>(), size_of::<libc::iovec>());
    }

    #[test]
    fn interface_structures_have_the_layout_the_compiler_gave() {
        assert_eq!(size_of::<CtlInfo>(), 100);
        assert_eq!(size_of::<CtlInfo>(), size_of::<libc::ctl_info>());
        assert_eq!(size_of::<SockaddrCtl>(), 32);
        assert_eq!(size_of::<SockaddrCtl>(), size_of::<libc::sockaddr_ctl>());
        assert_eq!(offset_of!(SockaddrCtl, sc_id), 4);
        assert_eq!(offset_of!(SockaddrCtl, sc_unit), 8);
        assert_eq!(size_of::<IfReq>(), 32);
        assert_eq!(offset_of!(IfReq, data), 16);
        assert_eq!(size_of::<IfAliasReq>(), 64);
        assert_eq!(offset_of!(IfAliasReq, addr), 16);
        assert_eq!(offset_of!(IfAliasReq, dst), 32);
        assert_eq!(offset_of!(IfAliasReq, mask), 48);
        assert_eq!(size_of::<In6AliasReq>(), 128);
        assert_eq!(offset_of!(In6AliasReq, addr), 16);
        assert_eq!(offset_of!(In6AliasReq, dst), 44);
        assert_eq!(offset_of!(In6AliasReq, mask), 72);
        assert_eq!(offset_of!(In6AliasReq, flags), 100);
        assert_eq!(offset_of!(In6AliasReq, expire), 104);
        assert_eq!(size_of::<In6IfReq>(), 288);
        assert_eq!(offset_of!(In6IfReq, data), 16);
        // Each request number carries its argument's size in bits 16..29 (`_IOC`).
        for (req, size) in [
            (SIOCSIFFLAGS, 32),
            (SIOCGIFFLAGS, 32),
            (SIOCGIFADDR, 32),
            (SIOCGIFMTU, 32),
            (SIOCSIFMTU, 32),
            (SIOCAIFADDR, 64),
            (SIOCAIFADDR_IN6, 128),
            (SIOCGIFAFLAG_IN6, 288),
            (CTLIOCGINFO, 100),
        ] {
            assert_eq!((req >> 16) & 0x1fff, size, "{req:#x}");
        }
        assert_eq!(CTLIOCGINFO, libc::CTLIOCGINFO);
        assert_eq!(UTUN_OPT_IFNAME, libc::UTUN_OPT_IFNAME);
        // The Darwin values the platform-independent code writes out.
        assert_eq!(crate::bsd::AF_INET, libc::AF_INET as u32);
        assert_eq!(crate::bsd::AF_INET6, libc::AF_INET6 as u32);
        assert_eq!(crate::bsd::SOCKADDR_IN_LEN, size_of::<libc::sockaddr_in>());
        assert_eq!(
            crate::bsd::SOCKADDR_IN6_LEN,
            size_of::<libc::sockaddr_in6>()
        );
        assert_eq!(offset_of!(libc::sockaddr_in6, sin6_addr), 8);
        assert_eq!(offset_of!(libc::sockaddr_in6, sin6_scope_id), 24);
    }

    #[test]
    fn getentropy_fills_every_byte() {
        let (mut a, mut b) = ([0u8; 1000], [0u8; 1000]);
        getentropy(&mut a).unwrap();
        getentropy(&mut b).unwrap();
        assert_ne!(a, b);
        assert!(a.chunks(50).all(|c| c.iter().any(|x| *x != 0)));
    }

    #[test]
    fn poll_sees_a_datagram_arrive() {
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

    /// socket, the two fcntl flags, bind, getsockname and connect, on loopback.
    #[test]
    fn a_socket_is_close_on_exec_binds_and_connects() {
        let s = socket(libc::AF_INET, libc::SOCK_DGRAM, 0).unwrap();
        assert!(is_cloexec(&s).unwrap());
        assert!(!is_nonblocking(&s).unwrap());
        set_nonblocking(&s).unwrap();
        assert!(is_nonblocking(&s).unwrap());
        bind(&s, &"127.0.0.1:0".parse().unwrap()).unwrap();
        let a = local_addr(&s).unwrap();
        assert!(a.ip().is_loopback() && a.port() != 0);
        let l = std::net::TcpListener::bind("[::1]:0").unwrap();
        let t = socket(libc::AF_INET6, libc::SOCK_STREAM, 0).unwrap();
        connect(&t, &l.local_addr().unwrap()).unwrap();
        let (_peer, from) = l.accept().unwrap();
        assert_eq!(from, local_addr(&t).unwrap());
        assert!(if_index("lo0").unwrap() > 0);
        assert_eq!(
            if_index("k5-no-such").unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
    }

    /// The two reads of a link by ioctl, on the loopback device every Mac has: its MTU,
    /// its flags, its IPv4 address; and the flags of its IPv6 address. Setting anything
    /// needs root (the host tests).
    #[test]
    fn link_reads_by_ioctl_see_the_loopback_device() {
        let s = socket(libc::AF_INET, libc::SOCK_DGRAM, 0).unwrap();
        let req = |name: &str| {
            let mut r = IfReq {
                name: [0; IFNAMSIZ],
                data: [0; 16],
            };
            r.name[..name.len()].copy_from_slice(name.as_bytes());
            r
        };
        let mut r = req("lo0");
        ioctl_ifreq(&s, IfReqOp::GetMtu, &mut r).unwrap();
        let mtu = c_int::from_ne_bytes(r.data[..4].try_into().unwrap());
        assert!(mtu >= 1280, "lo0's MTU is {mtu}");
        let mut r = req("lo0");
        ioctl_ifreq(&s, IfReqOp::GetFlags, &mut r).unwrap();
        let flags = i16::from_ne_bytes([r.data[0], r.data[1]]);
        assert_ne!(i32::from(flags) & libc::IFF_LOOPBACK, 0, "IFF_LOOPBACK");
        let mut r = req("lo0");
        ioctl_ifreq(&s, IfReqOp::GetAddr, &mut r).unwrap();
        assert_eq!((r.data[1], &r.data[4..8]), (2, &[127, 0, 0, 1][..]));
        let mut r = req("k5-no-such");
        let e = ioctl_ifreq(&s, IfReqOp::GetMtu, &mut r).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::ENXIO));
        let s6 = socket(libc::AF_INET6, libc::SOCK_DGRAM, 0).unwrap();
        let mut r6 = In6IfReq {
            name: [0; IFNAMSIZ],
            data: [0; 272],
        };
        r6.name[..3].copy_from_slice(b"lo0");
        r6.data[..28].copy_from_slice(&SockAddr::new(&"[::1]:0".parse().unwrap()).b);
        ioctl_addr6_flags(&s6, &mut r6).unwrap();
        let f = c_int::from_ne_bytes(r6.data[..4].try_into().unwrap());
        assert_eq!(
            f & 0x0e,
            0,
            "::1 is neither tentative, duplicated nor detached: {f:#x}"
        );
        r6.data[..28].copy_from_slice(&SockAddr::new(&"[2001:2::9]:0".parse().unwrap()).b);
        let e = ioctl_addr6_flags(&s6, &mut r6).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::EADDRNOTAVAIL));
    }

    /// The name of lo0 back from its index; none for an index no interface has. A
    /// sysctl read of a known integer (`kern.ostype` is a string: "Darwin").
    #[test]
    fn names_come_back_from_indexes_and_sysctl_reads() {
        let i = if_index("lo0").unwrap();
        assert_eq!(if_name(i).unwrap(), "lo0");
        assert_eq!(if_name(0x7fff).unwrap_err().kind(), io::ErrorKind::NotFound);
        let os = sysctl_read(&[libc::CTL_KERN, libc::KERN_OSTYPE]).unwrap();
        assert_eq!(os.strip_suffix(&[0]).unwrap_or(&os), b"Darwin");
        assert!(sysctl_read(&[libc::CTL_KERN, 0x7fff]).is_err());
    }

    #[test]
    fn loopback_has_its_prefix_lengths() {
        let p = prefix_lengths().unwrap();
        assert!(
            p.contains(&("127.0.0.1".parse().unwrap(), 8)),
            "127.0.0.1/8: {p:?}"
        );
        assert!(p.contains(&("::1".parse().unwrap(), 128)), "::1/128: {p:?}");
    }

    #[test]
    fn interfaces_include_loopback_and_cpu_time_moves() {
        let entries = interface_entries().unwrap();
        assert!(
            entries
                .iter()
                .any(|(n, f, a)| n == "lo0" && a.is_none() && *f & 0x41 == 0x41),
            "lo0's AF_LINK entry, up and running"
        );
        let all = interfaces().unwrap();
        assert!(
            all.iter()
                .any(|(n, a)| n == "lo0" && *a == Some("127.0.0.1".parse().unwrap()))
        );
        assert!(
            all.iter()
                .any(|(n, a)| n == "lo0" && *a == Some("::1".parse().unwrap()))
        );
        let t0 = thread_cpu_time().unwrap();
        let mut x = 0u64;
        while thread_cpu_time().unwrap() < t0 + Duration::from_millis(20) {
            x = std::hint::black_box(x.wrapping_mul(31).wrapping_add(1));
        }
        assert!(thread_cpu_time().unwrap() >= t0 + Duration::from_millis(20));
    }

    /// The process's resident memory is there and its CPU time moves with work.
    #[test]
    fn task_usage_sees_memory_and_cpu_time() {
        let (rss, t0) = task_usage().unwrap();
        assert!(rss > 1 << 20, "a test process holds more than a MiB: {rss}");
        let start = thread_cpu_time().unwrap();
        let mut x = 0u64;
        while thread_cpu_time().unwrap() < start + Duration::from_millis(30) {
            x = std::hint::black_box(x.wrapping_mul(31).wrapping_add(1));
        }
        let (_, t1) = task_usage().unwrap();
        assert!(t1 >= t0 + Duration::from_millis(20), "{t0:?} then {t1:?}");
    }

    /// The physical footprint is there, and grows by what is written into new memory.
    #[test]
    fn the_footprint_counts_dirty_memory() {
        let f0 = phys_footprint().unwrap();
        assert!(f0 > 1 << 20, "a test process holds more than a MiB: {f0}");
        let mut v = vec![0u8; 64 << 20];
        for (i, b) in v.iter_mut().enumerate().step_by(4096) {
            *b = i as u8 | 1;
        }
        std::hint::black_box(&v);
        let f1 = phys_footprint().unwrap();
        assert!(f1 >= f0 + (48 << 20), "64 MiB written: {f0} then {f1}");
        drop(v);
    }

    /// The utun control exists for anyone to look up, but connecting (making a device)
    /// needs root: a compute job is refused with EPERM, which the host tests are for.
    #[test]
    fn the_utun_control_is_found_and_unprivileged_connect_is_refused() {
        let fd = socket(libc::PF_SYSTEM, libc::SOCK_DGRAM, libc::SYSPROTO_CONTROL).unwrap();
        let mut info = CtlInfo {
            ctl_id: 0,
            ctl_name: [0; 96],
        };
        let name = b"com.apple.net.utun_control";
        info.ctl_name[..name.len()].copy_from_slice(name);
        ctl_info(&fd, &mut info).unwrap();
        assert_ne!(info.ctl_id, 0);
        if !is_root() {
            let e = connect_ctl(&fd, info.ctl_id, 0).unwrap_err();
            assert_eq!(e.raw_os_error(), Some(libc::EPERM));
            assert!(utun_name(&fd).is_err(), "no name before a connect");
        }
    }

    /// sendmsg_x with a name per message (two destinations in one call) and recvmsg_x,
    /// IPv4 and IPv6, with sendmsg and recvmsg on the same sockets; and a datagram cut
    /// short, which recvmsg_x does not flag but the spare byte shows.
    #[test]
    fn the_batched_calls_move_datagrams_with_their_addresses() {
        for lo in ["127.0.0.1:0", "[::1]:0"] {
            let v6 = lo.starts_with('[');
            let fam = if v6 { libc::AF_INET6 } else { libc::AF_INET };
            let mk = || {
                let s = socket(fam, libc::SOCK_DGRAM, 0).unwrap();
                bind(&s, &lo.parse().unwrap()).unwrap();
                s
            };
            let (a, b, c) = (mk(), mk(), mk());
            let (la, lb, lc) = (
                local_addr(&a).unwrap(),
                local_addr(&b).unwrap(),
                local_addr(&c).unwrap(),
            );
            let d: Vec<Vec<u8>> = (0..4u8)
                .map(|i| vec![i + 1; 100 + usize::from(i)])
                .collect();
            let addrs = [lb, lc, lb, lb].map(|x| SockAddr::new(&x));
            let bufs: Vec<IoSlice<'_>> = d.iter().map(|x| IoSlice::new(x)).collect();
            assert_eq!(send_x(&a, &addrs, &bufs, &[0; 4]).unwrap(), 4, "{lo}");
            assert_eq!(sendmsg_to(&a, &addrs[0], &bufs[..1], 0).unwrap(), 100);
            let mut slab = vec![0u8; 8 * 256];
            let mut spare = [0u8; 8];
            let mut out = [Recv::EMPTY; 8];
            let mut got = 0;
            while got < 4 {
                assert!(
                    poll_readable(&[b.as_fd()], 5_000).unwrap(),
                    "{lo}: {got} of 4"
                );
                got += recv_x(
                    &b,
                    &mut slab[got * 256..],
                    256,
                    &mut spare[got..],
                    &mut out[got..],
                )
                .unwrap();
            }
            for (k, want) in [0usize, 2, 3, 0].iter().enumerate() {
                assert_eq!(out[k].len, d[*want].len(), "{lo} message {k}");
                assert_eq!(&slab[k * 256..k * 256 + out[k].len], &d[*want][..]);
                assert_eq!(out[k].addr.get(out[k].addr.len as usize), Some(la));
            }
            let mut one = Recv::EMPTY;
            let mut s1 = [0u8; 1];
            assert!(poll_readable(&[c.as_fd()], 5_000).unwrap());
            recvmsg_one(&c, &mut slab[..256], &mut s1, &mut one).unwrap();
            assert_eq!((one.len, &slab[..101]), (101, &d[1][..]));
            assert_eq!(one.addr.get(one.addr.len as usize), Some(la));
            // Nothing waiting: would block.
            set_nonblocking(&b).unwrap();
            let e = recv_x(&b, &mut slab, 256, &mut spare, &mut out).unwrap_err();
            assert_eq!(e.kind(), io::ErrorKind::WouldBlock);
            // Cut short: 101 bytes into 50 and the spare byte, by each call.
            sendmsg_to(&a, &addrs[0], &bufs[1..2], 0).unwrap();
            assert!(poll_readable(&[b.as_fd()], 5_000).unwrap());
            assert_eq!(recv_x(&b, &mut slab, 50, &mut spare, &mut out).unwrap(), 1);
            assert_eq!(out[0].len, 51, "50 and the spare byte");
            assert_eq!(
                out[0].flags & libc::MSG_TRUNC,
                0,
                "recvmsg_x sets no MSG_TRUNC"
            );
            assert_eq!(crate::bsd::received_len(out[0].len, 50), None);
            sendmsg_to(&a, &addrs[0], &bufs[1..2], 0).unwrap();
            assert!(poll_readable(&[b.as_fd()], 5_000).unwrap());
            recvmsg_one(&b, &mut slab[..50], &mut s1, &mut one).unwrap();
            assert_eq!(one.len, 51);
            assert_ne!(one.flags & libc::MSG_TRUNC, 0, "recvmsg does set MSG_TRUNC");
        }
    }

    /// Both IPv6 states, and the two options given per datagram as control messages, are
    /// accepted by the kernel and a 1312-byte datagram arrives whole on loopback each way.
    /// What this does **not** show is the effect on the wire: loopback's MTU is 16384, and
    /// a probe on a macOS node (k5-net-io's DF job) found that even `IPV6_USE_MIN_MTU = 1`
    /// with `IPV6_DONTFRAG = 1` sends 1312 bytes there, so DONTFRAG is checked against
    /// the link's MTU, not the minimum. The wire check needs a macOS host test with a real
    /// link.
    #[test]
    fn ipv6_states_and_per_datagram_options_are_accepted() {
        use super::super::{Df, set_df};
        let a = std::net::UdpSocket::bind("[::1]:0").unwrap();
        let b = std::net::UdpSocket::bind("[::1]:0").unwrap();
        b.set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        a.connect(b.local_addr().unwrap()).unwrap();
        let pkt: Vec<u8> = (0..1312u32).map(|i| (i * 7) as u8).collect();
        let mut buf = [0u8; 4096];
        for df_want in [Df::Set, Df::Clear] {
            set_df(&a, true, df_want).unwrap();
            assert_eq!(a.send(&pkt).unwrap(), 1312, "{df_want:?}");
            let n = b.recv(&mut buf).unwrap();
            assert_eq!(&buf[..n], &pkt[..], "{df_want:?}");
        }
        for (dontfrag, min) in [(true, false), (false, true)] {
            let sent = send_v6_per_datagram(&a, &pkt, dontfrag, min).unwrap();
            assert_eq!(sent, 1312, "dontfrag={dontfrag} min_mtu={min}");
            let n = b.recv(&mut buf).unwrap();
            assert_eq!(&buf[..n], &pkt[..]);
        }
    }
}
