//! Thin wrappers over the libc calls the spike needs. Every failure carries
//! its errno, by name and number.

use std::fmt;
use std::mem::{size_of, zeroed};
use std::os::raw::{c_int, c_void};

// linux/if_tun.h
pub const TUNSETIFF: u64 = 0x4004_54ca;
pub const TUNGETFEATURES: u64 = 0x8004_54cf;
pub const TUNSETOFFLOAD: u64 = 0x4004_54d0;
pub const TUNGETVNETHDRSZ: u64 = 0x8004_54d7;

// linux/sockios.h
const SIOCGIFFLAGS: u64 = 0x8913;
const SIOCSIFFLAGS: u64 = 0x8914;
const SIOCSIFADDR: u64 = 0x8916;
const SIOCSIFNETMASK: u64 = 0x891c;
const SIOCSIFMTU: u64 = 0x8922;
const SIOCGIFINDEX: u64 = 0x8933;

// linux/udp.h
pub const SOL_UDP: c_int = 17;
pub const UDP_SEGMENT: c_int = 103;
pub const UDP_GRO: c_int = 104;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Errno(pub i32);

impl Errno {
    pub fn last() -> Errno {
        Errno(std::io::Error::last_os_error().raw_os_error().unwrap_or(0))
    }
    pub fn name(self) -> &'static str {
        match self.0 {
            libc::EPERM => "EPERM",
            libc::ENOENT => "ENOENT",
            libc::EINTR => "EINTR",
            libc::EIO => "EIO",
            libc::EBADF => "EBADF",
            libc::EAGAIN => "EAGAIN",
            libc::ENOMEM => "ENOMEM",
            libc::EACCES => "EACCES",
            libc::EFAULT => "EFAULT",
            libc::EBUSY => "EBUSY",
            libc::EEXIST => "EEXIST",
            libc::ENODEV => "ENODEV",
            libc::EINVAL => "EINVAL",
            libc::ENOTTY => "ENOTTY",
            libc::ENOSPC => "ENOSPC",
            libc::EMSGSIZE => "EMSGSIZE",
            libc::ENOPROTOOPT => "ENOPROTOOPT",
            libc::EPROTONOSUPPORT => "EPROTONOSUPPORT",
            libc::EOPNOTSUPP => "EOPNOTSUPP",
            libc::EAFNOSUPPORT => "EAFNOSUPPORT",
            libc::EADDRINUSE => "EADDRINUSE",
            libc::EADDRNOTAVAIL => "EADDRNOTAVAIL",
            libc::ENETUNREACH => "ENETUNREACH",
            libc::ENOBUFS => "ENOBUFS",
            libc::ETIMEDOUT => "ETIMEDOUT",
            libc::ECONNREFUSED => "ECONNREFUSED",
            libc::EINPROGRESS => "EINPROGRESS",
            _ => "E?",
        }
    }
}

impl fmt::Display for Errno {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (errno {})", self.name(), self.0)
    }
}

pub fn cvt(r: c_int) -> Result<c_int, Errno> {
    if r < 0 { Err(Errno::last()) } else { Ok(r) }
}

pub fn cvt_s(r: isize) -> Result<usize, Errno> {
    if r < 0 {
        Err(Errno::last())
    } else {
        Ok(r as usize)
    }
}

/// An owned file descriptor, closed on drop.
pub struct Fd(pub c_int);

impl Drop for Fd {
    fn drop(&mut self) {
        unsafe { libc::close(self.0) };
    }
}

pub fn ioctl_ptr<T>(fd: c_int, req: u64, arg: *mut T) -> Result<c_int, Errno> {
    cvt(unsafe { libc::ioctl(fd, req as _, arg) })
}

pub fn ioctl_val(fd: c_int, req: u64, arg: libc::c_ulong) -> Result<c_int, Errno> {
    cvt(unsafe { libc::ioctl(fd, req as _, arg) })
}

pub fn socket(domain: c_int, ty: c_int) -> Result<Fd, Errno> {
    cvt(unsafe { libc::socket(domain, ty | libc::SOCK_CLOEXEC, 0) }).map(Fd)
}

pub fn setsockopt_int(fd: c_int, level: c_int, name: c_int, val: c_int) -> Result<(), Errno> {
    let p = &val as *const c_int as *const c_void;
    cvt(unsafe { libc::setsockopt(fd, level, name, p, 4) }).map(|_| ())
}

pub fn getsockopt_int(fd: c_int, level: c_int, name: c_int) -> Result<c_int, Errno> {
    let mut v: c_int = 0;
    let mut l: libc::socklen_t = 4;
    let p = &mut v as *mut c_int as *mut c_void;
    cvt(unsafe { libc::getsockopt(fd, level, name, p, &mut l) })?;
    Ok(v)
}

pub fn set_timeouts(fd: c_int, ms: i64) -> Result<(), Errno> {
    let tv = libc::timeval {
        tv_sec: ms / 1000,
        tv_usec: (ms % 1000) * 1000,
    };
    let p = &tv as *const libc::timeval as *const c_void;
    let l = size_of::<libc::timeval>() as libc::socklen_t;
    cvt(unsafe { libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVTIMEO, p, l) })?;
    cvt(unsafe { libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_SNDTIMEO, p, l) })?;
    Ok(())
}

/// Waits up to `ms` for `ev` on `fd`; true if it is ready.
pub fn poll_ev(fd: c_int, ev: i16, ms: c_int) -> Result<bool, Errno> {
    let mut p = libc::pollfd {
        fd,
        events: ev,
        revents: 0,
    };
    let r = cvt(unsafe { libc::poll(&mut p, 1, ms) })?;
    Ok(r > 0 && (p.revents & ev) != 0)
}

pub fn poll_in(fd: c_int, ms: c_int) -> Result<bool, Errno> {
    poll_ev(fd, libc::POLLIN, ms)
}

pub fn read(fd: c_int, buf: &mut [u8]) -> Result<usize, Errno> {
    cvt_s(unsafe { libc::read(fd, buf.as_mut_ptr() as *mut c_void, buf.len()) })
}

pub fn write(fd: c_int, buf: &[u8]) -> Result<usize, Errno> {
    cvt_s(unsafe { libc::write(fd, buf.as_ptr() as *const c_void, buf.len()) })
}

pub fn send(fd: c_int, buf: &[u8], flags: c_int) -> Result<usize, Errno> {
    cvt_s(unsafe { libc::send(fd, buf.as_ptr() as *const c_void, buf.len(), flags) })
}

pub fn recv(fd: c_int, buf: &mut [u8], flags: c_int) -> Result<usize, Errno> {
    cvt_s(unsafe { libc::recv(fd, buf.as_mut_ptr() as *mut c_void, buf.len(), flags) })
}

#[derive(Clone, Copy, Debug)]
pub enum Addr {
    V4([u8; 4], u16),
    V6([u8; 16], u16),
}

impl Addr {
    pub fn of(ip: &[u8], port: u16) -> Addr {
        if ip.len() == 4 {
            Addr::V4(ip.try_into().unwrap(), port)
        } else {
            Addr::V6(ip.try_into().unwrap(), port)
        }
    }
    pub fn raw(&self) -> (libc::sockaddr_storage, libc::socklen_t) {
        let mut ss: libc::sockaddr_storage = unsafe { zeroed() };
        match *self {
            Addr::V4(ip, port) => {
                let sin = &mut ss as *mut libc::sockaddr_storage as *mut libc::sockaddr_in;
                unsafe {
                    (*sin).sin_family = libc::AF_INET as libc::sa_family_t;
                    (*sin).sin_port = port.to_be();
                    (*sin).sin_addr.s_addr = u32::from_ne_bytes(ip);
                }
                (ss, size_of::<libc::sockaddr_in>() as libc::socklen_t)
            }
            Addr::V6(ip, port) => {
                let sin6 = &mut ss as *mut libc::sockaddr_storage as *mut libc::sockaddr_in6;
                unsafe {
                    (*sin6).sin6_family = libc::AF_INET6 as libc::sa_family_t;
                    (*sin6).sin6_port = port.to_be();
                    (*sin6).sin6_addr.s6_addr = ip;
                }
                (ss, size_of::<libc::sockaddr_in6>() as libc::socklen_t)
            }
        }
    }
}

pub fn bind(fd: c_int, a: Addr) -> Result<(), Errno> {
    let (ss, l) = a.raw();
    let p = &ss as *const libc::sockaddr_storage as *const libc::sockaddr;
    cvt(unsafe { libc::bind(fd, p, l) }).map(|_| ())
}

pub fn connect(fd: c_int, a: Addr) -> Result<(), Errno> {
    let (ss, l) = a.raw();
    let p = &ss as *const libc::sockaddr_storage as *const libc::sockaddr;
    cvt(unsafe { libc::connect(fd, p, l) }).map(|_| ())
}

pub fn sendto(fd: c_int, buf: &[u8], a: Addr) -> Result<usize, Errno> {
    let (ss, l) = a.raw();
    let p = &ss as *const libc::sockaddr_storage as *const libc::sockaddr;
    cvt_s(unsafe { libc::sendto(fd, buf.as_ptr() as *const c_void, buf.len(), 0, p, l) })
}

pub fn local_port(fd: c_int) -> Result<u16, Errno> {
    let mut ss: libc::sockaddr_storage = unsafe { zeroed() };
    let mut l = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    let p = &mut ss as *mut libc::sockaddr_storage as *mut libc::sockaddr;
    cvt(unsafe { libc::getsockname(fd, p, &mut l) })?;
    if ss.ss_family as c_int == libc::AF_INET {
        let sin = unsafe { &*(&ss as *const libc::sockaddr_storage as *const libc::sockaddr_in) };
        Ok(u16::from_be(sin.sin_port))
    } else {
        let sin6 = unsafe { &*(&ss as *const libc::sockaddr_storage as *const libc::sockaddr_in6) };
        Ok(u16::from_be(sin6.sin6_port))
    }
}

/// One UDP send with a per-call UDP_SEGMENT control message.
pub fn send_gso(fd: c_int, buf: &[u8], gso: u16, to: Option<Addr>) -> Result<usize, Errno> {
    let mut iov = libc::iovec {
        iov_base: buf.as_ptr() as *mut c_void,
        iov_len: buf.len(),
    };
    let mut cbuf = [0u64; 4];
    let raw = to.map(|a| a.raw());
    let mut msg: libc::msghdr = unsafe { zeroed() };
    if let Some((ss, l)) = &raw {
        msg.msg_name = ss as *const libc::sockaddr_storage as *mut c_void;
        msg.msg_namelen = *l;
    }
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.as_mut_ptr() as *mut c_void;
    msg.msg_controllen = unsafe { libc::CMSG_SPACE(2) } as _;
    unsafe {
        let c = libc::CMSG_FIRSTHDR(&msg);
        (*c).cmsg_level = SOL_UDP;
        (*c).cmsg_type = UDP_SEGMENT;
        (*c).cmsg_len = libc::CMSG_LEN(2) as _;
        std::ptr::write_unaligned(libc::CMSG_DATA(c) as *mut u16, gso);
    }
    cvt_s(unsafe { libc::sendmsg(fd, &msg, 0) })
}

/// The UDP_GRO segment size carried in a received message's control data.
pub fn gro_size(msg: &libc::msghdr) -> Option<u16> {
    let mut out = None;
    unsafe {
        let mut c = libc::CMSG_FIRSTHDR(msg);
        while !c.is_null() {
            if (*c).cmsg_level == SOL_UDP && (*c).cmsg_type == UDP_GRO {
                out = Some(std::ptr::read_unaligned(libc::CMSG_DATA(c) as *const c_int) as u16);
            }
            c = libc::CMSG_NXTHDR(msg, c);
        }
    }
    out
}

pub struct Rx {
    pub len: usize,
    pub gro: Option<u16>,
    pub trunc: bool,
}

/// One recvmsg, returning the length and any UDP_GRO segment size.
pub fn recv_gro(fd: c_int, buf: &mut [u8], flags: c_int) -> Result<Rx, Errno> {
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr() as *mut c_void,
        iov_len: buf.len(),
    };
    let mut cbuf = [0u64; 8];
    let mut msg: libc::msghdr = unsafe { zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf.as_mut_ptr() as *mut c_void;
    msg.msg_controllen = 64;
    let n = cvt_s(unsafe { libc::recvmsg(fd, &mut msg, flags) })?;
    Ok(Rx {
        len: n,
        gro: gro_size(&msg),
        trunc: msg.msg_flags & libc::MSG_TRUNC != 0,
    })
}

/// struct ifreq: a 16-byte name and a 24-byte union, kept as raw bytes.
#[repr(C)]
pub struct IfReq {
    pub name: [u8; 16],
    pub data: [u8; 24],
}

impl IfReq {
    pub fn new(name: &str) -> IfReq {
        let mut r = IfReq {
            name: [0; 16],
            data: [0; 24],
        };
        r.name[..name.len()].copy_from_slice(name.as_bytes());
        r
    }
    fn set_sin(&mut self, ip: [u8; 4]) {
        self.data[0..2].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
        self.data[4..8].copy_from_slice(&ip);
    }
}

#[repr(C)]
struct In6IfReq {
    addr: [u8; 16],
    prefixlen: u32,
    ifindex: c_int,
}

fn ctl(domain: c_int) -> Result<Fd, String> {
    socket(domain, libc::SOCK_DGRAM).map_err(|e| format!("control socket: {e}"))
}

pub fn set_mtu(name: &str, mtu: i32) -> Result<(), String> {
    let s = ctl(libc::AF_INET)?;
    let mut r = IfReq::new(name);
    r.data[0..4].copy_from_slice(&mtu.to_ne_bytes());
    ioctl_ptr(s.0, SIOCSIFMTU, &mut r).map_err(|e| format!("SIOCSIFMTU {name} {mtu}: {e}"))?;
    Ok(())
}

pub fn set_up(name: &str) -> Result<(), String> {
    let s = ctl(libc::AF_INET)?;
    let mut r = IfReq::new(name);
    ioctl_ptr(s.0, SIOCGIFFLAGS, &mut r).map_err(|e| format!("SIOCGIFFLAGS {name}: {e}"))?;
    let flags =
        i16::from_ne_bytes([r.data[0], r.data[1]]) | (libc::IFF_UP | libc::IFF_RUNNING) as i16;
    r.data[0..2].copy_from_slice(&flags.to_ne_bytes());
    ioctl_ptr(s.0, SIOCSIFFLAGS, &mut r).map_err(|e| format!("SIOCSIFFLAGS {name} up: {e}"))?;
    Ok(())
}

pub fn set_ipv4(name: &str, ip: [u8; 4], prefix: u32) -> Result<(), String> {
    let s = ctl(libc::AF_INET)?;
    let mut r = IfReq::new(name);
    r.set_sin(ip);
    ioctl_ptr(s.0, SIOCSIFADDR, &mut r).map_err(|e| format!("SIOCSIFADDR {name}: {e}"))?;
    let mask = (u32::MAX << (32 - prefix)).to_be_bytes();
    let mut r = IfReq::new(name);
    r.set_sin(mask);
    ioctl_ptr(s.0, SIOCSIFNETMASK, &mut r).map_err(|e| format!("SIOCSIFNETMASK {name}: {e}"))?;
    Ok(())
}

pub fn ifindex(name: &str) -> Result<c_int, String> {
    let s = ctl(libc::AF_INET)?;
    let mut r = IfReq::new(name);
    ioctl_ptr(s.0, SIOCGIFINDEX, &mut r).map_err(|e| format!("SIOCGIFINDEX {name}: {e}"))?;
    Ok(c_int::from_ne_bytes([
        r.data[0], r.data[1], r.data[2], r.data[3],
    ]))
}

pub fn set_ipv6(name: &str, ip: [u8; 16], prefix: u32) -> Result<(), String> {
    let s = ctl(libc::AF_INET6)?;
    let mut r = In6IfReq {
        addr: ip,
        prefixlen: prefix,
        ifindex: ifindex(name)?,
    };
    ioctl_ptr(s.0, SIOCSIFADDR, &mut r).map_err(|e| format!("SIOCSIFADDR (IPv6) {name}: {e}"))?;
    Ok(())
}

fn cstr(a: &[libc::c_char]) -> String {
    let b: Vec<u8> = a
        .iter()
        .take_while(|&&c| c != 0)
        .map(|&c| c as u8)
        .collect();
    String::from_utf8_lossy(&b).into_owned()
}

/// (sysname, release, version, machine). The node name is never read.
pub fn uname() -> (String, String, String, String) {
    let mut u: libc::utsname = unsafe { zeroed() };
    unsafe { libc::uname(&mut u) };
    (
        cstr(&u.sysname),
        cstr(&u.release),
        cstr(&u.version),
        cstr(&u.machine),
    )
}
