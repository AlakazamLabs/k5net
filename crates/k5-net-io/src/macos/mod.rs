//! macOS: the utun device ([`Utun`]), UDP sockets with `sendmsg_x` and `recvmsg_x`
//! ([`Udp`]), "don't fragment" on a socket (`spec/k5p-paths-v1.md` §8), routes and
//! network-change events by a `PF_ROUTE` socket ([`route`]), and the operating system's
//! randomness.
//!
//! Both give the data loop the interface Linux's do: a [`Utun`] is a
//! [`PacketSource`](crate::PacketSource) and a [`PacketSink`](crate::PacketSink) that
//! hands over and takes packets with a zero virtio header in front (utun has no
//! offloads, so every packet is whole and nothing is coalesced), and a [`Udp`] sends a
//! [`TxBatch`](crate::TxBatch) and fills an [`RxBatch`](crate::RxBatch) as
//! `linux::Udp` does, packet at a time where Linux has GSO and GRO.
//!
//! **"Don't fragment"**, the two states of [`Df`]:
//!
//! - **IPv4:** `IP_DONTFRAG` on or off. It is a socket option only: macOS has no
//!   control message that sets DF on one IPv4 datagram.
//! - **IPv6:** [`Df::Set`] is `IPV6_DONTFRAG = 1` with `IPV6_USE_MIN_MTU = 0`; [`Df::Clear`]
//!   is `IPV6_DONTFRAG = 0` with `IPV6_USE_MIN_MTU = 1`, so the kernel fragments at the
//!   source to 1280 bytes, the size every IPv6 link carries. Both are RFC 3542 options,
//!   which a sender may also give per datagram as control messages: macOS accepts them
//!   that way (`ipv6_states_and_per_datagram_options_are_accepted`). The sockets here
//!   don't: they switch the socket options, for both families alike (see [`udp`]). Their
//!   effect on the wire is not shown by any test in the normal gate (see that test);
//!   the host tests check it.
//!
//! The values of the options are those of `<netinet/in.h>` and `<netinet6/in6.h>`, named
//! here because not every one is in the `libc` crate for this target.

pub mod route;
pub(crate) mod sys;
pub mod udp;
pub mod utun;

use std::io;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::os::fd::{AsRawFd, BorrowedFd};

use libc::c_int;

use crate::batch::Df;

pub use route::Monitor;
pub use udp::{Buffers, SendReport, SetupWarning, Udp, UdpOptions, UdpStats, X_MAX};
pub use utun::{
    IN6_IFF_UNUSABLE, Utun, UtunStats, ipv4_addr, ipv6_addr_flags, link_flags, link_mtu,
};

/// `IP_DONTFRAG`, `<netinet/in.h>`.
pub const IP_DONTFRAG: c_int = 28;
/// `IPV6_USE_MIN_MTU`, `<netinet6/in6.h>`.
pub const IPV6_USE_MIN_MTU: c_int = 42;
/// `IPV6_DONTFRAG`, `<netinet6/in6.h>`.
pub const IPV6_DONTFRAG: c_int = 62;

/// `IPCTL_FORWARDING`, `<netinet/in.h>`: `net.inet.ip.forwarding` is
/// `CTL_NET.PF_INET.IPPROTO_IP.IPCTL_FORWARDING`.
pub const IPCTL_FORWARDING: c_int = 1;
/// `IPV6CTL_FORWARDING`, `<netinet6/in6.h>`: `net.inet6.ip6.forwarding` is
/// `CTL_NET.PF_INET6.IPPROTO_IPV6.IPV6CTL_FORWARDING`.
pub const IPV6CTL_FORWARDING: c_int = 1;

/// The host's IP forwarding switches, `net.inet.ip.forwarding` and
/// `net.inet6.ip6.forwarding`, read by number with `sysctl` (nothing is set): see
/// [`crate::forwarding`].
pub fn ip_forwarding() -> io::Result<crate::forwarding::Forwarding> {
    use crate::forwarding::switch_from_int;
    let v4 = sys::sysctl_read(&[
        libc::CTL_NET,
        libc::PF_INET,
        libc::IPPROTO_IP,
        IPCTL_FORWARDING,
    ])?;
    let v6 = sys::sysctl_read(&[
        libc::CTL_NET,
        libc::PF_INET6,
        libc::IPPROTO_IPV6,
        IPV6CTL_FORWARDING,
    ])?;
    Ok(crate::forwarding::Forwarding {
        v4: switch_from_int(&v4)?,
        v6: switch_from_int(&v6)?,
    })
}

/// Fills `buf` from the kernel's random number generator, `getentropy(2)`, 256 bytes at
/// a time (its limit).
pub fn os_random(buf: &mut [u8]) -> io::Result<()> {
    sys::getentropy(buf)
}

/// Waits until one of `fds` (at most 8) is readable or `timeout_ms` milliseconds have
/// passed (negative: no limit), with poll(2). True if one is readable.
pub fn wait_readable(fds: &[BorrowedFd<'_>], timeout_ms: i32) -> io::Result<bool> {
    sys::poll_readable(fds, timeout_ms)
}

/// Waits until one of `read` is readable or one of `write` is writable (at most 8 in
/// all), or `timeout_ms` milliseconds have passed (negative: no limit), with poll(2).
/// True if one is ready. The data loop waits on its full socket for writing this way,
/// rather than trying the send again and again.
pub fn wait_ready(
    read: &[BorrowedFd<'_>],
    write: &[BorrowedFd<'_>],
    timeout_ms: i32,
) -> io::Result<bool> {
    sys::poll_ready(read, write, timeout_ms)
}

/// A kqueue that waits for any of a fixed set of descriptors to be readable: the same
/// question as [`wait_readable`], with the descriptors registered once rather than at
/// each wait (poll(2) on macOS registers and removes a kernel event for each descriptor
/// at every call).
pub struct Waiter {
    kq: std::os::fd::OwnedFd,
}

impl Waiter {
    /// A kqueue watching `fds` (at most 8) for reading, level-triggered.
    pub fn new(fds: &[BorrowedFd<'_>]) -> io::Result<Waiter> {
        let kq = sys::kqueue()?;
        sys::kqueue_add_read(&kq, fds)?;
        Ok(Waiter { kq })
    }

    /// Waits until one of the descriptors is readable or `timeout_ms` milliseconds have
    /// passed (negative: no limit). True if one is readable.
    pub fn wait(&self, timeout_ms: i32) -> io::Result<bool> {
        sys::kqueue_wait(&self.kq, timeout_ms)
    }
}

/// Puts the calling thread in QoS class user-interactive, which on Apple silicon makes
/// the scheduler prefer the performance cores for it.
pub fn set_thread_qos_interactive() -> io::Result<()> {
    sys::set_qos_class_self(sys::QOS_CLASS_USER_INTERACTIVE)
}

/// Every interface, with each of its IPv4 and IPv6 addresses (`getifaddrs(3)`); an
/// interface with no IP address appears once, with `None`.
pub fn interfaces() -> io::Result<Vec<(String, Option<IpAddr>)>> {
    sys::interfaces()
}

/// Every IPv4 and IPv6 interface address with its prefix length (`getifaddrs(3)`):
/// what the path manager's private-range rule asks of a local address (paths §7.1,
/// ).
pub fn prefix_lengths() -> io::Result<Vec<(IpAddr, u8)>> {
    sys::prefix_lengths()
}

/// The continuous clock now (`mach_continuous_time`): monotonic, and counting the time
/// the machine was asleep, as K5P §5 asks of every timer (`std::time::Instant` is
/// `CLOCK_UPTIME_RAW` on macOS, which stops while asleep). Its zero is the boot.
///
/// # Panics
///
/// If `mach_timebase_info` fails, which it doesn't on any supported system.
pub fn continuous() -> std::time::Duration {
    sys::continuous().expect("mach_continuous_time")
}

/// The CPU time the calling thread has used so far.
pub fn thread_cpu_time() -> io::Result<std::time::Duration> {
    sys::thread_cpu_time()
}

/// The process's resident memory in bytes, and the CPU time all its threads have used
/// (for soak tests: macOS has no `/proc`).
pub fn task_usage() -> io::Result<(u64, std::time::Duration)> {
    sys::task_usage()
}

/// The process's physical footprint in bytes: its dirty memory, what the system charges
/// it for (for soak tests: memory the allocator keeps clean for reuse is not in it, as it
/// is in the resident size).
pub fn phys_footprint() -> io::Result<u64> {
    sys::phys_footprint()
}

/// True if this process runs as root, which making a utun needs.
pub fn is_root() -> bool {
    sys::is_root()
}

/// The index of interface `name`, or an error of kind `NotFound`.
pub fn if_index(name: &str) -> io::Result<u32> {
    sys::if_index(name)
}

/// Scopes a socket to one interface (`IP_BOUND_IF` or `IPV6_BOUND_IF`): what it sends
/// leaves by that interface, whatever the routing table says. For the host tests, which
/// run two utuns on one machine.
pub fn bind_to_interface(sock: &impl AsRawFd, v6: bool, index: u32) -> io::Result<()> {
    let index = c_int::try_from(index).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    if v6 {
        sys::setsockopt_int(sock, libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF, index)
    } else {
        sys::setsockopt_int(sock, libc::IPPROTO_IP, libc::IP_BOUND_IF, index)
    }
}

/// A TCP connection to `to` from a socket scoped to interface `index` before it
/// connects ([`bind_to_interface`]); blocking, as `std` makes it.
pub fn tcp_connect_bound(to: SocketAddr, index: u32) -> io::Result<TcpStream> {
    let fam = if to.is_ipv6() {
        libc::AF_INET6
    } else {
        libc::AF_INET
    };
    let fd = sys::socket(fam, libc::SOCK_STREAM, 0)?;
    bind_to_interface(&fd, to.is_ipv6(), index)?;
    sys::connect(&fd, &to)?;
    Ok(TcpStream::from(fd))
}

/// Puts a UDP socket of the given family in a "don't fragment" state (module
/// documentation).
pub fn set_df(sock: &impl AsRawFd, v6: bool, df: Df) -> io::Result<()> {
    if v6 {
        match df {
            Df::Set => {
                sys::setsockopt_int(sock, libc::IPPROTO_IPV6, IPV6_USE_MIN_MTU, 0)?;
                sys::setsockopt_int(sock, libc::IPPROTO_IPV6, IPV6_DONTFRAG, 1)
            }
            Df::Clear => {
                sys::setsockopt_int(sock, libc::IPPROTO_IPV6, IPV6_DONTFRAG, 0)?;
                sys::setsockopt_int(sock, libc::IPPROTO_IPV6, IPV6_USE_MIN_MTU, 1)
            }
        }
    } else {
        let on = c_int::from(df == Df::Set);
        sys::setsockopt_int(sock, libc::IPPROTO_IP, IP_DONTFRAG, on)
    }
}

/// The socket's "don't fragment" state as the kernel reports it, or `None` if its
/// options are not one of the two states.
pub fn df(sock: &impl AsRawFd, v6: bool) -> io::Result<Option<Df>> {
    Ok(if v6 {
        let dontfrag = sys::getsockopt_int(sock, libc::IPPROTO_IPV6, IPV6_DONTFRAG)?;
        let min = sys::getsockopt_int(sock, libc::IPPROTO_IPV6, IPV6_USE_MIN_MTU)?;
        match (dontfrag, min) {
            (1, 0) => Some(Df::Set),
            (0, 1) => Some(Df::Clear),
            _ => None,
        }
    } else {
        match sys::getsockopt_int(sock, libc::IPPROTO_IP, IP_DONTFRAG)? {
            0 => Some(Df::Clear),
            _ => Some(Df::Set),
        }
    })
}

#[cfg(test)]
mod tests {
    use std::net::UdpSocket;

    use super::*;

    #[test]
    fn os_random_fills_every_byte() {
        let (mut a, mut b) = ([0u8; 1000], [0u8; 1000]);
        os_random(&mut a).unwrap();
        os_random(&mut b).unwrap();
        assert_ne!(a, b);
        assert!(a.chunks(50).all(|c| c.iter().any(|x| *x != 0)));
    }

    /// The options read back as the state they were put in, both families, both ways.
    #[test]
    fn the_two_states_read_back() {
        for v6 in [false, true] {
            let a = UdpSocket::bind(if v6 { "[::1]:0" } else { "127.0.0.1:0" }).unwrap();
            for df_want in [Df::Set, Df::Clear, Df::Set] {
                set_df(&a, v6, df_want).unwrap();
                assert_eq!(df(&a, v6).unwrap(), Some(df_want), "v6={v6}");
            }
        }
    }

    /// A socket scoped to the loopback interface still reaches a listener on loopback,
    /// both families; a bad index is refused.
    #[test]
    fn a_connection_scoped_to_an_interface_goes_through_it() {
        let lo = if_index("lo0").unwrap();
        for at in ["127.0.0.1:0", "[::1]:0"] {
            let l = std::net::TcpListener::bind(at).unwrap();
            let t = tcp_connect_bound(l.local_addr().unwrap(), lo).unwrap();
            let (_p, from) = l.accept().unwrap();
            assert_eq!(from, t.local_addr().unwrap());
            let u = UdpSocket::bind(at).unwrap();
            bind_to_interface(&u, at.starts_with('['), lo).unwrap();
        }
        let u = UdpSocket::bind("127.0.0.1:0").unwrap();
        assert!(bind_to_interface(&u, false, u32::MAX).is_err());
    }
}
