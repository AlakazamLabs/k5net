//! Linux: the TUN device, the UDP sockets, and routes and network-change events by
//! rtnetlink ([`route`]).

pub mod route;
pub(crate) mod sys;
pub mod tun;
pub mod udp;

pub use route::Monitor;
pub use tun::{
    Offloads, Qdisc, Tun, TunQueue, TunStats, link_flags, link_index, link_mtu, link_tx_queue_len,
};
pub use udp::{Buffers, GSO_MAX_BYTES, GSO_MAX_SEGMENTS, SendReport, Udp, UdpOptions, UdpStats};

/// The host's IP forwarding switches, `net.ipv4.ip_forward` and
/// `net.ipv6.conf.all.forwarding`, read from `/proc/sys` (nothing is set): see
/// [`crate::forwarding`].
pub fn ip_forwarding() -> std::io::Result<crate::forwarding::Forwarding> {
    crate::forwarding::read_proc(std::path::Path::new("/proc/sys"))
}

/// Fills `buf` from the kernel's random number generator (`getrandom(2)`).
pub fn os_random(buf: &mut [u8]) -> std::io::Result<()> {
    sys::getrandom(buf)
}

/// Waits until one of `fds` (at most 8) is readable or `timeout_ms` milliseconds have
/// passed (negative: no limit), with poll(2). True if one is readable.
pub fn wait_readable(
    fds: &[std::os::fd::BorrowedFd<'_>],
    timeout_ms: i32,
) -> std::io::Result<bool> {
    sys::poll_readable(fds, timeout_ms)
}

/// Waits until one of `read` is readable or one of `write` is writable (at most 8 in
/// all), or `timeout_ms` milliseconds have passed (negative: no limit), with poll(2).
/// True if one is ready. The data loop waits on its full socket for writing this way,
/// rather than trying the send again and again.
pub fn wait_ready(
    read: &[std::os::fd::BorrowedFd<'_>],
    write: &[std::os::fd::BorrowedFd<'_>],
    timeout_ms: i32,
) -> std::io::Result<bool> {
    sys::poll_ready(read, write, timeout_ms)
}

/// Every IPv4 and IPv6 interface address with its prefix length (`getifaddrs(3)`):
/// what the path manager's private-range rule asks of a local address (paths §7.1,
/// ).
pub fn prefix_lengths() -> std::io::Result<Vec<(std::net::IpAddr, u8)>> {
    sys::prefix_lengths()
}

/// `CLOCK_MONOTONIC` now, which every network namespace of the machine shares: for
/// timing one packet between two namespaces (the host tests' one-way delays).
pub fn monotonic() -> std::io::Result<std::time::Duration> {
    sys::monotonic()
}

/// The continuous clock now (`CLOCK_BOOTTIME`): monotonic, and counting the time the
/// machine was suspended, as K5P §5 asks of every timer (`std::time::Instant` is
/// `CLOCK_MONOTONIC` on Linux, which stops while suspended). Its zero is the boot.
///
/// # Panics
///
/// If the kernel refuses `CLOCK_BOOTTIME` (every kernel since 2.6.39 has it).
pub fn continuous() -> std::time::Duration {
    sys::continuous().expect("clock_gettime(CLOCK_BOOTTIME)")
}

/// The CPU time the calling thread has used so far (`CLOCK_THREAD_CPUTIME_ID`).
pub fn thread_cpu_time() -> std::io::Result<std::time::Duration> {
    sys::thread_cpu_time()
}
