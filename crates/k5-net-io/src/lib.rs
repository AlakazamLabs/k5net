//! Batched packet I/O for k5net: Linux TUN and UDP, macOS utun and UDP.
//!
//! > Experimental. K5P is a new protocol that has not had an outside security review.
//! > Don't rely on it to protect anything that matters until it has.
//!
//! This crate moves bytes between a TUN device and UDP sockets, in batches, with the
//! kernel's offloads where it has them. It knows nothing of K5P: its API takes and gives
//! byte buffers, with room left before and after each packet for a caller's header and
//! tag.
//!
//! - [`vnet`]: the `virtio_net_hdr` of a TUN opened with `IFF_VNET_HDR`.
//! - [`split`]: cutting TSO and USO super-packets into packets, and completing partial
//!   checksums.
//! - [`gro`]: coalescing received packets into super-packets for the TUN.
//! - [`batch`]: the fixed buffers of one lane, and the write path. Each packet carries its
//!   outer TOS or traffic class both ways (ECN, RFC 6040): `TxBatch::set_tos`,
//!   `RxBatch::tos`.
//! - `linux` (Linux only): the TUN device with its offloads negotiated, and UDP sockets
//!   with GSO and GRO or the `sendmmsg`/`recvmmsg` fallback, sending each packet with the
//!   "don't fragment" need it carries ([`Df`]).
//! - `macos` (macOS only): the utun device, and UDP sockets with `sendmsg_x` and
//!   `recvmsg_x` or the plain `sendmsg`/`recvmsg` fallback, behind the same batch API
//!   (packet at a time where Linux has offloads), with the same "don't fragment" needs.
//! - `os_random`, `wait_readable` and `wait_ready` in either: the kernel's random number generator,
//!   and poll(2).
//! - [`bsd`]: the byte layouts the macOS code reads (the utun's family prefix, BSD
//!   socket addresses, a receive cut short), as plain code.
//! - [`route`]: routes, prefixes, the clash rule, and the coalesced set of network
//!   changes an event socket yields; [`netlink`] (Linux) and [`pfroute`] (macOS): the
//!   kernel's routing messages, built and parsed as plain code. The system calls are in
//!   `linux::route` (rtnetlink) and `macos::route` (`PF_ROUTE` and `sysctl`): adding and
//!   removing a route through the tunnel, reading the table, and an event socket
//!   (`Monitor`) for the data loop's poll(2).
//! - [`csum`] and [`ip`]: the Internet checksum and IP lengths.
//! - [`forwarding`]: the host's IP forwarding switches, read and never set (policy §3.3):
//!   `linux::ip_forwarding` (procfs) and `macos::ip_forwarding` (two `sysctl` reads).
//! - [`lend`]: helper threads made once that work on data the caller lends them for one
//!   call (the data loop's elephant splitting: one batch sealed by several cores).
//! - `process` (Linux and macOS): the user the process runs as and the user at the other
//!   end of a Unix socket, `SIGTERM` and `SIGINT` as bytes on a pipe, and on Linux the
//!   capability sets (the daemon's, `k5-net`).
//! - `tty` (Linux and macOS): a line read from a prompt that does not echo it (`k5net
//!   join`'s join line).
//!
//! The first four, [`bsd`], [`route`], [`netlink`] and [`pfroute`] are plain code with no
//! system calls, and build everywhere.
//!
//! # `unsafe`
//!
//! This is one of the two k5net crates where `unsafe` code is allowed (the other is
//! `k5-enclave`, on macOS only), for system calls that have no safe wrapper, and for one
//! thing safe Rust can't do cheaply enough: lending a borrow to a thread made once. Every
//! `unsafe` item is in `linux/sys.rs`, `macos/sys.rs`, `fdpass.rs`, `process.rs` or
//! `lend.rs` (`docs/unsafe.md` lists each one). **`lend.rs`** ([`lend`]) is the data loop's helper pool: its threads are
//! made once, because `std::thread::scope`, the safe way to lend a borrow to a thread,
//! spawns a thread and allocates at every call, which is too costly at every batch. Its
//! three items and the tests that exercise them are listed in its own documentation.
//! Every `unsafe` block in `linux/sys.rs` or `macos/sys.rs` is behind a safe
//! function that builds each pointer it passes from borrows that outlive the call, and
//! carries a `// SAFETY:` comment. Inside an `unsafe fn`, each unsafe operation still needs its own
//! block (there is no `unsafe fn` here). The blocks and their tests:
//!
//! | Function | System call | Tested by |
//! |---|---|---|
//! | `socket` | `socket`, and `OwnedFd::from_raw_fd` on its result | every UDP test |
//! | `setsockopt_int` | `setsockopt` | `sockets_start_with_dont_fragment_and_are_one_family`, `an_ipv6_fragment_size_of_1280_holds_under_probe`, UDP loopback tests |
//! | `getsockopt_int` | `getsockopt` | `sockets_start_with_dont_fragment_and_are_one_family`, `dont_fragment_follows_each_packet_and_switches_only_when_it_changes` |
//! | `bind` | `bind` | every UDP test |
//! | `local_addr` | `getsockname` | `sockets_start_with_dont_fragment_and_are_one_family` |
//! | `empty_msghdr` | `mem::zeroed::<msghdr>` | every send and receive |
//! | `send_segments` | `sendmsg`, with `UDP_SEGMENT` and an `IP_TOS` or `IPV6_TCLASS` control message, either, or neither | UDP loopback tests (GSO, `send_to`); `tos_arrives_per_packet_with_and_without_gso_and_gro` |
//! | `sendmmsg` | `sendmmsg`, a TOS control message per message that has one | UDP loopback tests (fallback forced); `tos_arrives_per_packet_with_and_without_gso_and_gro` |
//! | `recvmmsg` | `recvmmsg` (each message's control buffer carries `UDP_GRO` and the TOS) | UDP loopback tests (GRO and plain); `tos_arrives_per_packet_with_and_without_gso_and_gro` |
//! | `ioctl_ifreq` | `TUNSETIFF`, `SIOCGIFNAME`, `SIOC[GS]IFFLAGS`, `SIOCSIFADDR`, `SIOCSIFNETMASK`, `SIOC[GS]IFMTU`, `SIOCGIFINDEX` | `link_reads_by_ioctl_see_the_loopback_device` (the reads, `SIOCGIFNAME` and `SIOCGIFINDEX`); host TUN tests (`host-tun-tests`) |
//! | `recv` | `recv`, with `MSG_TRUNC` (the netlink sockets of `linux::route`) | `recv_reports_the_real_length`; every test of `linux::route` |
//! | `ioctl_set_addr6` | `SIOCSIFADDR` on an IPv6 socket | host TUN tests |
//! | `tun_features` | `TUNGETFEATURES` | host TUN tests |
//! | `tun_set_offload` | `TUNSETOFFLOAD` | host TUN tests; the fallback ladder by `negotiate`'s unit tests |
//! | `tun_vnet_hdr_size` | `TUNSETVNETHDRSZ`, `TUNGETVNETHDRSZ` | host TUN tests |
//! | `getrandom` | `getrandom` | `getrandom_fills_every_byte` |
//! | `poll_readable`, `poll_ready` | `poll` | `poll_sees_a_datagram_arrive`, `poll_sees_a_full_socket_become_writable` |
//! | `bind_netlink` | `bind` with a `sockaddr_nl` of port id 0 (the event socket: without it, no event arrives) | `a_netlink_socket_has_a_port_only_once_bound`, `the_event_socket_is_bound_to_a_port_of_its_own` |
//! | `netlink_port` | `getsockname` into a `sockaddr_nl` | `a_netlink_socket_has_a_port_only_once_bound` |
//! | `interfaces` | `getifaddrs`, reading its list, `freeifaddrs` | `interfaces_list_loopback`, `real_link_and_address_messages_parse_as_events_and_agree_with_getifaddrs` |
//! | `prefix_lengths` | `getifaddrs`, reading each entry's address and netmask, `freeifaddrs` | `loopback_has_its_prefix_lengths` |
//! | `thread_cpu_time` | `clock_gettime(CLOCK_THREAD_CPUTIME_ID)` | `thread_cpu_time_moves_with_work_and_not_with_sleep` |
//! | `continuous` | `clock_gettime(CLOCK_BOOTTIME)` | `the_continuous_clock_is_monotonic_and_keeps_pace_while_awake` (`tests/clock.rs`) |
//! | `geteuid` | `geteuid` | `the_peer_of_a_socket_pair_is_this_process` |
//! | `peer_uid` | `getsockopt(SO_PEERCRED)` into a `ucred` | `the_peer_of_a_socket_pair_is_this_process` |
//! | `pipe` | `pipe2(O_NONBLOCK \| O_CLOEXEC)`, `OwnedFd::from_raw_fd` on both ends | `a_signal_arrives_as_a_byte_and_a_second_install_is_refused` (`tests/signals.rs`) |
//! | `on_signal`, `install_signal_pipe` | the handler's `write(2)` and its saved `errno`; `sigemptyset`, `sigaction` | `a_signal_arrives_as_a_byte_and_a_second_install_is_refused` |
//! | `capget`, `capset` | `capget`, `capset` (version 3) | `narrowing_leaves_only_what_was_kept` |
//! | `prctl` | `PR_SET_NO_NEW_PRIVS`, `PR_CAPBSET_DROP`, `PR_CAP_AMBIENT` | `narrowing_leaves_only_what_was_kept` |
//! | `tc_get`, `tc_set` | `tcgetattr`, `tcsetattr(TCSANOW)` (and `mem::zeroed::<termios>`) | `a_line_read_from_the_prompt_is_not_echoed_and_the_terminal_is_restored`, `a_file_that_is_no_terminal_is_refused` (`tty`) |
//! | `hidden_arm`, `hidden_disarm`, `on_hidden_signal`, `SavedTermios` | `sigaction` for `SIGINT`, `SIGTERM`, `SIGHUP`, `SIGQUIT` (the old actions kept and put back), `sigemptyset`, `mem::zeroed::<sigaction>`; in the handler `tcsetattr`, `sigaction(SIG_DFL)` and `raise`; the settings in a static, written before the descriptor is published (`unsafe impl Sync`) | `a_signal_during_the_read_puts_the_terminal_back_and_still_ends_the_process`, `a_line_read_from_the_prompt_is_not_echoed_and_the_terminal_is_restored` (`tty`) |
//! | `open_pty` (tests only) | `posix_openpt`, `OwnedFd::from_raw_fd` on its result, `grantpt`, `unlockpt`, `ptsname_r` | `a_line_read_from_the_prompt_is_not_echoed_and_the_terminal_is_restored` |
//!
//! And in `macos/sys.rs`:
//!
//! | Function | System call | Tested by |
//! |---|---|---|
//! | `getentropy` | `getentropy` | `getentropy_fills_every_byte`, `os_random_fills_every_byte` |
//! | `socket` | `socket`, `OwnedFd::from_raw_fd` on its result, `fcntl(F_SETFD)` | `a_socket_is_close_on_exec_binds_and_connects`; every UDP test |
//! | `set_nonblocking`, `is_nonblocking`, `is_cloexec` | `fcntl(F_GETFL, F_SETFL, F_GETFD)` | `a_socket_is_close_on_exec_binds_and_connects` |
//! | `is_root` | `geteuid` | `the_utun_control_is_found_and_unprivileged_connect_is_refused`, `opening_without_root_is_refused` |
//! | `poll_readable`, `poll_ready` | `poll` | `poll_sees_a_datagram_arrive`, `poll_sees_a_full_socket_become_writable` |
//! | `setsockopt_int`, `getsockopt_int` | `setsockopt`, `getsockopt` | `the_two_states_read_back`, `the_probe_finds_both_calls_and_sockets_use_them` |
//! | `bind`, `local_addr` | `bind`, `getsockname` | `a_socket_is_close_on_exec_binds_and_connects`; every UDP test |
//! | `connect` | `connect` | `a_socket_is_close_on_exec_binds_and_connects`, `a_connection_scoped_to_an_interface_goes_through_it` |
//! | `if_index` | `if_nametoindex` | `a_socket_is_close_on_exec_binds_and_connects` |
//! | `if_name` | `if_indextoname` | `names_come_back_from_indexes_and_sysctl_reads`; `the_table_is_read_without_root` |
//! | `sysctl_read` | `sysctl` (two reads: the size, then the data; nothing set) | `names_come_back_from_indexes_and_sysctl_reads`; `the_table_is_read_without_root` (`NET_RT_DUMP`); `this_hosts_switches_are_read_on_macos` (the two forwarding switches) |
//! | `empty_msghdr` | `mem::zeroed::<msghdr>` | every plain send and receive |
//! | `sendmsg_to` | `sendmsg`, with an `IP_TOS` or `IPV6_TCLASS` control message or none | `the_batched_calls_move_datagrams_with_their_addresses`; UDP loopback tests (fallback forced); the probe; `tos_arrives_per_packet_through_the_batched_and_plain_calls` |
//! | `recvmsg_one` | `recvmsg`, with a control buffer | `the_batched_calls_move_datagrams_with_their_addresses`; UDP loopback tests (fallback forced); the probe; `tos_arrives_per_packet_through_the_batched_and_plain_calls` |
//! | `send_x` | `sendmsg_x` (private; declared from the XNU sources), a TOS control message per message that has one | `the_batched_calls_move_datagrams_with_their_addresses`; the probe; UDP loopback tests; `tos_arrives_per_packet_through_the_batched_and_plain_calls` |
//! | `recv_x` | `recvmsg_x` (private; declared from the XNU sources), a control buffer per message | `the_batched_calls_move_datagrams_with_their_addresses`; the probe; UDP loopback tests; `tos_arrives_per_packet_through_the_batched_and_plain_calls` |
//! | `ctl_info` | `CTLIOCGINFO` | `the_utun_control_is_found_and_unprivileged_connect_is_refused` |
//! | `connect_ctl` | `connect` on a `PF_SYSTEM` socket | `the_utun_control_is_found_and_unprivileged_connect_is_refused` (refused); host utun tests (`host-tun-tests`) |
//! | `utun_name` | `getsockopt(UTUN_OPT_IFNAME)` | host utun tests |
//! | `read_prefixed` | `readv` | host utun tests |
//! | `writev` | `writev` | host utun tests |
//! | `ioctl_ifreq` | `SIOC[GS]IFFLAGS`, `SIOC[GS]IFMTU`, `SIOCGIFADDR` | `link_reads_by_ioctl_see_the_loopback_device` (the reads); host utun tests |
//! | `ioctl_add_addr4` | `SIOCAIFADDR` | host utun tests |
//! | `ioctl_add_addr6` | `SIOCAIFADDR_IN6` | host utun tests |
//! | `ioctl_addr6_flags` | `SIOCGIFAFLAG_IN6` | `link_reads_by_ioctl_see_the_loopback_device` |
//! | `interface_entries` (and `interfaces` from it) | `getifaddrs`, reading its list, `freeifaddrs` | `interfaces_include_loopback_and_cpu_time_moves`, `real_interface_messages_parse_as_events_and_agree_with_getifaddrs` |
//! | `prefix_lengths` | `getifaddrs`, reading each entry's address and netmask, `freeifaddrs` | `loopback_has_its_prefix_lengths` |
//! | `thread_cpu_time` | `clock_gettime(CLOCK_THREAD_CPUTIME_ID)` | `interfaces_include_loopback_and_cpu_time_moves` |
//! | `continuous` | `mach_timebase_info` (once), `mach_continuous_time` | `the_continuous_clock_is_monotonic_and_keeps_pace_while_awake` (`tests/clock.rs`) |
//! | `task_usage` | `proc_pidinfo(PROC_PIDTASKINFO)`, `getrusage(RUSAGE_SELF)` | `task_usage_sees_memory_and_cpu_time` |
//! | `phys_footprint` | `proc_pid_rusage(RUSAGE_INFO_V2)` | `the_footprint_counts_dirty_memory` |
//! | `send_v6_per_datagram` (tests only) | `sendmsg` with two control messages | `ipv6_states_and_per_datagram_options_are_accepted` |
//! | `geteuid` | `geteuid` | `the_peer_of_a_socket_pair_is_this_process` |
//! | `peer_uid` | `getpeereid` | `the_peer_of_a_socket_pair_is_this_process` |
//! | `pipe` | `pipe`, `OwnedFd::from_raw_fd` on both ends, `fcntl(F_SETFD)` | `a_signal_arrives_as_a_byte_and_a_second_install_is_refused` (`tests/signals.rs`) |
//! | `on_signal`, `install_signal_pipe` | the handler's `write(2)` and its saved `errno`; `sigaction` | `a_signal_arrives_as_a_byte_and_a_second_install_is_refused` |
//! | `tc_get`, `tc_set` | `tcgetattr`, `tcsetattr(TCSANOW)` (and `mem::zeroed::<termios>`) | `a_line_read_from_the_prompt_is_not_echoed_and_the_terminal_is_restored`, `a_file_that_is_no_terminal_is_refused` (`tty`) |
//! | `hidden_arm`, `hidden_disarm`, `on_hidden_signal`, `SavedTermios` | `sigaction` for `SIGINT`, `SIGTERM`, `SIGHUP`, `SIGQUIT` (the old actions kept and put back), `sigemptyset`, `mem::zeroed::<sigaction>`; in the handler `tcsetattr`, `sigaction(SIG_DFL)` and `raise`; the settings in a static, written before the descriptor is published (`unsafe impl Sync`) | `a_signal_during_the_read_puts_the_terminal_back_and_still_ends_the_process`, `a_line_read_from_the_prompt_is_not_echoed_and_the_terminal_is_restored` (`tty`) |
//! | `open_pty` (tests only) | `posix_openpt`, `OwnedFd::from_raw_fd` on its result, `grantpt`, `unlockpt`, `ptsname` | `a_line_read_from_the_prompt_is_not_echoed_and_the_terminal_is_restored` |
//!
//! The layouts of the structures `macos/sys.rs` writes out (`msghdr_x`, `ctl_info`,
//! `sockaddr_ctl`, `ifreq`, `ifaliasreq`, `in6_aliasreq`, `in6_ifreq`) are checked by
//! `msghdr_x_has_the_layout_the_compiler_gave` and
//! `interface_structures_have_the_layout_the_compiler_gave`.
//!
//! The netlink sockets of `linux::route` need no other block: the event socket is bound
//! (`bind_netlink`), membership of the event groups is a socket option
//! (`setsockopt_int`), and requests are written with `write(2)` to an unconnected socket,
//! which sends to the kernel. The routing sockets of `macos::route` are read and written
//! with `read(2)` and `write(2)` through `std`.
//!
//! # Feature `host-tun-tests`
//!
//! Compiles the tests that open a real TUN device. On Linux they need `/dev/net/tun` and
//! a fresh network namespace, which compute jobs don't have; on macOS they need root, to
//! make a utun. With the feature on, a missing device fails them. See `HOST-TESTS.md`
//! and `HOST-TESTS-MACOS.md`.

#![deny(unsafe_op_in_unsafe_fn)]

pub mod batch;
pub mod bsd;
pub mod csum;
#[doc(hidden)]
pub mod fixtures;
pub mod forwarding;
pub mod gro;
#[cfg(any(target_os = "linux", target_os = "macos"))]
mod inject;
pub mod ip;
pub mod lend;
pub mod netlink;
pub mod pfroute;
pub mod route;
pub mod split;
pub mod vnet;

#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod fdpass;
#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod process;
#[cfg(any(target_os = "linux", target_os = "macos"))]
pub mod tty;

pub use batch::{
    DeviceCalls, Df, Layout, PacketSink, PacketSource, RxBatch, TxBatch, WriteReport, write_packets,
};
pub use gro::{Coalescer, GroConfig, Packets};
pub use route::{
    Change, Changes, LinkKind, LinkKinds, MonitorStats, Prefix, Refused, Route, RouteError,
    Snapshot,
};
pub use split::{Split, SplitError, SplitKind};
pub use vnet::{Gso, VNET_HDR_LEN, VnetError, VnetHdr};
