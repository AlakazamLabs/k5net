# Changelog

Changes to `k5-net-io`, newest first. Breaking changes are listed first in each version.

## Unreleased

- `route::LinkKind` and `route::LinkKinds` (a fixed table): each link's kind (normal,
  point-to-point, another tunnel, loopback), read from every link message
  (`netlink::link_kinds`, `pfroute::link_kinds`) and from full reads
  (`Snapshot::kinds`); `Monitor::link_kind` on Linux and macOS (Paths §7.1).

- `tty` (Linux and macOS): `read_hidden`, a line read from the controlling terminal with
  its echo off and its settings put back (`k5net join`'s join line), also when a signal
  (`SIGINT`, `SIGTERM`, `SIGHUP`, `SIGQUIT`) ends the process during the read;
  `tcgetattr`, `tcsetattr` and the handlers in the system-call files, tested on a
  pseudo-terminal.

- `linux::continuous` (`CLOCK_BOOTTIME`) and `macos::continuous` (`mach_continuous_time`):
  the continuous clock K5P's timers use, which counts sleep.
- macOS: `macos::task_usage`, the process's resident memory and CPU time
  (`proc_pidinfo`, `getrusage`), for the soak test.
- Feature `inject` (off by default): `Udp::inject_send_errors(errno, count)` fails the
  socket's next `count` send system calls with `errno`, as if the kernel had (`ENOBUFS`,
  `EAGAIN`), for the data loop's soak test. Without the feature nothing can set it.

- **Breaking:** `lend::Helpers::run` takes `&mut self`: one run at a time, and none from
  inside a job, by the compiler. A job's panic payload is dropped under a second catch
  (and forgotten if its own `Drop` panics), so no payload can end a helper before its job
  is reported done.

- `lend::Helpers`: helper threads made once that run jobs borrowing the caller's data,
  and return only when every job has (the data loop's elephant splitting). Its three
  `unsafe` items are the only ones outside `sys.rs` (the module documents them). `TxBatch::slots_mut`: the
  slots end to end, for sealing disjoint parts on several threads.

- `TxBatch::is_sent`: a socket took the packet (a send that failed, or no address, is
  not), which a sender counts as put on the wire (paths draft 10's lane records).
- macOS: `SendReport::no_buffers` and `UdpStats::no_buffers` say a send was stopped by
  `ENOBUFS` (the interface's queue), after which poll(2) may already say the socket is
  writable; Linux has the field, always false.

- `wait_ready` (Linux and macOS): poll(2) for reading on some descriptors and for
  writing on others, so the data loop waits for a full socket to take more.
  `TxBatch::kept`. `DeviceCalls` and `PacketSource::calls`: a TUN's or utun's read and
  write system calls (a Linux TUN queue now counts its reads that found nothing,
  `TunStats::empty_reads`).

- A socket's "don't fragment" state is shared by every handle on it (`Udp::try_clone`)
  behind one lock, held from the switch to the system call: a lane sending from lane 0's
  socket on a floor path no longer races lane 0 (Linux and macOS).
- `process` (Linux and macOS): the effective user id, a Unix socket peer's user id
  (`SO_PEERCRED`, `getpeereid`), `SIGTERM`/`SIGINT` as bytes on a pipe (`Signals`), and
  on Linux the capability sets (`caps::current`, `caps::restrict`).

- `TxBatch::set_order`: a batch is sent in an order the caller gives (the latency queue
  ahead of bulk), GSO runs kept, without moving a byte.
- Host tests: the resync check after a link down expects no global IPv6 (the kernel
  removes them); a user-namespace test of a dump of several datagrams
  (`tests/dump_netns.rs`).
- Breaking: `netlink::events` and `pfroute::events` take a `route::Refused`, which keeps
  the last refused message for printing (`Monitor::last_refused`). A message that doesn't
  parse is counted and skipped by its own length; the messages after it in the read are
  still read. Only an impossible length header stops a read: it counts as
  `MonitorStats::lost` and sets `Changes::lost` (it used to count as malformed and drop
  the rest silently).
- Fixed, Linux: `linux::Monitor::open` binds the event socket (port id 0, so the kernel
  gives it its own). Unbound, it received no event at all. `Monitor::port`.
- Fixed, macOS: `pfroute::sockaddrs` reads a message whose last socket address ends at
  its `sa_len` without padding, and one of `sa_len` 0 there with no bytes, as a routing
  socket sends them (XNU's `rt_msg1`); the IPv6 address messages of a utun were refused.
- `Monitor::resync` and `linux::route::snapshot`, `macos::route::snapshot`: every link
  and address, read in full by the event parsers (`route::Snapshot`), for the loop after
  a loss. `netlink::Dump`, `netlink::dump_request_for`, `netlink::snapshot_datagram`,
  `linux::route::dump_datagrams`; `pfroute::ifinfo`, `pfroute::ifaddr`,
  `pfroute::snapshot_dump`, `macos::route::interface_dump`.
- Real kernel messages as fixtures (`fixtures`, hidden), from unprivileged dumps on
  compute; the tests feed whole dumps through the event parsers and check them against
  getifaddrs(3). resolved: routes through a utun use `RouteForm::Link`.

- Breaking: `netlink::events` takes a `LinkStates`, the last link state of each
  interface in a fixed table; a link message that repeats the state last reported is
  skipped and counted (`MonitorStats::repeats`), and `linux::Monitor` forgets the table
  when messages were lost.
- TOS and traffic class per packet, both ways (ECN, RFC 6040): `TxBatch::set_tos` and
  `RxBatch::tos`, `RxBatch::push_copy_tos`. Linux sends a value with an `IP_TOS` or
  `IPV6_TCLASS` control message (one per GSO send, whose runs break where the value
  changes; one per `sendmmsg` message) and asks for it on receive (`IP_RECVTOS`,
  `IPV6_RECVTCLASS`). macOS does the same with `sendmsg`/`recvmsg`, and probes at set-up
  whether `sendmsg_x` and `recvmsg_x` carry it, each way; one that doesn't is used only
  for what it can carry (`UdpStats::x_send_tos_probe_failed`,
  `x_recv_tos_probe_failed`). `bsd::put_tos` and `bsd::recv_tos` hold Darwin's layouts.
- Routes, the routing table and network-change events (`route`, `netlink`, `pfroute`,
  `linux::route`, `macos::route`): add and remove a route through the tunnel (rtnetlink
  with the kernel's acknowledgement; `PF_ROUTE` with the reply found by sequence and
  pid; two forms on macOS, `RouteForm`), typed errors (`RouteError`); read the table
  (an `RTM_GETROUTE` dump; `sysctl` `NET_RT_DUMP`) and look one address up, unprivileged;
  the clash rule; an event socket
  (`Monitor`) for poll(2) that drains a burst into one fixed `Changes` with no
  allocation, skipping the tunnel's own interface. Every parser refuses malformed input
  (fuzz target 23).
- `Tun::index`, `Tun::gro`, `linux::link_index`, `Utun::index`.
- macOS UDP: a probe that fell back is a typed `SetupWarning` (`Udp::setup_warning`) and
  two counters (`UdpStats::send_x_probe_failed`, `recv_x_probe_failed`), for the caller to
  log and show.
- macOS utun (`macos::Utun`): made through `com.apple.net.utun_control` (unit 0, the
  kernel picks), non-blocking, one packet per `readv`/`writev` with the family prefix in
  its own buffer; a `PacketSource` and `PacketSink` with a zero virtio header; one IPv4
  and one IPv6 address (point to point or with a prefix; IPv6 with no DAD), MTU and link
  state by ioctl, read back by ioctl.
- macOS UDP (`macos::Udp`): `sendmsg_x`/`recvmsg_x` (private; declared from the XNU
  sources, layout checked) behind a probe at set-up, or `sendmsg`/`recvmsg`; an error of
  the call itself switches that socket to the fallback, counted; "don't fragment" per run
  of packets by socket option, counted; `send_to`, `kernel_df`.
- `bsd`: the utun family prefix, BSD socket addresses and a receive cut short, as plain
  code (fuzz target 22).
- `macos::wait_readable`, `macos::interfaces`, `macos::if_index`,
  `macos::bind_to_interface`, `macos::tcp_connect_bound`, `macos::thread_cpu_time`,
  `macos::is_root`; `HOST-TESTS-MACOS.md`.
- Breaking: `Udp::never_fragments` is gone. A packet carries a "don't fragment" need
  (`Df`, `TxBatch::set_df`); a socket starts with DF set and the path-MTU cache ignored
  (`IP_PMTUDISC_PROBE`, `IPV6_PMTUDISC_PROBE`) and switches to the fragmentable state
  (`IP_PMTUDISC_OMIT`; `IPV6_PMTUDISC_OMIT` with a 1280-byte fragment size) only when the
  need changes, counted (`UdpStats::df_switches`); `Udp::df`, `Udp::kernel_df`,
  `Udp::send_to`.
- macOS (`macos`): "don't fragment" on a UDP socket, `os_random` (`getentropy`); the crate
  builds, lints and tests clean on macOS.
- `linux::os_random` (`getrandom`), `linux::wait_readable` (`poll`), `linux::link_mtu`,
  `linux::link_flags`, `Tun::mtu`, `Tun::is_up` (read by ioctl, not sysfs).
- `RxBatch::plain_len`, `RxBatch::reset`, `RxBatch::push_copy` (datagrams without a
  socket, for tests and fuzzing).
- Linux TUN (`linux::Tun`): `IFF_TUN | IFF_NO_PI | IFF_VNET_HDR`, optional multi-queue, offloads negotiated down a ladder and recorded, MTU, addresses and link state by ioctl.
- The virtio-net header (`vnet`), segmentation of TSO/USO super-packets and checksum completion (`split`), coalescing by the kernel's GRO rules (`gro`).
- Linux UDP (`linux::Udp`): `UDP_SEGMENT` and `UDP_GRO`, or `sendmmsg`/`recvmmsg`, chosen at set-up; a failing GSO send switches the socket to the fallback once.
- Fixed per-lane batches (`batch`): `TxBatch`, `RxBatch`, `write_packets`; no allocation per packet.
- The `host-tun-tests` feature and `HOST-TESTS.md`.
