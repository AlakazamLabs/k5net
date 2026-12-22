> Experimental. K5P is a new protocol that has not had an outside security review. Don't rely on it to protect anything that matters until it has.

# k5net v0.0.1 test pair: what it adds to each machine

A **test build**: `k5net` built with the `dev-static-peers` feature (each machine lists the
other in a static peer file), in the `bench-loop` profile, because a release build refuses
that feature. No roster, invites, hubs or signer. Two machines: a Mac (Apple silicon) and
a Linux machine (Ubuntu 24.04, x86_64). `k5net-linux.sh` and `k5net-macos.sh` add exactly
what is listed here, and `uninstall` removes it and checks each item gone.

Values in angle brackets are placeholders, filled in when the run sheet is sent:
`<PORT>` the UDP port, `<MESH_V4>` and `<MESH_V6>` the tunnel's prefixes, and each
machine's tunnel addresses.

## Files and directories

**Linux:**

| Path | Mode | Made by | Removed by |
|---|---|---|---|
| `/usr/local/bin/k5net` | 0755 root | install | uninstall |
| `/usr/local`, `/usr/local/bin` | 0755 | install, only if missing (recorded) | uninstall, only those it made |
| `/etc/k5net/` | 0700 root | install | uninstall |
| `/etc/k5net/k5net.conf` | 0600 | install | uninstall |
| `/etc/k5net/peers` | 0600 | install (empty), `peer` | uninstall |
| `/etc/k5net/install.record` | 0600 | install: the port, ranges, directories it made, the `tun` module's state | uninstall |
| `/etc/systemd/system/k5net.service` | 0644 | install (byte for byte the shipped unit) | uninstall |
| `/etc/systemd/system/multi-user.target.wants/k5net.service` | symlink | `systemctl enable` | `systemctl disable` |
| `/var/lib/k5net/`, `/var/lib/k5net/key` | 0700, 0600 | install (`k5net key`); the daemon adds pair keys to the file | uninstall |
| `/run/k5net/` and its control socket `k5net.sock` | 0700 | systemd (`RuntimeDirectory`), the daemon | systemd at stop; uninstall checks |
| `/run/k5net-app/` | 0700, empty | systemd (`RuntimeDirectory`); the app's socket is off on this machine (`user-socket off`) | systemd at stop; uninstall checks |

The daemon's log lines go to the system journal (`journalctl -u k5net.service`), inside
journald's own files: uninstall does not edit them; journald rotates them by its policy.

**macOS:**

| Path | Mode | Made by | Removed by |
|---|---|---|---|
| `/usr/local/bin/k5net` | 0755 root:wheel | install (its quarantine mark, if any, removed from this copy only) | uninstall |
| `/usr/local`, `/usr/local/bin`, `/Library/LaunchDaemons` | 0755 | install, only if missing (recorded) | uninstall, only those it made |
| `/etc/k5net/` (`/private/etc/k5net`) | 0700 root | install | uninstall |
| `/etc/k5net/k5net.conf`, `peers`, `install.record` | 0600 | install (`peers` empty), `peer` | uninstall |
| `/Library/LaunchDaemons/dev.k5net.daemon.plist` | 0644 root:wheel | install (byte for byte the shipped one) | uninstall |
| `/var/db/k5net/`, `/var/db/k5net/key` | 0700, 0600 | install (`k5net key`); the daemon adds pair keys | uninstall |
| `/var/run/k5net/` and its control socket `k5net.sock` | 0700 | the daemon | the daemon at stop; uninstall |
| `/var/run/k5net-app/` and `k5net.sock` | 0755, socket 0666 | the daemon: the app's read-only status socket, which admits only the user at the console | uninstall |
| `/var/log/k5net.log` | | launchd (the property list's `StandardOutPath`) | uninstall |

## The service

- **Linux:** `k5net.service`, a system unit enabled into `multi-user.target` (it starts at
  boot), `Restart=on-failure`. It runs as root and narrows itself at start to
  `CAP_NET_ADMIN` (`CAP_NET_BIND_SERVICE` too only for a port below 1024, not here); the
  unit's sandbox is in the file (`ProtectSystem=strict`, `/dev/net/tun` the only device,
  `AF_UNIX AF_INET AF_INET6 AF_NETLINK` only, and the rest).
- **macOS:** the LaunchDaemon `system/dev.k5net.daemon`: `RunAtLoad`, `KeepAlive` after a
  failure, root (it opens a utun and changes routes).

## The interface and routes

- **Linux:** a TUN named `k5net0`, MTU 1400, with this machine's tunnel addresses as host
  addresses (`/32`, `/128`), its offloads set on the device (vnet header, TSO and USO when
  the kernel takes them), and the queueing discipline the kernel gives any new
  interface. Routes: `<MESH_V4>` and `<MESH_V6>` through `k5net0`, in the main table, plus
  the routes the kernel keeps for any interface's own addresses (table `local`). No other
  interface or route is touched. Everything here goes when the daemon stops: it removes
  the routes, closes the TUN (which removes it) and checks both gone
  (`crates/k5-net/src/daemon.rs`); uninstall checks again, and deletes `k5net0` itself if
  it is somehow still there.
- **macOS:** a utun (`utunN`, the kernel picks N), MTU 1400, the Mac's tunnel addresses,
  and routes for `<MESH_V4>` and `<MESH_V6>` through it. They go when the daemon stops.
- **No route clash**: `install` refuses, before changing anything, if any
  route of the machine (any table, not counting default routes) lies inside a mesh
  prefix or holds all of one, the rule of `k5net doctor`'s route-clash check
  (`crates/k5-net-io/src/route.rs`). `check-range` runs that check alone, read-only.

## Ports and sockets

| What | Where | Direction | Why |
|---|---|---|---|
| **UDP `<PORT>`**, IPv4 and IPv6 (two sockets, `0.0.0.0` and `[::]`, the IPv6 one `IPV6_V6ONLY`) | both machines | in and out | K5P: the handshake, and all tunnel traffic, encrypted. **The Linux machine's must be reachable from the internet**, from any source: the Mac roams and sits behind NATs, so it starts every exchange. Where the Linux machine sends, in this build: the handshake's own replies (RESP, a cookie reply, ACK: `crates/k5-p/src/endpoint.rs`, `To::Source`) and its answers to path probes (`crates/k5-net-path/src/manager.rs`, answered on the path the request came on) go to the address the packet came from. Everything else (its own handshakes, probes, control frames and tunnel data) goes only to the Mac's addresses in its peer file, `endpoint` and `also`: with `dev-static-peers` it takes no address from a packet it receives, and the Mac's address lists are acknowledged and not applied (`crates/k5-net/src/paths.rs`, `cand_static`). So its peer file must hold the Mac's address after the NAT, as step 0's udp-check saw it, and the link holds only while the NAT keeps that mapping. The Mac needs nothing open: the Linux machine's packets come back through the mapping the Mac's own packets opened. One port: `lanes 1` (lane `l` would use the port plus `l`) |
| UDP `127.0.0.1`, a port the kernel picks | both | loopback only | one lane's wake socket (`crates/k5-net/src/dataplane.rs`, `wake_socket`): another lane's byte to wake it |
| the control socket | Linux `/run/k5net/k5net.sock`, macOS `/var/run/k5net/k5net.sock` | local | a **Unix socket** in a 0700 root directory (`crates/k5-net/src/control.rs`, `UnixListener::bind`): `k5net status`, `doctor`, `ping`… as root |
| the app's socket | macOS `/var/run/k5net-app/k5net.sock`; off on Linux | local | a **Unix socket**, read-only status for the console user (`crates/k5-net/src/appsock.rs`) |
| metrics | off | | would be TCP on a **loopback** address only: the configuration refuses any other (`crates/k5-net/src/config.rs`); not configured here |
| netlink (Linux), `PF_ROUTE` and the utun control socket (macOS) | kernel | local | the interface, its routes, and network-change events: not network ports |

No admin-facing port is open to any network: the control and app sockets are Unix sockets,
and metrics are off.

### What the UDP port answers a sender it doesn't know

From `spec/k5p-v1.md` §4 and the code (`crates/k5-p/src/endpoint.rs`,
`crates/k5-p/src/responder.rs`, `crates/k5-net/src/dataplane.rs`):

- **To a sender that doesn't know this machine's public key: nothing.** Every datagram that
  isn't K5P (a first byte other than its types, or under 16 bytes) is dropped. An INIT
  (the first handshake message) or a cookie request needs a `mac1` keyed by this
  machine's public key, or it is dropped with no reply. Transport packets for no session
  are dropped. A relay envelope is dropped unless it comes on a validated path from a hub,
  and this test pair has none.
- **To a sender that knows the public key** (it is public: it is in the lines the two
  machines exchange):
  - a cookie request gets a 64-byte cookie reply, the same size as the request, with no
    public-key work and no state kept;
  - an INIT gets a cookie reply when the machine is under load or the sender's budget is
    spent; otherwise the machine does the INIT's public-key work and then **drops it with
    no reply** unless the sender's static key is the one in the peer file (§4.1, step 6:
    `directory.member` in `responder.rs`).
- So **with `dev-static-peers`, only the key in the peer file completes a handshake**,
  and the most anyone else gets back is a cookie reply no larger than what it sent. The
  source budgets of §4.6 bound the work an INIT can cost.

## Firewall, DNS, sysctl, kernel modules

- **Firewall: no change by the scripts.** On the Linux machine its operator adds and removes the
  rule for UDP `<PORT>` (IPv4 and IPv6). Note for that ruleset: its input chain applies to
  `k5net0` too. With input dropped except TCP 22 and the UDP port, traffic from the Mac
  through the tunnel reaches the Linux machine on TCP 22 only. So SSH across works, and
  the Mac's plain `ping` of the Linux machine's tunnel address is dropped. `k5net ping`
  is answered by the daemon and works either way. The run sheet uses those two. A rule
  for `iifname "k5net0"` is the operator's choice and isn't needed. On the Mac nothing changes.
  The Mac starts every exchange, so the replies come back through its NAT.
- **DNS: no change** (the managed hosts block comes with the roster's names, later).
- **sysctl: none written.** The code only reads (`/proc/sys/kernel/cap_last_cap` on
  Linux; the routing table through sysctl(3) on macOS). A new interface brings its own
  per-interface keys (`net.ipv4.conf.k5net0.*`, `net.ipv6.conf.k5net0.*`), which go with
  it.
- **Kernel modules: `tun` only.** On the Linux machine it is built into the kernel
  (`CONFIG_TUN=y`, from its operator's facts): nothing is loaded or unloaded. On a kernel where
  it is a module, opening `/dev/net/tun` loads it. Install records whether it was loaded,
  and uninstall unloads it only if install found it absent and it is loaded now. No other
  module is asked for (no queueing discipline is configured).

## Every step that needs root

| Step | Linux | macOS |
|---|---|---|
| `udp-check`, `check-range` | no | no |
| `install`, `key`, `peer`, `status`, `uninstall` | `sudo` | `sudo` (the admin password, typed by the Mac's owner) |
| `wake-watch` | | `sudo` (it asks the daemon for `k5net ping`) |
| `k5net status`, `ping`, `doctor` by hand | `sudo` | `sudo` |
