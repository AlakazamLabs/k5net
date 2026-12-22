# Linux TUN offload spike: report

Phase 0.
Question: on a typical Linux compute node, what can k5net's Linux data path use?

## Status: blocked before any probe ran

**The spike could not run its probes.** A CI job is not allowed to
create a user namespace, and K2's rule for this spike is: if
`unshare --user` is refused, report it and stop. No other node, no sudo, no
capabilities, no other way in was tried. The code is finished and builds; it
runs unchanged once a job can get its own user + network namespace and sees
`/dev/net/tun`.

### What the jobs established

Two jobs, placed by K2 on two different nodes (no node pinned), same setup.

- Kernel `6.8.0-149-generic` and `6.8.0-147-generic`, x86_64.
- Distro: Ubuntu 24.04.5 LTS.
- Toolchain: rustc and cargo 1.99.1.

| Check | Result | Exact result |
|---|---|---|
| Build (`cargo build --locked`, `libc` only) | yes | builds with no errors |
| Unit tests (checksums, vnet header, TCP option parse) | yes | 3 passed, 0 failed (both jobs) |
| TUN driver loaded in the kernel | yes | `/proc/misc`: `200 tun`; `/sys/class/misc/tun/dev` = `10:200` |
| `/dev/net/tun` visible inside the job | **no** | `ls: cannot access '/dev/net/tun': No such file or directory` (both jobs). The job's `/dev` is a read-only tmpfs (`tmpfs ro,nosuid,noexec`) holding only `char core fd full hugepages log mqueue null ptmx pts random shm stderr stdin stdout tty urandom zero` |
| `unshare --user --map-root-user --net` | **refused** | `unshare: write failed /proc/self/uid_map: Operation not permitted`, exit 1 |
| Job confinement (for context) | — | `NoNewPrivs: 1`, `Seccomp: 2` (filter), `CapEff: 0`, AppArmor `unconfined`; sysctls `kernel.unprivileged_userns_clone = 1`, `user.max_user_namespaces = 256027`, `kernel.apparmor_restrict_unprivileged_userns = 1` |
| `TUNSETOFFLOAD` CSUM / TSO4 / TSO6 / USO4 / USO6 | not run | blocked by the two rows above |
| UDP GSO (`UDP_SEGMENT`) / UDP GRO (`UDP_GRO`) | not run | blocked: the loopback probes also run only inside the new namespace |
| `sendmmsg` / `recvmmsg` | not run | blocked |
| Indicative TUN → UDP pps | not run | blocked |

Two separate blockers, either one enough to stop the spike:

1. **No user namespaces in jobs.** Writing `uid_map` is refused. The job
   sandbox (seccomp filter, no-new-privs, empty effective capabilities) is the
   likely cause. Ubuntu 24.04's `apparmor_restrict_unprivileged_userns = 1`
   is set too, but the job reports AppArmor `unconfined`, so the sandbox is the
   first suspect. That is an inference; the jobs did not try to tell them apart.
2. **No TUN device node in jobs.** The driver is loaded on the host, but the
   job's private `/dev` has no `/dev/net/tun`. A process in a user namespace
   cannot `mknod` a character device, so even with namespaces allowed the
   job's `/dev` would need to expose `/dev/net/tun`.

### What is needed to finish it

One of the following, decided by K2 and the owner. None of these was attempted:

- a CI job mode that allows `unshare --user --net` and binds
  `/dev/net/tun` (mode 0666) into the job's `/dev`; or
- a dedicated test VM or node with no job sandbox, owned by us, where the spike
  runs as an unprivileged user (it still makes its own namespace).

Then rerun the same command (below). The run takes about 30 seconds after the
build.

## What this means for k5net's Linux path (not measured)

Nothing below was measured on our nodes. It is what kernel 6.8, the version
on both nodes, provides by its source and documentation. The spike exists to
turn each line into a measured row.

- **Expected to rely on (kernel 6.8 has all of them):**
  - TUN `IFF_VNET_HDR` with `TUNSETOFFLOAD CSUM|TSO4|TSO6`, which tun has had
    since 2.6;
  - `USO4|USO6`, which tun has had since 6.2;
  - `UDP_SEGMENT`, since 4.18;
  - `UDP_GRO`, since 5.0;
  - `sendmmsg` and `recvmmsg`, since 3.0 and 2.6.33.
- **Fallbacks k5net needs anyway:**
  - kernels older than 6.2 (no USO): segment UDP from the TUN in software;
  - TUN or NIC paths that refuse offloads: plain one-packet reads and writes
    plus `sendmmsg`;
  - sandboxed hosts where TUN is not available: the design's userspace-only mode.

  The probe matrix and the three loop shapes (A: one packet per syscall,
  B: USO + GSO + GRO, C: `sendmmsg`/`recvmmsg`) are built to test exactly
  these branches.
- **Treat the TUN as optional.** A typical sandboxed job on our own nodes
  could not open a TUN device at all. k5net should detect that at startup and
  say so plainly, not assume the device exists.

## Method (as built; runs once unblocked)

- **Isolation.** `run.sh` builds the binary, then starts it under
  `unshare --user --map-root-user --net`. The binary refuses to run unless its
  network namespace differs from the host's and holds only `lo`. Every TUN
  device, address and socket lives in that namespace and is gone when the
  process exits. Before `unshare`, `run.sh` only reads facts (listed above)
  and records the host namespace's inode.
- **Crates.** `libc` only. No `ip` or `ethtool`: devices are configured with
  `ioctl`s (`SIOCSIFADDR`, `SIOCSIFNETMASK`, `SIOCSIFMTU`, `SIOCSIFFLAGS`).
- **TUN setup.**
  - `TUNGETFEATURES`;
  - `IFF_TUN|IFF_NO_PI|IFF_VNET_HDR` with a 10-byte `virtio_net_hdr`;
  - `IFF_MULTI_QUEUE` with 2 queues;
  - MTU 1420 on `198.18.x.1/24` and `2001:2:0:x::1/64` (the IETF benchmarking ranges), with the spike playing
    the peer at `.2` / `::2`.
- **`TUNSETOFFLOAD` matrix.** Each combination of CSUM, TSO4, TSO6, TSO_ECN,
  UFO, USO4 and USO6 runs on a fresh device. Two controls must be refused:
  TSO without CSUM, and an undefined bit.
- **TX (kernel → k5net)** runs on devices with offloads `0`, `CSUM`, and the
  full set:
  - TCP: a kernel TCP socket connects through the TUN, the spike completes
    the handshake by hand, the socket sends 64 KiB, and the spike records the
    packet sizes, `gso_type` and `gso_size` it reads;
  - UDP: one `UDP_SEGMENT` send of 10 × 1200 B either arrives as one `UDP_L4`
    super-packet or as ten packets.
- **RX (k5net → kernel):**
  - TCP: write one coalesced 10 × MSS segment (`gso_type TCPV4/6`,
    `NEEDS_CSUM`) on the live connection, and check the socket reads exactly
    those bytes;
  - UDP: write one `UDP_L4` packet of 10 × 1200 B to a plain receiver and to a
    `UDP_GRO` receiver.
- **Loopback UDP:**
  - `UDP_SEGMENT` as a socket option and as a cmsg;
  - `UDP_GRO`;
  - 40 × 1200 + 500 B to a plain receiver and to a GRO receiver, with the
    bytes compared after re-joining;
  - 41 plain sends to a GRO receiver;
  - the maximum segments per GSO send (64, 65, 128 and 129 tried).
- **Batching.** `sendmmsg` sends 32 × 1000 B and `recvmmsg` reads them back;
  bytes and order are compared.
- **Indicative loop** (`src/bench.rs`). A generator sends into the TUN; a
  forwarder wraps each 1400 B inner packet in a 16 B header and a 16 B tag
  stand-in (no crypto) and sends it on an underlay UDP socket over loopback; a
  sink checks every segment. 500 ms warm-up, then a 2 s window. Three shapes:
  - A: one packet per syscall;
  - B: USO read, one `UDP_SEGMENT` send per read, and `UDP_GRO` with
    `recvmmsg` at the sink;
  - C: USO read, `sendmmsg`, and `recvmmsg` without GRO.

  Loopback numbers have no NIC, no wire and no crypto. They compare syscall
  and per-packet kernel cost between the shapes and do not predict real NIC
  throughput.
- **Fails loudly.** The binary exits 1 with an `UNEXPECTED:` line for:
  - any setup failure;
  - any functional mismatch;
  - a refusal that kernel 6.2+ should not give;
  - a malformed segment.

  Every errno is printed by name and number. `run.sh` exits 3 on an `unshare`
  refusal.

## Running it

```
<runner> run --os linux --sha <commit> --stall-timeout off --needs rust@1.99.1 \
  -- bash -c 'set -o pipefail; spikes/linux-tun/run.sh 2>&1'
```

`run.sh --no-bench` skips the loop.

## Measured (one run outside the job sandbox)

The spike was run once, unchanged, as root inside a fresh network namespace (`unshare --net`) on an Ubuntu 24.04.5 test machine with kernel 6.8.0-149, x86_64. It exited 0, with all 66 rows matching expectations, in 13 s. A before-and-after check of the host found no change to links, network namespaces, addresses, routes, nft rules, sysctls or loaded modules. TUN is built into this kernel. Raw rows: `results/ubuntu-24.04-kernel-6.8.txt`.

**Offloads**
- `TUNSETOFFLOAD` accepts the set k5net wants: `CSUM|TSO4|TSO6|USO4|USO6`.
- **USO4 and USO6 are accepted only together.** Either one alone returns EINVAL, and so does TSO without CSUM.
- With the full set on, the TUN reader receives TSO super-packets (up to 6.9 KB) and single USO super-packets (12 KB for 10 × 1200 B). Writes of TCPV4, TCPV6 and UDP_L4 super-packets into the TUN are delivered intact.
- **Without CSUM, a UDP GSO send through the TUN fails with EIO.** k5net must set CSUM whenever it expects GSO traffic.

**UDP sockets**
- `UDP_SEGMENT` (as a socket option or a cmsg) and `UDP_GRO` both work.
- GRO coalesces a 41-datagram GSO send into one read.
- At most 128 segments per GSO send; 129 returns EINVAL.
- `sendmmsg` and `recvmmsg` work: 32 datagrams moved in one call.

**Loop throughput** (1400-byte inner packets, loopback inside the namespace):

| Shape | Packets/s | Gbit/s | Against A |
|---|---|---|---|
| A: one packet per syscall | 249,794 | 2.80 | 1× |
| B: USO TUN read + UDP_SEGMENT send + UDP_GRO/recvmmsg | 2,818,821 | 31.57 | about 11× |
| C: USO TUN read + sendmmsg/recvmmsg, no GSO/GRO | 578,924 | 6.48 | about 2.3× |

**What these numbers do and don't show.** They show the per-packet syscall and segmentation cost of the TUN and UDP stack on one machine, over loopback, with no encryption and no real network card. They do not predict throughput over a network: there's no NIC, no wire, no AEAD and no second machine.

**For k5net's Linux path:**
- enable `CSUM|TSO4|TSO6|USO4|USO6` together, with both USO bits or neither;
- check once at start-up, and fall back to CSUM/TSO only, then to none, on EINVAL;
- send with UDP GSO and receive with UDP GRO plus `recvmmsg`;
- keep batches at 128 segments or fewer.


Note: after the measured run, the test addresses were changed from a private range to the IETF benchmarking ranges (198.18.0.0/15, 2001:2::/48). Every test runs inside its own network namespace, so the measured results don't depend on the addresses.
