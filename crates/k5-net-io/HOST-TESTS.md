# k5-net-io: the tests that need a real TUN device

`tests/tun_host.rs` opens TUN devices and drives the kernel's own TCP and UDP through
them. Compute jobs can't run it: they have no `/dev/net/tun` and can't make a network
namespace (see `spikes/linux-tun/REPORT.md`). These tests run on a lent test box, inside a
throwaway network namespace, from a test binary built on a compute node.

They are compiled only with the cargo feature `host-tun-tests`. With it on, a missing
`/dev/net/tun`, or running in the host's own network namespace, is a failure, never a
skip. Without it, they are not compiled at all, so nothing is skipped silently in the
normal gate.

## What they test

- `open_records_offloads_and_configures_the_link`: a two-queue device takes the full
  offload set (CSUM, TSO4, TSO6, USO4, USO6) on kernel 6.2 or later; MTU, the IPv4 and
  IPv6 addresses and the link state are set by ioctl, and the MTU and link state read
  back by ioctl (`SIOCGIFMTU`, `SIOCGIFFLAGS`; not from `/sys`, which after `unshare
  --net` alone still shows the host's namespace); ten flows
  from a kernel socket reach the queues; each rung of the offload ladder, asked for
  alone, is the one recorded.
- `udp_out_through_the_tun`: a GSO train of 10 datagrams sent through the device, IPv4
  and IPv6, for each rung of the ladder: one USO super-packet with the full set; ten
  packets without USO, each marked NEEDS_CSUM; and without CSUM, the GSO send fails with `EIO` and the socket
  falls back to `sendmmsg` and counts it. Every packet read is split by the crate and its
  checksums checked by the test's own function; the bytes are compared.
- `udp_in_through_the_tun`: 10 inner datagrams written through the crate's coalescer,
  IPv4 and IPv6: one write with USO, ten without; a plain socket gets ten datagrams with
  the right bytes, a `UDP_GRO` socket one train.
- `tcp_through_the_tun_both_ways`: the kernel's TCP connects through the device to the
  test, which plays the far end by hand. 64 KiB from the kernel arrive as TSO
  super-packets, are split and reassembled; then 20 segments are written back as one
  coalesced packet, and the kernel's socket reads exactly those bytes. IPv4 and IPv6.

Every device is `k5tN` with addresses from 198.18.0.0/15 and 2001:2::/48, made inside
the namespace, and gone when the test ends.

## Building the test binary (a compute job; never on a Mac)

From the repository root, at the commit under test:

```
<runner> run --os linux --arch x86_64 --distro ubuntu --sha <commit> --stall-timeout off \
  --needs rust@1.99.1 --mem 8G --cpus 4 --artifact 'tun-host-tests*' -- bash -c 'set -o pipefail
    cargo test --locked -p k5-net-io --features host-tun-tests --test tun_host --no-run 2>&1 | tee build.log
    bin=$(grep -o "[^ (]*/deps/tun_host-[0-9a-f]*" build.log | tail -1)
    test -x "$bin" || { echo "no test binary" >&2; exit 4; }
    cp "$bin" tun-host-tests && sha256sum tun-host-tests | tee tun-host-tests.sha256'
```

Fetching the job's files then brings back `tun-host-tests` and its sha256. The binary is
dynamically linked against the node's glibc (Ubuntu 24.04, glibc 2.39).

## Running it on the test box

Copy `tun-host-tests` to the box and check its sha256 against the build job's. Then, as
root, from the directory holding it, one command:

```
sudo env K5_HOST_NETNS="$(readlink /proc/self/ns/net)" timeout 300 unshare --net -- ./tun-host-tests --test-threads=1 --nocapture > tun-host-results.txt 2>&1; echo "exit=$?" >> tun-host-results.txt
```

- `K5_HOST_NETNS` is expanded in the calling shell, so it records the host's namespace;
  every test refuses to run if its own namespace is that one.
- `--test-threads=1`: the tests make devices and addresses one after another.
- Results go to standard output and error, captured in `tun-host-results.txt`, which is
  the only thing to send back. `exit=0` means every test passed; anything else, with the
  failing assertion printed, is still a result worth sending.
- It takes well under a minute. `timeout 300` is a hard stop.

**Before and after**, paste into what you send back: `ip -o link`, `ip netns list`, and
`ls /run/netns 2>/dev/null`. The host's link list must be the same after, and
`ip netns list` empty (`unshare --net` makes an anonymous namespace that dies with the
process). Then delete `tun-host-tests` and `tun-host-results.txt` from the box.

It touches nothing outside its own namespace: no host interface, route, firewall rule or
sysctl.

## The dump test (no TUN; a user namespace is enough)

`tests/dump_netns.rs` checks that a link-and-address snapshot (`Monitor::resync`) reads
a dump that the kernel sends in several datagrams to its end. It needs no device: the
namespace's loopback gets 1000 IPv6 addresses first. It runs in a compute job where
unprivileged user namespaces are allowed, or on a test box:

```
K5_HOST_NETNS="$(readlink /proc/self/ns/net)" unshare -rn -- bash -c '
  ip link set lo up
  for k in $(seq 0 999); do printf "addr add 2001:2:0:45::1:%x/128 dev lo\n" $((0x1000 + k)); done | ip -batch -
  ./dump-netns-tests --nocapture'
```

Everything it adds is in the namespace, which goes away with the process.
