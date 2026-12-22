# k5-net-io: the macOS tests that need a real utun

Making a utun needs root. Compute jobs on the macOS nodes don't run as root: a probe job
(macOS 26.4.1, Apple M1) ran as an ordinary user, found the utun kernel control with
`CTLIOCGINFO`, and was refused the `connect` that makes a device with `EPERM`. The normal
gate checks exactly that (`the_utun_control_is_found_and_unprivileged_connect_is_refused`,
`opening_without_root_is_refused`). Everything that makes a utun runs on a lent Mac, as
root, from binaries built by a compute job, run by others.

Two programs, both compiled only with a cargo feature, so the normal gate builds and lints
them but never runs them, and nothing is skipped silently:

- **`tests/utun_host.rs`** (`k5-net-io`, feature `host-tun-tests`): the utun itself.
- **`crates/k5-net/tests/first_light_macos.rs`** (`k5-net`, feature `host-tests`): two
  data loops over two utuns in one process.

With the feature on, not being root, or a utun that won't open, is a failure, never a
skip. Both refuse to start if any interface already has an address in 198.18.0.0/15 or
2001:2::/48 (read with `getifaddrs`). That check sees addresses, not routes: a route into
those ranges with no address on this machine is not detected. Every socket they send from
is scoped to its utun (`IP_BOUND_IF`), so nothing they send can leave by another interface,
and they send only to their own utuns' addresses and to 127.0.0.1.

## What they test

**`utun_host`** (each test makes its own utun, `utunN` as the kernel picks it, with
198.18.N.1 → 198.18.N.2 and 2001:2:0:N::1 → ::2, and plays the far end itself):

- `open_configures_reads_back_and_goes_away`: MTU 1400, a point-to-point IPv4 address,
  a point-to-point IPv6 address, and a second IPv6 address with a /64 prefix and no far
  end, each set by ioctl (`SIOCSIFMTU`, `SIOCAIFADDR`, `SIOCAIFADDR_IN6`) and read back by
  ioctl (`SIOCGIFMTU`, `SIOCGIFFLAGS`, `SIOCGIFADDR`, `SIOCGIFAFLAG_IN6`); the IPv6
  addresses usable at once (`IN6_IFF_NODAD`: not tentative, duplicated or detached); up
  and down; a non-blocking read that runs dry; the device gone once its descriptor is
  closed, and the list of utuns as it was before.
- `udp_out_through_the_utun`: datagrams from a kernel socket come out of the utun whole,
  IPv4 and IPv6, the family prefix taken off and a zero virtio header put on, with the
  kernel's checksums checked by the test's own function; ten more read by a `TxBatch`
  fill, in order.
- `udp_in_through_the_utun`: a datagram written alone reaches a kernel socket, IPv4 and
  IPv6; ten written through the coalescer with everything allowed are refused as one
  super-packet (utun takes none), go one by one, and turn coalescing of UDP off; with the
  utun's own setting (`Utun::gro`, nothing), none is refused. A packet that is neither
  IPv4 nor IPv6, and a non-zero virtio header, are refused without a system call.
- `units_are_picked_by_the_kernel_and_close_alone`: two utuns at once get two names;
  closing one leaves the other.

**`first_light_macos`** (one program, its own `main`): two data loops, each on its own
thread over its own utun (a: 198.18.0.1 → .2, b: 198.18.0.2 → .1, and 2001:2:0:5::1 ↔ ::2),
with real UDP between them on 127.0.0.1, paths of 1472 (inner MTU 1440):

- the sessions come up (first contact's restricted session, then the normal one);
- `ping` and `ping6` both ways, scoped to the sender's utun (`-b`, `-B`);
- bulk TCP both ways for 5 seconds between sockets scoped to the two utuns: Gb/s at the
  sender and the receiver, and the CPU time of each loop thread (`CLOCK_THREAD_CPUTIME_ID`);
- UDP at 20,000 datagrams of 1200 bytes a second for 3 seconds, both ways, with loss
  counted from sequence numbers;
- the loops stop cleanly, and both utuns are gone afterwards.

macOS has no network namespaces, so both ends' inner addresses are this machine's own,
and the kernel could deliver a packet for one of its own addresses without sending it
through the utun. **So every check also requires the loops' counters to show the traffic
crossed them** (sealed by one loop, opened by the other), and fails if it didn't. If the
kernel short-circuits, that shows as a FAIL with the counters, not as a fast result.

**Results are indicative only:** one machine, both ends on it, loopback between them,
debug assertions on (`dev-static-peers` refuses a build without them, so the `host-test`
profile is used: release optimizations with debug assertions), no tuning. The program
prints the CPU model, its core count, the macOS version, the application firewall's state
and pf's status line first, and no host name. It reads those with fixed read-only
commands (`sysctl -n`, `sw_vers`, `socketfilterfw --getglobalstate`, `pfctl -s info`);
nothing that configures anything is ever shelled out.

## Building the binaries (a compute job on a macOS node; never on a dev Mac)

From the repository root, at the commit under test:

```
<runner> run --os macos --sha <commit> --stall-timeout off --needs rust@1.99.1,cmake@3 \
  --mem 8G --cpus 4 --artifact 'utun-host-tests*' --artifact 'first-light-macos*' -- bash -c 'set -o pipefail
    cargo test --locked -p k5-net-io --features host-tun-tests --test utun_host --no-run 2>&1 | tee b1.log
    bin=$(grep -o "[^ (]*/deps/utun_host-[0-9a-f]*" b1.log | tail -1)
    test -x "$bin" || { echo "no utun_host binary" >&2; exit 4; }
    cp "$bin" utun-host-tests
    cargo test --locked -p k5-net --features host-tests --profile host-test --test first_light_macos --no-run 2>&1 | tee b2.log
    bin=$(grep -o "[^ (]*/deps/first_light_macos-[0-9a-f]*" b2.log | tail -1)
    test -x "$bin" || { echo "no first_light_macos binary" >&2; exit 4; }
    cp "$bin" first-light-macos
    shasum -a 256 utun-host-tests | tee utun-host-tests.sha256
    shasum -a 256 first-light-macos | tee first-light-macos.sha256'
```

Fetching the job's files brings back both binaries and their sha256 files. They are arm64
Mach-O, ad-hoc signed by the linker.

## Running them on the Mac

The package is the two binaries, their sha256 files, and `run-host-tests-macos.sh` from
this directory, copied as `run.sh`. Copy it to the Mac. Then, as root, from that
directory, one command:

```
sudo sh ./run.sh > macos-host-results.txt 2>&1; echo "exit=$?" >> macos-host-results.txt
```

`run.sh` checks both sha256s, records `ifconfig -l` before, runs
`./utun-host-tests --test-threads=1 --nocapture` and then `./first-light-macos`, and
records `ifconfig -l` after (it must show the same utuns as before). Send back
`macos-host-results.txt`, then delete the directory from the Mac.

What it changes while it runs: two or three utuns at a time, each with addresses from
198.18.0.0/15 and 2001:2::/48 and the host routes to their far ends that the kernel adds
with them, all gone when the program closes them (the tests check that they are). No
other interface, route, DNS, firewall or system setting is touched, and nothing is
installed.
