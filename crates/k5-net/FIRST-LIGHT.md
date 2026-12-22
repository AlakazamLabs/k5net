# k5-net: first light on a lent test box

`tests/first_light.rs` runs two k5net data loops over real TUN devices, each in a
network namespace of its own, joined through a third namespace that routes between two
veth links. It needs root, `/dev/net/tun`, and `ip`, `nsenter`, `unshare` and `ping` on
the path, so it is not part of the normal gate: it is compiled only with the
`host-tests` feature (which implies `dev-static-peers`), and the gate only lints it. With
the feature on, anything missing is a failure, never a skip.

```
  [node a]  va 198.18.10.2 ── ra 198.18.10.1  [router]  rb 198.18.20.1 ── vb 198.18.20.2  [node b]
            2001:2:0:10::2    2001:2:0:10::1            2001:2:0:20::1    2001:2:0:20::2
  tun k5fl  198.18.0.1/32, 2001:2:0:5::1/128            tun k5fl  198.18.0.2/32, 2001:2:0:5::2/128
  routes, set by each loop: 198.18.0.0/24 and 2001:2:0:5::/64 through k5fl
```

The router namespace is the one the program starts in (made by `unshare --net` in the
command below). Each node is a child process of the same program, in its own namespace
(`unshare --net` again), driven over its standard input and output. The links are made
with `ip` and `nsenter`; everything a node does to its TUN and its routes goes through
k5net's own code (ioctl and netlink). The TUN gets host addresses, so the mesh is
reachable only through the routes the loop sets. Each node makes its key on first start,
in a fresh directory under `/tmp` (`/tmp/k5-first-light-<random>/{a,b}/key`, mode 0600),
which the program deletes at the end.

## What it checks (first light v3: v2's parts, then lanes and latency under bulk)

**Part 1: links of MTU 1500, one IPv4 path each way, up to 1472.**
- each loop set the mesh's routes through its TUN (read back with `ip route`);
- the sessions came up and a probe validated the path before any data (the loop's
  counters: probes sent, and the path manager's state);
- ping both ways, IPv4 and IPv6 inner, through the tunnel;
- bulk TCP both ways for 5 seconds (Gb/s, and the CPU time of each node's loop thread);
- UDP at 20,000 datagrams of 1200 bytes a second for 3 seconds both ways, with loss;
- a's path to b climbed to 1472 by probes (`spec/k5p-paths-v1.md` §8).

**Part 2: the same session; the router's link to b drops to MTU 1300.** A 1280-byte inner
ping with DF does not cross at first: a's path is still 1472, so the outer packet goes
with DF set, and the router may not fragment it (the loop ignores its ICMP). The path
manager's size watch (§8) brings the path down to 1232 within a minute; then the ping
crosses, below the floor, with DF clear (fragmented by the router).

**Part 3: new loops over the 1300 link.** The path manager confirms 1232 and not 1408
and sets K5P's `small_path` mark; a 1280-byte inner ping crosses (outer DF clear,
fragmented by the router); a 1400-byte inner IPv4 ping with DF gets the loop's ICMP
"fragmentation needed", MTU 1280, and a 1400-byte inner IPv6 ping its "packet too big",
MTU 1280.

**Part 4: failover.** New loops, each with two paths to the other (IPv4 and IPv6). UDP at
2,000 datagrams a second from a to b for 14 seconds; after 3 seconds the router namespace
blackholes b's address on the path a's data goes on (`ip route add blackhole …/32` or
`/128`, in the program's own router namespace: no firewall rule, nothing on the host),
and removes it 5 seconds later. Checked: a's data moved to the other path, the longest
outage (from sequence numbers) is at most 2.5 s, a duplicated packets on the next path
while the cut one was Suspect (§5), and the cut path is Validated again once restored.

**Part 5: lanes.** New loops of four lanes each: the TUN is opened with
`IFF_MULTI_QUEUE` and a queue for each lane thread, and lane `l`'s sockets are at port
51820 + `l`. Bulk TCP from a to b over one stream and then over eight, 5 seconds each:
Gb/s, each lane thread's CPU, each lane's packets per send and per receive, and the
namespaces' kernel counters (UDP receive and send buffer overflows, TCP retransmitted
segments) before and after. Eight streams must be sealed on more than one of a's lanes.
Then a UDP echo's round trip (a 64-byte datagram every 10 ms; p50, p99, max) idle, and
under eight bulk streams twice: with the sockets' send buffer at the system's default,
and at 64 KB (`Settings::send_buffer`).

Each part prints each loop's counters: the data loop's (latency and bulk, pacing, ECN,
held packets, probes, duplicates), the path manager's and its adapter's, the peer's
sender's, the smoothed round-trip time of the path in use (whole milliseconds: a veth
round trip reads 0) and the pacer's state. **Bulk TCP under 0.3 Gb/s is a FAIL** in
parts 1 and 5 (first light v2 passed at 0.02 Gb/s because it checked only bytes; the
cause was the outer TOS read from the sealed packet, `src/dataplane.rs`).

Both nodes start a handshake when their loops start, at once: each keeps both restricted
sessions of a first contact (K5P draft 34's two slots;, where
two restricted sessions made at once each replaced the other, the likely cause of v2's
part 3 failure).

The first lines printed are the box's CPU model, its CPU count and its kernel, without
any host name. **Numbers are indicative only:** one box, veth links, nothing tuned. The
binary is a **release build**: the `bench-loop` profile (opt-level 3, fat LTO, one
codegen unit) with debug assertions off in every crate but `k5-net` itself, which the
`dev-static-peers` feature requires to have them.

## Building the binary (a compute job; never on a Mac)

From the repository root, at the commit under test:

```
<runner> run --os linux --arch x86_64 --distro ubuntu --sha <commit> --stall-timeout off \
  --needs rust@1.99.1 --mem 8G --cpus 4 --artifact 'first-light*' -- bash -c 'set -o pipefail
    cargo test --locked -p k5-net --features host-tests --profile bench-loop --test first_light --no-run 2>&1 | tee build.log
    bin=$(grep -o "[^ (]*/deps/first_light-[0-9a-f]*" build.log | tail -1)
    test -x "$bin" || { echo "no test binary" >&2; exit 4; }
    cp "$bin" first-light && sha256sum first-light | tee first-light.sha256'
```

## Running it on the test box

Copy `first-light` to the box and check its sha256. Then, as root, from the directory
holding it, one command:

```
sudo env K5_HOST_NETNS="$(readlink /proc/self/ns/net)" timeout 900 unshare --net -- ./first-light > first-light-results.txt 2>&1; echo "exit=$?" >> first-light-results.txt
```

- `K5_HOST_NETNS` is expanded in the calling shell, so it records the host's namespace;
  the program refuses to run if its own namespace is that one.
- Every interface, address, route and `ip_forward` setting it makes is inside the
  namespaces it runs in, which are anonymous and die with its processes.
- Results go to standard output and error: one `PASS` or `FAIL` line per check, the
  measurements, and `first-light: PASSED` or `FAILED` at the end. `exit=0` means every
  check passed; anything else, with what failed printed, is still a result worth
  sending.
- It takes about five minutes. `timeout 900` is a hard stop.

**Before and after**, paste into what you send back: `ip -o link`, `ip netns list`, and
`ls /run/netns 2>/dev/null`. The host's link list must be the same after, and `ip netns
list` empty. Then delete `first-light` and the results from the box.
