# The test network on a lent Linux machine (`tests/network_host.rs`)

A test network made by its own tools and run by the plain release `k5net` binary: two
hubs, a signer host, an admin machine and a machine that joins, each a network namespace
of its own with a real TUN, joined by a bridge in the test's own namespace. Every step is
`k5net …` as an operator runs it: `key`, `network record|token|standby|create|cosign|
start`, five `k5net run` daemons, `add`, `cosign-invite`, `invite issue`, `join <file>`,
the two CHECK CODEs compared, `invite decide … yes`, `approve` (shown, then
`--confirm`), `publish 23`; then an ICMP echo through both TUNs, a lease change and a
removal through the approver, and `SIGTERM` to every daemon (each must exit 0).
`src/tools/` documents the tools; `tests/network.rs` runs the same with in-process
daemons in the normal gate.

**What it needs:** root, `/dev/net/tun`, `ip`, `nsenter`, `unshare`, `ping`, `kill`,
`sysctl`. A missing one is a failure, never a skip. Nothing is installed: everything it
makes (namespaces, links, the bridge, TUNs, routes) is inside namespaces that end with
it, and its files are in one directory under `/tmp` that it removes.

## Build (a compute node, Linux x86-64)

The binary under test is the plain release build; the test program is built after it
(a test build turns on test-only features, and must not replace the binary under test):

```sh
cargo build --release --locked -p k5-net --bin k5net
mkdir -p network-host-pkg && cp "$CARGO_TARGET_DIR/release/k5net" network-host-pkg/
cargo test --release --locked -p k5-net --test network_host --no-run 2>&1 | tee build.txt
cp "$(grep -o '/[^ )]*deps/network_host-[0-9a-f]*' build.txt | head -n 1)" network-host-pkg/network-host
(cd network-host-pkg && sha256sum k5net network-host > SHA256SUMS)
tar czf network-host-pkg.tar.gz network-host-pkg
```

## Run (the lent machine, as root, one command)

From the unpacked package:

```sh
sudo env K5_HOST_NETNS="$(readlink /proc/self/ns/net)" timeout 900 unshare --net -- ./network-host > network-host-results.txt 2>&1; echo "exit=$?" >> network-host-results.txt
```

It refuses to run in the machine's own network namespace. Results: one `PASS` or `FAIL`
line per check; on a failure each daemon's last 60 log lines; then `network-host:
PASSED` or `network-host: FAILED`, and the exit code follows it. About two minutes.
