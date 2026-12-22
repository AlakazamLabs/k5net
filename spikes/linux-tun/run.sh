#!/usr/bin/env bash
# Build the Linux TUN spike and run it inside a fresh user + network namespace
# on a Linux compute node (never on a dev Mac, never in the host namespace).
#
#   spikes/linux-tun/run.sh            unit tests, then every probe and the bench
#   spikes/linux-tun/run.sh --no-bench unit tests and probes only
#
# If `unshare --user --map-root-user --net` is refused, it says so and exits 3
# without trying anything else.
set -euo pipefail

root="$(git rev-parse --show-toplevel)"
cd "$root"
echo "== commit: $(git rev-parse HEAD)"
echo "== kernel: $(uname -srm)"
grep '^PRETTY_NAME=' /etc/os-release || true
cargo --version
rustc --version

cargo test --release --locked -p linux-tun-spike
cargo build --release --locked -p linux-tun-spike
bin="${CARGO_TARGET_DIR:-$root/target}/release/linux-tun-spike"
[ -x "$bin" ] || { echo "binary not found at $bin" >&2; exit 4; }

# Read-only facts about the job's sandbox, for the report: is the TUN driver
# loaded, is its device node visible here, and what confines this job.
echo "== sandbox facts (read only)"
if ls -l /dev/net/tun 2>&1; then :; else echo "   /dev/net/tun is not visible in this job"; fi
echo "   /proc/misc tun entry: $(grep -w tun /proc/misc || echo none)"
echo "   /sys/class/misc/tun/dev: $(cat /sys/class/misc/tun/dev 2>&1 || true)"
echo "   /dev mount: $(awk '$5 == "/dev" {print $9, $10, $6}' /proc/self/mountinfo | head -1)"
echo "   /dev entries: $(ls /dev | tr '\n' ' ')"
grep -E '^(NoNewPrivs|Seccomp|CapEff|CapBnd):' /proc/self/status | sed 's/^/   /'
echo "   apparmor: $(cat /proc/self/attr/current 2>/dev/null || echo n/a)"
for f in /proc/sys/kernel/unprivileged_userns_clone /proc/sys/user/max_user_namespaces \
         /proc/sys/kernel/apparmor_restrict_unprivileged_userns; do
    if [ -r "$f" ]; then echo "   $f = $(cat "$f")"; fi
done

host_ns="$(readlink /proc/self/ns/net)"
echo "== host netns $host_ns (recorded only; never touched)"

set +e
probe="$(unshare --user --map-root-user --net -- readlink /proc/self/ns/net 2>&1)"
rc=$?
set -e
if [ "$rc" -ne 0 ]; then
    echo "UNSHARE REFUSED (exit $rc): $probe"
    echo "Stopping here, as K2's rule says."
    exit 3
fi
echo "== unshare ok: new netns $probe"

K5_HOST_NETNS="$host_ns" exec unshare --user --map-root-user --net -- "$bin" "$@"
