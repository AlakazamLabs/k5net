#!/bin/sh
# The Linux install, run for real but walled off: two machines, each a network namespace
# of its own joined by a veth link, each installed with k5net-linux.sh (TEST MODE: its
# files under a test root, the stand-in systemctl of test/stub/ in place of systemd), its
# key made there, the other's line put in its peer file; then ping, k5net ping, TCP
# across the tunnel; status; uninstall; and the snapshots the Linux machine's operator takes of a real install
# (ip addr, route and rule, nft, sysctl, lsmod, the units) before install and after
# uninstall, which must be the same.
#
# For a lent Linux machine, as root, from the unpacked test package (not under /tmp, /run
# or /mnt, which the test covers with its own empty filesystems), one command:
#
#   sudo env K5_HOST_NETNS="$(readlink /proc/self/ns/net)" timeout 600 unshare --net --mount --propagation private -- sh ./test/ns-test.sh > ns-test-results.txt 2>&1; echo "exit=$?" >> ns-test-results.txt
#
# - The machine's own network namespace is recorded first, and the test refuses to run in
#   it. Everything it makes (namespaces, links, addresses, routes, TUNs) is inside
#   namespaces that die with it; every file it writes is on the memory filesystems it
#   mounts over /run, /tmp and /mnt in its own mount namespace, which the machine never
#   sees. Nothing is installed on the machine: no unit, no file in /usr, /etc or /var.
# - The process namespace is not unshared: the two test daemons (`k5net run`, as root) are
#   ordinary processes of the machine, each inside one of the test's network namespaces.
#   The test stops them however it ends: at its end, on exit, and on SIGINT, SIGTERM or
#   SIGHUP (from `timeout` or an operator), then it checks that none is left and prints
#   any that is. It finds them by `pkill -f "k5net run --config /mnt/k5ns/"`, a pattern
#   that matches only the test's own configuration path, which exists only in its own
#   mount namespace. (A SIGKILL to the test itself skips all this: then look for that
#   pattern with `pgrep -af` and stop what it finds.)
# - What it needs: root, /dev/net/tun, `ip`, `ss`, `ping`, `python3`, `sysctl`, `lsmod`
#   (and `nft` if the machine has it). A missing one is a failure, never a skip.
# - Results: one PASS or FAIL line per check, then `ns-test: PASSED` or `FAILED`; exit 0
#   only if every check passed. About two minutes.
#
# The tun module: the scripts record its state at install and unload it at uninstall only
# if install found it absent and k5net's start loaded it. Here the module is the
# machine's, shared by every namespace: the test prints its state before and after.

set -u
pkg=$(cd "$(dirname "$0")/.." && pwd)
fails=0
pass() { echo "PASS $*"; }
failc() { echo "FAIL $*"; fails=$((fails + 1)); }
die() {
    echo "ns-test: $*" >&2
    echo "ns-test: FAILED (could not run)"
    exit 2
}

[ "$(id -u)" = 0 ] || die "run as root (the command in this file's header)"
[ -n "${K5_HOST_NETNS:-}" ] || die "K5_HOST_NETNS is not set: use the command in this file's header"
[ "$(readlink /proc/self/ns/net)" != "$K5_HOST_NETNS" ] || die "this is the machine's own network namespace: run under unshare --net"
[ -c /dev/net/tun ] || die "/dev/net/tun is missing"
for t in ip ss ping python3 sysctl lsmod sha256sum; do
    command -v "$t" >/dev/null || die "$t is missing"
done
case "$pkg" in /tmp/* | /run/* | /mnt/*) die "unpack the package outside /tmp, /run and /mnt (the test mounts over them)" ;; esac
(cd "$pkg" && sha256sum -c SHA256SUMS) || die "the package's sums don't match"

echo "== ns-test: k5net $(cat "$pkg/BUILD" 2>/dev/null | head -n 1)"
echo "== kernel $(uname -r), $(nproc) CPUs; tun module: $(grep -q '^tun ' /proc/modules && echo loaded || (grep -qs '/tun\.ko' "/lib/modules/$(uname -r)/modules.builtin" && echo built-in) || echo 'not loaded')"

# Memory filesystems over /run (ip netns's files), /tmp and /mnt (the test roots), in
# this mount namespace only.
mount -t tmpfs -o mode=0755 k5ns-run /run || die "mounting over /run"
mount -t tmpfs -o mode=1777 k5ns-tmp /tmp || die "mounting over /tmp"
mount -t tmpfs -o mode=0755 k5ns-mnt /mnt || die "mounting over /mnt"
T=/mnt/k5ns
mkdir -p "$T"

# Stops the test's daemons (SIGTERM: each takes its tunnel down; SIGKILL after 10 s),
# deletes the namespaces, and checks that no test daemon is left. Once only.
cleaned=no
cleanup() {
    [ "$cleaned" = no ] || return 0
    cleaned=yes
    pat="k5net run --config $T/"
    pkill -TERM -f "$pat" 2>/dev/null
    i=0
    while pgrep -f "$pat" >/dev/null 2>&1 && [ "$i" -lt 50 ]; do
        sleep 0.2
        i=$((i + 1))
    done
    if pgrep -f "$pat" >/dev/null 2>&1; then
        echo "ns-test: cleanup: a test daemon did not stop in 10 s: SIGKILL"
        pkill -KILL -f "$pat" 2>/dev/null
        sleep 1
    fi
    ip netns del a 2>/dev/null
    ip netns del b 2>/dev/null
    left=$(pgrep -af "$pat" 2>/dev/null)
    if [ -n "$left" ]; then
        echo "ns-test: CLEANUP FAILED: still running:"
        echo "$left"
        return 1
    fi
    echo "ns-test: cleanup: no test daemon is running"
}
on_signal() { # on_signal <name> <exit code>
    trap - INT TERM HUP
    echo "ns-test: stopped by SIG$1"
    cleanup
    echo "ns-test: FAILED (stopped by SIG$1)"
    exit "$2"
}
trap 'cleanup' EXIT
trap 'on_signal INT 130' INT
trap 'on_signal TERM 143' TERM
trap 'on_signal HUP 129' HUP

ip netns add a && ip netns add b || die "ip netns add"
ip link add va netns a type veth peer name vb netns b || die "the veth link"
# The module list is taken after the harness made its own veth link (which may load the
# veth module): what is compared is what k5net does, not what the harness does.
lsmod | LC_ALL=C sort >"$T/lsmod.before"
ip -n a addr add 198.18.10.1/24 dev va
ip -n a addr add 2001:2:0:10::1/64 dev va nodad
ip -n b addr add 198.18.10.2/24 dev vb
ip -n b addr add 2001:2:0:10::2/64 dev vb nodad
for n in a b; do
    ip -n "$n" link set lo up
done
ip -n a link set va up
ip -n b link set vb up
sleep 3 # the link-local addresses settle (DAD), so the snapshots don't catch them midway

# Keys of `sysctl -a` that change by themselves (counters, random values): left out of
# the comparison, and listed here.
VOLATILE='^(kernel\.random\.(uuid|entropy_avail)|fs\.(dentry-state|file-nr|inode-nr|inode-state|aio-nr)|fs\.quota\.|kernel\.ns_last_pid|kernel\.pty\.nr|kernel\.perf_event_max_sample_rate|net\.netfilter\.nf_conntrack_count) '
echo "== sysctl keys left out of the comparison (they change by themselves): $VOLATILE"

snapshot() { # snapshot <node> <file>: what the operator snapshots, inside the node's namespace
    n=$1
    R="$T/$n/root"
    {
        echo "## ip addr"
        ip -n "$n" addr
        echo "## ip route (all tables, IPv4 and IPv6)"
        ip -n "$n" -4 route show table all
        ip -n "$n" -6 route show table all
        echo "## ip rule"
        ip -n "$n" -4 rule
        ip -n "$n" -6 rule
        echo "## nft list ruleset"
        if command -v nft >/dev/null; then ip netns exec "$n" nft list ruleset 2>&1; else echo "(nft is not on this machine)"; fi
        echo "## sysctl -a"
        ip netns exec "$n" sysctl -a 2>/dev/null | LC_ALL=C sort | grep -Ev "$VOLATILE"
        echo "## lsmod"
        lsmod | LC_ALL=C sort
        echo "## units (the stand-in systemd's unit files) and every file under the test root"
        (cd "$R" && find . | LC_ALL=C sort)
        echo "## UDP and TCP sockets"
        ip netns exec "$n" ss -Huan | LC_ALL=C sort
        ip netns exec "$n" ss -Htln | LC_ALL=C sort
    } >"$2"
}

STUB="$pkg/test/stub"
node() { # node <a|b> <args...>: k5net-linux.sh in that node's namespace and test root
    n=$1
    shift
    ip netns exec "$n" env K5NET_TEST_ROOT="$T/$n/root" PATH="$STUB:$PATH" sh "$pkg/k5net-linux.sh" "$@"
}
ctl() { # ctl <a|b> <k5net command...>
    n=$1
    shift
    ip netns exec "$n" "$T/$n/root/usr/local/bin/k5net" --socket "$T/$n/root/run/k5net/k5net.sock" "$@"
}

for n in a b; do
    # A fresh Ubuntu's directories where the script writes.
    mkdir -p "$T/$n/root/usr/local/bin" "$T/$n/root/etc/systemd/system/multi-user.target.wants" "$T/$n/root/var/lib" "$T/$n/root/run"
    snapshot "$n" "$T/$n.before"
done

PORT=15820
echo
echo "== install, each machine in its own namespace"
node a install --address 198.18.0.1 --address 2001:2:0:5::1 --mesh 198.18.0.0/24 --mesh 2001:2:0:5::/64 --port $PORT >"$T/a.install" 2>&1
rc=$?
sed 's/^/a | /' "$T/a.install"
[ "$rc" = 0 ] && pass "a: install (exit 0)" || failc "a: install exit $rc"
node b install --address 198.18.0.2 --address 2001:2:0:5::2 --mesh 198.18.0.0/24 --mesh 2001:2:0:5::/64 --port $PORT >"$T/b.install" 2>&1
rc=$?
sed 's/^/b | /' "$T/b.install"
[ "$rc" = 0 ] && pass "b: install (exit 0)" || failc "b: install exit $rc"

for n in a b; do
    if ip -n "$n" -o link show k5net0 >/dev/null 2>&1; then pass "$n: k5net0 is up after install"; else failc "$n: no k5net0"; fi
done

echo
echo "== each machine's public line, exchanged into the other's peer file"
node a key >"$T/a.line" || failc "a: key"
node b key >"$T/b.line" || failc "b: key"
for n in a b; do
    if awk '$1 == "peer" && NF == 4 && $2 ~ /^id=[0-9a-f]+$/ && length($2) == 35 && $3 ~ /^key=[0-9a-f]+$/ && length($3) == 68 && $4 ~ /^kem=[0-9a-f]+$/ && length($4) == 2372 { n++ } END { exit !(n == 1 && NR == 1) }' "$T/$n.line"; then pass "$n: key prints its public line"; else failc "$n: key's line"; fi
done
node a peer --line "$T/b.line" --endpoint 198.18.10.2:$PORT --also "[2001:2:0:10::2]:$PORT" --inner 198.18.0.2,2001:2:0:5::2 >"$T/a.peer" 2>&1
rc=$?
sed 's/^/a | /' "$T/a.peer" | cut -c1-200
[ "$rc" = 0 ] && pass "a: peer (exit 0)" || failc "a: peer exit $rc"
node b peer --line "$T/a.line" --endpoint 198.18.10.1:$PORT --also "[2001:2:0:10::1]:$PORT" --inner 198.18.0.1,2001:2:0:5::1 >"$T/b.peer" 2>&1
rc=$?
sed 's/^/b | /' "$T/b.peer" | cut -c1-200
[ "$rc" = 0 ] && pass "b: peer (exit 0)" || failc "b: peer exit $rc"

echo
echo "== across the tunnel"
up=""
i=0
while [ "$i" -lt 60 ]; do
    if ip netns exec a ping -c 1 -W 1 198.18.0.2 >/dev/null 2>&1; then up=$i; break; fi
    i=$((i + 1))
done
if [ -n "$up" ]; then pass "a reaches b's tunnel address (after about $up s)"; else failc "a never reached b through the tunnel in 60 s"; fi
for spec in "a 198.18.0.2" "b 198.18.0.1" "a 2001:2:0:5::2" "b 2001:2:0:5::1"; do
    set -- $spec
    if ip netns exec "$1" ping -c 5 -i 0.2 -W 2 "$2" >"$T/ping" 2>&1; then
        pass "$1 pings $2: $(tail -n 1 "$T/ping")"
    else
        failc "$1 pings $2"
        sed 's/^/    | /' "$T/ping"
    fi
done
if ctl a ping 198.18.0.2 --count 3 >"$T/kping" 2>&1; then pass "k5net ping from a"; else failc "k5net ping from a"; fi
sed 's/^/    | /' "$T/kping"
# TCP, 64 MiB from a to b through the tunnel (a check that a stream crosses, not a
# benchmark: two namespaces of one machine).
ip netns exec b python3 -I -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.bind(("198.18.0.2", 5201)); s.listen(1); s.settimeout(30)
c, _ = s.accept(); n = 0
while True:
    d = c.recv(1 << 16)
    if not d: break
    n += len(d)
print(n)
' >"$T/tcp.recv" 2>&1 &
spid=$!
sleep 1
ip netns exec a python3 -I -c '
import socket, time
s = socket.create_connection(("198.18.0.2", 5201), timeout=30)
b = b"\0" * (1 << 16); t = time.time()
for _ in range(1024): s.sendall(b)
s.shutdown(socket.SHUT_WR); s.recv(1); s.close()
print("%.0f Mbit/s" % (64 * 8 * 1.048576 / (time.time() - t)))
' >"$T/tcp.send" 2>&1
wait "$spid"
if [ "$(cat "$T/tcp.recv")" = 67108864 ]; then pass "TCP: 64 MiB a to b, all arrived ($(cat "$T/tcp.send"))"; else failc "TCP: $(cat "$T/tcp.recv") / $(cat "$T/tcp.send")"; fi

echo
echo "== status, each"
for n in a b; do
    node "$n" status >"$T/$n.status" 2>&1
    rc=$?
    sed 's/^/'"$n"' | /' "$T/$n.status" | cut -c1-220
    [ "$rc" = 0 ] && pass "$n: status (exit 0)" || failc "$n: status exit $rc"
    if grep -q '^fail ' "$T/$n.status"; then failc "$n: doctor has a failed check"; else pass "$n: doctor has no failed check"; fi
done

echo
echo "== uninstall, each"
for n in a b; do
    node "$n" uninstall >"$T/$n.uninstall" 2>&1
    rc=$?
    sed 's/^/'"$n"' | /' "$T/$n.uninstall"
    [ "$rc" = 0 ] && pass "$n: uninstall (exit 0)" || failc "$n: uninstall exit $rc"
    grep -q '^== nothing of k5net is left' "$T/$n.uninstall" && pass "$n: nothing of k5net is left" || failc "$n: uninstall found something left"
done

echo
echo "== the snapshots: before install and after uninstall must be the same"
for n in a b; do
    snapshot "$n" "$T/$n.after"
    if cmp -s "$T/$n.before" "$T/$n.after"; then
        pass "$n: ip addr, routes, rules, nft, sysctl, lsmod, units, files and sockets: no difference ($(wc -l <"$T/$n.after") lines)"
    else
        failc "$n: the snapshots differ"
        diff "$T/$n.before" "$T/$n.after" | sed 's/^/    | /'
    fi
done
lsmod | LC_ALL=C sort >"$T/lsmod.after"
if cmp -s "$T/lsmod.before" "$T/lsmod.after"; then pass "lsmod: the same before and after"; else failc "lsmod differs"; diff "$T/lsmod.before" "$T/lsmod.after"; fi
echo "-- the tun module, as each uninstall found it:"
grep -h -A1 -e '-- the tun module' "$T/a.uninstall" "$T/b.uninstall"
if pgrep -f "k5net run --config $T/" >/dev/null; then failc "a daemon of the test is still running"; else pass "no daemon of the test is running"; fi
cleanup && pass "cleanup: the namespaces deleted, no test daemon running" || failc "cleanup left a test daemon running"

echo
if [ "$fails" = 0 ]; then echo "ns-test: PASSED"; exit 0; fi
echo "ns-test: FAILED ($fails)"
exit 1
