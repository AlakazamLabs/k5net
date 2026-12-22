#!/usr/bin/env bash
# The TEST stage, run for real but walled off, in its split layout: a public-like server
# SRV that runs the hub alone (k5net.service's daemon, as root); a public-like server SIG
# of its own for the signer (`role signer`, `tunnel off`, as a user that is not root and
# holds no capability), whose firewall drops everything inbound but replies; and two
# machines each behind a NAT of its own: ADMIN (the admin's machine, the SSH client) and
# MEMBER (the machine that joins by invite, the SSH server). Each is a network
# namespace; nothing else. It runs the release `k5net` beside this script through
# RUN-SHEET.md's steps B to E7 in that layout (the TEST-stage section's commands for the
# signer), then checks the access rules, then F1 and F2 on MEMBER and ADMIN. Every
# command a machine runs is printed first, as `[MACHINE] command`.
#
#   [wan]     bridge br0, 198.19.0.0/24: the "internet"
#   [srv]     198.19.0.1         hub    UDP 0.0.0.0:5000      TUN k5net0 198.18.0.201
#   [sig]     198.19.0.4         signer UDP 0.0.0.0:5000      no TUN (tunnel off), uid 65534;
#                                its firewall: inbound dropped but replies and lo
#   [radm]    NAT: 198.19.0.2 (wan) / 198.19.1.1 (lan), masquerade
#   [adm]     198.19.1.10        ADMIN  UDP 0.0.0.0:5000      TUN k5net0 198.18.0.21
#   [rmem]    NAT: 198.19.0.3 (wan) / 198.19.2.1 (lan), masquerade
#   [mem]     198.19.2.10        MEMBER UDP 0.0.0.0:5000      TUN k5net0 198.18.0.30
#
# Why the signer has a host (an IP address) of its own: on the hub's host it would send
# from the hub's own address, and a path request from one of a machine's own addresses
# is never answered (k5p-paths §2): the signer's path to the hub would never be
# validated (the TEST stage's two first rehearsals).
#
# ADMIN and MEMBER have no route to each other's network: only the NATs' wan addresses
# are on the "internet", and each NAT lets in only replies.
#
# The access rules (network.conf): `rule role:admin role:server tcp 22` and
# `rule role:admin role:server icmp`. MEMBER joins as role server. So ADMIN may open TCP
# 22 and ping to MEMBER; nothing else opens in either direction, and nothing at all
# reaches ADMIN but replies.
#
# For one machine with root, from the unpacked package (not under /tmp, /run or /mnt,
# which the test covers with memory filesystems of its own), one command:
#
#   sudo env K5_HOST_NETNS="$(readlink /proc/self/ns/net)" timeout 900 unshare --net --mount --propagation private -- bash ./bringup-test.sh > bringup-results.txt 2>&1; echo "exit=$?" >> bringup-results.txt
#
# - It refuses to run in the machine's own network namespace. Every namespace, link,
#   address, route, NAT rule and TUN it makes is inside namespaces that die with it; its
#   files are on memory filesystems mounted over /run, /tmp and /mnt in its own mount
#   namespace, which the machine never sees. It installs nothing, adds no user, and
#   touches no firewall, route or setting of the machine.
# - It stops its daemons however it ends (at its end, on exit, on SIGINT, SIGTERM or
#   SIGHUP) and checks that none is left. They are found by the pattern
#   `k5net run --config /mnt/k5bu/`, which only its own files match.
# - What it needs: root, /dev/net/tun, ip, nsenter, python3, setpriv, ping, ss, sysctl,
#   pgrep, pkill, sha256sum, and nft or iptables (for the NATs, inside their namespaces).
#   A missing one is a failure, never a skip. tcpdump is used if it is there (a
#   failure's capture), and not needed.
# - On a failure it prints everything in one go: each daemon's log (`log debug`), each
#   daemon's `status --all --json` and `node-status`, each namespace's `ip addr`, `ip
#   route` and `ss -uanp`, SIG's firewall, and 10 s of UDP on SRV's and SIG's links.
# - Results: one PASS or FAIL line per check, then `bringup-test (split): PASSED` or
#   `bringup-test (split): FAILED …`; exit 0 only if every check passed. A few minutes.

set -u
pkg=$(cd "$(dirname "$0")" && pwd)
K5="$pkg/k5net"
fails=0
die() {
    echo "bringup-test: $*" >&2
    echo "bringup-test (split): FAILED (could not run)"
    exit 2
}

[ "$(id -u)" = 0 ] || die "run as root (the command in this file's header)"
[ -n "${K5_HOST_NETNS:-}" ] || die "K5_HOST_NETNS is not set: use the command in this file's header"
[ "$(readlink /proc/self/ns/net)" != "$K5_HOST_NETNS" ] || die "this is the machine's own network namespace: run under unshare --net"
[ -c /dev/net/tun ] || die "/dev/net/tun is missing"
for t in ip nsenter python3 setpriv ping ss sysctl pgrep pkill sha256sum timeout; do
    command -v "$t" >/dev/null || die "$t is missing"
done
if command -v nft >/dev/null; then nat=nft; elif command -v iptables >/dev/null; then nat=iptables; else die "neither nft nor iptables is there (the NATs need one, inside their namespaces)"; fi
case "$pkg" in /tmp/* | /run/* | /mnt/*) die "unpack the package outside /tmp, /run and /mnt (the test mounts over them)" ;; esac
(cd "$pkg" && sha256sum -c SHA256SUMS) || die "the package's sums don't match"
[ -x "$K5" ] || die "no k5net beside this script"

echo "== bringup-test: $(head -n 1 "$pkg/BUILD" 2>/dev/null)"
echo "== $("$K5" version); kernel $(uname -r), $(nproc) CPUs; NAT by $nat"

mount -t tmpfs -o mode=0755 k5bu-run /run || die "mounting over /run"
mount -t tmpfs -o mode=1777 k5bu-tmp /tmp || die "mounting over /tmp"
mount -t tmpfs -o mode=0755 k5bu-mnt /mnt || die "mounting over /mnt"
T=/mnt/k5bu
mkdir -p "$T"
chmod 0755 "$T"
# A private /etc (a copy, bound over it in this mount namespace alone): the names step
# (E7) writes the machines' names into its hosts file, which the machine never sees.
mkdir -p /mnt/k5bu-etc && cp -a /etc/. /mnt/k5bu-etc/ || die "copying /etc"
mount --bind /mnt/k5bu-etc /etc || die "binding the copy over /etc"
# The binary where the signer's user may run it too (the package may be in a home
# directory that user can't enter), checked against the package's sum.
install -m 0755 "$pkg/k5net" "$T/k5net" || die "copying k5net"
[ "$(sha256sum <"$pkg/k5net")" = "$(sha256sum <"$T/k5net")" ] || die "the copy of k5net differs"
K5="$T/k5net"
SIGNER_UID=65534

NSES="wan srv sig radm adm rmem mem"
cleaned=no
cleanup() {
    [ "$cleaned" = no ] || return 0
    cleaned=yes
    pat="k5net run --config $T/"
    pkill -TERM -f "$pat" 2>/dev/null
    i=0
    while pgrep -f "$pat" >/dev/null 2>&1 && [ "$i" -lt 75 ]; do
        sleep 0.2
        i=$((i + 1))
    done
    if pgrep -f "$pat" >/dev/null 2>&1; then
        echo "bringup-test: cleanup: a test daemon did not stop in 15 s: SIGKILL"
        pkill -KILL -f "$pat" 2>/dev/null
        sleep 1
    fi
    pkill -KILL -f "$T/tcp.py" 2>/dev/null
    for n in $NSES; do ip netns del "$n" 2>/dev/null; done
    left=$(pgrep -af "$pat" 2>/dev/null)
    if [ -n "$left" ]; then
        echo "bringup-test: CLEANUP FAILED: still running:"
        echo "$left"
        return 1
    fi
    echo "bringup-test: cleanup: no test daemon is running; the namespaces are deleted"
}
on_signal() {
    trap - INT TERM HUP
    echo "bringup-test: stopped by SIG$1"
    cleanup
    echo "bringup-test (split): FAILED (stopped by SIG$1)"
    exit "$2"
}
trap 'cleanup' EXIT
trap 'on_signal INT 130' INT
trap 'on_signal TERM 143' TERM
trap 'on_signal HUP 129' HUP

pass() { echo "PASS $*"; }
failc() { echo "FAIL $*"; fails=$((fails + 1)); }

# Everything a failure needs, in one go: each daemon's log, its status and node-status,
# each namespace's addresses, routes and sockets, SIG's firewall, and 10 s of UDP.
logs() {
    [ "${logged:-no}" = no ] || return 0
    logged=yes
    echo "==== the failure's capture"
    for m in hub signer admin member; do
        [ -S "$T/$m/run/k5net.sock" ] || continue
        echo "---- $m: status --all --json"
        timeout 10 "$K5" --socket "$T/$m/run/k5net.sock" status --all --json 2>&1 | sed 's/^/    /'
        echo "---- $m: node-status"
        timeout 10 "$K5" --socket "$T/$m/run/k5net.sock" node-status 2>&1 | sed 's/^/    /'
    done
    for n in srv sig adm mem radm rmem; do
        ip netns list 2>/dev/null | grep -qw "$n" || continue
        echo "---- namespace $n: ip addr, ip route, ip -6 route, ss -uanp"
        { ip -n "$n" addr; ip -n "$n" route; ip -n "$n" -6 route; ip netns exec "$n" ss -uanp; } 2>&1 | sed 's/^/    /'
    done
    if ip netns list 2>/dev/null | grep -qw sig; then
        echo "---- SIG's firewall"
        { ip netns exec sig nft list ruleset 2>/dev/null || ip netns exec sig iptables -S -v 2>/dev/null; } | sed 's/^/    /'
    fi
    if command -v tcpdump >/dev/null; then
        echo "---- 10 s of UDP on SRV's and SIG's links (does the signer send? does the hub answer?)"
        for n in srv sig; do
            ip netns list 2>/dev/null | grep -qw "$n" || continue
            timeout 10 ip netns exec "$n" tcpdump -l -n -i any -c 200 udp >"$T/tcpdump-$n.txt" 2>&1 &
        done
        sleep 11
        for n in srv sig; do
            [ -f "$T/tcpdump-$n.txt" ] || continue
            echo "    -- $n"
            sed 's/^/      /' "$T/tcpdump-$n.txt"
        done
    else
        echo "---- (no tcpdump on this machine: no capture)"
    fi
    for m in hub signer admin member; do
        [ -f "$T/$m/daemon.log" ] || continue
        echo "---- $m daemon log (log debug; the first 60 and last 150 lines but the socket's command lines)"
        grep -v 'event=control command=' "$T/$m/daemon.log" | head -n 60
        echo "     …"
        grep -v 'event=control command=' "$T/$m/daemon.log" | tail -n 150
    done
}
# The end on the first failed step: logs, cleanup, the last line.
stop_failed() {
    echo "FAIL $*"
    logs
    cleanup
    echo "bringup-test (split): FAILED (at: $*)"
    exit 1
}

# Machines: the namespace each runs in, and how its commands run.
ns_of() { case "$1" in HUB | SRV) echo srv ;; SIGNER | SIG) echo sig ;; ADMIN) echo adm ;; MEMBER) echo mem ;; esac; }
# on <MACHINE> <command...>: printed, then run in that machine's namespace (as root; the
# SIGNER's as its own user, with no capability; SIG is the signer's host's root, who
# alone may use the signer's control socket, as `sudo k5net --socket …` does). Its
# output is in $out, its status $st.
on() {
    local m="$1"
    shift
    echo "[$m] $*"
    if [ "$m" = SIGNER ]; then
        out=$(ip netns exec sig setpriv --reuid="$SIGNER_UID" --regid="$SIGNER_UID" --clear-groups \
            --inh-caps=-all --bounding-set=-all -- "$@" 2>&1)
    else
        out=$(ip netns exec "$(ns_of "$m")" "$@" 2>&1)
    fi
    st=$?
    [ -z "$out" ] || printf '%s\n' "$out" | sed 's/^/    /'
}
# must <step> <MACHINE> <command...>: a step that must exit 0.
must() {
    local name="$1"
    shift
    on "$@"
    [ "$st" -eq 0 ] || stop_failed "$name (exit $st)"
    pass "$name"
}
# has <step> <text>: the last output holds the text.
has() {
    if printf '%s' "$out" | grep -qF -- "$2"; then pass "$1"; else stop_failed "$1: no \`$2\` in the output"; fi
}
# wait_for <secs> <command...>: until it exits 0.
wait_for() {
    local secs="$1" t0
    shift
    t0=$(date +%s)
    while :; do
        "$@" && return 0
        [ $(($(date +%s) - t0)) -lt "$secs" ] || return 1
        sleep 1
    done
}

# ---------------------------------------------------------------------------------------
echo "== the namespaces: the internet, SRV, SIG, two NATs, ADMIN and MEMBER"
for n in $NSES; do ip netns add "$n" || die "ip netns add $n"; ip -n "$n" link set lo up; done
ip -n wan link add br0 type bridge && ip -n wan link set br0 up || die "the bridge"
wan_link() { # <ns> <wan address>
    ip link add "w-$1" netns wan type veth peer name wan0 netns "$1" || die "the link of $1"
    ip -n wan link set "w-$1" master br0 up
    ip -n "$1" addr add "$2/24" dev wan0
    ip -n "$1" link set wan0 up
}
wan_link srv 198.19.0.1
wan_link sig 198.19.0.4
wan_link radm 198.19.0.2
wan_link rmem 198.19.0.3
lan_link() { # <router> <machine> <lan> (the lan's first three bytes)
    ip link add lan0 netns "$1" type veth peer name eth0 netns "$2" || die "the link of $2"
    ip -n "$1" addr add "$3.1/24" dev lan0
    ip -n "$1" link set lan0 up
    ip -n "$2" addr add "$3.10/24" dev eth0
    ip -n "$2" link set eth0 up
    ip -n "$2" route add default via "$3.1"
    ip netns exec "$1" sysctl -qw net.ipv4.ip_forward=1 || die "forwarding in $1"
    if [ "$nat" = nft ]; then
        printf 'table ip k5nat {\n chain post {\n  type nat hook postrouting priority 100;\n  oifname "wan0" masquerade\n }\n}\n' |
            ip netns exec "$1" nft -f - || die "the NAT in $1"
    else
        ip netns exec "$1" iptables -t nat -A POSTROUTING -o wan0 -j MASQUERADE || die "the NAT in $1"
    fi
}
lan_link radm adm 198.19.1
lan_link rmem mem 198.19.2
for n in srv sig adm mem; do
    ip netns exec "$n" sysctl -qw net.ipv4.ip_forward=0 || die "forwarding off in $n"
    ip netns exec "$n" sysctl -qw net.ipv6.conf.all.forwarding=0 || die "v6 forwarding off in $n"
done
ip netns exec adm ping -c 1 -W 2 198.19.0.1 >/dev/null && pass "ADMIN reaches SRV through its NAT" || stop_failed "ADMIN reaches SRV through its NAT"
ip netns exec mem ping -c 1 -W 2 198.19.0.1 >/dev/null && pass "MEMBER reaches SRV through its NAT" || stop_failed "MEMBER reaches SRV through its NAT"
ip netns exec sig ping -c 1 -W 2 198.19.0.1 >/dev/null && pass "SIG reaches SRV" || stop_failed "SIG reaches SRV"

echo "== SIG's firewall: inbound dropped, but replies (established, related) and lo"
if [ "$nat" = nft ]; then
    printf 'table inet k5fw {\n chain in {\n  type filter hook input priority 0; policy drop;\n  iifname "lo" accept\n  ct state established,related accept\n }\n}\n' |
        ip netns exec sig nft -f - || die "SIG's firewall"
    ip netns exec sig nft list ruleset | sed 's/^/    /'
else
    { ip netns exec sig iptables -A INPUT -i lo -j ACCEPT &&
        ip netns exec sig iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT &&
        ip netns exec sig iptables -P INPUT DROP &&
        ip netns exec sig ip6tables -A INPUT -i lo -j ACCEPT &&
        ip netns exec sig ip6tables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT &&
        ip netns exec sig ip6tables -P INPUT DROP; } || die "SIG's firewall"
    ip netns exec sig iptables -S INPUT | sed 's/^/    /'
fi
if ip netns exec srv ping -c 1 -W 2 198.19.0.4 >/dev/null 2>&1; then stop_failed "SIG's firewall: a ping from SRV got in"; else pass "SIG's firewall: a ping from SRV gets no answer"; fi
ip netns exec sig ping -c 1 -W 2 198.19.0.1 >/dev/null && pass "SIG's firewall lets its own traffic's replies in" || stop_failed "SIG's firewall drops replies"
if ip netns exec adm ping -c 1 -W 2 198.19.2.10 >/dev/null 2>&1; then stop_failed "ADMIN must not reach MEMBER directly"; else pass "ADMIN has no direct way to MEMBER"; fi
if ip netns exec mem ping -c 1 -W 2 198.19.1.10 >/dev/null 2>&1; then stop_failed "MEMBER must not reach ADMIN directly"; else pass "MEMBER has no direct way to ADMIN"; fi

# Each machine's files: its configuration, its state directory (the desk in it), its
# control socket. The signer's are its user's; its machine folder above them stays
# root's, 0755 (the key file's rules: every folder above the signer's state is root's and
# not group- or world-writable, or the signer won't start with its key as a file).
for m in hub signer admin member; do mkdir -p "$T/$m/etc" "$T/$m/state/desk" "$T/$m/run"; done
chmod -R go-rwx "$T"
chmod 0755 "$T" "$T/signer"
chown -R "$SIGNER_UID:$SIGNER_UID" "$T/signer/etc" "$T/signer/state" "$T/signer/run"
conf() { # <machine dir> <network id>: the B1 configuration, the test's paths
    local m="$1" id="$2" v4 v6 role extra listen
    case "$m" in
    hub) v4=198.18.0.201 v6=2001:2:0:201::1 role=hub listen="listen 0.0.0.0:5000
listen [::]:5000" extra="" ;;
    signer) v4=198.18.0.23 v6=2001:2:0:23::1 role=signer listen="listen 0.0.0.0:5000" extra="tunnel off" ;;
    admin) v4=198.18.0.21 v6=2001:2:0:21::1 role=member listen="listen 0.0.0.0:5000
listen [::]:5000" extra="" ;;
    member) v4=198.18.0.30 v6=2001:2:0:30::1 role=member listen="listen 0.0.0.0:5000
listen [::]:5000" extra="" ;;
    esac
    {
        echo "network-id $id"
        echo "role $role"
        echo "address $v4"
        echo "address $v6"
        echo "mesh 198.18.0.0/24"
        echo "mesh 2001:2::/48"
        echo "$listen"
        [ -z "$extra" ] || echo "$extra"
        echo "state-dir $T/$m/state"
        echo "socket $T/$m/run/k5net.sock"
        echo "user-socket off"
        echo "log debug"
        # The names: ADMIN writes its block for the root oneshot's command,
        # as B1's k5net-hosts units run it; the others write none (one /etc here).
        if [ "$m" = admin ]; then echo "names block:$T/admin/run/hosts.block"; else echo "names off"; fi
    } >"$T/$m/etc/k5net.conf"
    chmod 0600 "$T/$m/etc/k5net.conf"
    [ "$m" != signer ] || chown "$SIGNER_UID:$SIGNER_UID" "$T/signer/etc/k5net.conf"
}
ZERO=0000000000000000000000000000000000000000000000000000000000000000
for m in hub signer admin member; do conf "$m" "$ZERO"; done
C() { echo "$T/$1/etc/k5net.conf"; }
S() { echo "$T/$1/run/k5net.sock"; }
D() { echo "$T/$1/state/desk"; }
# A file carried between machines as an operator does: copied, the same sum both ends,
# owned by the receiving machine's daemon user.
carry() { # <from file> <to file> [signer]
    install -m 0600 "$1" "$2" || stop_failed "carrying $(basename "$1")"
    [ "${3:-}" != signer ] || chown "$SIGNER_UID:$SIGNER_UID" "$2"
    [ "$(sha256sum <"$1")" = "$(sha256sum <"$2")" ] || stop_failed "the sums of $(basename "$1") differ"
    echo "    (carried $(basename "$1") to $(dirname "$2"), the same sha256 both ends)"
}

echo "== B2: each machine's keys"
must "B2 HUB: k5net key" HUB "$K5" key --config "$(C hub)"
must "B2 SIGNER: k5net key --signer (as its own user)" SIGNER "$K5" key --signer --config "$(C signer)"
must "B2 ADMIN: k5net key" ADMIN "$K5" key --config "$(C admin)"
must "B2 MEMBER: k5net key" MEMBER "$K5" key --config "$(C member)"
bad=$(find "$T/signer/state" ! -uid "$SIGNER_UID" | head -n 3)
[ -z "$bad" ] && pass "the signer's keys and state are its user's" || stop_failed "the signer's files not its user's: $bad"
bad=$(find "$T/signer/state/keys" -type f -perm /077 | head -n 3)
[ -z "$bad" ] && pass "the signer's key files are 0600" || stop_failed "readable by others: $bad"

echo "== B3: the records, carried to ADMIN"
must "B3 HUB: network record" HUB "$K5" network record "$(D hub)/hub-a.record" --config "$(C hub)"
must "B3 SIGNER: network record" SIGNER "$K5" network record "$(D signer)/signer.record" --config "$(C signer)"
has "B3 SIGNER: the record has the signer key" "signer key"
must "B3 ADMIN: network record" ADMIN "$K5" network record "$(D admin)/admin.record" --config "$(C admin)"
carry "$(D hub)/hub-a.record" "$(D admin)/hub-a.record"
carry "$(D signer)/signer.record" "$(D admin)/signer.record"

echo "== C1, C2, C3: tokens, network.conf, entry 0 (ADMIN)"
cd "$(D admin)" || stop_failed "cd ADMIN's desk"
must "C1 ADMIN: network token t1" ADMIN "$K5" network token t1
tok1=$(printf '%s\n' "$out" | sed -n 's/^token \([0-9a-f]\{68\}\).*/\1/p' | head -n 1)
must "C1 ADMIN: network token t2" ADMIN "$K5" network token t2
tok2=$(printf '%s\n' "$out" | sed -n 's/^token \([0-9a-f]\{68\}\).*/\1/p' | head -n 1)
[ -n "$tok1" ] && [ -n "$tok2" ] || stop_failed "C1: the two token lines"
must "C1 ADMIN: network standby" ADMIN "$K5" network standby standby.key standby.public
cat >network.conf <<EOF
name lab
test-network yes
v4 198.18.0.0/24
v6 2001:2::/48
signer signer.record
standby standby.public
token $tok1
token $tok2
hub hub-a.record 198.19.0.1:5000
hub-address hub-a.record 198.18.0.201 2001:2:0:201::1
member admin.record admin admin 198.18.0.21 2001:2:0:21::1
member signer.record signer signer 198.18.0.23 2001:2:0:23::1
routine-need 2
remove-need 1
hold-one 86400
rule role:admin role:server tcp 22
rule role:admin role:server icmp
EOF
echo "[ADMIN] network.conf:"
sed 's/^/    /' network.conf
must "C3 ADMIN: network create" ADMIN "$K5" network create network.conf --token t1 --token t2 --out lab.entry0.approved
NETWORK=$(printf '%s\n' "$out" | sed -n 's/.*network lab: id \([0-9a-f]\{64\}\).*/\1/p' | head -n 1)
[ -n "$NETWORK" ] || stop_failed "C3: the network id"
echo "    <NETWORK_ID> = $NETWORK"

echo "== C4: every configuration names the network"
for m in hub signer admin member; do
    sed -i "s/^network-id .*/network-id $NETWORK/" "$(C "$m")"
    grep -q "^network-id $NETWORK\$" "$(C "$m")" || stop_failed "C4 $m"
done
pass "C4: the four configurations name the network"

echo "== C5: the co-signature (SIGNER, as its own user)"
carry "$(D admin)/lab.entry0.approved" "$(D signer)/lab.entry0.approved" signer
must "C5 SIGNER: network cosign" SIGNER "$K5" network cosign "$(D signer)/lab.entry0.approved" --out "$(D signer)/lab.entry0" --config "$(C signer)"
for f in state top est signer-time signer-record test-network; do
    [ -f "$T/signer/state/$f" ] || stop_failed "C5: no $f in the signer's state"
done
bad=$(find "$T/signer/state" ! -uid "$SIGNER_UID" | head -n 3)
[ -z "$bad" ] && pass "C5: the signer's start-up state is written, its user's" || stop_failed "C5: not the signer's user's: $bad"

echo "== C6: HUB and ADMIN start from entry 0"
carry "$(D signer)/lab.entry0" "$(D hub)/lab.entry0"
carry "$(D signer)/lab.entry0" "$(D admin)/lab.entry0"
must "C6 HUB: network start" HUB "$K5" network start "$(D hub)/lab.entry0" --config "$(C hub)"
must "C6 ADMIN: network start" ADMIN "$K5" network start "$(D admin)/lab.entry0" --config "$(C admin)"

# ---------------------------------------------------------------------------------------
declare -A PID
start() { # <MACHINE> <dir>
    local m="$1" d="$2"
    if [ "$m" = SIGNER ]; then
        echo "[$m] (the k5net-signer.service unit, here:) setpriv --reuid=$SIGNER_UID … $K5 run --config $(C "$d")"
        ip netns exec sig setpriv --reuid="$SIGNER_UID" --regid="$SIGNER_UID" --clear-groups \
            --inh-caps=-all --bounding-set=-all -- "$K5" run --config "$(C "$d")" >"$T/$d/daemon.log" 2>&1 &
    else
        echo "[$m] (the k5net.service unit, here:) $K5 run --config $(C "$d")"
        ip netns exec "$(ns_of "$m")" "$K5" run --config "$(C "$d")" >"$T/$d/daemon.log" 2>&1 &
    fi
    PID[$d]=$!
}
ready() { "$K5" --socket "$(S "$1")" status --json 2>/dev/null | grep -q '"ready":true'; }

stop_daemon() { # <dir>: SIGTERM, then its exit code in $code
    kill -TERM "${PID[$1]}"
    local t0
    t0=$(date +%s)
    while kill -0 "${PID[$1]}" 2>/dev/null && [ $(($(date +%s) - t0)) -lt 20 ]; do sleep 0.2; done
    kill -0 "${PID[$1]}" 2>/dev/null && stop_failed "$1: the daemon did not stop in 20 s"
    wait "${PID[$1]}"
    code=$?
}
caught_up() { "$K5" --socket "$(S signer)" node-status 2>/dev/null | grep -q "caught up: true"; }

echo "== D1: the daemons started: HUB, then SIGNER, then ADMIN"
start HUB hub
wait_for 30 ready hub || stop_failed "D1 HUB: ready"

start SIGNER signer
sleep 2
start ADMIN admin
wait_for 90 ready signer || stop_failed "D1 SIGNER: ready"
wait_for 90 ready admin || stop_failed "D1 ADMIN: ready"
wait_for 90 caught_up || stop_failed "D1 SIGNER: caught up"
pass "D1 SIGNER: caught up (its node-status says caught up: true)"
for x in "HUB hub" "SIG signer" "ADMIN admin"; do
    set -- $x
    must "D1 $1: doctor" "$1" "$K5" --socket "$(S "$2")" doctor
    has "D1 $1: roster ready, epoch 0" "ready; epoch 0"
    if printf '%s\n' "$out" | grep -q '^fail'; then stop_failed "D1 $1: doctor has a fail line"; else pass "D1 $1: no fail line"; fi
done

echo "== the signer: not root, no capability, one UDP port (5000), nothing in from outside"
sp=${PID[signer]}
grep -E '^(Uid|CapEff|CapPrm|CapBnd|CapAmb):' "/proc/$sp/status" | sed 's/^/    /'
uid=$(awk '/^Uid:/ {print $3}' "/proc/$sp/status")
[ "$uid" = "$SIGNER_UID" ] && pass "SIGNER runs as uid $uid, not root" || stop_failed "SIGNER's uid is $uid"
for c in CapEff CapPrm CapAmb; do
    v=$(awk -v k="$c:" '$1 == k {print $2}' "/proc/$sp/status")
    [ "$v" = 0000000000000000 ] && pass "SIGNER $c is empty" || stop_failed "SIGNER $c is $v"
done
# k5net's UDP sockets, each named: the listen port; one wake sender on 127.0.0.1,
# never read (the one socket every wake is sent from); and one wake socket per lane on
# 127.0.0.1, CONNECTED to that sender, so the kernel drops a datagram from any other
# socket. Anything else is a failure.
udp_sockets() { # <MACHINE> <pid> <listen port>
    local m="$1" pid="$2" port="$3" socks sender n_listen=0 n_wake=0 n_sender=0 bad=""
    on "$m" ss -uanp
    socks=$(printf '%s\n' "$out" | grep "pid=$pid,")
    [ -n "$socks" ] || stop_failed "$m has no UDP socket"
    sender=$(printf '%s\n' "$socks" | awk '$1 == "UNCONN" && $4 ~ /^127\.0\.0\.1:/ {print $4}')
    echo "    $m's UDP sockets, named:"
    while read -r state _ _ local peer _; do
        case "$state $local $peer" in
        "UNCONN "*":$port "*)
            echo "      $local  the listen port (unconnected: K5P from anywhere)"; n_listen=$((n_listen + 1)) ;;
        "UNCONN 127.0.0.1:"*)
            echo "      $local  the wake sender (sends wakes; never read)"; n_sender=$((n_sender + 1)) ;;
        "ESTAB 127.0.0.1:"*)
            if [ "$peer" = "$sender" ]; then
                echo "      $local  a lane's wake socket, connected to the wake sender $peer: nothing else reaches it"
                n_wake=$((n_wake + 1))
            else
                bad="$bad $local->$peer"
            fi ;;
        *) bad="$bad $state:$local->$peer" ;;
        esac
    done <<<"$socks"
    [ -z "$bad" ] || stop_failed "$m has a UDP socket that is none of k5net's named ones:$bad"
    [ "$n_listen" -ge 1 ] && [ "$n_sender" = 1 ] && [ "$n_wake" -ge 1 ] ||
        stop_failed "$m's UDP sockets: $n_listen listen, $n_sender wake sender, $n_wake wake (want >= 1, 1, >= 1)"
    pass "$m's UDP sockets: the listen port $port ($n_listen), one wake sender and $n_wake wake socket(s) on 127.0.0.1, each connected to the sender"
}
udp_sockets SIG "$sp" 5000
udp_sockets HUB "${PID[hub]}" 5000
on SIG ip link show
if printf '%s\n' "$out" | grep -q 'k5net'; then stop_failed "SIG has a tunnel interface"; else pass "SIG has no tunnel interface (tunnel off)"; fi
on SIG ip route show table all
if printf '%s\n' "$out" | grep -q '198\.18\.\|2001:2:'; then stop_failed "SIG has a route into the mesh"; else pass "SIG has no route into the mesh"; fi
on HUB ip link show
if printf '%s\n' "$out" | grep -c 'k5net' | grep -qx 1; then pass "SRV has one tunnel interface (the hub's)"; else stop_failed "SRV's tunnel interfaces"; fi
# From outside, SIG's port and a port nothing listens on: no answer from either (the
# control port would say "refused" without the firewall's drop).
cat >"$T/probe.py" <<'PY'
import os, socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(2.0)
s.connect((sys.argv[1], int(sys.argv[2])))
v = "silence"
try:
    for _ in range(3):
        s.send(b"\x01" + os.urandom(1399))
        try:
            s.recv(2048)
            v = "answered"
            break
        except socket.timeout:
            pass
except ConnectionRefusedError:
    v = "refused"
print(v)
PY
for port in 5000 5001; do
    on SRV python3 "$T/probe.py" 198.19.0.4 "$port"
    [ "$out" = silence ] && pass "SRV -> SIG UDP $port: no answer (the firewall)" || stop_failed "SRV -> SIG UDP $port: $out"
done

echo "== D2: the signer caught up, heartbeats flowing"
fresh() { "$K5" --socket "$(S "$1")" node-status 2>/dev/null | grep -q "Fresh by a heartbeat"; }
wait_for 120 fresh admin || { on ADMIN "$K5" --socket "$(S admin)" node-status; stop_failed "D2 ADMIN: Fresh by a heartbeat"; }
must "D2 SIGNER: node-status" SIG "$K5" --socket "$(S signer)" node-status
has "D2 SIGNER: caught up" "caught up: true"
must "D2 ADMIN: node-status" ADMIN "$K5" --socket "$(S admin)" node-status
has "D2 ADMIN: Fresh by a heartbeat" "Fresh by a heartbeat"
hub_ok() { "$K5" --socket "$(S admin)" status 2>/dev/null | grep -q "session normal" &&
    "$K5" --socket "$(S admin)" status 2>/dev/null | grep -q "roster: a hub"; }
wait_for 60 hub_ok || true
must "D2 ADMIN: status" ADMIN "$K5" --socket "$(S admin)" status
has "D2 ADMIN: the hub's session is normal" "session normal"
has "D2 ADMIN: the roster says a hub" "roster: a hub"

# ---------------------------------------------------------------------------------------
echo "== E1: the invite (ADMIN)"
must "E1 ADMIN: k5net add" ADMIN "$K5" add member1 --token t1 --network network.conf --role server --v4 198.18.0.30 --v6 2001:2:0:30::1 --out . --config "$(C admin)"
INVITE=$(printf '%s\n' "$out" | sed -n 's/^invite \([0-9a-f]\{16\}\).*/\1/p' | head -n 1)
[ -n "$INVITE" ] || stop_failed "E1: the invite id"
for f in member1.invite-request member1.code member1.join-line; do
    [ "$(stat -c %a "$f")" = 600 ] || stop_failed "E1: $f is not 0600"
done
pass "E1: the three files, each 0600"

echo "== E2: the co-signature (SIGNER)"
carry "$(D admin)/member1.invite-request" "$(D signer)/member1.invite-request" signer
must "E2 SIGNER: cosign-invite" SIG "$K5" --socket "$(S signer)" cosign-invite "$(D signer)/member1.invite-request" "$(D signer)/member1.invite"
carry "$(D signer)/member1.invite" "$(D admin)/member1.invite"

echo "== E3: the invite issued (ADMIN)"
must "E3 ADMIN: invite issue" ADMIN "$K5" --socket "$(S admin)" invite issue "$(D admin)/member1.invite" "$(D admin)/member1.code"
has "E3: sent to the hub" "sent to 1 hub(s)"
must "E3 ADMIN: node-status" ADMIN "$K5" --socket "$(S admin)" node-status

echo "== E4: the join line carried; MEMBER's daemon started; the join begun"
carry "$(D admin)/member1.join-line" "$(D member)/member1.join-line"
start MEMBER member
wait_for 30 test -S "$(S member)" || stop_failed "E4 MEMBER: the daemon's socket"
echo "[MEMBER] $K5 join $(D member)/member1.join-line   (left running)"
ip netns exec mem "$K5" --socket "$(S member)" join "$(D member)/member1.join-line" >"$T/join.out" 2>&1 &
JOIN=$!
code_of() { grep -o 'CHECK CODE [0-9]\{6\}' | head -n 1 | awk '{print $3}'; }
codes() {
    mine=$(code_of <"$T/join.out")
    theirs=$("$K5" --socket "$(S admin)" node-status 2>/dev/null | code_of)
    [ -n "$mine" ] && [ -n "$theirs" ]
}
wait_for 90 codes || { sed 's/^/    /' "$T/join.out"; stop_failed "E4/E5: both CHECK CODEs shown"; }
echo "    MEMBER shows CHECK CODE $mine; ADMIN shows $theirs"
[ "$mine" = "$theirs" ] && pass "E5: the two CHECK CODEs are the same" || stop_failed "E5: the CHECK CODEs differ"

echo "== E5: yes, the approval, the publish (ADMIN)"
must "E5 ADMIN: invite decide yes" ADMIN "$K5" --socket "$(S admin)" invite decide "$INVITE" yes "$(D admin)/member1.add"
must "E5 ADMIN: approve (shown)" ADMIN "$K5" approve "$(D admin)/member1.add" --token "$(D admin)/t1" --token "$(D admin)/t2" --config "$(C admin)"
has "E5: the approver shows TEST NETWORK ONLY" "TEST NETWORK ONLY"
has "E5: the approver shows the member" "ADDS member member1"
has "E5: nothing signed yet" "nothing was signed"
ENTRY=$(printf '%s\n' "$out" | sed -n 's/^entry \([0-9a-f]\{64\}\).*/\1/p' | head -n 1)
[ -n "$ENTRY" ] || stop_failed "E5: the entry id shown"
must "E5 ADMIN: approve --confirm" ADMIN "$K5" approve "$(D admin)/member1.add" --token "$(D admin)/t1" --token "$(D admin)/t2" --confirm "$ENTRY" --out "$(D admin)/member1.approved" --config "$(C admin)"
must "E5 ADMIN: publish 23" ADMIN "$K5" --socket "$(S admin)" publish 23 "$(D admin)/member1.approved.submit"

echo "== E6: joined (MEMBER)"
t0=$(date +%s)
while kill -0 "$JOIN" 2>/dev/null && [ $(($(date +%s) - t0)) -lt 150 ]; do sleep 1; done
if kill -0 "$JOIN" 2>/dev/null; then kill "$JOIN"; sed 's/^/    /' "$T/join.out"; stop_failed "E6: k5net join did not end in 150 s"; fi
wait "$JOIN"
jst=$?
sed 's/^/    /' "$T/join.out"
[ "$jst" -eq 0 ] && grep -q "joined: this machine is a member of the network $NETWORK" "$T/join.out" &&
    pass "E6 MEMBER: joined (k5net join exit 0)" || stop_failed "E6 MEMBER: k5net join exit $jst"
must "E6 MEMBER: rm the join line" MEMBER rm "$(D member)/member1.join-line"
must "E6 ADMIN: rm the join line" ADMIN rm "$(D admin)/member1.join-line"

echo "== E7: the member works"
wait_for 120 fresh member || true
must "E7 MEMBER: node-status" MEMBER "$K5" --socket "$(S member)" node-status
has "E7 MEMBER: Fresh by a heartbeat" "Fresh by a heartbeat"
member_seen() { "$K5" --socket "$(S admin)" status 2>/dev/null | grep -q "roster: role server, lease direct yes relayed yes"; }
wait_for 60 member_seen || true
must "E7 MEMBER: status" MEMBER "$K5" --socket "$(S member)" status
has "E7 MEMBER: a roster line for the hub" "roster: a hub"
has "E7 MEMBER: a roster line for ADMIN" "roster: role admin"
must "E7 ADMIN: k5net ping MEMBER" ADMIN "$K5" --socket "$(S admin)" ping 198.18.0.30 --count 5
must "E7 ADMIN: ping MEMBER through the tunnel" ADMIN ping -c 5 -W 2 198.18.0.30
must "E7 MEMBER: doctor" MEMBER "$K5" --socket "$(S member)" doctor
has "E7 MEMBER: roster ready, epoch 1" "ready; epoch 1"
if printf '%s\n' "$out" | grep -q '^fail'; then stop_failed "E7 MEMBER: doctor has a fail line"; else pass "E7 MEMBER: no fail line"; fi
must "E7 ADMIN: status" ADMIN "$K5" --socket "$(S admin)" status
has "E7 ADMIN: MEMBER's roster line" "roster: role server, lease direct yes relayed yes"
# The names: ADMIN's block, put in /etc/hosts by the oneshot's command (as
# k5net-hosts.service runs it), and MEMBER reached by its name.
block_has_member() {
    grep -qx "198.18.0.30 member1.k5net" "$T/admin/run/hosts.block" 2>/dev/null &&
        grep -qx "2001:2:0:30::1 member1.k5net" "$T/admin/run/hosts.block" 2>/dev/null
}
wait_for 30 block_has_member || true
cp /etc/hosts /mnt/k5bu-hosts.before
must "E7 ADMIN: k5net hosts-apply (k5net-hosts.service's command)" ADMIN "$K5" hosts-apply --config "$(C admin)"
# Both of MEMBER's addresses, each asked for by its family: `getent hosts` gives one
# address only (the IPv6 one, where a name has both).
must "E7 ADMIN: getent ahostsv4 member1.k5net" ADMIN getent ahostsv4 member1.k5net
has "E7 ADMIN: member1.k5net is MEMBER's IPv4 tunnel address" "198.18.0.30"
must "E7 ADMIN: getent ahostsv6 member1.k5net" ADMIN getent ahostsv6 member1.k5net
has "E7 ADMIN: member1.k5net is MEMBER's IPv6 tunnel address" "2001:2:0:30::1"
must "E7 ADMIN: ping MEMBER by its name, IPv4" ADMIN ping -4 -c 3 -W 2 member1.k5net
must "E7 ADMIN: ping MEMBER by its name, IPv6" ADMIN ping -6 -c 3 -W 2 member1.k5net
if head -c "$(wc -c </mnt/k5bu-hosts.before)" /etc/hosts | cmp -s - /mnt/k5bu-hosts.before; then
    pass "E7 ADMIN: /etc/hosts's own lines are as they were, k5net's block after them"
else
    stop_failed "E7 ADMIN: /etc/hosts's own lines changed"
fi
must "E7 ADMIN: doctor's names line" ADMIN "$K5" --socket "$(S admin)" doctor
has "E7 ADMIN: doctor sees the block in /etc/hosts" "name(s) <name>.k5net in /etc/hosts"

# ---------------------------------------------------------------------------------------
echo "== the access rules: ADMIN may open TCP 22 and ping to MEMBER; nothing else opens"
cat >"$T/tcp.py" <<'EOF'
import socket, sys
cmd, host, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
if cmd == "serve":
    log = sys.argv[4]
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((host, port))
    s.listen(8)
    open(log, "w").close()
    while True:
        c, a = s.accept()
        with open(log, "a") as f:
            f.write("accepted %s\n" % (a[0],))
        c.settimeout(5)
        try:
            d = c.recv(100)
            c.sendall(b"echo " + d)
        except OSError:
            pass
        c.close()
else:
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_STREAM)
    s.settimeout(6)
    try:
        s.connect((host, port))
        s.sendall(b"k5net-ssh-like")
        d = s.recv(100)
    except OSError as e:
        print("not connected: %s" % e)
        sys.exit(1)
    if d != b"echo k5net-ssh-like":
        print("connected, but the echo was %r" % d)
        sys.exit(1)
    print("connected; the echo came back")
EOF
serve() { # <ns> <port> <log>
    ip netns exec "$1" python3 "$T/tcp.py" serve :: "$2" "$3" >/dev/null 2>&1 &
}
serve mem 22 "$T/mem-22.log"
serve mem 8080 "$T/mem-8080.log"
serve adm 22 "$T/adm-22.log"
serve adm 8080 "$T/adm-8080.log"
serve srv 2222 "$T/srv-2222.log"
sleep 1
for f in mem-22 mem-8080 adm-22 adm-8080 srv-2222; do [ -f "$T/$f.log" ] || stop_failed "the listener $f did not start"; done
must "ADMIN -> MEMBER TCP 22 (IPv4) passes" ADMIN python3 "$T/tcp.py" connect 198.18.0.30 22
must "ADMIN -> MEMBER TCP 22 (IPv6) passes" ADMIN python3 "$T/tcp.py" connect 2001:2:0:30::1 22
refused() { # <name> <MACHINE> <command...>
    local name="$1"
    shift
    on "$@"
    [ "$st" -ne 0 ] && pass "$name: refused" || stop_failed "$name: it got through"
}
refused "ADMIN -> MEMBER TCP 8080" ADMIN python3 "$T/tcp.py" connect 198.18.0.30 8080
refused "MEMBER -> ADMIN TCP 22" MEMBER python3 "$T/tcp.py" connect 198.18.0.21 22
refused "MEMBER -> ADMIN TCP 22 (IPv6)" MEMBER python3 "$T/tcp.py" connect 2001:2:0:21::1 22
refused "MEMBER -> ADMIN TCP 8080" MEMBER python3 "$T/tcp.py" connect 198.18.0.21 8080
refused "MEMBER -> ADMIN ping" MEMBER ping -c 2 -W 2 198.18.0.21
refused "SRV -> MEMBER TCP 22 (the hub's own tunnel address)" HUB python3 "$T/tcp.py" connect 198.18.0.30 22
refused "MEMBER -> SRV TCP 2222 (the hub's tunnel address)" MEMBER python3 "$T/tcp.py" connect 198.18.0.201 2222
n22=$(grep -c accepted "$T/mem-22.log")
[ "$n22" = 2 ] && pass "MEMBER's port 22 accepted exactly ADMIN's two connections" || stop_failed "MEMBER's port 22 accepted $n22"
grep -q '198\.18\.0\.21' "$T/mem-22.log" && grep -q '2001:2:0:21::1' "$T/mem-22.log" &&
    pass "they came from ADMIN's tunnel addresses" || { cat "$T/mem-22.log"; stop_failed "the sources of MEMBER's port 22"; }
for f in mem-8080 adm-22 adm-8080 srv-2222; do
    [ ! -s "$T/$f.log" ] && pass "$f accepted nothing" || { cat "$T/$f.log"; stop_failed "$f accepted a connection"; }
done
must "ADMIN: status (the path to MEMBER)" ADMIN "$K5" --socket "$(S admin)" status
pkill -KILL -f "$T/tcp.py"

# ---------------------------------------------------------------------------------------
# Stage U: the upgrade, on MEMBER (milestone 6; run sheet U1 to U3). The system's paths
# the upgrade writes (/usr/local/lib/k5net, /usr/local/bin, /etc/systemd/system and
# /var/log) are tmpfs in this test's own mount namespace: nothing of the host's is
# touched. systemctl and systemd-run are stand-ins ($T/standin) that start, stop and
# restart MEMBER's real daemon in its namespace from the unit's own ExecStart line, so a
# rewritten unit starts what it names. The builds are the kit's upgrade-test/ (test
# builds: they trust the test key, and this is a test network).
echo "== U: MEMBER adopted, upgraded, and a broken upgrade rolled back by itself"
U="$pkg/upgrade-test"
for f in k5net-1.0.0 k5net-1.1.0.tar.gz k5net-1.2.0.tar.gz; do
    [ -f "$U/$f" ] || die "the kit has no upgrade-test/$f (package-bringup.sh makes it)"
done
for m in /usr/local/lib /usr/local/bin /etc/systemd/system /var/log; do
    mkdir -p "$m" && mount -t tmpfs -o mode=0755 k5bu-up "$m" || die "mounting over $m"
done
mkdir -p "$T/standin" "$T/up"
cat >"$T/standin/systemctl" <<EOF
#!/usr/bin/env bash
# A stand-in for systemd, for MEMBER's k5net.service alone, in its namespace.
pidf=$T/member/standin.pid
start() {
    exe=\$(sed -n 's/^ExecStart=//p' /etc/systemd/system/k5net.service)
    ip netns exec mem \$exe >>$T/member/daemon.log 2>&1 &
    echo \$! >\$pidf
}
stop() {
    [ -f \$pidf ] || return 0
    kill -TERM \$(cat \$pidf) 2>/dev/null
    for _ in \$(seq 100); do kill -0 \$(cat \$pidf) 2>/dev/null || break; sleep 0.2; done
    rm -f \$pidf
}
case "\$1 \$2" in
"daemon-reload "*) ;;
"restart k5net.service") stop; start ;;
"start k5net.service") start ;;
"stop k5net.service") stop ;;
"show -p") echo 0 ;;
*) echo "standin systemctl: \$*" >&2; exit 1 ;;
esac
EOF
cat >"$T/standin/systemd-run" <<EOF
#!/usr/bin/env bash
# A stand-in for a transient unit: the command after the options, in the background.
while [ "\${1#-}" != "\$1" ]; do
    case "\$1" in -p) shift 2 ;; *) shift ;; esac
done
PATH=$T/standin:\$PATH nohup "\$@" >>$T/up/watcher.log 2>&1 &
EOF
chmod 0755 "$T/standin/systemctl" "$T/standin/systemd-run"
UP() { PATH="$T/standin:$PATH" "$@"; }
upstatus() { UP /usr/local/bin/k5net upgrade --status 2>&1; }
program() { "$K5" --socket "$(S member)" status 2>/dev/null | sed -n 's/^program: started as //p'; }
keys_sum() { (cd "$T/member/state/keys" && sha256sum ./*) | sha256sum; }
# The program MEMBER's running daemon was started from, as the kernel resolved it (the
# version directory `current` named at its start): `ip netns exec` execs it, so the
# stand-in's pid is the daemon's.
running() { readlink "/proc/$(cat "$T/member/standin.pid" 2>/dev/null)/exe" 2>/dev/null; }
# MEMBER as a v0.1 install has it: the program a file at /usr/local/bin/k5net, the unit
# starting it there; its daemon restarted from it (by the stand-in).
echo "[MEMBER] (v0.1's layout:) install -m 0755 k5net-1.0.0 /usr/local/bin/k5net; the unit names it"
install -m 0755 "$U/k5net-1.0.0" /usr/local/bin/k5net || die "the v0.1 layout"
echo "ExecStart=/usr/local/bin/k5net run --config $(C member)" >/etc/systemd/system/k5net.service
f1_stop() { # <dir>: SIGTERM to the daemon start() started, and wait
    kill -TERM "${PID[$1]}"
    t0=$(date +%s)
    while kill -0 "${PID[$1]}" 2>/dev/null && [ $(($(date +%s) - t0)) -lt 20 ]; do sleep 0.2; done
    wait "${PID[$1]}" 2>/dev/null
}
f1_stop member
UP systemctl start k5net.service
wait_for 60 ready member || failc "U: MEMBER's daemon, started from /usr/local/bin"
[ "$(program)" = /usr/local/bin/k5net ] && pass "U0 MEMBER: started as /usr/local/bin/k5net (v0.1's layout)" || failc "U0 MEMBER: started as $(program)"
keys0=$(keys_sum)

echo "[MEMBER] k5net upgrade --adopt --config $(C member)"
out=$(UP /usr/local/bin/k5net upgrade --adopt --config "$(C member)" 2>&1)
st=$?
printf '%s\n' "$out"
[ "$st" = 0 ] && printf '%s' "$out" | grep -q "is healthy" && pass "U1 MEMBER: adopted, restarted through current, healthy" || failc "U1 MEMBER: the adopt (exit $st)"
[ "$(program)" = /usr/local/lib/k5net/current/k5net ] && pass "U1 MEMBER: the daemon started as /usr/local/lib/k5net/current/k5net" || failc "U1 MEMBER: started as $(program)"
grep -q '^ExecStart=/usr/local/lib/k5net/current/k5net ' /etc/systemd/system/k5net.service && pass "U1 MEMBER: the unit starts current/k5net" || failc "U1 MEMBER: the unit"
case "$(running)" in /usr/local/lib/k5net/1.0.0-adopted-*/k5net) pass "U1 MEMBER: the daemon runs 1.0.0 ($(running))" ;; *) failc "U1 MEMBER: the daemon runs '$(running)'" ;; esac

# U2: a good upgrade, committed by its watcher.
echo "[MEMBER] k5net upgrade k5net-1.1.0.tar.gz --confirm 1.1.0"
out=$(UP /usr/local/bin/k5net upgrade "$U/k5net-1.1.0.tar.gz" --confirm 1.1.0 --config "$(C member)" 2>&1)
st=$?
printf '%s\n' "$out"
[ "$st" = 0 ] && pass "U2 MEMBER: 1.1.0 switched to; the watcher started" || failc "U2 MEMBER: the upgrade (exit $st)"
committed() { upstatus | grep -q "committed"; }
wait_for 180 committed || failc "U: the watcher's verdict on 1.1.0"
upstatus
case "$(readlink /usr/local/lib/k5net/current)" in */1.1.0-*) pass "U2 MEMBER: committed, current names 1.1.0" ;; *) failc "U2 MEMBER: current is $(readlink /usr/local/lib/k5net/current)" ;; esac
wait_for 60 ready member || failc "U: MEMBER ready on 1.1.0"
case "$(running)" in /usr/local/lib/k5net/1.1.0-*/k5net) pass "U2 MEMBER: the daemon runs 1.1.0 ($(running))" ;; *) failc "U2 MEMBER: the daemon runs '$(running)', not 1.1.0" ;; esac
case "$(running)" in
/usr/local/lib/k5net/1.1.0-*/k5net) [ "$("$K5" --socket "$(S member)" status 2>/dev/null | head -n 1 | grep -c '^up ')" = 1 ] && pass "U2 MEMBER: its tunnel up on 1.1.0" || failc "U2 MEMBER: no tunnel on 1.1.0" ;;
*) failc "U2 MEMBER: its tunnel on 1.1.0 (not running 1.1.0)" ;;
esac

# U3: a broken upgrade (its daemon never comes up), rolled back by the watcher.
echo "[MEMBER] k5net upgrade k5net-1.2.0.tar.gz --confirm 1.2.0   (a build that never comes up)"
out=$(UP /usr/local/bin/k5net upgrade "$U/k5net-1.2.0.tar.gz" --confirm 1.2.0 --config "$(C member)" 2>&1)
st=$?
printf '%s\n' "$out"
[ "$st" = 0 ] && pass "U3 MEMBER: 1.2.0 switched to; the watcher started" || failc "U3 MEMBER: the upgrade (exit $st)"
rolled() { upstatus | grep -q "rolled back"; }
wait_for 240 rolled || failc "U: the watcher's rollback from 1.2.0"
upstatus
case "$(readlink /usr/local/lib/k5net/current)" in */1.1.0-*) pass "U3 MEMBER: rolled back by itself, current names 1.1.0" ;; *) failc "U3 MEMBER: current is $(readlink /usr/local/lib/k5net/current)" ;; esac
wait_for 60 ready member || failc "U: MEMBER ready again on 1.1.0"
case "$(running)" in /usr/local/lib/k5net/1.1.0-*/k5net) pass "U3 MEMBER: the daemon runs 1.1.0 again ($(running))" ;; *) failc "U3 MEMBER: the daemon runs '$(running)', not 1.1.0" ;; esac
[ "$(keys_sum)" = "$keys0" ] && pass "U MEMBER: its keys untouched through the adopt and both upgrades" || failc "U MEMBER: its keys changed"

# Back to the test's own start, for F1: the stand-in's daemon stopped, MEMBER's started.
UP systemctl stop k5net.service
start MEMBER member
wait_for 60 ready member || failc "U: MEMBER's daemon, started again"
for m in /var/log /etc/systemd/system /usr/local/bin /usr/local/lib; do umount "$m" || failc "umount $m"; done

# ---------------------------------------------------------------------------------------
echo "== F1 and F2 on MEMBER, then ADMIN"
f1() { # <MACHINE> <dir>
    local m="$1" d="$2" code
    echo "[$m] (systemctl disable --now k5net.service, here:) kill -TERM ${PID[$d]}"
    kill -TERM "${PID[$d]}"
    t0=$(date +%s)
    while kill -0 "${PID[$d]}" 2>/dev/null && [ $(($(date +%s) - t0)) -lt 20 ]; do sleep 0.2; done
    kill -0 "${PID[$d]}" 2>/dev/null && stop_failed "F1 $m: the daemon did not stop in 20 s"
    wait "${PID[$d]}"
    code=$?
    [ "$code" -eq 0 ] && pass "F1 $m: the daemon stopped, exit 0" || stop_failed "F1 $m: the daemon's exit $code"
    must "F1 $m: rm its files" "$m" rm -r "$T/$d/etc" "$T/$d/state" "$T/$d/run"
}
f2() { # <MACHINE> <dir>
    local m="$1" d="$2" n
    on "$m" ls -ld "$T/$d/etc" "$T/$d/state" "$T/$d/run"
    [ "$(printf '%s\n' "$out" | grep -c 'No such file or directory')" = 3 ] && pass "F2 $m: no file left" || stop_failed "F2 $m: files left"
    on "$m" ip link show k5net0
    [ "$st" -ne 0 ] && pass "F2 $m: no k5net0" || stop_failed "F2 $m: k5net0 is still there"
    on "$m" sh -c 'ip route show table all; ip -6 route show table all'
    n=$(printf '%s\n' "$out" | grep -c k5net0)
    [ "$n" = 0 ] && pass "F2 $m: no route through k5net0" || stop_failed "F2 $m: $n routes left"
    on "$m" ss -uanp
    n=$(printf '%s\n' "$out" | grep -c k5net)
    [ "$n" = 0 ] && pass "F2 $m: no k5net socket" || stop_failed "F2 $m: $n sockets left"
    n=$(pgrep -fc "k5net run --config $T/$d/")
    [ "$n" = 0 ] && pass "F2 $m: no k5net process" || stop_failed "F2 $m: $n processes left"
}
f1 MEMBER member
f2 MEMBER member
f1 ADMIN admin
f2 ADMIN admin

echo "== SIG and SRV: the signer and the hub stopped (SIGTERM, exit 0)"
for d in signer hub; do
    kill -TERM "${PID[$d]}"
    t0=$(date +%s)
    while kill -0 "${PID[$d]}" 2>/dev/null && [ $(($(date +%s) - t0)) -lt 20 ]; do sleep 0.2; done
    wait "${PID[$d]}"
    code=$?
    [ "$code" -eq 0 ] && pass "$d: stopped, exit 0" || failc "$d: exit $code"
done

cleanup || failc "cleanup"
if [ "$fails" -eq 0 ]; then
    echo "bringup-test (split): PASSED"
    exit 0
fi
logs
echo "bringup-test (split): FAILED ($fails check(s))"
exit 1
