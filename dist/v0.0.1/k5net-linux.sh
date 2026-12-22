#!/bin/sh
# k5net v0.0.1, a test build (dev-static-peers): install, status and uninstall on Linux
# (systemd). RUN-SHEET.md says when to run each step; FOOTPRINT.md lists everything it
# adds. Run it from the unpacked package folder, which holds `k5net`, `k5net.service`,
# this script and SHA256SUMS.
#
#   sudo sh k5net-linux.sh install --address <tunnel IPv4> [--address <tunnel IPv6>]
#                                  --mesh <IPv4 prefix> [--mesh <IPv6 prefix>] --port <UDP port>
#   sudo sh k5net-linux.sh key        this machine's public line (made on this machine)
#   sudo sh k5net-linux.sh peer --line <file> --endpoint <ip:port> [--also <ip:port>]
#                               --inner <ip>[,<ip>]
#                                     the other machine, into the peer file; restarts
#   sudo sh k5net-linux.sh status     the service, `k5net status`, `k5net doctor`, the
#                                     interface, its routes, the UDP sockets, the log
#   sudo sh k5net-linux.sh uninstall  stops it, removes everything install added, and
#                                     checks each thing gone
#   sh k5net-linux.sh udp-check --port <UDP port> [--seconds N]
#                                     before install: answers each datagram on the port
#                                     with the address it came from (no root needed)
#   sh k5net-linux.sh check-range <prefix>...
#                                     the routes of this machine that overlap each prefix
#                                     (k5net's clash rule); exits 1 if any. Read-only
#
# Every step prints what it does and what it finds, and exits non-zero on any failure.
# Nothing here touches the firewall, DNS, sysctls or any interface but the tunnel's own.
#
# K5NET_TEST_ROOT (tests only, never in a real install): every path is taken under that
# folder, and `systemctl` and `journalctl` are whatever is first on PATH (the test's
# stand-ins). The interface, routes and sockets are real: the test runs in a network
# namespace of its own (test/ns-test.sh).

set -eu

VERSION=0.0.1
# The test pair's network id: the SHA-256 of "k5net v0.0.1 test pair". Not a secret (in
# a real network it is the hash of the roster's first entry); both machines must agree.
NETWORK_ID=e2cf0cf7b5e4fc72ff82856259edf79c538de715041214ee9b3c439ef0f608e3
IFNAME=k5net0
UNIT_NAME=k5net.service

R="${K5NET_TEST_ROOT:-}"
BIN="$R/usr/local/bin/k5net"
ETC="$R/etc/k5net"
CONF="$ETC/k5net.conf"
PEERS="$ETC/peers"
RECORD="$ETC/install.record"
UNIT="$R/etc/systemd/system/$UNIT_NAME"
WANTS_DIR="$R/etc/systemd/system/multi-user.target.wants"
STATE="$R/var/lib/k5net"
RUN_DIR="$R/run/k5net"
APP_DIR="$R/run/k5net-app"
SOCK="$RUN_DIR/k5net.sock"

here=$(cd "$(dirname "$0")" && pwd)

say() { printf '%s\n' "$*"; }
fail() {
    printf 'k5net-linux.sh: %s\n' "$*" >&2
    exit 1
}
need_root() {
    if [ -n "$R" ]; then
        say "TEST MODE: paths under $R" >&2
        return
    fi
    [ "$(id -u)" = 0 ] || fail "run as root (sudo sh $0 $*)"
}
ctl() { "$BIN" --socket "$SOCK" "$@"; }

# The lines of file $1 that are a public line, `peer id=<32 hex> key=<64 hex> kem=<2368
# hex>` and nothing else. (awk, not grep -E: macOS's grep refuses a repeat over 255.)
public_lines() {
    awk '$1 == "peer" && NF == 4 && $2 ~ /^id=[0-9a-f]+$/ && length($2) == 35 && $3 ~ /^key=[0-9a-f]+$/ && length($3) == 68 && $4 ~ /^kem=[0-9a-f]+$/ && length($4) == 2372' "$1"
}

# Makes each directory of $@ that is missing (0755), in order, and adds it to $made_dirs,
# so that uninstall removes exactly the ones install made.
make_dirs() {
    for d in "$@"; do
        if [ ! -d "$d" ]; then
            mkdir -m 0755 "$d"
            made_dirs="$made_dirs $d"
        fi
    done
}

# Removes the directories install made (the record's made_dirs), last first, if empty.
remove_made_dirs() {
    rev=""
    for d in $1; do rev="$d $rev"; done
    for d in $rev; do rmdir "$d" 2>/dev/null || true; done
}

# The tun module: "builtin", "loaded" or "absent" (not loaded now; a module that opening
# /dev/net/tun would load).
tun_state() {
    if grep -q '^tun ' /proc/modules 2>/dev/null; then
        echo loaded
    elif grep -qs '/tun\.ko' "/lib/modules/$(uname -r)/modules.builtin"; then
        echo builtin
    elif [ -d /sys/module/tun ]; then
        echo builtin
    else
        echo absent
    fi
}

# Routes of this machine that overlap prefix $1, by k5net's own clash rule
# (crates/k5-net-io/src/route.rs): a route inside it or one that holds all of it, in any
# table, not counting default routes.
overlaps() {
    fam=-4
    case "$1" in *:*) fam=-6 ;; esac
    {
        ip "$fam" -o route show table all root "$1"
        ip "$fam" -o route show table all match "$1"
    } 2>/dev/null | grep -v '^default ' | sort -u || true
}

wait_answer() {
    i=0
    while [ "$i" -lt "$1" ]; do
        if ctl status >/dev/null 2>&1; then
            return 0
        fi
        sleep 1
        i=$((i + 1))
    done
    return 1
}

log_tail() {
    say "-- the daemon's last log lines (journalctl -u $UNIT_NAME)"
    journalctl -u "$UNIT_NAME" -n "${1:-30}" --no-pager 2>&1 || true
}

cmd_install() {
    addrs=""
    meshes=""
    port=""
    while [ $# -gt 0 ]; do
        case "$1" in
        --address) addrs="$addrs ${2:?--address needs a value}"; shift 2 ;;
        --mesh) meshes="$meshes ${2:?--mesh needs a value}"; shift 2 ;;
        --port) port="${2:?--port needs a value}"; shift 2 ;;
        *) fail "install: unknown argument $1" ;;
        esac
    done
    [ -n "$addrs" ] || fail "install: at least one --address"
    [ -n "$meshes" ] || fail "install: at least one --mesh"
    case "$port" in '' | *[!0-9]*) fail "install: --port must be a number" ;; esac
    [ "$port" -ge 1024 ] && [ "$port" -le 65535 ] || fail "install: --port must be 1024 to 65535"
    need_root

    say "== k5net $VERSION install (Linux, test build: dev-static-peers)"
    say "-- checks before anything is changed"
    cd "$here"
    for f in k5net k5net.service SHA256SUMS; do
        [ -f "$f" ] || fail "$here/$f is missing: run this from the unpacked package"
    done
    sha256sum -c SHA256SUMS || fail "the package's sums don't match: don't install it"
    for p in "$BIN" "$ETC" "$UNIT" "$STATE"; do
        [ ! -e "$p" ] || fail "$p already exists: k5net is installed (sh $0 uninstall first)"
    done
    if ip link show "$IFNAME" >/dev/null 2>&1; then
        fail "an interface named $IFNAME exists already"
    fi
    if [ -n "$(ss -Huan "( sport = :$port )" 2>/dev/null)" ]; then
        ss -Huan "( sport = :$port )"
        fail "UDP port $port is in use"
    fi
    for a in $addrs; do
        if ip -o addr show | grep -qF " $a/"; then
            fail "the tunnel address $a is already on an interface of this machine"
        fi
    done
    clash=0
    for m in $meshes; do
        o=$(overlaps "$m")
        if [ -n "$o" ]; then
            say "the mesh prefix $m overlaps a route of this machine:"
            say "$o"
            clash=1
        fi
    done
    [ "$clash" = 0 ] || fail "route clash: choose other tunnel addresses; nothing was changed"
    tun_before=$(tun_state)
    wants_existed=no
    [ -d "$WANTS_DIR" ] && wants_existed=yes
    say "ok: sums match; nothing of k5net here; $IFNAME free; UDP $port free; no route overlaps the mesh; tun module: $tun_before"

    say "-- files"
    made_dirs=""
    make_dirs "$R/usr/local" "$R/usr/local/bin"
    install -m 0755 k5net "$BIN"
    install -d -m 0700 "$ETC"
    {
        say "# k5net $VERSION test pair: written by k5net-linux.sh install. A test build"
        say "# (dev-static-peers): peers come from $PEERS, written by \`k5net-linux.sh peer\`."
        say "network-id $NETWORK_ID"
        for a in $addrs; do say "address $a"; done
        for m in $meshes; do say "mesh $m"; done
        say "listen 0.0.0.0:$port"
        say "listen [::]:$port"
        say "lanes 1"
        say "user-socket off"
        say "dev-static-peers $PEERS"
        if [ -n "$R" ]; then
            say "state-dir $STATE"
            say "socket $SOCK"
        fi
    } >"$CONF.new"
    chmod 0600 "$CONF.new"
    mv "$CONF.new" "$CONF"
    : >"$PEERS"
    chmod 0600 "$PEERS"
    install -m 0644 k5net.service "$UNIT"
    {
        say "version=$VERSION"
        say "port=$port"
        say "tun_before=$tun_before"
        say "wants_existed=$wants_existed"
        say "made_dirs=$(echo $made_dirs)"
        say "meshes=$(echo $meshes)"
        say "addresses=$(echo $addrs)"
    } >"$RECORD"
    chmod 0600 "$RECORD"
    say "$BIN, $CONF, $PEERS (empty), $RECORD, $UNIT"

    say "-- this machine's key (made here; the secret never leaves $STATE)"
    "$BIN" key --config "$CONF" >/dev/null || fail "k5net key failed (the configuration's error is above; sudo sh $0 uninstall removes what was put in place)"
    say "made in $STATE"

    say "-- the service"
    systemctl daemon-reload
    systemctl enable --now "$UNIT_NAME"
    if ! wait_answer 20; then
        log_tail 40
        say "k5net-linux.sh: installed, but the daemon isn't answering on $SOCK" >&2
        exit 3
    fi
    say "running: $(systemctl is-active "$UNIT_NAME"), enabled: $(systemctl is-enabled "$UNIT_NAME" 2>/dev/null || true)"
    ctl doctor || true
    say "== installed. Next: \`sudo sh $0 key\` prints this machine's public line."
}

cmd_key() {
    need_root
    [ -f "$CONF" ] || fail "not installed ($CONF is missing)"
    # Prints the public line only: `peer id=… key=… kem=…`. Nothing secret.
    "$BIN" key --config "$CONF"
}

cmd_peer() {
    line_file=""
    endpoint=""
    also=""
    inner=""
    while [ $# -gt 0 ]; do
        case "$1" in
        --line) line_file="${2:?--line needs a file}"; shift 2 ;;
        --endpoint) endpoint="${2:?--endpoint needs ip:port}"; shift 2 ;;
        --also) also="${also:+$also,}${2:?--also needs ip:port}"; shift 2 ;;
        --inner) inner="${2:?--inner needs addresses}"; shift 2 ;;
        *) fail "peer: unknown argument $1" ;;
        esac
    done
    [ -n "$line_file" ] && [ -n "$endpoint" ] && [ -n "$inner" ] ||
        fail "peer: --line, --endpoint and --inner are needed"
    need_root
    [ -f "$CONF" ] || fail "not installed ($CONF is missing)"
    [ -f "$line_file" ] || fail "$line_file: no such file"
    line=$(public_lines "$line_file")
    [ -n "$line" ] && [ "$(printf '%s\n' "$line" | wc -l)" -eq 1 ] ||
        fail "$line_file must hold exactly one line \`peer id=<32 hex> key=<64 hex> kem=<2368 hex>\`, as the other machine's key step printed it"
    me=$("$BIN" key --config "$CONF" | cut -d' ' -f2)
    case "$line" in "peer $me "*) fail "$line_file is this machine's own line, not the other's" ;; esac
    full="$line endpoint=$endpoint"
    [ -z "$also" ] || full="$full also=$also"
    full="$full inner=$inner"
    say "== the peer file ($PEERS): one peer"
    {
        say "# The other machine of the test pair: written by k5net-linux.sh peer."
        say "$full"
    } >"$PEERS.new"
    chmod 0600 "$PEERS.new"
    mv "$PEERS.new" "$PEERS"
    say "$(printf '%s' "$line" | cut -c1-120)… endpoint=$endpoint${also:+ also=$also} inner=$inner"
    say "-- restart (the daemon reads the peer file at start; a bad line stops it with the line's number)"
    systemctl restart "$UNIT_NAME"
    if ! wait_answer 20; then
        log_tail 40
        fail "the daemon isn't answering after the restart"
    fi
    say "== done. \`sudo sh $0 status\` shows the session once the other machine has its line too."
}

cmd_status() {
    need_root
    rc=0
    say "== k5net status (Linux)"
    say "-- the service"
    say "active: $(systemctl is-active "$UNIT_NAME" 2>/dev/null || true); enabled: $(systemctl is-enabled "$UNIT_NAME" 2>/dev/null || true)"
    if [ ! -x "$BIN" ]; then
        say "not installed ($BIN is missing)"
        return 1
    fi
    "$BIN" version
    say "-- k5net status"
    ctl status || rc=1
    say "-- k5net doctor"
    ctl doctor || rc=1
    say "-- the interface and its routes"
    ip -br addr show dev "$IFNAME" 2>&1 || rc=1
    ip -4 route show table all dev "$IFNAME" 2>&1 || true
    ip -6 route show table all dev "$IFNAME" 2>&1 || true
    if [ -f "$RECORD" ]; then
        port=$(sed -n 's/^port=//p' "$RECORD")
        say "-- UDP sockets on port $port"
        ss -Huanp "( sport = :$port )" 2>&1 || true
    fi
    log_tail 15
    return "$rc"
}

cmd_uninstall() {
    need_root
    say "== k5net uninstall (Linux)"
    port=""
    tun_before=""
    wants_existed=yes
    made_dirs=""
    meshes=""
    if [ -f "$RECORD" ]; then
        port=$(sed -n 's/^port=//p' "$RECORD")
        tun_before=$(sed -n 's/^tun_before=//p' "$RECORD")
        wants_existed=$(sed -n 's/^wants_existed=//p' "$RECORD")
        made_dirs=$(sed -n 's/^made_dirs=//p' "$RECORD")
        meshes=$(sed -n 's/^meshes=//p' "$RECORD")
    else
        say "no install record ($RECORD): removing the fixed set of k5net's files and units"
    fi
    say "-- the service (stopping it takes the tunnel down: interface and routes)"
    if [ -f "$UNIT" ] || systemctl is-active --quiet "$UNIT_NAME" 2>/dev/null; then
        systemctl disable --now "$UNIT_NAME" || true
    fi
    if ip link show "$IFNAME" >/dev/null 2>&1; then
        say "$IFNAME is still there after the stop: deleting it (its routes go with it)"
        ip link delete "$IFNAME" || true
    fi
    say "-- files"
    rm -f "$UNIT" "$WANTS_DIR/$UNIT_NAME"
    if [ "$wants_existed" = no ]; then
        rmdir "$WANTS_DIR" 2>/dev/null || true
    fi
    systemctl daemon-reload || true
    systemctl reset-failed "$UNIT_NAME" 2>/dev/null || true
    rm -f "$BIN"
    remove_made_dirs "$made_dirs"
    rm -rf "$ETC" "$STATE" "$RUN_DIR" "$APP_DIR"
    say "-- the tun module"
    now=$(tun_state)
    case "$tun_before/$now" in
    absent/loaded)
        if modprobe -r tun 2>/dev/null; then
            say "loaded by k5net's start (absent before install): unloaded"
        else
            say "loaded by k5net's start but could not be unloaded (in use by something else?)"
        fi
        ;;
    builtin/*) say "built into this kernel: nothing to load or unload" ;;
    loaded/*) say "loaded before install: left loaded" ;;
    *) say "before: ${tun_before:-unknown}; now: $now: left as it is" ;;
    esac

    say "-- what is left of k5net (each must be gone)"
    left=0
    check() {
        if [ -n "$2" ]; then
            say "LEFT: $1: $2"
            left=1
        else
            say "gone: $1"
        fi
    }
    for p in "$BIN" "$ETC" "$UNIT" "$WANTS_DIR/$UNIT_NAME" "$STATE" "$RUN_DIR" "$APP_DIR"; do
        if [ -e "$p" ] || [ -L "$p" ]; then check "$p" "exists"; else check "$p" ""; fi
    done
    check "unit $UNIT_NAME" "$(systemctl list-unit-files --no-legend "$UNIT_NAME" 2>/dev/null | grep -F "$UNIT_NAME" || true)"
    check "interface $IFNAME" "$(ip -o link show "$IFNAME" 2>/dev/null || true)"
    check "routes through $IFNAME" "$( (ip -4 route show table all dev "$IFNAME"; ip -6 route show table all dev "$IFNAME") 2>/dev/null || true)"
    for m in $meshes; do
        check "routes in $m" "$(ip "$(case "$m" in *:*) echo -6 ;; *) echo -4 ;; esac)" -o route show table all root "$m" 2>/dev/null || true)"
    done
    if [ -n "$port" ]; then
        check "UDP port $port" "$(ss -Huan "( sport = :$port )" 2>/dev/null || true)"
    fi
    check "the daemon's process" "$(pgrep -af "k5net run --config $CONF" 2>/dev/null || true)"
    if [ "$tun_before" = absent ] && [ "$(tun_state)" = loaded ]; then
        check "tun module (absent before install)" "still loaded"
    fi
    if [ "$left" = 0 ]; then
        say "== nothing of k5net is left"
    else
        say "== something of k5net is left (above)" >&2
        exit 1
    fi
}

# Before install: is this machine's UDP port reachable from the Mac, and what address
# does the Mac's traffic arrive from? Answers each datagram with that address.
cmd_udp_check() {
    port=""
    secs=120
    while [ $# -gt 0 ]; do
        case "$1" in
        --port) port="${2:?--port needs a value}"; shift 2 ;;
        --seconds) secs="${2:?--seconds needs a value}"; shift 2 ;;
        *) fail "udp-check: unknown argument $1" ;;
        esac
    done
    case "$port" in '' | *[!0-9]*) fail "udp-check: --port <number>" ;; esac
    case "$secs" in '' | *[!0-9]*) fail "udp-check: --seconds <number>" ;; esac
    command -v python3 >/dev/null || fail "udp-check needs python3"
    say "== udp-check: listening on UDP $port (IPv4 and IPv6) for $secs s; each datagram is answered with the address it came from"
    python3 -I -c '
import select, socket, sys, time
port, secs = int(sys.argv[1]), int(sys.argv[2])
socks = []
for fam, addr in ((socket.AF_INET, "0.0.0.0"), (socket.AF_INET6, "::")):
    s = socket.socket(fam, socket.SOCK_DGRAM)
    if fam == socket.AF_INET6:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
    try:
        s.bind((addr, port))
    except OSError as e:
        sys.exit("udp-check: binding %s port %d: %s" % (addr, port, e))
    socks.append(s)
end = time.time() + secs
seen = 0
while time.time() < end:
    r, _, _ = select.select(socks, [], [], max(0.0, end - time.time()))
    for s in r:
        data, src = s.recvfrom(2048)
        host, sport = src[0], src[1]
        shown = ("[%s]:%d" % (host, sport)) if ":" in host else ("%s:%d" % (host, sport))
        seen += 1
        print("udp-check: %d bytes from %s" % (len(data), shown), flush=True)
        s.sendto(("k5net-udp-check: seen from %s\n" % shown).encode(), src)
print("udp-check: %d datagram(s) in %d s" % (seen, secs))
sys.exit(0 if seen else 1)
' "$port" "$secs"
}

cmd_check_range() {
    [ $# -gt 0 ] || fail "check-range: one or more prefixes"
    rc=0
    for m in "$@"; do
        o=$(overlaps "$m")
        if [ -n "$o" ]; then
            say "$m overlaps a route of this machine:"
            say "$o"
            rc=1
        else
            say "$m: no route of this machine overlaps it"
        fi
    done
    return "$rc"
}

case "${1:-}" in
install) shift; cmd_install "$@" ;;
key) shift; cmd_key "$@" ;;
peer) shift; cmd_peer "$@" ;;
status) shift; cmd_status "$@" ;;
uninstall) shift; cmd_uninstall "$@" ;;
udp-check) shift; cmd_udp_check "$@" ;;
check-range) shift; cmd_check_range "$@" ;;
*)
    sed -n '2,/^# Every step prints/p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
    ;;
esac
