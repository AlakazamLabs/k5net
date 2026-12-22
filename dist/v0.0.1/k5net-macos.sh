#!/bin/sh
# k5net v0.0.1, a test build (dev-static-peers): install, status and uninstall on macOS
# (a LaunchDaemon). RUN-SHEET.md says when to run each step; FOOTPRINT.md lists everything
# it adds. Run it from the unpacked package folder, which holds `k5net`,
# `dev.k5net.daemon.plist`, this script and SHA256SUMS.
#
#   sh k5net-macos.sh udp-check --to <the Linux machine's public IP> --port <UDP port>
#                                     before install: sends one datagram from the port k5net
#                                     will use and prints the answer (the address it
#                                     arrived from, after this network's NAT). No admin
#   sudo sh k5net-macos.sh install --address <tunnel IPv4> [--address <tunnel IPv6>]
#                                  --mesh <IPv4 prefix> [--mesh <IPv6 prefix>] --port <UDP port>
#   sudo sh k5net-macos.sh key        this Mac's public line (made on this Mac)
#   sudo sh k5net-macos.sh peer --line <file> --endpoint <ip:port> [--also <ip:port>]
#                               --inner <ip>[,<ip>]
#                                     the other machine, into the peer file; restarts
#   sudo sh k5net-macos.sh status     the LaunchDaemon, `k5net status`, `k5net doctor`, the
#                                     utun, its routes, the UDP sockets, the log
#   sudo sh k5net-macos.sh wake-watch --peer <its tunnel address> [--tcp-port 22]
#                                     a line a second: through the tunnel or not, and
#                                     after a sleep, how long until it is back
#   sudo sh k5net-macos.sh uninstall  stops it, removes everything install added, and
#                                     checks each thing gone
#   sh k5net-macos.sh check-range <prefix>...
#                                     the routes of this Mac that overlap each prefix
#                                     (k5net's clash rule); exits 1 if any. Read-only
#
# Every step prints what it does and what it finds, and exits non-zero on any failure.
# Nothing here touches the firewall, DNS, Gatekeeper's settings, sysctls or any interface
# but the tunnel's own. The one quarantine mark it removes is on its own installed copy of
# `k5net` (see install).
#
# K5NET_TEST_ROOT (tests only, never in a real install): every path is taken under that
# folder, `launchctl` is whatever is first on PATH (the test's stand-in), and
# K5NET_TEST_NETSTAT, if set, is a folder whose files `inet` and `inet6` stand in for
# `netstat -rn -f inet` and `-f inet6`.

set -eu

VERSION=0.0.1
# The test pair's network id: the SHA-256 of "k5net v0.0.1 test pair". Not a secret (in
# a real network it is the hash of the roster's first entry); both machines must agree.
NETWORK_ID=e2cf0cf7b5e4fc72ff82856259edf79c538de715041214ee9b3c439ef0f608e3
LABEL=dev.k5net.daemon

R="${K5NET_TEST_ROOT:-}"
BIN="$R/usr/local/bin/k5net"
ETC="$R/etc/k5net"
CONF="$ETC/k5net.conf"
PEERS="$ETC/peers"
RECORD="$ETC/install.record"
PLIST="$R/Library/LaunchDaemons/$LABEL.plist"
STATE="$R/var/db/k5net"
RUN_DIR="$R/var/run/k5net"
APP_DIR="$R/var/run/k5net-app"
SOCK="$RUN_DIR/k5net.sock"
LOG="$R/var/log/k5net.log"

here=$(cd "$(dirname "$0")" && pwd)

say() { printf '%s\n' "$*"; }
stamp() { date '+%Y-%m-%dT%H:%M:%S%z'; }
fail() {
    printf 'k5net-macos.sh: %s\n' "$*" >&2
    exit 1
}
need_root() {
    if [ -n "$R" ]; then
        say "TEST MODE: paths under $R" >&2
        return
    fi
    [ "$(id -u)" = 0 ] || fail "run with sudo: sudo sh $0 ..."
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

# The routing table of one family (inet or inet6), as netstat prints it.
routes() {
    if [ -n "${K5NET_TEST_NETSTAT:-}" ]; then
        cat "$K5NET_TEST_NETSTAT/$1"
    else
        netstat -rn -f "$1"
    fi
}

# The routes that overlap prefix $1, by k5net's own clash rule
# (crates/k5-net-io/src/route.rs): a route inside it, or one that holds all of it; default
# routes don't count. netstat's short forms are read as macOS writes them: `198.18/15`,
# `192.168.1` (a /24: one octet per 8 bits when no length is given), `fe80::%lo0/64`.
overlaps() {
    fam=inet
    case "$1" in *:*) fam=inet6 ;; esac
    routes "$fam" | awk -v P="$1" '
function hexval(h,   i, c, v) {
    v = 0; h = tolower(h)
    for (i = 1; i <= length(h); i++) {
        c = index("0123456789abcdef", substr(h, i, 1))
        if (c == 0) return -1
        v = v * 16 + c - 1
    }
    return v
}
# Fills g[1..4] (IPv4 octets) or g[1..8] (IPv6 groups); returns how many units the text
# named (IPv4) or 8, or -1.
function parse(a, g, v6,   n, i, k, parts, head, tail, hn, tn, hp, tp) {
    sub(/%[^\/]*/, "", a)
    if (!v6) {
        n = split(a, parts, ".")
        if (n < 1 || n > 4) return -1
        for (i = 1; i <= 4; i++) {
            if (i <= n) { if (parts[i] !~ /^[0-9]+$/) return -1; g[i] = parts[i] + 0 } else g[i] = 0
        }
        return n
    }
    k = index(a, "::")
    if (k) { head = substr(a, 1, k - 1); tail = substr(a, k + 2) } else { head = a; tail = "" }
    hn = (head == "") ? 0 : split(head, hp, ":")
    tn = (tail == "") ? 0 : split(tail, tp, ":")
    if ((!k && hn != 8) || hn + tn > 8) return -1
    for (i = 1; i <= 8; i++) g[i] = 0
    for (i = 1; i <= hn; i++) { g[i] = hexval(hp[i]); if (g[i] < 0) return -1 }
    for (i = 1; i <= tn; i++) { g[8 - tn + i] = hexval(tp[i]); if (g[8 - tn + i] < 0) return -1 }
    return 8
}
function overlap(al, bl, v6,   l, w, full, rem, i, d) {
    l = (al < bl) ? al : bl
    w = v6 ? 16 : 8
    full = int(l / w); rem = l - full * w
    for (i = 1; i <= full; i++) if (PA[i] != RA[i]) return 0
    if (rem > 0) { d = 2 ^ (w - rem); if (int(PA[full + 1] / d) != int(RA[full + 1] / d)) return 0 }
    return 1
}
BEGIN {
    v6 = index(P, ":") > 0
    split(P, pp, "/"); PL = pp[2] + 0
    if (parse(pp[1], PA, v6) < 0) { print "bad prefix " P > "/dev/stderr"; exit 2 }
}
{
    d = $1
    if (d == "default" || d == "" || d == "Destination") next
    if (v6 != (index(d, ":") > 0)) next
    if (!v6 && d !~ /^[0-9]/) next
    if (index(d, "/")) { split(d, dp, "/"); a = dp[1]; l = dp[2] + 0 } else { a = d; l = -1 }
    n = parse(a, RA, v6)
    if (n < 0) next
    if (l < 0) l = v6 ? 128 : n * 8
    if (l == 0) next
    if (overlap(PL, l, v6)) print
}'
}

has_address() {
    ifconfig -a 2>/dev/null | awk '$1 == "inet" || $1 == "inet6" { sub(/%.*/, "", $2); print $2 }' | grep -qxF "$1"
}

udp_bound() {
    netstat -an -p udp 2>/dev/null | awk -v p="$1" '{ n = split($4, a, "."); if (a[n] == p) print }'
}

loaded() { launchctl print "system/$LABEL" >/dev/null 2>&1; }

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
    say "-- the daemon's last log lines ($LOG)"
    tail -n "${1:-30}" "$LOG" 2>&1 || true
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

    say "== k5net $VERSION install (macOS, test build: dev-static-peers)"
    say "-- checks before anything is changed"
    [ "$(uname -m)" = arm64 ] || fail "this package is for Apple silicon (arm64); this Mac is $(uname -m)"
    cd "$here"
    for f in k5net "$LABEL.plist" SHA256SUMS; do
        [ -f "$f" ] || fail "$here/$f is missing: run this from the unpacked package"
    done
    shasum -a 256 -c SHA256SUMS || fail "the package's sums don't match: don't install it"
    for p in "$BIN" "$ETC" "$PLIST" "$STATE"; do
        [ ! -e "$p" ] || fail "$p already exists: k5net is installed (sudo sh $0 uninstall first)"
    done
    if loaded; then fail "launchd already has $LABEL loaded"; fi
    if [ -n "$(udp_bound "$port")" ]; then
        udp_bound "$port"
        fail "UDP port $port is in use"
    fi
    for a in $addrs; do
        if has_address "$a"; then fail "the tunnel address $a is already on an interface of this Mac"; fi
    done
    clash=0
    for m in $meshes; do
        o=$(overlaps "$m")
        if [ -n "$o" ]; then
            say "the mesh prefix $m overlaps a route of this Mac:"
            say "$o"
            clash=1
        fi
    done
    [ "$clash" = 0 ] || fail "route clash: this network uses part of the tunnel's range; nothing was changed"
    say "ok: Apple silicon; sums match; nothing of k5net here; UDP $port free; no route overlaps the mesh"

    say "-- files"
    made_dirs=""
    make_dirs "$R/usr/local" "$R/usr/local/bin" "$R/Library/LaunchDaemons"
    install -m 0755 k5net "$BIN"
    # A browser or AirDrop marks a downloaded file for quarantine, and Gatekeeper refuses
    # to start an unsigned, un-notarized program that carries the mark (this build is
    # signed ad hoc only). The sums above have checked the bytes; the mark is taken off
    # this one installed copy. Gatekeeper's settings are not changed.
    quarantined=no
    if xattr "$BIN" 2>/dev/null | grep -qx com.apple.quarantine; then
        quarantined=yes
        xattr -d com.apple.quarantine "$BIN"
    fi
    mkdir -p "$ETC"
    chmod 0700 "$ETC"
    {
        say "# k5net $VERSION test pair: written by k5net-macos.sh install. A test build"
        say "# (dev-static-peers): peers come from $PEERS, written by \`k5net-macos.sh peer\`."
        say "network-id $NETWORK_ID"
        for a in $addrs; do say "address $a"; done
        for m in $meshes; do say "mesh $m"; done
        say "listen 0.0.0.0:$port"
        say "listen [::]:$port"
        say "lanes 1"
        say "dev-static-peers $PEERS"
        if [ -n "$R" ]; then
            say "state-dir $STATE"
            say "socket $SOCK"
            say "user-socket $APP_DIR/k5net.sock"
        fi
    } >"$CONF.new"
    chmod 0600 "$CONF.new"
    mv "$CONF.new" "$CONF"
    : >"$PEERS"
    chmod 0600 "$PEERS"
    install -m 0644 "$LABEL.plist" "$PLIST"
    if [ -z "$R" ]; then
        chown root:wheel "$PLIST" "$BIN" "$CONF" "$PEERS"
    fi
    {
        say "version=$VERSION"
        say "port=$port"
        say "made_dirs=$(echo $made_dirs)"
        say "quarantined=$quarantined"
        say "meshes=$(echo $meshes)"
        say "addresses=$(echo $addrs)"
    } >"$RECORD"
    chmod 0600 "$RECORD"
    say "$BIN (quarantine mark: $quarantined), $CONF, $PEERS (empty), $RECORD, $PLIST"

    say "-- this Mac's key (made here; the secret never leaves $STATE)"
    "$BIN" key --config "$CONF" >/dev/null || fail "k5net key failed (the configuration's error is above; sudo sh $0 uninstall removes what was put in place)"
    say "made in $STATE"

    say "-- the LaunchDaemon"
    launchctl bootstrap system "$PLIST"
    if ! wait_answer 20; then
        log_tail 40
        say "k5net-macos.sh: installed, but the daemon isn't answering on $SOCK" >&2
        exit 3
    fi
    say "loaded: $LABEL"
    ctl doctor || true
    say "== installed. Next: \`sudo sh $0 key\` prints this Mac's public line."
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
    [ -n "$line" ] && [ "$(printf '%s\n' "$line" | wc -l | tr -d ' ')" -eq 1 ] ||
        fail "$line_file must hold exactly one line \`peer id=<32 hex> key=<64 hex> kem=<2368 hex>\`, as the other machine's key step printed it"
    me=$("$BIN" key --config "$CONF" | cut -d' ' -f2)
    case "$line" in "peer $me "*) fail "$line_file is this Mac's own line, not the other's" ;; esac
    full="$line endpoint=$endpoint"
    [ -z "$also" ] || full="$full also=$also"
    full="$full inner=$inner"
    say "== the peer file ($PEERS): one peer"
    {
        say "# The other machine of the test pair: written by k5net-macos.sh peer."
        say "$full"
    } >"$PEERS.new"
    chmod 0600 "$PEERS.new"
    mv "$PEERS.new" "$PEERS"
    say "$(printf '%s' "$line" | cut -c1-120)… endpoint=$endpoint${also:+ also=$also} inner=$inner"
    say "-- restart (the daemon reads the peer file at start; a bad line stops it with the line's number)"
    launchctl kickstart -k "system/$LABEL"
    sleep 1
    if ! wait_answer 20; then
        log_tail 40
        fail "the daemon isn't answering after the restart"
    fi
    say "== done. \`sudo sh $0 status\` shows the session once the other machine has its line too."
}

cmd_status() {
    need_root
    rc=0
    say "== k5net status (macOS)"
    say "-- the LaunchDaemon"
    if loaded; then
        launchctl print "system/$LABEL" 2>&1 | grep -E '^[[:space:]]*(state|pid|last exit code|runs) =' || true
    else
        say "not loaded"
        rc=1
    fi
    if [ ! -x "$BIN" ]; then
        say "not installed ($BIN is missing)"
        return 1
    fi
    "$BIN" version
    say "-- k5net status"
    ctl status || rc=1
    say "-- k5net doctor"
    ctl doctor || rc=1
    if [ -f "$RECORD" ]; then
        say "-- the tunnel's addresses, on which interface"
        for a in $(sed -n 's/^addresses=//p' "$RECORD"); do
            ifconfig -a | awk -v a="$a" '/^[a-z]/ { i = $1 } ($1 == "inet" || $1 == "inet6") { x = $2; sub(/%.*/, "", x); if (x == a) print i, $0 }'
        done
        say "-- routes in the mesh"
        for m in $(sed -n 's/^meshes=//p' "$RECORD"); do overlaps "$m"; done
        port=$(sed -n 's/^port=//p' "$RECORD")
        say "-- UDP sockets on port $port"
        udp_bound "$port"
    fi
    log_tail 15
    return "$rc"
}

cmd_uninstall() {
    need_root
    say "== k5net uninstall (macOS)"
    port=""
    meshes=""
    addrs=""
    made_dirs=""
    if [ -f "$RECORD" ]; then
        port=$(sed -n 's/^port=//p' "$RECORD")
        meshes=$(sed -n 's/^meshes=//p' "$RECORD")
        addrs=$(sed -n 's/^addresses=//p' "$RECORD")
        made_dirs=$(sed -n 's/^made_dirs=//p' "$RECORD")
    else
        say "no install record ($RECORD): removing the fixed set of k5net's files"
    fi
    say "-- the LaunchDaemon (stopping it takes the tunnel down: utun and routes)"
    if loaded; then
        launchctl bootout "system/$LABEL" || true
    fi
    i=0
    while loaded && [ "$i" -lt 20 ]; do
        sleep 1
        i=$((i + 1))
    done
    say "-- files"
    rm -f "$PLIST" "$BIN" "$LOG"
    remove_made_dirs "$made_dirs"
    rm -rf "$ETC" "$STATE" "$RUN_DIR" "$APP_DIR"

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
    for p in "$BIN" "$ETC" "$PLIST" "$STATE" "$RUN_DIR" "$APP_DIR" "$LOG"; do
        if [ -e "$p" ] || [ -L "$p" ]; then check "$p" "exists"; else check "$p" ""; fi
    done
    if loaded; then check "launchd job $LABEL" "loaded"; else check "launchd job $LABEL" ""; fi
    for a in $addrs; do
        if has_address "$a"; then check "tunnel address $a" "on an interface"; else check "tunnel address $a" ""; fi
    done
    for m in $meshes; do
        check "routes in $m" "$(overlaps "$m")"
    done
    if [ -n "$port" ]; then
        check "UDP port $port" "$(udp_bound "$port")"
    fi
    check "the daemon's process" "$(pgrep -lf "k5net run --config $CONF" 2>/dev/null || true)"
    if [ "$left" = 0 ]; then
        say "== nothing of k5net is left"
    else
        say "== something of k5net is left (above)" >&2
        exit 1
    fi
}

# Before install: one datagram from the port k5net will use, to the Linux machine's
# udp-check, which answers with the address it arrived from: this Mac's address and
# port after the NAT. No admin needed.
cmd_udp_check() {
    to=""
    port=""
    from=""
    while [ $# -gt 0 ]; do
        case "$1" in
        --to) to="${2:?--to needs an address}"; shift 2 ;;
        --port) port="${2:?--port needs a value}"; shift 2 ;;
        --from-port) from="${2:?--from-port needs a value}"; shift 2 ;;
        *) fail "udp-check: unknown argument $1" ;;
        esac
    done
    [ -n "$to" ] || fail "udp-check: --to <the Linux machine's public IP>"
    case "$port" in '' | *[!0-9]*) fail "udp-check: --port <number>" ;; esac
    # The datagram goes from the port k5net will use (--from-port: another, for a test on
    # one machine), so the NAT's mapping is the one k5net's socket gets.
    from="${from:-$port}"
    case "$from" in *[!0-9]*) fail "udp-check: --from-port <number>" ;; esac
    fam=-4
    case "$to" in *:*) fam=-6 ;; esac
    say "== udp-check: from local UDP port $from to $to port $port"
    answer=$(printf 'k5net-udp-check\n' | nc "$fam" -u -w 3 -p "$from" "$to" "$port" 2>&1 || true)
    if printf '%s\n' "$answer" | grep -q '^k5net-udp-check: seen from '; then
        seen=$(printf '%s\n' "$answer" | sed -n 's/^k5net-udp-check: seen from //p' | head -n 1)
        say "reached, and answered: the Linux machine sees this Mac at $seen"
        case "$seen" in
        *:"$from") say "the NAT kept the port ($from): use $seen as this Mac's endpoint on the Linux machine" ;;
        *) say "WARNING: the NAT changed the port (to ${seen##*:}): the link may break when this mapping expires (RUN-SHEET.md, step 0)" ;;
        esac
    else
        say "no answer from $to port $port within 3 s${answer:+ ($answer)}"
        say "check: the Linux machine's udp-check is running, its UDP port $port is open, and this network lets UDP out"
        exit 1
    fi
}

cmd_wake_watch() {
    peer=""
    tcp=22
    while [ $# -gt 0 ]; do
        case "$1" in
        --peer) peer="${2:?--peer needs the tunnel address of the other machine}"; shift 2 ;;
        --tcp-port) tcp="${2:?--tcp-port needs a number}"; shift 2 ;;
        *) fail "wake-watch: unknown argument $1" ;;
        esac
    done
    [ -n "$peer" ] || fail "wake-watch: --peer <the other machine's tunnel address>"
    need_root
    say "== wake-watch: $peer, once a second. k5net-ping: the daemons' own echo through the"
    say "   tunnel; tcp$tcp: a TCP connection to port $tcp across it (the kernels' path)."
    say "   Ctrl-C to stop. A gap of 10 s or more in the loop's clock is a sleep."
    last=$(date +%s)
    woke=""
    while :; do
        now=$(date +%s)
        if [ $((now - last)) -ge 10 ]; then
            say "$(stamp) GAP: the loop was stopped for $((now - last)) s (asleep); running again now"
            say "$(stamp) the system's last wake: $(pmset -g log 2>/dev/null | grep -E ' (Wake|DarkWake) ' | tail -n 1)"
            woke=$now
        fi
        # Both at once: a failed k5net ping takes about 2.5 s, a failed connection 1 s.
        ctl ping "$peer" --count 1 >/dev/null 2>&1 &
        kpid=$!
        if nc -z -G 1 "$peer" "$tcp" >/dev/null 2>&1; then tp=ok; else tp=no; fi
        if wait "$kpid"; then kp=ok; else kp=no; fi
        say "$(stamp) k5net-ping=$kp tcp$tcp=$tp"
        if [ -n "$woke" ] && { [ "$kp" = ok ] || [ "$tp" = ok ]; }; then
            say "$(stamp) BACK: $(($(date +%s) - woke)) s after the loop ran again (k5net-ping=$kp tcp$tcp=$tp)"
            ctl status 2>&1 | head -n 20 || true
            woke=""
        fi
        last=$(date +%s)
        if [ "$kp" = ok ] && [ "$tp" = ok ]; then sleep 1; fi
    done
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
wake-watch) shift; cmd_wake_watch "$@" ;;
*)
    sed -n '2,/^# Every step prints/p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
    ;;
esac
