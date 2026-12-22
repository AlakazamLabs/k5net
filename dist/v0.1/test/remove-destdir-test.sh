#!/usr/bin/env bash
# k5net-remove (the run sheet's F1) under a stand-in root, as any user, on Linux or macOS
# (a compute job; no root, nothing installed on the machine):
#
#   bash dist/v0.1/test/remove-destdir-test.sh <path to k5net> <path to k5net-remove>
#
# Three cases, each in a root directory of its own (K5NET_REMOVE_ROOT), with stand-ins
# for the system's commands (K5NET_REMOVE_STUBS) that keep their state in files and log
# every call:
# - linux: a hub or member's items (B1: the program, /etc/k5net, k5net.service enabled,
#   the journald namespace and its journal files, /var/lib/k5net with the keys `k5net
#   key` made, the desk) and the signer's of the TEST stage (T1: the user k5net-signer,
#   /etc/k5net-signer, k5net-signer.service enabled, /var/lib/k5net-signer with its
#   device key; T1's and T2's sealed forms: the unit's drop-in, the signer key sealed into
#   /etc/k5net-signer-credstore by a stand-in systemd-creds, standin-creds.sh); the
#   signer's daemon running, given its key in a credentials folder as systemd gives it (the real `k5net run`, `role signer`, `tunnel off`, its control socket and
#   app socket under the root), started as systemd would.
# - macos: B1's macOS items (the property list staged beside the program, the newsyslog
#   entry, the user and group _k5net, /var/db/k5net with its keys, /var/log/k5net and the
#   daemon's log file), D1's copy of the property list in /Library/LaunchDaemons, the
#   daemon running as launchd's job. k5net-remove names both copies and removes both.
# - macos-by-hand: the same, the daemon started by hand (no launchd job): k5net-remove
#   finds it running and ends it with SIGTERM.
# Every case also holds other programs' files beside k5net's, in the same directories.
# In each: before the install, k5net-remove says nothing is there (exit 0) and --check
# passes; after it, k5net-remove alone lists the items and removes nothing (exit 2),
# --check fails with a LEFT line for each (exit 1); --yes removes them (exit 0); then
# the footprint diff: the list of every path under the root, with its type and mode,
# equals the one from before the install, line for line; no user, group, service or
# job is left in the stand-ins' state; the daemon has ended; the stand-ins were asked
# what F1 asks (named below). A second --yes finds nothing to do. And: a k5net process
# that does not end fails it loudly (LEFT, exit 1); the test variables are refused
# without a stand-in root; as a user that is not root it refuses to run.
# Results: one PASS or FAIL line per check, and last `remove-destdir-test: PASSED` or
# `FAILED`; exit 0 only if every check passed.
set -uo pipefail
K5=${1:?the k5net program}
RM=${2:?k5net-remove}
K5=$(cd "$(dirname "$K5")" && pwd)/$(basename "$K5")
RM=$(cd "$(dirname "$RM")" && pwd)/$(basename "$RM")
HERE=$(cd "$(dirname "$0")" && pwd)
[ -x "$K5" ] || { echo "remove-destdir-test: $K5 is not a program"; exit 2; }
[ -f "$RM" ] || { echo "remove-destdir-test: no $RM"; exit 2; }
[ "$(id -u)" != 0 ] || { echo "remove-destdir-test: not as root"; exit 2; }
fails=0
pass() { echo "PASS $*"; }
failc() { echo "FAIL $*"; fails=$((fails + 1)); }
# Under /tmp, not $TMPDIR: a control socket's path must be shorter than SUN_LEN.
W=$(mktemp -d /tmp/k5rm.XXXXXX)
PIDS=""
cleanup() {
    for p in $PIDS; do kill -TERM "$p" 2>/dev/null; done
    rm -rf "$W"
}
trap cleanup EXIT

# ---- The stand-ins. Their state: $S/users/<name>, $S/groups/<name>, $S/loaded (the
# launchd job), $S/pid/<service> (a daemon systemd or launchd started), $S/journald (the
# namespace's units, started). Every call is a line of $S/calls.
make_stubs() {
    local B=$1
    mkdir -p "$B"
    cat >"$B/systemctl" <<'EOF'
#!/bin/sh
echo "systemctl $*" >>"$S/calls"
case "$1" in
disable)
    [ "$2" = --now ] || exit 1
    rm -f "$K5NET_REMOVE_ROOT/etc/systemd/system/multi-user.target.wants/$3"
    if [ -f "$S/pid/$3" ]; then
        p=$(cat "$S/pid/$3"); kill -TERM "$p"; rm -f "$S/pid/$3"
        while kill -0 "$p" 2>/dev/null; do sleep 0.1; done
    fi
    exit 0 ;;
daemon-reload) exit 0 ;;
stop)
    if [ -f "$S/journald" ]; then exit 0; fi
    exit 5 ;;
esac
exit 1
EOF
    cat >"$B/launchctl" <<'EOF'
#!/bin/sh
echo "launchctl $*" >>"$S/calls"
[ "$2" = system/dev.k5net.daemon ] || exit 1
case "$1" in
print) [ -f "$S/loaded" ] ;;
bootout)
    [ -f "$S/loaded" ] || exit 3
    rm -f "$S/loaded"
    if [ -f "$S/pid/launchd" ]; then kill -TERM "$(cat "$S/pid/launchd")"; rm -f "$S/pid/launchd"; fi
    exit 0 ;;
*) exit 1 ;;
esac
EOF
    cat >"$B/dscl" <<'EOF'
#!/bin/sh
echo "dscl $*" >>"$S/calls"
[ "$1" = . ] || exit 1
case "$3" in /Users/*) f="$S/users/${3#/Users/}" ;; /Groups/*) f="$S/groups/${3#/Groups/}" ;; *) exit 1 ;; esac
case "$2" in
-read) [ -f "$f" ] ;;
-delete) [ -f "$f" ] && rm -f "$f" ;;
*) exit 1 ;;
esac
EOF
    cat >"$B/id" <<'EOF'
#!/bin/sh
echo "id $*" >>"$S/calls"
[ -f "$S/users/$1" ]
EOF
    cat >"$B/userdel" <<'EOF'
#!/bin/sh
echo "userdel $*" >>"$S/calls"
[ -f "$S/users/$1" ] && rm -f "$S/users/$1"
EOF
    cat >"$B/ip" <<'EOF'
#!/bin/sh
echo "ip $*" >>"$S/calls"
[ "$*" = "link show k5net0" ] && [ -f "$S/k5net0" ]
EOF
    # Only this test's daemons: those whose pids the test wrote (never another k5net
    # of the machine's).
    cat >"$B/pgrep" <<'EOF'
#!/bin/sh
echo "pgrep $*" >>"$S/calls"
[ "$*" = "-x k5net" ] || exit 2
[ -f "$S/stuck" ] && exit 0
for p in $(cat "$S/started" 2>/dev/null); do kill -0 "$p" 2>/dev/null && exit 0; done
exit 1
EOF
    cat >"$B/pkill" <<'EOF'
#!/bin/sh
echo "pkill $*" >>"$S/calls"
[ "$*" = "-TERM -x k5net" ] || exit 2
for p in $(cat "$S/started" 2>/dev/null); do kill -TERM "$p" 2>/dev/null; done
exit 0
EOF
    chmod 0755 "$B"/*
}

# Every path under the root: its type and mode (and a link's target), sorted.
footprint() {
    (cd "$1" && find . -print | LC_ALL=C sort | while IFS= read -r p; do
        if [ -L "$p" ]; then
            echo "$p link $(readlink "$p")"
        elif [ -d "$p" ]; then
            echo "$p dir $(ls -ld "$p" | cut -c1-10)"
        elif [ -S "$p" ]; then
            echo "$p socket $(ls -ld "$p" | cut -c1-10)"
        else
            echo "$p file $(ls -ld "$p" | cut -c1-10) $(wc -c <"$p" | tr -d ' ')"
        fi
    done)
}

# Other programs' files, in the directories k5net's are in.
others() {
    local R=$1
    mkdir -p "$R/usr/local/bin" "$R/usr/local/lib/other" "$R/etc/systemd/system/multi-user.target.wants" \
        "$R/var/lib/other" "$R/var/log/journal/0123456789abcdef0123456789abcdef" "$R/run/other" \
        "$R/Library/LaunchDaemons" "$R/etc/newsyslog.d" "$R/var/db/other" "$R/var/log/other" \
        "$R/var/run/other"
    echo other >"$R/usr/local/bin/other"
    echo other >"$R/usr/local/lib/other/lib"
    echo other >"$R/etc/systemd/system/other.service"
    ln -s ../other.service "$R/etc/systemd/system/multi-user.target.wants/other.service"
    echo other >"$R/var/lib/other/state"
    echo other >"$R/var/log/journal/0123456789abcdef0123456789abcdef/system.journal"
    echo other >"$R/Library/LaunchDaemons/org.other.plist"
    echo other >"$R/etc/newsyslog.d/other.conf"
    # The hosts file, the owner's own lines (k5net's names block goes after them).
    printf '127.0.0.1\tlocalhost\n::1\tlocalhost\n192.168.1.5 printer.lan\n' >"$R/etc/hosts"
    chmod 0644 "$R/etc/hosts"
    cp "$R/etc/hosts" "$W/hosts.before"
    echo other >"$R/var/db/other/db"
    echo other >"$R/var/log/other/other.log"
}

port() { python3 -c 'import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'; }

# A configuration as B1 writes it, its paths under the root. Only `role signer` with
# `tunnel off` runs here (no TUN, no root); the others are only read (`k5net key`).
conf() { # <file> <role> <state-dir> <socket> <app socket or off> [log-file]
    local f=$1 role=$2
    shift 2
    {
        echo "network-id $(printf '0%.0s' $(seq 64))"
        echo "role $role"
        [ "$role" != signer ] || echo "tunnel off"
        echo "address 198.18.0.4"
        echo "address 2001:2:0:4::1"
        echo "mesh 198.18.0.0/24"
        echo "mesh 2001:2::/48"
        echo "listen 127.0.0.1:$(port)"
        echo "state-dir $1"
        echo "socket $2"
        echo "user-socket $3"
        [ -z "${4:-}" ] || echo "log-file $4"
    } >"$f"
    chmod 0600 "$f"
}

# Starts the daemon as its service manager would; its pid in $S/pid/<name> and in
# $S/started. Waits for its control socket.
start() { # <name> <config> <socket> <stderr file>; CREDS=<folder>: the credentials folder
    if [ -n "${CREDS:-}" ]; then
        CREDENTIALS_DIRECTORY=$CREDS "$K5" run --config "$2" </dev/null >/dev/null 2>"$4" &
    else
        "$K5" run --config "$2" </dev/null >/dev/null 2>"$4" &
    fi
    local p=$!
    PIDS="$PIDS $p"
    [ -z "$1" ] || echo "$p" >"$S/pid/$1"
    echo "$p" >>"$S/started"
    local n=0
    while [ ! -S "$3" ]; do
        if ! kill -0 "$p" 2>/dev/null; then
            echo "the daemon ended before its socket:"; cat "$4"
            tail -20 "$(dirname "$2")/../../var/log/k5net/k5net.log" 2>/dev/null
            return 1
        fi
        [ "$n" -lt 300 ] || { echo "no socket in 30 s"; cat "$4"; return 1; }
        sleep 0.1
        n=$((n + 1))
    done
}

# The machines' names block the daemon put in the hosts file, between k5net's markers.
names_block() {
    printf '%s\n' "# BEGIN k5net (managed by k5net: do not edit between these lines)" \
        "198.18.0.21 admin.k5net" "2001:2:0:15::1 admin.k5net" "# END k5net" >>"$1/etc/hosts"
}

install_linux() {
    local R=$1
    # B1's layout: a version directory, `current`, and the convenience link.
    install -d -m 0755 "$R/usr/local/lib/k5net" "$R/usr/local/lib/k5net/0.0.0"
    install -m 0755 "$K5" "$R/usr/local/lib/k5net/0.0.0/k5net"
    ln -s 0.0.0 "$R/usr/local/lib/k5net/current"
    ln -s ../lib/k5net/current/k5net "$R/usr/local/bin/k5net"
    install -d -m 0700 "$R/etc/k5net" "$R/var/lib/k5net" "$R/var/lib/k5net/desk"
    conf "$R/etc/k5net/k5net.conf" hub "$R/var/lib/k5net" "$R/run/k5net/k5net.sock" "$R/run/k5net-app/k5net.sock"
    echo unit >"$R/etc/systemd/system/k5net.service"
    ln -s /etc/systemd/system/k5net.service "$R/etc/systemd/system/multi-user.target.wants/k5net.service"
    echo journald >"$R/etc/systemd/journald@k5net.conf"
    mkdir -p "$R/var/log/journal/0123456789abcdef0123456789abcdef.k5net"
    echo journal >"$R/var/log/journal/0123456789abcdef0123456789abcdef.k5net/system.journal"
    "$K5" key --config "$R/etc/k5net/k5net.conf" >"$W/key" 2>&1 || { echo "k5net key:"; cat "$W/key"; return 1; }
    names_block "$R"
    echo "network record" >"$R/var/lib/k5net/desk/hub.record"
    # T1: the signer.
    touch "$S/users/k5net-signer"
    install -d -m 0700 "$R/etc/k5net-signer" "$R/var/lib/k5net-signer" "$R/var/lib/k5net-signer/desk"
    conf "$R/etc/k5net-signer/signer.conf" signer "$R/var/lib/k5net-signer" "$R/run/k5net-signer/k5net.sock" off
    echo unit >"$R/etc/systemd/system/k5net-signer.service"
    ln -s /etc/systemd/system/k5net-signer.service "$R/etc/systemd/system/multi-user.target.wants/k5net-signer.service"
    # T1's sealed form: the credential's folder, the unit's drop-in, the setting.
    install -d -m 0700 "$R/etc/k5net-signer-credstore" "$R/etc/systemd/system/k5net-signer.service.d"
    echo drop-in >"$R/etc/systemd/system/k5net-signer.service.d/sealed.conf"
    printf 'signer-key sealed\nsigner-credential %s\n' "$R/etc/k5net-signer-credstore/signer-key.cred" >>"$R/etc/k5net-signer/signer.conf"
    # T2: the device key, then the signer key sealed (a stand-in systemd-creds).
    sh "$HERE/standin-creds.sh" "$W/creds-bin" "$W/creds-log" "$W/creds-ctl" || return 1
    "$K5" key --config "$R/etc/k5net-signer/signer.conf" >"$W/key" 2>&1 || { echo "k5net key (signer host):"; cat "$W/key"; return 1; }
    PATH="$W/creds-bin:$PATH" "$K5" key --signer --sealed --config "$R/etc/k5net-signer/signer.conf" >"$W/key" 2>&1 || { echo "k5net key --signer --sealed:"; cat "$W/key"; return 1; }
    # What systemd does at the unit's start: the credential opened into the service's
    # credentials folder (on memory, systemd's, gone when it stops: outside the root).
    mkdir -p "$W/credentials"
    PATH="$W/creds-bin:$PATH" systemd-creds decrypt --name=signer-key "$R/etc/k5net-signer-credstore/signer-key.cred" - >"$W/credentials/signer-key" || return 1
    chmod 0400 "$W/credentials/signer-key"
    touch "$S/journald"
    CREDS="$W/credentials" start k5net-signer.service "$R/etc/k5net-signer/signer.conf" "$R/run/k5net-signer/k5net.sock" "$W/err-linux" || return 1
    # What systemd's RuntimeDirectory and the hub's daemon would make (not run here).
    install -d -m 0700 "$R/run/k5net"
    install -d -m 0755 "$R/run/k5net-app"
    echo socket >"$R/run/k5net-app/k5net.sock"
}

install_macos() { # <root> <started by launchd: 1 or 0>
    local R=$1
    # B1's layout: a version directory, `current`, and the convenience link.
    install -d -m 0755 "$R/usr/local/lib/k5net" "$R/usr/local/lib/k5net/0.0.0"
    install -m 0755 "$K5" "$R/usr/local/lib/k5net/0.0.0/k5net"
    ln -s 0.0.0 "$R/usr/local/lib/k5net/current"
    ln -s ../lib/k5net/current/k5net "$R/usr/local/bin/k5net"
    install -d -m 0700 "$R/etc/k5net" "$R/var/db/k5net" "$R/var/db/k5net/desk"
    # B1 stages the property list beside the program; D1 installs it where launchd looks.
    echo plist >"$R/usr/local/lib/k5net/0.0.0/dev.k5net.daemon.plist"
    echo plist >"$R/Library/LaunchDaemons/dev.k5net.daemon.plist"
    touch "$S/users/_k5net" "$S/groups/_k5net"
    install -d -m 0755 "$R/var/log/k5net"
    echo rotation >"$R/etc/newsyslog.d/k5net.conf"
    conf "$R/etc/k5net/k5net.conf" signer "$R/var/db/k5net" "$R/var/run/k5net/k5net.sock" "$R/var/run/k5net-app/k5net.sock" "$R/var/log/k5net/k5net.log"
    "$K5" key --config "$R/etc/k5net/k5net.conf" >"$W/key" 2>&1 || { echo "k5net key:"; cat "$W/key"; return 1; }
    names_block "$R"
    echo "the token key" >"$R/var/db/k5net/desk/t1"
    chmod 0600 "$R/var/db/k5net/desk/t1"
    # A Mac approver's directory: k5net-remove keeps it, and says so.
    install -d -m 0700 "$R/var/db/k5net-approver"
    echo "an approver key" >"$R/var/db/k5net-approver/alice.key"
    chmod 0600 "$R/var/db/k5net-approver/alice.key"
    echo "a sealed standby" >"$R/var/db/k5net-approver/standby.key"
    chmod 0600 "$R/var/db/k5net-approver/standby.key"
    if [ "$2" = 1 ]; then
        touch "$S/loaded"
        start launchd "$R/etc/k5net/k5net.conf" "$R/var/run/k5net/k5net.sock" "$W/err-macos" || return 1
    else
        start "" "$R/etc/k5net/k5net.conf" "$R/var/run/k5net/k5net.sock" "$W/err-macos" || return 1
    fi
    [ -s "$R/var/log/k5net/k5net.log" ] || { echo "no log file"; return 1; }
}

# What F1 asks of the stand-ins, in each case.
want_calls() {
    case "$1" in
    linux) printf '%s\n' "systemctl disable --now k5net.service" "systemctl disable --now k5net-signer.service" \
        "systemctl daemon-reload" "systemctl stop systemd-journald@k5net.service" \
        "systemctl stop systemd-journald@k5net.socket" "systemctl stop systemd-journald-varlink@k5net.socket" \
        "userdel k5net-signer" ;;
    macos) printf '%s\n' "launchctl bootout system/dev.k5net.daemon" "dscl . -delete /Users/_k5net" \
        "dscl . -delete /Groups/_k5net" ;;
    macos-by-hand) printf '%s\n' "pkill -TERM -x k5net" "dscl . -delete /Users/_k5net" \
        "dscl . -delete /Groups/_k5net" ;;
    esac
}

run_rm() { # <out file> [arg]: k5net-remove's exit
    sh "$RM" "$@" >"$OUT" 2>&1
}

one_case() {
    local c=$1 os=linux
    case "$c" in macos*) os=macos ;; esac
    local R="$W/$c/root"
    S="$W/$c/state"
    export S
    mkdir -p "$R" "$S/users" "$S/groups" "$S/pid"
    : >"$S/calls"
    make_stubs "$W/$c/stubs"
    export K5NET_REMOVE_ROOT="$R" K5NET_REMOVE_STUBS="$W/$c/stubs" K5NET_REMOVE_OS="$os" K5NET_REMOVE_WAIT=10
    OUT="$W/$c/out"
    others "$R"
    footprint "$R" >"$W/$c/before"

    sh "$RM" >"$OUT" 2>&1
    rc=$?
    [ "$rc" = 0 ] && grep -qx "k5net-remove: nothing of k5net here" "$OUT" &&
        pass "$c: nothing there before the install (exit 0)" || { failc "$c: before the install (exit $rc)"; cat "$OUT"; }
    sh "$RM" --check >"$OUT" 2>&1
    rc=$?
    [ "$rc" = 0 ] && pass "$c: --check passes before the install" || { failc "$c: --check before the install (exit $rc)"; cat "$OUT"; }

    local ok=1
    case "$c" in
    linux) install_linux "$R" || ok=0 ;;
    macos) install_macos "$R" 1 || ok=0 ;;
    macos-by-hand) install_macos "$R" 0 || ok=0 ;;
    esac
    [ "$ok" = 1 ] && pass "$c: installed, the daemon running" || { failc "$c: the install"; return; }
    footprint "$R" >"$W/$c/installed"
    local items
    items=$(diff "$W/$c/before" "$W/$c/installed" | grep -c '^>')
    echo "   $c: $items paths installed"

    sh "$RM" >"$OUT" 2>&1
    rc=$?
    cp "$OUT" "$W/$c/listing"
    footprint "$R" >"$W/$c/listed"
    if [ "$rc" = 2 ] && grep -q "nothing removed; run with --yes" "$OUT" && cmp -s "$W/$c/installed" "$W/$c/listed" &&
        grep -qx "  /usr/local/bin/k5net" "$OUT" && grep -qx "  /usr/local/lib/k5net" "$OUT" &&
        grep -qx "  a k5net process" "$OUT"; then
        pass "$c: alone, it lists $(grep -c '^  ' "$OUT") items and removes nothing (exit 2)"
    else
        failc "$c: alone (exit $rc)"; cat "$OUT"
    fi
    sh "$RM" --check >"$OUT" 2>&1
    rc=$?
    [ "$rc" = 1 ] && grep -q "^LEFT /usr/local/bin/k5net$" "$OUT" && grep -q "^LEFT /usr/local/lib/k5net$" "$OUT" &&
        grep -q "^LEFT a k5net process$" "$OUT" &&
        pass "$c: --check fails with $(grep -c '^LEFT' "$OUT") LEFT lines (exit 1)" || { failc "$c: --check after the install (exit $rc)"; cat "$OUT"; }

    : >"$S/calls"
    sh "$RM" --yes >"$OUT" 2>&1
    rc=$?
    cat "$OUT" | sed "s/^/   $c: /"
    [ "$rc" = 0 ] && grep -q "^k5net-remove: nothing of k5net left" "$OUT" &&
        pass "$c: --yes removes it all (exit 0)" || { failc "$c: --yes (exit $rc)"; cat "$OUT"; }
    if [ "$c" != linux ]; then
        # The approver directory is kept, named with the reason, its key untouched; then
        # it is taken away here, so the diff below judges everything else.
        if [ "$(cat "$R/var/db/k5net-approver/alice.key" 2>/dev/null)" = "an approver key" ] &&
            [ "$(cat "$R/var/db/k5net-approver/standby.key" 2>/dev/null)" = "a sealed standby" ] &&
            [ "$(ls -ld "$R/var/db/k5net-approver" | cut -c1-10)" = drwx------ ] &&
            grep -q "^k5net-remove: kept /var/db/k5net-approver: this Mac's approver keys" "$OUT" &&
            grep -q "^k5net-remove: kept /var/db/k5net-approver/standby.key: the network's standby signer key, sealed to this Mac's Secure Enclave; deleting it destroys the standby key" "$OUT"; then
            pass "$c: the approver directory is kept, its key and the sealed standby untouched, and each named with the reason"
        else
            failc "$c: the approver directory was not kept and named"; cat "$OUT"
        fi
        rm -rf "$R/var/db/k5net-approver"
    fi
    footprint "$R" >"$W/$c/after"
    if diff "$W/$c/before" "$W/$c/after" >"$W/$c/diff"; then
        pass "$c: the footprint diff is empty: $(wc -l <"$W/$c/after" | tr -d ' ') paths, as before the install"
    else
        failc "$c: the footprint diff:"; cat "$W/$c/diff"
    fi
    if cmp -s "$R/etc/hosts" "$W/hosts.before" && grep -q "^removed: k5net's names block in /etc/hosts" "$OUT"; then
        pass "$c: k5net's names block taken out of /etc/hosts, every other byte as before"
    else
        failc "$c: /etc/hosts is not as before the install"; diff "$W/hosts.before" "$R/etc/hosts"; cat "$OUT"
    fi
    left=$(find "$S/users" "$S/groups" "$S/pid" -type f; [ ! -f "$S/loaded" ] || echo "the launchd job")
    [ -z "$left" ] && pass "$c: no user, group, service or job left" || failc "$c: left in the stand-ins: $left"
    local alive=0
    for p in $(cat "$S/started"); do kill -0 "$p" 2>/dev/null && alive=1; done
    [ "$alive" = 0 ] && pass "$c: the daemon has ended" || failc "$c: the daemon is still running"
    local missing
    missing=$(want_calls "$c" | while IFS= read -r l; do grep -qxF "$l" "$S/calls" || echo "$l"; done)
    [ -z "$missing" ] && pass "$c: asked $(want_calls "$c" | wc -l | tr -d ' ') things of the system, as F1 does" ||
        { failc "$c: never asked: $missing"; cat "$S/calls"; }
    if [ "$c" = macos-by-hand ]; then
        grep -q "a k5net process is still running: SIGTERM" "$OUT" && pass "$c: the daemon started by hand ended by SIGTERM" ||
            failc "$c: no SIGTERM"
    fi
    if [ "$c" != linux ]; then
        # Both copies of the property list: listed alone, each removed by name.
        if grep -qx "  /usr/local/lib/k5net/0.0.0/dev.k5net.daemon.plist" "$W/$c/listing" &&
            grep -qx "  /Library/LaunchDaemons/dev.k5net.daemon.plist" "$W/$c/listing" &&
            grep -qx "removed: /usr/local/lib/k5net/0.0.0/dev.k5net.daemon.plist" "$OUT" &&
            grep -qx "removed: /Library/LaunchDaemons/dev.k5net.daemon.plist" "$OUT"; then
            pass "$c: the property list staged beside the program (B1) and D1's in /Library/LaunchDaemons: each listed and removed"
        else
            failc "$c: the staged property list or D1's was not listed and removed"; cat "$W/$c/listing" "$OUT"
        fi
    fi

    : >"$S/calls"
    sh "$RM" --yes >"$OUT" 2>&1
    rc=$?
    [ "$rc" = 0 ] && ! grep -q "^removed\|^stopped" "$OUT" &&
        pass "$c: a second --yes finds nothing to do (exit 0)" || { failc "$c: a second --yes (exit $rc)"; cat "$OUT"; }
}

for c in linux macos macos-by-hand; do
    echo "== $c"
    one_case "$c"
done

echo "== a process that does not end"
S="$W/stuck/state"
export S
mkdir -p "$W/stuck/root" "$S/users" "$S/groups" "$S/pid"
make_stubs "$W/stuck/stubs"
touch "$S/stuck"
OUT="$W/stuck/out"
K5NET_REMOVE_ROOT="$W/stuck/root" K5NET_REMOVE_STUBS="$W/stuck/stubs" K5NET_REMOVE_OS=linux K5NET_REMOVE_WAIT=1 \
    sh "$RM" --yes >"$OUT" 2>&1
rc=$?
[ "$rc" = 1 ] && grep -q "^LEFT a k5net process$" "$OUT" && grep -q "did not stop in 1 s after SIGTERM" "$OUT" &&
    pass "stuck: a k5net process that does not end: LEFT, exit 1" || { failc "stuck (exit $rc)"; cat "$OUT"; }

echo "== the test variables and root"
unset K5NET_REMOVE_ROOT K5NET_REMOVE_STUBS K5NET_REMOVE_OS K5NET_REMOVE_WAIT
K5NET_REMOVE_STUBS="$W/stuck/stubs" sh "$RM" --yes >"$OUT" 2>&1
rc=$?
[ "$rc" = 2 ] && grep -q "K5NET_REMOVE_STUBS is for the tests" "$OUT" && pass "stand-ins without a stand-in root: refused (exit 2)" ||
    { failc "stand-ins without a root (exit $rc)"; cat "$OUT"; }
K5NET_REMOVE_ROOT="$W/stuck/root" sh "$RM" --yes >"$OUT" 2>&1
rc=$?
[ "$rc" = 2 ] && grep -q "needs K5NET_REMOVE_STUBS" "$OUT" && pass "a stand-in root without stand-ins: refused (exit 2)" ||
    { failc "a root without stand-ins (exit $rc)"; cat "$OUT"; }
K5NET_REMOVE_ROOT=/ K5NET_REMOVE_STUBS="$W/stuck/stubs" sh "$RM" --yes >"$OUT" 2>&1
rc=$?
[ "$rc" = 2 ] && pass "/ as the stand-in root: refused (exit 2)" || { failc "/ as the root (exit $rc)"; cat "$OUT"; }
sh "$RM" --yes >"$OUT" 2>&1
rc=$?
[ "$rc" = 2 ] && grep -q "run as root" "$OUT" && pass "not root: refused (exit 2)" || { failc "not root (exit $rc)"; cat "$OUT"; }

if [ "$fails" = 0 ]; then
    echo "remove-destdir-test: PASSED"
    exit 0
fi
echo "remove-destdir-test: FAILED ($fails)"
exit 1
