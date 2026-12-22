#!/bin/bash
# k5net-remove (the run sheet's F1) for real, as root, on a Linux machine with systemd or
# a Mac where nothing of k5net is installed: install, run, remove, then a footprint
# diff. Compute nodes give no root, so this one is run by the machine's operator from
# the unpacked package (dist/v0.1/test/package-remove-test.sh), with one command:
#
#   sudo bash ./remove-root-test.sh > remove-results.txt 2>&1; echo "exit=$?" >> remove-results.txt
#
# - Refuses to run unless as root on Linux (systemd) or macOS, with nothing of k5net
#   there (`k5net-remove` alone finds nothing; no k5net process; on Linux no k5net0)
#   and nothing on the test's mesh (198.18.0.0/24 and 2001:2::/48, benchmark ranges no
#   network uses). On Linux, use a machine (or a VM) whose systemd is its own: the
#   service is installed and started for real.
# - The footprint before: the entries of every directory the footprint's items are in
#   (FOOTPRINT.md), the system's users and groups, its units or launchd jobs, its
#   interfaces and the routes on the test's mesh.
# - Installs as the run sheet does: B1 with the package's files (`role member`, the
#   test's addresses and mesh, port 45011 on 127.0.0.1 only, no network named yet; on
#   macOS the property list staged beside the program, the user _k5net, the log
#   directory and the newsyslog entry), B2's keys (`k5net key`), and D1's start
#   (`systemctl enable --now k5net.service`, or the staged property list installed into
#   /Library/LaunchDaemons and `launchctl bootstrap system …`; on Linux the journald
#   namespace with it). Checks the daemon
#   runs: its control socket, a `k5net` process, `k5net status` answers.
# - Then F1: `sh k5net-remove --yes`, exit 0 and its last line `nothing of k5net left`;
#   `--check` passes; a second `--yes` finds nothing to do.
# - The footprint after, diffed with the one before: any line that names k5net is a
#   FAIL; any other (another program's churn in /run, say) is printed as a NOTE.
# - Always (a trap), however it ends: runs `k5net-remove --yes` again, so nothing it
#   installed is left, and says so.
# Results: one PASS or FAIL line per check, a capture after any FAIL (the daemon's log,
# its status, the processes), and last `remove-root-test: PASSED` or `FAILED`.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
K5="$HERE/k5net"
RM="$HERE/k5net-remove"
V4=198.18.0.5
V6=2001:2:0:5::1
PORT=45011
fails=0
pass() { echo "PASS $*"; }
failc() { echo "FAIL $*"; fails=$((fails + 1)); capture; }
die() { echo "REFUSED: $*"; echo "remove-root-test: FAILED"; exit 2; }
W=""

case "$(uname -s)" in
Linux) os=linux ;;
Darwin) os=macos ;;
*) die "Linux or macOS only" ;;
esac
# The daemon's control socket. `k5net status` takes `--socket`, not `--config`.
if [ "$os" = linux ]; then SOCK=/run/k5net/k5net.sock; else SOCK=/var/run/k5net/k5net.sock; fi
[ "$(id -u)" = 0 ] || die "run as root: sudo bash ./remove-root-test.sh"
[ -x "$K5" ] && [ -f "$RM" ] || die "run from the unpacked package (k5net and k5net-remove beside this file)"
[ -d /usr/local/bin ] || die "/usr/local/bin is missing (B1 would make it, and k5net-remove leaves it): make it first"
if [ "$os" = linux ]; then
    [ -f "$HERE/k5net.service" ] && [ -f "$HERE/journald@k5net.conf" ] || die "no k5net.service or journald@k5net.conf beside this file"
    [ -d /run/systemd/system ] || die "systemd is not this machine's init"
    ip link show k5net0 >/dev/null 2>&1 && die "k5net0 is there"
    ip -4 route show 198.18.0.0/24 | grep -q . && die "a route on 198.18.0.0/24 is there"
    ip -6 route show 2001:2::/48 | grep -q . && die "a route on 2001:2::/48 is there"
else
    for f in dev.k5net.daemon.plist k5net-macos-user.sh k5net.newsyslog.conf; do
        [ -f "$HERE/$f" ] || die "no $f beside this file"
    done
    netstat -rn | grep -qE '^198\.18\.0|^2001:2::' && die "a route on the test's mesh is there"
fi
out=$(sh "$RM" 2>&1)
[ "$out" = "k5net-remove: nothing of k5net here" ] || die "k5net is installed here, or a test's leftover: $out"
pgrep -x k5net >/dev/null && die "a k5net process is running"
(cd "$HERE" && if command -v sha256sum >/dev/null; then sha256sum -c SHA256SUMS; else shasum -a 256 -c SHA256SUMS; fi) >/dev/null ||
    die "the package's sums don't match"
W=$(mktemp -d /tmp/k5rmroot.XXXXXX)

capture() {
    echo "---- capture"
    if [ "$os" = linux ]; then
        systemctl status k5net.service --no-pager 2>&1 | head -20
        journalctl --namespace=k5net -u k5net --no-pager 2>&1 | tail -40
        ip link show k5net0 2>&1
    else
        launchctl print system/dev.k5net.daemon 2>&1 | head -20
        tail -40 /var/log/k5net/k5net.log 2>&1
    fi
    ps ax -o pid,user,command | grep '[k]5net'
    "$K5" --socket "$SOCK" status 2>&1 | head -20
    echo "----"
}

finish() {
    local rc=$?
    echo "== cleanup: k5net-remove --yes"
    sh "$RM" --yes 2>&1 | tail -3
    [ -z "$W" ] || rm -rf "$W"
    exit "$rc"
}
trap finish EXIT
trap 'exit 130' INT TERM HUP

# The footprint: what is in each directory an item of FOOTPRINT.md is in, the users and
# groups, the units or jobs, the interfaces and the mesh's routes.
footprint() {
    if [ "$os" = linux ]; then
        for d in /usr/local/bin /etc /etc/systemd /etc/systemd/system \
            /etc/systemd/system/multi-user.target.wants /var/lib /var/log/journal /run /run/log/journal; do
            [ -d "$d" ] && ls -A1 "$d" | sed "s|^|dir $d: |"
        done
        getent passwd | cut -d: -f1 | sed 's/^/user /'
        getent group | cut -d: -f1 | sed 's/^/group /'
        systemctl list-unit-files --no-legend --no-pager 2>/dev/null | awk '{print "unit " $1}'
        ip -o link show | awk -F': ' '{print "link " $2}' | sed 's/@.*//'
        ip -4 route show 198.18.0.0/24 | sed 's/^/route /'
        ip -6 route show 2001:2::/48 | sed 's/^/route /'
    else
        for d in /usr/local/bin /private/etc /private/etc/newsyslog.d /Library/LaunchDaemons \
            /private/var/db /private/var/log /private/var/run; do
            [ -d "$d" ] && ls -A1 "$d" | sed "s|^|dir $d: |"
        done
        dscl . -list /Users | sed 's/^/user /'
        dscl . -list /Groups | sed 's/^/group /'
        launchctl print system 2>/dev/null | grep -o 'dev\.k5net[^ ]*' | sed 's/^/job /'
        ifconfig -l | tr ' ' '\n' | sed 's/^/link /'
        netstat -rn | grep -E '^198\.18\.0|^2001:2::' | sed 's/^/route /'
    fi | LC_ALL=C sort
}

footprint >"$W/before"
echo "== the footprint before: $(wc -l <"$W/before" | tr -d ' ') lines"

echo "== B1, B2 and D1"
install_ok=1
install -d -m 0755 /usr/local/lib/k5net /usr/local/lib/k5net/0.0.0 || install_ok=0
install -m 0755 "$K5" /usr/local/lib/k5net/0.0.0/k5net || install_ok=0
ln -s /usr/local/lib/k5net/0.0.0 /usr/local/lib/k5net/current || install_ok=0
ln -s /usr/local/lib/k5net/current/k5net /usr/local/bin/k5net || install_ok=0
install -d -m 0700 /etc/k5net || install_ok=0
cat >/etc/k5net/k5net.conf <<EOF
network-id 0000000000000000000000000000000000000000000000000000000000000000
role member
address $V4
address $V6
mesh 198.18.0.0/24
mesh 2001:2::/48
listen 127.0.0.1:$PORT
EOF
chmod 0600 /etc/k5net/k5net.conf
if [ "$os" = linux ]; then
    install -m 0644 "$HERE/k5net.service" /etc/systemd/system/k5net.service || install_ok=0
    install -m 0644 "$HERE/journald@k5net.conf" /etc/systemd/journald@k5net.conf || install_ok=0
    systemctl daemon-reload || install_ok=0
    install -d -m 0700 /var/lib/k5net /var/lib/k5net/desk || install_ok=0
else
    install -m 0644 -o root -g wheel "$HERE/dev.k5net.daemon.plist" /usr/local/lib/k5net/0.0.0/ || install_ok=0
    install -d -m 0700 /var/db/k5net /var/db/k5net/desk || install_ok=0
    bash "$HERE/k5net-macos-user.sh" add || install_ok=0
    echo "log-file /var/log/k5net/k5net.log" >>/etc/k5net/k5net.conf
    install -d -m 0755 -o root -g wheel /var/log/k5net || install_ok=0
    install -m 0644 -o root -g wheel "$HERE/k5net.newsyslog.conf" /etc/newsyslog.d/k5net.conf || install_ok=0
fi
/usr/local/bin/k5net key --config /etc/k5net/k5net.conf >/dev/null || install_ok=0
[ "$install_ok" = 1 ] && pass "B1 and B2: installed, the keys made" || failc "B1 or B2"
if [ "$os" = linux ]; then
    systemctl enable --now k5net.service || failc "systemctl enable --now k5net.service"
else
    install -m 0644 -o root -g wheel /usr/local/lib/k5net/current/dev.k5net.daemon.plist /Library/LaunchDaemons/ ||
        failc "D1: the staged property list into /Library/LaunchDaemons"
    launchctl bootstrap system /Library/LaunchDaemons/dev.k5net.daemon.plist || failc "launchctl bootstrap"
fi
n=0
while [ ! -S "$SOCK" ] && [ "$n" -lt 30 ]; do sleep 1; n=$((n + 1)); done
[ -S "$SOCK" ] && pgrep -x k5net >/dev/null && pass "D1: the daemon runs, its socket $SOCK" || failc "D1: no daemon or no socket after 30 s"
/usr/local/bin/k5net --socket "$SOCK" status >"$W/status" 2>&1 && pass "k5net status answers" ||
    { failc "k5net status"; cat "$W/status"; }
if [ "$os" = linux ]; then
    ip link show k5net0 >/dev/null 2>&1 && echo "   k5net0 is up (with no network named yet)" || echo "   no k5net0 yet (no network named)"
fi
footprint >"$W/installed"
echo "== installed: $(diff "$W/before" "$W/installed" | grep -c '^>') footprint lines added:"
diff "$W/before" "$W/installed" | grep '^>' | sed 's/^> /   /'

echo "== F1: k5net-remove --yes"
sh "$RM" --yes >"$W/rm" 2>&1
rc=$?
sed 's/^/   /' "$W/rm"
[ "$rc" = 0 ] && tail -n 1 "$W/rm" | grep -q "^k5net-remove: nothing of k5net left" &&
    pass "F1: k5net-remove --yes, exit 0, nothing left" || failc "F1: k5net-remove --yes (exit $rc)"
sh "$RM" --check >"$W/check" 2>&1 && pass "F2: k5net-remove --check passes" || { failc "F2: --check"; cat "$W/check"; }
sh "$RM" --yes >"$W/again" 2>&1
rc=$?
[ "$rc" = 0 ] && ! grep -q '^removed\|^stopped' "$W/again" && pass "a second --yes finds nothing to do" ||
    { failc "a second --yes (exit $rc)"; cat "$W/again"; }
pgrep -x k5net >/dev/null && failc "a k5net process is left" || pass "no k5net process"

footprint >"$W/after"
diff "$W/before" "$W/after" >"$W/diff"
k5=$(grep -i 'k5net' "$W/diff" | grep '^[<>]')
other=$(grep -iv 'k5net' "$W/diff" | grep '^[<>]')
[ -z "$k5" ] && pass "the footprint diff: nothing of k5net's ($(wc -l <"$W/after" | tr -d ' ') lines, as before)" ||
    { failc "the footprint diff:"; echo "$k5"; }
[ -z "$other" ] || { echo "NOTE other programs' changes while it ran (not k5net's):"; echo "$other"; }

if [ "$fails" = 0 ]; then
    echo "remove-root-test ($os): PASSED"
    exit 0
fi
echo "remove-root-test ($os): FAILED ($fails)"
exit 1
