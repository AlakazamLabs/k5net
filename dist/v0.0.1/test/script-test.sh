#!/bin/sh
# The install scripts' own test, for a compute job (no root, no TUN, no namespaces): the
# script of this OS run in TEST MODE (K5NET_TEST_ROOT) against a stand-in system tree,
# with the stand-in service manager of test/stub/ and the package's real `k5net`.
#
#   sh test/script-test.sh <unpacked package folder>
#
# What it shows: the arguments and the checks before install refuse what they must and
# change nothing when they do; install puts every file in place with its mode, the unit or
# property list byte for byte as shipped, the key made by `k5net key`, and starts the
# installed binary on the installed configuration (which, without root, stops at once with
# its `not-root` line: that line is the proof it was started); key, peer and status do
# what they say; uninstall leaves the tree exactly as it was, twice over. What it can't
# show here: the daemon running, its interface and routes. test/ns-test.sh shows those, as
# root in network namespaces on a lent Linux machine.
#
# One PASS or FAIL line per check, then `script-test: PASSED` or `FAILED`; the exit code is
# the number of failures (at most 100).

set -u

pkg=$(cd "${1:?usage: sh test/script-test.sh <package folder>}" && pwd)
here=$(cd "$(dirname "$0")" && pwd)
os=$(uname -s)
case "$os" in
Linux) script="$pkg/k5net-linux.sh"; svc=k5net.service ;;
Darwin) script="$pkg/k5net-macos.sh"; svc=dev.k5net.daemon.plist ;;
*) echo "script-test: not Linux or macOS" >&2; exit 100 ;;
esac
for f in "$script" "$pkg/k5net" "$pkg/$svc" "$pkg/SHA256SUMS"; do
    [ -f "$f" ] || { echo "script-test: $f is missing" >&2; exit 100; }
done

fails=0
pass() { echo "PASS $*"; }
failc() { echo "FAIL $*"; fails=$((fails + 1)); }
expect() { # expect <name> <wanted exit> <got exit>
    if [ "$2" = "$3" ]; then pass "$1 (exit $3)"; else failc "$1: exit $3, wanted $2"; fi
}
contains() { # contains <name> <file> <text>
    if grep -qF -- "$3" "$2"; then pass "$1"; else failc "$1: no \"$3\" in $2"; sed 's/^/    | /' "$2" | tail -n 30; fi
}
mode_of() {
    if [ "$os" = Darwin ]; then stat -f '%Lp' "$1"; else stat -c '%a' "$1"; fi
}
want_mode() { # want_mode <path> <mode>
    m=$(mode_of "$1" 2>/dev/null || echo missing)
    if [ "$m" = "$2" ]; then pass "mode $2: ${1#"$R"}"; else failc "mode of ${1#"$R"}: $m, wanted $2"; fi
}

T=$(mktemp -d /tmp/k5st.XXXXXX)
trap 'pkill -f "k5net run --config $T/" 2>/dev/null; rm -rf "$T"' EXIT
R="$T/root"
out="$T/out"
export K5NET_TEST_ROOT="$R"
export PATH="$here/stub:$PATH"
port="${K5NET_TEST_PORT_BASE:-21000}"

# The stand-in system: what a fresh machine has where the scripts write.
if [ "$os" = Linux ]; then
    mkdir -p "$R/usr/local/bin" "$R/etc/systemd/system/multi-user.target.wants" "$R/var/lib" "$R/run"
    a4=198.18.0.1 a6=2001:2:0:5::1 m4=198.18.0.0/24 m6=2001:2:0:5::/64
else
    # No /usr/local/bin: a Mac without Homebrew's Intel layout has none, so install
    # makes it and uninstall takes it away again.
    mkdir -p "$R/usr" "$R/etc" "$R/Library/LaunchDaemons" "$R/var/db" "$R/var/run" "$R/var/log"
    a4=198.18.0.1 a6=2001:2:0:5::1 m4=198.18.0.0/24 m6=2001:2:0:5::/64
    export K5NET_TEST_NETSTAT="$here/fixtures/clear"
fi
tree() { (cd "$R" && find . | LC_ALL=C sort); }
tree >"$T/tree.before"
same_tree() {
    tree >"$T/tree.now"
    if cmp -s "$T/tree.before" "$T/tree.now"; then pass "$1: the tree is as before"; else
        failc "$1: the tree changed"
        diff "$T/tree.before" "$T/tree.now" | sed 's/^/    | /'
    fi
}
run() { # run <log> <args...>: the script, its exit code in $rc
    log="$1"
    shift
    sh "$script" "$@" >"$log" 2>&1
    rc=$?
}
install_args="--address $a4 --address $a6 --mesh $m4 --mesh $m6 --port $port"

echo "== script-test on $os ($(uname -m)), package $pkg"
echo "== $(sh -c 'readlink /proc/$$/exe 2>/dev/null || echo /bin/sh') runs the script; test root $R"

# 1. Usage and refusals before anything changes.
run "$out.usage"
expect "no command prints the usage" 2 "$rc"
run "$out.port" install --address $a4 --mesh $m4 --port 80
expect "a port below 1024 is refused" 1 "$rc"
run "$out.noaddr" install --mesh $m4 --port "$port"
expect "install without --address is refused" 1 "$rc"
same_tree "after the refused installs"

bad="$T/badpkg"
mkdir -p "$bad"
cp -p "$pkg"/* "$bad/" 2>/dev/null
printf 'x' >>"$bad/k5net"
if [ "$os" = Linux ]; then bscript="$bad/k5net-linux.sh"; else bscript="$bad/k5net-macos.sh"; fi
sh "$bscript" install $install_args >"$out.badsum" 2>&1
expect "a package whose sums don't match is refused" 1 "$?"
contains "it says so" "$out.badsum" "the package's sums don't match"
same_tree "after the refused package"

if [ "$os" = Linux ]; then
    # A mesh that overlaps a route this machine has: the job's own first non-default route.
    r=$(ip -4 -o route show table main | awk '$1 != "default" && $1 ~ /\// { print $1; exit }')
    if [ -z "$r" ]; then
        failc "the clash check: this machine has no non-default IPv4 route to try it on"
    else
        run "$out.clash" install --address $a4 --mesh "$r" --port "$port"
        expect "a mesh that overlaps a route of this machine ($r) is refused" 1 "$rc"
        contains "it names the route" "$out.clash" "overlaps a route of this machine"
        same_tree "after the refused clash"
    fi
else
    K5NET_TEST_NETSTAT="$here/fixtures/clash" sh "$script" install $install_args >"$out.clash" 2>&1
    expect "a mesh that overlaps a route of this Mac is refused" 1 "$?"
    contains "it names the routes (IPv4)" "$out.clash" "198.18/15"
    contains "it names the routes (IPv6)" "$out.clash" "2001:2::/48"
    same_tree "after the refused clash"
    K5NET_TEST_NETSTAT="$here/fixtures/clash" sh "$script" check-range $m4 $m6 >"$out.range" 2>&1
    expect "check-range finds the overlaps" 1 "$?"
    contains "check-range: a host route inside the mesh" "$out.range" "198.18.0.7 "
    contains "check-range: an IPv6 host route inside the mesh" "$out.range" "2001:2:0:5::7 "
    sh "$script" check-range $m4 $m6 >"$out.range0" 2>&1
    expect "check-range on routes that don't overlap (198.18.1, 198.19, 198.18.2.128/25, 2001:2:0:6::/64, 2001:db8::/32)" 0 "$?"
    # The quarantine mark a download gets: install takes it off its own copy only.
    xattr -w com.apple.quarantine "0081;00000000;Safari;" "$pkg/k5net"
fi

# 2. Install. Without root the daemon stops at once: install says it isn't answering.
run "$out.install" install $install_args
expect "install, the daemon not answering (no root in a compute job)" 3 "$rc"
contains "install started the installed daemon on the installed configuration" "$out.install" "not-root"
if [ "$os" = Linux ]; then
    want_mode "$R/usr/local/bin/k5net" 755
    want_mode "$R/etc/k5net" 700
    want_mode "$R/etc/k5net/k5net.conf" 600
    want_mode "$R/etc/k5net/peers" 600
    want_mode "$R/etc/k5net/install.record" 600
    want_mode "$R/etc/systemd/system/k5net.service" 644
    want_mode "$R/var/lib/k5net/key" 600
    if cmp -s "$pkg/k5net.service" "$R/etc/systemd/system/k5net.service"; then pass "the unit is the one shipped"; else failc "the unit differs from the one shipped"; fi
    if [ -L "$R/etc/systemd/system/multi-user.target.wants/k5net.service" ]; then pass "enabled into multi-user.target"; else failc "not enabled"; fi
    contains "the stand-in systemctl was asked to enable --now" "$R.stub/calls" "systemctl enable --now k5net.service"
    contains "config: user-socket off on the server" "$R/etc/k5net/k5net.conf" "user-socket off"
else
    want_mode "$R/usr/local/bin" 755
    want_mode "$R/usr/local/bin/k5net" 755
    want_mode "$R/etc/k5net" 700
    want_mode "$R/etc/k5net/k5net.conf" 600
    want_mode "$R/etc/k5net/peers" 600
    want_mode "$R/etc/k5net/install.record" 600
    want_mode "$R/Library/LaunchDaemons/dev.k5net.daemon.plist" 644
    want_mode "$R/var/db/k5net/key" 600
    if cmp -s "$pkg/dev.k5net.daemon.plist" "$R/Library/LaunchDaemons/dev.k5net.daemon.plist"; then pass "the property list is the one shipped"; else failc "the property list differs from the one shipped"; fi
    if xattr "$R/usr/local/bin/k5net" | grep -qx com.apple.quarantine; then failc "the installed copy still has the quarantine mark"; else pass "the installed copy has no quarantine mark"; fi
    if xattr "$pkg/k5net" | grep -qx com.apple.quarantine; then pass "the package's own copy keeps its mark (only the installed copy is changed)"; else failc "the package's copy lost its mark"; fi
    contains "the record says the mark was found" "$R/etc/k5net/install.record" "quarantined=yes"
    contains "the stand-in launchctl was asked to bootstrap" "$R.stub/calls" "launchctl bootstrap system $R/Library/LaunchDaemons/dev.k5net.daemon.plist"
    xattr -d com.apple.quarantine "$pkg/k5net"
fi
for l in "network-id e2cf0cf7b5e4fc72ff82856259edf79c538de715041214ee9b3c439ef0f608e3" "address $a4" "address $a6" "mesh $m4" "mesh $m6" "listen 0.0.0.0:$port" "listen [::]:$port" "lanes 1" "dev-static-peers $R/etc/k5net/peers"; do
    contains "config: $l" "$R/etc/k5net/k5net.conf" "$l"
done
run "$out.again" install $install_args
expect "a second install is refused" 1 "$rc"
contains "it says k5net is installed" "$out.again" "k5net is installed"

# 3. key: the public line, the same each time.
# Standard output only: what `key > file` keeps (the test-mode note goes to standard error).
sh "$script" key >"$out.key1" 2>"$out.key1.err"
expect "key" 0 "$?"
sh "$script" key >"$out.key2" 2>"$out.key2.err"
if awk '$1 == "peer" && NF == 4 && $2 ~ /^id=[0-9a-f]+$/ && length($2) == 35 && $3 ~ /^key=[0-9a-f]+$/ && length($3) == 68 && $4 ~ /^kem=[0-9a-f]+$/ && length($4) == 2372 { n++ } END { exit !(n == 1 && NR == 1) }' "$out.key1" && cmp -s "$out.key1" "$out.key2"; then
    pass "key prints one public line, the same twice"
else
    failc "key's line"
    head -c 300 "$out.key1" | sed 's/^/    | /'
fi
if grep -qiE 'secret|seed|private' "$out.key1"; then failc "key printed a word about secrets"; else pass "key printed nothing but the public line"; fi

# 4. peer: the other machine's line, made by the real binary with a configuration of its own.
O="$T/other"
mkdir -p "$O"
printf 'network-id %s\naddress 198.18.0.2\nmesh %s\nstate-dir %s\nsocket %s\nuser-socket off\n' \
    e2cf0cf7b5e4fc72ff82856259edf79c538de715041214ee9b3c439ef0f608e3 "$m4" "$O/state" "$O/k.sock" >"$O/k5net.conf"
"$pkg/k5net" key --config "$O/k5net.conf" >"$T/other.line" 2>"$T/other.err" || { failc "the other machine's key"; cat "$T/other.err"; }
printf 'not a line\n' >"$T/bad.line"
run "$out.peerbad" peer --line "$T/bad.line" --endpoint 198.18.10.2:$port --inner 198.18.0.2
expect "peer refuses a malformed line" 1 "$rc"
run "$out.peerown" peer --line "$out.key1" --endpoint 198.18.10.2:$port --inner 198.18.0.2
expect "peer refuses this machine's own line" 1 "$rc"
contains "it says so" "$out.peerown" "own line"
run "$out.peer" peer --line "$T/other.line" --endpoint 198.18.10.2:$port --also "[2001:2:0:10::2]:$port" --inner 198.18.0.2,2001:2:0:5::2
# Without root the restarted daemon stops again, so peer ends with "isn't answering".
expect "peer writes the file and restarts (the daemon then stops: no root)" 1 "$rc"
want="$(cat "$T/other.line") endpoint=198.18.10.2:$port also=[2001:2:0:10::2]:$port inner=198.18.0.2,2001:2:0:5::2"
if grep -qxF -- "$want" "$R/etc/k5net/peers" && [ "$(grep -c '^peer ' "$R/etc/k5net/peers")" = 1 ]; then
    pass "the peer file holds exactly the other machine's line with its endpoint, also and inner"
else
    failc "the peer file"
    cut -c1-200 "$R/etc/k5net/peers" | sed 's/^/    | /'
fi
want_mode "$R/etc/k5net/peers" 600
if [ "$os" = Linux ]; then
    contains "peer restarted the service" "$R.stub/calls" "systemctl restart k5net.service"
else
    contains "peer restarted the LaunchDaemon" "$R.stub/calls" "launchctl kickstart -k system/dev.k5net.daemon"
fi

# 5. status runs every section, and fails (no daemon here).
run "$out.status" status
expect "status with no daemon running" 1 "$rc"
contains "status: the doctor's section" "$out.status" "-- k5net doctor"
contains "status: the log's section" "$out.status" "the daemon's last log lines"

# 6. uninstall: nothing left, the tree as it was; and again with nothing installed.
run "$out.uninstall" uninstall
expect "uninstall" 0 "$rc"
contains "uninstall says nothing is left" "$out.uninstall" "== nothing of k5net is left"
if grep -q '^LEFT' "$out.uninstall"; then failc "uninstall listed something left"; fi
same_tree "after uninstall"
run "$out.uninstall2" uninstall
expect "uninstall with nothing installed" 0 "$rc"
contains "it says nothing is left" "$out.uninstall2" "== nothing of k5net is left"
same_tree "after the second uninstall"
if pgrep -f "k5net run --config $T/" >/dev/null 2>&1; then failc "a daemon of the test is still running"; else pass "no daemon of the test is running"; fi

# 7. udp-check: the Linux listener answers with the sender's address; the Mac's client
# reads it. Each side against a stand-in for the other, on loopback.
if [ "$os" = Linux ]; then
    lp=$((port + 1))
    sh "$script" udp-check --port "$lp" --seconds 4 >"$out.udp" 2>&1 &
    lpid=$!
    sleep 1
    reply=$(python3 -I -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", int(sys.argv[2])))
s.settimeout(3)
s.sendto(b"k5net-udp-check\n", ("127.0.0.1", int(sys.argv[1])))
print(s.recvfrom(256)[0].decode().strip())
' "$lp" "$((port + 2))" 2>&1)
    wait "$lpid"
    lrc=$?
    if [ "$reply" = "k5net-udp-check: seen from 127.0.0.1:$((port + 2))" ]; then pass "udp-check answers with the sender's address and port"; else failc "udp-check's answer: $reply"; fi
    expect "udp-check exits 0 when something arrived" 0 "$lrc"
    contains "udp-check logs the sender" "$out.udp" "from 127.0.0.1:$((port + 2))"
else
    lp=$((port + 1))
    python3 -I -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", int(sys.argv[1])))
s.settimeout(8)
data, src = s.recvfrom(256)
s.sendto(("k5net-udp-check: seen from %s:%d\n" % src).encode(), src)
' "$lp" >"$out.udpl" 2>&1 &
    lpid=$!
    sleep 1
    sh "$script" udp-check --to 127.0.0.1 --port "$lp" --from-port "$((port + 2))" >"$out.udp" 2>&1
    expect "udp-check (the Mac's side)" 0 "$?"
    wait "$lpid" || failc "the stand-in listener: $(cat "$out.udpl")"
    contains "it reads the address it was seen from" "$out.udp" "sees this Mac at 127.0.0.1:$((port + 2))"
    contains "and that the port was kept" "$out.udp" "the NAT kept the port"
fi

echo
if [ "$fails" = 0 ]; then
    echo "script-test: PASSED"
else
    echo "script-test: FAILED ($fails)"
fi
[ "$fails" -le 100 ] || fails=100
exit "$fails"
