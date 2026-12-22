#!/bin/bash
# The macOS split's test on a real Mac: the parts that need root,
# which compute nodes don't give. Run from the unpacked package, with one command:
#
#   sudo bash ./helper-test-macos.sh > helper-results.txt 2>&1; echo "exit=$?" >> helper-results.txt
#
# What it does, all under one scratch directory it makes and takes away:
# - Refuses to run unless this is macOS, as root, with no _k5net user or group, no k5net
#   process, no LaunchDaemon of k5net's (nor its property list staged by B1), no /var/log/k5net, /var/run/k5net or
#   /etc/newsyslog.d/k5net.conf, and nothing on the test's mesh (198.18.0.0/24 and
#   2001:2::/48, benchmark ranges no network uses).
# - Makes _k5net (the package's k5net-macos-user.sh), keys and a configuration in the
#   scratch directory, /var/log/k5net as the run sheet's B1 makes it, installs the
#   shipped newsyslog entry (k5net.newsyslog.conf) as /etc/newsyslog.d/k5net.conf, and
#   starts `k5net run --user _k5net` with B1's `log-file /var/log/k5net/k5net.log` and
#   the default socket, /var/run/k5net/k5net.sock (so its pid file is the one the entry
#   names).
# - Checks: the loop's real, effective and saved user ids are _k5net's; it has exactly
#   one child, the helper, as root; the log says what each holds; the utun has the
#   test's addresses and the mesh's routes go through it; `down` takes the utun and the
#   routes away, `up` brings them back, twice; the state directory is _k5net's.
# - The rotation (docs/logging.md): the log file is _k5net's, 0640; the system's
#   newsyslog reads the entry (a dry run, `newsyslog -nv`); then newsyslog, run on the
#   entry alone and forced (`-F -f /etc/newsyslog.d/k5net.conf`, so no other log of the
#   machine is touched), moves it to k5net.log.0.bz2 and signals the daemon, which
#   opens a new k5net.log (_k5net's, 0640, its first line `log-reopened`) and goes on:
#   `down` and `up` after it, with their lines in the new file.
# - The machines' names: /etc/hosts copied aside, a test block put in it
#   through the root helper's own Hosts request handling (`k5net hosts-apply --block`),
#   `dscacheutil` resolves the test name, a block outside the mesh is refused, the block
#   is taken out (`k5net hosts-remove`), and /etc/hosts is compared with the copy byte
#   for byte (put back from the copy if it differs, and that is a failure).
# - A SIGTERM ends both processes, and the utun and routes are gone.
# - Then, always (a trap): stops what it started, removes the scratch directory and the
#   user it made, and checks that nothing it made is left. A leftover is a failure.
# Results: one PASS or FAIL line per check, the failure capture (the daemon's log, ps,
# ifconfig, netstat) after any FAIL, and last `helper-test (macOS): PASSED` or `FAILED`.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
K5="$HERE/k5net"
USERSH="$HERE/k5net-macos-user.sh"
ROTATE="$HERE/k5net.newsyslog.conf"
LOGDIR=/var/log/k5net
LOG=$LOGDIR/k5net.log
RUNDIR=/var/run/k5net
NSL=/etc/newsyslog.d/k5net.conf
made_logdir=0
made_nsl=0
V4=198.18.0.3
V6=2001:2:0:3::1
fails=0
made_user=0
D=""
PID=""
pass() { echo "PASS $*"; }
failc() { echo "FAIL $*"; fails=$((fails + 1)); }
die() { echo "REFUSED: $*"; echo "helper-test (macOS): FAILED"; exit 2; }

# ---- The guard: never on a machine where any of this is someone's.
[ "$(uname -s)" = Darwin ] || die "macOS only"
[ "$(id -u)" = 0 ] || die "run as root: sudo bash ./helper-test-macos.sh"
[ -x "$K5" ] && [ -f "$USERSH" ] && [ -f "$ROTATE" ] || die "run from the unpacked package (k5net, k5net-macos-user.sh and k5net.newsyslog.conf beside this file)"
if bash "$USERSH" check >/dev/null 2>&1 || dscl . -read /Groups/_k5net >/dev/null 2>&1; then
  die "_k5net is there already: this machine has k5net installed, or a test's leftover"
fi
pgrep -x k5net >/dev/null && die "a k5net process runs here"
[ -e /Library/LaunchDaemons/dev.k5net.daemon.plist ] && die "k5net's LaunchDaemon is installed here"
for f in /usr/local/lib/k5net/*/dev.k5net.daemon.plist; do
  [ -e "$f" ] && die "k5net's property list is staged here ($f, the run sheet's B1)"
done
for f in "$LOGDIR" "$RUNDIR" "$NSL"; do [ -e "$f" ] && die "$f is here already"; done
ifconfig | grep -q "inet $V4 " && die "$V4 is on an interface here already"
netstat -rn -f inet | grep -q '^198\.18\.0' && die "a route to 198.18.0.0/24 is here already"
grep -qF "# BEGIN k5net" /etc/hosts && die "/etc/hosts holds a k5net names block already"

capture() {
  echo "---- failure capture"
  [ -n "$D" ] && [ -f "$D/log" ] && { echo "-- what the daemon wrote before its log file (last 20 lines)"; tail -20 "$D/log"; }
  [ -f "$LOG.0.bz2" ] && { echo "-- the rotated log (last 40 lines)"; bzcat "$LOG.0.bz2" | tail -40; }
  [ -f "$LOG" ] && { echo "-- the daemon's log (last 80 lines)"; tail -80 "$LOG"; }
  echo "-- $LOGDIR"; ls -l "$LOGDIR" 2>&1 || true
  echo "-- ps"; ps -axo pid,ppid,uid,ruid,svuid,comm | grep -E 'k5net|PID' || true
  echo "-- ifconfig (utun)"; ifconfig | grep -A4 '^utun' || true
  echo "-- netstat"; netstat -rn | grep -E '198\.18|2001:2:' || true
}

cleanup() {
  local left=0
  if [ -n "$PID" ] && kill -0 "$PID" 2>/dev/null; then
    kill -TERM "$PID" 2>/dev/null
    for _ in $(seq 1 50); do kill -0 "$PID" 2>/dev/null || break; sleep 0.2; done
    kill -KILL "$PID" 2>/dev/null || true
  fi
  # The helper ends when the loop's end of its socket closes.
  for _ in $(seq 1 50); do pgrep -x k5net >/dev/null || break; sleep 0.2; done
  if pgrep -x k5net >/dev/null; then echo "LEFT: k5net processes $(pgrep -x k5net | tr '\n' ' ')"; pkill -KILL -x k5net || true; left=1; fi
  # The capture before the logs go with the rest.
  [ "$fails" -gt 0 ] && capture && captured=1
  # The names step's copy of /etc/hosts: the file must be as it was; if not, it is put
  # back from the copy, and that is a failure.
  if [ -n "$D" ] && [ -f "$D/hosts.before" ] && ! cmp -s /etc/hosts "$D/hosts.before"; then
    echo "LEFT: /etc/hosts differs from its copy before the test: put back from the copy"
    cp -p "$D/hosts.before" /etc/hosts
    dscacheutil -flushcache; killall -HUP mDNSResponder 2>/dev/null || true
    left=1
  fi
  [ -n "$D" ] && rm -rf "$D"
  [ -n "$D" ] && [ -e "$D" ] && { echo "LEFT: $D"; left=1; }
  [ "$made_nsl" = 1 ] && rm -f "$NSL"
  [ "$made_logdir" = 1 ] && rm -rf "$LOGDIR"
  # The daemon made /var/run/k5net (the guard saw none before).
  [ -n "$D" ] && rm -rf "$RUNDIR"
  for f in "$NSL" "$LOGDIR" "$RUNDIR"; do [ -e "$f" ] && { echo "LEFT: $f"; left=1; }; done
  [ "$made_user" = 1 ] && bash "$USERSH" remove
  if bash "$USERSH" check >/dev/null 2>&1 || dscl . -read /Groups/_k5net >/dev/null 2>&1; then
    echo "LEFT: the user or group _k5net"; left=1
  fi
  ifconfig | grep -q "inet $V4 " && { echo "LEFT: an interface with $V4"; left=1; }
  netstat -rn -f inet | grep -q '^198\.18\.0' && { echo "LEFT: a route to 198.18.0.0/24"; left=1; }
  if [ "$left" = 0 ]; then
    echo "PASS cleanup: nothing the test made is left (processes, directories, user, utun, routes, the newsyslog entry, the logs)"
  else
    echo "FAIL cleanup: something the test made is left (the LEFT lines)"
    fails=$((fails + 1))
  fi
  [ "$fails" -gt 0 ] && [ "${captured:-0}" = 0 ] && capture
  if [ "$fails" = 0 ]; then echo "helper-test (macOS): PASSED"; else echo "helper-test (macOS): FAILED"; fi
  [ "$fails" = 0 ]
}
trap 'cleanup; exit $?' EXIT
trap 'exit 1' INT TERM

D=$(mktemp -d /private/tmp/k5net-helper-test.XXXXXX)
chmod 0755 "$D"
bash "$USERSH" add || { failc "making _k5net"; exit 1; }
made_user=1
KU=$(id -u _k5net)
pass "_k5net made, uid $KU"
install -d -m 0755 -o root -g wheel "$LOGDIR" && made_logdir=1 || { failc "making $LOGDIR"; exit 1; }
install -m 0644 -o root -g wheel "$ROTATE" "$NSL" && made_nsl=1 || { failc "installing $NSL"; exit 1; }
cmp -s "$ROTATE" "$NSL" && pass "the shipped newsyslog entry is installed as $NSL" || failc "$NSL differs from the shipped entry"

cat >"$D/k5net.conf" <<EOF
network-id 0000000000000000000000000000000000000000000000000000000000000000
role member
address $V4
address $V6
mesh 198.18.0.0/24
mesh 2001:2::/48
listen 127.0.0.1:47321
mtu 1400
state-dir $D/state
socket $RUNDIR/k5net.sock
user-socket off
log info
log-file $LOG
EOF
chmod 0600 "$D/k5net.conf"
"$K5" key --config "$D/k5net.conf" >"$D/key.out" 2>&1 || { cat "$D/key.out"; failc "k5net key"; exit 1; }
mkdir -m 0700 "$D/state/desk"
ctl() { "$K5" --socket "$RUNDIR/k5net.sock" "$@"; }

"$K5" run --config "$D/k5net.conf" --user _k5net >"$D/log" 2>&1 &
PID=$!
up=0
for _ in $(seq 1 100); do
  if ctl status >/dev/null 2>&1; then up=1; break; fi
  kill -0 "$PID" 2>/dev/null || break
  sleep 0.2
done
[ "$up" = 1 ] || { failc "the daemon answers on its socket"; exit 1; }
pass "the daemon answers on its socket"

# ---- Who holds what.
ids=$(ps -o uid=,ruid=,svuid= -p "$PID" | tr -s ' ' | sed 's/^ //')
[ "$ids" = "$KU $KU $KU" ] && pass "the loop runs as _k5net: uid, ruid and svuid $ids" || failc "the loop's ids are '$ids', not $KU for all three"
kids=$(pgrep -P "$PID" | tr '\n' ' ' | sed 's/ $//')
n=$(echo "$kids" | wc -w | tr -d ' ')
[ "$n" = 1 ] && pass "the loop has one child, the helper ($kids)" || failc "the loop has $n children: '$kids'"
if [ "$n" = 1 ]; then
  hu=$(ps -o uid= -p "$kids" | tr -d ' ')
  [ "$hu" = 0 ] && pass "the helper runs as root" || failc "the helper's uid is '$hu'"
fi
grep -q "event=privileges .*uid $KU (_k5net), and no way back to root; the root helper is process" "$LOG" \
  && pass "the log says what the loop holds" || failc "no privileges line naming _k5net and the helper in the log"
st=$(stat -f '%u' "$D/state" "$D/state/keys" "$RUNDIR" | sort -u | tr '\n' ' ')
[ "$st" = "$KU " ] && pass "the state directory, its keys and the socket's directory are _k5net's" || failc "their owners are '$st'"
[ "$(stat -f '%u' "$D/state/desk")" = 0 ] && pass "desk stays root's" || failc "desk was given away"

# ---- The tunnel: up at the start, then down, up, down, up.
utun_with() { ifconfig | awk -v a="inet $V4 " '/^[a-z]/{i=$1} index($0,a){print i}' | tr -d ':'; }
routed() { netstat -rn -f inet | awk '$1 ~ /^198\.18\.0/ {print $NF}' | head -1; }
check_up() {
  local u="" r=""
  for _ in $(seq 1 50); do u=$(utun_with); r=$(routed); [ -n "$u" ] && [ -n "$r" ] && break; sleep 0.2; done
  case "$u" in utun*) ;; *) failc "$1: no utun has $V4"; return ;; esac
  [ "$r" = "$u" ] && pass "$1: $u has $V4, and 198.18.0.0/24 goes through it" || failc "$1: the route goes through '$r', not $u"
  ifconfig "$u" | grep -q "inet6 $V6 " && pass "$1: $u has $V6" || failc "$1: $u lacks $V6"
}
check_down() {
  local u="x" r="x"
  for _ in $(seq 1 50); do u=$(utun_with); r=$(routed); [ -z "$u" ] && [ -z "$r" ] && break; sleep 0.2; done
  [ -z "$u" ] && [ -z "$r" ] && pass "$1: the utun and the route are gone" || failc "$1: left: utun '$u', route '$r'"
}
check_up "at the start"
for k in 1 2; do
  ctl down >/dev/null 2>&1 && pass "down $k" || failc "k5net down $k"
  check_down "after down $k"
  ctl up >/dev/null 2>&1 && pass "up $k" || failc "k5net up $k"
  check_up "after up $k"
done
# ---- The rotation, by the system's newsyslog with the shipped entry.
[ "$(stat -f '%u %Lp' "$LOG")" = "$KU 640" ] && pass "the log file is _k5net's, 0640" || failc "the log file is '$(stat -f '%u %Lp' "$LOG")'"
[ "$(cat "$RUNDIR/k5net.pid" 2>/dev/null)" = "$PID" ] && pass "the pid file names the loop" || failc "the pid file says '$(cat "$RUNDIR/k5net.pid" 2>/dev/null)', the loop is $PID"
newsyslog -nv 2>&1 | grep -q "$LOG" && pass "the system's newsyslog reads the entry (dry run)" || failc "newsyslog -nv does not name $LOG"
newsyslog -F -f "$NSL" >"$D/newsyslog.out" 2>&1 && pass "newsyslog -F on the entry" || { cat "$D/newsyslog.out"; failc "newsyslog -F -f $NSL"; }
re=0
for _ in $(seq 1 100); do [ -f "$LOG.0.bz2" ] && grep -q "event=log-reopened" "$LOG" 2>/dev/null && { re=1; break; }; sleep 0.2; done
[ "$re" = 1 ] && pass "rotated to k5net.log.0.bz2, and the daemon opened the new k5net.log" || failc "no k5net.log.0.bz2, or no log-reopened in the new file"
head -1 "$LOG" | grep -q "event=log-reopened" && pass "the new file's first line is the daemon's log-reopened" || failc "the new file starts '$(head -1 "$LOG")'"
[ "$(stat -f '%u %Lp' "$LOG")" = "$KU 640" ] && pass "the new log file is _k5net's, 0640" || failc "the new log file is '$(stat -f '%u %Lp' "$LOG")'"
bzcat "$LOG.0.bz2" | grep -q "event=control-socket" && pass "the rotated file holds the lines before" || failc "the rotated file lacks the start's lines"
kill -0 "$PID" 2>/dev/null && pass "the daemon goes on after SIGHUP" || failc "the daemon ended at the rotation"
ctl down >/dev/null 2>&1 && pass "down after the rotation" || failc "k5net down after the rotation"
check_down "after the rotation's down"
ctl up >/dev/null 2>&1 && pass "up after the rotation" || failc "k5net up after the rotation"
check_up "after the rotation's up"
grep -q "event=tunnel-up" "$LOG" && pass "its lines go to the new file" || failc "no tunnel-up in the new file"
{ bzcat "$LOG.0.bz2"; cat "$LOG"; } | grep -q "event=helper-refused" && failc "the helper refused something the daemon asked" || pass "the helper refused nothing the daemon asked"

# ---- The machines' names, through the root helper's own Hosts request
# handling (its judge, /etc/hosts, the name cache), as a recorded check: /etc/hosts is
# copied aside first, the block written, the name resolved by the system, the block
# taken out, and /etc/hosts compared with the copy byte for byte (put back from the copy
# if it differs, by the cleanup too).
cp -p /etc/hosts "$D/hosts.before"
printf '%s\n' "$V4 k5nettest.k5net" "$V6 k5nettest.k5net" >"$D/hosts.block"
chmod 0600 "$D/hosts.block"
"$K5" hosts-apply --config "$D/k5net.conf" --block "$D/hosts.block" >"$D/names.out" 2>&1 \
  && pass "names: the helper's Hosts request put the block in /etc/hosts" || { cat "$D/names.out"; failc "names: hosts-apply --block"; }
grep -qxF "$V4 k5nettest.k5net" /etc/hosts && grep -qxF "$V6 k5nettest.k5net" /etc/hosts \
  && pass "names: /etc/hosts holds the block, both addresses" || failc "names: a block line is missing from /etc/hosts"
dscacheutil -q host -a name k5nettest.k5net 2>&1 | grep -q "ip_address: $V4" \
  && pass "names: the system resolves k5nettest.k5net to $V4 (dscacheutil)" \
  || { dscacheutil -q host -a name k5nettest.k5net; failc "names: dscacheutil does not answer $V4 for k5nettest.k5net"; }
printf '%s\n' "127.0.0.1 k5nettest.k5net" >"$D/bad.block"
"$K5" hosts-apply --config "$D/k5net.conf" --block "$D/bad.block" >"$D/names.out" 2>&1 \
  && failc "names: a block outside the mesh was taken" || pass "names: a block outside the mesh is refused"
"$K5" hosts-remove >"$D/names.out" 2>&1 && pass "names: hosts-remove" || { cat "$D/names.out"; failc "names: hosts-remove"; }
if cmp -s /etc/hosts "$D/hosts.before"; then
  pass "names: /etc/hosts is byte for byte as before"
else
  diff "$D/hosts.before" /etc/hosts
  failc "names: /etc/hosts differs from its copy (put back from it)"
  cp -p "$D/hosts.before" /etc/hosts
fi
dscacheutil -q host -a name k5nettest.k5net 2>&1 | grep -q "ip_address" \
  && failc "names: k5nettest.k5net still resolves after the block went" || pass "names: k5nettest.k5net no longer resolves"

# ---- SIGTERM ends both.
kill -TERM "$PID"
gone=0
for _ in $(seq 1 75); do pgrep -x k5net >/dev/null || { gone=1; break; }; sleep 0.2; done
[ "$gone" = 1 ] && pass "a SIGTERM ends the loop and the helper" || failc "k5net processes left after SIGTERM: $(pgrep -x k5net | tr '\n' ' ')"
check_down "after SIGTERM"
PID=""
exit 0
