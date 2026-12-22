#!/bin/sh
# The sealed signer key with the release k5net, under a stand-in root and a stand-in
# systemd-creds (standin-creds.sh), with no root and no TPM (the
# run sheet's T1, T2, T3 and T6):
#
#   sh dist/v0.1/test/sealed-key-test.sh <path to k5net>
#
# - `k5net key` makes the device key; `k5net key --signer --sealed` makes the signer key
#   and seals it, printing its public half; the credential is there, mode 0600 (under
#   this test's umask 022), and no keys/signer-key.
# - The key never in the clear: what the credential opens to (read into this script's
#   memory alone) is found in no file under the test's folder, the stand-in root, its
#   TMPDIR, the daemon's log and every run's recorded arguments and environment
#   included; and those arguments and environments hold no form of it (raw or hex).
# - It is the key reported: `network record`, opening the credential, writes that public
#   half as the signer's.
# - A second `--signer --sealed` makes nothing; the credential is unchanged.
# - The daemon as systemd starts it (the credential opened into a stand-in credentials
#   folder): it says `signer-key sealed=`. With a credential that won't open (stand-in
#   decrypt failing), there is no key in that folder, and `k5net run` exits 1 saying so;
#   `network record` refuses, saying it won't open.
# - Sealing that fails (stand-in encrypt failing), or a credential that opens to another
#   key: `k5net key --signer --sealed` exits 1, saying why, and leaves no credential and
#   no key file.
# - Not sealed (no TPM), the key a file in a state folder of mode 0755: `k5net run`
#   refuses to start the signer, naming the folder (the key file's rules; the folders
#   above are judged in sealed.rs's tests, since this test's are under /tmp).
# Results: one PASS or FAIL line per check, then `sealed-key-test: PASSED` or `FAILED`;
# exit 0 only if every check passed.
set -u
umask 022
K5=${1:?the k5net binary}
here=$(cd "$(dirname "$0")" && pwd)
# Short, for the control socket's path.
W=$(mktemp -d /tmp/k5sk.XXXXXX) || exit 1
PIDS=""
trap 'for p in $PIDS; do kill "$p" 2>/dev/null; done; rm -rf "$W"' EXIT
fails=0
pass() { echo "PASS $*"; }
failc() { echo "FAIL $*"; fails=$((fails + 1)); }
R="$W/root"
S="$W/bin"
LOG="$W/log"
CTL="$W/ctl"
sh "$here/standin-creds.sh" "$S" "$LOG" "$CTL" || exit 1
mkdir -p "$R/etc/k5net-signer" "$R/var/lib/k5net-signer/desk" "$R/tmp" "$W/run" "$W/daemon-log"
CRED="$R/etc/k5net-signer-credstore/signer-key.cred"
port() { python3 -c 'import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])'; }
conf() { # <file> <credential>
    {
        echo "network-id $(printf '0%.0s' $(seq 64))"
        echo "role signer"
        echo "tunnel off"
        echo "address 198.18.0.4"
        echo "mesh 198.18.0.0/24"
        echo "listen 127.0.0.1:$(port)"
        echo "state-dir $R/var/lib/k5net-signer"
        echo "socket $W/run/k5net.sock"
        echo "user-socket off"
        echo "log-file $W/daemon-log/k5net.log"
        echo "signer-key sealed"
        echo "signer-credential $2"
    } >"$1"
    chmod 0600 "$1"
}
C="$R/etc/k5net-signer/signer.conf"
conf "$C" "$CRED"
k() { TMPDIR="$R/tmp" PATH="$S:$PATH" "$K5" "$@"; }

echo "== T2: the device key, then the signer key sealed"
if k key --config "$C" >"$W/out-device" 2>&1; then pass "k5net key (the device key)"; else failc "k5net key: $(cat "$W/out-device")"; fi
k key --signer --sealed --config "$C" >"$W/out-sealed" 2>"$W/err-sealed"
st=$?
pub=$(sed -n 's/^signer public=//p' "$W/out-sealed")
if [ "$st" = 0 ] && [ ${#pub} = 3968 ]; then pass "--signer --sealed: exit 0, a public half of 1,984 bytes"; else failc "--signer --sealed: exit $st: $(cat "$W/out-sealed" "$W/err-sealed")"; fi
grep -qxF "sealed into $CRED" "$W/out-sealed" && pass "it says where" || failc "no 'sealed into' line"
[ -f "$CRED" ] && pass "the credential is there" || failc "no credential at $CRED"
cm=$(ls -ln "$CRED" 2>/dev/null | { read -r m _ && echo "$m"; })
case "$cm" in -rw------- | -rw-------.) pass "the credential is mode 0600 ($cm)" ;; *) failc "the credential is mode $cm, not 0600" ;; esac
[ -z "$(find "$(dirname "$CRED")" -name '.*sealing*')" ] && pass "no staged file left beside it" || failc "a staged file left: $(ls -a "$(dirname "$CRED")")"
[ ! -e "$R/var/lib/k5net-signer/keys/signer-key" ] && pass "no keys/signer-key" || failc "keys/signer-key is there"
n=$(grep -c . "$LOG/argv")
if [ "$n" = 2 ] && head -1 "$LOG/argv" | grep -qxF "ARGV [encrypt] [--with-key=host+tpm2] [--tpm2-pcrs=] [--name=signer-key] [-] [-]" \
    && sed -n 2p "$LOG/argv" | grep -qxF "ARGV [decrypt] [--name=signer-key] [$CRED] [-]"; then
    pass "systemd-creds ran twice: encrypt from standard input, then decrypt to check"
else
    failc "systemd-creds ran: $(cat "$LOG/argv")"
fi

# What the credential opens to, into this script's memory alone (as hex).
kb=$(PATH="$S:$PATH" systemd-creds decrypt --name=signer-key "$CRED" - | od -An -tx1 -v | tr -d ' \n')
seed=${kb#01}
if [ ${#kb} = 66 ] && [ "${kb%"$seed"}" = 01 ]; then pass "the credential opens to a key file's 33 bytes"; else failc "the credential opens to ${#kb} hex digits"; fi
SEED=$(echo "$seed" | tr 'a-f' 'A-F')

# No file under $1 holds the key's seed: as bytes, or as hex in either case.
scan() {
    left=""
    for f in $(find "$1" -type f); do
        if od -An -tx1 -v "$f" | tr -d ' \n' | grep -qF "$seed"; then left="$left $f(bytes)"; fi
        if grep -qF -e "$seed" -e "$SEED" "$f"; then left="$left $f(hex)"; fi
    done
    if [ -z "$left" ]; then pass "$2: no file holds the key ($(find "$1" -type f | wc -l | tr -d ' ') files)"; else failc "$2: the key is in:$left"; fi
}
scan "$W" "after T2"
argv_env() {
    if grep -qF -e "$seed" -e "$SEED" "$LOG/argv" "$LOG/env" || od -An -tx1 -v "$LOG/argv" "$LOG/env" | tr -d ' \n' | grep -qF "$seed"; then
        failc "$1: the key is in systemd-creds's arguments or environment"
    else
        pass "$1: systemd-creds's arguments and environment ($(grep -c ^ARGV "$LOG/argv") runs) hold no form of the key"
    fi
}
argv_env "after T2"

echo "== T3: the record opens the credential"
k network record "$R/var/lib/k5net-signer/desk/signer.record" --config "$C" >"$W/out-record" 2>&1
st=$?
if [ "$st" = 0 ] && grep -qxF "signer $pub" "$R/var/lib/k5net-signer/desk/signer.record"; then
    pass "network record: the signer's public half is the one --sealed printed"
else
    failc "network record: exit $st: $(cat "$W/out-record"); signer line: $(grep '^signer ' "$R/var/lib/k5net-signer/desk/signer.record" 2>/dev/null | cut -c1-40)"
fi

echo "== a second --signer --sealed"
before=$(od -An -tx1 -v "$CRED" | tr -d ' \n')
k key --signer --sealed --config "$C" >"$W/out-again" 2>&1
st=$?
if [ "$st" = 1 ] && grep -qF "there already" "$W/out-again" && [ "$(od -An -tx1 -v "$CRED" | tr -d ' \n')" = "$before" ]; then
    pass "refused (exit 1), the credential unchanged"
else
    failc "a second --sealed: exit $st: $(cat "$W/out-again")"
fi

# The daemon as systemd starts it: the credential opened into a credentials folder (on
# memory, under systemd), then `k5net run` with CREDENTIALS_DIRECTORY. Waits for its
# socket, or for it to end; the pid in $pid.
start() { # <credentials folder> <stderr file>
    CREDENTIALS_DIRECTORY="$1" "$K5" run --config "$C" </dev/null >/dev/null 2>"$2" &
    pid=$!
    PIDS="$PIDS $pid"
    n=0
    while [ ! -S "$W/run/k5net.sock" ] && kill -0 "$pid" 2>/dev/null && [ "$n" -lt 300 ]; do
        sleep 0.1
        n=$((n + 1))
    done
}
stop() {
    kill "$pid" 2>/dev/null
    wait "$pid" 2>/dev/null
    rm -f "$W/run/k5net.sock"
}

echo "== T6: the signer started with the key from its credentials folder"
# As systemd 255 hands it to the service's User=: the key 0440 (the service's user let in
# by an ACL, whose mask is the group bits shown) in a folder of mode 0550.
CREDS="$W/credentials/k5net-signer.service"
mkdir -p "$CREDS"
PATH="$S:$PATH" systemd-creds decrypt --name=signer-key "$CRED" - >"$CREDS/signer-key" && chmod 0440 "$CREDS/signer-key" && chmod 0550 "$CREDS"
start "$CREDS" "$W/err-run"
if [ -S "$W/run/k5net.sock" ] && grep -q "event=signer-key sealed=$CREDS" "$W/daemon-log/k5net.log"; then
    pass "k5net run: its socket, and 'signer-key sealed=' its credentials folder"
else
    failc "k5net run: $(cat "$W/err-run"; tail -5 "$W/daemon-log/k5net.log" 2>/dev/null)"
fi
stop
chmod 0700 "$CREDS"
rm -rf "$W/credentials"
scan "$W" "after the daemon (its credentials folder gone, as systemd's goes)"

echo "== a credential that won't open"
touch "$CTL/fail-decrypt"
CREDS="$W/credentials2/k5net-signer.service"
mkdir -p "$CREDS"
if PATH="$S:$PATH" systemd-creds decrypt --name=signer-key "$CRED" - >"$CREDS/signer-key" 2>"$W/err-open"; then
    failc "the stand-in opened it"
else
    rm -f "$CREDS/signer-key"
    pass "systemd's decrypt fails, so the credentials folder has no key (systemd would not start the unit)"
fi
start "$CREDS" "$W/err-run2"
sleep 1
if kill -0 "$pid" 2>/dev/null; then
    failc "k5net run is running with no key"
    stop
else
    wait "$pid"
    st=$?
    if [ "$st" = 1 ] && grep -q "event=signer-key why=.*could not be read" "$W/daemon-log/k5net.log"; then
        pass "k5net run: exit 1, and says the sealed key could not be read"
    else
        failc "k5net run: exit $st: $(cat "$W/err-run2"; tail -3 "$W/daemon-log/k5net.log")"
    fi
fi
k network record "$W/no.record" --config "$C" >"$W/out-record2" 2>&1
st=$?
if [ "$st" != 0 ] && grep -qF "won't open on this host" "$W/out-record2" && [ ! -e "$W/no.record" ]; then
    pass "network record: refused (exit $st), saying it won't open"
else
    failc "network record with a credential that won't open: exit $st: $(cat "$W/out-record2")"
fi
rm -f "$CTL/fail-decrypt"

echo "== sealing that fails, and a credential that opens to another key"
C2="$W/signer2.conf"
CRED2="$R/etc/k5net-signer-credstore/second.cred"
conf "$C2" "$CRED2"
for why in fail-encrypt wrong; do
    touch "$CTL/$why"
    k key --signer --sealed --config "$C2" >"$W/out-$why" 2>&1
    st=$?
    case $why in fail-encrypt) says="systemd-creds encrypt failed" ;; wrong) says="opens to another key" ;; esac
    if [ "$st" = 1 ] && grep -qF "$says" "$W/out-$why" && [ ! -e "$CRED2" ] && [ ! -e "$R/var/lib/k5net-signer/keys/signer-key" ]; then
        pass "$why: exit 1, '$says', no credential and no key file left"
    else
        failc "$why: exit $st: $(cat "$W/out-$why"); credential there: $([ -e "$CRED2" ] && echo yes || echo no)"
    fi
    rm -f "$CTL/$why"
done
echo "== not sealed: the key a file, its state folder 0755"
P="$W/plain"
mkdir -p "$P/state" "$P/run"
chmod 0755 "$P/state"
{
    echo "network-id $(printf '0%.0s' $(seq 64))"
    echo "role signer"
    echo "tunnel off"
    echo "address 198.18.0.4"
    echo "mesh 198.18.0.0/24"
    echo "listen 127.0.0.1:$(port)"
    echo "state-dir $P/state"
    echo "socket $P/run/k5net.sock"
    echo "user-socket off"
    echo "log-file $P/k5net.log"
} >"$P/signer.conf"
chmod 0600 "$P/signer.conf"
if "$K5" key --signer --config "$P/signer.conf" >"$W/out-plain" 2>&1; then
    "$K5" run --config "$P/signer.conf" </dev/null >/dev/null 2>"$W/err-plain" &
    pid=$!
    PIDS="$PIDS $pid"
    n=0
    while kill -0 "$pid" 2>/dev/null && [ "$n" -lt 100 ]; do sleep 0.1; n=$((n + 1)); done
    if kill -0 "$pid" 2>/dev/null; then
        failc "k5net run started the signer with its state folder 0755"
        kill "$pid"
    else
        wait "$pid"
        st=$?
        if [ "$st" = 1 ] && grep -q "event=signer-key why=.*$P/state is uid .*mode 755" "$P/k5net.log"; then
            pass "k5net run: exit 1, naming the state folder and its mode"
        else
            failc "k5net run: exit $st: $(cat "$W/err-plain"; tail -3 "$P/k5net.log")"
        fi
    fi
else
    failc "k5net key --signer: $(cat "$W/out-plain")"
fi
rm -rf "$P"

scan "$W" "at the end"
argv_env "at the end"

if [ "$fails" = 0 ]; then echo "sealed-key-test: PASSED"; exit 0; fi
echo "sealed-key-test: FAILED ($fails)"
exit 1
