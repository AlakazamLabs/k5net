#!/usr/bin/env bash
# The bring-up test's upgrade stage (stage U), its checks before anything is switched, run
# unprivileged against a kit's own builds: no root, no namespace, nothing of the host's
# touched. A compute job after package-bringup.sh, from the repository root:
#
#   bash dist/v0.1/test/upgrade-kit-check.sh out/k5net-v0.1-bringup-test-linux-x86_64
#
# It makes a test network as the bring-up does (B2 to C6, by the kit's own release
# program), takes ADMIN's test-network mark away (as MEMBER, which joined by invite, has
# none), lays out a versions' tree under a scratch root, and runs the upgrade command of
# the kit's 1.0.0 build at the 1.1.0 package, and of the 1.1.0 package's program at the
# 1.2.0 package, with `--root` (a test build's option alone) and no --confirm: each must
# check the package, find this a test network by its roster, take the test key, and say
# what --confirm would do; nothing is switched. The release program must refuse `--root`.
# Each check prints PASS or FAIL; the exit is 1 if any failed.
set -u
kit=$(cd "${1:?usage: upgrade-kit-check.sh <kit dir>}" && pwd) || exit 2
K5="$kit/k5net"
U="$kit/upgrade-test"
for f in "$K5" "$U/k5net-1.0.0" "$U/k5net-1.1.0.tar.gz" "$U/k5net-1.2.0.tar.gz"; do
    [ -f "$f" ] || { echo "upgrade-kit-check: no $f" >&2; exit 2; }
done
T=$(mktemp -d)
failed=0
pass() { echo "PASS $*"; }
fail() { echo "FAIL $*"; failed=1; }
must() { # <what> <command…>: run, its output shown; stops the check if it fails
    local what="$1"
    shift
    out=$("$@" 2>&1)
    local st=$?
    printf '%s\n' "$out" | sed 's/^/    /'
    [ "$st" = 0 ] || { fail "$what (exit $st)"; exit 1; }
}

echo "== the kit's builds"
"$K5" version
"$U/k5net-1.0.0" version

echo "== a test network (B2 to C6, as the bring-up makes it)"
for m in hub signer admin; do mkdir -p "$T/$m/etc" "$T/$m/state/desk" "$T/$m/run"; done
chmod -R go-rwx "$T"
conf() { # <machine> <network id>
    local m="$1" id="$2" v4 v6 role extra=""
    case "$m" in
    hub) v4=198.18.0.201 v6=2001:2:0:201::1 role=hub ;;
    signer) v4=198.18.0.23 v6=2001:2:0:23::1 role=signer extra="tunnel off" ;;
    admin) v4=198.18.0.21 v6=2001:2:0:21::1 role=member ;;
    esac
    {
        echo "network-id $id"
        echo "role $role"
        echo "address $v4"
        echo "address $v6"
        echo "mesh 198.18.0.0/24"
        echo "mesh 2001:2::/48"
        echo "listen 0.0.0.0:5000"
        [ -z "$extra" ] || echo "$extra"
        echo "state-dir $T/$m/state"
        echo "socket $T/$m/run/k5net.sock"
        echo "user-socket off"
        echo "log info"
        echo "names off"
    } >"$T/$m/etc/k5net.conf"
    chmod 0600 "$T/$m/etc/k5net.conf"
}
for m in hub signer admin; do conf "$m" 0000000000000000000000000000000000000000000000000000000000000000; done
C() { echo "$T/$1/etc/k5net.conf"; }
D() { echo "$T/$1/state/desk"; }
must "HUB: key" "$K5" key --config "$(C hub)"
must "SIGNER: key --signer" "$K5" key --signer --config "$(C signer)"
must "ADMIN: key" "$K5" key --config "$(C admin)"
must "HUB: record" "$K5" network record "$(D hub)/hub-a.record" --config "$(C hub)"
must "SIGNER: record" "$K5" network record "$(D signer)/signer.record" --config "$(C signer)"
must "ADMIN: record" "$K5" network record "$(D admin)/admin.record" --config "$(C admin)"
cp "$(D hub)/hub-a.record" "$(D signer)/signer.record" "$(D admin)/"
cd "$(D admin)" || exit 1
must "ADMIN: token t1" "$K5" network token t1
tok1=$(printf '%s\n' "$out" | sed -n 's/^token \([0-9a-f]\{68\}\).*/\1/p' | head -n 1)
must "ADMIN: token t2" "$K5" network token t2
tok2=$(printf '%s\n' "$out" | sed -n 's/^token \([0-9a-f]\{68\}\).*/\1/p' | head -n 1)
[ -n "$tok1" ] && [ -n "$tok2" ] || { fail "the two token lines"; exit 1; }
must "ADMIN: standby" "$K5" network standby standby.key standby.public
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
EOF
must "ADMIN: network create" "$K5" network create network.conf --token t1 --token t2 --out lab.entry0.approved
NETWORK=$(printf '%s\n' "$out" | sed -n 's/.*network lab: id \([0-9a-f]\{64\}\).*/\1/p' | head -n 1)
[ -n "$NETWORK" ] || { fail "the network id"; exit 1; }
for m in hub signer admin; do sed -i "s/^network-id .*/network-id $NETWORK/" "$(C "$m")"; done
cp lab.entry0.approved "$(D signer)/"
must "SIGNER: cosign" "$K5" network cosign "$(D signer)/lab.entry0.approved" --out "$(D signer)/lab.entry0" --config "$(C signer)"
cp "$(D signer)/lab.entry0" "$(D admin)/"
must "ADMIN: network start" "$K5" network start "$(D admin)/lab.entry0" --config "$(C admin)"
cd "$T" || exit 1
[ -f "$T/admin/state/state" ] && pass "ADMIN has its roster" || fail "ADMIN has no roster"
rm "$T/admin/state/test-network" && pass "ADMIN's test-network mark taken away (as MEMBER has none)" || fail "ADMIN had no mark"

# A versions' tree under a scratch root, `current` naming <dir>, its program <program>.
tree() { # <root> <version dir name> <program or unpacked package dir>
    local r="$1" name="$2" from="$3" d="$1/usr/local/lib/k5net/$2"
    mkdir -p "$r/usr/local/lib/k5net" "$r/usr/local/bin"
    if [ -d "$from" ]; then cp -R "$from" "$d"; else mkdir -p "$d" && install -m 0755 "$from" "$d/k5net"; fi
    chmod -R go-w "$r"
    ln -s "$d" "$r/usr/local/lib/k5net/current"
    ln -s "$r/usr/local/lib/k5net/current/k5net" "$r/usr/local/bin/k5net"
}
# The upgrade command of the version current names, at <package>, without --confirm.
shown() { # <root> <package> <from> <to>
    local r="$1" pkg="$2" from="$3" to="$4" st
    echo "[ADMIN] (current $from) k5net upgrade $(basename "$pkg") --config … --root …"
    out=$("$r/usr/local/lib/k5net/current/k5net" upgrade "$pkg" --config "$(C admin)" --root "$r" 2>&1)
    st=$?
    printf '%s\n' "$out" | sed 's/^/    /'
    [ "$st" = 0 ] && printf '%s' "$out" | grep -q "version $to (from $from), signed by the TEST key" &&
        printf '%s' "$out" | grep -q -- "--confirm $to" &&
        pass "$from to $to: checked, a test network by its roster, the test key taken, --confirm asked" ||
        fail "$from to $to: the upgrade's check (exit $st)"
    case "$(readlink "$r/usr/local/lib/k5net/current")" in
    */"$from"-*) pass "$from to $to: nothing switched without --confirm" ;;
    *) fail "$from to $to: current is $(readlink "$r/usr/local/lib/k5net/current")" ;;
    esac
    [ -z "$(find "$r/usr/local/lib/k5net" -maxdepth 1 -name '.staging-*')" ] &&
        pass "$from to $to: nothing staged left" || fail "$from to $to: a staging directory left"
}

echo "== U2's check: the kit's 1.0.0 build at the 1.1.0 package"
tree "$T/r1" 1.0.0-adopted-000000000000 "$U/k5net-1.0.0"
shown "$T/r1" "$U/k5net-1.1.0.tar.gz" 1.0.0 1.1.0

echo "== U3's check: the 1.1.0 package's own program at the 1.2.0 package"
mkdir -p "$T/p11" && tar -xzf "$U/k5net-1.1.0.tar.gz" -C "$T/p11" || fail "unpacking 1.1.0"
tree "$T/r2" 1.1.0-000000000000 "$T/p11/k5net-v0.1-linux-x86_64"
shown "$T/r2" "$U/k5net-1.2.0.tar.gz" 1.1.0 1.2.0

echo "== each refusal names its cause"
mkdir -p "$T/p12" && tar -xzf "$U/k5net-1.2.0.tar.gz" -C "$T/p12" || fail "unpacking 1.2.0"
out=$("$K5" release check "$T/p12/k5net-v0.1-linux-x86_64" --test-network 2>&1)
st=$?
printf '%s\n' "$out" | sed 's/^/    /'
[ "$st" != 0 ] && printf '%s' "$out" | grep -q "this build has no release key .* and no test key (a release build)" &&
    pass "the release program: no release key and no test key, said" || fail "the release program's refusal (exit $st)"
out=$("$U/k5net-1.0.0" release check "$T/p12/k5net-v0.1-linux-x86_64" 2>&1)
st=$?
printf '%s\n' "$out" | sed 's/^/    /'
[ "$st" != 0 ] && printf '%s' "$out" | grep -q "not checked as a test network's" &&
    pass "the 1.0.0 test build off a test network: said" || fail "the test build's refusal (exit $st)"
echo "[ADMIN] (a roster that is no test network's: none at all) k5net upgrade k5net-1.1.0.tar.gz --config … --root …"
mv "$T/admin/state/state" "$T/admin/state/state.kept"
out=$("$T/r1/usr/local/lib/k5net/current/k5net" upgrade "$U/k5net-1.1.0.tar.gz" --config "$(C admin)" --root "$T/r1" 2>&1)
st=$?
mv "$T/admin/state/state.kept" "$T/admin/state/state"
printf '%s\n' "$out" | sed 's/^/    /'
[ "$st" != 0 ] && printf '%s' "$out" | grep -q "this machine's roster is not a test network's" &&
    pass "the upgrade with no test network's roster: said" || fail "the upgrade's refusal (exit $st)"

echo "== the release program has no --root"
out=$("$K5" upgrade "$U/k5net-1.1.0.tar.gz" --config "$(C admin)" --root "$T/r1" 2>&1)
st=$?
printf '%s\n' "$out" | sed 's/^/    /'
[ "$st" != 0 ] && printf '%s' "$out" | grep -q -- "--root: a test build's alone" &&
    pass "the release program refuses --root" || fail "the release program and --root (exit $st)"

rm -rf "$T"
[ "$failed" = 0 ] && echo "== upgrade-kit-check: all passed" || echo "== upgrade-kit-check: FAILED"
exit "$failed"
