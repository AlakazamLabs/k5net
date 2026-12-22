#!/bin/bash
# Build se-cli four ways, run every case with each, then delete and list.
# Exits non-zero on any unexpected result or on any key left behind.
set -uo pipefail
cd "$(dirname "$0")"

PREFIX=k5net-spike-
WORK=$(mktemp -d)
FAIL=0
VARIANTS=(linker-signed unsigned adhoc adhoc-ent)

echo "== context"
sw_vers
echo "arch: $(uname -m)"
echo "cpu: $(sysctl -n machdep.cpu.brand_string)"
echo "model: $(sysctl -n hw.model)"
echo "uid: $(id -u) (root=$([ "$(id -u)" = 0 ] && echo yes || echo no))"
echo "launchd session: $(launchctl managername 2>&1)"

cleanup() {
    local rc=$?
    echo "== trap cleanup (exit was $rc)"
    for v in "${VARIANTS[@]}"; do
        if [ -x "$WORK/se-cli-$v" ]; then
            echo "-- sweep with $v"
            perl -e 'alarm shift; exec @ARGV' 60 "$WORK/se-cli-$v" sweep || echo "   sweep with $v exit $?"
        fi
    done
    rm -f "$WORK"/state-*.blob
    echo "== final listing of keys with prefix $PREFIX"
    local left=0
    if [ -x "$WORK/se-cli-linker-signed" ]; then
        perl -e 'alarm shift; exec @ARGV' 60 "$WORK/se-cli-linker-signed" list
        left=$?
    fi
    local dump
    dump=$(security dump-keychain 2>&1 | grep -c "$PREFIX")
    echo "security dump-keychain lines with $PREFIX: $dump"
    echo "leftover blob files: $(ls "$WORK"/*.blob 2>/dev/null | wc -l | tr -d ' ')"
    rm -rf "$WORK"
    if [ "$left" != 0 ] || [ "$dump" != 0 ]; then
        echo "FINAL: KEYS LEFT BEHIND"
        rc=1
    fi
    [ "$rc" = 0 ] && [ "$FAIL" = 0 ] && echo "FINAL: PASS" || echo "FINAL: FAIL (rc=$rc fail=$FAIL)"
    [ "$rc" = 0 ] && exit "$FAIL"
    exit "$rc"
}
trap cleanup EXIT

echo "== toolchain"
if ! SWIFTC=$(xcrun --find swiftc 2>&1); then
    echo "FATAL: swiftc not found: $SWIFTC"
    exit 2
fi
echo "swiftc: $SWIFTC"
xcrun swiftc --version 2>&1

echo "== build"
xcrun swiftc -O main.swift -o "$WORK/se-cli-linker-signed" || { echo "FATAL: build failed"; exit 2; }
cp "$WORK/se-cli-linker-signed" "$WORK/se-cli-unsigned"
codesign --remove-signature "$WORK/se-cli-unsigned"
cp "$WORK/se-cli-linker-signed" "$WORK/se-cli-adhoc"
codesign -s - -f "$WORK/se-cli-adhoc"
cp "$WORK/se-cli-linker-signed" "$WORK/se-cli-adhoc-ent"
codesign -s - -f --entitlements ent.plist "$WORK/se-cli-adhoc-ent"
for v in "${VARIANTS[@]}"; do
    echo "-- signature of $v"
    codesign -dv "$WORK/se-cli-$v" 2>&1 | grep -E 'Signature|flags|Identifier|not signed' || true
    codesign -d --entitlements - "$WORK/se-cli-$v" 2>&1 | grep -E 'keychain|key>' || true
done

# What each variant is expected to do at exec time.
expected_exec() {
    case "$1" in
        unsigned) echo killed ;;     # arm64 macOS refuses code with no signature
        adhoc-ent) echo killed ;;    # restricted entitlement without a profile
        *) echo runs ;;
    esac
}

for v in "${VARIANTS[@]}"; do
    bin="$WORK/se-cli-$v"
    st="$WORK/state-$v.json"
    echo
    echo "================ variant $v"
    perl -e 'alarm shift; exec @ARGV' 120 "$bin" create "$st" "$v"
    rc=$?
    if [ "$rc" = 142 ]; then
        echo "STOP: $v create timed out; something may be waiting for a prompt"
        FAIL=1
        exit 1
    fi
    if [ "$rc" -ge 128 ]; then actual=killed; else actual=runs; fi
    exp=$(expected_exec "$v")
    echo "EXEC | $v | expected=$exp | actual=$actual (exit $rc)"
    [ "$exp" != "$actual" ] && { echo "EXEC UNEXPECTED for $v"; FAIL=1; }
    if [ "$actual" = killed ]; then
        rm -f "$bin"   # cannot run, so cannot sweep with it either
        continue
    fi
    [ "$rc" != 0 ] && FAIL=1
    echo "---------------- variant $v: second process"
    perl -e 'alarm shift; exec @ARGV' 120 "$bin" reload "$st" "$v"
    rc=$?
    if [ "$rc" = 142 ]; then
        echo "STOP: $v reload timed out; something may be waiting for a prompt"
        FAIL=1
        exit 1
    fi
    [ "$rc" != 0 ] && FAIL=1
done
exit "$FAIL"
