#!/bin/sh
# Makes one v0.0.1 package from a built `k5net`, in a compute job (never on a dev Mac):
# a folder with the binary, its unit or property list, the install script, the run sheet
# and the footprint list, a BUILD file and SHA256SUMS; and its .tar.gz.
#
#   sh dist/v0.0.1/package.sh <linux|macos|nstest> <path to k5net> <output folder>
#
# linux:  k5net-v0.0.1-linux-x86_64     (the Linux machine of the pair)
# macos:  k5net-v0.0.1-macos-arm64      (the Mac)
# nstest: k5net-v0.0.1-nstest-linux-x86_64: the linux package plus test/ns-test.sh and
#         its stand-ins, for a lent Linux machine (test/ns-test.sh says how to run it)

set -eu
kind=${1:?linux, macos or nstest}
bin=${2:?the built k5net}
out=$(cd "${3:?the output folder}" && pwd)
root=$(git rev-parse --show-toplevel)
d="$root/dist/v0.0.1"
units="$root/crates/k5-net/src/units"
case "$kind" in
linux) name=k5net-v0.0.1-linux-x86_64 ;;
macos) name=k5net-v0.0.1-macos-arm64 ;;
nstest) name=k5net-v0.0.1-nstest-linux-x86_64 ;;
*) echo "package.sh: linux, macos or nstest" >&2; exit 2 ;;
esac
p="$out/$name"
[ ! -e "$p" ] || { echo "package.sh: $p exists" >&2; exit 2; }
mkdir -p "$p"
cp "$bin" "$p/k5net"
chmod 0755 "$p/k5net"
cp "$d/RUN-SHEET.md" "$d/FOOTPRINT.md" "$d/peers.template" "$p/"
if [ "$kind" = macos ]; then
    cp "$units/dev.k5net.daemon.plist" "$d/k5net-macos.sh" "$p/"
else
    cp "$units/k5net.service" "$d/k5net-linux.sh" "$p/"
fi
if [ "$kind" = nstest ]; then
    mkdir -p "$p/test/stub"
    cp "$d/test/ns-test.sh" "$p/test/"
    cp "$d/test/stub/systemctl" "$d/test/stub/journalctl" "$p/test/stub/"
    chmod 0755 "$p/test/stub/systemctl" "$p/test/stub/journalctl"
fi
chmod 0644 "$p"/*.md "$p/peers.template" "$p"/*.sh
{
    echo "k5net v0.0.1 test pair: commit $(git rev-parse HEAD)"
    echo "a test build: cargo build --locked -p k5-net --bin k5net --features dev-static-peers --profile bench-loop"
    echo "(bench-loop: release optimizations, fat LTO, one codegen unit; debug assertions on in k5-net only, which dev-static-peers requires: a release build refuses that feature)"
    echo "built on: $(uname -sm); $(rustc --version)"
    echo "k5net version prints: $("$p/k5net" version)"
} >"$p/BUILD"
cd "$p"
if command -v sha256sum >/dev/null; then sum="sha256sum"; else sum="shasum -a 256"; fi
find . -type f ! -name SHA256SUMS | sed 's|^\./||' | LC_ALL=C sort | while read -r f; do $sum "$f"; done >SHA256SUMS
$sum -c SHA256SUMS >/dev/null
cd "$out"
if [ "$(uname -s)" = Darwin ]; then
    COPYFILE_DISABLE=1 tar --no-mac-metadata -czf "$name.tar.gz" "$name"
else
    tar --owner=0 --group=0 -czf "$name.tar.gz" "$name"
fi
echo "== $name"
cat "$p/BUILD"
echo "-- SHA256SUMS"
cat "$p/SHA256SUMS"
echo "-- the tarball"
$sum "$name.tar.gz"
