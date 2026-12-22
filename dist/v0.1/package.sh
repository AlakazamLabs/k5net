#!/bin/sh
# Makes one v0.1 package from a built release `k5net`, in a compute job (never on a dev
# Mac): a folder with the binary, its unit or property list, `k5net-remove` (step F1),
# the run sheet and the footprint list, a BUILD file and SHA256SUMS; and its .tar.gz. RUN-SHEET.md step A1
# checks it, with the pair's example network.conf (pair-network.conf) and the fleet's starting
# policy (fleet-policy.conf). Linux's also has
# the signer's: its sealed-key drop-in (T1) and the host check (T0).
#
#   cargo build --release --locked -p k5-net --bin k5net
#   sh dist/v0.1/package.sh <linux|macos> <path to k5net> <output folder>
#
# linux: k5net-v0.1-linux-x86_64   (the hubs, the signer host; ADMIN or MEMBER on Linux)
# macos: k5net-v0.1-macos-arm64    (ADMIN or MEMBER on a Mac)

set -eu
kind=${1:?linux or macos}
bin=${2:?the built k5net}
out=$(cd "${3:?the output folder}" && pwd)
root=$(git rev-parse --show-toplevel)
d="$root/dist/v0.1"
units="$root/crates/k5-net/src/units"
case "$kind" in
linux) name=k5net-v0.1-linux-x86_64 ;;
macos) name=k5net-v0.1-macos-arm64 ;;
*) echo "package.sh: linux or macos" >&2; exit 2 ;;
esac
p="$out/$name"
[ ! -e "$p" ] || { echo "package.sh: $p exists" >&2; exit 2; }
mkdir -p "$p"
cp "$bin" "$p/k5net"
chmod 0755 "$p/k5net"
cp "$d/RUN-SHEET.md" "$d/FOOTPRINT.md" "$d/pair-network.conf" "$d/fleet-policy.conf" "$p/"
cp "$units/k5net-remove" "$p/"
chmod 0755 "$p/k5net-remove"
if [ "$kind" = macos ]; then
    # The property list: B1 stages it beside the program, D1 installs it where launchd
    # looks (never at B: launchd starts what is there at every boot).
    cp "$units/dev.k5net.daemon.plist" "$p/"
    cp "$units/k5net-macos-user.sh" "$units/k5net.newsyslog.conf" "$p/"
    chmod 0755 "$p/k5net-macos-user.sh"
else
    cp "$units/k5net.service" "$units/k5net-signer.service" "$units/journald@k5net.conf" "$p/"
    cp "$units/k5net-hosts.path" "$units/k5net-hosts.service" "$p/"
    cp "$units/k5net-signer-sealed.conf" "$p/"
    cp "$d/signer-host-check.sh" "$p/"
fi
chmod 0644 "$p"/*.md "$p/pair-network.conf" "$p/fleet-policy.conf"
{
    echo "k5net v0.1 bring-up: commit $(git rev-parse HEAD)"
    echo "the release build: cargo build --release --locked -p k5-net --bin k5net"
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
$sum "$name.tar.gz"
