#!/bin/sh
# The compute job that builds the macOS split's root test package from one commit
# (macOS arm64, on a Mac compute node; never on a dev Mac), from the repository root:
#
#   sh dist/v0.1/test/package-helper-macos.sh
#
# It builds the release `k5net` (no features), and puts it beside helper-test-macos.sh,
# k5net-macos-user.sh and k5net.newsyslog.conf (the shipped files) with a BUILD file and SHA256SUMS in
# out/k5net-v0.1-helper-test-macos-arm64.tar.gz, whose sha256 is its last line. The
# test's command is in helper-test-macos.sh's header.
set -eu
root=$(git rev-parse --show-toplevel)
cd "$root"
[ "$(uname -sm)" = "Darwin arm64" ] || { echo "package-helper-macos: macOS arm64 only" >&2; exit 2; }
echo "== commit $(git rev-parse HEAD)"
bash -n dist/v0.1/test/helper-test-macos.sh
bash -n crates/k5-net/src/units/k5net-macos-user.sh
cargo build --release --locked -p k5-net --bin k5net
bin="${CARGO_TARGET_DIR:-$root/target}/release/k5net"
"$bin" version
name=k5net-v0.1-helper-test-macos-arm64
rm -rf out/"$name" out/"$name".tar.gz
mkdir -p out/"$name"
p="$root/out/$name"
cp "$bin" "$p/k5net"
cp dist/v0.1/test/helper-test-macos.sh crates/k5-net/src/units/k5net-macos-user.sh \
    crates/k5-net/src/units/k5net.newsyslog.conf "$p/"
chmod 0755 "$p/k5net" "$p/helper-test-macos.sh" "$p/k5net-macos-user.sh"
chmod 0644 "$p/k5net.newsyslog.conf"
{
    echo "k5net v0.1 macOS split and log rotation root test: commit $(git rev-parse HEAD)"
    echo "the release build: cargo build --release --locked -p k5-net --bin k5net"
    echo "built on: $(uname -sm); $(rustc --version)"
    echo "k5net version prints: $("$p/k5net" version)"
} >"$p/BUILD"
(cd "$p" && shasum -a 256 k5net helper-test-macos.sh k5net-macos-user.sh k5net.newsyslog.conf BUILD >SHA256SUMS && shasum -a 256 -c SHA256SUMS)
(cd out && COPYFILE_DISABLE=1 tar --no-mac-metadata -czf "$name.tar.gz" "$name")
echo "== package"
(cd out && shasum -a 256 "$name.tar.gz")
