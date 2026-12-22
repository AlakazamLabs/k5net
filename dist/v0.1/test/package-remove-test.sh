#!/bin/sh
# The compute job that builds k5net-remove's root test package from one commit (Linux
# x86_64 or macOS arm64, on a compute node of that kind; never on a dev Mac), from the
# repository root:
#
#   sh dist/v0.1/test/package-remove-test.sh
#
# It builds the release `k5net` (no features) and makes the v0.1 package for this
# system with package.sh (the binary, k5net-remove and the shipped units), then adds
# remove-root-test.sh, with SHA256SUMS over all of it, in
# out/k5net-v0.1-remove-test-<linux-x86_64|macos-arm64>.tar.gz, whose sha256 is its
# last line. The test's command is in remove-root-test.sh's header.
set -eu
root=$(git rev-parse --show-toplevel)
cd "$root"
case "$(uname -sm)" in
"Linux x86_64") kind=linux; base=k5net-v0.1-linux-x86_64; name=k5net-v0.1-remove-test-linux-x86_64 ;;
"Darwin arm64") kind=macos; base=k5net-v0.1-macos-arm64; name=k5net-v0.1-remove-test-macos-arm64 ;;
*) echo "package-remove-test: Linux x86_64 or macOS arm64 only" >&2; exit 2 ;;
esac
echo "== commit $(git rev-parse HEAD)"
bash -n dist/v0.1/test/remove-root-test.sh
sh -n crates/k5-net/src/units/k5net-remove
cargo build --release --locked -p k5-net --bin k5net
bin="${CARGO_TARGET_DIR:-$root/target}/release/k5net"
"$bin" version
rm -rf out/"$name" out/"$name".tar.gz out/remove-test-build
mkdir -p out/remove-test-build
sh dist/v0.1/package.sh "$kind" "$bin" out/remove-test-build >/dev/null
mv out/remove-test-build/"$base" out/"$name"
rm -rf out/remove-test-build
p="$root/out/$name"
cp dist/v0.1/test/remove-root-test.sh "$p/"
chmod 0755 "$p/remove-root-test.sh"
echo "k5net-remove's root test: remove-root-test.sh (its header)" >>"$p/BUILD"
cd "$p"
if command -v sha256sum >/dev/null; then sum="sha256sum"; else sum="shasum -a 256"; fi
find . -type f ! -name SHA256SUMS | sed 's|^\./||' | LC_ALL=C sort | while read -r f; do $sum "$f"; done >SHA256SUMS
$sum -c SHA256SUMS
cd "$root/out"
if [ "$kind" = macos ]; then
    COPYFILE_DISABLE=1 tar --no-mac-metadata -czf "$name.tar.gz" "$name"
else
    tar --owner=0 --group=0 -czf "$name.tar.gz" "$name"
fi
echo "== package"
$sum "$name.tar.gz"
