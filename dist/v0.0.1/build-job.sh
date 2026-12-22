#!/bin/sh
# The compute job that builds v0.0.1's packages and runs the install scripts' test on
# them, from the repository root, at one commit (never on a dev Mac):
#
#   <runner> run --os linux --arch x86_64 --distro ubuntu --sha <commit> --stall-timeout off \
#     --needs rust@1.99.1,cmake@3 --mem 8G --cpus 4 --artifact 'out/*' -- sh dist/v0.0.1/build-job.sh linux
#   <runner> run <a macOS arm64 node> --sha <commit> --stall-timeout off \
#     --needs rust@1.99.1,cmake@3 --mem 6G --artifact 'out/*' -- sh dist/v0.0.1/build-job.sh macos
#
# Linux makes the Linux machine's package and the namespace-test package; macOS makes the
# Mac's. Each tarball is unpacked as its user would unpack it, and test/script-test.sh runs
# on what came out. The job exits non-zero on any failure.

set -eu
kind=${1:?linux or macos}
root=$(git rev-parse --show-toplevel)
cd "$root"
echo "== commit $(git rev-parse HEAD)"
case "$kind:$(uname -s):$(uname -m)" in
linux:Linux:x86_64 | macos:Darwin:arm64) ;;
*) echo "build-job: $kind wants Linux x86_64 or macOS arm64; this is $(uname -sm)" >&2; exit 2 ;;
esac
rustc --version
cargo --version

echo "== build: k5net, dev-static-peers, profile bench-loop (a test build)"
cargo build --locked -p k5-net --bin k5net --features dev-static-peers --profile bench-loop
bin="${CARGO_TARGET_DIR:-$root/target}/bench-loop/k5net"
test -x "$bin" || { echo "build-job: no binary at $bin" >&2; exit 4; }
"$bin" version
if [ "$kind" = linux ]; then
    file "$bin" 2>/dev/null || true
    echo "-- shared libraries"
    ldd "$bin"
else
    file "$bin"
    echo "-- signature"
    codesign -dv "$bin" 2>&1
    echo "-- shared libraries"
    otool -L "$bin"
fi

rm -rf out scratch
mkdir out scratch
if [ "$kind" = linux ]; then
    sh dist/v0.0.1/package.sh linux "$bin" scratch
    sh dist/v0.0.1/package.sh nstest "$bin" scratch
    cp scratch/k5net-v0.0.1-linux-x86_64.tar.gz scratch/k5net-v0.0.1-nstest-linux-x86_64.tar.gz out/
    names="k5net-v0.0.1-linux-x86_64 k5net-v0.0.1-nstest-linux-x86_64"
else
    sh dist/v0.0.1/package.sh macos "$bin" scratch
    cp scratch/k5net-v0.0.1-macos-arm64.tar.gz out/
    names="k5net-v0.0.1-macos-arm64"
fi
cp "$bin" "out/k5net-$kind"

echo "== the tarballs, unpacked as a user would, checked against their own sums"
mkdir scratch/unpacked
for n in $names; do
    tar xzf "out/$n.tar.gz" -C scratch/unpacked
    (cd "scratch/unpacked/$n" && if command -v sha256sum >/dev/null; then sha256sum -c SHA256SUMS; else shasum -a 256 -c SHA256SUMS; fi)
    if cmp -s "scratch/unpacked/$n/k5net" "$bin"; then echo "$n: k5net is the binary built here"; else echo "build-job: $n's k5net differs" >&2; exit 5; fi
done

echo "== every script parses under this machine's sh"
for f in dist/v0.0.1/*.sh dist/v0.0.1/test/*.sh dist/v0.0.1/test/stub/*; do sh -n "$f" && echo "parses: $f"; done
echo "== the install script's test"
pkg="scratch/unpacked/$(echo "$names" | cut -d' ' -f1)"
set +e
sh dist/v0.0.1/test/script-test.sh "$pkg" 2>&1 | tee out/script-test-$kind.txt
rc=$(tail -n 1 out/script-test-$kind.txt | grep -c '^script-test: PASSED$')
set -e
echo "== sha256 of what this job keeps"
cd out
if command -v sha256sum >/dev/null; then sha256sum *; else shasum -a 256 *; fi
[ "$rc" = 1 ] || { echo "build-job: the script test did not pass" >&2; exit 6; }
echo "== build-job $kind: done"
