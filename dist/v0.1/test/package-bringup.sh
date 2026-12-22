#!/bin/sh
# The compute job that builds the TEST-stage namespace test's package from one commit
# (Linux x86_64; never on a dev Mac), from the repository root:
#
#   sh dist/v0.1/test/package-bringup.sh
#
# It builds the release `k5net` (no features), and puts it beside bringup-test.sh with a
# BUILD file and SHA256SUMS in out/k5net-v0.1-bringup-test-linux-x86_64.tar.gz, whose
# sha256 is its last line. The test's command is in bringup-test.sh's header.
set -eu
root=$(git rev-parse --show-toplevel)
cd "$root"
[ "$(uname -sm)" = "Linux x86_64" ] || { echo "package-bringup: Linux x86_64 only" >&2; exit 2; }
echo "== commit $(git rev-parse HEAD)"
bash -n dist/v0.1/test/bringup-test.sh
cargo build --release --locked -p k5-net --bin k5net
bin="${CARGO_TARGET_DIR:-$root/target}/release/k5net"
"$bin" version
name=k5net-v0.1-bringup-test-linux-x86_64
rm -rf out/"$name" out/"$name".tar.gz
mkdir -p out/"$name"
p="$root/out/$name"
# The test's own program: the release build without its symbols (the shipped packages
# keep theirs; this one only runs the test).
strip -o "$p/k5net" "$bin"
cp dist/v0.1/test/bringup-test.sh "$p/"
chmod 0755 "$p/k5net" "$p/bringup-test.sh"
# The upgrade stage's builds (bringup-test.sh, stage U): test builds (the test-only
# feature dev-release-test-key: they trust the test key, on a test network alone) at
# 1.0.0 (MEMBER's program before it is adopted), 1.1.0 (a good upgrade) and 1.2.0 (a
# broken one: dev-upgrade-broken, whose daemon never comes up); the two newer ones
# packaged as the kit packages a release (package.sh) and signed by the test key.
u="$p/upgrade-test"
mkdir -p "$u"
for v in 1.0.0 1.1.0 1.2.0; do
    feats=dev-release-test-key
    [ "$v" = 1.2.0 ] && feats="$feats,dev-upgrade-broken"
    K5NET_RELEASE_VERSION=$v cargo build --locked -p k5-net --bin k5net --features "$feats"
    tb="${CARGO_TARGET_DIR:-$root/target}/debug/k5net"
    # Without its debug symbols (most of a debug build's size); everything below, the
    # package's MANIFEST and signature and SHA256SUMS, is over these bytes.
    sb=$(mktemp -d)/k5net
    strip -o "$sb" "$tb"
    [ "$("$sb" version | cut -d" " -f1,2)" = "k5net $v" ] || { echo "package-bringup: the $v build says $("$sb" version)" >&2; exit 1; }
    if [ "$v" = 1.0.0 ]; then
        cp "$sb" "$u/k5net-1.0.0"
        chmod 0755 "$u/k5net-1.0.0"
        continue
    fi
    w=$(mktemp -d)
    sh dist/v0.1/package.sh linux "$sb" "$w" >/dev/null
    rm -f "$w"/*.tar.gz
    "$sb" release sign "$w/k5net-v0.1-linux-x86_64" --commit "$(git rev-parse HEAD)" --test-key
    # The signature verifies over the stripped files, as the stage's upgrade will check it.
    "$sb" release check "$w/k5net-v0.1-linux-x86_64" --test-network
    (cd "$w" && tar --owner=0 --group=0 -czf "$u/k5net-$v.tar.gz" k5net-v0.1-linux-x86_64)
    rm -rf "$w"
done
{
    echo "k5net v0.1 TEST-stage namespace test: commit $(git rev-parse HEAD)"
    echo "the release build: cargo build --release --locked -p k5-net --bin k5net"
    echo "built on: $(uname -sm); $(rustc --version)"
    echo "k5net version prints: $("$p/k5net" version)"
} >"$p/BUILD"
(cd "$p" && sha256sum k5net bringup-test.sh BUILD upgrade-test/* >SHA256SUMS && sha256sum -c SHA256SUMS)
# Every kit proves its upgrade stage's checks, unprivileged, before it is packed: the
# 1.0.0 build takes 1.1.0 on a joined machine's test network, 1.1.0's takes 1.2.0, and
# each refusal names its cause.
bash dist/v0.1/test/upgrade-kit-check.sh "$p"
(cd out && tar --owner=0 --group=0 -czf "$name.tar.gz" "$name")
echo "== package"
(cd out && sha256sum "$name.tar.gz")
