#!/usr/bin/env bash
# Build and run the cipher benchmark on a compute node (never on a dev Mac).
#
#   bench/cipher/run.sh check   build every variant, run the correctness checks,
#                               compare fingerprints across builds, then a --quick
#                               smoke run of the default build (not a result)
#   bench/cipher/run.sh bench   the same checks, then the full benchmark of every
#                               variant, pinned to one CPU on Linux
#   bench/cipher/run.sh deny    install cargo-deny and run the licence check
#   bench/cipher/run.sh provider the same checks, then the default build's AEAD rows for
#                               the three libraries direct and through k5-p-crypto, and
#                               X25519 and the handshake through k5-p-crypto (--kex)
#
# Written for bash 3.2 too (macOS): no associative arrays, guarded empty arrays.
#
# Variants (each its own target dir, so RUSTFLAGS changes don't thrash):
#   x86_64:  generic            default target, run-time CPU detection (a distro binary)
#            v3                 -C target-cpu=x86-64-v3
#            generic-aegis-rust aegis pure-Rust backend, default target (AEGIS rows only)
#            v3aes-aegis-rust   aegis pure-Rust backend, x86-64-v3 plus +aes,+pclmulqdq
#                               (AEGIS rows only; the pure-Rust AEGIS picks hardware AES
#                               at compile time, and x86-64-v3 does not include AES)
#   aarch64: default            aarch64-apple-darwin default target
#            aegis-rust         aegis pure-Rust backend (AEGIS rows only)
# Variants without "aegis-rust" use aegis's bundled C library (libaegis).
set -euo pipefail

mode="${1:?usage: run.sh check|bench|deny|provider}"
root="$(git rev-parse --show-toplevel)"
cd "$root"
tdir="${CARGO_TARGET_DIR:-$root/target}"
unset CARGO_TARGET_DIR

echo "== node: $(uname -sm), K5NET_QUIET_HOST=${K5NET_QUIET_HOST:-unset} ${K5NET_QUIET_HOST_WHY:-}"
echo "== commit: $(git rev-parse HEAD)"
cargo --version
rustc --version

locked=(--locked)
if [ ! -f Cargo.lock ]; then
    echo "== no Cargo.lock in the commit: generating one"
    cargo generate-lockfile
    locked=()
    echo "=== BEGIN CARGO.LOCK ==="
    cat Cargo.lock
    echo "=== END CARGO.LOCK ==="
fi

if [ "$mode" = deny ]; then
    if ! command -v cargo-deny >/dev/null 2>&1; then
        cargo install --locked cargo-deny --version 0.22.0 --root "$tdir/tools"
        export PATH="$tdir/tools/bin:$PATH"
    fi
    cargo deny --version
    set +e
    out="$(cargo deny --all-features check licenses 2>&1)"
    rc=$?
    lst="$(cargo deny --all-features list --layout crate 2>&1)"
    set -e
    echo "=== BEGIN DENY ==="
    echo "\$ $(cargo deny --version)"
    echo "\$ cargo deny --all-features check licenses   (exit $rc)"
    echo "$out"
    echo
    echo "\$ cargo deny --all-features list --layout crate"
    echo "$lst"
    echo "=== END DENY ==="
    exit "$rc"
fi

arch="$(uname -m)"
if [ "$arch" = x86_64 ]; then
    variants=(generic v3 generic-aegis-rust v3aes-aegis-rust)
else
    variants=(default aegis-rust)
fi

flags_for() {
    case "$1" in
        generic|default|generic-aegis-rust|aegis-rust) echo "" ;;
        v3) echo "-C target-cpu=x86-64-v3" ;;
        v3aes-aegis-rust) echo "-C target-cpu=x86-64-v3 -C target-feature=+aes,+pclmulqdq" ;;
        *) echo "unknown variant $1" >&2; exit 2 ;;
    esac
}

bin_of() { echo "$tdir/k5-$1/release/cipher-bench"; }
for v in "${variants[@]}"; do
    feat=()
    case "$v" in *aegis-rust) feat=(--features aegis-pure-rust) ;; esac
    echo "== build $v: RUSTFLAGS='$(flags_for "$v")' ${feat[*]:-}"
    RUSTFLAGS="$(flags_for "$v")" cargo build --release ${locked[@]+"${locked[@]}"} -p cipher-bench \
        --target-dir "$tdir/k5-$v" ${feat[@]+"${feat[@]}"}
done

# Pin to one CPU on Linux (the last one this job may use); macOS cannot pin.
pin=()
if [ "$(uname -s)" = Linux ] && command -v taskset >/dev/null 2>&1; then
    allowed="$(awk '/Cpus_allowed_list/ {print $2}' /proc/self/status)"
    last="${allowed##*,}"
    last="${last##*-}"
    pin=(taskset -c "$last")
    echo "== pinning timed runs to CPU $last (allowed: $allowed)"
fi

fp_all=""
for v in "${variants[@]}"; do
    echo "=== VARIANT $v (check) ==="
    out="$("$(bin_of "$v")" --label "$v" --check-only)"
    echo "$out"
    fp_all+="$(echo "$out" | grep '^FINGERPRINT ' | sed "s/^/$v /")"$'\n'
done
echo "== fingerprints by variant"
printf '%s' "$fp_all"
distinct="$(printf '%s' "$fp_all" | awk 'NF {print $2, $3, $4}' | sort -u | awk '{print $2}' | sort | uniq -d)"
if [ -n "$distinct" ]; then
    echo "FINGERPRINT MISMATCH between builds for: $distinct" >&2
    exit 1
fi
nsuites=$(( $(printf '%s' "$fp_all" | awk 'NF {print $3}' | sort -u | wc -l) ))
if [ "$nsuites" -ne 4 ]; then
    echo "expected fingerprints for 4 suites, got $nsuites" >&2
    exit 1
fi
echo "== fingerprints agree across all ${#variants[@]} builds"

if [ "$mode" = check ]; then
    echo "=== VARIANT ${variants[0]} (quick smoke run; not a result) ==="
    ${pin[@]+"${pin[@]}"} "$(bin_of "${variants[0]}")" --label "${variants[0]}-quick" --quick
    exit 0
fi

if [ "$mode" = provider ]; then
    # k5-p-crypto's providers (job 10): the default build only; the AES-GCM and
    # ChaCha20-Poly1305 rows of each library with the key set up once, the same through
    # k5-p-crypto's Provider (the key set up per call, as K5P calls it), then X25519 and
    # the whole handshake (--kex).
    v="${variants[0]}"
    echo "=== VARIANT $v (provider) ==="
    ${pin[@]+"${pin[@]}"} "$(bin_of "$v")" --label "$v-provider" --only rustcrypto --only ring --only aws-lc
    echo "=== VARIANT $v (kex) ==="
    ${pin[@]+"${pin[@]}"} "$(bin_of "$v")" --label "$v-kex" --kex
    echo "== provider bench done"
    exit 0
fi

[ "$mode" = bench ] || { echo "unknown mode $mode" >&2; exit 2; }
for v in "${variants[@]}"; do
    only=()
    case "$v" in *aegis-rust) only=(--only aegis) ;; esac
    echo "=== VARIANT $v (bench) ==="
    ${pin[@]+"${pin[@]}"} "$(bin_of "$v")" --label "$v" ${only[@]+"${only[@]}"}
done
echo "== bench done"
