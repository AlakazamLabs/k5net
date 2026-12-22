#!/usr/bin/env bash
# One-off: add the development provider's crates to k5-p-crypto on a compute node, return
# the manifest and lock changes as deps.patch, and print the API surface of each crate
# so the provider can be written against what is really there.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)/crates/k5-p-crypto"
cargo add sha2 hkdf hmac blake2 subtle zeroize --no-default-features 2>&1 | tail -12
cargo add aes-gcm --no-default-features --features aes 2>&1 | tail -3
cargo add chacha20poly1305 --no-default-features 2>&1 | tail -3
cargo add x25519-dalek --no-default-features --features static_secrets,zeroize 2>&1 | tail -3
cargo add 'libcrux-ml-kem@=0.0.12' --no-default-features --features mlkem768 2>&1 | tail -6 || cargo add 'libcrux-ml-kem@=0.0.12' 2>&1 | tail -6
cd ../..
git diff > deps.patch
set +e
cargo tree -p k5-p-crypto --depth 1 > tree.out 2>&1; echo "cargo tree exit $?"; head -24 tree.out
reg="$(ls -d "${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/ | head -1)"
set +e
k="$reg/libcrux-ml-kem-0.0.12/src"
echo "=== libcrux mlkem768: instantiations, sizes, signatures"
grep -n "instantiate!\|^const \|^pub const \|pub(crate) const \|cfg(feature" "$k/mlkem768.rs" | cut -c1-170 | head -40
sed -n '60,75p;100,112p;136,150p;188,200p;436,445p;462,470p;478,490p;504,515p' "$k/mlkem768.rs" | cut -c1-170
echo "=== libcrux types: conversions"; grep -n "impl.*From\|impl.*AsRef\|pub type MlKemSharedSecret\|SHARED_SECRET_SIZE" "$k/types.rs" "$k/constants.rs" "$k/lib.rs" | cut -c1-190 | head -30
echo "=== libcrux lib.rs pub items"; grep -n "^pub \|^    pub \|cfg(feature" "$k/lib.rs" | cut -c1-150 | head -40
x="$(ls -d "$reg"/x25519-dalek-3* | tail -1)/src/x25519.rs"
echo "=== x25519"; grep -n "impl.*From\|pub fn x25519\|was_contributory" "$x" | cut -c1-150
for c in hkdf hmac blake2 chacha20poly1305 aes-gcm sha2; do d="$(ls -d "$reg"/$c-[0-9]* | sort -V | tail -1)"; echo "=== $(basename "$d")"; grep -n "pub fn \|pub struct \|pub type \|pub use \|pub trait \|^//! *let \|^//! *use \|^//! *[a-z_]*\.[a-z_]*(" "$d"/src/lib.rs | cut -c1-170 | head -40; sed -n '/^\[features\]/,/^\[/p' "$d/Cargo.toml" | head -14; done
d="$(ls -d "$reg"/blake2-0.11* | tail -1)"; echo "=== blake2 mac macro"; grep -rn "KeyInit\|new_with_salt_and_personal\|fn new_from_slice\|pub fn new" "$d"/src/*.rs | cut -c1-170 | head -12
exit 0
