#!/usr/bin/env bash
# Records the workspace's current dependencies in supply-chain/ (cargo vet) and writes
# the change as vet.patch at the repo root. Run on a compute node.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
vet_version=0.10.3
tools="${CARGO_TARGET_DIR:-$PWD/target}/tools"
if ! "$tools/bin/cargo-vet" --version 2>/dev/null | grep -q "$vet_version"; then
    cargo install --locked cargo-vet --version "$vet_version" --root "$tools"
fi
export PATH="$tools/bin:$PATH"
cargo vet --version
cargo vet regenerate exemptions
cargo vet --locked
git diff -- supply-chain > vet.patch
git diff --stat -- supply-chain | tail -2
grep -n -A2 "libcrux-ml-kem" supply-chain/config.toml
