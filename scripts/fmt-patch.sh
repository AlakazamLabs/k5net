#!/usr/bin/env bash
# Refreshes the lock for workspace members, formats the crates under crates/, and writes the result as fmt.patch at the repo root,
# for a machine that has no toolchain to apply with `git apply`. Run on a compute node.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
pkgs=()
for dir in crates/*/; do pkgs+=(-p "$(basename "$dir")"); done
# Bring the lock up to date with the workspace manifests first (a new path dependency
# between two of our own crates changes it), without touching any other version.
cargo update --workspace --quiet || cargo update --workspace
cargo fmt "${pkgs[@]}"
git diff > fmt.patch
git diff --stat | tail -1
# What the patch holds, on standard error too, so a caller that silences standard output
# (bash scripts/fmt-patch.sh >/dev/null) still reads it. Read this line, not a filtered
# print of the patch: a filter that drops diff lines (^diff, ^@@, ^[-+ ]) shows a
# non-empty patch as empty.
files=$(git diff --name-only)
if [ -z "$files" ]; then
    echo "fmt-patch: fmt.patch is empty: nothing to format" >&2
else
    echo "fmt-patch: fmt.patch changes $(echo "$files" | wc -l | tr -d ' ') file(s), $(wc -c <fmt.patch | tr -d ' ') bytes: $(echo "$files" | tr '\n' ' ')" >&2
fi
