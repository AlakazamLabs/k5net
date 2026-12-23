#!/usr/bin/env bash
# The app's checks (app/: its own Cargo workspace and npm tree). scripts/check.sh runs
# this; it fails loudly, at the first failing step. Needs node and npm (the gate's job
# asks for node@22), cargo-deny (scripts/check.sh installs it), and on Linux the
# WebKitGTK build packages (the job's profile:tauri-linux).
#
# The release review's conditions are steps here: cargo-deny on
# the app's graph for every target, the npm licence scan, the notices file, and the
# lock-down (the capabilities, the CSP, no devtools, no updater, macOS's private API for
# the see-through drop-down only: the shell's own tests, src-tauri/src/lib.rs and
# tray.rs, and the features step below). The check that
# no tauri, wry, tao, webkit or webview crate is in a daemon or protocol graph is in
# scripts/check.sh, on the daemon's workspace.
set -euo pipefail

root="$(git rev-parse --show-toplevel)"
cd "$root"

step() {
    echo
    echo "== app: $*"
}

if ! command -v node >/dev/null 2>&1 || ! command -v npm >/dev/null 2>&1; then
    echo "FAILURE app: node and npm are needed (run the gate with --needs node@22)" >&2
    exit 1
fi
node --version
npm --version

step "the icons are what app/scripts/icons.py draws"
python3 -I app/scripts/icons.py --check

step "npm ci (the lockfile's tree, nothing else)"
(cd app && npm ci --no-audit --no-fund)

step "the npm licence scan: production against the allowlist, build-only listed apart"
node app/scripts/npm-licences.mjs

step "the pages: types, tests (words, contract, contrast, the kit), the build"
(cd app && npm run typecheck && npm test && npm run build)

step "the look's script ships beside both pages, before the stylesheet"
python3 -I - app/dist <<'EOF_LOOK'
import pathlib, sys

dist = pathlib.Path(sys.argv[1])
if (dist / "theme-boot.js").read_bytes() != pathlib.Path("app/ui/public/theme-boot.js").read_bytes():
    sys.exit("FAILURE app: dist/theme-boot.js is not ui/public/theme-boot.js")
for page in ("index.html", "popover.html"):
    html = (dist / page).read_text(encoding="utf-8")
    script, sheet = html.find('src="./theme-boot.js"'), html.find('rel="stylesheet"')
    if not 0 <= script < sheet:
        sys.exit(f"FAILURE app: {page}: theme-boot.js at {script}, the stylesheet at {sheet}")
    print(f"{page}: theme-boot.js, then the stylesheet")
EOF_LOOK

step "no build-only npm package in what ships: the production tree and the pages' bundle"
node app/scripts/shipped.mjs

step "cargo fmt --check (app)"
cargo fmt --manifest-path app/Cargo.toml -p k5net-app --check

step "cargo clippy --all-targets --locked -- -D warnings (app)"
cargo clippy --manifest-path app/Cargo.toml --all-targets --locked -- -D warnings

step "cargo test --locked (app)"
cargo test --manifest-path app/Cargo.toml --locked

step "tauri's features: no devtools, no macos-private-api, no unstable"
feats="$(cargo tree --manifest-path app/Cargo.toml -e features --locked -i tauri --prefix none | sed 's/ (\*)$//' | sort -u)"
echo "$feats" | grep -q '^tauri feature "tray-icon"' || {
    echo "FAILURE app: tauri's feature list does not show tray-icon: the step is not reading the graph" >&2
    exit 1
}
found="$(echo "$feats" | grep -E '^tauri feature "(devtools|macos-private-api|unstable)"' || true)"
if [ -n "$found" ]; then
    echo "FAILURE app: tauri is built with: $found" >&2
    exit 1
fi
echo "tauri's features: $(echo "$feats" | sed -n 's/^tauri feature "\(.*\)"$/\1/p' | tr '\n' ' ')"

step "cargo deny on the app's graph (every target in app/deny.toml)"
(cd app && cargo deny check advisories licenses bans sources)

step "THIRD-PARTY-NOTICES for the app match its lockfiles"
python3 -I app/scripts/notices.py --check

if [ "$(uname -s)" = Darwin ]; then
    step "the .app (macOS, unsigned): built, and no build-only npm package in its resources"
    (cd app && CI=true npx tauri build --bundles app)
    target="$(cd app && cargo metadata --format-version 1 --no-deps --locked | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')"
    bundle="$target/release/bundle/macos/K5 Net.app"
    [ -d "$bundle" ] || {
        echo "FAILURE app: no $bundle" >&2
        exit 1
    }
    node app/scripts/shipped.mjs --app "$bundle"
fi

echo
echo "== app: checks passed"
