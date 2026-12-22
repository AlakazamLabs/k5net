#!/usr/bin/env bash
# The daemon's dependency graph, as the release review allowed it when k5-net came to
# depend on k5-control, and again when it came to depend on k5-node (the path above
# k5-control limited to named workspace crates, by source). scripts/check.sh runs it; it
# can run alone.
#
# On every target the daemon ships for, with the daemon's real features (k5-net's normal
# dependencies, its default features, resolved against Cargo.lock):
#   1. hkdf and aes-gcm are not in the graph at all;
#   2. hmac and sha2 are reached by EXACTLY the allowed reverse paths, versions included.
#      Below k5-control the path is exact: hmac only through rfc6979 0.6.0 <- ecdsa 0.17.1
#      <- k5-control (directly, or through k5-control's own p256 0.14.0), sha2 only
#      through ed25519-dalek 3.0.0 <- k5-control. Above k5-control only these crates of
#      this workspace may appear: k5-roster, k5-signer, k5-node and k5-net (the last),
#      each matched by name AND by source (the path member of this workspace, as cargo
#      metadata gives it), so a registry, git or outside path crate of the same name
#      fails; k5-control itself is matched the same way. Any other path, or another
#      version of any crate on it, fails;
#   3. k5-control, k5-roster, k5-signer and k5-node enter with no feature of their own
#      (k5-control's `default` is empty and `vector-rnd` is test only), and the
#      `algorithm` k5-control stands for is ecdsa's, as k5-control turns it on: ecdsa's
#      features in the daemon's graph are exactly those of k5-control's own graph, and
#      include `algorithm`;
#   4. k5-p-crypto's `dev-provider` is off: by cargo's feature resolution (no
#      `k5-p-crypto feature "dev-provider"`), and in the package graph resolved from the
#      lockfile (no edge from k5-p-crypto to aes-gcm, hkdf, hmac or sha2);
# and, over the manifests of our crates (every workspace member under crates/ and fuzz/;
# bench/ and spikes/ are measurement code that never ships, as scripts/check.sh says, and
# the cipher bench names aes-gcm to measure it: they are listed, not judged):
#   5. no direct sha2, hkdf, hmac or aes-gcm, of any kind, but k5-p-crypto's four, which
#      stay optional and are turned on by its `dev-provider` alone (k5-control, k5-roster,
#      k5-signer and k5-node are named: the step fails if it does not judge them);
#   6. every unjudged crate is publish = false, and none is in the graph of any crate under
#      crates/ (normal and build dependencies), on any target.
#
# Every failure is printed as a FAILURE line, and all are printed before the exit: the
# step fails if there is any.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

fails=0
fail() {
    echo "FAILURE: $*" >&2
    fails=$((fails + 1))
}

targets=(x86_64-unknown-linux-gnu aarch64-unknown-linux-gnu aarch64-apple-darwin)

# The workspace crates that may stand on the path above k5-control, and k5-control itself,
# each as cargo prints a path member of this workspace: "name vX (its directory)". From
# cargo metadata, so the source is the workspace's own and nothing else.
above_names=(k5-roster k5-signer k5-node k5-net)
if ! members="$(cargo metadata --no-deps --format-version 1 --locked | python3 -I -c '
import json, os, sys
m = json.load(sys.stdin)
ids = set(m["workspace_members"])
want = sys.argv[1:]
for p in m["packages"]:
    if p["name"] in want and p["id"] in ids and p["source"] is None:
        print(p["name"] + "\t" + p["name"] + " v" + p["version"] + " (" + os.path.dirname(p["manifest_path"]) + ")")
' k5-control "${above_names[@]}")"; then
    echo "FAILURE: cargo metadata failed reading the workspace's members" >&2
    exit 1
fi
member_line() {
    echo "$members" | awk -F '\t' -v n="$1" '$1 == n { print $2 }'
}
kc_line="$(member_line k5-control)"
net_line="$(member_line k5-net)"
above_ok=()
for n in "${above_names[@]}"; do
    l="$(member_line "$n")"
    if [ -z "$l" ]; then
        echo "FAILURE: $n is not a path member of this workspace" >&2
        exit 1
    fi
    above_ok+=("$l")
done
if [ -z "$kc_line" ] || [ -z "$net_line" ]; then
    echo "FAILURE: k5-control or k5-net is not a path member of this workspace" >&2
    exit 1
fi
echo "above k5-control, only: ${above_ok[*]}"

# The allowed paths below k5-control, from the crate up to k5-control (registry crates
# print no source).
allowed_hmac="hmac v0.13.0 <- rfc6979 v0.6.0 <- ecdsa v0.17.1 <- $kc_line
hmac v0.13.0 <- rfc6979 v0.6.0 <- ecdsa v0.17.1 <- p256 v0.14.0 <- $kc_line"
allowed_sha2="sha2 v0.11.1 <- ed25519-dalek v3.0.0 <- $kc_line"

# Judges one reverse path "crate <- ... <- k5-net" (sources kept) against the allowed
# paths below k5-control in $2: prints "ok BELOW" or "bad WHY".
judge_path() {
    local path="$1" want="$2"
    python3 -I -c '
import sys
path, want, kc, net = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4]
above = set(sys.argv[5:])
parts = path.split(" <- ")
if kc not in parts:
    print("bad does not pass through k5-control, the workspace member")
    sys.exit()
i = parts.index(kc)
below = " <- ".join(parts[: i + 1])
if below not in want.split("\n"):
    print("bad below k5-control: " + below)
    sys.exit()
up = parts[i + 1 :]
if not up or up[-1] != net:
    print("bad does not end at k5-net, the workspace member")
    sys.exit()
for x in up:
    if x not in above:
        print("bad above k5-control, not one of the workspace crates allowed there: " + x)
        sys.exit()
print("ok " + below)
' "$path" "$want" "$kc_line" "$net_line" "${above_ok[@]}"
}

# Every reverse path from crate $2 up to k5-net in the daemon's graph for target $1, one
# a line, sorted, each crate with its source as cargo prints it; empty if $2 is not in
# the graph. A cargo failure other than "not in the
# graph" is a failure of the step.
paths_of() {
    local out
    if ! out="$(cargo tree -p k5-net -e normal --locked --target "$1" -i "$2" \
        --no-dedupe --prefix depth --format '{p}' 2>&1)"; then
        if echo "$out" | grep -q "did not match any packages"; then
            return 0
        fi
        echo "$out" >&2
        fail "$1: cargo tree -i $2 failed"
        return 0
    fi
    echo "$out" | sed -E 's/ \(\*\)$//' | awk '
        function path(n,   s, i) { s = st[0]; for (i = 1; i <= n; i++) s = s " <- " st[i]; return s }
        {
            match($0, /^[0-9]+/)
            d = substr($0, 1, RLENGTH) + 0
            # A line no deeper than the one before: that one was a leaf (the daemon).
            if (NR > 1 && d <= prev) print path(prev)
            st[d] = substr($0, RLENGTH + 1)
            prev = d
        }
        END { if (NR > 0) print path(prev) }' | sort -u
}

# The enabled features of crate $2 in the feature graph on stdin, one a line, sorted.
features_of() {
    sed -n "s/^$1 feature \"\\(.*\\)\"\$/\\1/p" | sort -u
}

for t in "${targets[@]}"; do
    echo "-- $t"
    graph="$(cargo tree -p k5-net -e normal --locked --target "$t" --prefix none --format '{p}' | sed -E 's/ \([^)]*\)$//; s/ \(\*\)$//' | sort -u)"
    feats="$(cargo tree -p k5-net -e features,normal --locked --target "$t" --prefix none | sed 's/ (\*)$//' | sort -u)"
    own="$(cargo tree -p k5-control -e features,normal --locked --target "$t" --prefix none | sed 's/ (\*)$//' | sort -u)"
    if [ -z "$graph" ] || [ -z "$feats" ] || [ -z "$own" ]; then
        fail "$t: cargo tree printed nothing"
        continue
    fi
    for c in k5-p-crypto k5-control k5-node; do
        echo "$graph" | grep -q "^$c v" || fail "$t: $c is not in the daemon's graph: the step is not looking at the daemon"
    done
    echo "$t: $(echo "$graph" | wc -l | tr -d ' ') crates in the daemon's graph"

    # 1. Never in the graph.
    for c in hkdf aes-gcm; do
        found="$(echo "$graph" | grep "^$c v" || true)"
        if [ -n "$found" ]; then
            fail "$t: $c is in the daemon's graph: $found"
            paths_of "$t" "$c" | sed 's/^/    /' >&2
        else
            echo "$t: no $c"
        fi
    done

    # 2. Exactly the allowed paths: exact below k5-control, workspace crates by source
    # above it.
    for c in hmac sha2; do
        case "$c" in hmac) want="$allowed_hmac" ;; sha2) want="$allowed_sha2" ;; esac
        got="$(paths_of "$t" "$c")"
        [ -n "$got" ] || fail "$t: $c is not in the daemon's graph: the step is not looking at the daemon"
        seen=""
        while IFS= read -r p; do
            [ -n "$p" ] || continue
            v="$(judge_path "$p" "$want")"
            case "$v" in
                "ok "*)
                    echo "$t: allowed: $p"
                    seen="$seen${v#ok }"$'\n'
                    ;;
                *) fail "$t: $c by a path not allowed (${v#bad }): $p" ;;
            esac
        done <<<"$got"
        # Every allowed path below k5-control is the daemon's own: one gone means the graph
        # changed under the rule, which is looked at again rather than passed.
        while IFS= read -r w; do
            echo "$seen" | grep -qxF "$w" || fail "$t: the allowed path is not in the graph: $w"
        done <<<"$want"
    done

    # 3. No feature of their own for k5-control, k5-roster, k5-signer and k5-node; and
    # ecdsa's features.
    for c in k5-control k5-roster k5-signer k5-node; do
        kc="$(echo "$feats" | features_of "$c")"
        if [ -n "$(echo "$kc" | grep -vx 'default' || true)" ]; then
            fail "$t: $c enters the daemon with features: $(echo "$kc" | tr '\n' ' ')"
        else
            echo "$t: $c's features: ${kc:-(none, or not in the graph)}"
        fi
    done
    ec="$(echo "$feats" | features_of ecdsa)"
    ec_own="$(echo "$own" | features_of ecdsa)"
    echo "$ec" | grep -qx 'algorithm' || fail "$t: ecdsa's algorithm is not on in the daemon's graph"
    if [ "$ec" != "$ec_own" ]; then
        fail "$t: ecdsa's features in the daemon's graph ($(echo "$ec" | tr '\n' ' ')) are not k5-control's own ($(echo "$ec_own" | tr '\n' ' '))"
    else
        echo "$t: ecdsa's features, as k5-control's own: $(echo "$ec" | tr '\n' ' ')"
    fi

    # 4. The development provider, off.
    pc="$(echo "$feats" | features_of k5-p-crypto)"
    if echo "$pc" | grep -qx 'dev-provider'; then
        fail "$t: k5-p-crypto's dev-provider is on in the daemon's feature resolution"
    else
        echo "$t: k5-p-crypto's features: $(echo "$pc" | tr '\n' ' ')"
    fi
    for c in aes-gcm hkdf hmac sha2; do
        if paths_of "$t" "$c" | grep -q " <- k5-p-crypto v"; then
            fail "$t: k5-p-crypto depends on $c in the daemon's graph (the development provider)"
        fi
    done
    echo "$t: no edge from k5-p-crypto to aes-gcm, hkdf, hmac or sha2"
done

# 5. No direct dependency on them in any crate of ours.
echo "-- the manifests of our crates"
if ! direct="$(cargo metadata --no-deps --format-version 1 --locked | python3 -I -c '
import json, os, sys
m = json.load(sys.stdin)
root = m["workspace_root"]
ours = tuple(os.path.join(root, d) + os.sep for d in ("crates", "fuzz"))
banned = {"sha2", "hkdf", "hmac", "aes-gcm"}
bad = []
judged = 0
for p in sorted(m["packages"], key=lambda p: p["name"]):
    if not p["manifest_path"].startswith(ours):
        print("not judged (never ships): " + p["name"])
        if p.get("publish") != []:
            bad.append(p["name"] + ": not judged, so it must be publish = false, and it is not")
        print("NOTJUDGED " + p["name"])
        continue
    print("SHIPPED " + p["name"])
    judged += 1
    for d in p["dependencies"]:
        if d["name"] not in banned and (d.get("rename") or "") not in banned:
            continue
        kind = d["kind"] or "normal"
        if p["name"] == "k5-p-crypto" and kind == "normal" and d["optional"] and not d.get("rename"):
            on = sorted(f for f, v in p["features"].items() if "dep:" + d["name"] in v)
            if on == ["dev-provider"]:
                print("k5-p-crypto: " + d["name"] + " optional, by dev-provider only")
                continue
            bad.append("k5-p-crypto: " + d["name"] + " turned on by " + repr(on))
            continue
        bad.append(p["name"] + ": a direct " + kind + " dependency on " + d["name"])
for b in bad:
    print("BAD " + b)
print("judged: %d crates" % judged)
')"; then
    fail "cargo metadata or its reading failed"
fi
notjudged=()
shipped=()
while IFS= read -r l; do
    case "$l" in
        "BAD "*) fail "${l#BAD }" ;;
        "NOTJUDGED "*) notjudged+=("${l#NOTJUDGED }") ;;
        "SHIPPED "*) shipped+=("${l#SHIPPED }") ;;
        "") ;;
        *) echo "$l" ;;
    esac
done <<<"$direct"
for c in k5-control k5-roster k5-signer k5-node; do
    printf '%s\n' "${shipped[@]}" | grep -qx "$c" || fail "$c is not judged by the manifest step"
done
[ "$(echo "$direct" | grep -c 'by dev-provider only')" -eq 4 ] || fail "k5-p-crypto's four optional crates are not all found: the step is not reading its manifest"

# 6. What is not judged never ships: no crate under crates/ (the daemon among them) reaches a
# crate of bench/ or spikes/ by a normal or build dependency, on any target. (The Kessel
# release review's condition for leaving them unjudged.)
echo "-- what is not judged is in no shipped crate's graph"
[ "${#notjudged[@]}" -gt 0 ] || fail "no unjudged crate found: the step is not reading the workspace"
[ "${#shipped[@]}" -gt 0 ] || fail "no shipped crate found: the step is not reading the workspace"
for t in "${targets[@]}"; do
    for c in "${shipped[@]}"; do
        g="$(cargo tree -p "$c" -e normal,build --locked --target "$t" --prefix none --format '{p}' | sed -E 's/ \([^)]*\)$//; s/ \(\*\)$//' | sort -u)"
        [ -n "$g" ] || { fail "$t: cargo tree printed nothing for $c"; continue; }
        for n in "${notjudged[@]}"; do
            if echo "$g" | grep -q "^$n v"; then
                fail "$t: $c reaches $n, which is not judged and must never ship"
            fi
        done
    done
    echo "$t: ${#shipped[@]} judged crates reach none of: ${notjudged[*]}"
done

if [ "$fails" -ne 0 ]; then
    echo "the daemon's graph: $fails failures" >&2
    exit 1
fi
echo "the daemon's graph: as allowed on every target"
