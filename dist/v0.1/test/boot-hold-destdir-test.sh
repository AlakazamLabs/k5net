#!/usr/bin/env bash
# A machine rebooted between the run sheet's B and D starts nothing of k5net: stage B's
# own commands, run under a stand-in root, as any user, on Linux or macOS (a compute job;
# no root, nothing installed on the machine):
#
#   bash dist/v0.1/test/boot-hold-destdir-test.sh [run sheet]
#
# The run sheet is dist/v0.1/RUN-SHEET.md unless another is given. Its commands are taken
# from the sheet itself, never retyped here: B1's block (split at its `# Linux:` and
# `# macOS:` lines into the part every machine runs and each system's), T1's (the signer's
# host, Linux), and the lines of D1's and E4's blocks marked `# macOS` and `# Linux`. Each
# absolute path under /usr, /etc, /var, /run or /Library is put under the root. They run
# with `set -euo pipefail`, in a package folder made by dist/v0.1/package.sh (the real
# units and property list) whose `k5net` and `k5net-macos-user.sh` are stand-ins, with
# stand-ins for the system's commands that do to the root what the real ones would and
# log every call: `systemctl enable` links each unit into the targets its [Install]
# section names, and refuses a verb stage B has no use for; `launchctl bootstrap` loads a
# property list that is there; `install` keeps the caller's owner (-o and -g dropped);
# `useradd` and `chown` only log.
#
# What a boot would start (`boot_starts`): on Linux each k5net daemon unit linked into a
# target's wants; on macOS each property list in /Library/LaunchDaemons that names the
# job dev.k5net.daemon (launchd loads every one there, and `RunAtLoad` starts it).
#
# Checks:
# - the sheet's blocks were found, each with the lines this test is about (a sheet whose
#   blocks changed shape fails here, never skips);
# - macOS, after B: nothing under /Library/LaunchDaemons, launchctl never asked anything,
#   a boot starts nothing; the property list staged at
#   /usr/local/lib/k5net/<version>/dev.k5net.daemon.plist, the shipped one byte for byte,
#   mode 0644, and reached through `current` as D1 reads it;
# - macOS, D1 after B: the staged copy installed in /Library/LaunchDaemons byte for byte
#   and bootstrapped from there; now a boot would start it (the check sees a start when
#   there is one); E4's macOS lines are D1's;
# - Linux, after B: k5net.service installed (the shipped unit), no k5net.service link
#   under any /etc/systemd/system/*.wants/, no systemctl call naming it, a boot starts
#   nothing; k5net-hosts.path linked as B1 enables it (the stand-in's links are seen);
#   then D1's Linux line links k5net.service, and a boot would start it;
# - Linux, the signer's host after T1: k5net-signer.service installed and a boot starts
#   nothing.
# Results: one PASS or FAIL line per check, and last `boot-hold-destdir-test: PASSED` or
# `FAILED`; exit 0 only if every check passed.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
REPO=$(cd "$HERE/../../.." && pwd)
SHEET=${1:-$REPO/dist/v0.1/RUN-SHEET.md}
UNITS=$REPO/crates/k5-net/src/units
[ -f "$SHEET" ] || { echo "boot-hold-destdir-test: no $SHEET"; exit 2; }
[ "$(id -u)" != 0 ] || { echo "boot-hold-destdir-test: not as root (a path the test missed must fail, never land on the machine)"; exit 2; }
fails=0
pass() { echo "PASS $*"; }
failc() { echo "FAIL $*"; fails=$((fails + 1)); }
W=$(mktemp -d /tmp/k5boot.XXXXXX)
trap 'rm -rf "$W"' EXIT
REAL_INSTALL=$(command -v install) || { echo "boot-hold-destdir-test: no install"; exit 2; }
export REAL_INSTALL

# ---- The sheet's commands.
# The first ```sh block after the line that begins with $1: its lines, without the fences.
sheet_block() {
    awk -v h="$1" 'index($0, h) == 1 { f = 1; next } f && /^```sh$/ { b = 1; next } b && /^```$/ { exit } b' "$SHEET"
}
B1=$(sheet_block "**B1. Install**")
B1_ALL=$(printf '%s\n' "$B1" | awk '/^# Linux:$/ { exit } { print }')
B1_LINUX=$(printf '%s\n' "$B1" | awk '/^# Linux:$/ { f = 1; next } /^# macOS:$/ { exit } f')
B1_MACOS=$(printf '%s\n' "$B1" | awk '/^# macOS:$/ { f = 1; next } f')
T1=$(sheet_block "**T1. The signer installed**")
D1_MACOS=$(sheet_block "**D1. Start**" | grep -E '# macOS$')
D1_LINUX=$(sheet_block "**D1. Start**" | grep -E '# Linux$')
E4_MACOS=$(sheet_block "**E4. The join line, carried**" | grep -E '# macOS$')
E4_LINUX=$(sheet_block "**E4. The join line, carried**" | grep -E '# Linux$')

found=1
has() { # <name> <text> <a fixed string it must hold>
    if ! printf '%s\n' "$2" | grep -qF -- "$3"; then
        echo "   $1 does not hold: $3"
        found=0
    fi
}
has "B1 (every machine)" "$B1_ALL" "install -m 0755 k5net /usr/local/lib/k5net/\$v/k5net"
has "B1 (every machine)" "$B1_ALL" "ln -s /usr/local/lib/k5net/\$v /usr/local/lib/k5net/current"
has "B1 (Linux)" "$B1_LINUX" "k5net.service"
has "B1 (macOS)" "$B1_MACOS" "dev.k5net.daemon.plist"
has "T1" "$T1" "k5net-signer.service"
has "D1 (macOS)" "$D1_MACOS" "launchctl bootstrap system"
has "D1 (Linux)" "$D1_LINUX" "systemctl enable --now k5net.service"
if [ "$found" = 1 ]; then
    pass "the sheet's B1 ($(printf '%s\n' "$B1" | wc -l | tr -d ' ') lines: every machine's, Linux's, macOS's), T1, D1's and E4's lines found"
else
    failc "the sheet's blocks: not as this test reads them"
    echo "boot-hold-destdir-test: FAILED ($fails)"
    exit 1
fi
if [ "$D1_MACOS" = "$E4_MACOS" ] && [ "$D1_LINUX" = "$E4_LINUX" ]; then
    pass "E4 starts the member's daemon with D1's lines, on each system"
else
    failc "E4's start differs from D1's"; printf 'D1:\n%s\n%s\nE4:\n%s\n%s\n' "$D1_LINUX" "$D1_MACOS" "$E4_LINUX" "$E4_MACOS"
fi

# Each absolute path the commands name, under the root.
under_root() { sed -E "s#(^|[[:space:]>])/(usr|etc|var|run|Library)/#\\1$R/\\2/#g"; }

# ---- The stand-ins: their calls in $S/calls.
make_stubs() {
    local B=$1
    mkdir -p "$B"
    cat >"$B/systemctl" <<'EOF'
#!/usr/bin/env bash
echo "systemctl $*" >>"$S/calls"
case "$1" in
daemon-reload) exit 0 ;;
enable)
    shift
    for u in "$@"; do
        [ "$u" != --now ] || continue
        f="$R/etc/systemd/system/$u"
        [ -f "$f" ] || { echo "systemctl: no unit $u" >&2; exit 1; }
        t=$(sed -n 's/^WantedBy=//p' "$f")
        [ -n "$t" ] || { echo "systemctl: $u has no WantedBy" >&2; exit 1; }
        for w in $t; do
            mkdir -p "$R/etc/systemd/system/$w.wants"
            ln -sf "/etc/systemd/system/$u" "$R/etc/systemd/system/$w.wants/$u"
        done
    done
    exit 0 ;;
esac
echo "systemctl: '$1' is not a verb of these steps" >&2
exit 1
EOF
    cat >"$B/launchctl" <<'EOF'
#!/usr/bin/env bash
echo "launchctl $*" >>"$S/calls"
if [ "$1" = bootstrap ] && [ "$2" = system ] && [ -f "$3" ]; then exit 0; fi
echo "launchctl: not a call of these steps, or no such file" >&2
exit 1
EOF
    cat >"$B/install" <<'EOF'
#!/usr/bin/env bash
echo "install $*" >>"$S/calls"
args=()
while [ "$#" -gt 0 ]; do
    case "$1" in
    -o | -g) shift 2 ;;
    *) args+=("$1"); shift ;;
    esac
done
exec "$REAL_INSTALL" "${args[@]}"
EOF
    for c in useradd chown; do
        printf '#!/bin/sh\necho "%s $*" >>"$S/calls"\n' "$c" >"$B/$c"
    done
    chmod 0755 "$B"/*
}

# A package folder for <linux|macos>, made by package.sh, with stand-ins for the program
# (it answers `version`) and the Mac's user script.
make_package() { # <linux|macos> <folder>
    mkdir -p "$2"
    printf '#!/bin/sh\n[ "$1" = version ] && echo "k5net 0.0.0"\n' >"$W/k5net-standin"
    chmod 0755 "$W/k5net-standin"
    (cd "$REPO" && sh dist/v0.1/package.sh "$1" "$W/k5net-standin" "$2") >"$W/package-$1.out" 2>&1 ||
        { cat "$W/package-$1.out" >&2; return 1; }
    local p
    p=$(ls -d "$2"/k5net-v0.1-*/ | head -n 1)
    [ -n "$p" ] || return 1
    printf '#!/bin/sh\necho "k5net-macos-user.sh $*" >>"$S/calls"\n' >"$p/k5net-macos-user.sh"
    echo "${p%/}"
}

# Runs <script lines> under the root $R, in the package folder <pkg>; its output in <out>.
run_steps() { # <pkg> <out> <lines>...
    local pkg=$1 out=$2 f="$W/steps.$RANDOM.sh"
    shift 2
    {
        echo 'set -euo pipefail'
        for l in "$@"; do printf '%s\n' "$l" | under_root; done
    } >"$f"
    (cd "$pkg" && PATH="$STUBS:$PATH" bash "$f") >"$out" 2>&1
}

# What a boot would start of k5net's daemons, one line each (see the top).
boot_starts() {
    find "$R/etc/systemd/system" -path '*.wants/*' \( -name k5net.service -o -name k5net-signer.service \) 2>/dev/null
    if [ -d "$R/Library/LaunchDaemons" ]; then
        grep -l '<string>dev.k5net.daemon</string>' "$R/Library/LaunchDaemons"/* 2>/dev/null
    fi
    return 0
}

mode_of() { ls -l "$1" | cut -c1-10; }

new_case() { # <name> <the system's own directories, there before B>...
    R="$W/$1/root"
    S="$W/$1/state"
    STUBS="$W/$1/stubs"
    shift
    mkdir -p "$R" "$S"
    for d in "$@"; do mkdir -p "$R/$d"; done
    : >"$S/calls"
    make_stubs "$STUBS"
    export R S
}

echo "== macos: B1, then D1"
new_case macos usr/local/bin etc/newsyslog.d Library/LaunchDaemons var/db var/log
PKG=$(make_package macos "$W/macos/pkg") || { failc "macos: package.sh"; PKG=""; }
if [ -n "$PKG" ]; then
    if run_steps "$PKG" "$W/macos/b.out" "$B1_ALL" "$B1_MACOS"; then
        pass "macos: B1 ran, as the sheet writes it"
    else
        failc "macos: B1"; cat "$W/macos/b.out"
    fi
    left=$(find "$R/Library/LaunchDaemons" -mindepth 1 2>/dev/null)
    [ -z "$left" ] && pass "macos: after B, nothing under /Library/LaunchDaemons" ||
        failc "macos: after B, in /Library/LaunchDaemons: $left"
    grep -q '^launchctl' "$S/calls" && failc "macos: B asked launchctl: $(grep '^launchctl' "$S/calls")" ||
        pass "macos: B asked launchctl nothing"
    starts=$(boot_starts)
    [ -z "$starts" ] && pass "macos: a reboot after B starts nothing" || failc "macos: a reboot after B starts: $starts"
    staged="$R/usr/local/lib/k5net/0.0.0/dev.k5net.daemon.plist"
    if cmp -s "$staged" "$UNITS/dev.k5net.daemon.plist" && [ "$(mode_of "$staged")" = "-rw-r--r--" ] &&
        cmp -s "$R/usr/local/lib/k5net/current/dev.k5net.daemon.plist" "$staged"; then
        pass "macos: the property list staged at /usr/local/lib/k5net/0.0.0/, the shipped one byte for byte, 0644, and through current"
    else
        failc "macos: the staged property list"; ls -lR "$R/usr/local/lib/k5net" 2>&1
    fi
    : >"$S/calls"
    if run_steps "$PKG" "$W/macos/d.out" "$D1_MACOS"; then
        pass "macos: D1's lines ran"
    else
        failc "macos: D1"; cat "$W/macos/d.out"
    fi
    if cmp -s "$R/Library/LaunchDaemons/dev.k5net.daemon.plist" "$UNITS/dev.k5net.daemon.plist" &&
        grep -qxF "launchctl bootstrap system $R/Library/LaunchDaemons/dev.k5net.daemon.plist" "$S/calls"; then
        pass "macos: D1 installs the staged copy in /Library/LaunchDaemons and bootstraps it from there"
    else
        failc "macos: D1's property list"; cat "$S/calls"
    fi
    [ "$(boot_starts)" = "$R/Library/LaunchDaemons/dev.k5net.daemon.plist" ] &&
        pass "macos: after D1 a reboot would start it (the check sees a start)" || failc "macos: after D1: $(boot_starts)"
fi

echo "== linux: B1, then D1"
new_case linux usr/local/bin etc/systemd/system var/lib
PKG=$(make_package linux "$W/linux/pkg") || { failc "linux: package.sh"; PKG=""; }
if [ -n "$PKG" ]; then
    if run_steps "$PKG" "$W/linux/b.out" "$B1_ALL" "$B1_LINUX"; then
        pass "linux: B1 ran, as the sheet writes it"
    else
        failc "linux: B1"; cat "$W/linux/b.out"
    fi
    cmp -s "$R/etc/systemd/system/k5net.service" "$UNITS/k5net.service" &&
        pass "linux: k5net.service installed, the shipped unit" || failc "linux: no k5net.service as shipped"
    links=$(find "$R/etc/systemd/system" -path '*.wants/k5net.service' 2>/dev/null)
    [ -z "$links" ] && pass "linux: after B, no k5net.service link under /etc/systemd/system/*.wants/" ||
        failc "linux: after B: $links"
    grep -q '^systemctl .*k5net\.service' "$S/calls" && failc "linux: B asked systemctl of k5net.service: $(grep '^systemctl .*k5net\.service' "$S/calls")" ||
        pass "linux: B asked systemctl nothing of k5net.service"
    [ -L "$R/etc/systemd/system/multi-user.target.wants/k5net-hosts.path" ] &&
        pass "linux: k5net-hosts.path linked, as B1 enables it (the stand-in's links are seen)" ||
        failc "linux: k5net-hosts.path not linked"
    starts=$(boot_starts)
    [ -z "$starts" ] && pass "linux: a reboot after B starts nothing" || failc "linux: a reboot after B starts: $starts"
    if run_steps "$PKG" "$W/linux/d.out" "$D1_LINUX"; then
        pass "linux: D1's line ran"
    else
        failc "linux: D1"; cat "$W/linux/d.out"
    fi
    [ "$(boot_starts)" = "$R/etc/systemd/system/multi-user.target.wants/k5net.service" ] &&
        pass "linux: after D1 a reboot would start it (the check sees a start)" || failc "linux: after D1: $(boot_starts)"
fi

echo "== linux: the signer's host, T1"
new_case signer usr/local/bin etc/systemd/system var/lib
PKG=$(make_package linux "$W/signer/pkg") || { failc "signer: package.sh"; PKG=""; }
if [ -n "$PKG" ]; then
    if run_steps "$PKG" "$W/signer/t.out" "$T1"; then
        pass "signer: T1 ran, as the sheet writes it"
    else
        failc "signer: T1"; cat "$W/signer/t.out"
    fi
    cmp -s "$R/etc/systemd/system/k5net-signer.service" "$UNITS/k5net-signer.service" &&
        pass "signer: k5net-signer.service installed, the shipped unit" || failc "signer: no k5net-signer.service as shipped"
    starts=$(boot_starts)
    [ -z "$starts" ] && pass "signer: a reboot after T1 starts nothing" || failc "signer: a reboot after T1 starts: $starts"
fi

if [ "$fails" = 0 ]; then
    echo "boot-hold-destdir-test: PASSED"
    exit 0
fi
echo "boot-hold-destdir-test: FAILED ($fails)"
exit 1
