#!/bin/sh
# k5net macOS host tests: run as root from this directory (see RUN.md). Prints everything to
# standard output; exits non-zero if a check fails or a test fails.
set -u
cd "$(dirname "$0")" || exit 2
if [ "$(id -u)" != 0 ]; then
    echo "run as root: sudo sh ./run.sh" >&2
    exit 2
fi
echo "== sha256"
shasum -a 256 -c utun-host-tests.sha256 first-light-macos.sha256 || { echo "sha256 mismatch: not running" >&2; exit 3; }
echo "== interfaces before"
before="$(ifconfig -l)"
echo "$before"
status=0
echo "== utun-host-tests"
./utun-host-tests --test-threads=1 --nocapture || status=1
echo "== first-light-macos"
./first-light-macos || status=1
echo "== interfaces after"
after="$(ifconfig -l)"
echo "$after"
if [ "$before" = "$after" ]; then
    echo "PASS the interfaces after are those before"
else
    echo "FAIL the interfaces after differ from those before"
    status=1
fi
echo "== run.sh: exit $status"
exit $status
