#!/bin/bash
# The macOS daemon's own user, _k5net: `k5net run --user _k5net`
# splits into a root helper (the utun and the mesh's routes, nothing else) and the rest
# as this user. A hidden system user and group of the same name, with no home, no shell
# and no password, an id from 400 to 499 that no user or group has.
#   sudo bash k5net-macos-user.sh add      makes them (nothing if both are there)
#   sudo bash k5net-macos-user.sh remove   takes them away (nothing if neither is there)
#   bash k5net-macos-user.sh check         says whether they are there; exit 0 if both
# Fails loudly: any step that fails stops it with its reason.
set -euo pipefail
NAME=_k5net
[ "$(uname -s)" = Darwin ] || { echo "k5net-macos-user: macOS only" >&2; exit 2; }
has_user() { dscl . -read "/Users/$NAME" UniqueID >/dev/null 2>&1; }
has_group() { dscl . -read "/Groups/$NAME" PrimaryGroupID >/dev/null 2>&1; }
free_id() { # the first id from 400 to 499 that no user and no group has
  local used
  used=$( { dscl . -list /Users UniqueID; dscl . -list /Groups PrimaryGroupID; } | awk '{print $2}')
  for i in $(seq 400 499); do
    grep -qx "$i" <<<"$used" || { echo "$i"; return 0; }
  done
  echo "k5net-macos-user: no free id from 400 to 499" >&2
  return 1
}
case "${1:-}" in
add)
  [ "$(id -u)" = 0 ] || { echo "k5net-macos-user: run as root" >&2; exit 2; }
  if has_user && has_group; then echo "$NAME: there already"; exit 0; fi
  if has_user || has_group; then
    echo "k5net-macos-user: only one of the user and the group $NAME is there: remove it first" >&2
    exit 1
  fi
  id=$(free_id)
  dscl . -create "/Groups/$NAME"
  dscl . -create "/Groups/$NAME" PrimaryGroupID "$id"
  dscl . -create "/Groups/$NAME" RealName "k5net daemon"
  dscl . -create "/Groups/$NAME" Password '*'
  dscl . -create "/Users/$NAME"
  dscl . -create "/Users/$NAME" UniqueID "$id"
  dscl . -create "/Users/$NAME" PrimaryGroupID "$id"
  dscl . -create "/Users/$NAME" UserShell /usr/bin/false
  dscl . -create "/Users/$NAME" NFSHomeDirectory /var/empty
  dscl . -create "/Users/$NAME" RealName "k5net daemon"
  dscl . -create "/Users/$NAME" Password '*'
  dscl . -create "/Users/$NAME" IsHidden 1
  [ "$(id -u "$NAME")" = "$id" ] || { echo "k5net-macos-user: $NAME was not made" >&2; exit 1; }
  echo "$NAME: made, user and group id $id"
  ;;
remove)
  [ "$(id -u)" = 0 ] || { echo "k5net-macos-user: run as root" >&2; exit 2; }
  if has_user; then dscl . -delete "/Users/$NAME"; fi
  if has_group; then dscl . -delete "/Groups/$NAME"; fi
  if has_user || has_group; then echo "k5net-macos-user: $NAME is still there" >&2; exit 1; fi
  echo "$NAME: gone"
  ;;
check)
  if has_user && has_group; then echo "$NAME: there, id $(id -u "$NAME")"; exit 0; fi
  echo "$NAME: not there"
  exit 1
  ;;
*)
  echo "usage: k5net-macos-user.sh add|remove|check" >&2
  exit 2
  ;;
esac
