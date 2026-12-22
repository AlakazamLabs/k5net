#!/bin/sh
# The signer host's check (RUN-SHEET.md, T0; again after T2 where the key is not
# sealed): read-only. Run it as root on the Linux host that is to be SIG, before T1, and
# send back its whole output. It changes nothing on the host: it only reads files and
# runs the commands listed below, each one that reads.
#
#   sudo sh signer-host-check.sh
#
# What it prints, in sections:
#   1. the system: the distribution (/etc/os-release), the kernel, systemd's version;
#   2. what listens: `ss -lntup` (TCP and UDP, with the process);
#   3. the inbound firewall: `nft list ruleset`, `iptables-save` and `ip6tables-save`
#      (each said if not installed), `ufw status verbose` where installed, whether nftables.service
#      is enabled and active and /etc/nftables.conf is there (the signer's unit
#      Requires= nftables.service);
#   4. sealing the signer key at rest (T1, T2): the TPM devices (/dev/tpm0,
#      /dev/tpmrm0, /sys/class/tpm), whether systemd-creds is installed and what
#      `systemd-creds has-tpm2` says, and whether systemd is 250 or later
#      (LoadCredentialEncrypted=); without it, a `WARN signer key NOT sealed` line;
#   5. k5net's own names on the host: the user k5net-signer and the directories T1 and
#      T2 make (none should be there before T1);
#   6. the signer key's folders (the key file's rules): the key file, where it is one
#      (/var/lib/k5net-signer/keys/signer-key), is k5net-signer's, mode 0600, in its
#      0700 folder and the 0700 state folder (/var/lib/k5net-signer), both that user's;
#      and every folder above those, /var/lib, /var and /, is root's alone and neither
#      group- nor world-writable (checked before T1 too); and the sealed signer key's
#      credential, where there is one (/etc/k5net-signer-credstore/signer-key.cred, as
#      `k5net key --signer --sealed` makes it): a plain file, root's, mode 0600.
# Then one `check:` line for each of the firewall, the sealing, the key's folders, the
# key file where there is one, the credential where there is one, and k5net's names.
#
# Exit 0: every section ran and nothing was refused (what it found is in the `check:`
# lines); 3: a `REFUSED` line (section 6); 1: a command every section needs (ss,
# systemctl) is not installed; 2: not root.
#
# For its test only (dist/v0.1/test/signer-host-check-test.sh): K5NET_CHECK_ROOT=<dir>
# puts every file it reads under <dir>, and then K5NET_CHECK_STUBS=<dir> must name the
# commands it runs in place of the system's (and is then the whole PATH); there, the
# stand-in root's owner plays root. Neither is ever set on a real host.
set -u
ROOT=${K5NET_CHECK_ROOT:-}
if [ -n "$ROOT" ]; then
    case "$ROOT" in /*) ;; *) echo "signer-host-check: K5NET_CHECK_ROOT must be absolute" >&2; exit 2 ;; esac
    [ "$ROOT" != / ] || { echo "signer-host-check: K5NET_CHECK_ROOT=/ is the real root" >&2; exit 2; }
    [ -n "${K5NET_CHECK_STUBS:-}" ] || { echo "signer-host-check: K5NET_CHECK_ROOT needs K5NET_CHECK_STUBS" >&2; exit 2; }
    PATH="$K5NET_CHECK_STUBS"
elif [ -n "${K5NET_CHECK_STUBS:-}" ]; then
    echo "signer-host-check: K5NET_CHECK_STUBS needs K5NET_CHECK_ROOT" >&2
    exit 2
fi
export PATH LC_ALL=C

there() { command -v "$1" >/dev/null 2>&1; }
section() { printf '\n== %s\n' "$1"; }
# Runs a command that reads, its output indented; says if it isn't installed.
show() {
    if there "$1"; then
        echo "\$ $*"
        "$@" 2>&1 | sed 's/^/  /'
    else
        echo "\$ $*: $1 is not installed"
    fi
}

if [ "$(id -u)" != 0 ]; then
    echo "signer-host-check: run it as root (sudo sh signer-host-check.sh): ss -p and nft need root" >&2
    exit 2
fi
missing=""
for c in ss systemctl; do there "$c" || missing="$missing $c"; done
if [ -n "$missing" ]; then
    echo "signer-host-check: not installed:$missing (every section needs it)" >&2
    exit 1
fi

section "1. the system"
if [ -r "$ROOT/etc/os-release" ]; then
    grep -E '^(PRETTY_NAME|VERSION_ID)=' "$ROOT/etc/os-release" | sed 's/^/  /'
else
    echo "  /etc/os-release: not there"
fi
show uname -srm
sdv=$(systemctl --version 2>/dev/null | sed -n '1s/^systemd \([0-9][0-9]*\).*/\1/p')
echo "  systemd: ${sdv:-unknown}"

section "2. what listens (ss -lntup)"
show ss -lntup

section "3. the inbound firewall"
show nft list ruleset
show iptables-save
show ip6tables-save
there ufw && show ufw status verbose
nfe=$(systemctl is-enabled nftables.service 2>/dev/null)
nfa=$(systemctl is-active nftables.service 2>/dev/null)
echo "  nftables.service: enabled=${nfe:-unknown} active=${nfa:-unknown}"
if [ -f "$ROOT/etc/nftables.conf" ]; then echo "  /etc/nftables.conf: there"; else echo "  /etc/nftables.conf: not there"; fi
inputs=""
if there nft; then
    inputs=$(nft list ruleset 2>/dev/null | grep -E 'hook input' | sed 's/^[[:space:]]*//')
fi

section "4. sealing the signer key (T1, T2)"
tpm=""
for d in /dev/tpm0 /dev/tpmrm0; do
    if [ -e "$ROOT$d" ]; then echo "  $d: there"; tpm="$tpm $d"; else echo "  $d: not there"; fi
done
for v in "$ROOT"/sys/class/tpm/*/tpm_version_major; do
    [ -r "$v" ] || continue
    echo "  ${v#"$ROOT"}: $(cat "$v")"
done
has=""
if there systemd-creds; then
    has=$(systemd-creds has-tpm2 2>&1 | head -1)
    echo "  systemd-creds has-tpm2: ${has:-nothing printed}"
    systemd-creds has-tpm2 2>&1 | sed -n '2,$s/^/    /p'
else
    echo "  systemd-creds: not installed"
fi

section "5. k5net's names on this host"
left=""
if getent passwd k5net-signer >/dev/null 2>&1; then echo "  the user k5net-signer: there"; left="$left user"; else echo "  the user k5net-signer: not there"; fi
for d in /etc/k5net-signer /var/lib/k5net-signer /etc/k5net-signer-credstore /etc/systemd/system/k5net-signer.service.d /etc/systemd/system/k5net-signer.service /usr/local/bin/k5net; do
    if [ -e "$ROOT$d" ]; then echo "  $d: there"; left="$left $d"; else echo "  $d: not there"; fi
done

section "6. the signer key's folders"
ROOTUID=0
if [ -n "$ROOT" ]; then ROOTUID=$(ls -ldn "$ROOT/" | { read -r _ _ u _ && echo "$u"; }); fi
suid=$(getent passwd k5net-signer 2>/dev/null | { IFS=: read -r _ _ u _ && echo "$u"; })
refused=""
refuse() { echo "  REFUSED: $*"; refused="${refused:+$refused; }$*"; }
# A path's mode string and owner's uid, as `ls -ldn` gives them.
seen() { ls -ldn "$ROOT$1" 2>/dev/null | { read -r m _ u _ && echo "$m $u"; }; }
writable() { case "$1" in ?????w* | ????????w*) return 0 ;; esac; return 1; }
# The folder $1 and each above it, to /: root's alone, never group- or world-writable.
walk() {
    p=$1
    while :; do
        set -- $(seen "$p")
        if [ $# -lt 2 ]; then refuse "$p: can't be read"; return; fi
        echo "  $p: $1 uid $2"
        if writable "$1"; then
            refuse "$p is group- or world-writable ($1): anyone who can write there could swap the folders below it"
            return
        fi
        if [ "$2" != "$ROOTUID" ]; then
            refuse "$p is owned by uid $2, not root: its owner could swap the folders below it (the folders above the signer's state are root's alone)"
            return
        fi
        [ "$p" != / ] || return
        p=${p%/*}
        [ -n "$p" ] || p=/
    done
}
K=/var/lib/k5net-signer/keys/signer-key
keyline=""
if [ -e "$ROOT$K" ] || [ -L "$ROOT$K" ]; then
    set -- $(seen "$K")
    km=${1:-}
    ku=${2:-}
    echo "  $K: $km uid $ku"
    if [ -z "$suid" ]; then
        refuse "$K is there and there is no user k5net-signer"
    elif [ -L "$ROOT$K" ]; then
        refuse "$K is a link: the key is a plain file"
    elif [ "$ku" != "$suid" ]; then
        refuse "$K is owned by uid $ku, not k5net-signer (uid $suid): the signer must read it, and no one else"
    else
        case "$km" in -rw------- | -rw-------.) ;; *) refuse "$K is $km: a signer key file is mode 0600, with no ACL" ;; esac
    fi
    for f in /var/lib/k5net-signer/keys /var/lib/k5net-signer; do
        set -- $(seen "$f")
        echo "  $f: ${1:-} uid ${2:-}"
        if [ "${2:-}" != "${suid:-none}" ]; then
            refuse "$f is owned by uid ${2:-}, not k5net-signer: the key's folder and the state folder holding it are that user's"
        else
            case "${1:-}" in drwx------ | drwx------.) ;; *) refuse "$f is ${1:-}: the key's folder and the state folder holding it are mode 0700, with no ACL" ;; esac
        fi
    done
    [ -n "$refused" ] || keyline="k5net-signer's, 0600, in its 0700 folders"
else
    echo "  $K: not there"
fi
walked_from=/var/lib
before=$refused
walk /var/lib
walked=$refused
# The sealed signer key's credential: only root opens it (systemd-creds decrypt needs the
# host key), and no one else may read even its sealed bytes.
C=/etc/k5net-signer-credstore/signer-key.cred
credline=""
if [ -e "$ROOT$C" ] || [ -L "$ROOT$C" ]; then
    set -- $(seen "$C")
    cm=${1:-}
    cu=${2:-}
    echo "  $C: $cm uid $cu"
    if [ -L "$ROOT$C" ]; then
        refuse "$C is a link: the credential is a plain file"
    elif [ "$cu" != "$ROOTUID" ]; then
        refuse "$C is owned by uid $cu, not root: the sealed signer key's credential is root's alone"
    else
        case "$cm" in
        -rw------- | -rw-------.) credline="root's, 0600" ;;
        *) refuse "$C is $cm: the sealed signer key's credential is mode 0600, with no ACL" ;;
        esac
    fi
else
    echo "  $C: not there"
fi

echo
if [ -n "$inputs" ]; then
    echo "check: firewall: nftables input hooks:"
    echo "$inputs" | sed 's/^/  /'
else
    echo "check: firewall: no nftables input hook (read iptables-save or ufw above)"
fi
if [ "$nfe" = enabled ] && [ "$nfa" = active ]; then
    echo "check: firewall: nftables.service enabled and active"
else
    echo "check: firewall: nftables.service is not enabled and active (enabled=${nfe:-unknown} active=${nfa:-unknown}): the signer's unit Requires= it"
fi
why=""
[ -n "$tpm" ] || why="no TPM device"
there systemd-creds || why="${why:+$why; }no systemd-creds"
case "$has" in yes*) ;; *) [ -z "$has" ] || why="${why:+$why; }systemd-creds has-tpm2 says ${has}" ;; esac
case "$sdv" in
'' | *[!0-9]*) why="${why:+$why; }systemd's version unknown" ;;
*) [ "$sdv" -ge 250 ] || why="${why:+$why; }systemd $sdv (LoadCredentialEncrypted= needs 250)" ;;
esac
if [ -z "$why" ]; then
    echo "check: sealing: offered (a TPM, systemd-creds, systemd $sdv): T1 and T2 take their sealed form"
else
    echo "check: sealing: not offered ($why): the signer key is the 0600 file"
    if [ -z "$tpm" ]; then
        echo "WARN signer key NOT sealed: this host has no TPM; keep it on full-disk encryption"
    else
        echo "WARN signer key NOT sealed: $why; keep it on full-disk encryption"
    fi
fi
if [ "$walked" = "$before" ]; then
    echo "check: key folders: $walked_from and every folder above it are root's alone, none group- or world-writable"
else
    w=${walked#"$before"}
    echo "check: key folders: REFUSED: ${w#; }"
fi
if [ -e "$ROOT$K" ] || [ -L "$ROOT$K" ]; then
    if [ -n "$keyline" ]; then
        echo "check: signer key: $keyline"
    else
        echo "check: signer key: REFUSED: ${before}"
    fi
fi
if [ -e "$ROOT$C" ] || [ -L "$ROOT$C" ]; then
    if [ -n "$credline" ]; then
        echo "check: signer credential: $C is $credline"
    else
        w=${refused#"$walked"}
        echo "check: signer credential: REFUSED: ${w#; }"
    fi
fi
if [ -z "$left" ]; then
    echo "check: k5net: nothing of the signer's here yet"
else
    echo "check: k5net: already here:$left"
fi
[ -z "$refused" ] || exit 3
exit 0
