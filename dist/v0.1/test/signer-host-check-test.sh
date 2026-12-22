#!/bin/sh
# The test of dist/v0.1/signer-host-check.sh (RUN-SHEET.md, T0), with no root: each case
# runs it under a stand-in root (K5NET_CHECK_ROOT) with stand-in commands
# (K5NET_CHECK_STUBS, then the whole PATH: the stubs, and sed, grep, head and cat linked
# to the system's). Each stub prints what a host of that case would and records its
# arguments, so the test reads both what the check says and what it ran.
#
#   sh dist/v0.1/test/signer-host-check-test.sh
#
# The cases:
# - not root: refused, exit 2, nothing run but `id -u`;
# - the test variables: a stand-in root of /, a relative one, or stubs without a root,
#   refused (exit 2);
# - ss not installed: exit 1, and it says so;
# - a host with a TPM 2.0, systemd-creds saying yes and systemd 255, nftables enabled
#   and active: every section printed, ss's and nft's output passed through, sealing
#   offered, the input hook named, nothing of k5net there;
# - no TPM device: sealing not offered, and why;
# - systemd 249: not offered (LoadCredentialEncrypted= needs 250);
# - systemd-creds not installed, and nftables.service inactive: both said;
# - k5net's names already there (the user, /etc/k5net-signer): said;
# - the WARN line when the key can't be sealed (no TPM; systemd 249), none with a TPM;
# - the signer key as a file, after T2 (the key file's rules): as T2 makes it, passed; at
#   0640, or a link in its place, or its folder not k5net-signer's, refused (exit 3); a
#   group-writable folder above the state (/var/lib), one k5net-signer owns, or before
#   T1 a world-writable /var, refused, naming the folder;
# - the sealed signer key's credential, after T1 sealed: root's and 0600, passed; at
#   0644 (systemd-creds' own mode), or k5net-signer's, refused (exit 3), naming it;
# - in every case that ran: the commands run are exactly the reading ones listed in the
#   script, and the stand-in root is the same after as before (nothing written).
# Results: one PASS or FAIL line per check, then `signer-host-check-test: PASSED` or
# `FAILED`; exit 0 only if every check passed.
set -u
umask 022
here=$(cd "$(dirname "$0")" && pwd)
CHECK="$here/../signer-host-check.sh"
[ -f "$CHECK" ] || { echo "signer-host-check-test: no $CHECK"; exit 1; }
W=$(mktemp -d "${TMPDIR:-/tmp}/k5chk.XXXXXX") || exit 1
trap 'rm -rf "$W"' EXIT
fails=0
pass() { echo "PASS $*"; }
failc() { echo "FAIL $*"; fails=$((fails + 1)); }

# A case's stand-in root and stubs: $1 the case; the rest, KEY=VALUE choices:
# uid, tpm (yes/no), has (the first line systemd-creds has-tpm2 prints, or "none" for not
# installed), sd (systemd's version), nft (active/inactive), ss (yes/no), k5 (yes/no),
# key (none; good: the signer key as T2 makes it unsealed; 0640: the same at mode 0640;
# link: a link in its place), wr (a folder to make group- or world-writable: its mode
# after a colon, as /var/lib:0775), sown (a folder above the state that k5net-signer
# owns, as /var/lib), cred (none; good: the sealed key's credential, root's, 0600; a mode,
# as 0644: the same at that mode; theirs: the same, 0600 but k5net-signer's).
#
# The owners: this test can't give files to anyone else, so the stand-in root's owner
# (this test's user) plays root, and the user k5net-signer is uid 990: a stand-in `ls`
# runs the system's and gives uid 990 for the paths in the case's `owners` file (the
# key, its folder and the state folder when there is a key, `sown`, and the credential
# when cred=theirs).
setup() {
    c=$1
    shift
    uid=0 tpm=yes has=yes sd=255 nft=active ss=yes k5=no key=none wr= sown= cred=none
    for kv in "$@"; do eval "$kv"; done
    R="$W/$c/root"
    S="$W/$c/stubs"
    L="$W/$c/ran"
    mkdir -p "$R/etc" "$R/dev" "$R/var/lib" "$S"
    : >"$L"
    printf 'PRETTY_NAME="Stand-in Linux 24.04"\nVERSION_ID="24.04"\nID=standin\n' >"$R/etc/os-release"
    echo "table inet filter" >"$R/etc/nftables.conf"
    if [ "$tpm" = yes ]; then
        : >"$R/dev/tpm0"
        : >"$R/dev/tpmrm0"
        mkdir -p "$R/sys/class/tpm/tpm0"
        echo 2 >"$R/sys/class/tpm/tpm0/tpm_version_major"
    fi
    if [ "$k5" = yes ]; then mkdir -p "$R/etc/k5net-signer"; fi
    if [ "$key" != none ]; then
        install -d -m 0700 "$R/var/lib/k5net-signer" "$R/var/lib/k5net-signer/keys"
        if [ "$key" = link ]; then
            ln -s /dev/null "$R/var/lib/k5net-signer/keys/signer-key"
        else
            printf 'stand-in key' >"$R/var/lib/k5net-signer/keys/signer-key"
            chmod "$( [ "$key" = good ] && echo 0600 || echo "$key")" "$R/var/lib/k5net-signer/keys/signer-key"
        fi
    fi
    if [ "$cred" != none ]; then
        install -d -m 0700 "$R/etc/k5net-signer-credstore"
        printf 'stand-in credential' >"$R/etc/k5net-signer-credstore/signer-key.cred"
        case "$cred" in good | theirs) cm=0600 ;; *) cm=$cred ;; esac
        chmod "$cm" "$R/etc/k5net-signer-credstore/signer-key.cred"
    fi
    if [ -n "$wr" ]; then chmod "${wr#*:}" "$R${wr%:*}"; fi
    : >"$W/$c/owners"
    if [ "$key" != none ]; then
        for f in /var/lib/k5net-signer/keys/signer-key /var/lib/k5net-signer/keys /var/lib/k5net-signer; do
            echo "$R$f 990" >>"$W/$c/owners"
        done
    fi
    [ -z "$sown" ] || echo "$R$sown 990" >>"$W/$c/owners"
    [ "$cred" != theirs ] || echo "$R/etc/k5net-signer-credstore/signer-key.cred 990" >>"$W/$c/owners"
    { printf '#!/bin/sh
out=$(%s "$@") || exit $?
for a in "$@"; do p=$a; done
u=
' "$(command -v ls)"
      printf 'while read -r q v; do [ "$q" = "$p" ] && u=$v; done <"%s"
' "$W/$c/owners"
      printf '[ -n "$u" ] || { echo "$out"; exit 0; }
set -- $out
m=$1 n=$2
shift 3
echo "$m $n $u $*"
'; } >"$S/ls"
    chmod 0755 "$S/ls"
    for t in sed grep head cat; do ln -s "$(command -v "$t")" "$S/$t"; done
    stub() { # name body
        { printf '#!/bin/sh\necho "%s $*" >>"%s"\n' "$1" "$L"; printf '%s\n' "$2"; } >"$S/$1"
        chmod 0755 "$S/$1"
    }
    stub id "echo $uid"
    stub uname 'echo "Linux 6.8.0-test x86_64"'
    stub systemctl "case \"\$1\" in
--version) echo 'systemd $sd ($sd.4-1standin)'; echo '+PAM +TPM2' ;;
is-enabled) [ \"$nft\" = active ] && echo enabled || echo disabled ;;
is-active) echo $nft ;;
*) echo \"unexpected systemctl \$*\" >&2; exit 9 ;;
esac"
    [ "$ss" = no ] || stub ss 'echo "Netid State  Local Address:Port Process"; echo "tcp   LISTEN 0.0.0.0:22 users:((\"sshd\",pid=1,fd=3))"'
    stub nft 'printf "table inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t\tct state established,related accept\n\t\ttcp dport 22 accept\n\t}\n}\n"'
    stub iptables-save 'echo "# iptables-save: nft backend, empty"'
    [ "$has" = none ] || stub systemd-creds "echo $has; echo '+firmware'; echo '+driver'; [ $has = yes ]"
    if [ "$key" != none ] || [ -n "$sown" ] || [ "$cred" != none ]; then
        stub getent 'echo "k5net-signer:x:990:990::/nonexistent:/usr/sbin/nologin"'
    elif [ "$k5" = yes ]; then
        stub getent 'echo "k5net-signer:x:990:990::/nonexistent:/usr/sbin/nologin"'
    else
        stub getent 'exit 2'
    fi
    (cd "$R" && find . | LC_ALL=C sort) >"$W/$c/before"
}

# Runs the check for the case set up last; its output in $W/$c/out, its exit in $st.
run() {
    K5NET_CHECK_ROOT="$R" K5NET_CHECK_STUBS="$S" sh "$CHECK" >"$W/$c/out" 2>&1
    st=$?
}

has_line() { grep -qF -- "$2" "$W/$1/out"; }
expect() { # case what text
    if has_line "$1" "$3"; then pass "$1: $2"; else failc "$1: $2: no line with '$3'"; sed 's/^/    /' "$W/$1/out" | head -60; fi
}

# What it ran: each recorded command is one of the reading ones, and its writes none.
ran_only_reads() {
    bad=$(sed 's/ *$//' "$L" | grep -vxE 'id -u|uname -srm|systemctl --version|systemctl is-enabled nftables.service|systemctl is-active nftables.service|ss -lntup|nft list ruleset|iptables-save|ip6tables-save|ufw status verbose|systemd-creds has-tpm2|getent passwd k5net-signer')
    if [ -z "$bad" ]; then pass "$c: ran only the reading commands ($(wc -l <"$L" | tr -d ' ') runs)"; else failc "$c: ran: $bad"; fi
    (cd "$R" && find . | LC_ALL=C sort) >"$W/$c/after"
    if cmp -s "$W/$c/before" "$W/$c/after"; then pass "$c: the stand-in root unchanged"; else failc "$c: wrote: $(diff "$W/$c/before" "$W/$c/after" | head -5)"; fi
}

echo "== not root"
setup notroot uid=1000
run
if [ "$st" = 2 ] && has_line notroot "run it as root"; then pass "notroot: refused (exit 2)"; else failc "notroot: exit $st"; cat "$W/notroot/out"; fi
if [ "$(cat "$L")" = "id -u" ]; then pass "notroot: ran nothing but id -u"; else failc "notroot: ran $(cat "$L")"; fi

echo "== the test variables"
for v in "K5NET_CHECK_ROOT=/ K5NET_CHECK_STUBS=$S" "K5NET_CHECK_ROOT=rel K5NET_CHECK_STUBS=$S" "K5NET_CHECK_STUBS=$S"; do
    env -u K5NET_CHECK_ROOT -u K5NET_CHECK_STUBS $v sh "$CHECK" >"$W/vars" 2>&1
    st=$?
    if [ "$st" = 2 ]; then pass "refused: ${v%% *} (exit 2)"; else failc "${v%% *}: exit $st"; cat "$W/vars"; fi
done

echo "== ss not installed"
setup noss ss=no
run
if [ "$st" = 1 ] && has_line noss "not installed: ss"; then pass "noss: exit 1, and says so"; else failc "noss: exit $st"; cat "$W/noss/out"; fi

echo "== a host with a TPM, systemd 255, nftables active"
setup good
run
[ "$st" = 0 ] && pass "good: exit 0" || failc "good: exit $st"
for s in "== 1. the system" "== 2. what listens (ss -lntup)" "== 3. the inbound firewall" "== 4. sealing the signer key (T1, T2)" "== 5. k5net's names on this host"; do
    expect good "the section '$s'" "$s"
done
expect good "the distribution" 'PRETTY_NAME="Stand-in Linux 24.04"'
expect good "systemd's version" "systemd: 255"
expect good "ss's output passed through" 'tcp   LISTEN 0.0.0.0:22 users:(("sshd",pid=1,fd=3))'
expect good "nft's ruleset passed through" "ct state established,related accept"
expect good "iptables-save run where installed" "# iptables-save: nft backend, empty"
expect good "ip6tables-save not installed, said" "ip6tables-save: ip6tables-save is not installed"
expect good "the TPM device" "/dev/tpmrm0: there"
expect good "the TPM's version" "/sys/class/tpm/tpm0/tpm_version_major: 2"
expect good "has-tpm2's lines" "systemd-creds has-tpm2: yes"
expect good "the input hook named" "type filter hook input priority filter; policy drop;"
expect good "nftables enabled and active" "check: firewall: nftables.service enabled and active"
expect good "sealing offered" "check: sealing: offered (a TPM, systemd-creds, systemd 255)"
expect good "nothing of k5net" "check: k5net: nothing of the signer's here yet"
expect good "the folders above the signer's state" "check: key folders: /var/lib and every folder above it are root's alone, none group- or world-writable"
if has_line good "WARN signer key NOT sealed"; then failc "good: a WARN with a TPM"; else pass "good: no WARN, with a TPM"; fi
ran_only_reads

echo "== no TPM"
setup notpm tpm=no has=no
run
expect notpm "no device" "/dev/tpm0: not there"
expect notpm "not offered, and why" "check: sealing: not offered (no TPM device; systemd-creds has-tpm2 says no)"
expect notpm "the WARN line" "WARN signer key NOT sealed: this host has no TPM; keep it on full-disk encryption"
ran_only_reads

echo "== systemd 249"
setup old sd=249
run
expect old "not offered for systemd 249" "check: sealing: not offered (systemd 249 (LoadCredentialEncrypted= needs 250))"
expect old "the WARN line" "WARN signer key NOT sealed: systemd 249 (LoadCredentialEncrypted= needs 250); keep it on full-disk encryption"
ran_only_reads

echo "== no systemd-creds, nftables inactive"
setup nocreds has=none nft=inactive
run
expect nocreds "systemd-creds not installed" "systemd-creds: not installed"
expect nocreds "not offered" "check: sealing: not offered (no systemd-creds)"
expect nocreds "nftables said" "check: firewall: nftables.service is not enabled and active (enabled=disabled active=inactive)"
ran_only_reads

echo "== k5net's names already there"
setup there k5=yes
run
expect there "the user" "the user k5net-signer: there"
expect there "said" "check: k5net: already here: user /etc/k5net-signer"
ran_only_reads

echo "== after T2, the key a file (no TPM)"
setup keygood tpm=no has=no key=good
run
[ "$st" = 0 ] && pass "keygood: exit 0" || failc "keygood: exit $st"
expect keygood "the key file" "check: signer key: k5net-signer's, 0600, in its 0700 folders"
expect keygood "the folders above" "check: key folders: /var/lib and every folder above it are root's alone, none group- or world-writable"
ran_only_reads

echo "== the key at 0640"
setup keymode tpm=no has=no key=0640
run
[ "$st" = 3 ] && pass "keymode: refused (exit 3)" || failc "keymode: exit $st"
expect keymode "said" "check: signer key: REFUSED: /var/lib/k5net-signer/keys/signer-key is -rw-r-----"
ran_only_reads

echo "== a link for the key"
setup keylink tpm=no has=no key=link
run
[ "$st" = 3 ] && pass "keylink: refused (exit 3)" || failc "keylink: exit $st"
expect keylink "said" "is a link: the key is a plain file"

echo "== a group-writable folder above the key's"
setup wparent tpm=no has=no key=good wr=/var/lib:0775
run
[ "$st" = 3 ] && pass "wparent: refused (exit 3)" || failc "wparent: exit $st"
expect wparent "the folder named" "check: key folders: REFUSED: /var/lib is group- or world-writable (drwxrwxr-x)"
ran_only_reads

echo "== a folder above the state that k5net-signer owns"
setup sparent tpm=no has=no key=good sown=/var/lib
run
[ "$st" = 3 ] && pass "sparent: refused (exit 3)" || failc "sparent: exit $st"
expect sparent "the folder named" "check: key folders: REFUSED: /var/lib is owned by uid 990, not root"
ran_only_reads

echo "== the key's folder not k5net-signer's"
setup kfolder tpm=no has=no key=good
grep -v "/keys 990$" "$W/kfolder/owners" >"$W/kfolder/o2" && mv "$W/kfolder/o2" "$W/kfolder/owners"
run
[ "$st" = 3 ] && pass "kfolder: refused (exit 3)" || failc "kfolder: exit $st"
expect kfolder "said" "/var/lib/k5net-signer/keys is owned by uid"

echo "== before T1, a world-writable /var"
setup wvar wr=/var:0757
run
[ "$st" = 3 ] && pass "wvar: refused (exit 3)" || failc "wvar: exit $st"
expect wvar "the folder named" "check: key folders: REFUSED: /var is group- or world-writable (drwxr-xrwx)"
ran_only_reads

echo "== after T1 sealed, the credential root's and 0600"
setup credgood cred=good
run
[ "$st" = 0 ] && pass "credgood: exit 0" || failc "credgood: exit $st"
expect credgood "the credential" "check: signer credential: /etc/k5net-signer-credstore/signer-key.cred is root's, 0600"
expect credgood "the folders above" "check: key folders: /var/lib and every folder above it are root's alone, none group- or world-writable"
if has_line credgood "REFUSED"; then failc "credgood: a REFUSED line"; else pass "credgood: nothing refused"; fi
ran_only_reads

echo "== the credential at 0644"
setup credmode cred=0644
run
[ "$st" = 3 ] && pass "credmode: refused (exit 3)" || failc "credmode: exit $st"
expect credmode "said" "check: signer credential: REFUSED: /etc/k5net-signer-credstore/signer-key.cred is -rw-r--r--: the sealed signer key's credential is mode 0600"
expect credmode "the folders still pass" "check: key folders: /var/lib and every folder above it are root's alone, none group- or world-writable"
ran_only_reads

echo "== the credential not root's"
setup credown cred=theirs
run
[ "$st" = 3 ] && pass "credown: refused (exit 3)" || failc "credown: exit $st"
expect credown "said" "check: signer credential: REFUSED: /etc/k5net-signer-credstore/signer-key.cred is owned by uid 990, not root"
ran_only_reads

if [ "$fails" = 0 ]; then echo "signer-host-check-test: PASSED"; exit 0; fi
echo "signer-host-check-test: FAILED ($fails)"
exit 1
