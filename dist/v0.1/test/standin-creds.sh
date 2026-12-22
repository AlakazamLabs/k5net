#!/bin/sh
# Writes a stand-in `systemd-creds` for the tests (sealed-key-test.sh,
# remove-destdir-test.sh), where there is no TPM and no root:
#
#   sh dist/v0.1/test/standin-creds.sh <bin dir> <log dir> <control dir>
#
# makes <bin dir>/systemd-creds, which takes exactly the two forms k5net uses:
#
#   systemd-creds encrypt --with-key=host+tpm2 --tpm2-pcrs= --name=signer-key - -
#   systemd-creds decrypt --name=signer-key <in> -
#
# and refuses any other (exit 9), an output file named to `encrypt` among them: k5net
# writes the credential itself, mode 0600 from the start (systemd-creds makes its own
# file 0644). `encrypt` reads the key on its standard input and writes on its standard
# output a header line and the bytes turned by 128 (no byte of the key is kept as it
# is); `decrypt` turns them back onto its standard output. Every run appends
# its arguments to <log dir>/argv and its whole environment to <log dir>/env, so a test
# can look there for the key. In <control dir>: a file `fail-encrypt` or `fail-decrypt`
# makes that form fail as systemd-creds does when the TPM or host key won't serve
# (exit 1, a message); `wrong` makes `encrypt` seal another key (the version byte and a
# seed of zeros) in place of what it was given.
set -eu
bin=${1:?the bin dir}
log=${2:?the log dir}
ctl=${3:?the control dir}
mkdir -p "$bin" "$log" "$ctl"
cat >"$bin/systemd-creds" <<EOF
#!/bin/sh
LC_ALL=C
export LC_ALL
{ printf 'ARGV'; for a in "\$@"; do printf ' [%s]' "\$a"; done; echo; } >>"$log/argv"
{ env; echo '----'; } >>"$log/env"
turn() { tr '\\000-\\377' '\\200-\\377\\000-\\177'; }
back() { tr '\\200-\\377\\000-\\177' '\\000-\\377'; }
if [ \$# = 6 ] && [ "\$1" = encrypt ] && [ "\$2" = --with-key=host+tpm2 ] && [ "\$3" = --tpm2-pcrs= ] && [ "\$4" = --name=signer-key ] && [ "\$5" = - ] && [ "\$6" = - ]; then
    if [ -e "$ctl/fail-encrypt" ]; then
        cat >/dev/null
        echo "Failed to determine local credential key: No such device (stand-in)" >&2
        exit 1
    fi
    if [ -e "$ctl/wrong" ]; then
        cat >/dev/null
        echo STANDIN-SEALED; { printf '\\001'; head -c 32 /dev/zero; } | turn
    else
        echo STANDIN-SEALED; turn
    fi
    exit 0
fi
if [ \$# = 4 ] && [ "\$1" = decrypt ] && [ "\$2" = --name=signer-key ] && [ "\$4" = - ]; then
    if [ -e "$ctl/fail-decrypt" ]; then
        echo "Failed to decrypt the credential: the TPM2 or host key doesn't match (stand-in)" >&2
        exit 1
    fi
    [ "\$(head -n 1 "\$3")" = STANDIN-SEALED ] || { echo "\$3: not a stand-in credential" >&2; exit 1; }
    tail -n +2 "\$3" | back
    exit 0
fi
echo "stand-in systemd-creds: unexpected arguments: \$*" >&2
exit 9
EOF
chmod 0755 "$bin/systemd-creds"
