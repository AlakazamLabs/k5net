> Experimental. K5P is a new protocol that has not had an outside security review. Don't rely on it to protect anything that matters until it has.

# Installing and removing the k5net daemon

Instructions only. Nothing in this repository installs anything by itself: no
installer, no package hook. The one exception is the scripts of the v0.0.1 test pair in
`dist/v0.0.1/` (a Mac and a Linux machine), which a person runs by hand from that
folder's run sheet; its FOOTPRINT.md lists everything they add, and their `uninstall`
removes it. Rollout is our own machines only, in the design's order, one
stage at a time and only after the owner's go. The daemon gets its peers from
the network's signed roster (the control plane). A network is made with `k5net network`
(below, "Making a test network"); a machine that is not in its first entry joins with
`k5net join`. A development build with the `dev-static-peers` feature can still read a
static-peer file instead (a release build refuses that feature).

The files:

- `k5net` and `k5net-ctl`, the binaries (`k5net <command>` is the same as `k5net-ctl
  <command>`);
- `src/units/k5net.service`, the systemd unit (Linux);
- `src/units/dev.k5net.daemon.plist`, the LaunchDaemon (macOS);
- `/etc/k5net/k5net.conf`, the configuration (`src/config.rs` documents every setting).

## The configuration

```text
network-id <64 hex digits>
address 198.18.0.1
address 2001:2:0:5::1
mesh 198.18.0.0/16
mesh 2001:2:0:5::/64
listen 0.0.0.0:51820
listen [::]:51820
metrics 127.0.0.1:9455
```

`metrics` is off unless set, and only a loopback address is accepted. Check a file
before using it: `sudo k5net run --config /etc/k5net/k5net.conf` refuses a bad one with
its line number and exits 2 before it touches anything.

**A host that forwards IP packets** between its interfaces (`net.ipv4.ip_forward` or
`net.ipv6.conf.all.forwarding` on Linux, `net.inet.ip.forwarding` or
`net.inet6.ip6.forwarding` on macOS) does not get the tunnel: `up` refuses and says which
switch is on (`spec/k5net-policy-v1.md` §3.3). The daemon only reads the switches. A
host that must forward (a router) can have the tunnel with `allow-forwarding-host yes`
in the configuration; it then comes up with a warning in the log (`host-forwards`).

## Linux (systemd)

Install, as root:

```sh
# The program in a version directory of its own; `current` names the one that runs
# (the service starts it there, never through /usr/local/bin); /usr/local/bin/k5net is a
# link for a person's shell. `k5net upgrade` adds versions beside it.
v=$(./k5net version | cut -d" " -f2)
install -d -m 0755 /usr/local/lib/k5net /usr/local/lib/k5net/$v
install -m 0755 k5net k5net-ctl /usr/local/lib/k5net/$v/
ln -s /usr/local/lib/k5net/$v /usr/local/lib/k5net/current
ln -s /usr/local/lib/k5net/current/k5net /usr/local/lib/k5net/current/k5net-ctl /usr/local/bin/
install -d -m 0700 /etc/k5net
install -m 0600 k5net.conf /etc/k5net/k5net.conf
install -m 0644 k5net.service /etc/systemd/system/k5net.service
install -m 0644 journald@k5net.conf /etc/systemd/journald@k5net.conf
systemctl daemon-reload
systemctl enable --now k5net.service
k5net doctor
```

The unit makes `/run/k5net` (the control socket's directory) and `/var/lib/k5net` (the
key), both 0700. The key is made there on the first start, on this machine; it never
leaves it. Logs: `journalctl --namespace=k5net -u k5net`, in a journal namespace of
their own that keeps them 7 days (`journald@k5net.conf`, installed as
`/etc/systemd/journald@k5net.conf`).

It also makes `/run/k5net-app`, the app's socket's directory, which the daemon opens to
0755: that socket (`user-socket`) is mode 0666, and the daemon admits on it only the user
at the console (seat0's active session), by the kernel's record of each caller. With
nobody at the console it admits nobody. It gives the machine's status and switches its
tunnel off and on (`up`, `down`), nothing else; "off" lasts until the daemon next starts.
`app-switch no` keeps the switch for root; `user-socket off` turns the socket off.

**It is a system service, and it needs nobody present** (unattended
recovery). `enable` puts it in `multi-user.target`, so it starts at every boot before
anyone logs in, and `Restart=on-failure` with no start limit (`StartLimitIntervalSec=0`)
brings it back after any failure, however often. Its keys are files in its state
directory; it reads nothing from a home directory (`ProtectHome=yes`), a user's session
or a desktop keyring, and asks for no passphrase, token or click at start.

What the unit allows: `CAP_NET_ADMIN` and `CAP_NET_BIND_SERVICE` at most
(`CapabilityBoundingSet`), `NoNewPrivileges`, a read-only system (`ProtectSystem=strict`)
but for its own state and runtime directories, no home directories, `/dev/net/tun` and no
other device, the address families it uses, and the system calls of `@system-service`.
The daemon narrows itself further at start: `CAP_NET_ADMIN` only, plus
`CAP_NET_BIND_SERVICE` only if a configured port is below 1024 (`src/privileges.rs`).

Remove, as root:

```sh
systemctl disable --now k5net.service
rm /etc/systemd/system/k5net.service
systemctl daemon-reload
rm -r /usr/local/bin/k5net /usr/local/bin/k5net-ctl /usr/local/lib/k5net
# The log and its namespace:
systemctl stop systemd-journald@k5net.service systemd-journald@k5net.socket \
  systemd-journald-varlink@k5net.socket
rm -r /etc/systemd/journald@k5net.conf /var/log/journal/*.k5net
# Only to forget this machine for good (its key goes with it):
rm -r /etc/k5net /var/lib/k5net
```

Stopping the service takes the tunnel down first: the interface and its routes are
removed and checked gone (`k5net-ctl down` does the same without stopping the daemon).

## macOS (launchd)

Install, as root:

```sh
# The program in a version directory of its own; `current` names the one that runs
# (the service starts it there, never through /usr/local/bin); /usr/local/bin/k5net is a
# link for a person's shell. `k5net upgrade` adds versions beside it.
v=$(./k5net version | cut -d" " -f2)
install -d -m 0755 /usr/local/lib/k5net /usr/local/lib/k5net/$v
install -m 0755 k5net k5net-ctl /usr/local/lib/k5net/$v/
ln -s /usr/local/lib/k5net/$v /usr/local/lib/k5net/current
ln -s /usr/local/lib/k5net/current/k5net /usr/local/lib/k5net/current/k5net-ctl /usr/local/bin/
install -d -m 0700 /etc/k5net
install -m 0600 k5net.conf /etc/k5net/k5net.conf   # with `log-file /var/log/k5net/k5net.log`
install -d -m 0755 -o root -g wheel /var/log/k5net
install -m 0644 -o root -g wheel k5net.newsyslog.conf /etc/newsyslog.d/k5net.conf
# The property list staged beside the program, not where launchd looks: launchd starts
# whatever is in /Library/LaunchDaemons at every boot, and the machine has no network yet.
install -m 0644 -o root -g wheel dev.k5net.daemon.plist /usr/local/lib/k5net/$v/
```

Start it, as root, only once the machine has its network (`k5net network start`, or at
the join): from here on launchd starts it at every boot.

```sh
install -m 0644 -o root -g wheel /usr/local/lib/k5net/current/dev.k5net.daemon.plist /Library/LaunchDaemons/
launchctl bootstrap system /Library/LaunchDaemons/dev.k5net.daemon.plist
k5net doctor
```

Before that, a reboot starts nothing. `k5net doctor` warns (`boot`) on a Mac whose
property list is in `/Library/LaunchDaemons` while the machine has no roster yet.

The key is made in `/var/db/k5net` on the first start; the control socket is
`/var/run/k5net/k5net.sock`, and the app's socket
`/var/run/k5net-app/k5net.sock` (mode 0666, admitting only the user who owns
`/dev/console`, by the kernel's record of each caller). Logs, one structured line per event:
`/var/log/k5net/k5net.log` (the configuration's `log-file`), rotated each midnight by
newsyslog and kept 7 days (`k5net.newsyslog.conf`, installed as
`/etc/newsyslog.d/k5net.conf`). `KeepAlive` restarts the daemon if it fails, not after a clean
stop.

**It is a LaunchDaemon, not a LaunchAgent, and it needs nobody present**
(unattended recovery). In `/Library/LaunchDaemons` with `RunAtLoad`, launchd starts it at
every boot as root, before anyone logs in, and `KeepAlive` brings it back after a failure.
Its keys are files in `/var/db/k5net`; it reads nothing from a user's keychain, home
directory or login session, and asks for no passphrase, token or click at start. (A Mac
with FileVault on stops at its pre-boot unlock screen after a power loss, before launchd
runs at all: a machine that must come back alone has FileVault off, with the risk that
brings.)

Remove, as root:

```sh
launchctl bootout system/dev.k5net.daemon
rm /Library/LaunchDaemons/dev.k5net.daemon.plist /etc/newsyslog.d/k5net.conf
rm -r /usr/local/bin/k5net /usr/local/bin/k5net-ctl /usr/local/lib/k5net
rm -r /var/log/k5net
# Only to forget this machine for good (its key goes with it):
rm -r /etc/k5net /var/db/k5net
```

On macOS, started with `--user _k5net` (the shipped property list; make the user first
with the package's `k5net-macos-user.sh add`), the daemon splits: a root helper opens the
utun and changes the mesh's routes, and refuses anything else, and the rest runs as
`_k5net`. Without `--user` it keeps root for its life. It runs
one lane (a utun is one queue).

## After either

`k5net status`, `k5net ping <peer>`, `k5net doctor`, `k5net trace <peer>` and
`k5net connect <peer>` (a handshake now, not waiting for the back-off) talk to the
daemon through its root-only socket; each has `--json` and exits non-zero on failure.
`k5net down` and `k5net up` take the tunnel down and bring it back without restarting
the daemon. The key file keeps the pair keys this machine shares with each peer beside
its own key (version 2 of the file, written whole and atomically at each change), so a
daemon that restarts comes back with one normal handshake. A key file restored from an
older backup holds pair keys the peers no longer have: the first session with each is
then restricted, and K5P recovers it (`spec/k5p-v1.md` §8.4). Losing the file is a new
machine.

## Making a test network

Only a test network can be made today: its approvals are made with token **key files**
on the admin's machine, a stand-in for the approver devices a real network has,
which come later. Every tool that signs with a key file says so on its first line,
and refuses on a machine whose state directory does not carry the test-network mark
that `k5net network cosign` and `k5net network start` write. `src/tools/` documents each
tool; `k5net network help` prints the steps. In short, with each machine's daemon
installed but not started:

1. On every machine of the first entry (the hubs, the signer host, the admin
   machines): `k5net key` (`k5net key --signer` on the signer host), then
   `k5net network record <file>`, and carry the record (public keys only) to the
   admin's machine.
2. On the admin's machine: `k5net network token <file>` for each token (2 to 6),
   `k5net network standby <key-file> <public-file>`, a `network.conf` naming the
   records, tokens, hubs (with each hub's tunnel addresses, `hub-address`: no roster
   holds them) and members (`src/tools/network.rs` lists its settings, and it must say
   `test-network yes`), then
   `k5net network create network.conf --token <file>…`: entry 0, approved by every
   token. It prints the network id: each machine's configuration says
   `network-id <it>`.
3. On the signer host: `k5net network cosign <name>.entry0.approved`: the co-signature,
   and the signer's start-up state (its roster, time 0 and an empty signer record, so
   it starts as a signer that has signed nothing, with no lost-record alarm).
4. On each hub and admin machine: `k5net network start <the co-signed entry 0>`.
5. Start every daemon. A new machine then joins: `k5net add <name> --network
   network.conf …` on an admin machine makes the invite, its code and its join line,
   at addresses that no machine of the roster or of `network.conf` has; the signer host's `k5net cosign-invite`
   co-signs the invite; `k5net invite issue` sends it; `k5net join <line-file>` on the
   new machine; the two CHECK CODEs compared; `k5net invite decide … yes <file>`;
   `k5net approve <file> --token …` (twice: once to see, once with `--confirm`); and
   `k5net publish 23` the `.submit` file it writes.

`k5net approve remove <name>` and `k5net approve leases <kind>=<seconds>` build a
removal and a lease change on the admin machine's own head the same way.

**Where the files go.** The files given to `invite issue`, `cosign-invite` and the
approver must be inside the state directory (`/var/lib/k5net` on Linux, `/var/db/k5net`
on macOS; a `desk` directory there, say): the daemon reads and writes them itself, and
the service's sandbox hides `/home` and `/tmp` from it (`ProtectHome`, `PrivateTmp` in
the unit). Those commands refuse a path outside it, with that reason, before they do
anything. Keep the join line, `invite decide`'s file and the file `publish` sends there
too: the daemon reads and writes them as well.
`crates/k5-net/NETWORK-HOST.md` runs all of this with the release binaries on a lent
Linux machine, in network namespaces.
