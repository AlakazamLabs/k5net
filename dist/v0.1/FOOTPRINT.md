> Experimental. K5P is a new protocol that has not had an outside security review. Don't rely on it to protect anything that matters until it has.

# k5net v0.1 bring-up: what it adds to each machine

The **release build** of `k5net` (`cargo build --release --locked -p k5-net --bin k5net`:
no `dev-static-peers`, every peer from the network's signed roster), on five machines:
two hubs, a signer host, an admin machine and one member (RUN-SHEET.md). Nothing is
added by a script: every change is a command of the run sheet. Step F1 removes every
item listed here with one command, the package's `k5net-remove` (`sudo sh k5net-remove
--yes`), and checks it gone (F2: `sudo sh k5net-remove --check`).

Values in angle brackets are the run sheet's placeholders. `<DESK>` is
`/var/lib/k5net/desk` on Linux and `/var/db/k5net/desk` on macOS.

## Files and directories

**Linux** (HUB-A, HUB-B, SIGNER; ADMIN and MEMBER if they are Linux machines):

| Path | Mode | Made by (step) | What | Removed by |
|---|---|---|---|---|
| `/usr/local/lib/k5net/` | 0755 root | B1 | the program's versions, each in `<VERSION>/` (0755 root, `k5net` 0755 root: daemon, command line and the test network's tools), never written over; `k5net upgrade` adds one beside the other | F1 |
| `/usr/local/lib/k5net/current` | link, root | B1; `k5net upgrade` | the version that runs: the service units start `current/k5net` | F1 |
| `/usr/local/lib/k5net/previous`, `upgrade.lock` | link, root; 0600 root | `k5net upgrade` | the version before `current` (a rollback's target); the lock one upgrade holds | F1 |
| `/usr/local/bin/k5net` | link, root | B1 | to `current/k5net`, for a person's shell (the services never start it from here) | F1 |
| `/var/log/k5net/upgrade.log` | 0644 root | `k5net upgrade` (U1 to U3) | one line for each install, adopt, upgrade and its outcome | F1 (with `/var/log/k5net`) |
| the transient unit `k5net-upgrade-watch` | systemd's, gone when it ends (`--collect`) | `k5net upgrade` (U2) | the watcher, run from the version before | ends by itself |
| `/etc/k5net/` | 0700 root | B1 | | F1 |
| `/etc/k5net/k5net.conf` | 0600 | B1, C4 (the network id) | the configuration | F1 |
| `/etc/systemd/system/k5net.service` | 0644 | B1 (the shipped unit, byte for byte) | | F1 |
| `/etc/systemd/system/multi-user.target.wants/k5net.service` | symlink | D1, E4 (`systemctl enable`) | | F1 (`disable`) |
| `/etc/systemd/system/k5net-hosts.path`, `k5net-hosts.service` (and the path unit's `multi-user.target.wants` link) | 0644 | B1 (the shipped units, byte for byte; `systemctl enable --now k5net-hosts.path`) | the machines' names: when the daemon writes its block, the root oneshot judges it and puts it in `/etc/hosts` (it can write `/etc` and nothing else; no network, no capability) | F1 |
| `/run/k5net/hosts.block` | 0600 root, in the daemon's 0700 runtime directory | the daemon, at each change of the roster's members | the rendered names block, read by `k5net-hosts.service` as untrusted | F1 (with `/run/k5net`) |
| `/etc/hosts`: the lines from `# BEGIN k5net (managed by k5net: do not edit between these lines)` to `# END k5net` (Linux and macOS) | the file's own mode and owner, kept | Linux: `k5net-hosts.service`; macOS: the root helper; both at each change of the roster's members | `<name>.k5net` for each member's tunnel IPv4 and IPv6; no other line of the file is changed, and no resolver is configured | F1 (`k5net hosts-remove`: the block alone, every other byte kept) |
| `/var/lib/k5net/` | 0700 root | B1 | the state directory | F1 |
| `/var/lib/k5net/keys/device-key` | 0600 | B2 (`k5net key`) | the device key: signs this machine's requests and passes | F1 |
| `/var/lib/k5net/keys/device-key-next` | 0600 | K3 (`k5net key --device --next`) | the device key that replaces this one, until the entry naming it is applied and the daemon makes it `device-key` | F1 |
| `/var/lib/k5net/keys/signer-key` | 0600 | B2, SIGNER only (`--signer`) | the active signer key: co-signs entries and invites, signs heartbeats | F1 |
| `/var/lib/k5net/key` | 0600 | B2 | the K5P key file: the static key, the KEM key, and the pair keys the daemon adds per peer; while a rotation is pending (K1), the next static and KEM keys beside the current ones | F1 |
| `/var/lib/k5net/state`, `top`, `est`, `test-network` | 0600 | C5 or C6 (`network cosign`, `network start`), E6 on MEMBER (the join) | the roster, the lease clock, the test network's mark (on a test network only: never on a real network's machines, section R); rewritten by the daemon | F1 |
| `/var/lib/k5net/signer-time`, `signer-record` | 0600 | C5, SIGNER only | the signer's time and its record of what it signed | F1 |
| `/var/lib/k5net/fetch-*` | 0600 | the daemon, while it fetches a large entry; deleted at each start | | F1 |
| `/var/lib/k5net/binding` | 0600 | the daemon, while this machine's own rotation is pending (K1) | the binding's public keys, the body last signed, the signer's last answer and the wait it set; deleted when the rotation ends | F1 |
| `/var/lib/k5net/suspensions-arrived` | 0600 | the daemon, while a suspension is in force | when each notice in force arrived here, for `k5net status`; deleted with the last one | F1 |
| `/var/lib/k5net/k5net-suspend-*.notice`, `.partial` | 0600 | `k5net suspend`, on the approver's machine | the notice (no key in it), to carry to another machine | F1 |
| `/var/lib/k5net/rotation-clock` | 0644 | the daemon, from its first start | the running time since this machine's last rotation, for `rotate-days` (K2) | F1 |
| `<DESK>/` and its files | 0700 / 0600 or 0644 | B1 and the steps that name it | below | F1 (with the state directory) |
| `/run/k5net/` and its control socket `k5net.sock` | 0700 | systemd (`RuntimeDirectory`), the daemon | `k5net status`, `doctor`… as root | systemd at stop; F1 if left |
| `/run/k5net-app/` and `k5net.sock` | 0755, socket 0666 | systemd, the daemon | the app's socket (status, and the tunnel's `up` and `down`): admits only the user at the console | systemd at stop; F1 if left |
| `/etc/systemd/journald@k5net.conf` | 0644 | B1 (and T1 on SIG; the shipped file, byte for byte) | the log's journal namespace: lines kept 7 days at most, 256 MB at most | F1 (T8 on SIG) |
| `/var/log/journal/<machine-id>.k5net/` | journald's | journald, at the daemon's first start (`LogNamespace=k5net`) | the log: the namespace's journal files | F1 (T8 on SIG) |

**macOS** (ADMIN and MEMBER, if Macs):

| Path | Mode | Made by (step) | Removed by |
|---|---|---|---|
| `/usr/local/lib/k5net/`, its `<VERSION>/` directories and `current` (and `previous`, `upgrade.lock` after an upgrade) | 0755 root:wheel; links | B1, `k5net upgrade` | F1 |
| `/usr/local/bin/k5net` | link to `current/k5net`, root:wheel | B1 | F1 |
| `/etc/k5net/` (`/private/etc/k5net`), `k5net.conf` | 0700, 0600 | B1, C4 | F1 |
| `/usr/local/lib/k5net/<VERSION>/dev.k5net.daemon.plist` | 0644 root:wheel | B1 (the shipped one, byte for byte; `k5net upgrade` puts each version's beside it): staged, where launchd never looks, so a reboot before D starts nothing | F1 (named, then with `/usr/local/lib/k5net`) |
| `/Library/LaunchDaemons/dev.k5net.daemon.plist` | 0644 root:wheel | D1, E4 on MEMBER (the staged copy, through `current`): from here launchd starts the daemon at every boot | F1 |
| the system user and group `_k5net` | hidden, no home (`/var/empty`), shell `/usr/bin/false`, no password, an id from 400 to 499 | B1 (`k5net-macos-user.sh add`) | F1 (`k5net-macos-user.sh remove`) |
| `/var/db/k5net/` and the same files as `/var/lib/k5net/` above | 0700, 0600, owned by `_k5net` from the daemon's first start | B1, B2, C6 or E6 | F1 |
| `<DESK>/` and its files | 0700 root (never given to `_k5net`) | B1 and the steps that name it | F1 |
| `/var/run/k5net/` and `k5net.sock` | 0700 `_k5net` | the daemon (made as root, then given to `_k5net`) | F1 |
| `/var/run/k5net-app/` and `k5net.sock` | 0755 `_k5net`, socket 0666 | the daemon | F1 |
| `/var/log/k5net/` | 0755 root:wheel | B1 | F1 |
| `/var/log/k5net/k5net.log` and `k5net.log.0.bz2` to `.5.bz2` | 0640 `_k5net` | the daemon (`log-file`), launchd; newsyslog each midnight (six older files kept: 7 days) | F1 |
| `/etc/newsyslog.d/k5net.conf` | 0644 root:wheel | B1 (the shipped `k5net.newsyslog.conf`, byte for byte) | F1 |
| `/var/run/k5net/k5net.pid` | 0644 `_k5net` | the daemon (with `log-file`: newsyslog's `SIGHUP` after a rotation) | the daemon at stop; F1 |
| `/var/db/k5net-approver/` (approver Macs of a real network only) | 0700 root, excluded from Time Machine when made (`tmutil addexclusion`, the sticky exclusion) | R1 (`k5net approver enroll`), or `k5net standby create` | **kept by F1**, which names it and says why; by hand only once the network no longer lists the key |
| `/var/db/k5net-approver/<APPROVER_NAME>.key`, `.record` (and `.new.key`, `.new.record` between R6's `--replace` and `promote`) | 0600 root, created new (never through a link, never over a file) | R1, R6 | as above. `.key` is **the approval key's handle**: the Secure Enclave's wrapped key, usable only by this Mac's Enclave and only after Touch ID; deleting it deletes the approval key |
| `/var/db/k5net-approver/standby.key`, `standby.public` (APPROVER-2 only: the Mac that holds the standby) | 0600 root, created new (never through a link, never over a file) | R1b (`k5net standby create`) | **kept by F1**, which names `standby.key` apart and says why. `standby.key` is **the standby signer key**, its seed sealed to a Secure Enclave key of its own that only Touch ID opens; deleting it destroys the standby key. `standby.public` is its public half only |

If `/usr/local/bin` did not exist before B1 (or on macOS `/Library/LaunchDaemons` before
D1), `install` makes it; note that in A2's output. `k5net-remove` leaves it (other programs
may use it): after F1, remove it by hand only if it is empty.

**The desk's files** (`<DESK>`), by machine:

| Machine | Files | Secret? |
|---|---|---|
| every machine of entry 0 | `<name>.record` (B3): its public keys | no |
| ADMIN | the records of HUB-A, HUB-B and SIGNER; `t1`, `t2` (C1): **the token key files**, 0600; `standby.key` (C1): **the standby signer key**, 0600; `standby.public`; `network.conf`; `lab.entry0.approved`, `lab.entry0`; `<MEMBER_NAME>.invite-request`, `.invite`, `.code` (**the join code**, 0600), `.join-line` (**the join line**, 0600, deleted at E6), `.add`, `.approved`, `.approved.submit`; at E8 `remove.approved*` | the four marked |
| SIGNER | `lab.entry0.approved`, `lab.entry0`; `<MEMBER_NAME>.invite-request`, `.invite` | no |
| HUB-A, HUB-B | `lab.entry0` | no |
| MEMBER | `<MEMBER_NAME>.join-line` (0600, deleted at E6) | **yes** |
| APPROVER-1, APPROVER-2 (a real network, section R) | `lab.entry0.unapproved`, `lab.entry0.partial`, `lab.entry0.approved` (R3, R4); each change's `.add` or body, `.partial`, `.approved`, `.approved.submit` (R5). No key: the approver's key is in `/var/db/k5net-approver` and its Enclave | no |

The daemon's log lines go to a journal namespace of their own on Linux (`journalctl
--namespace=k5net -u k5net`), kept 7 days at most, and to `/var/log/k5net/k5net.log` on
macOS, rotated each midnight by newsyslog and kept 7 days. Neither ever holds a key, a
token, a join code or a join line: the program never prints them, and the join line is
read from its file, never from the command line. Nor does any line hold a tunnel
address, a byte of what crossed the tunnel, or another machine's address: every line
the daemon can write is listed in `docs/logging.md`.

**Approval keys, the signer's key, and the lease.**
- **Token key files are TEST NETWORK ONLY** (ADMIN's `t1`, `t2`). A real network's
  approval keys are in its approver Macs' Secure Enclaves (`/var/db/k5net-approver`,
  above), and every tool refuses a key file on a network not marked as a test network.
- **The signer's key:** on a host of its own the signer runs as its own system user,
  `k5net-signer` (TEST stage), and its key file (`keys/signer-key`) is mode 0600 owned by
  that user; the daemon refuses any other mode.
- **The lease** (`top`, `est`): data flows to a peer only while the newest heartbeat a
  machine accepted is fresh enough on its own clock: 900 s for a laptop (role 4),
  86,400 s for every other role, 604,800 s for relayed paths, as a network is born (a
  direct path uses the smaller of its two ends' numbers). After that, sessions carry
  control frames only until a heartbeat arrives.

## The services

- **Linux:** `k5net.service`, a system unit enabled into `multi-user.target` at D1 (E4
  on MEMBER; B1 installs it, not enabled), so from then on it starts at boot with nobody
  present, `Restart=on-failure` with no start limit. It runs as root
  and narrows itself at start to `CAP_NET_ADMIN`; the unit's sandbox is in the file
  (`ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, `/dev/net/tun` the only device,
  `AF_UNIX AF_INET AF_INET6 AF_NETLINK` only). That sandbox is why the desk is inside the
  state directory: the daemon reads and writes files the commands name (`invite issue`,
  `cosign-invite`, `invite decide`, `publish`), and it sees no home directory and its own
  `/tmp`.
- **macOS:** the LaunchDaemon `system/dev.k5net.daemon`: `RunAtLoad`, `KeepAlive` after
  a failure. Its property list is in `/Library/LaunchDaemons` (so started at every boot)
  only from D1 (E4 on MEMBER); B1 leaves it staged beside the program. Started as root, it splits at once (`--user _k5net`)
  into two processes:
  - **the root helper**, a child of the loop, root. It opens the utun (setting its MTU
    and the tunnel addresses), hands its descriptor to the loop and keeps no copy, and
    adds and removes routes through it. It refuses any address or route outside the
    configured mesh (the IPv4 net and the IPv6 /48), any default route, a route through
    any other interface, and anything that is not one of its three requests. It answers
    nothing else, ignores `SIGTERM`, and ends when the loop does.
  - **the loop**, everything else, as `_k5net` (real, effective and saved ids), which can
    never take root back: the sockets, the data loop, the control plane, the control
    socket. Root uses the control socket, as before.

## The interface and routes

- **Linux:** a TUN named `k5net0`, MTU 1400, with the machine's two tunnel addresses as
  host addresses; routes for `<MESH_V4>` and `<MESH_V6>` through it, in the main table,
  and the kernel's own routes for its addresses. A hub has the interface too, with its
  tunnel addresses (`hub-address` in `network.conf`).
- **macOS:** a utun (`utunN`), MTU 1400, the tunnel addresses, and the two routes.
- Both go when the daemon stops (it removes the routes, closes the interface and checks
  both gone). `up` refuses, before it changes anything, if a route of the machine lies
  inside a mesh range or holds all of one (step A3 looks first).

## Ports and sockets

| What | Where | Why |
|---|---|---|
| **UDP `<PORT>`**, IPv4 (`0.0.0.0`) and IPv6 (`[::]`, `IPV6_V6ONLY`) | every machine | K5P: handshakes, the control plane and all tunnel traffic, encrypted. **The hubs' must be reachable from the internet** (A4): every other machine starts its exchanges with them. The others need nothing opened: replies come back through the mappings their own packets made. One lane (`lanes 1`, the default): the port only |
| UDP `127.0.0.1`, a port the kernel picks (one) | every machine | the wake sender: the one socket every internal wake is sent from; never read |
| UDP `127.0.0.1`, a port the kernel picks (one per lane) | every machine | a lane's wake socket, **connected** to the wake sender: the kernel drops a datagram from any other socket, so no other process can reach it; what it reads is thrown away (a wake only ends the lane's wait) |
| the control socket | `/run/k5net/k5net.sock` (Linux), `/var/run/k5net/k5net.sock` (macOS) | a Unix socket in a 0700 directory of the daemon's user (root on Linux, `_k5net` on macOS); only root may use it |
| the helper's socket pair (macOS) | none: a Unix stream pair made before the split | between the loop and its root helper only; no name, so no other process can reach it |
| the app's socket | `/run/k5net-app/k5net.sock`, `/var/run/k5net-app/k5net.sock` | a Unix socket for the console user: status, and the tunnel's `up` and `down` unless `app-switch no` |
| metrics | off | not configured |

No admin-facing port is open to any network. **What the UDP port answers a stranger:**
nothing to a sender that does not know this machine's public key; at most a cookie
reply no larger than its request to one that does; a handshake completes only with a
machine the signed roster lists (or, on a hub, a joiner holding a live invite's key).

## Firewall, DNS, sysctl, kernel modules

- **Firewall: no change by any command of the sheet.** The hubs' operator adds the UDP
  `<PORT>` rule (A4) and removes it (F4).
- **DNS: no change** (the roster's names are not written anywhere yet).
- **sysctl: none written.** A host that forwards IP packets does not get the tunnel
  unless its configuration says `allow-forwarding-host yes`, which this sheet never
  writes: `doctor` and `up` say which switch is on.
- **Kernel modules: `tun` only** on Linux (built in on Ubuntu 24.04; on a kernel where it
  is a module, opening `/dev/net/tun` loads it).

## Every step that needs root

All of them: the commands of steps B to F read or write root's files or talk to the
daemon's root-only socket. Steps A1 and A3 need none.

## TEST stage: the signer on SIG, a host of its own

RUN-SHEET.md's "TEST stage" section puts the signer on SIG, a server of its own (never
the hub's host: it needs an IP address of its own, k5p-paths §2). SRV holds the hub's
items above and nothing of the signer. On SIG, each item below is removed by T8 (F1's
`k5net-remove`, which removes the signer's items with the rest), and F2 on SIG checks.

| Path or item | Mode | Made by (step) | What |
|---|---|---|---|
| `/usr/local/lib/k5net/`, `<VERSION>/k5net`, `current`; `/usr/local/bin/k5net` (a link) | 0755 root; links | T1 | the binary, as B1 lays it out |
| the system user and group `k5net-signer` | no login, no home | T1 (`useradd`) | the signer's daemon runs as it, with no capability |
| `/etc/k5net-signer/` and `signer.conf` | 0700 / 0600 k5net-signer | T1, C4 | the signer's configuration (`role signer`, `tunnel off`) |
| `/etc/systemd/system/k5net-signer.service` | 0644 root | T1 (the shipped unit) | |
| `/etc/systemd/system/multi-user.target.wants/k5net-signer.service` | symlink | T6 (`enable`) | |
| `/var/lib/k5net-signer/` with `keys/device-key`, `keys/signer-key`, `key`, `state`, `top`, `est`, `signer-time`, `signer-record`, `test-network`, `desk/` | 0700 / 0600 k5net-signer | T1, T2, T5, the daemon | as the SIGNER's rows above, in the signer's own state directory |
| `/run/k5net-signer/` and its socket | 0700 k5net-signer | systemd, the daemon | the signer's control socket: root uses it |
| `/etc/k5net-signer-credstore/` and `signer-key.cred` | 0700 root / the file systemd-creds writes, root's | T1 (the folder), T2 (`k5net key --signer --sealed`), only where T0 says sealing is offered | the signer key sealed with SIG's TPM and host key; there is then no `keys/signer-key` (it is never in the clear) |
| `/etc/systemd/system/k5net-signer.service.d/` and `sealed.conf` | 0755 / 0644 root | T1's sealed form (the shipped `k5net-signer-sealed.conf`) | `LoadCredentialEncrypted=signer-key:…`; `signer.conf` gains `signer-key sealed` |
| `/run/credentials/k5net-signer.service/signer-key` | 0440 root, readable by k5net-signer through an ACL (systemd 255; older systemd: 0400 k5net-signer), in its 0550 root folder, in memory | systemd, at each start of a sealed signer | the decrypted key, gone when the service stops; never on disk |
| UDP `0.0.0.0:<SIGNER_PORT>` | | the daemon | it dials the hub; SIG's inbound firewall lets nothing in but replies (no rule for k5net) |

With `tunnel off` the signer's daemon adds no interface, address or route, and opens no
`/dev/net/tun`. The firewall gets no rule for it. Its unit `Requires=` and is `After=`
`nftables.service` (the persisted `/etc/nftables.conf`): if the ruleset fails to load,
the signer doesn't run.
