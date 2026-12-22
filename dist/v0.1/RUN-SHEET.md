> Experimental. K5P is a new protocol that has not had an outside security review. Don't rely on it to protect anything that matters until it has.

# k5net v0.1 bring-up: the run sheet

Five of our own machines, joined into one k5net **test network** with its own roster,
hubs and signer. It is the release build (no `dev-static-peers`): every peer comes from
the network's signed roster. FOOTPRINT.md lists everything each step adds.

| Machine | What it is | System |
|---|---|---|
| **HUB-A**, **HUB-B** | the two hubs: forward-only relays and the roster's holders | Linux (Ubuntu 24.04, x86_64), a public IPv4 address |
| **SIGNER** | the signer host: co-signs, and signs a heartbeat every minute | Linux (Ubuntu 24.04, x86_64) |
| **ADMIN** | the admin's machine: makes the network, issues invites, holds the two token key files | Linux or macOS |
| **MEMBER** | one machine that joins after the network is made | Linux or macOS |

**Rules for the whole sheet.**

- **Stages.** The bring-up has six stages (A to F); K (key rotation) and U (upgrades) are
  stages of their own, begun only at the owner's word. Each ends with **STOP**: send the
  output of every step of the stage, and do not start the next stage until the owner's go
  for it. Only these five machines; never a customer's.
- **Order.** Do the steps in order. Every command prints what it finds: **send back the
  output of each step** whether it worked or not. A step that fails is not retried in
  another way: stop, send its output, and use its **Undo**.
- **Root.** Every command runs as root (`sudo`), in the shell of the machine named.
- **Keys never travel.** Each machine makes its own keys (`k5net key`) on its own disk.
  What crosses between machines is: each machine's *record* (public keys only), entry 0,
  the invite (no code in it), and **one secret, the member's join-line file**, which goes
  only over SSH (`scp`), is never printed, typed or pasted, and is deleted on both ends
  after the join (step E6).
- **The test network's approvals are token KEY FILES** on ADMIN, a stand-in for the
  approver devices a real network has. Every tool that signs with one says
  `TEST NETWORK ONLY` on its first line. They stay on ADMIN, mode 0600. **Key files are
  TEST NETWORK ONLY:** a real network's approvers are Macs whose keys are in their Secure
  Enclaves (section R), and every tool refuses a key file on a network not marked as a
  test network.
- **The signer runs as its own user** where it has a host of its own (TEST stage: the
  system user `k5net-signer`, no capability), and its key file is mode 0600, owned by
  that user; the daemon refuses a key file of any other mode.
- **How long data flows without heartbeats** (the lease, control §3.5, §6.3: each
  machine measures it itself, from the newest heartbeat it accepted, on its own clock):
  900 s for a laptop (role 4), 86,400 s for every other role, and 604,800 s for relayed
  paths, as a network is born. A direct path between two machines uses the smaller of
  their two roles' numbers. Once it runs out (the signer down, or the machine cut off
  from it), sessions stay up but carry only control frames, and no data, on that kind
  of path until a heartbeat (or a pass) arrives. A hub's own session has no lease.
- **No secret in a command line, an environment variable or a log.** A command names a
  key *file*, never a key. The join line is read from a file only its owner can read.
- **Copying a file between machines:** `scp` it as a file, never retyped or edited, and
  check that `sha256sum <file>` (Linux) or `shasum -a 256 <file>` (macOS) prints the same
  on both ends.
- **The desk.** Each machine's working files go in one directory inside k5net's state
  directory, `<DESK>`: `/var/lib/k5net/desk` on Linux, `/var/db/k5net/desk` on macOS.
  **The files given to `invite issue`, `cosign-invite` and the approver must be inside
  the state directory:** the daemon reads and writes them itself, and the service's
  sandbox hides `/home` and `/tmp` from it (`ProtectHome`, `PrivateTmp`). Those commands
  refuse a path outside it, with that reason, and do nothing. Keep the join line, the
  `invite decide` file and the `publish` file there too. The uninstall removes the desk
  with the state directory.

The values in angle brackets come with this sheet. **None of them is ever a key.**

| Placeholder | What |
|---|---|
| `<PORT>` | the UDP port of every machine's daemon (the hubs' must be reachable from the internet) |
| `<MESH_V4>` | the tunnel's IPv4 network, a `/24` (`a.b.c.0/24`) |
| `<MESH_V6>` | the tunnel's IPv6 network, a `/48` (`x:y:z::/48`) |
| `<HUB_A_PUBLIC_V4>`, `<HUB_B_PUBLIC_V4>` | each hub's public IPv4 address |
| `<HUB_A_V4>`, `<HUB_A_V6>` … `<MEMBER_V4>`, `<MEMBER_V6>` | each machine's tunnel addresses: an IPv4 address inside `<MESH_V4>`, and an IPv6 address inside `<MESH_V6>` in a `/64` of its own (`x:y:z:<n>::1`, a different `<n>` per machine) |
| `<MEMBER_NAME>` | the member's name in the roster: 1 to 32 of `a-z`, `0-9`, `-` |
| `<USER>` | an SSH account on each Linux machine, for `scp` |
| `<NETWORK_ID>` | **found in step C3**: 64 hex digits |
| `<HUB_A_ID>`, `<HUB_B_ID>` | **found in step B2**: each hub's `device peer_id`, 32 hex digits |
| `<INVITE_ID>` | **found in step E1**: 16 hex digits |

## A. Before installing anything

**A1. The packages** (every machine). Each machine gets the one for its system,
`k5net-v0.1-linux-x86_64.tar.gz` or `k5net-v0.1-macos-arm64.tar.gz`, with its sha256
given beside the link. Check the sum, unpack, and work inside the folder:

```sh
sha256sum k5net-v0.1-linux-x86_64.tar.gz           # Linux: must equal the sum given
tar xzf k5net-v0.1-linux-x86_64.tar.gz && cd k5net-v0.1-linux-x86_64
shasum -a 256 k5net-v0.1-macos-arm64.tar.gz        # macOS: must equal the sum given
tar xzf k5net-v0.1-macos-arm64.tar.gz && cd k5net-v0.1-macos-arm64
sha256sum -c SHA256SUMS                            # Linux (macOS: shasum -a 256 -c SHA256SUMS)
./k5net version
```

Check: every line of the sum check says `OK`; `k5net version` prints the version the
package's `BUILD` file names. Undo: delete the package and its folder.

**A2. Nothing of k5net is there yet** (every machine), read-only:

```sh
ls -ld /usr/local/bin/k5net /usr/local/lib/k5net /etc/k5net /var/lib/k5net /var/db/k5net \
  /etc/systemd/system/k5net.service /Library/LaunchDaemons/dev.k5net.daemon.plist 2>&1
```

Check: every path says `No such file or directory`. If one exists, stop and send it.

**A3. The tunnel's ranges are free** (every machine), read-only. No route of the machine
may lie inside `<MESH_V4>` or `<MESH_V6>`, or hold all of one (the rule `up` itself
applies before it changes anything):

```sh
ip -4 route show table all; ip -6 route show table all     # Linux
netstat -rn                                                # macOS
```

Check: no line names an address inside either range. If one does (a VPN, a LAN), stop:
other ranges are needed.

**A4. The hubs' port** (HUB-A and HUB-B). Their operator opens UDP `<PORT>` from any
source, IPv4 (and IPv6 if the hub has it), in the hub's firewall. This sheet changes no
firewall: that rule is the operator's, and so is its removal (step F4). Nothing else is
opened anywhere: every other machine starts its exchanges with the hubs, and their
replies come back through the mappings those exchanges made.

**A5. The host forwards no IP packets** (every machine), read-only. The daemon brings
the tunnel up only on a host that does not forward IP packets between its interfaces
(policy §3.3): what arrives on the tunnel must go nowhere else. It reads the host's own
switches each time the tunnel comes up, and changes none:

```sh
sysctl net.ipv4.ip_forward net.ipv6.conf.all.forwarding      # Linux
sysctl net.inet.ip.forwarding net.inet6.ip6.forwarding       # macOS
```

Check: both say `0`. **If either says `1`, or one cannot be read, stop and send the
output: nothing more is installed on that machine until the owner has chosen.** (A
server that runs containers or routes a VPN's subnets forwards; so does a Mac with
Internet Sharing on.) On such a host D1 fails: the daemon refuses to bring the tunnel
up and says `this host forwards IP packets (… on)`. The two ways on, and what each
costs:

- **Turn forwarding off on that host.** Whatever relied on it stops: containers'
  networking, routed subnets, Internet Sharing. It is the host's own network setting;
  this sheet never changes it. Its operator does, and on a server only at the owner's
  word.
- **Keep it, and allow it:** the line `allow-forwarding-host yes` in that machine's
  `/etc/k5net/k5net.conf` (B1). On that host a packet that arrives on the tunnel can
  then be sent on to another interface, which the access rules do not check; `k5net
  doctor`'s `forwarding` line says `warn`, with that sentence, for as long as the tunnel
  is up so.

The switches are read when the tunnel comes up: one turned on later is seen at the next
start.

**STOP A.** Send the outputs of A1 to A3 and A5 from every machine.

## B. Each machine's daemon installed (not started), and its keys

**B1. Install** (every machine). The configuration first names no network (64 zeros);
step C4 writes the network's id into it. `<ROLE>` is `hub` on HUB-A and HUB-B,
`signer` on SIGNER, `member` on ADMIN and MEMBER; `<V4>` and `<V6>` are that machine's
own tunnel addresses.

```sh
# the program, in a version directory of its own; `current` names the one that runs
# (the service starts it there); /usr/local/bin/k5net is a link for your shell
v=$(./k5net version | cut -d" " -f2)
install -d -m 0755 /usr/local/lib/k5net /usr/local/lib/k5net/$v
install -m 0755 k5net /usr/local/lib/k5net/$v/k5net
ln -s /usr/local/lib/k5net/$v /usr/local/lib/k5net/current
ln -s /usr/local/lib/k5net/current/k5net /usr/local/bin/k5net
install -d -m 0700 /etc/k5net
cat > /etc/k5net/k5net.conf <<EOF
network-id 0000000000000000000000000000000000000000000000000000000000000000
role <ROLE>
address <V4>
address <V6>
mesh <MESH_V4>
mesh <MESH_V6>
listen 0.0.0.0:<PORT>
listen [::]:<PORT>
EOF
chmod 0600 /etc/k5net/k5net.conf
# Linux:
install -m 0644 k5net.service /etc/systemd/system/k5net.service
install -m 0644 journald@k5net.conf /etc/systemd/journald@k5net.conf   # the log: 7 days
install -m 0644 k5net-hosts.path k5net-hosts.service /etc/systemd/system/   # names: /etc/hosts
systemctl daemon-reload
systemctl enable --now k5net-hosts.path
install -d -m 0700 /var/lib/k5net /var/lib/k5net/desk
# macOS:
# the property list staged beside the program, never in /Library/LaunchDaemons: launchd
# starts what is there at every boot, and this machine has no network before D (D1, or
# E4 on MEMBER, puts it there)
install -m 0644 -o root -g wheel dev.k5net.daemon.plist /usr/local/lib/k5net/$v/
install -d -m 0700 /var/db/k5net /var/db/k5net/desk
bash k5net-macos-user.sh add      # the daemon's own user, _k5net (a hidden system user)
echo "log-file /var/log/k5net/k5net.log" >> /etc/k5net/k5net.conf
install -d -m 0755 -o root -g wheel /var/log/k5net
install -m 0644 -o root -g wheel k5net.newsyslog.conf /etc/newsyslog.d/k5net.conf   # the log: 7 days
```

On macOS the daemon starts as root and splits (`--user _k5net` in the property list):
a root helper opens the utun and changes the mesh's routes, and refuses anything else;
the rest runs as `_k5net`. At each start the state directory (but `desk`, which stays
root's) and the control socket's directory are given to `_k5net`.

Do **not** enable or start the service yet: a machine rebooted between B and D must
start nothing. On Linux `k5net.service` is installed but not enabled; on macOS the
property list waits in the program's version directory, where launchd never looks.
Check: `systemctl is-enabled k5net.service` says `disabled` (Linux); `ls
/Library/LaunchDaemons/dev.k5net.daemon.plist` says `No such file or directory` and `ls -l
/usr/local/lib/k5net/current/dev.k5net.daemon.plist` shows `-rw-r--r--` root (macOS).
`cat /etc/k5net/k5net.conf` shows the eight lines with this machine's values (B2 reads
the file by the daemon's own rules and refuses a bad line, naming it); `ls -lL
/usr/local/bin/k5net` shows
`-rwxr-xr-x` owned by root, and `ls -ld /usr/local/lib/k5net /usr/local/lib/k5net/*`
shows each owned by root and writable by root alone (`k5net upgrade` refuses
otherwise). Undo: F1.

**B2. The machine's keys**, made on it (every machine). On SIGNER add `--signer`:

```sh
k5net key --config /etc/k5net/k5net.conf             # HUB-A, HUB-B, ADMIN, MEMBER
k5net key --signer --config /etc/k5net/k5net.conf    # SIGNER only
```

It prints `device peer_id=<32 hex digits>` (on SIGNER first `signer public=…`), then this
machine's public line. **On HUB-A and HUB-B, the `device peer_id` is `<HUB_A_ID>` and
`<HUB_B_ID>`.** Check: `ls -l <state dir>/keys` shows `device-key` (and on SIGNER
`signer-key`), each `-rw-------` root; `<state dir>/key` is `-rw-------`. Nothing here is
secret but those files, and they never leave the machine. Undo: F1.

**B3. Each record, carried to ADMIN** (HUB-A, HUB-B, SIGNER, ADMIN; not MEMBER, which
joins later). `<NAME>` is `hub-a`, `hub-b`, `signer` or `admin`:

```sh
k5net network record <DESK>/<NAME>.record --config /etc/k5net/k5net.conf
```

It says `this machine's record (public keys only) written to …`, with SIGNER's adding
`with the signer key's public half`. Copy each `<NAME>.record` from HUB-A, HUB-B and
SIGNER into ADMIN's `<DESK>` (`scp`, then compare the sums). Undo: delete the record
files.

**STOP B.**

## C. The network made (ADMIN, then SIGNER, then the hubs and ADMIN)

**C1. The two tokens and the standby key** (ADMIN):

```sh
cd <DESK>
k5net network token t1
k5net network token t2
k5net network standby standby.key standby.public
```

Each `token` prints the `TEST NETWORK ONLY` line and `token <68 hex digits>`: the
token's PUBLIC record, for C2. `t1`, `t2` and `standby.key` are key files, mode 0600:
**they never leave ADMIN** (the standby key stays apart from SIGNER, control §5.3).
Check: `ls -l t1 t2 standby.key` shows `-rw-------` for each. Undo: delete them.

**C2. `network.conf`** (ADMIN), in `<DESK>`, with the two token lines C1 printed.
`hub-address` names each hub's tunnel addresses, its configuration's `address` lines:
no roster holds them, and `k5net add` reads them here so that it never gives a hub's
address to a new member.

```text
name lab
test-network yes
v4 <MESH_V4>
v6 <MESH_V6>
signer signer.record
standby standby.public
token <the 68 hex digits C1 printed for t1>
token <the 68 hex digits C1 printed for t2>
hub hub-a.record <HUB_A_PUBLIC_V4>:<PORT>
hub hub-b.record <HUB_B_PUBLIC_V4>:<PORT>
hub-address hub-a.record <HUB_A_V4> <HUB_A_V6>
hub-address hub-b.record <HUB_B_V4> <HUB_B_V6>
member admin.record admin admin <ADMIN_V4> <ADMIN_V6>
member signer.record signer signer <SIGNER_V4> <SIGNER_V6>
routine-need 2
remove-need 1
hold-one 86400
rule any any icmp
rule role:admin any tcp 22
```

(Two tokens: a routine change needs both; a removal one, **but both where what is
removed is a hub, the signer's machine or an admin**; a re-root by one token alone is
held a day. **An approval carries exactly the number the change needs:** one too many is
refused as one too few is (`SUBMIT_RESULT code 3`). The rules let every member ping
every other through the tunnel, and the admin reach any member's SSH. The leases are the
defaults: a day for every role, 15 minutes for a laptop, a week on relayed paths.)

**C3. Entry 0** (ADMIN):

```sh
k5net network create network.conf --token t1 --token t2 --out lab.entry0.approved
```

It prints the `TEST NETWORK ONLY` line, `network lab: id <64 hex digits>`, every hub,
member and token, `hub … tunnel addresses …` for each hub, and `entry 0, approved by
all 2 tokens`. **That id is `<NETWORK_ID>`.** Check: the hubs, members and addresses it
prints are the ones above. It refuses (and writes nothing) if a line is wrong, naming
the line. Undo: delete `lab.entry0.approved`.

**C4. Every machine's configuration names the network** (all five machines, MEMBER
too):

```sh
sed -i.bak 's/^network-id .*/network-id <NETWORK_ID>/' /etc/k5net/k5net.conf && rm /etc/k5net/k5net.conf.bak
grep network-id /etc/k5net/k5net.conf
```

Check: it prints `network-id <NETWORK_ID>`. Undo: the same with 64 zeros.

**C5. The co-signature and the signer's start-up state** (SIGNER). Copy
`lab.entry0.approved` from ADMIN's `<DESK>` to SIGNER's `<DESK>` first:

```sh
cd <DESK>
k5net network cosign lab.entry0.approved --out lab.entry0
```

It prints `entry 0 of network <NETWORK_ID> co-signed with this host's signer key`, and
that the signer's start-up state was written (its roster, top and est 0, signer time 0,
an empty signer record: a signer that has signed nothing, with no lost-record alarm).
It judges entry 0 first and refuses one that every token did not approve. Check:
`ls -l /var/lib/k5net` shows `state`, `top`, `est`, `signer-time`, `signer-record` and
`test-network`. Undo: `rm /var/lib/k5net/{state,top,est,signer-time,signer-record,test-network}`
and the desk's `lab.entry0`.

**C6. Each hub and ADMIN starts from entry 0** (HUB-A, HUB-B, ADMIN). Copy `lab.entry0`
from SIGNER to each first:

```sh
k5net network start <DESK>/lab.entry0 --config /etc/k5net/k5net.conf
```

It prints `entry 0 of network <NETWORK_ID> accepted; this machine is its hub` (on ADMIN,
`its member admin (admin)`). It refuses an entry 0 not co-signed by the listed signer,
and a machine whose configured tunnel address is not its address in entry 0. Undo:
`rm /var/lib/k5net/{state,top,est,test-network}` (macOS: `/var/db/k5net/…`).

**STOP C.**

## D. The daemons started (the hubs first, then SIGNER, then ADMIN)

**D1. Start** (HUB-A, then HUB-B, then SIGNER, then ADMIN):

```sh
systemctl enable --now k5net.service                               # Linux
install -m 0644 -o root -g wheel /usr/local/lib/k5net/current/dev.k5net.daemon.plist /Library/LaunchDaemons/   # macOS
launchctl bootstrap system /Library/LaunchDaemons/dev.k5net.daemon.plist   # macOS
k5net doctor
```

Check: `k5net doctor` has no `fail` line, its `roster` line says `ready; epoch 0`, and
its `forwarding` line says `ok` (A5; `warn` only where the owner chose to allow it).
Logs: `journalctl --namespace=k5net -u k5net` (Linux), `/var/log/k5net/k5net.log`
(macOS); every line the daemon can write is in `docs/logging.md`. Undo:
`systemctl disable --now k5net.service` (Linux) or `launchctl bootout
system/dev.k5net.daemon` and then `rm /Library/LaunchDaemons/dev.k5net.daemon.plist`
(macOS; the staged copy stays, so a reboot starts nothing and D1 can be run again): the
tunnel's interface and routes go with it.

**D2. The signer caught up, and heartbeats flowing** (within two minutes of D1):

```sh
k5net node-status          # SIGNER: … signer time N, caught up: true
k5net node-status          # ADMIN: … Fresh by a heartbeat …
k5net status               # ADMIN: a `peer` block for each hub
```

Check, on SIGNER: `caught up: true`, and no alarm naming `signer-record`. On ADMIN:
`Fresh by a heartbeat`; in `k5net status`, each hub's block says `session normal` and
`roster: a hub`. If not after two minutes: send both
machines' `k5net node-status`, `k5net status` and `k5net doctor`.

**STOP D.**

## E. The member joins

**E1. The invite** (ADMIN). `add` picks no address that the roster or `network.conf`
gives another machine; the member's own addresses are given here because its
configuration (B1) already has them:

```sh
cd <DESK>
k5net add <MEMBER_NAME> --token t1 --network network.conf --role server \
    --v4 <MEMBER_V4> --v6 <MEMBER_V6> --out .
```

It prints the `TEST NETWORK ONLY` line, the invite as the token signed it, and `invite
<16 hex digits>`: **`<INVITE_ID>`**. It writes three files, each mode 0600:
`<MEMBER_NAME>.invite-request` (for SIGNER), `<MEMBER_NAME>.code` (stays on ADMIN) and
`<MEMBER_NAME>.join-line` (**the secret**: it holds the join code and is never printed).
Undo: delete the three files (an unissued invite is nothing anywhere else).

**E2. The co-signature** (SIGNER). Copy `<MEMBER_NAME>.invite-request` from ADMIN first:

```sh
k5net cosign-invite <DESK>/<MEMBER_NAME>.invite-request <DESK>/<MEMBER_NAME>.invite
```

Copy `<MEMBER_NAME>.invite` back to ADMIN's `<DESK>`. Undo: delete both copies.

**E3. The invite issued to both hubs** (ADMIN):

```sh
k5net invite issue <DESK>/<MEMBER_NAME>.invite <DESK>/<MEMBER_NAME>.code
k5net node-status
```

Check: `sent to 2 hub(s)`; then `node-status` names each hub's first 8 hex digits with
`code 0` for this invite. **Three clocks run, each of 600 s** (control §9.1): the
member's `k5net join` (E4) must begin within 600 s of the hubs taking the invite here;
the yes or no (E5's `invite decide`) must come within 600 s of the join's beginning; and
after a yes, the approved add must be published and co-signed within 600 s more. When
one runs out the invite is over: start again at E1. Undo: `k5net invite withdraw
<INVITE_ID>`.

**E4. The join line, carried** (ADMIN to MEMBER, by `scp` only), then the member's
daemon started and the join begun (MEMBER):

```sh
# ADMIN:
scp <DESK>/<MEMBER_NAME>.join-line <USER>@<the member>:<DESK>/
# MEMBER (no `network start` here: the join brings its roster):
chmod 0600 <DESK>/<MEMBER_NAME>.join-line
systemctl enable --now k5net.service                               # Linux
install -m 0644 -o root -g wheel /usr/local/lib/k5net/current/dev.k5net.daemon.plist /Library/LaunchDaemons/   # macOS
launchctl bootstrap system /Library/LaunchDaemons/dev.k5net.daemon.plist   # macOS
k5net join <DESK>/<MEMBER_NAME>.join-line
```

(`scp` to a root-owned desk needs root at the other end; else copy it into the SSH
user's home and `install -m 0600` it into `<DESK>` as root, then delete the home copy.)
`k5net join` shows the join's stages and then a **CHECK CODE** of six digits. Leave it
running.

**E5. The two CHECK CODEs compared, then the yes and the approval** (ADMIN):

```sh
k5net node-status                     # shows the same CHECK CODE for <INVITE_ID>
```

**Only if the six digits are the same on both screens:**

```sh
k5net invite decide <INVITE_ID> yes <DESK>/<MEMBER_NAME>.add
k5net approve <DESK>/<MEMBER_NAME>.add --token <DESK>/t1 --token <DESK>/t2
```

The approver shows `ADDS member <MEMBER_NAME> (server) at <MEMBER_V4> …`, `needs 2
token approvals`, `entry <64 hex digits>` and `nothing was signed`. Read it. If it is
right, confirm with that entry id, then send it:

```sh
k5net approve <DESK>/<MEMBER_NAME>.add --token <DESK>/t1 --token <DESK>/t2 \
    --confirm <the 64 hex digits it showed> --out <DESK>/<MEMBER_NAME>.approved
k5net publish 23 <DESK>/<MEMBER_NAME>.approved.submit
```

**From the yes, the publish must be co-signed within 600 s** (E3's third clock): have
both approvals ready to give before `invite decide … yes`. If the codes differ: `k5net
invite decide <INVITE_ID> no`, stop, and send both screens.
Undo before the publish: delete the `.add` and `.approved*` files (nothing was sent);
after it, the member is in the roster: remove it with E8.

**E6. Joined** (MEMBER). `k5net join` ends with `joined: this machine is a member of
the network <NETWORK_ID>`. Then delete the join line on both machines:

```sh
rm <DESK>/<MEMBER_NAME>.join-line          # MEMBER
rm <DESK>/<MEMBER_NAME>.join-line          # ADMIN
```

**E7. The member works** (MEMBER and ADMIN), within two minutes of E6:

```sh
k5net node-status                          # MEMBER: Fresh by a heartbeat
k5net status                               # MEMBER: roster lines for the hubs, ADMIN and SIGNER
k5net ping <ADMIN_V4> --count 5            # MEMBER: the daemons' own echo
ping -c 5 <MEMBER_V4>                      # ADMIN: through the tunnel (rule any any icmp)
k5net doctor                               # MEMBER: no fail; roster: ready; epoch 1
```

Check: every ping answered; ADMIN's `k5net status` has a block for MEMBER with
`roster: role server, lease direct yes relayed yes`. If not, send every output of E7
from both machines.

**E8. Undo of the join** (only if E7 failed, or at the owner's word): remove the member
from the roster (one token, and only one: a member that is neither an admin nor the
signer's machine takes exactly one, and the same removal approved with both is refused),
then F's steps on MEMBER:

```sh
k5net approve remove <MEMBER_NAME> --token <DESK>/t1                       # ADMIN: shows
k5net approve remove <MEMBER_NAME> --token <DESK>/t1 \
    --confirm <the 64 hex digits it showed> --out <DESK>/remove.approved
k5net publish 23 <DESK>/remove.approved.submit
```

Check, within a minute, on ADMIN: `k5net status` has no block for MEMBER, and
`k5net node-status` and the hubs' show epoch 2 (or one more than before).

**On MEMBER, go to F's steps at once.** A machine that is no longer in the roster it
holds admits no one from that entry on, its hubs included: it erases every session and
pair key, starts no handshake but a join's, and raises one alarm, `this machine is not in
the roster it holds: it is removed and admits no one …` (control §6.3 rule 6, draft
139). It comes back only by joining again with a new device key: F, then B to E. **A
kit built before that rule (the v0.1 kit of an earlier commit) does otherwise:** its
removed machine forgets the other members, goes on admitting its hubs, starts handshakes
that they no longer answer, and says nothing of being removed. So read nothing from
MEMBER's own `k5net status` or `k5net doctor` after this step, with either build.

**STOP E.**

## K. Key rotation (milestone 6): a machine's own static keys

**Before K: the owner's go for this stage**. It is not part of A to F.

**K1. Rotate now** (any member or hub; its daemon running and joined):

```sh
sudo k5net rotate                  # new static keys, made here, kept beside the current ones
sudo k5net node-status             # its last line: "binding counter N pending: ..."
```

The daemon writes the new keys into `/var/lib/k5net/key` beside the current ones, and
the node builds the binding on its head, signs it with this machine's device key and
submits it toward the signer. No approver is asked: a binding is the machine's own
signature and the signer's (control §3.4). From the submission an INIT to either key is
answered; once the entry is applied the new keys are the machine's, and the old ones
are still answered for 24 hours of running time. `node-status` shows each answer and
the wait it set (code 7: a limit, again in an hour; 8: again in a minute). One rotation
at a time: a second `rotate` is refused until the first has ended.

**Two limits give code 7** (control §3.4, §5.1), and the machine asks again every hour
by itself until the limit has passed:
- **One rotation a machine in 3,600 s.** A second one sooner is refused, and the signer
  raises an alarm for it. The hour is the machine's, and goes with it across a new
  device key (K3).
- **One hub at a time.** A hub's rotation is refused while another hub's last rotation
  is younger than the signer's `longest-absence` (30 days unless its configuration sets
  another), so that a machine away for less than that still finds a hub whose key it
  knows. With two hubs, rotate one in a test; the other's then waits out the 30 days.

**Withdraw it:** `sudo k5net rotate --cancel`. Nothing more is submitted. A body
already sent can still be co-signed while the head is the one it was built on, so its
keys are kept until the head moves past it, and erased then; if it is applied first, the
rotation has happened. With nothing sent, the keys are erased at once.

**K2. The schedule** (`rotate-days` in each machine's own configuration,
`/etc/k5net/k5net.conf`, or the signer's `signer.conf`; 7 to 365, 90 unless set): each
machine rotates by itself when that many days of running time have passed since its
last rotation (or its first start), as K1 does. `k5net status` shows the time left
(`rotation: next key rotation in ...`). `rotate-days 0` is refused, as is any number
outside 7 to 365, with the line's number: every machine rotates. **It is no line of
`network.conf`:** `network create` refuses one there (`unknown setting`) and builds
nothing. Two hubs started on one day come due together, and the second then waits as
K1's second limit says.

**K3. A new device key** (control §3.4, change 0x04: a machine's device key retired; not
for a device that may be compromised, which is removed and joins again). On the machine:

```sh
sudo k5net key --device --next       # the new key beside the one in use; its peer id and fingerprint
sudo systemctl restart k5net         # (Linux) the daemon reads the next key only when it starts
sudo launchctl kickstart -k system/dev.k5net.daemon   # (Mac) the same
k5net status                         # shows "next device key: <peer id> (given at this start)"
sudo k5net rekey request             # writes ./k5net-<name>.rekey: the change for the approvers
```

`rekey request` refuses while the running daemon was not given the next key. Write down
the fingerprint `key --device --next` printed, on the machine itself, and give it to each
approver by a separate way (in person or by phone): the `.rekey` file proves nothing about
where it came from. Carry the `.rekey` file to an approver. Two approvals, whatever R is;
each approver compares the new key's fingerprint on the approver's screen with the one
written down at the machine, and stops if they differ:

```sh
sudo k5net approve rekey <file> --approver <APPROVER_1_NAME>     # shows; signs nothing
sudo k5net approve rekey <file> --approver <APPROVER_1_NAME> --confirm <entry id> --out <DESK>/rekey.partial
```

then the second approver with the `.partial`, and `k5net publish 23` of the approved
entry, as for any change. **On the test network** the two approvals are the token files,
in one command on ADMIN: `k5net approve rekey <file> --token <DESK>/t1 --token
<DESK>/t2` shows, the same with `--confirm <entry id> --out <DESK>/rekey.approved`
signs, and `k5net publish 23 <DESK>/rekey.approved.submit` sends it. If the machine is under a suspension, each approver's screen
says the entry ends it. When the entry is applied the machine makes the new key its
device key, writes its key file with the new peer id (pair keys start again; a rotation
of its static keys that was pending ends), logs `device key replaced: restarting as
<peer id>` and exits with status 75; its unit starts it again as the new machine.

**Make the next key once.** The entry must name the key the daemon was given at its
start. One that names another (a second `key --device --next` after `rekey request`)
replaces this machine's device key by a key it does not hold: it raises an alarm, and
the machine is then no longer in the roster it holds and admits no one, as E8 says of a
removed member (control §3.4, §6.3 rule 6; a kit built before that rule raises the
alarm and goes on admitting its hubs). The way back is a join with a new device key.

**The signer's key** is not rotated by K1: a planned rotation of it is R10's brand-new
key (a re-root, two approvals, held one day; control §5.4), the same entry that retires a
moved key. The switch to the standby (R9) is for a signer that is dead or compromised.

**STOP K.** Send the outputs of K1, and of K3 where it was run, from the machine and
from ADMIN. Nothing of U begins without the owner's go.

## U. Upgrades (milestone 6): adopt, upgrade, roll back

**Before U: the owner's go for this stage**, and again before each machine of
U2's order.

**Until the release-key ceremony a release build trusts no package** (`k5net release
check` says "this build has no release key … and no test key (a release build)"), so `k5net upgrade` and `--install` work
only with a test build (the feature `dev-release-test-key`) on a test network. B1's
commands are `k5net upgrade --install`'s documented equivalent until then.

**U1. Adopt a v0.1 install** (each machine installed with `/usr/local/bin/k5net` as a
file; the run sheet's older B1), with the new package's own program, as root:

```sh
./k5net upgrade --adopt --config /etc/k5net/k5net.conf      # SIG: --config /etc/k5net-signer/signer.conf
k5net status | grep '^program:'      # program: started as /usr/local/lib/k5net/current/k5net
```

It copies the running program into `/usr/local/lib/k5net/<version>-adopted-<sha>/`, points
`current` at it, makes `/usr/local/bin/k5net` a link, rewrites the units to start
`current/k5net` (k5net.service, k5net-signer.service, k5net-hosts.service, the Mac's
property list: whichever are there), restarts the service through it and judges it against what held just
before. Keys and state are not touched. If it is not healthy it says ALARM and what to
check; there is no version to go back to (the same program runs).

**U2. Upgrade** (staged: HUB-B, then one member for 24 hours, then
HUB-A, then the rest; never both hubs on one day):

```sh
k5net upgrade <package.tar.gz> --config /etc/k5net/k5net.conf               # shows the version, the key, rollback
k5net upgrade <package.tar.gz> --confirm <version> --config /etc/k5net/k5net.conf
k5net upgrade --status                                                        # until "committed" or "rolled back"
```

The package must be exactly its signed manifest; a newer version only; on the signer,
not while a next signer key is kept or a re-root is held. The watcher (a transient unit,
`k5net-upgrade-watch`, run from the version before) restarts the service and keeps the
new version only if it is healthy within 120 s (180 s on SIG); otherwise it rolls back
by itself, and says why in `/var/log/k5net/upgrade.log`. A release marked "no automatic
rollback" asks `--confirm-no-rollback` too.

**U3. Back by hand:** `k5net upgrade --rollback --config …` (to `previous`).

**STOP U.** Send each machine's `k5net upgrade --status` and `k5net doctor`, and wait
for the owner's go before the next machine and before F.

## F. Uninstall: nothing of k5net left

Members first (MEMBER, ADMIN), then SIGNER, then the hubs. Every machine's key, roster
and desk goes with this: **the network itself is gone after F** (a new one is made
from step B).

**F1. Stop and remove** (each machine), one command, from the package's folder:

```sh
sudo sh k5net-remove --yes
```

It stops the daemon (Linux: `systemctl disable --now` for `k5net.service`, and for
`k5net-signer.service` where T1 put it; macOS: `launchctl bootout system/dev.k5net.daemon`),
waits for every `k5net` process to end (one still running is sent `SIGTERM`, never
`SIGKILL`), and removes every item FOOTPRINT.md lists: the units and `daemon-reload`, the
log's journald namespace (its units stopped, `journald@k5net.conf` and the journal files)
on Linux, the property list (in `/Library/LaunchDaemons`, and the copy B1 staged
beside the program) and the rotation entry on macOS, the program, `/etc/k5net`,
the state directory (the keys, the roster and the desk), the log and run directories, and
the daemon's users (`k5net-signer` on Linux, `_k5net` and its group on macOS). It prints
a line for each, then checks: `k5net-remove: nothing of k5net left` and exit 0, or a
`LEFT …` line for each item still there and exit 1. Run alone (`sudo sh k5net-remove`) it
lists what it would remove and removes nothing (exit 2). A second run finds nothing to
do. A hub is removed the same way: its daemon is `k5net.service`.

Stopping the daemon takes the tunnel down first: its interface and routes are removed
and checked gone. On ADMIN this deletes the token key files and the standby key with
the desk: the test network can never be changed again after it.

**F2. Nothing is left** (each machine), read-only:

```sh
sudo sh k5net-remove --check
# Linux
ip route show table all | grep -c k5net0
ss -uanp | grep -c k5net
# macOS
netstat -rn | grep -c utun
```

Check: `k5net-remove: nothing of k5net left` (it looks for every item of F1, the
interface `k5net0` on Linux and any `k5net` process included; a `LEFT` line for each
and exit 1 if not); the route and socket counts are `0`. On macOS a `utun` count above 0
is another program's (each has its own); compare with the same count from step A3's
time if in doubt. Anything else left: send it.

**F3. The packages and copies** (each machine): delete the package, its folder, and
any copy of a record, entry 0 or invite outside the desk.

**F4. The hubs' port** (HUB-A, HUB-B): their operator removes the UDP `<PORT>` rule of
A4.

**F5.** Journald keeps the daemon's log lines in its own files (Linux) until its policy
rotates them; nothing of k5net's is in them but its structured lines, which never hold a
key (FOOTPRINT.md).

**STOP F.** Send F2's output from every machine.

## R. A real network's approvers: the Mac approver

A real network's approval keys are its approvers': each a P-256 key made in an
approver Mac's Secure Enclave, never exportable, and every signature asks for Touch ID
with the fingers enrolled when the key was made. **Key files stay TEST NETWORK ONLY:**
`network create` makes a network with token key files only when `network.conf` says
`test-network yes`, and every tool refuses a key file on a network that is not marked as
one. The stages A to F above are the test network's; a real network replaces C1 to C3
by R1 to R4, and E5's approval by R5. No signer key is on an admin Mac: the
standby key is made on APPROVER-2 after its R1 (`sudo k5net standby create`, R1b),
sealed to its Secure Enclave behind Touch ID, and its public half goes into C2's
`standby` line. Two approvers, both needed for every change that
gives or alters (routine 2, strict with two devices until the iPhone joins by
a re-root). `APPROVER-1` and `APPROVER-2` are the two Macs; each is a member with the
role admin and runs B1 and B2 like any member.

**The order.** R0 first, before anything of the network is made: **the approver is not
relied on until R7's items 2, 6 and 7 have passed on the owner's Mac** with a throwaway
key. Then R1 to R5. R7 is run once more, whole, at the end.

**R0. The checklist on a throwaway key** (the owner's Mac, before R1):

```sh
sudo k5net approver enroll --name check-only
sudo k5net approver show check-only        # R7 item 7: the access control read back
sudo k5net approver check check-only       # R7 items 2 and 6: Touch ID, the longest prompt
sudo k5net approver check check-only       # again, pressing Cancel: R7 item 4
sudo k5net approver enroll --name check-strict --unlock touch-id
sudo k5net approver show check-strict      # R7 item 7 for Touch ID alone
sudo k5net approver check check-strict     # R7 item 6: no "Use Password"
```

`check` prints the prompt's text on the screen first (the longest prompt k5net makes,
1,024 characters, ending `END OF PROMPT`), asks for Touch ID, and checks the signature;
what it signs is no network's. Item 2 here is that the dialog shows that whole text, to
`END OF PROMPT`. **If any item fails, stop here and report:** no network is made with that approver.
In particular, if item 7 refuses (the Enclave's key read back with an access control that
is not, by `CFEqual`, the one asked for), that is the check failing closed: report the
exact line and stop. **The check is never loosened blind:** a change to what it accepts
is a reviewed change of the tool, from what the owner's Mac reported. After R0, delete
`/var/db/k5net-approver/check-only.*`.

**R1. Each approver's key** (APPROVER-1, then APPROVER-2), made on that Mac. By default
the key unlocks with Touch ID or this Mac's login password (`userPresence`; the owner's
ruling). For Touch ID alone, the stricter choice, add
`--unlock touch-id`, and **first, in System Settings > Touch ID, enrol two or three
fingers, from both hands, before the key is made:** such a key is bound to the fingers
enrolled when it is made (`biometryCurrentSet`), so a finger added later makes it
unusable, and with several fingers one that won't read does not lock the approver out.
Then:

```sh
sudo k5net approver enroll --name <APPROVER_NAME>                      # Touch ID or the password
sudo k5net approver enroll --name <APPROVER_NAME> --unlock touch-id    # or: Touch ID alone
```

`<APPROVER_NAME>` is 1 to 32 of `a-z`, `0-9`, `-` (one per Mac, never a person's
name). It prints `key <68 hex digits>` and `enrolment fingerprint
xxxx-xxxx-xxxx-xxxx-xxxx-xxxx-xx` (26 characters of base32: `a` to `z`, `2` to `7`;
control §1), and writes
`/var/db/k5net-approver/<APPROVER_NAME>.key` (the Enclave's blob, paired with its
public key and the blob's hash) and `<APPROVER_NAME>.record` (public), each 0600 in a
directory root's alone (0700). Making the key asks nothing; every signature does.
Check: `sudo k5net approver show <APPROVER_NAME>` prints the same key and enrolment
fingerprint, its `unlock` line (the one chosen; the record file has it too), and says
the Enclave restored it with the same public key and access control. **Leave the fingerprint on this Mac's screen for R2.** An approval key keeps
the fingerprint it was enrolled under for its whole life, on every screen and prompt:
this one (made for a birth) for a key listed at the network's birth; a key a later
re-root lists is shown by the fingerprint made under the network's id. Undo: delete the two
files (before R3 only).

The approver directory is made by the first `enroll` (or `standby create`), 0700 and
root's, and excluded from Time Machine then (`tmutil addexclusion`, the sticky
exclusion): its blobs are useless to any other Mac, but a backup would keep copies past
their deletion here. `k5net doctor` says if it is not excluded (as read when the daemon
started, as root: its `approver folder` line).

**R1b. The standby signer key** (APPROVER-2 only, after its R1):

```sh
sudo k5net standby create > ~/standby.public      # one line: standby <3,968 hex digits>
                                                  # (--unlock touch-id: Touch ID alone)
sudo k5net standby show | cmp - ~/standby.public && echo "the same public half"
shasum -a 256 ~/standby.public
```

`create` makes the standby's 32-byte seed in memory (the seed a signer key file holds:
the Ed25519 and ML-DSA-65 key), encrypts it to a new P-256 key made in this Mac's
Secure Enclave (by default Touch ID or this Mac's login password, `userPresence`, for
private-key use: the standby is the recovery key, used rarely, and a key of the enrolled
fingers would die when they are enrolled again; `--unlock touch-id` for Touch ID alone,
`biometryCurrentSet`; the owner's ruling; ECIES with SHA-256 and AES-GCM), wipes it, and writes
`/var/db/k5net-approver/standby.key` (the sealed seed, the Enclave key's blob and public
key, the public half's hash) and `standby.public`, each 0600. The seed is never on disk
in the clear, in an argument, the environment or a temp file. Standard output is the
public half alone, in the form C2's `standby` line reads; what was done goes to standard
error. Nothing is decrypted and nothing is asked: only the switch to the standby (a
re-root, later) opens it, on this Mac, behind its unlock. `show` prints the public half
again without decrypting anything. Copy `~/standby.public` to ADMIN's `<DESK>` (sums
compared) for C2's `standby standby.public`; ADMIN makes no standby key (no C1 on a
real network). It is never made twice: a second `create` refuses, writing nothing.
`k5net-remove` keeps `standby.key` and says that deleting it destroys the standby key.

**R2. `network.conf`** (ADMIN). Copy each Mac's `.record` to ADMIN's `<DESK>` (`scp`,
sums compared), and write C2's file with these changes: no `test-network` line and no
`token` line; instead one line per approver, with **its enrolment fingerprint, read by
the person from that approver Mac's own screen (R1) and typed here** (never copied in a
file from the Mac: the record travels by any means, and the typed fingerprint is what
proves it is that Mac's key, control §1):

```
approver <APPROVER_1_NAME>.record <its enrolment fingerprint, typed>
approver <APPROVER_2_NAME>.record <its enrolment fingerprint, typed>
routine-need 2
remove-need 1
hold-one 86400
```

Either case is read, and spaces or hyphens anywhere are left out. A line with no
fingerprint is asked for at R3's terminal (or refused without one). (With two approvers,
a re-root by one alone must be allowed after a hold, control §3.2.)

**R3. Entry 0, for the approvers** (ADMIN):

```sh
k5net network create network.conf --out lab.entry0.unapproved
```

It recomputes each approver's enrolment fingerprint from the record it was given and
refuses, building nothing, unless every bit is the one typed: a fingerprint that is not
the record's (a record swapped on the way, or a typing mistake) is refused **without
showing either value**; a mistyped one that is not a fingerprint at all is refused before
anything is compared. Only then it prints the network (no `TEST NETWORK ONLY` line):
every approval key by its enrolment fingerprint, the policy with all three holds, the
signer and standby keys, each hub and member record and the access rules by 128-bit
fingerprints (32 hex digits in groups of four), each rule in full, and `entry 0, with
no approval yet`. **Keep this screen:** each approver compares its own R4 screen with it. Copy `lab.entry0.unapproved` into APPROVER-1's `<DESK>`.

**R4. Each approver approves entry 0** (APPROVER-1, then APPROVER-2):

```sh
sudo k5net approve <DESK>/lab.entry0.unapproved --approver <APPROVER_1_NAME>        # shows; signs nothing
sudo k5net approve <DESK>/lab.entry0.unapproved --approver <APPROVER_1_NAME> \
    --confirm <the 64 hex digits it showed> --out <DESK>/lab.entry0.partial         # Touch ID
```

The screen is the whole network (this Mac holds no roster yet: what it shows is the
entry's own state, judged by itself), its own key marked `THIS DEVICE`: **compare it,
line by line, with ADMIN's R3 screen** (the same fingerprints in the same places). The
Touch ID prompt says the network's id, every approval key, the policy, the signer and
standby keys and the rules' fingerprint, and as many hubs and members as fit (the rest
counted: "and N more, on the screen"). It writes `lab.entry0.partial` (approved by 1 of 2). Copy that to
APPROVER-2 and run the same there with its name and `--out <DESK>/lab.entry0.approved`:
an approval carried in a `.partial` is checked over this body before anything is shown,
and a forged one or one made for another body is refused. The last approver writes
`lab.entry0.approved`; then C4, C5 (`network cosign lab.entry0.approved`) and C6 as for
the test network. No machine gets the `test-network` mark.

**R5. A change: each approver in turn** (APPROVER-1, then APPROVER-2):

```sh
sudo k5net approve <DESK>/<MEMBER_NAME>.add --approver <APPROVER_1_NAME>          # shows
sudo k5net approve <DESK>/<MEMBER_NAME>.add --approver <APPROVER_1_NAME> \
    --confirm <entry id> --out <DESK>/<MEMBER_NAME>.partial                          # Touch ID
# on APPROVER-2, with its copy of the .partial:
sudo k5net approve <DESK>/<MEMBER_NAME>.partial --approver <APPROVER_2_NAME> \
    --confirm <entry id> --out <DESK>/<MEMBER_NAME>.approved                         # Touch ID
k5net publish 23 <DESK>/<MEMBER_NAME>.approved.submit
```

The same for `approve remove …`, `approve leases …` and `approve rules add|remove
"<rule>"` (an access rule in `network.conf`'s words, `"member:<NAME> member:<NAME> tcp
22"`; the screen and the Touch ID prompt give the rule in full and the rules' 128-bit
fingerprint after the change: APPROVER-2's screen must show the same rule and the same
fingerprint as APPROVER-1's). An invite is approved by one
approver: `k5net add <MEMBER_NAME> --approver <APPROVER_1_NAME> --network network.conf …`
(Touch ID; the prompt gives the invite's name, role, addresses, life, epoch and nonce).
A change that needs two and carries one is refused by the signer and by every machine.

**R6. A new key for an approver** (a Mac replaced, or a key to be retired). On the Mac
whose key is new (a member: its configuration gives the network's id; a Mac that is no
member yet types it, `--network-id <64 hex>`):

```sh
sudo k5net approver enroll --name <APPROVER_NAME> --replace    # the new key beside the old
```

It writes `<APPROVER_NAME>.new.key` and `.new.record`, leaves the old key in use, and
shows the new key's **enrolment fingerprint under the network's id** (without the id it
shows the birth's and says so: that one is refused in a re-root). Carry the `.new.record`
to ADMIN's desk; **read the fingerprint from this Mac's own screen.** On ADMIN, a plan of
the change (one line each; anything not named is carried over):

```text
approver add <DESK>/<APPROVER_NAME>.new.record <the fingerprint, typed from the new Mac>
approver drop <the old key's fingerprint, as the network's screens show it>
```

```sh
sudo k5net reroot build <DESK>/replace.plan --out <DESK>/replace.reroot
```

It asks the daemon for each hub's last `HEAD` and refuses unless every hub reached
reports this machine's last re-root; it shows each hub's head and `est`, the time it
sets (the highest `est`; a `time <seconds> [lower]` line sets another), the plan as
written and the screen the approvers will see (the warning block first: the key added
and dropped, the counts, the policy, the signer keys, the time, each suspension and veto
that ends). A fingerprint typed wrong, the birth's, or none is refused, and neither value
is shown. Then on each approver Mac **of the base** (the old key approves; the new one
can't approve the re-root that adds it):

```sh
sudo k5net approve <DESK>/replace.reroot --approver <APPROVER_1_NAME>          # shows
sudo k5net approve <DESK>/replace.reroot --approver <APPROVER_1_NAME> \
    --confirm <entry id> --out <DESK>/replace.partial                          # Touch ID
# on APPROVER-2, with its copy of the .partial:
sudo k5net approve <DESK>/replace.partial --approver <APPROVER_2_NAME> \
    --confirm <entry id> --out <DESK>/replace.approved                         # Touch ID
k5net publish 23 <DESK>/replace.approved.submit
```

The form is said on the screen and in the prompt before the touch: two approvals,
applied at once. **One approver alone** (`--held`, when the other Mac is lost) makes the
held form: every machine holds it for the base's `hold_one`, shows it in `k5net
node-status` (`held re-root <id> left <seconds>`) and as an alarm, and the signer
co-signs no ordinary entry meanwhile (`SUBMIT_RESULT code 9`). **The other approver
stops a held re-root it did not make with a veto:**

```sh
sudo k5net veto <the fingerprint of the key to veto> --approver <APPROVER_2_NAME>   # shows
sudo k5net veto <fingerprint> --approver <APPROVER_2_NAME> --confirm <digest>        # Touch ID
k5net publish 26 <DESK>/k5net-veto-<digest8>.veto.publish
```

No Mac is offered a veto of its own key. The signer's answer to a `publish 23` is in
ADMIN's `k5net node-status` (`SUBMIT_RESULT code N`: 0 co-signed; 1 not on its head; 2 a
signature; 3 a bad change, a veto, lift or base_epoch left out, or a number of approvals
other than the one the change needs; 4 that position is signed already (a re-root on
that head, or another body there); 7 a limit: this approval key's removals (approve with
the other key), or a second rotation of one machine inside 3,600 s; 8 the signer is
catching up, or has heard no hub for 150 s: run the same `k5net publish` again, in a few
seconds for the first and after a hub's next `HEAD` for the second (within a minute; with
one hub there is no other to hear); 9 a re-root is held; 10 the log is forked, and the
signer holds the proof: R12). Once this Mac's roster lists
the new key, `sudo k5net approver promote <APPROVER_NAME>` renames the new files over
the old ones, each in one atomic `rename`; it refuses while the roster does not list the
new key.

**Not in the tool yet** (each a later job): objections (§5.4), the recovery key's forms,
and a re-root past the `SUBMIT` size limit other than by file (`k5net submit` at the
signer's console). The switch to the standby key is R9, the brand-new signer key R10,
and a re-root that ends a freeze R12.

**R7. The owner's Touch ID checklist** (on the owner's laptop: items 1, 2, 6 and 7 first
in R0, with a throwaway key; then all of it once at the end. These need a person, and
the compute Macs have no Touch ID). Run each and send what it showed:

1. **macOS 27:** `sw_vers` prints 27.x; R1's `enroll` there makes the key.
2. **The prompt's text, whole:** a `--confirm` run shows a Touch ID dialog whose text
   names the entry and its effects (for an add: the machine's name, role, addresses,
   device key and record fingerprint) and matches the screen above it, **and the whole
   text shows, to its last word** (the tool bounds it to 1,024 characters; an entry 0
   with every hub and member is the longest). If macOS cuts it, stop and report. A photo
   of the dialog is the evidence.
3. **Touch ID from sudo:** the dialog appears for `sudo k5net approve …` in Terminal.
4. **Cancel:** press Cancel. `k5net approve` ends with `Touch ID was cancelled or did
   not match (com.apple.LocalAuthentication <code>): nothing was signed`; send the code;
   no `.partial` or `.approved` is written.
5. **A wrong finger:** a finger not enrolled is refused the same way (after macOS's own
   tries), nothing written.
6. **No password fallback, for a `--unlock touch-id` key** (`check-strict` in R0): the
   dialog offers no "Use Password". For a default key (`check-only`) it does, and the
   login password signs.
7. **The access control read back:** `sudo k5net approver show <APPROVER_NAME>` passes
   (the Enclave's key read back as `biometryCurrentSet`, or `userPresence` for a default
   key, with private-key use) and its `unlock` line is the one chosen. **If it
   refuses** ("the key's access control is not the one its key file names…"),
   the check failed closed: stop, report the line, and do not use the approver. It is
   never loosened blind (R0).
8. **A finger added kills a `--unlock touch-id` key:** on a throwaway name (`enroll
   --name check-strict --unlock touch-id`), add a finger in System Settings, then `sudo
   k5net approver show check-strict` or an approval with it fails; a default key
   (`check-only`) still works. Delete `/var/db/k5net-approver/check-*.*` after.
9. **An approver's new key** (R6, once, on a test network): `enroll --replace` on the
   Mac, the re-root naming the new key and dropping the old, approved with Touch ID and
   applied; then an approval with the old key is refused, and one with the new key is
   taken. Send both screens, the refusal's words included.

**R8. Uninstall.** F1's `k5net-remove` **keeps** `/var/db/k5net-approver` and prints a
line naming it and why: deleting it deletes this Mac's approval key, and the network
lacks that approver until a re-root lists a new key. Delete it by hand (`sudo rm -rf
/var/db/k5net-approver`) only once the network no longer lists the key, or the network
itself is gone.

**R9. The switch to the standby key** (control §5.3: the signer is dead or compromised;
re-root part 2). The standby is on APPROVER-2 (the laptop, R1b); the new signer host is
a member already (installed as any machine, its record on ADMIN's desk). In order:

```sh
# APPROVER-2: the key that will be the standby after the switch (any time before)
sudo k5net standby create --next > ~/standby-next.public
# the NEW SIGNER HOST: a one-time transport key, signed by its device key; its screen
# shows this machine's device key: read it there, it is typed on the laptop (--to)
sudo k5net standby receive --prepare        # writes <STATE_DIR>/standby-transport.public
# ADMIN: the plan (carry standby-next.public to <DESK>)
#   signer switch <DESK>/standby-next.public <the old signer's member name>
#   role <the new host's name> signer
#   (the old signer's machine is removed in the same re-root, control §5.3; `... keep`
#   keeps it, and every screen and Touch ID prompt then says KEEPS)
sudo k5net reroot build <DESK>/switch.plan --out <DESK>/switch.reroot
# APPROVER-1 then APPROVER-2: two approvals, as R6 (applied at once)
# APPROVER-2 (the laptop): co-signed by the standby, the seed sealed to the transport key
sudo k5net reroot cosign-standby <DESK>/switch.approved --to '<the new host's device key>' --transport <its standby-transport.public>   # shows
sudo k5net reroot cosign-standby <DESK>/switch.approved --to '<...>' --transport <...> --confirm <entry id> --out <DESK>/switch.cosigned   # ONE Touch ID
# any machine: publish it (every machine applies it at once; the old signer stops signing)
sudo k5net import <DESK>/switch.cosigned.file      # the co-signed entry as a file (cosign-standby writes it)
# the NEW SIGNER HOST: take the seed (the re-root judged by its own roster and the seed
# checked against its active key); a receipt; the move in <STATE_DIR>/standby-move.log
sudo k5net standby receive --take <switch.cosigned.move> --reroot <switch.cosigned>
#   then `role signer` in its configuration, and start it: it catches up and signs
#   receipt lost on the way? `sudo k5net standby receipt --out <file>` makes it again
#   (the same re-root and transport key, by the moved key; refused once that key is gone)
# APPROVER-2: the receipt checked (the switch and the transport key this laptop sealed
# to), then the laptop's sealed copy destroyed; its record kept
sudo k5net standby moved <the host's standby-receipt>
```

`cosign-standby` refuses, before any Touch ID, a transport key that is not the one of the
member named with `--to` (its device key, typed from the new host's own screen), a
member with the role signer in the state the switch makes, and signed by that member's
device key: whoever could swap it, the old signer's machine among them, would be handed
the signer's key. The Touch ID prompt names both acts: the
co-signature and the move to that member (its record's and the transport key's
fingerprints). Then, in memory: the seed opened, the standby's record written, the
co-signature made and checked, the seed sealed to the transport key, forgotten.
**What an attacker gets:**
- **On the path:** nothing from the move file, now or after a quantum computer (both
  key exchanges would have to fall). A changed file is refused, and one replayed to
  another host does not open.
- **On the laptop while the command runs:** the seed, for that one command.
- **On the laptop after the receipt:** nothing.
- **Stated limit:** a copy of the sealed file taken earlier still opens on this Mac with
  this finger. R10 makes every such copy open a key every machine refuses. Until then,
  `standby moved` keeps the standby's record (`standby.record.moved-…`), so a restored
  copy signs no second re-root on a head the moved standby signed on.

**R10. Retiring the moved key** (control §5.4; run after EVERY switch, as soon as the new
signer's heartbeat is accepted everywhere). **What the day costs:** for 86,400 seconds
the signer co-signs no ordinary entry (`SUBMIT_RESULT code 9`). Nothing is added or
changed meanwhile; suspension still works, and every machine shows the held re-root.

```sh
# the NEW SIGNER HOST: a brand-new key, made where it is used, beside the one in use
sudo k5net key --signer [--sealed] --next     # writes <STATE_DIR>/signer-next.public
# ADMIN: the plan line   signer new <the host's signer-next.public>
sudo k5net reroot build <DESK>/retire.plan --out <DESK>/retire.reroot
# APPROVER-1 then APPROVER-2: two approvals (no other form: one alone is refused)
# the NEW SIGNER HOST: co-signed by the brand-new key
sudo k5net reroot cosign-new <DESK>/retire.approved --confirm <entry id> --out <DESK>/retire.cosigned
# any machine: publish it; every machine holds it for 86,400 seconds
sudo k5net import <DESK>/retire.cosigned.file
```

Every screen and prompt says: "a brand-new signer key: two approvals, held one day, and
stopped if a signer key of this network objects". At the hold's end the daemon on the
signer host signs with the key the state names as active. With the keys kept as files,
the moved key's file is overwritten and the brand-new key takes its name, with no
restart: the daemon asks for its key when it applies the re-root, catches up from the
hubs (control §5.2) and signs the new generation's heartbeats. **With
`signer-key sealed`** systemd keeps the credentials, so the daemon can't swap them: at
the hold's end it raises an alarm, and `k5net doctor` shows `signer key: fail` until
this is done, on the signer host:

```sh
sudo k5net key --signer --sealed --promote-next   # the brand-new key sealed as signer-key; the moved one overwritten and gone
sudo systemctl restart k5net-signer
```

`--promote-next` refuses until this machine's roster names the brand-new key as active
(the hold has ended). The key passes through memory alone. **This is a recorded check
at bring-up, as T5c is** (no compute machine has `systemd-creds` and a TPM, so no test
runs it). On the real signer host, after the restart, record:

```sh
sudo ls -l /etc/k5net-signer-credstore/                                           # signer-key.cred only: no signer-key-next.cred, no .new
sudo k5net key --signer --check --config /etc/k5net-signer/signer.conf; echo "check exit $?"   # opens it; prints its fingerprint only; exit 0
k5net --socket /run/k5net-signer/k5net.sock doctor | grep -E 'signer key|roster'  # no `signer key: fail`
```

`--check` opens the credential and prints only its public key's fingerprint, compared
with the roster's active signer key: the key itself is never printed (never use
`systemd-creds decrypt` here without `> /dev/null`).

**Result (to be filled in on the real host):** promote ran: ___ ; `--check`'s line and
exit: ___ ; the moved key's credential gone (`ls`): ___ ; doctor's `signer key` line:
___ .

If the
re-root is dropped (an objection, a veto), every machine's status says so: a signer key
is in someone else's hands. The answer is the next standby switch (R9), then R10 again.

**R11. The owner's checks for the standby** (the owner's laptop; the compute Macs have
no Touch ID). Run each and send what it showed:
1. **Decrypt behind Touch ID, once each time:** on a throwaway network, `standby create`,
   then `reroot cosign-standby … --confirm`. The prompt appears once, names the re-root
   and the move, and Cancel ends it with "Touch ID was cancelled or did not match …:
   nothing was decrypted" and nothing written.
2. **A copy dies with a finger change** (a `--unlock touch-id` standby only; the default
   one lives through it): copy `standby.key` aside (`sudo cp -p`), add or
   remove a finger in System Settings, then put the copy back and run `sudo k5net
   standby show`. It must refuse, and `k5net doctor` must show the standby as `fail`,
   or as `warn` if the daemon (root) could not have the Enclave restore it at its start.
   Then remove the copy.
3. **Out of Time Machine:** `tmutil isexcluded /var/db/k5net-approver` says excluded.
   Then, on a throwaway Mac or name, restore a local snapshot taken before `standby
   moved`, and report what it brings back. The answer to what it brings back is R10, not
   this check.

**R12. Ending a freeze** (control §4.2: the signer's key co-signed two bodies on one
parent `B`; every machine that holds both shows `FROZEN by a fork proof` and an alarm,
changes nothing in its log, and nothing but a re-root ends it). On ADMIN:

```sh
k5net status | grep -E 'FROZEN|alarm'               # FROZEN by a fork proof …
# a plan of what the re-root changes (anything not named is carried over); with nothing
# to change, a `time <seconds>` line alone
sudo k5net reroot build <DESK>/end.plan --out <DESK>/end.reroot
#   its screen says where it goes: ADMIN's head still B (it took neither body): there;
#   its head one entry further (it took one body before the other came): on its own
#   head, or on the head of the other branch with --on '<that head's fingerprint>'
#   (the screen lists the heads; another branch's re-root leaves ADMIN's own)
sudo k5net reroot build <DESK>/end.plan --on '<fingerprint>' --out <DESK>/end.reroot
```

Then the two approvals and `publish 23` as R6. Every screen and Touch ID prompt says
"ENDS THE FREEZE at the fork on <B>", both bodies by their fingerprints (ADMIN's own
marked), which branch the re-root follows, and the removals on either branch: those stay
in force whatever the new state lists (§4.3), so check the names. **APPROVER-2's screen
must show the same bodies, branch and names as APPROVER-1's.** Once applied, `k5net
status` on each machine no longer says FROZEN and the alarm is gone. A fork means the
signer's key signed twice: treat it as compromised, and the next step is the switch to
the standby (R9), then R10.

**STOP R.**

## TEST stage: the signer on a host of its own

For the TEST stage only (the release review's allowance): **SRV**, a public Linux server,
runs the hub alone; **SIG**, a second public Linux server with an IP address of its own,
runs the signer, which dials out to the hub like any member and takes nothing inbound.
The two Macs behind NAT are **ADMIN** (the admin's machine, the SSH client) and
**MEMBER** (it joins by invite as role `server`, the SSH server). It is the sheet above
with these changes; every step not named here is as above, with HUB-A read as SRV's hub,
HUB-B and its lines left out, and SIGNER read as SIG's signer.
`dist/v0.1/test/bringup-test.sh` runs this layout in network namespaces, with NATs and
SIG's firewall, from B to F.

**A signer needs an IP address of its own, never the hub's host.** On the hub's host it
would send to the hub's public address from that same address, and a path request whose
source is one of a machine's own addresses is never answered (k5p-paths §2: nobody
honest sends from there, and the answer would go to the machine itself). So its path to
the hub would never be validated, and it would never catch up (the TEST stage's first two
rehearsals, one SRV for both). The same holds for any member on a hub's host. A daemon
whose roster puts a hub at one of its own addresses says so in its log
(`hub-on-own-address`, a warning).

**The signer on SIG.**

| | |
|---|---|
| unit | `k5net-signer.service` |
| runs as | the system user `k5net-signer`, with no capability |
| configuration | `/etc/k5net-signer/signer.conf` |
| state (keys, roster, desk) | `/var/lib/k5net-signer` (`<SDESK>` = `/var/lib/k5net-signer/desk`) |
| control socket | `/run/k5net-signer/k5net.sock` |
| UDP | `0.0.0.0:<SIGNER_PORT>` (`<PORT>` is fine): nothing gets in but replies |
| tunnel | none (`tunnel off`): no TUN, no address, no route |
| signer key | sealed where SIG has a TPM: `/etc/k5net-signer-credstore/signer-key.cred` (T2), never in the clear; else `/var/lib/k5net-signer/keys/signer-key`, 0600 `k5net-signer` |

- **Why `tunnel off`.** The signer's machine carries no IP packet (policy §2, §3: it has
  sessions with the hubs only), so its daemon opens no interface at all. `tunnel off` is
  refused with any other role. With it the daemon needs neither root nor any capability
  (the daemon asks for root only when it opens a tunnel). It still reads the machine's
  addresses from the kernel's event socket (no privilege needed), which it sends from.
- **Its own user.** Its configuration, keys and state are that user's alone (0700
  directories, 0600 files).
- **Its key sealed at rest, where SIG offers it** (T0 says so). With a TPM and systemd
  250 or later, T2 makes the signer key in memory and hands it to `systemd-creds
  encrypt` on its standard input, sealed to SIG's TPM and host key: it is never in a
  file in the clear, an argument or the environment. At each start systemd decrypts it
  into the service's credentials directory (in memory, readable by `k5net-signer`
  alone), and the daemon, told `signer-key sealed`, reads it there and nowhere else; if
  the credential won't open, the signer doesn't start. T3 and T5 open it with
  `systemd-creds decrypt`, as root. The credential is bound to the TPM, not to the boot
  measurements (no PCR), so a firmware or Secure Boot update doesn't stop the signer; a
  copy of the disk alone can't be opened (T5c shows it). A TPM cleared or a host
  replaced loses the key: the network goes on with the standby signer key (a re-root).
- **Without a TPM, never silent.** T0 and the daemon's log say `signer key NOT sealed:
  this host has no TPM`, as a warning; keep SIG on full-disk encryption. The key is
  `keys/signer-key`, `k5net-signer`'s, 0600, in its 0700 folder `keys` and the 0700
  state folder `/var/lib/k5net-signer`, both `k5net-signer`'s; every folder above those
  (`/var/lib`, `/var`, `/`) is root's alone and neither group- nor world-writable: T0
  checks it (the folders before T1, the key after T2), and the daemon refuses to start
  otherwise, saying which.
- **Nothing in from outside: SIG's inbound firewall.** SIG's firewall drops everything
  inbound but replies (established, related), `lo`, and the operator's SSH; **there is no
  rule for k5net**. The signer dials the hub at `<HUB_A_PUBLIC_V4>:<PORT>` (the roster's);
  the hub's answers are replies. **The firewall must be persisted and loaded by
  `nftables.service`** (Ubuntu's: it loads `/etc/nftables.conf` at boot): the signer's
  unit has `Requires=nftables.service` and `After=nftables.service`, so it never runs if
  the ruleset failed to load. Check before T6: `systemctl is-enabled nftables.service`
  says `enabled`, `systemctl is-active nftables.service` says `active`, and
  `/etc/nftables.conf` holds the ruleset `nft list ruleset` shows (the default drop, SSH,
  and nothing for `<SIGNER_PORT>`).
- **SRV's firewall** (A4) opens the hub's UDP `<PORT>` as before; nothing for the signer.
- **Its socket is root's to use:** every signer command that goes to the daemon is
  `sudo k5net --socket /run/k5net-signer/k5net.sock …`. The offline tools that write its
  files (`key`, `network record`, `network cosign`) run as its user, `sudo -u
  k5net-signer k5net …`, so that what they write is that user's.
- **The leases without heartbeats,** as the release review asked them stated: data flows on a
  direct path for **900 s** after the last heartbeat where either machine has role 4
  (laptop), and for **86,400 s** between machines of the other roles (a pair uses the
  smaller of its two roles' numbers); on a relayed path for **604,800 s**. After that the
  session stays up and carries control frames only, until a heartbeat arrives. These are
  the defaults: `network.conf` sets none. In this stage ADMIN is `admin` and MEMBER is
  `server`, so each direct lease is 86,400 s.

**The order.** T0 on SIG first, its output sent back before anything is installed; A
on SRV and on SIG; B1 the hub, T1 the signer; B2 the hub, T2; B3 the
hub, T3; C as above with the `network.conf` below, C4 on SRV's and SIG's configurations,
T5 in place of C5 (on SIG), then T5c where SIG's key is sealed, C6 on SRV's hub and
ADMIN; D1 the hub, then T6 on SIG; D2
with the signer's commands of T6; E with T7 (on SIG) in place of E2; F with T8 on SIG.
Files go between SIG and ADMIN, and SIG and SRV, as B3 says: copied, the sha256 compared
at both ends.

**T0. The host checked** (SIG, root, read-only, before anything of k5net is there):

```sh
sudo sh signer-host-check.sh > signer-host-check.txt 2>&1; echo "exit $?"
```

It prints what listens (`ss -lntup`), the inbound firewall (`nft list ruleset`,
`iptables-save`, `ip6tables-save`, `ufw` where installed, and nftables.service), the TPM
and `systemd-creds`, systemd's version, and k5net's own names; it changes nothing. Send
`signer-host-check.txt` back whole. Check: `exit 0` (`exit 3` is a refusal: a `REFUSED`
line says what); its last lines are `check:` lines: `check: firewall: …` (the input
hook's policy is `drop`, and nftables.service is enabled and active, or the firewall is
set up before T6), `check: sealing: offered …` (T1 and T2 take their sealed form) or
`not offered (…)` with the line `WARN signer key NOT sealed: this host has no TPM`, `check:
key folders: …` (the folders above the signer's state, root's alone and not group- or
world-writable), and `check: k5net: nothing of the signer's here yet`. `ss` must show
nothing on `<SIGNER_PORT>`.

**T1. The signer installed** (SIG). `<SIGNER_V4>`, `<SIGNER_V6>` are the signer's tunnel
addresses, as `network.conf` gives them (no interface carries them):

```sh
# the program, in a version directory of its own; `current` names the one that runs
# (the service starts it there); /usr/local/bin/k5net is a link for your shell
v=$(./k5net version | cut -d" " -f2)
install -d -m 0755 /usr/local/lib/k5net /usr/local/lib/k5net/$v
install -m 0755 k5net /usr/local/lib/k5net/$v/k5net
ln -s /usr/local/lib/k5net/$v /usr/local/lib/k5net/current
ln -s /usr/local/lib/k5net/current/k5net /usr/local/bin/k5net
useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin k5net-signer
install -d -m 0700 -o k5net-signer -g k5net-signer /etc/k5net-signer /var/lib/k5net-signer /var/lib/k5net-signer/desk
cat > /etc/k5net-signer/signer.conf <<EOF2
network-id 0000000000000000000000000000000000000000000000000000000000000000
role signer
tunnel off
address <SIGNER_V4>
address <SIGNER_V6>
mesh <MESH_V4>
mesh <MESH_V6>
listen 0.0.0.0:<SIGNER_PORT>
state-dir /var/lib/k5net-signer
socket /run/k5net-signer/k5net.sock
user-socket off
EOF2
chown k5net-signer:k5net-signer /etc/k5net-signer/signer.conf
chmod 0600 /etc/k5net-signer/signer.conf
install -m 0644 k5net-signer.service /etc/systemd/system/k5net-signer.service
install -m 0644 journald@k5net.conf /etc/systemd/journald@k5net.conf   # the log: 7 days
systemctl daemon-reload
```

Where T0 said `check: sealing: offered`, also (the sealed key's folder, the unit's
drop-in, and the setting):

```sh
install -d -m 0700 -o root -g root /etc/k5net-signer-credstore
install -d -m 0755 /etc/systemd/system/k5net-signer.service.d
install -m 0644 k5net-signer-sealed.conf /etc/systemd/system/k5net-signer.service.d/sealed.conf
echo "signer-key sealed" >> /etc/k5net-signer/signer.conf
systemctl daemon-reload
```

Do not start it yet. Check: `ls -ld /etc/k5net-signer /var/lib/k5net-signer` shows
`drwx------ k5net-signer`; sealed, `systemctl cat k5net-signer.service` ends with
`LoadCredentialEncrypted=signer-key:/etc/k5net-signer-credstore/signer-key.cred`. Undo:
T8.

**T2. The signer's keys** (SIG, in place of B2's SIGNER line). The device key and the key
file, as the signer's user:

```sh
sudo -u k5net-signer k5net key --config /etc/k5net-signer/signer.conf
```

Then the signer key. **Sealed** (T1's sealed form), as root, one command: the key is made
in memory and sealed straight into its credential, which is then opened and checked
against the public half it prints:

```sh
sudo k5net key --signer --sealed --config /etc/k5net-signer/signer.conf
```

Check: it prints `signer public=…` and `sealed into
/etc/k5net-signer-credstore/signer-key.cred`; `ls -l /var/lib/k5net-signer/keys` shows
`device-key` alone. **Not sealed** (no TPM), as the signer's user, then T0 again:

```sh
sudo -u k5net-signer k5net key --signer --config /etc/k5net-signer/signer.conf
sudo sh signer-host-check.sh > signer-host-check-2.txt 2>&1; echo "exit $?"
```

Check: `ls -l /var/lib/k5net-signer/keys` shows `device-key` and `signer-key`, each
`-rw------- k5net-signer`; the check says `exit 0`, `check: signer key: k5net-signer's,
0600, in its 0700 folders` and the `WARN … NOT sealed` line. Send it back with T0's.

**T3. The signer's record** (SIG), then carried to ADMIN as B3 says. Sealed, as root (it
opens the credential with `systemd-creds decrypt`); not sealed, as the signer's user:

```sh
sudo k5net network record /var/lib/k5net-signer/desk/signer.record --config /etc/k5net-signer/signer.conf             # sealed
sudo -u k5net-signer k5net network record /var/lib/k5net-signer/desk/signer.record --config /etc/k5net-signer/signer.conf   # not sealed
```

**C2's `network.conf` for this stage** (ADMIN): one hub, and the access rules. ADMIN may
open TCP 22 and ping to MEMBER; nothing else opens in either direction, and nothing
reaches ADMIN but replies (no rule ever names the signer or a hub):

```text
name lab
test-network yes
v4 <MESH_V4>
v6 <MESH_V6>
signer signer.record
standby standby.public
token <the 68 hex digits C1 printed for t1>
token <the 68 hex digits C1 printed for t2>
hub hub-a.record <HUB_A_PUBLIC_V4>:<PORT>
hub-address hub-a.record <HUB_A_V4> <HUB_A_V6>
member admin.record admin admin <ADMIN_V4> <ADMIN_V6>
member signer.record signer signer <SIGNER_V4> <SIGNER_V6>
routine-need 2
remove-need 1
hold-one 86400
rule role:admin role:server tcp 22
rule role:admin role:server icmp
```

MEMBER joins with `--role server` (E1) and is the only `server`, so the first rule admits
TCP 22 to it from ADMIN alone. E3 says `sent to 1 hub(s)`. E7's pings go one way only:
on ADMIN, `k5net ping <MEMBER_V4> --count 5` and `ping -c 5 <MEMBER_V4>`; a ping from
MEMBER to ADMIN is refused by design.

**The fleet's starting policy**, for the home machines once they are all in the
network, is `fleet-policy.conf` in this package: admin to every member but the signer SSH,
Screen Sharing (TCP 5900) and ping; laptop to server and mini SSH and ping; and the
service rows (laptop to server and mini, server and mini among themselves), which ship
commented out with a `<PORT>` placeholder. To open a service, put its port in place of
`<PORT>` and uncomment that line; a line uncommented with the placeholder left in is
refused with its line number. A new network names the file in `network.conf` with the
line `rules fleet-policy.conf` (the file beside it) in place of `rule` lines. A running
network takes it rule by rule with `k5net approve rules add "<rule>"` (R5), and drops the
stage's rules with `k5net approve rules remove "<rule>"`.

**Names**: once a machine runs, every member of its roster resolves as
`<name>.k5net` (the roster's name: `ssh admin@laptop.k5net`, `ping member1.k5net`), the
machine itself and the signer's machine included, with every hub down too. They are a
block in `/etc/hosts` between `# BEGIN k5net (managed by k5net: do not edit between these
lines)` and `# END k5net`; no other line of the file changes, and no resolver is
configured. Linux: the daemon writes the block to `/run/k5net/hosts.block`, and
`k5net-hosts.service` (started by `k5net-hosts.path`, B1) judges it and puts it in
`/etc/hosts`. macOS: the root helper does it, then flushes the name cache. `k5net
doctor`'s `names block` line says whether the file holds the block; F1 takes it out.

**C4 on SIG** is the `sed` on `/etc/k5net-signer/signer.conf`; on SRV, as above.

**T5. The co-signature** (SIG, in place of C5). Not sealed, as the signer's user; sealed,
as root (`sudo k5net network cosign …` with the same arguments, which opens the
credential), and then `chown -R k5net-signer:k5net-signer /var/lib/k5net-signer` so
that what it wrote is the signer's user's:

```sh
install -m 0600 -o k5net-signer -g k5net-signer lab.entry0.approved /var/lib/k5net-signer/desk/
sudo -u k5net-signer k5net network cosign /var/lib/k5net-signer/desk/lab.entry0.approved \
    --out /var/lib/k5net-signer/desk/lab.entry0 --config /etc/k5net-signer/signer.conf
```

Check: `ls -l /var/lib/k5net-signer` shows `state`, `top`, `est`, `signer-time`,
`signer-record` and `test-network`, each `k5net-signer`'s. Carry
`/var/lib/k5net-signer/desk/lab.entry0` to SRV's `/var/lib/k5net/desk/` and to ADMIN's
`<DESK>` for C6.

**T5c. The sealed key opens on SIG alone** (sealed only; evidence for the release review).
Copy the credential (it is not secret without SIG's TPM) to a second Linux machine with
systemd 250 or later, never a hub's or the signer's, and try to open it there. Its key
is thrown away, never shown: standard output goes to `/dev/null`.

```sh
sha256sum /etc/k5net-signer-credstore/signer-key.cred                      # SIG
systemd-creds decrypt --name=signer-key signer-key.cred - > /dev/null; echo "exit $?"   # the second machine, as root
rm signer-key.cred                                                           # the second machine
```

Check: the sums match at both ends, and on the second machine `decrypt` fails (an error
naming the TPM or the host key, and an exit other than 0). Keep both outputs for the
bring-up evidence. If it opens there, stop: the key is not bound to SIG.

**T6. The signer started** (SIG, after the hub's D1):

```sh
systemctl enable --now k5net-signer.service
k5net --socket /run/k5net-signer/k5net.sock doctor
ps -o user=,pid= -C k5net
grep -E '^Cap(Eff|Prm|Amb)' /proc/$(systemctl show -p MainPID --value k5net-signer.service)/status
ss -uanp | grep k5net
```

Check: `doctor` has no `fail` line, `roster` says `ready; epoch 0`, and `interface` says
`none: tunnel off`; sealed, `journalctl --namespace=k5net -u k5net-signer` has
`event=signer-key sealed=/run/credentials/k5net-signer.service` (not sealed, it has
`event=signer-key-not-sealed` and its `why`); `ps` shows the daemon
as `k5net-signer`; the three capability lines are all zeros; `ss` shows its socket on `0.0.0.0:<SIGNER_PORT>` only; `nft list ruleset`
shows no rule letting `<SIGNER_PORT>` in; its log has no `hub-on-own-address`. D2's
SIGNER command is `k5net --socket /run/k5net-signer/k5net.sock node-status` (`caught up:
true`). Logs: `journalctl --namespace=k5net -u k5net-signer`. Undo: `systemctl disable --now
k5net-signer.service`.

**T7. The invite's co-signature** (SIG, in place of E2):

```sh
install -m 0600 -o k5net-signer -g k5net-signer <MEMBER_NAME>.invite-request /var/lib/k5net-signer/desk/
k5net --socket /run/k5net-signer/k5net.sock cosign-invite \
    /var/lib/k5net-signer/desk/<MEMBER_NAME>.invite-request /var/lib/k5net-signer/desk/<MEMBER_NAME>.invite
```

Carry `/var/lib/k5net-signer/desk/<MEMBER_NAME>.invite` back to ADMIN's `<DESK>`.

**T8. The signer removed** (SIG): F1's one command, from the package's folder, which
removes the signer's items (`k5net-signer.service` and its drop-in directory,
`/etc/k5net-signer`, `/etc/k5net-signer-credstore`, `/var/lib/k5net-signer`, the user
`k5net-signer`) with the rest:

```sh
sudo sh k5net-remove --yes
```

F2 on SIG, read-only: `sudo sh k5net-remove --check` (`k5net-remove: nothing of k5net
left`) and `ss -uanp | grep -c k5net` (`0`).
