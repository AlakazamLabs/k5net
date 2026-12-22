> Experimental. K5P is a new protocol that has not had an outside security review. Don't rely on it to protect anything that matters until it has.

# k5net v0.0.1 test pair: the run sheet

Two machines, joined by k5net: **the Mac** (Apple silicon, usually behind a NAT) and **the
Linux machine** (Ubuntu 24.04, x86_64, a public address). It is a **test build**
(`dev-static-peers`): each machine lists the other in a peer file. FOOTPRINT.md lists
everything it adds. Do the steps in order. Every command prints what it finds; **send
back the output of each step** whether it worked or not.

- On the Mac, the Mac's owner types every command, and the admin password when `sudo`
  asks for it.
- On the Linux machine, the steps run as written by whoever runs that machine's steps.
- **Keys never travel.** Each machine makes its own key at install. The only thing that
  crosses between them is each one's *public* line (step 2).

The values in angle brackets come with this sheet:

| Placeholder | What |
|---|---|
| `<PORT>` | the UDP port, the same on both |
| `<MESH_V4>`, `<MESH_V6>` | the tunnel's ranges, the same on both |
| `<LINUX_TUNNEL_V4>`, `<LINUX_TUNNEL_V6>` | the Linux machine's tunnel addresses |
| `<MAC_TUNNEL_V4>`, `<MAC_TUNNEL_V6>` | the Mac's tunnel addresses |
| `<LINUX_PUBLIC_V4>`, `<LINUX_PUBLIC_V6>` | the Linux machine's public addresses |
| `<USER>` | an SSH account on the Linux machine (step 5) |
| `<MAC_SEEN>` | **found in step 0**: the Mac's address and port as the Linux machine sees them |

## 0. Before installing anything

**0a. The packages.** Each machine gets its own: `k5net-v0.0.1-macos-arm64.tar.gz` for the
Mac and `k5net-v0.0.1-linux-x86_64.tar.gz` for the Linux machine, with their sha256 given
beside the links. Check the sum, then unpack, and work inside the folder:

```sh
# Mac (Terminal)
shasum -a 256 k5net-v0.0.1-macos-arm64.tar.gz     # must equal the sum given
tar xzf k5net-v0.0.1-macos-arm64.tar.gz && cd k5net-v0.0.1-macos-arm64
# Linux
sha256sum k5net-v0.0.1-linux-x86_64.tar.gz        # must equal the sum given
tar xzf k5net-v0.0.1-linux-x86_64.tar.gz && cd k5net-v0.0.1-linux-x86_64
```

A browser marks a downloaded file for quarantine, and macOS refuses to start a program
that carries the mark and isn't notarized (this build is signed ad hoc only). Nothing to
do about it here: install checks the sums and takes the mark off **its own installed copy**
of `k5net` only. No Gatekeeper setting is changed.

**0b. The tunnel's range must be free on both machines.** Read-only:

```sh
sh k5net-macos.sh check-range <MESH_V4> <MESH_V6>     # Mac
sh k5net-linux.sh check-range <MESH_V4> <MESH_V6>     # Linux
```

Each must say `no route of this machine overlaps it` for both. If one doesn't (a VPN, or a
LAN that uses part of the range), stop and send the output: other addresses are needed.

**0c. Who must reach whom, checked first.** The Mac starts every exchange. Its UDP packets
go to the Linux machine's `<PORT>`, which must be reachable from the internet (opened on
the Linux machine's firewall before this step). The Linux machine sends to the Mac only at
the address in its peer file (step 3), which must be the Mac's address after its NAT: this
check finds it. The Mac opens nothing.

1. Linux (no root needed; it holds the port for 5 minutes, or until Ctrl-C):
   ```sh
   sh k5net-linux.sh udp-check --port <PORT> --seconds 300
   ```
2. Mac, while that runs (no admin needed):
   ```sh
   sh k5net-macos.sh udp-check --to <LINUX_PUBLIC_V4> --port <PORT>
   ```
   It must print `reached, and answered: the Linux machine sees this Mac at <ip>:<port>`.
   **That `<ip>:<port>` is `<MAC_SEEN>`**, the Mac's endpoint in step 3. If the Mac has
   IPv6, run it again with `--to <LINUX_PUBLIC_V6>` and keep that address too
   (`<MAC_SEEN_V6>`).
3. Stop the Linux `udp-check` (Ctrl-C) before step 1: install needs the port free.

Why it matters: in this test build the peer file is the Linux machine's **only** way to
reach the Mac. It never takes an address from a packet it receives (the static file
stands in for the address lists a later version exchanges), so the Mac's endpoint must be
the one the Linux machine sees from outside. If udp-check says **the NAT changed the
port**, the test can still run. But when that NAT's mapping expires (an idle minute or
two, or the Mac's sleep), the Mac may come back from another port that the Linux machine
doesn't know, and the link stays down until step 3's Linux `peer` is run again with the
new endpoint. Say so in the results.

If nothing answers: is the Linux `udp-check` running, is UDP `<PORT>` open there, and does
the Mac's network let UDP out? Send both outputs.

## 1. Install on each machine

```sh
# Linux
sudo sh k5net-linux.sh install --address <LINUX_TUNNEL_V4> --address <LINUX_TUNNEL_V6> \
    --mesh <MESH_V4> --mesh <MESH_V6> --port <PORT>
# Mac
sudo sh k5net-macos.sh install --address <MAC_TUNNEL_V4> --address <MAC_TUNNEL_V6> \
    --mesh <MESH_V4> --mesh <MESH_V6> --port <PORT>
```

Each checks everything before it changes anything (the sums, nothing of k5net already
there, the port free, the range free), puts the files in place, makes the machine's key,
starts the service and ends with `k5net doctor` and `== installed`. No peers yet: the
tunnel's interface is up with no one on it.

## 2. Each machine prints its own public line

```sh
sudo sh k5net-linux.sh key > linux.line     # Linux
sudo sh k5net-macos.sh key > mac.line       # Mac
```

Each file is one line, `peer id=… key=… kem=…`, about 2.5 KB of hex: **public keys only**.
Copy the files across as files (never retyped or edited): `mac.line` to the Linux machine,
`linux.line` to the Mac.

## 3. Each machine's peer file

```sh
# Mac: the Linux machine, at its public addresses
sudo sh k5net-macos.sh peer --line linux.line \
    --endpoint <LINUX_PUBLIC_V4>:<PORT> --also '[<LINUX_PUBLIC_V6>]:<PORT>' \
    --inner <LINUX_TUNNEL_V4>,<LINUX_TUNNEL_V6>
# Linux: the Mac, at the address udp-check saw (step 0c)
sudo sh k5net-linux.sh peer --line mac.line --endpoint <MAC_SEEN> \
    --inner <MAC_TUNNEL_V4>,<MAC_TUNNEL_V6>
```

On the Linux machine, add `--also '[<MAC_SEEN_V6>]'` if step 0c found one (the quotes
keep the shell from reading the brackets). The Mac gets both
of the Linux machine's endpoints. A Mac with no IPv6 makes no path over it, so the `--also`
does no harm there. Each `peer` writes the file and restarts the daemon, which reads it at
start. A bad line stops the daemon with the line's number, and `peer` prints the log.

## 4. Start, then status

Both daemons are running after step 3. Within a minute:

```sh
sudo sh k5net-macos.sh status     # Mac
sudo sh k5net-linux.sh status     # Linux
```

What to see, in `k5net status`: the peer's line, then `session normal` (it is
`restricted` for the first seconds, while the pair's post-quantum key is made), and a
`path in use: … validated` with its round trip (`srtt`). In `k5net doctor`, no `fail`
line. If there is no session after a minute, send both outputs; `sudo /usr/local/bin/k5net
status --all` on each also shows the paths still being probed.

The Mac's firewall: `/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate`
(read-only) says whether it is on. If it is on and blocks k5net, the Mac's status stays at
`session none` or `no validated path yet` although step 0c answered (step 0c's `nc` is
Apple's own program, which that firewall lets through by default; this `k5net` is signed
ad hoc only). Send that output too; don't change the firewall.

## 5. Ping, and SSH across

```sh
# Mac: the daemons' own echo through the tunnel (answered by the Linux daemon, so the
# Linux machine's firewall doesn't matter), both families
sudo /usr/local/bin/k5net ping <LINUX_TUNNEL_V4> --count 5
sudo /usr/local/bin/k5net ping <LINUX_TUNNEL_V6> --count 5
# Mac: SSH to the Linux machine through the tunnel. The first time, ssh asks to trust the
# host key under this new address: it is the same machine, the same fingerprint as at
# its public address
ssh <USER>@<LINUX_TUNNEL_V4> 'uname -sr; echo through the tunnel'
# Linux: ordinary ping of the Mac through the tunnel, and the daemon's echo
ping -c 5 <MAC_TUNNEL_V4>
sudo k5net ping <MAC_TUNNEL_V4> --count 5
```

A plain `ping <LINUX_TUNNEL_V4>` **from the Mac** gets no answer, and that is expected: the
Linux machine's firewall takes only SSH and the UDP port, on every interface, the tunnel's
included (FOOTPRINT.md). If the Linux machine's plain ping of the Mac gets no answer, the
Mac's firewall may be in stealth mode. Note it; `k5net ping` is the check.

## 6. Throughput

From the Mac, 256 MiB each way over SSH, through the tunnel and then over the plain
internet path to the same machine, so the two can be compared (SSH's own encryption is in
both):

```sh
time (dd if=/dev/zero bs=1048576 count=256 2>/dev/null | ssh <USER>@<LINUX_TUNNEL_V4> 'cat > /dev/null')
time (ssh <USER>@<LINUX_TUNNEL_V4> 'head -c 268435456 /dev/zero' > /dev/null)
time (dd if=/dev/zero bs=1048576 count=256 2>/dev/null | ssh <USER>@<LINUX_PUBLIC_V4> 'cat > /dev/null')
time (ssh <USER>@<LINUX_PUBLIC_V4> 'head -c 268435456 /dev/zero' > /dev/null)
sudo /usr/local/bin/k5net status
```

Mbit/s = 2147.5 ÷ the `real` seconds. These numbers are for this one link, at this one
time, with the Mac's network and the Linux machine's uplink in the path. They say
nothing about k5net's ceiling.

## 7. Sleep the Mac for 5 minutes; time until the link is back

The desktop app's design needs this number. Keep the Mac on power and on the same network.

1. In a second Terminal window, from the package folder:
   ```sh
   sudo sh k5net-macos.sh wake-watch --peer <LINUX_TUNNEL_V4>
   ```
   One line a second: `k5net-ping=ok tcp22=ok` (the daemons' echo, and a TCP connection to
   the Linux machine's SSH port through the tunnel). Let it run 10 seconds.
2. Apple menu → Sleep. Wait **5 minutes** by a clock. Wake the Mac (a key) and log in.
3. wake-watch prints `GAP: the loop was stopped for N s`, then **the system's own wake
   time** (from `pmset -g log`), the lines while the link is down, and
   `BACK: N s after the loop ran again`. The number wanted is **the time of the
   first `ok` line minus the system's wake time**: both are printed with seconds. A dark
   wake (Power Nap) can let the loop run during the sleep; the system's wake line is the
   one to use.
4. Ctrl-C. On the Linux machine: `sudo sh k5net-linux.sh status`.
5. If it is not back after 60 s: run `status` on both and send them. If the Mac's NAT gave
   it a new port, the Linux machine still sends to the old one (step 0c). On the Linux
   machine, `sudo tcpdump -ni any -c 5 udp port <PORT>` (if tcpdump is there) shows where
   the Mac's packets come from now. Then rerun step 3's Linux `peer` with that endpoint
   and note how long it was down.

**The number counts only if step 0c said the NAT kept the port.** If it said the NAT
changed the port, record the wake result as **not measurable in v0.0.1 (no hubs)**: this
build's Linux machine can't learn the Mac's new address after a sleep, so what is timed
is the NAT, not k5net. Still send the wake-watch output.

Do it twice or three times if there is time. Send every wake-watch output whole.

## 8. Uninstall

```sh
sudo sh k5net-macos.sh uninstall     # Mac
sudo sh k5net-linux.sh uninstall     # Linux
```

Each stops the daemon (which takes the interface and routes down), removes every file of
FOOTPRINT.md, and checks each item gone: files, unit or LaunchDaemon, interface, routes,
port, process. It ends `== nothing of k5net is left`, or names what is left and exits 1.
On the Linux machine, the after-snapshot comes next, and then the UDP rule is removed.
Then delete the package folders and the `.line` files on both.
