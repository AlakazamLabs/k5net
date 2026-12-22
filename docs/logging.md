# Every line k5net's log can hold

`k5net run` is the one program behind every role: a member's daemon, a hub (whose
forwarding, `k5-net-relay`, writes no line of its own) and the signer (`tunnel off`).
Each line is one event (`crates/k5-net/src/log.rs`):

```text
ts=1764000000.123 level=info event=tunnel-up interface=k5net0 lanes=1 peers=2 routes=<MESH_V4>,<MESH_V6>
```

The log goes to standard error, which systemd's journal (Linux) or the configuration's
`log-file` (macOS) keeps:

- **Linux:** the journal namespace `k5net` (`LogNamespace=k5net` in `k5net.service` and
  `k5net-signer.service`). Its own journald (`journald@k5net.conf`) keeps the lines
  7 days at most (`MaxRetentionSec=7day`) and 256 MB at most. Read with
  `journalctl --namespace=k5net -u k5net`.
- **macOS:** `/var/log/k5net/k5net.log`. newsyslog (`k5net.newsyslog.conf`, installed
  as `/etc/newsyslog.d/k5net.conf`) moves it aside each midnight, keeps six older files
  (7 days with today's), and sends the daemon `SIGHUP` (`/var/run/k5net/k5net.pid`). The
  daemon then opens the new file (`log-reopened`).

## What a line never holds

- **No key material:** no key file contents, static secret, ML-KEM seed, session key,
  token, join code or join line (`tests/daemon.rs` searches the captured log for each
  of them in several forms).
- **No payload:** no byte of a packet that crossed the tunnel, in any form.
- **No inner address:** no machine's tunnel address. The mesh prefixes (`<MESH_V4>`,
  `<MESH_V6>`) do appear: they name the network's range, not a machine.
- **No source address of a remote machine:** a datagram K5P drops is counted
  (`k5net_dropped_datagrams_total`), never logged, a refused handshake included. The
  brief allows source addresses on refused handshakes only; no line uses that today.
  Two lines hold an outer address, each this machine's own: `socket-setup` (its
  socket's) and `hub-on-own-address` (the roster's hub address that is one of this
  machine's own).

`tests/daemon.rs` (`two_daemons_through_the_control_socket`) runs a pair through traffic
in both directions and a stranger's refused handshake, at `log debug`, and fails if the
log holds an inner address, the payload, or the stranger's address.
`tests/log_audit.rs` fails if a line in the code is missing from the table below, or a
line or field in the table is not in the code.

## Known limit: a refused handshake is not logged

k5-p drops a refused INIT (from a key that is not a member, or failing any other rule)
without telling the daemon. It only adds one to its dropped count, which the metrics show
as `k5net_dropped_datagrams_total`, mixed with every other dropped datagram. So no line
says a handshake was refused, or from where. Logging it needs a K5P event for the refusal
; until then it is a counter only.

## The table

Values are of these kinds:

- **count**: a number;
- **text**: a fixed sentence of the program's, or a name from the configuration (an
  interface, a file);
- **id**: a peer's id in hexadecimal, from its public key;
- **path**: a local file's path;
- **error**: the operating system's or the parser's error text, with the program's
  sentence around it;
- **prefix**: a mesh prefix.

| Event | Level | Fields | What the fields hold |
|---|---|---|---|
| `log-file` | warn | `path`, `why` | path; error. The log file could not be opened; the daemon exits. |
| `not-root` | warn | `what` | text. |
| `privileges` | warn | `why` | error (dropping privileges failed). |
| `privileges` | info | `held` | text: the privileges kept. |
| `helper` | warn | `why` | error: macOS's root helper ended with an error. |
| `helper-refused` | warn | `why` | text: the request the root helper refused. Can name the address or route asked for, which is outside the mesh, so it is no machine's tunnel address. |
| `names-cache-flush` | warn | `program`, `why` | the macOS name-cache program that failed (`dscacheutil` or `killall`), and how (its exit status, or the error). Names no machine. |
| `names-off` | warn | `why` | text: why the daemon writes no names (`names helper` with no root helper). |
| `signals` | warn | `why` | error. |
| `signer-key` | info | `sealed` | path: the credentials directory the sealed signer key is read from (`signer-key sealed`). |
| `signer-key` | warn | `why` | error: `signer-key sealed`, and the sealed key is not there, or a key file in the clear is; or the signer's key file or a folder above it breaks the key file's rules (owner, mode, a writable folder), naming it; the daemon exits. |
| `signer-key-not-sealed` | warn | `why` | text: the signer's key is a file, not sealed (no TPM: keep the host on full-disk encryption). Once, at start. |
| `signer-key-retired` | warn | `doing` | text: the retiring re-root's brand-new signer key is active, and the moved key's file was overwritten and replaced by it (re-root part 2; keys kept as files). No key material. Once. |
| `signer-key-retire-failed` | warn | `why`, `doing` | error: the moved key's file could not be overwritten or replaced, naming the filesystem's error; the daemon signs with the brand-new key all the same. No key material. |
| `device-key` | warn | `dir`, `why` | path; error. |
| `control-plane` | info | `off` | text. |
| `control-plane` | warn | `why` | error. |
| `key` | warn | `why` | error. |
| `key-loaded` | info | `peer_id`, `dir` | id (this machine's); path. |
| `key-made` | info | `peer_id`, `dir` | id (this machine's); path. |
| `peers` | warn | `why` | error (the peer file). |
| `tunnel-off` | info | `what` | text. |
| `control-socket` | info | `path` | path. |
| `control-socket` | warn | `path`, `why` | path; error. |
| `pid-file` | warn | `path`, `why` | path; error. |
| `app-socket` | info | `path` | path. |
| `app-socket` | warn | `path`, `why`, `doing` | path; error; text. |
| `metrics` | info | `addr` | the configured metrics address (this machine's own, local). |
| `metrics` | warn | `addr`, `why` | the same; error. |
| `up-at-start` | warn | `why`, `doing` | error (as `tunnel-up-failed`); text. |
| `stopped` | info | | |
| `serve` | warn | `why` | error. |
| `log-reopened` | info | | |
| `log-reopen-failed` | warn | `why` | error. |
| `signal` | info | `signal`, `doing` | count (the signal's number); text. |
| `stop` | info | `doing` | text. |
| `node-stopped` | warn | `alarm`, `doing` | text: the control plane's alarm (as `node-alarm`); text. |
| `control-refused` | warn | `uid` | count: the caller's user id. |
| `control` | debug | `command` | text: the command's name, not its arguments. |
| `app-socket-refused` | warn | `uid`, `console_uid` | count: the caller's user id and the console user's (or `none`). |
| `app-socket-refused` | debug | `command` | text: the command's name. |
| `app-socket` | debug | `command` | text: the command's name. |
| `app-switch` | info | `to`, `uid`, `result` | text: `up` or `down`, asked by the app on its socket; count: the console user's id; text: `done`, `already` (it was so) or `failed`. At most one every 2 s; a refused one is `app-socket-refused`. |
| `dev-pacing` | info | `enabled`, `bucket_us` | text (`true` or `false`); count. |
| `connect-by-hand` | info | `peer`, `result` | id; text (`Ok(())` or the refusal's name). |
| `key-file-rewritten` | info | `why`, `peers_with_pair_keys` | text; count. |
| `key-file-rewrite-failed` | warn | `why`, `kept` | error; text. |
| `device-key-replaced` | info | `what` | text: "device key replaced: restarting as <peer id>" (control §3.4, change 0x04); the process then exits with status 75 and its unit starts it again. |
| `device-key-promoted` | info | `peer_id` | id: at a start, a promotion a stop cut in two was finished; this machine runs as that peer id. |
| `forget-control-wait` | debug | `peer`, `waiting`, `oldest_ms`, `session_age_ms`, `validated_after_ms` | at a `Forget` of a peer: its control frames still waiting for a path of their session's table (paths §3: count, the oldest one's age in ms); that session's age in ms; and how long after its start a frame of it first found a path (Validated or Suspect), or `never`; `-` where unknown. Counts and times only. |
| `control-frame-waited` | debug | `peer`, `waited_ms`, `validated_after_ms` | a control frame that waited for a path is sent: how long it waited, and how long after its session's start a frame of it first found a path (`-` if the start is unknown). |
| `exit-control-report` | debug | `drained`, `drain_ms`, `outbox_before`, `waiting_before`, `waiting`, `by_peer`, `control_waited`, `control_no_path`, `send_failed_control`, `outbox` | just before the process ends with the restart status (control §3.4): whether every datagram the data loop had made had left its lanes' outboxes before the drain's bound (`HOLD_MS`; frames waiting for a path are not waited for, control draft 145), how long the drain took, the datagrams in the lanes' outboxes and the control frames waiting for a path when it began; then the frames still waiting for a path, in all and by peer (`<peer id's first 4 bytes>:<count>:<oldest ms>:<session age ms>:<validated after ms>`), the waits and the frames found with no path since the start, and those dropped, and each lane's outbox depth. Counts only. |
| `exit-unsent` | warn | `drain_ms`, `waiting`, `by_peer`, `outbox`, `lanes_behind` | the drain before the restart's exit ran out of its bound with datagrams unsent: the frames still waiting for a path (in all and by peer, as above; not waited for), each lane's outbox depth, and the lanes that had not sent their outbox since the drain began. The process ends all the same. Counts only. |
| `device-key-unpromoted` | warn | `why` | error: the next device key could not be made this machine's; the next start tries again (after the key file names the new peer id, the process exits with status 75 all the same). |
| `device-key-next-not-given` | info | `what` | text: this machine left the roster for the next device key on its disk, made after this start; the process exits with status 75, and the start gives that key. |
| `rotation-begun` | info | `new_static` | text: the new static PUBLIC key in hex (control §3.4; `k5net rotate` or the schedule). |
| `rotation-keys-unwritten` | warn | `why` | error: the key file could not take the next keys, let them go, or make them current (said once for a promotion, which is tried again every 10 s). |
| `rotation-keys-erased` | info | `from` | text: a refused or ended rotation's next keys erased. |
| `rotation-keys-unbound` | info | `new_static`, `did` | text: next keys that no binding of this machine's names, and the roster does not, erased at the node's `Ready` or by `rotate --cancel` (review H3: left by a stop between the key file's write and the binding's, or by an erase that failed); the public key in hex. No alarm. |
| `rotation-keys-unbound` | warn | `new_static`, `did`, `why` | the same, and the key file's write failed: the keys are out of what the daemon holds, and the key file drops them at its next write; error. |
| `binding-kept` | info | `why` | text: the node's delete of this machine's binding file is held back while the binding's keys are not promoted in the key file (its write failed); the delete goes once they are, and a stop before then leaves the file for the next start. |
| `rotation-over` | info | `new_static` | text: a withdrawn rotation is over unapplied (`OwnBindingOver`, draft 134), the public key in hex. |
| `rotation-applied` | info | `epoch`, `new_static`, `at_start` | count; text (public key, hex); text (`true` or `false`). |
| `rotation-due` | info | `rotate_days` | count: the schedule begins a rotation. |
| `rotation-scheduled` | info | `by` | text: the node took the schedule's rotation. |
| `rotation-not-begun` | warn | `why` | text: the node, or the key file, refused the schedule's rotation; tried again an hour on. |
| `rotation-clock-unread` | warn | `why`, `counts` | error or text; text. |
| `rotation-clock-unwritten` | warn | `why` | error. |
| `own-record-unread` | warn | `why`, `doing` | error; text. |
| `tunnel-up-refused` | warn | `why` | text: the host forwards (policy §3.3), and how to stop it. |
| `host-forwards` | warn | `alarm` | text: the same, when allowed: at `up`, or found by a look while the tunnel is up (every 30 s; one line each time it changes). |
| `host-forwards-not-allowed` | warn | `alarm` | text: a forwarding switch turned on while the tunnel is up, with no `allow-forwarding-host yes` (policy §3.3); the tunnel stays up (§3.1 drops what isn't this machine's). One line each time it changes, never one per look. |
| `host-forwarding-unreadable` | warn | `alarm` | text, with an error: the switches could not be read while the tunnel is up. One line when it starts, never one per look. |
| `host-forwarding-off` | info | | |
| `interface-open` | info | `interface`, `queues`, `mtu`, `offloads` | text (the interface's name); count; count; text. |
| `tunnel-up` | info | `interface`, `lanes`, `peers`, `routes` | text; count; count; prefix list. |
| `tunnel-up-failed` | warn | `why` | error. Can name a mesh prefix, or this machine's routes that overlap the mesh (its local networks, not the tunnel's). |
| `socket-setup` | warn | `warning` | text: an option the socket did not take, with its own local address. |
| `route-added` | debug | `prefix`, `interface` | prefix; text. |
| `control-plane-late` | warn | `what` | text. |
| `connect-deferred` | debug | `peer`, `why` | id; text (the refusal's name). |
| `tunnel-down` | info | `interface`, `lanes`, `routes_removed`, `left` | text; count; prefix list; count. |
| `down-left` | warn | `what` | text: what taking the tunnel down left (an interface, a mesh prefix's route). |
| `pair-keys-dropped` | info | `peer`, `why` | id; text. |
| `pair-keys-saved` | info | `peer`, `current`, `previous` | id; text (`true` or `false`, whether a current and a previous pair key were saved); the same. |
| `pair-keys-save-failed` | warn | `peer`, `why`, `meaning` | id; error; text. |
| `hint-save-failed` | warn | `peer`, `why`, `meaning` | id; error; text. |
| `hub-on-own-address` | warn | `hub`, `addr`, `why` | id; this machine's own outer address, as the roster's hub record has it; text. |
| `admit-refused` | debug | `peer`, `why` | id; text (the refusal). |
| `no-suite-in-common` | warn | `peer`, `ours`, `theirs` | id; this machine's record's `suites` byte; the peer's (K5P §4.1: they list no suite in common, so no handshake is sent to that peer). |
| `receive_panic` | warn | `lane`, `batch`, `panics` | count; count (datagrams in the batch); count. |
| `send_panic` | warn | `lane`, `batch`, `queued_dropped`, `panics` | count; count; count; count. |
| `timer_panic` | warn | `lane`, `panics` | count; count (the timer passes that panicked, caught under the lock). |
| `peer-session-lost` | info | `peer`, `session`, `doing` | id; count (the last session's index); text. A peer's last session is gone (it lapsed, or was refused). |
| `handshake-attempt` | info | `peer`, `via`, `session`, `transmissions`, `since_last_ms` | id; text (`direct`, `relayed` or `nowhere`: the kind of path, never its address); text (`none` or `held`); count (the handshake transmissions since the last such line, resends included); count or `-` (the gap since the transmission before: K5P's back-off shows here). Written when the kind of path changes, and while the peer has no session at most once a minute. |
| `handshake-done` | info | `peer`, `via`, `kind` | id; text; text (the session's kind). A session with a peer that had none, after the attempts above. |
| `tun-read-failed` | warn | `lane`, `why`, `failures`, `doing` | count; error; count (the first, then each power of two); text. The tunnel's device is left alone for 1 s, then read again. |
| `tun-reopened` | warn | `lane`, `old`, `new`, `failed`, `reopens` | count; text; text (the utuns' names); error (what the failed reads said); count. Reads of the tunnel's device failed for 3 s (0 bytes, or an error) and it was replaced by a fresh one, with the same addresses, MTU and routes (at most once each 30 s). |
| `tun-reopen-failed` | warn | `lane`, `why`, `failed`, `doing` | count; error; error; text. Tried again after 30 s. |
| `control-trace` | warn | `why` | error (the recording file, below). |
| `node-leftovers-deleted` | info | `files` | count. |
| `node-seed-failed` | warn | `why` | error. |
| `node-write-failed` | warn | `file`, `why`, `not_logged_since_last` | text (the state file's name); error; count. |
| `suspension` | warn | `peer`, `notice`, `signed_by` | a suspension came into force here (control §7): id (the machine cut off); the notice's own id in hexadecimal; the fingerprints of the approval keys that signed it, with a comma between two. Once for each notice; not at a start for one that was in force before it. |
| `suspension-ended` | info | `notice` | the notice's id: it is in force here no more (a reinstate, a removal, a key replacement or a re-root). |
| `suspensions-arrived-unread` | warn | `why` | error or text: the file that keeps when each suspension arrived does not read; the status then says "arrived before this daemon started". |
| `suspensions-arrived-unwritten` | warn | `why` | error: that file could not be written; the suspension itself stands. |
| `node-alarm` | warn | `alarm` | text: the control plane's alarm (a state file's name and what was done, or a sentence). |
| `pair-key-alarm` | warn | `peer` | id: a pair-key tag with this peer did not verify and its alarm was raised (K5P §8.6); once for each alarm, not for each wrong tag. The address it was counted against is in status, never in the log. |
| `os-random-failed` | warn | `why`, `doing` | error; text. The process stops. |

## Lines that are not events

- **Before the configuration is read**, `k5net run` writes a plain `k5net: <error>` line
  for a bad argument or configuration (`run.rs`). A configuration error can quote the
  line it refused, which may hold this machine's own addresses.
- **A panic** writes Rust's panic message (the source file and line, and the message of
  the code that panicked). The data loop catches its panics and logs `receive_panic`,
  `send_panic` or `timer_panic`; no panic message of the program formats a packet.
- **launchd** (macOS) writes its own lines for the job to the same file.

## Not the log

- **The control recording** (`control-trace` in the state directory, 0600; the recording
  seam, A13): every input and effect of the control plane, with roster bodies in
  hexadecimal (public records, which do hold tunnel addresses) and secrets only as their
  length. `k5net run` never turns it on (`Daemon::with_control`'s `record` is `false`);
  only tests do.
- **`k5net status`** and the other commands answer the person who asked, as root. They
  show peers' addresses; they are not logged.
- **The standby's move** (re-root part 2, control §5.3) is recorded in two files of its
  own, appended, 0600, with no key material in either: on the laptop, `standby.log` in
  the approver's directory (each co-signed switch: its re-root, the member it moved to,
  the transport key's fingerprint and hash; each receipt checked); on the new signer
  host, `standby-move.log` in the state directory (each take: the re-root, the
  transport key's fingerprint and hash, the moved key's fingerprint, the network and
  where the key is kept; each receipt written, or made again). `k5net standby receipt`
  reads the host's file to make a lost receipt again.
