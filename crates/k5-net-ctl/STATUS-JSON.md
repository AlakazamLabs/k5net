# The app's status JSON: contract `k5net.app.status`, version 1

The k5net app reads the daemon through the **app's socket** (`user-socket` in the
daemon's configuration; `/run/k5net-app/k5net.sock` on Linux,
`/var/run/k5net-app/k5net.sock` on macOS). This file is the contract between the two.
The daemon's side is `crates/k5-net/src/appsock.rs`; the test that pins every field is
`the_status_document_is_the_contract` there, and `tests/app_socket.rs` reads it through
the socket. The app's side is `app/ui/src/lib/contract.ts`.

**Versioning.** Each document carries `contract` and `version`. Within a version a field
is never removed, renamed or given another type, and an enum gains no value the app
can't show; a new field may be added, and the app ignores fields it doesn't know. Anything
else is a new version, and the app refuses a version it doesn't know (it says "This app
is older than the k5net daemon on this machine").

**One exception, a peer's `state`.** The peer state `idle` was added within version 1.
From the app that knows it on, the app reads a peer `state` it doesn't know as `idle`
(neutral grey, nothing to act on), so a state added later within the version shows
quietly instead of failing the document. An app built before `idle` refuses a document
that carries it ("The app can't read k5net's answer").

**Unknown.** Where the daemon doesn't know something, the field is the string
`"unknown"`, never a made-up value. So a field typed "number or unknown" is either a JSON
number or the string `"unknown"`. The app shows nothing for it (or says it doesn't know),
and never a guess. In version 1 some fields are `"unknown"` always, because nothing in
the daemon knows them yet; they are listed at the end with what would fill them.

## The socket

- Mode 0666, owned by root; its directory is root's, 0755. Anyone may connect; a
  connection is admitted only if its user, as the kernel records it, is the console user
  at that moment (Linux: seat0's active session, from systemd-logind; macOS: the owner of
  `/dev/console`), and is refused otherwise. Nobody at the console: nobody is admitted.
- Frames and requests are the root socket's (`k5net_ctl::local`): a 4-byte big-endian
  length, then a version 1 request. It answers:

  | Request | Answer |
  |---|---|
  | `status` (command 3) | one response, kind 0 (done): the status document below |
  | `doctor` (command 5) | one response, kind 0 (all checks pass) or 1 (one failed): the doctor document |
  | `watch` (command 19) | responses of kind 4 (a line), each a whole status document: one at once, then one each time the state changes (checked every 250 ms) and at least every 10 s; a final kind 0 when the daemon stops. The app closes the connection to end it |
  | `up` (command 1), `down` (command 2) | one response, the switch's (below) |
  | anything else: `ping`, `trace`, `connect`, `dev-pacing`, `--all`, every version 2 command | kind 2 (refused): "refused: the app's socket answers status, doctor, watch, up and down only…" |
  | a user who is not the console user | kind 2 (refused) |
  | a malformed request | kind 3 (bad request) |

- `status` and `doctor` are always JSON, with or without the `--json` flag.
- `up` and `down` are the root socket's, and answer JSON with the `--json` flag.
- "The state changes" means the **fingerprint** changed: the control plane's state,
  `on`, `cut_off`, `roster_epoch`, this machine's name, each hub's name, `state` and path
  kind, and each peer's name, `state`, path kind, `via_hub` and lease. Times, round trips and byte counts alone
  don't send a line; the 10-second refresh carries them.
- A document is never cut. One larger than an answer may be (1 MiB, about 3,000 peers)
  is answered kind 1 with a message saying so.

## The switch: `up` and `down`

The console user may turn this machine's tunnel off and on, with no password, where the
status document says `can_switch` is true. Offer the switch only then. **Turning it off
cuts everyone connected to this machine over k5net: the app asks first.** Off lasts until
the daemon next starts (a reboot brings the tunnel up).

The request is a version 1 request with the `--json` flag and nothing else: the 7 bytes
`01 01 01 00 00 00 00` for `up`, `01 02 01 00 00 00 00` for `down`, after the frame's
length. One response:

| Answer | Kind | Text |
|---|---|---|
| `up` did it, or it was up already | 0 (done) | `{"ok":true,"changed":true,"interface":"utun7","lanes":1,"routes":["198.18.0.0/15"]}`; `changed` is false if it was up already |
| `down` did it | 0 (done) | `{"ok":true,"changed":true,"interface":"utun7","lanes_stopped":1,"routes_removed":["198.18.0.0/15"],"left":[]}` |
| `down`, and it was down already | 0 (done) | `{"ok":true,"changed":false}` |
| `up` could not | 1 (failed) | `{"ok":false,"error":"…"}`: the words say why |
| `down` left something behind | 1 (failed) | as `down` did it, with `"ok":false` and `left` naming it; the tunnel is down |
| less than 2 s after the last `up` or `down` ended, whatever it did | 2 (refused) | plain text, "busy: …": nothing was done, try again in 2 seconds |
| `app-switch no` in the daemon's configuration | 2 (refused) | plain text, "refused: this machine's owner has turned the app's switch off…" |
| the caller is not the console user, at the connection or when the daemon came to act | 2 (refused) | plain text, as for every request |

Judge by the kind first: only kinds 0 and 1 carry JSON. A `down` can take some seconds
(the control plane has up to 5 s to let the tunnel go). A `watch` that is open sends the
new state by itself.

## The status document

```json
{
  "contract": "k5net.app.status",
  "version": 1,
  "daemon": {
    "version": "0.0.0",
    "control_plane": "running",
    "stopped_alarm": null
  },
  "this_machine": {
    "peer_id": "0101…01",
    "name": "laptop-1",
    "address": "198.18.0.1",
    "address6": "2001:2:0:5::1",
    "on": true,
    "up_seconds": 42,
    "cut_off": false,
    "removed": "unknown",
    "can_switch": true
  },
  "network": {
    "roster_epoch": 9,
    "frozen": "unknown",
    "reroot_conflict": "unknown",
    "held_change_pending": "unknown",
    "clock_suspect": "unknown",
    "signer_heartbeat_age_s": "unknown",
    "signer_on_hub": "unknown",
    "alarms": 0,
    "suspensions": [
      {
        "peer_id": "0505…05",
        "name": "laptop-2",
        "role": "laptop",
        "notice_id": "0606060606060606",
        "signed_by": [{ "key": 1, "of": 2, "fingerprint": "aaaa-bbbb" }],
        "arrived_s": 90,
        "given_to": { "hubs": 2, "others": 1 },
        "other_notices": []
      }
    ]
  },
  "hubs": [
    {
      "peer_id": "0202…02",
      "name": "unknown",
      "state": "answering",
      "session": "normal",
      "path": { "kind": "direct_public", "via_hub": null },
      "rtt_ms": 24,
      "last_seen_s": 0,
      "last_handshake_s": 61,
      "tx_bytes": 1200,
      "rx_bytes": 3400
    }
  ],
  "peers": [
    {
      "peer_id": "0303…03",
      "name": "mini-3",
      "address": "198.18.0.3",
      "role": "mini",
      "state": "connected",
      "session": "normal",
      "path": { "kind": "relayed", "via_hub": "0202…02" },
      "rtt_ms": 41,
      "last_seen_s": 1,
      "last_handshake_s": 90,
      "tx_bytes": 5000,
      "rx_bytes": 7000,
      "lease": { "direct": true, "relayed": true, "ends_in_s": "unknown" },
      "version": "unknown"
    }
  ]
}
```

### `daemon`

| Field | Type | Meaning |
|---|---|---|
| `version` | string | the daemon's version |
| `control_plane` | `"none"`, `"starting"`, `"running"`, `"stopped"` | `none`: a development build with static peers, no roster (every roster field is then `"unknown"`, and `hubs` too); `starting`: the saved state is being restored; `stopped`: an alarm stopped it, the tunnel is kept down (A10) |
| `stopped_alarm` | string or null | the alarm's words when `stopped`, else null |

### `this_machine`

| Field | Type | Meaning |
|---|---|---|
| `peer_id` | 32 hex digits | this machine's id |
| `name` | string or `"unknown"` | its name in the roster (control §3.3), from the policy's members the node last gave the daemon; `"unknown"` before the first, without a control plane, or for a name control §3.3 doesn't allow. An older daemon, from before names were filled, always sends `"unknown"`; the app then fills it from the daemon's names block in the hosts file, by address |
| `address` | IPv4 text or `"unknown"` | its tunnel address (the configuration's) |
| `address6` | IPv6 text or `"unknown"` | its tunnel IPv6 address |
| `on` | bool | the tunnel is up on this machine |
| `up_seconds` | number or `"unknown"` | seconds since it came up; `"unknown"` while off |
| `cut_off` | bool or `"unknown"` | a suspension notice against this machine is in force (it is cut off); `"unknown"` without a control plane |
| `removed` | bool or `"unknown"` | this machine was removed from the roster (always `"unknown"` in version 1) |
| `can_switch` | bool | the app may turn the tunnel off and on here (`up` and `down` on this socket): false with `app-switch no` in the daemon's configuration. Added within version 1: a daemon that doesn't send it has no switch, so the app reads a missing one as false |

### `network`

| Field | Type | Meaning |
|---|---|---|
| `roster_epoch` | number or `"unknown"` | the roster epoch this machine holds |
| `frozen` | bool or `"unknown"` | changes are paused: the roster disagrees with itself |
| `reroot_conflict` | bool or `"unknown"` | two re-roots compete |
| `held_change_pending` | bool or `"unknown"` | a held change (a re-root on hold) is counting down |
| `clock_suspect` | bool or `"unknown"` | this machine's clock looks wrong to the control plane |
| `signer_heartbeat_age_s` | number or `"unknown"` | seconds since the signer's last heartbeat reached this machine |
| `signer_on_hub` | hub `peer_id` or null or `"unknown"` | the hub the signer runs on, null if on none. The app shows "Adding machines waits until it's back" only when this names the hub that is down |
| `alarms` | number or `"unknown"` | how many alarms are shown: the control plane's kept (the last ones) and K5P §8.6's wrong pair-key tags (one for each peer, for 24 hours after its last); their words are in the doctor document |
| `suspensions` | array or `"unknown"` | every suspension in force at this machine (control §7), below; empty with none, `"unknown"` without a control plane. Added within version 1: an older daemon doesn't send it |

**A suspension** (an entry of `suspensions`; the root status, `k5net status --json`, has the
same array in its `node` object):

| Field | Type | Meaning |
|---|---|---|
| `peer_id` | 32 hex digits | the machine that is cut off |
| `name` | string or `"unknown"` | its roster name; `"unknown"` for a hub, which has none |
| `role` | a peer's `role`, or `"hub"` | its role in the roster |
| `notice_id` | 16 hex digits | the notice |
| `signed_by` | array of one or two | the approval keys that signed it: `key` its place among the roster's approval keys, from 1; `of` how many there are; `fingerprint` its fingerprint, as every approver's screen shows it |
| `arrived_s` | number or `"unknown"` | seconds since it arrived at this machine, by its wall clock; `"unknown"` when it was in force before this daemon started and nothing says since when |
| `given_to` | object | the machines this daemon has sent the notice to since it started: `hubs`, and `others`. Sent, not received: K5P does not say whether it arrived |
| `other_notices` | array of notice ids | other good notices against the same machine that were seen here; another machine may hold one of them in force, so a reinstate lists them too |

### `hubs`, and `peers`

`hubs` is an array, or `"unknown"` without a control plane. `peers` is always an array:
every other member this machine knows of, sorted by `peer_id`. Hubs are never in
`peers`. A hub's entry has the fields marked "both"; a peer's has all of them.

| Field | In | Type | Meaning |
|---|---|---|---|
| `peer_id` | both | 32 hex digits | its id |
| `name` | both | string or `"unknown"` | its roster name, as `this_machine.name`. A hub has no name in the roster (control §3.4): always `"unknown"` for a hub |
| `address` | peers | IPv4 text or `"unknown"` | its tunnel address |
| `role` | peers | `"admin"`, `"server"`, `"mini"`, `"laptop"`, `"signer"`, `"unknown"` | its roster role (control §3.3) |
| `state` | both | below | how it stands, from this machine (the app reads a peer state it doesn't know as `idle`) |
| `session` | both | `"normal"`, `"restricted"`, `"control_only"`, `"join"`, `"none"` | its current session's kind |
| `path` | both | object | the path data to it last went on, or, before any data has gone, the validated path it would take (the lowest rank, then the shortest round trip) |
| `path.kind` | both | `"direct_lan"`, `"direct_public"`, `"direct_punched"`, `"relayed"`, `"none"` | below |
| `path.via_hub` | both | hub `peer_id`, null, or `"unknown"` | the hub a relayed path goes through; null when the path isn't relayed; `"unknown"` for a relayed path whose hub this daemon can't name (a development stand-in) |
| `rtt_ms` | both | number or `"unknown"` | that path's smoothed round trip, in milliseconds; `"unknown"` until measured |
| `last_seen_s` | both | number or `"unknown"` | seconds since a packet from it last authenticated here (or its last handshake), as this daemon has seen since it started; `"unknown"` if not since then |
| `last_handshake_s` | both | number or `"unknown"` | seconds since its last handshake |
| `tx_bytes`, `rx_bytes` | both | number or `"unknown"` | K5P bytes sent to it and received from it since the tunnel came up; `"unknown"` while off |
| `lease` | peers | object | its lease, from the roster |
| `lease.direct`, `lease.relayed` | peers | bool or `"unknown"` | data may go to it on direct paths, on relayed paths |
| `lease.ends_in_s` | peers | number or `"unknown"` | seconds until its lease ends (always `"unknown"` in version 1) |
| `version` | peers | string or `"unknown"` | its k5net version (always `"unknown"` in version 1) |

**`path.kind`.** `direct_lan`: a direct path to an address on a local network (private,
link-local, loopback or unique-local); `direct_public`: a direct path to any other
address; `direct_punched`: a direct path from a reflexive candidate (through NAT);
`relayed`: through a hub, sealed end to end; `none`: no path in use.

**A peer's `state`**, decided in this order:

| State | When |
|---|---|
| `removed` | the control plane forgot it since this daemon started (a removal or a key replacement), and it is not in the roster again |
| `suspended` | a suspension notice against it is in force (it is cut off) |
| `connected` | it has a session, a path in use that is validated, and was heard from in the last 120 s |
| `connecting` | it has a session but not the above, or a handshake has been wanted (something waits to go to it, K5P §9.1) for less than 20 s |
| `last_seen` | none of the above, and its role comes and goes (admin, laptop): silence is normal, whether or not something waits for it |
| `cant_reach` | none of the above, its role is always on (server, mini, signer), and a handshake has been wanted with no session for 20 s or more: attempts were made and failed (three given up, K5P's 5 s each with the back-off between) |
| `idle` | none of the above, its role is always on, and nothing waits to go to it (no session, no want): reachable on demand, nothing to look at |
| `not_connected` | none of the above, and its role is not known (no control plane) |
| `unknown` | the tunnel is off on this machine: the roster lists it, and nothing more is known |
| `lease_running_out` | reserved: its lease is in its last part. Never sent in version 1 (the node doesn't say when a lease ends) |
| `old_version` | reserved: it runs a k5net too old to talk to this one. Never sent in version 1 |

**A hub's `state`:** `answering` (a session), `connecting` (a handshake is wanted),
`not_answering` (neither), `unknown` (the tunnel is off).

## The doctor document

`{"contract":"k5net.app.doctor","version":1,"ok":<bool>,"checks":[{"check":<name>,"state":<"ok"|"warn"|"fail"|"later">,"detail":<words>},…],"node":{…}}`

- `checks` are `k5net doctor`'s, in its order, with its words: the daemon, the key file,
  the unit, the cipher provider, pacing, the tunnel, the interface, offloads, sockets,
  routes, route clashes, metrics, peers, and what waits for later.
- `node` is there when the daemon runs a control plane: `ready`, `stopped`, `rules`,
  `policy_members`, `summary` (the control thread's counters, in words) and `alarms`
  (the last alarms' words, then each wrong pair-key tag alarm's, K5P §8.6).
- The app turns this, and the peer's status entry, into the plain answer of "Check the
  connection" (design.md §5). The socket offers no `ping`, so the app judges by the
  peer's state, path and last-seen.

## Always "unknown" in version 1, and what would fill them

| Field | Needs |
|---|---|
| a hub's `name` | nothing: a hub has no name in the roster (control §3.4) |
| `this_machine.removed`, `network.frozen`, `reroot_conflict`, `held_change_pending`, `clock_suspect`, `signer_heartbeat_age_s`, `signer_on_hub`, a peer's `lease.ends_in_s` | k5-node to hand the daemon these facts (it hands it the role, addresses, names, suspension and lease today, not the heartbeat, the hold or the freeze) |
| a peer's `version` | peers to exchange their versions |
| `lease_running_out`, `old_version` (states) | the same two |
