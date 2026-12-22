# Changelog

Changes to `k5-net-ctl`, newest first. Breaking changes are listed first in each version.

## Unreleased

- The usage names `suspend` and `reinstate` (tools of the `k5net` program), and the app's
  status document has `network.suspensions` (`STATUS-JSON.md`; added within version 1).

- `local::last_answer`: a connection's last frame, delivered before the socket closes
  (the writing half shut, the caller's request read and dropped). The client reads an
  answer already waiting after its write was cut (`EPIPE` or a reset) before it reports
  the write's failure.

- **Breaking:** `join` never takes the line as an argument: `join` with no
  argument reads it from a prompt that does not echo it (`cli::run` uses the terminal's,
  `k5net_io::tty::read_hidden`; `cli::run_with` takes another, `Parsed::PromptJoin`), and
  `join <file>` names a file only its owner may read. A `k5n1:` word is refused
  (`cli::JOIN_LINE_REFUSED`).
- **Breaking:** `cosign-invite <file> <out-file>`: the co-signed invite's new file goes in
  `arg` (an absolute path the daemon writes; `Command::writes_path` includes it).
- `submit <file> --confirm ID --hub-guard`: the console's second yes for a hub's binding
  inside the guard, as `param` 1 of submit (taken only with a confirmation).
- Depends on `k5-net-io` (Linux and macOS) for the prompt.

- **Breaking:** the joining commands (control §9). `join <line | file>` (no longer
  refused as phase 3: a word that begins `k5n1:` is the line, anything else the file that
  holds it; its stages come back as lines, and the client waits up to
  `cli::JOIN_FOLLOW_S` and a minute). `invite issue <invite-file> <code-file>`
  (command 17: the invite as the body, the code file's absolute path in `arg`),
  `invite withdraw <invite>` (a `publish` of `INVITE_END`, 0x2C), and
  `invite decide <invite> <yes|no> [<file>]` (command 18: a yes names the add entry's new
  file as a path body, `./k5net-add-<invite>.entry` by default; a no none). The words
  `issue-invite` and `join-decision` are gone. `Command::writes_path` is new.

- Command 7, `dev-pacing <off|on|on:MS>`: the pacer's setting, for measurement, taken
  only by a daemon built with the development feature (`Command::takes_arg`).

- The local control socket's protocol (`local`: length-prefixed frames, version 1,
  requests and responses), the `k5net-ctl` command line (`cli`) and a JSON writer
  (`json`).
