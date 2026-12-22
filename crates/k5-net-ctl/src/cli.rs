//! The command line of `k5net-ctl` (and of `k5net <command>`, which is the same code):
//! it turns arguments into one request on the daemon's control socket, prints what comes
//! back, and exits non-zero on any failure. See [`USAGE`].
//!
//! Exit codes: 0 done; 1 the command failed; 2 a usage error, or a command this build
//! doesn't have yet; 3 refused (not root); 4 no daemon reached; 5 the daemon's answer was
//! malformed or of another version.

use std::io::{self, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::json::Json;
use crate::local::{
    self, Body, Command, Confirm, Kind, MAX_ARG, MAX_RESPONSE, Request, Request2, Response,
    param_range,
};

/// The usage text.
pub const USAGE: &str = "\
usage: k5net-ctl [--socket PATH] <command> [arguments] [--json]

  up                         bring the tunnel up (interface, addresses, routes, lanes)
  down                       take it down (lanes stopped, routes removed, interface closed)
  restart                    restart the daemon through the service manager (systemctl
                             or launchctl; it prints the command it runs). Needs root
  status [--all]             per peer: paths, round trips, keys, bytes, lanes, pacer
  ping <peer> [--count N]    each path's round-trip time, over the tunnel (N 1..20, default 3)
  doctor                     interface, routes, offloads, warnings, the unit, route clashes
  trace <peer> [--seconds N] a live view of the peer's packets, never their content
                             (N 1..3600, default 10)
  connect <peer>             start a handshake with the peer now, not waiting for the
                             back-off (one attempt; unless one is under way)
  dev-pacing <off|on|on:MS>  for measurement only, in development builds: the pacer
                             off, or on evidence with a bucket of MS ms (1..50)

  The control plane's commands (version 2 of the socket; a file is read, or written, by
  the daemon, as root):
  node-status                what the control plane holds and has raised
  time settle [--confirm N]  shows the heartbeat and how far est would come down; with
                             --confirm N (the issued it showed) settles, if still N
  import <file>              the control messages in a file (at most 16 MiB of entry)
  export <kind> <id> <file>  writes an entry, notice, veto or held re-root (kind entry,
                             notice, veto, held; id in hex) to a new file
  submit <file> [--confirm ID [--hub-guard]]
                             the signer's console: what the body is and its entry_id;
                             with --confirm ID (64 hex), submits it if still ID. A hub's
                             binding inside longest-absence of another hub's (its line
                             says so in capitals) also needs --hub-guard, the second yes;
                             it is refused for any other body
  publish <ctype> <file>     sends the message in the file to the signer or the hubs
  cosign-invite <file> <out-file>
                             the signer's console: co-signs the invite in the file and
                             writes the whole invite to a new file
  rotate                     new static keys for this machine (control 3.4): made here,
                             kept beside the current ones, and bound by an entry this
                             machine signs and the signer co-signs; the old keys are
                             still answered for 24 hours after it is applied. One at a
                             time; node-status shows where it is
  rotate --cancel            withdraws the pending rotation: nothing more is submitted,
                             and its keys are erased once its entry can no longer apply
                             (at once if none was sent). If it applies first, the
                             rotation has happened

  Joining (control §9):
  join [<file>]              joins the network by its join line (`k5n1:...`), read from
                             a prompt that does not show it, or from a file that only
                             its owner can read; never from the command line, where the
                             process list shows it. Shows the join's stage and the CHECK
                             CODE as they come, until it ends. Stopping the command stops
                             only the showing: `node-status` shows it after
  invite issue <invite-file> <code-file>
                             an admin's machine sends the invite (3,607 bytes, co-signed)
                             to its hubs; the code file holds its join code and must be
                             readable by its owner only
  invite withdraw <invite>   ends an invite that no joiner has used yet (INVITE_END)
  invite decide <invite> <yes|no> [<file>]
                             the answer after comparing the two check codes. A yes
                             writes the add entry, for the tokens' approval, to a new
                             file (default ./k5net-add-<invite>.entry); then `publish 23`
                             it (SUBMIT)
  <invite> is the invite id, 16 hex digits, as `node-status` shows it.

  The test network's tools (the `k5net` program only, not the socket; approvals by token
  key files, a stand-in for approver devices):
  network record|token|standby|create|cosign|start
                             makes a network: entry 0 and each machine's start-up state
                             (`k5net network help`)
  add <name> --token <file> --network <network.conf>
                             the issuer's tool: an invite, its code and its join line
                             (a hub added later must be added to network.conf too)
  approve <file> | remove <name> | leases <kind>=<s>... --token <file>...
                             the key-file approver: shows, and with --confirm signs

  A lost or stolen machine (the `k5net` program only; docs/lost-machine.md):
  suspend <machine> --approver <name>
                             cuts it off at once, with the signer down too: one approval,
                             two for a hub or the signer's machine
  reinstate <machine> --approver <name>
                             lets it back in: two approvals and the signer

  <peer> is a peer id in hex (at least 4 digits of its start) or one of its tunnel
  addresses. Every command takes --json. The daemon's socket is root's: run as root.
  Default socket: /run/k5net/k5net.sock (Linux), /var/run/k5net/k5net.sock (macOS).
";

/// The commands that this command line does not send to the daemon, each
/// with what it is instead: a tool of the `k5net` program (which reads this machine's
/// roster and key files itself), or what is still missing and where it is planned.
/// Refused with exit code 2.
const ELSEWHERE: [(&str, &str); 12] = [
    (
        "add",
        "`add` is the issuer's tool of the `k5net` program, not a socket command: run \
         `k5net add <name> --token <key-file> …` on an admin member's machine of the test \
         network (see `k5net add`)",
    ),
    (
        "approve",
        "`approve` is the key-file approver of the `k5net` program, for the test network \
         only: run `k5net approve …`",
    ),
    (
        "network",
        "`network` makes a test network with the `k5net` program: run `k5net network help`",
    ),
    (
        "confirm",
        "there is no `confirm` of its own: compare the two CHECK CODEs, then `k5net invite \
         decide <invite> yes <file>`; on the test network `k5net approve <file> --token …` \
         approves the add entry it writes",
    ),
    (
        "remove",
        "`remove` is not built as a command of its own. On the test network: `k5net approve \
         remove <name> --token <key-file>…`, then `k5net publish 23` what it writes. A real \
         network's removals are approved on its approver devices, not built yet",
    ),
    (
        "suspend",
        "`suspend` cuts a lost or stolen machine off. It is a tool of the `k5net` program, \
         not a socket command: run `k5net suspend <machine> --approver <name>` (or, on the \
         test network, `--token <key-file>`) on an approver's machine",
    ),
    (
        "reinstate",
        "`reinstate` lets a suspended machine back in, with two approvals. It is a tool of \
         the `k5net` program, not a socket command: run `k5net reinstate <machine> \
         --approver <name>` on an approver's machine",
    ),
    (
        "pass",
        "`pass` is not built: a break-glass pass (control §10) needs two tokens' approvals, \
         and no tool makes one yet (not in v0.1)",
    ),
    (
        "signer",
        "`signer standby|switch` replaces the signer key by a re-root (control §5.3), which \
         is not in v0.1 (C5). A signer host starts with `k5net network cosign <entry 0>` \
         (see `k5net network help`); its console is `k5net submit` and `k5net \
         cosign-invite`",
    ),
    (
        "admin",
        "`admin add|remove` changes the approval keys, which only a re-root does (control \
         §2.3, §4.3), and re-roots are not in v0.1. A test network gets its tokens at \
         `k5net network create`",
    ),
    (
        "hub",
        "`hub init`: a hub of entry 0 starts with `k5net network start <entry 0>` (see \
         `k5net network help`). Adding or changing a hub later (change 0x05, two tokens) \
         has no tool yet. A hub's new static keys are a binding, as a member's: \
         `k5net rotate` on the hub",
    ),
    (
        "upgrade",
        "`upgrade` is not built: a machine is updated by installing the new package \
         (`dist/`)",
    ),
];

/// The commands that are not in this build for another reason.
const LATER: [&str; 2] = ["keylog", "bench"];

/// How long the daemon shows a join's stages, in seconds (`k5net join`): the invite's
/// life after it is bound (600 s, control §9.1) and the 600 s a joiner goes on asking
/// after a refusal (§9.2 step 8), and a margin. The join itself goes on after it.
pub const JOIN_FOLLOW_S: u64 = 1_800;

/// The control socket's path by default.
pub fn default_socket() -> PathBuf {
    if cfg!(target_os = "macos") {
        PathBuf::from("/var/run/k5net/k5net.sock")
    } else {
        PathBuf::from("/run/k5net/k5net.sock")
    }
}

/// What the arguments ask for.
#[derive(Debug, PartialEq, Eq)]
pub enum Parsed {
    /// Print the usage.
    Help,
    /// Send this request to the socket at this path.
    Send(PathBuf, Request),
    /// Send this version 2 request to the socket at this path.
    Send2(PathBuf, Box<Request2>),
    /// `join` with no file: read the join line from a prompt that does not echo it, put
    /// it in this request's body, and send it to the socket at this path.
    PromptJoin(PathBuf, Box<Request2>),
    /// `restart`: run [`RESTART`] (`--json` or not); nothing is sent to the socket.
    Restart(bool),
    /// Refuse, with this message, exit code 2.
    Refuse(String, bool),
}

/// What `restart` runs: the service manager restarts the daemon it started at boot.
pub const RESTART: &[&str] = if cfg!(target_os = "macos") {
    &[
        "/bin/launchctl",
        "kickstart",
        "-k",
        "system/dev.k5net.daemon",
    ]
} else {
    &["systemctl", "restart", "k5net"]
};

fn usage_error(msg: impl Into<String>, json: bool) -> Parsed {
    Parsed::Refuse(format!("{}\n\n{USAGE}", msg.into()), json)
}

/// Parses the arguments (without the program's name).
pub fn parse(args: &[String]) -> Parsed {
    let json = args.iter().any(|a| a == "--json");
    let mut socket = default_socket();
    let mut all = false;
    let mut count: Option<u16> = None;
    let mut seconds: Option<u16> = None;
    let mut confirm: Option<&str> = None;
    let mut hub_guard = false;
    let mut words: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let mut value = |name: &str| -> Result<&str, Parsed> {
            i += 1;
            args.get(i)
                .map(String::as_str)
                .ok_or_else(|| usage_error(format!("{name} needs a value"), json))
        };
        match a {
            "--json" => {}
            "--all" => all = true,
            "-h" | "--help" | "help" => return Parsed::Help,
            "--socket" => match value("--socket") {
                Ok(v) => socket = PathBuf::from(v),
                Err(e) => return e,
            },
            "--confirm" => match value("--confirm") {
                Ok(v) => confirm = Some(v),
                Err(e) => return e,
            },
            "--hub-guard" => hub_guard = true,
            // `rotate --cancel`: a word of its command (parse_v2 takes it there only).
            "--cancel" => words.push("--cancel"),
            "--count" | "--seconds" => {
                let v = match value(a) {
                    Ok(v) => v,
                    Err(e) => return e,
                };
                let Ok(n) = v.parse::<u16>() else {
                    return usage_error(format!("{a} {v}: not a number"), json);
                };
                if a == "--count" {
                    count = Some(n);
                } else {
                    seconds = Some(n);
                }
            }
            x if x.starts_with("--") => {
                return usage_error(format!("unknown option {x}"), json);
            }
            x => words.push(x),
        }
        i += 1;
    }
    let Some((&name, rest)) = words.split_first() else {
        return usage_error("no command", json);
    };
    if let Some((_, what)) = ELSEWHERE.iter().find(|(n, _)| *n == name) {
        return Parsed::Refuse((*what).to_string(), json);
    }
    if LATER.contains(&name) {
        return Parsed::Refuse(format!("`k5net {name}` is not in this build yet."), json);
    }
    if name == "restart" {
        // Nothing but --json: `--socket` names another daemon than the one restarted.
        if !rest.is_empty() || args.iter().any(|a| a.starts_with("--") && a != "--json") {
            return usage_error("`restart` takes no argument and no option but --json", json);
        }
        return Parsed::Restart(json);
    }
    if hub_guard && (name != "submit" || confirm.is_none()) {
        return usage_error(
            "--hub-guard is submit's second yes, and goes with its --confirm only",
            json,
        );
    }
    if name == "invite" || v2_command(name).is_some() {
        if all || count.is_some() || seconds.is_some() {
            return usage_error(
                format!("`{name}` takes none of --all, --count, --seconds"),
                json,
            );
        }
        // `join` with no file: the line comes from a prompt.
        if name == "join" && rest.is_empty() {
            if confirm.is_some() {
                return usage_error("--confirm is for time settle and submit only", json);
            }
            return Parsed::PromptJoin(
                socket,
                Box::new(Request2 {
                    command: Command::Join,
                    json,
                    all: false,
                    param: 0,
                    arg: String::new(),
                    confirm: None,
                    body: Body::None,
                }),
            );
        }
        let r = match v2_command(name) {
            Some(c) => parse_v2(c, rest, confirm, json),
            None => parse_invite(rest, confirm, json),
        };
        return match r {
            Ok(mut r) => {
                if hub_guard {
                    r.param = 1;
                }
                Parsed::Send2(socket, Box::new(r))
            }
            Err(e) => usage_error(e, json),
        };
    }
    if confirm.is_some() {
        return usage_error("--confirm is for time settle and submit only", json);
    }
    let command = match name {
        "up" => Command::Up,
        "down" => Command::Down,
        "status" => Command::Status,
        "ping" => Command::Ping,
        "doctor" => Command::Doctor,
        "trace" => Command::Trace,
        "dev-pacing" => Command::DevPacing,
        "connect" => Command::Connect,
        other => return usage_error(format!("unknown command `{other}`"), json),
    };
    if all && command != Command::Status {
        return usage_error("--all is for status only", json);
    }
    if count.is_some() && command != Command::Ping {
        return usage_error("--count is for ping only", json);
    }
    if seconds.is_some() && command != Command::Trace {
        return usage_error("--seconds is for trace only", json);
    }
    let arg = if command.takes_arg() {
        let what = if command.takes_peer() {
            "peer"
        } else {
            "setting"
        };
        match rest {
            [p] if !p.is_empty() => p.to_string(),
            [] | [_] => return usage_error(format!("`{name}` needs a {what}"), json),
            _ => return usage_error(format!("`{name}` takes one {what}"), json),
        }
    } else {
        if !rest.is_empty() {
            return usage_error(format!("`{name}` takes no argument"), json);
        }
        String::new()
    };
    if arg.len() > MAX_ARG || arg.chars().any(char::is_control) {
        return usage_error("the argument is too long or has a control character", json);
    }
    let param = match command {
        Command::Ping => count.unwrap_or(3),
        Command::Trace => seconds.unwrap_or(10),
        _ => 0,
    };
    let (lo, hi) = param_range(command);
    if param < lo || param > hi {
        return usage_error(
            format!(
                "{} must be {lo} to {hi}",
                if command == Command::Ping {
                    "--count"
                } else {
                    "--seconds"
                }
            ),
            json,
        );
    }
    Parsed::Send(
        socket,
        Request {
            command,
            json,
            all,
            param,
            arg,
        },
    )
}

/// The version 2 command a command line names, by its first word.
fn v2_command(name: &str) -> Option<Command> {
    Some(match name {
        "node-status" => Command::NodeStatus,
        "time" => Command::TimeSettle,
        "import" => Command::Import,
        "export" => Command::Export,
        "submit" => Command::Submit,
        "publish" => Command::Publish,
        "cosign-invite" => Command::CosignInvite,
        "join" => Command::Join,
        "rotate" => Command::Rotate,
        _ => return None,
    })
}

/// What a join line given as an argument is told.
pub const JOIN_LINE_REFUSED: &str = "a join line is never taken from the command line, where \
    the process list shows it to everyone on this machine: run `k5net join` and paste it at \
    the prompt (it is not shown), or put it in a file only you can read (chmod 600) and run \
    `k5net join <file>`";

/// The prompt `join` reads its line at.
pub const JOIN_PROMPT: &str = "paste the join line (it is not shown): ";

/// Whether a command-line word is a join line (`k5n1:` in either case), not a file.
fn is_join_line(x: &str) -> bool {
    x.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("k5n1:"))
}

/// An invite id on the command line: 16 hex digits, in lower case for the daemon.
fn invite_id(x: &str) -> Result<String, String> {
    if x.len() == 16 && x.bytes().all(|b| b.is_ascii_hexdigit()) {
        Ok(x.to_ascii_lowercase())
    } else {
        Err(format!(
            "`{x}` is not an invite id: 16 hex digits, as `node-status` shows it"
        ))
    }
}

/// `invite issue|withdraw|decide …` (control §9.1, §9.2): the issuer's side of a join.
fn parse_invite(rest: &[&str], confirm: Option<&str>, json: bool) -> Result<Request2, String> {
    if confirm.is_some() {
        return Err("--confirm is for time settle and submit only".into());
    }
    let mut r = Request2 {
        command: Command::IssueInvite,
        json,
        all: false,
        param: 0,
        arg: String::new(),
        confirm: None,
        body: Body::None,
    };
    match rest {
        ["issue", invite, code] => {
            r.body = file_body(invite)?;
            let Body::Path(code) = file_body(code)? else {
                unreachable!("a file name is a path");
            };
            if code.len() > local::MAX_ARG {
                return Err(format!(
                    "the code file's path is {} bytes; at most {} (give a shorter one)",
                    code.len(),
                    local::MAX_ARG
                ));
            }
            r.arg = code;
        }
        ["withdraw", id] => {
            // `INVITE_END` (control §8.1, ctype 0x2C), whose body is the invite id.
            let id = invite_id(id)?;
            let bytes = (0..8)
                .map(|i| u8::from_str_radix(&id[2 * i..2 * i + 2], 16))
                .collect::<Result<Vec<u8>, _>>()
                .map_err(|_| format!("`{id}` is not an invite id"))?;
            r.command = Command::Publish;
            r.param = u16::from(INVITE_END);
            r.body = Body::Bytes(bytes);
        }
        ["decide", id, answer, file @ ..] => {
            r.command = Command::JoinDecision;
            r.arg = invite_id(id)?;
            match (*answer, file) {
                ("yes", []) => {
                    r.param = 1;
                    r.body = file_body(&format!("k5net-add-{}.entry", r.arg))?;
                }
                ("yes", [f]) => {
                    r.param = 1;
                    r.body = file_body(f)?;
                }
                ("no", []) => {}
                ("no", [_]) => return Err("invite decide … no takes no file".into()),
                (other, []) | (other, [_]) if other != "yes" && other != "no" => {
                    return Err(format!("invite decide: `{other}` is neither yes nor no"));
                }
                _ => return Err("usage: invite decide <invite> <yes|no> [<file>]".into()),
            }
        }
        _ => {
            return Err(
                "usage: invite issue <invite-file> <code-file> | invite withdraw \
                 <invite> | invite decide <invite> <yes|no> [<file>]"
                    .into(),
            );
        }
    }
    // What the daemon would refuse is refused here, with the same rules.
    Request2::decode(&r.encode()).map_err(|e| format!("`invite`: {e}"))
}

/// `INVITE_END`'s ctype (control §8.1).
const INVITE_END: u8 = 0x2C;

/// A file named on the command line, as the daemon is to find it: absolute.
fn file_body(f: &str) -> Result<Body, String> {
    if f.is_empty() {
        return Err("an empty file name".into());
    }
    let p = Path::new(f);
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| format!("the current directory: {e}"))?
            .join(p)
    };
    let s = abs
        .to_str()
        .ok_or_else(|| format!("{f}: not a UTF-8 path"))?
        .to_string();
    if s.len() > local::MAX_PATH || s.chars().any(char::is_control) {
        return Err(format!("{f}: a path too long, or with a control character"));
    }
    Ok(Body::Path(s))
}

/// A version 2 command's words after its name, and `--confirm`.
fn parse_v2(
    c: Command,
    rest: &[&str],
    confirm: Option<&str>,
    json: bool,
) -> Result<Request2, String> {
    let name = c.name();
    let mut r = Request2 {
        command: c,
        json,
        all: false,
        param: 0,
        arg: String::new(),
        confirm: None,
        body: Body::None,
    };
    let hex32 = |h: &str| -> Option<[u8; 32]> {
        if h.len() != 64 {
            return None;
        }
        let mut out = [0u8; 32];
        for (i, o) in out.iter_mut().enumerate() {
            *o = u8::from_str_radix(h.get(2 * i..2 * i + 2)?, 16).ok()?;
        }
        Some(out)
    };
    match (c, rest) {
        (Command::NodeStatus, []) => {}
        (Command::Rotate, []) => {}
        (Command::Rotate, ["--cancel"]) => r.command = Command::RotateCancel,
        (Command::Rotate, _) => return Err("usage: rotate [--cancel]".into()),
        (Command::TimeSettle, ["settle"]) => {}
        (Command::Import, [f]) | (Command::Submit, [f]) => {
            r.body = file_body(f)?;
        }
        (Command::CosignInvite, [f, to]) => {
            r.body = file_body(f)?;
            let Body::Path(to) = file_body(to)? else {
                unreachable!("a file name is a path");
            };
            if to.len() > local::MAX_ARG {
                return Err(format!(
                    "the co-signed invite's path is {} bytes; at most {} (give a shorter one)",
                    to.len(),
                    local::MAX_ARG
                ));
            }
            r.arg = to;
        }
        (Command::CosignInvite, [_]) => {
            return Err(
                "usage: cosign-invite <file> <out-file> (the co-signed invite is written to                  a new file)"
                    .into(),
            );
        }
        // A join line as it is written begins `k5n1:` (control §9.2): never taken from
        // the command line, where the process list shows it.
        (Command::Join, [x]) if is_join_line(x) => {
            return Err(JOIN_LINE_REFUSED.into());
        }
        (Command::Join, [f]) => r.body = file_body(f)?,
        (Command::Export, [kind, id, f]) => {
            r.arg = format!("{kind}:{}", id.to_ascii_lowercase());
            r.body = file_body(f)?;
        }
        (Command::Publish, [ctype, f]) => {
            r.param = ctype
                .parse::<u8>()
                .map_err(|_| format!("publish {ctype}: a ctype is 0 to 255"))?
                .into();
            r.body = file_body(f)?;
        }
        (Command::TimeSettle, _) => return Err("usage: time settle [--confirm N]".into()),
        _ => return Err(format!("`{name}`: wrong arguments; see the usage")),
    }
    match (c, confirm) {
        (_, None) => {}
        (Command::TimeSettle, Some(n)) => {
            r.confirm = Some(Confirm::Issued(
                n.parse()
                    .map_err(|_| format!("--confirm {n}: not a number"))?,
            ));
        }
        (Command::Submit, Some(h)) => {
            r.confirm =
                Some(Confirm::Entry(hex32(h).ok_or_else(|| {
                    format!("--confirm {h}: not 64 hex digits")
                })?));
        }
        _ => return Err("--confirm is for time settle and submit only".into()),
    }
    // What the daemon would refuse is refused here, with the same rules.
    Request2::decode(&r.encode()).map_err(|e| format!("`{name}`: {e}"))
}

fn error_text(msg: &str, json: bool) -> String {
    if json {
        let mut j = Json::new();
        j.begin_object()
            .key("ok")
            .bool(false)
            .key("error")
            .str(msg)
            .end_object();
        j.finish()
    } else {
        format!("k5net: {msg}")
    }
}

/// What reaching the daemon failed with, and what to do.
pub fn connect_error(path: &Path, e: &io::Error) -> String {
    match e.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => format!(
            "no daemon is listening on {}: start it (Linux: `systemctl start k5net`; macOS: \
             `launchctl kickstart system/dev.k5net.daemon`), or give its socket with --socket",
            path.display()
        ),
        io::ErrorKind::PermissionDenied => format!(
            "permission denied on {}: the control socket is root's; run this as root (sudo)",
            path.display()
        ),
        _ => format!("can't reach the daemon on {}: {e}", path.display()),
    }
}

/// How long to wait for the daemon's next answer.
fn read_timeout(command: Command, param: u16) -> Duration {
    match command {
        Command::Trace => Duration::from_secs(u64::from(param) + 15),
        Command::Ping => Duration::from_secs(u64::from(param) * 3 + 15),
        // The join's stages come as they happen: a person compares two screens between
        // them. The daemon follows the join for at most this long.
        Command::Join => Duration::from_secs(JOIN_FOLLOW_S + 60),
        _ => Duration::from_secs(60),
    }
}

/// Sends `req` to the socket at `path` and writes what comes back to `out` (each line of
/// a stream as it comes). Returns the exit code.
pub fn send(path: &Path, req: &Request, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    exchange(
        path,
        &req.encode(),
        req.json,
        read_timeout(req.command, req.param),
        out,
        err,
    )
}

/// [`send`] for a version 2 request.
pub fn send2(path: &Path, req: &Request2, out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    exchange(
        path,
        &req.encode(),
        req.json,
        read_timeout(req.command, req.param),
        out,
        err,
    )
}

/// Writes one request (its encoded body) and prints the answers. Returns the exit code.
fn exchange(
    path: &Path,
    body: &[u8],
    json: bool,
    wait: Duration,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    let s = match UnixStream::connect(path) {
        Ok(s) => s,
        Err(e) => {
            let _ = writeln!(err, "{}", error_text(&connect_error(path, &e), json));
            return 4;
        }
    };
    exchange_on(s, body, json, wait, out, err)
}

/// [`exchange`] on a connected socket.
///
/// **A write the daemon cut short is not the end**. A daemon that refuses
/// a connection (the root-only socket, a busy daemon) answers and closes without reading
/// the request; if that happens before the request is written, the write fails with a
/// broken pipe (or a reset), and the answer is already waiting to be read. So after such
/// a failure the answer is read all the same, and only if there is none is the write's
/// error reported.
fn exchange_on(
    mut s: UnixStream,
    body: &[u8],
    json: bool,
    wait: Duration,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> i32 {
    let _ = s.set_read_timeout(Some(wait));
    let _ = s.set_write_timeout(Some(Duration::from_secs(10)));
    let cut = match local::write_frame(&mut s, body) {
        Ok(()) => None,
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
            ) =>
        {
            Some(e)
        }
        Err(e) => {
            let _ = writeln!(
                err,
                "{}",
                error_text(&format!("sending the request: {e}"), json)
            );
            return 4;
        }
    };
    loop {
        let body = match (local::read_frame(&mut s, MAX_RESPONSE), &cut) {
            (Ok(Some(b)), _) => b,
            (Ok(None) | Err(_), Some(e)) => {
                let _ = writeln!(
                    err,
                    "{}",
                    error_text(&format!("sending the request: {e}"), json)
                );
                return 4;
            }
            (Ok(None), None) => {
                let _ = writeln!(
                    err,
                    "{}",
                    error_text(
                        "the daemon closed the connection without an answer: see its log",
                        json
                    )
                );
                return 5;
            }
            (Err(e), None) => {
                let _ = writeln!(
                    err,
                    "{}",
                    error_text(&format!("reading the answer: {e}"), json)
                );
                return 5;
            }
        };
        let Some(Response { kind, text }) = Response::decode(&body) else {
            let _ = writeln!(
                err,
                "{}",
                error_text(
                    "the daemon's answer is malformed or of another protocol version: use the \
                     k5net-ctl of the same release as the daemon",
                    json
                )
            );
            return 5;
        };
        match kind {
            Kind::Line => {
                let _ = writeln!(out, "{text}");
                let _ = out.flush();
            }
            Kind::Done => {
                if !text.is_empty() {
                    let _ = writeln!(out, "{text}");
                }
                return 0;
            }
            Kind::Failed | Kind::Refused | Kind::BadRequest => {
                if json {
                    let _ = writeln!(out, "{text}");
                } else {
                    let _ = writeln!(err, "k5net: {text}");
                }
                return match kind {
                    Kind::Failed => 1,
                    Kind::Refused => 3,
                    _ => 5,
                };
            }
        }
    }
}

/// A prompt that reads a secret line without showing it: the terminal's
/// (`k5net_io::tty::read_hidden`), or a test's.
pub type Prompt<'a> = &'a mut dyn FnMut(&str) -> io::Result<String>;

/// The terminal's prompt that does not echo.
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn terminal_prompt(prompt: &str) -> io::Result<String> {
    k5net_io::tty::read_hidden(prompt)
}

/// No terminal prompt is built here.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn terminal_prompt(_prompt: &str) -> io::Result<String> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "no prompt that hides what is typed on this system",
    ))
}

/// `restart` for the user `euid`: says the command ([`RESTART`]), then runs it with `run`,
/// which gives whether it succeeded. Refused, running nothing, for anyone but root.
fn restart(
    euid: u32,
    json: bool,
    out: &mut dyn Write,
    err: &mut dyn Write,
    run: &mut dyn FnMut(&[&str]) -> io::Result<bool>,
) -> i32 {
    let line = RESTART.join(" ");
    let (code, why) = if euid == 0 {
        // To standard error, so that --json's output is JSON alone.
        let _ = writeln!(err, "running: {line}");
        match run(RESTART) {
            Ok(true) => {
                let _ = writeln!(
                    out,
                    "{}",
                    if json {
                        r#"{"ok":true}"#
                    } else {
                        "restarted: `k5net status` shows it"
                    }
                );
                return 0;
            }
            Ok(false) => (1, format!("`{line}` failed")),
            Err(e) => (1, format!("`{line}` could not be run: {e}")),
        }
    } else {
        (
            3,
            format!("refused: `restart` runs `{line}`, which needs root (sudo k5net restart)"),
        )
    };
    if json {
        let _ = writeln!(out, "{}", error_text(&why, true));
    } else {
        let _ = writeln!(err, "{}", error_text(&why, false));
    }
    code
}

/// This process's user, for [`restart`].
#[cfg(any(target_os = "linux", target_os = "macos"))]
fn euid() -> u32 {
    k5net_io::process::euid()
}

/// No service manager is known here: nobody is root for `restart`.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn euid() -> u32 {
    u32::MAX
}

/// The whole command line: parses `args`, sends, prints. Returns the exit code. A join
/// line is read at the terminal, without echo.
pub fn run(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> i32 {
    run_with(args, out, err, &mut terminal_prompt)
}

/// [`run`], with the prompt `join` reads its line from given.
pub fn run_with(
    args: &[String],
    out: &mut dyn Write,
    err: &mut dyn Write,
    prompt: Prompt<'_>,
) -> i32 {
    match parse(args) {
        Parsed::Help => {
            let _ = write!(out, "{USAGE}");
            0
        }
        Parsed::Refuse(msg, json_out) => {
            if json_out {
                let _ = writeln!(out, "{}", error_text(&msg, true));
            } else {
                let _ = writeln!(err, "{}", error_text(&msg, false));
            }
            2
        }
        Parsed::Restart(json) => restart(euid(), json, out, err, &mut |c| {
            let st = std::process::Command::new(c[0]).args(&c[1..]).status()?;
            Ok(st.success())
        }),
        Parsed::Send(path, req) => send(&path, &req, out, err),
        Parsed::Send2(path, req) => send2(&path, &req, out, err),
        Parsed::PromptJoin(path, mut req) => {
            let json = req.json;
            let mut line = match prompt(JOIN_PROMPT) {
                Ok(l) => l,
                Err(e) => {
                    let msg = format!(
                        "the join line could not be read ({e}): give it in a file only you can \
                         read, `k5net join <file>`"
                    );
                    let _ = writeln!(err, "{}", error_text(&msg, json));
                    return 1;
                }
            };
            let trimmed = line.trim();
            let code = if is_join_line(trimmed) {
                req.body = Body::Bytes(trimmed.as_bytes().to_vec());
                let code = send2(&path, &req, out, err);
                if let Body::Bytes(b) = &mut req.body {
                    b.fill(0);
                }
                code
            } else {
                let _ = writeln!(
                    err,
                    "{}",
                    error_text("that is not a join line: a join line begins `k5n1:`", json)
                );
                2
            };
            // The line is a secret: its bytes are overwritten before they are freed.
            std::mem::take(&mut line).into_bytes().fill(0);
            code
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixListener;

    use super::*;

    fn args(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    /// The daemon answered and closed before the request was written. The
    /// write fails (a broken pipe, or a reset), and the answer is read all the same; with
    /// no answer waiting, the write's failure is what is reported.
    #[test]
    fn an_answer_before_a_cut_write_is_still_read() {
        let (client, mut server) = UnixStream::pair().unwrap();
        local::write_frame(
            &mut server,
            &Response::new(Kind::Refused, "refused: the test's").encode(),
        )
        .unwrap();
        drop(server);
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = exchange_on(
            client,
            &[0u8; 64],
            false,
            Duration::from_secs(5),
            &mut out,
            &mut err,
        );
        let err = String::from_utf8(err).unwrap();
        assert_eq!(code, 3, "{err}");
        assert!(err.contains("refused: the test's"), "{err}");

        let (client, server) = UnixStream::pair().unwrap();
        drop(server);
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = exchange_on(
            client,
            &[0u8; 64],
            false,
            Duration::from_secs(5),
            &mut out,
            &mut err,
        );
        let err = String::from_utf8(err).unwrap();
        assert_eq!(code, 4, "{err}");
        assert!(err.contains("sending the request"), "{err}");
    }

    /// The other half: `last_answer` reads what the caller still sends, so
    /// a caller that writes after the answer is not cut off, and the answer is read.
    #[test]
    fn a_last_answer_waits_for_the_late_request() {
        let (mut client, mut server) = UnixStream::pair().unwrap();
        let t = std::thread::spawn(move || {
            local::last_answer(
                &mut server,
                &Response::new(Kind::Refused, "refused: late").encode(),
                1 << 20,
            )
        });
        std::thread::sleep(Duration::from_millis(200));
        local::write_frame(&mut client, &[7u8; 200_000]).expect("not cut off");
        let body = local::read_frame(&mut client, MAX_RESPONSE)
            .unwrap()
            .unwrap();
        assert_eq!(
            Response::decode(&body).map(|r| (r.kind, r.text)),
            Some((Kind::Refused, "refused: late".to_string()))
        );
        drop(client);
        t.join().unwrap().unwrap();
    }

    #[test]
    fn commands_parse_into_requests() {
        let Parsed::Send(p, r) = parse(&args("--socket /tmp/x.sock ping ab12 --count 5 --json"))
        else {
            panic!()
        };
        assert_eq!(p, PathBuf::from("/tmp/x.sock"));
        assert_eq!(
            r,
            Request {
                command: Command::Ping,
                json: true,
                all: false,
                param: 5,
                arg: "ab12".into()
            }
        );
        let Parsed::Send(_, r) = parse(&args("status --all")) else {
            panic!()
        };
        assert!(r.all && !r.json && r.command == Command::Status);
        let Parsed::Send(_, r) = parse(&args("trace 198.18.0.2")) else {
            panic!()
        };
        assert_eq!(r.param, 10);
        let Parsed::Send(_, r) = parse(&args("dev-pacing on:4")) else {
            panic!()
        };
        assert_eq!(
            (r.command, r.param, r.arg.as_str()),
            (Command::DevPacing, 0, "on:4")
        );
        let Parsed::Send(_, r) = parse(&args("connect ab12")) else {
            panic!()
        };
        assert_eq!(
            (r.command, r.param, r.arg.as_str()),
            (Command::Connect, 0, "ab12")
        );
        assert_eq!(parse(&args("--help")), Parsed::Help);
    }

    /// `rotate` and `rotate --cancel` (control §3.4, draft 134): version 2 requests with
    /// nothing else; `--cancel` belongs to `rotate` alone.
    #[test]
    fn rotate_and_its_cancel_parse_and_nothing_else_does() {
        let send2 = |line: &str| match parse(&args(line)) {
            Parsed::Send2(_, r) => *r,
            other => panic!("{line}: {other:?}"),
        };
        let r = send2("rotate");
        assert_eq!(
            (r.command, r.body, r.confirm),
            (Command::Rotate, Body::None, None)
        );
        assert_eq!(send2("rotate --cancel").command, Command::RotateCancel);
        assert_eq!(
            send2("--json rotate --cancel").command,
            Command::RotateCancel
        );
        for bad in [
            "rotate now",
            "rotate --cancel x",
            "rotate --confirm 3",
            "node-status --cancel",
        ] {
            assert!(
                !matches!(parse(&args(bad)), Parsed::Send2(..)),
                "{bad}: refused"
            );
        }
        for c in [Command::Rotate, Command::RotateCancel] {
            assert!(c.v2_only(), "{c:?}");
            assert_eq!(Command::from_byte(c as u8), Some(c));
        }
    }

    #[test]
    fn control_plane_commands_parse_into_version_2_requests() {
        let send2 = |line: &str| match parse(&args(line)) {
            Parsed::Send2(_, r) => *r,
            other => panic!("{line}: {other:?}"),
        };
        let r = send2("time settle --confirm 1234");
        assert_eq!(
            (r.command, r.confirm),
            (Command::TimeSettle, Some(Confirm::Issued(1234)))
        );
        assert_eq!(send2("time settle").confirm, None);
        let r = send2("import /var/tmp/f");
        assert_eq!(r.body, Body::Path("/var/tmp/f".into()));
        let r = send2("export entry 00FF /var/tmp/out");
        assert_eq!(
            (r.arg.as_str(), r.body),
            ("entry:00ff", Body::Path("/var/tmp/out".into()))
        );
        let id = "ab".repeat(32);
        let r = send2(&format!("submit /var/tmp/b --confirm {id}"));
        assert_eq!(r.confirm, Some(Confirm::Entry([0xab; 32])));
        let r = send2("publish 34 /var/tmp/m --json");
        assert!(r.json && r.param == 34);
        assert_eq!(send2("node-status").command, Command::NodeStatus);
        // A relative file is made absolute for the daemon.
        let r = send2("cosign-invite inv signed");
        let Body::Path(p) = r.body else { panic!() };
        assert!(p.starts_with('/') && p.ends_with("/inv"), "{p}");
        assert!(
            r.arg.starts_with('/') && r.arg.ends_with("/signed"),
            "{}",
            r.arg
        );
        for (line, want) in [
            ("time", "usage: time settle"),
            ("time settle --confirm x", "not a number"),
            ("submit /a --confirm 12", "not 64 hex digits"),
            ("import", "wrong arguments"),
            ("export entry zz /a", "a bad peer argument"),
            ("publish 300 /a", "a ctype is 0 to 255"),
            ("node-status --all", "takes none of"),
            ("import /a --confirm 3", "--confirm is for"),
            ("status --confirm 3", "--confirm is for"),
        ] {
            let Parsed::Refuse(msg, _) = parse(&args(line)) else {
                panic!("{line}")
            };
            assert!(msg.contains(want), "{line}: {msg}");
        }
    }

    /// The joining commands (control §9): `join` by a line or a file; `invite issue`,
    /// `withdraw` and `decide`, each the version 2 request the daemon takes.
    #[test]
    fn joining_commands_parse_into_their_requests() {
        let send2 = |line: &str| match parse(&args(line)) {
            Parsed::Send2(_, r) => *r,
            other => panic!("{line}: {other:?}"),
        };
        // A join line is never an argument: refused, saying how to give it.
        // With no argument the line comes from the prompt; anything else is the file
        // that holds one.
        let line = "k5n1:0123456789ABCDEFGHJK@198.18.0.1:5000/aaaa/bbbb";
        for words in [format!("join {line}"), "join K5N1:x --json".to_string()] {
            let Parsed::Refuse(msg, _) = parse(&args(&words)) else {
                panic!("{words}")
            };
            assert!(msg.contains(JOIN_LINE_REFUSED), "{words}: {msg}");
            assert!(
                msg.contains("k5net join <file>") && msg.contains("prompt"),
                "{msg}"
            );
        }
        let Parsed::PromptJoin(_, r) = parse(&args("join --json")) else {
            panic!("join with no argument prompts")
        };
        assert!(r.json && r.command == Command::Join && r.body == Body::None);
        let r = send2("join /var/tmp/line");
        assert_eq!(r.body, Body::Path("/var/tmp/line".into()));
        let Body::Path(p) = send2("join line.txt").body else {
            panic!()
        };
        assert!(p.starts_with('/') && p.ends_with("/line.txt"), "{p}");
        // The invite and the file of its code, both read by the daemon.
        let r = send2("invite issue /var/tmp/inv /var/tmp/code");
        assert_eq!(
            (r.command, r.arg.as_str(), r.body),
            (
                Command::IssueInvite,
                "/var/tmp/code",
                Body::Path("/var/tmp/inv".into())
            )
        );
        // Withdrawing is `INVITE_END` (0x2C) with the invite id.
        let r = send2("invite withdraw 00112233445566AA");
        assert_eq!(
            (r.command, r.param, r.body),
            (
                Command::Publish,
                0x2C,
                Body::Bytes(vec![0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0xaa])
            )
        );
        // A yes names the add entry's file (by default in the current directory); a no
        // none.
        let r = send2("invite decide 0011223344556677 yes /var/tmp/add");
        assert_eq!(
            (r.command, r.param, r.arg.as_str(), r.body),
            (
                Command::JoinDecision,
                1,
                "0011223344556677",
                Body::Path("/var/tmp/add".into())
            )
        );
        let Body::Path(p) = send2("invite decide 0011223344556677 yes").body else {
            panic!()
        };
        assert!(
            p.starts_with('/') && p.ends_with("/k5net-add-0011223344556677.entry"),
            "{p}"
        );
        let r = send2("invite decide 0011223344556677 no");
        assert_eq!((r.param, r.body), (0, Body::None));
        for (line, want) in [
            ("join a b", "wrong arguments"),
            ("join --confirm 1", "--confirm is for"),
            ("cosign-invite /a", "usage: cosign-invite"),
            (
                "submit /a --hub-guard",
                "--hub-guard is submit's second yes",
            ),
            (
                "publish 23 /a --confirm 1 --hub-guard",
                "--hub-guard is submit's second yes",
            ),
            ("invite", "usage: invite issue"),
            ("invite issue /a", "usage: invite issue"),
            ("invite revoke 0011223344556677", "usage: invite issue"),
            ("invite withdraw 0011", "not an invite id"),
            ("invite decide 0011223344556677 maybe", "neither yes nor no"),
            ("invite decide 0011223344556677 no /a", "takes no file"),
            (
                "invite decide 0011223344556677 yes /a /b",
                "usage: invite decide",
            ),
            ("invite decide zz11223344556677 yes", "not an invite id"),
            (
                "invite withdraw 0011223344556677 --confirm 1",
                "--confirm is for",
            ),
            ("invite withdraw 0011223344556677 --all", "takes none of"),
        ] {
            let Parsed::Refuse(msg, _) = parse(&args(line)) else {
                panic!("{line}")
            };
            assert!(msg.contains(want), "{line}: {msg}");
        }
        let long = format!("/{}", "c".repeat(300));
        let Parsed::Refuse(msg, _) = parse(&args(&format!("invite issue /inv {long}"))) else {
            panic!()
        };
        assert!(msg.contains("at most 255"), "{msg}");
        // The co-signed invite's file, written by the daemon; submit's second yes.
        let r = send2("cosign-invite /var/tmp/inv /var/tmp/signed");
        assert_eq!(
            (r.command, r.arg.as_str(), r.body),
            (
                Command::CosignInvite,
                "/var/tmp/signed",
                Body::Path("/var/tmp/inv".into())
            )
        );
        let id = "ab".repeat(32);
        let r = send2(&format!("submit /var/tmp/b --confirm {id} --hub-guard"));
        assert_eq!(
            (r.command, r.param, r.confirm),
            (Command::Submit, 1, Some(Confirm::Entry([0xab; 32])))
        );
        let r = send2(&format!("submit /var/tmp/b --confirm {id}"));
        assert_eq!(r.param, 0);
    }

    #[test]
    fn bad_command_lines_say_what_is_wrong() {
        for (line, want) in [
            ("", "no command"),
            ("frobnicate", "unknown command `frobnicate`"),
            ("ping", "needs a peer"),
            ("ping a b", "takes one peer"),
            ("connect", "needs a peer"),
            ("connect a b", "takes one peer"),
            ("up now", "takes no argument"),
            ("dev-pacing", "needs a setting"),
            ("dev-pacing on off", "takes one setting"),
            ("doctor --all", "--all is for status only"),
            ("ping ab --count 50", "--count must be 1 to 20"),
            ("trace ab --seconds 0", "--seconds must be 1 to 3600"),
            ("status --colour", "unknown option --colour"),
            ("ping ab --count x", "not a number"),
            ("status --socket", "--socket needs a value"),
        ] {
            let Parsed::Refuse(msg, _) = parse(&args(line)) else {
                panic!("{line}")
            };
            assert!(msg.contains(want), "{line}: {msg}");
        }
        // An empty peer (an empty argument) is no peer: found by fuzz target 26.
        let Parsed::Refuse(msg, _) = parse(&["ping".to_string(), String::new()]) else {
            panic!()
        };
        assert!(msg.contains("needs a peer"), "{msg}");
        let Parsed::Refuse(msg, json) = parse(&args("add box --json")) else {
            panic!()
        };
        assert!(json && msg.contains("k5net add <name> --token"), "{msg}");
        // Each refusal says what to do or what is missing, and none says "phase 3".
        for (name, want) in [
            ("signer standby", "re-root"),
            ("hub init", "k5net network start"),
            ("admin add", "re-root"),
            ("remove box", "k5net approve remove"),
            ("suspend box", "k5net suspend <machine> --approver"),
            ("reinstate box", "k5net reinstate <machine> --approver"),
            ("approve x", "test network only"),
            ("network create", "k5net network help"),
        ] {
            let Parsed::Refuse(msg, _) = parse(&args(name)) else {
                panic!("{name}")
            };
            assert!(
                msg.contains(want) && !msg.contains("phase 3"),
                "{name}: {msg}"
            );
        }
        for (name, what) in ELSEWHERE {
            assert!(!what.contains("phase 3"), "{name}: {what}");
        }
        let Parsed::Refuse(msg, _) = parse(&args("keylog /tmp/k")) else {
            panic!()
        };
        assert!(msg.contains("not in this build"));
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(run(&args("remove box --json"), &mut out, &mut err), 2);
        let o = String::from_utf8(out).unwrap();
        assert!(o.starts_with(r#"{"ok":false,"error":"#), "{o}");
    }

    /// `restart` runs the service manager's one command and says it; anyone but root is
    /// refused with nothing run; it takes no argument and names no other daemon.
    #[test]
    fn restart_is_roots_and_says_what_it_runs() {
        assert_eq!(parse(&args("restart")), Parsed::Restart(false));
        assert_eq!(parse(&args("--json restart")), Parsed::Restart(true));
        for bad in [
            "restart now",
            "restart restart",
            "restart --all",
            "restart --socket /tmp/x.sock",
        ] {
            assert!(
                matches!(parse(&args(bad)), Parsed::Refuse(..)),
                "{bad} is refused"
            );
        }
        let line = if cfg!(target_os = "macos") {
            "/bin/launchctl kickstart -k system/dev.k5net.daemon"
        } else {
            "systemctl restart k5net"
        };
        let go = |euid: u32, json: bool, ends: io::Result<bool>| {
            let (mut out, mut err, mut ran) = (Vec::new(), Vec::new(), Vec::new());
            let mut ends = Some(ends);
            let code = restart(euid, json, &mut out, &mut err, &mut |c| {
                ran.push(c.join(" "));
                ends.take().expect("run once")
            });
            let text = |b| String::from_utf8(b).unwrap();
            (code, text(out), text(err), ran)
        };
        let (code, out, err, ran) = go(0, false, Ok(true));
        assert_eq!((code, ran), (0, vec![line.to_string()]));
        assert_eq!(err, format!("running: {line}\n"));
        assert!(out.starts_with("restarted"), "{out}");
        let (code, out, _, _) = go(0, true, Ok(true));
        assert_eq!((code, out.as_str()), (0, "{\"ok\":true}\n"));
        let (code, out, err, _) = go(0, false, Ok(false));
        assert_eq!((code, out.as_str()), (1, ""));
        assert!(err.ends_with(&format!("k5net: `{line}` failed\n")), "{err}");
        let (code, _, err, _) = go(0, false, Err(io::ErrorKind::NotFound.into()));
        assert_eq!(code, 1);
        assert!(err.contains("could not be run"), "{err}");
        let (code, out, err, ran) = go(501, false, Ok(true));
        assert_eq!((code, out.as_str()), (3, ""));
        assert!(ran.is_empty(), "nothing run: {ran:?}");
        assert!(err.contains("needs root") && err.contains(line), "{err}");
        let (code, out, _, ran) = go(501, true, Ok(true));
        assert_eq!(code, 3);
        assert!(ran.is_empty(), "nothing run: {ran:?}");
        assert!(out.starts_with(r#"{"ok":false,"error":"refused"#), "{out}");
    }

    #[test]
    fn no_daemon_is_exit_4_with_what_to_do() {
        let dir = std::env::temp_dir().join(format!("k5ctl-none-{}", std::process::id()));
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run(
            &[
                "--socket".into(),
                dir.join("s").display().to_string(),
                "status".into(),
            ],
            &mut out,
            &mut err,
        );
        assert_eq!(code, 4);
        let e = String::from_utf8(err).unwrap();
        assert!(
            e.contains("no daemon is listening") && e.contains("--socket"),
            "{e}"
        );
    }

    /// A stand-in daemon: lines, then a final answer of each kind; the exit codes follow.
    #[test]
    fn answers_print_and_set_the_exit_code() {
        let dir = std::env::temp_dir().join(format!("k5ctl-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("s");
        let _ = std::fs::remove_file(&path);
        let l = UnixListener::bind(&path).unwrap();
        let answers = [
            (Kind::Done, 0),
            (Kind::Failed, 1),
            (Kind::Refused, 3),
            (Kind::BadRequest, 5),
        ];
        let t = std::thread::spawn(move || {
            for (kind, _) in answers {
                let (mut s, _) = l.accept().unwrap();
                let body = local::read_frame(&mut s, local::MAX_REQUEST)
                    .unwrap()
                    .unwrap();
                let req = Request::decode(&body).unwrap();
                assert_eq!(req.command, Command::Trace);
                local::write_frame(&mut s, &Response::new(Kind::Line, "one").encode()).unwrap();
                local::write_frame(&mut s, &Response::new(kind, "end").encode()).unwrap();
            }
        });
        for (kind, code) in answers {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let got = run(
                &[
                    "--socket".into(),
                    path.display().to_string(),
                    "trace".into(),
                    "ab12".into(),
                ],
                &mut out,
                &mut err,
            );
            assert_eq!(got, code, "{kind:?}");
            let o = String::from_utf8(out).unwrap();
            assert!(o.starts_with("one\n"), "{o}");
        }
        t.join().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// `join` with no file: the line the prompt gives goes to the daemon as the body, and
    /// the prompt was asked with the join prompt; a line that is no join line is refused
    /// and nothing is sent; a prompt that fails says to give a file.
    #[test]
    fn join_reads_its_line_from_the_prompt() {
        let dir = std::env::temp_dir().join(format!("k5ctl-join-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("s");
        let _ = std::fs::remove_file(&path);
        let l = UnixListener::bind(&path).unwrap();
        let line = "k5n1:0123456789ABCDEFGHJK@198.18.0.1:5000/aaaa/bbbb";
        let t = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            let body = local::read_frame(&mut s, local::MAX_REQUEST_V2)
                .unwrap()
                .unwrap();
            let req = Request2::decode(&body).unwrap();
            local::write_frame(&mut s, &Response::new(Kind::Done, "joined").encode()).unwrap();
            req
        });
        let words = |w: &str| {
            let mut a = vec!["--socket".to_string(), path.display().to_string()];
            a.extend(args(w));
            a
        };
        let mut asked = Vec::new();
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run_with(&words("join"), &mut out, &mut err, &mut |p: &str| {
            asked.push(p.to_string());
            Ok(format!("  {line}\n"))
        });
        assert_eq!(code, 0, "{}", String::from_utf8_lossy(&err));
        assert_eq!(asked, [JOIN_PROMPT]);
        let req = t.join().unwrap();
        assert_eq!(
            (req.command, req.body),
            (Command::Join, Body::Bytes(line.as_bytes().to_vec()))
        );
        // Not a join line: nothing is sent (no daemon listens now).
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run_with(&words("join"), &mut out, &mut err, &mut |_: &str| {
            Ok("hello".into())
        });
        assert_eq!(code, 2);
        assert!(String::from_utf8_lossy(&err).contains("not a join line"));
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = run_with(&words("join"), &mut out, &mut err, &mut |_: &str| {
            Err(io::Error::other("no terminal"))
        });
        assert_eq!(code, 1);
        let e = String::from_utf8_lossy(&err);
        assert!(
            e.contains("no terminal") && e.contains("k5net join <file>"),
            "{e}"
        );
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
