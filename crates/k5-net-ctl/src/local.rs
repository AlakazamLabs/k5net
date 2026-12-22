//! The local control protocol: the daemon's Unix socket, between `k5net-ctl` (or `k5net
//! <command>`) and the daemon on the same machine. Root only: the socket is mode 0600
//! in a root-owned directory of mode 0700, and the daemon checks each connection's user
//! id as the kernel recorded it (`SO_PEERCRED`, `getpeereid`).
//!
//! **Frames.** Every message is a frame: a 4-byte big-endian length, then that many bytes
//! of body. A request body is at most [`MAX_REQUEST`] bytes in version 1 and
//! [`MAX_REQUEST_V2`] in version 2, and a response body at most [`MAX_RESPONSE`]; a longer
//! length is refused before anything is read.
//!
//! **A request** (one per connection):
//!
//! ```text
//! version  u8    1
//! command  u8    1 up, 2 down, 3 status, 4 ping, 5 doctor, 6 trace, 7 dev-pacing,
//!                8 connect, 19 watch (the app's socket only)
//! flags    u8    bit 0 --json, bit 1 --all; the other bits must be 0
//! param    u16   big-endian: ping's count (1..=20), trace's seconds (1..=3600); else 0
//! arg_len  u16   big-endian, at most 255
//! arg      arg_len bytes of UTF-8: the peer for ping, trace and connect, the setting for
//!          dev-pacing (empty for the others)
//! ```
//!
//! `dev-pacing` is for measurement only, and only a daemon built with the development
//! feature takes it: `off` (the pacer takes its evidence and holds nothing back) or `on`
//! or `on:<ms>` (pacing on evidence, with a bucket of that many milliseconds, 1 to 50).
//!
//! ```text
//! ```
//!
//! **Responses** follow, each a frame:
//!
//! ```text
//! version  u8    1
//! kind     u8    0 done, 1 failed, 2 refused (not root), 3 bad request, 4 a line (more follow)
//! text     the rest: UTF-8, what the client prints, human or JSON as the request asked
//! ```
//!
//! `trace` sends lines (kind 4) and then one final response; every other command sends
//! one final response. A request of another version is answered with kind 3 in version
//! 1, so an old client is told to upgrade rather than misread.
//!
//! **Version 2** ([`Request2`], rulings A11 and A12 of the k5-node interface's review)
//! carries the control plane's commands, whose bodies are binary and larger:
//!
//! ```text
//! version   u8    2
//! command   u8    any of version 1's, or 9 node-status, 10 time-settle, 11 import,
//!                 12 export, 13 submit, 14 cosign-invite, 15 publish, 16 join,
//!                 17 issue-invite, 18 join-decision
//! flags     u8    bit 0 --json, bit 1 --all, bit 2 a confirmation follows; others 0
//! param     u16   big-endian: version 1's; publish's ctype (0..=255); join-decision's
//!                 answer (0 no, 1 yes); submit's second yes (1, with a confirmation
//!                 only: "this is a hub's binding inside the guard, and I mean it",
//!                 control §3.4); else 0
//! arg_len   u16   big-endian, at most 255
//! arg       UTF-8: version 1's; export's object (`entry:`, `notice:`, `veto:` or `held:`
//!           and the id in hex); join-decision's invite id (16 hex digits);
//!           issue-invite's code file (an absolute path, which the daemon reads);
//!           cosign-invite's new file for the co-signed invite (an absolute path, which
//!           the daemon WRITES)
//! confirm   with flag bit 2 only: time-settle's `issued` (8 bytes, big-endian), or
//!           submit's `entry_id` (32 bytes): what the first answer showed
//! body_kind u8    0 none, 1 bytes, 2 a path
//! body_len  u32   big-endian: bytes at most [`MAX_BODY`] (256 KiB); a path 1 to
//!                 [`MAX_PATH`] bytes of UTF-8, absolute, with no control character
//! body      body_len bytes
//! ```
//!
//! Which command takes what: import, submit, cosign-invite, publish, join and issue-invite
//! need a body (anything larger than 256 KiB goes as a path, which the daemon reads as
//! root, at most [`MAX_FILE`] bytes: one 16 MiB entry in the file container).
//!
//! - **join:** the join line (control §9.2), or a file holding it, which must be readable
//!   by its owner only. The command line never takes the line as an argument (the
//!   process list shows arguments): it reads it from a prompt that does not echo it,
//!   and sends it as bytes.
//! - **cosign-invite:** the invite to co-sign (bytes 0..234, control §9.1), with the
//!   path of the new file the co-signed invite is written to in `arg` (one that exists
//!   is refused).
//! - **submit:** with a confirmation, `param` 1 is the operator's second, separate yes
//!   for a hub's binding inside `longest_absence` of another hub's (control §3.4); the
//!   node refuses it for any other body.
//! - **issue-invite:** the invite (control §9.1, 3,607 bytes), with the path of a file
//!   holding its join code (K5P §4.9) in `arg`: the code is a secret and never travels
//!   in a request, and the file must be readable by its owner only. The daemon derives
//!   the invite's join key and check key from the code and the invite's network, and
//!   refuses a code that is not the invite's.
//! - **join-decision:** a yes (`param` 1) names, as a path, the new file the daemon
//!   writes the add entry to; a no takes no body.
//! - **export** needs a path, which the daemon WRITES (a new file; one that exists is
//!   refused).
//!
//! The others take none. A confirmation goes with time-settle and submit only. The
//! version 1 commands keep their version 1 rules, and a version 1 request of them is
//! answered as before. Responses are the same in both versions (their version byte is
//! 1). **join** is answered with lines (kind 4), the join's stage each time it changes,
//! until it ends (module `k5net_daemon::control`).

use std::io::{self, Read, Write};

/// The protocol's version.
pub const VERSION: u8 = 1;
/// Its second version (module documentation).
pub const VERSION2: u8 = 2;
/// The longest inline body of a version 2 request.
pub const MAX_BODY: usize = 256 << 10;
/// The longest path a version 2 request names.
pub const MAX_PATH: usize = 4096;
/// The longest version 2 request body.
pub const MAX_REQUEST_V2: usize = 7 + MAX_ARG + 32 + 5 + MAX_BODY;
/// The largest file the daemon reads for a body given as a path: the largest signed
/// entry (16 MiB, control §8.1) as a file holds it (control §5.1, K5P §8.1's
/// container): its `ENTRY_BIG` (36 bytes and a 14-byte segment header), then 512
/// `ENTRY_PART`s of 37 + 32,768 bytes, each in two segments.
pub const MAX_FILE: usize = 14 + 36 + 512 * (2 * 14 + 37 + 32_768);
/// The longest request body.
pub const MAX_REQUEST: usize = 7 + 255;
/// The longest response body.
pub const MAX_RESPONSE: usize = 1 << 20;
/// The longest argument.
pub const MAX_ARG: usize = 255;

/// A command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Command {
    /// Bring the tunnel up: the interface, its addresses and routes, the lanes.
    Up = 1,
    /// Take it down: threads stopped, routes removed, the interface closed.
    Down = 2,
    /// Per peer: paths, round trips, keys, bytes, lanes, the pacer.
    Status = 3,
    /// Each path's round-trip time to a peer, over the tunnel.
    Ping = 4,
    /// The interface, routes, offloads, warnings, the unit, route clashes.
    Doctor = 5,
    /// A live view of a peer's packets: type, path, key phase, class, size.
    Trace = 6,
    /// For measurement only: the pacer's setting (module documentation).
    DevPacing = 7,
    /// Start a handshake with a peer now, not held by the back-off (K5P §9.1).
    Connect = 8,
    /// Version 2: the control plane's status.
    NodeStatus = 9,
    /// Version 2: `k5net time settle` (two steps: the second confirms what was shown).
    TimeSettle = 10,
    /// Version 2: read a file of control messages.
    Import = 11,
    /// Version 2: write an entry, a notice, a veto or a held re-root to a file.
    Export = 12,
    /// Version 2: the signer's console submits a body (two steps).
    Submit = 13,
    /// Version 2: the signer's console co-signs an invite.
    CosignInvite = 14,
    /// Version 2: send a control message to the signer or the hubs.
    Publish = 15,
    /// Version 2: join a network by a join line.
    Join = 16,
    /// Version 2: an admin member's machine issues an invite to its hubs.
    IssueInvite = 17,
    /// Version 2: the operator's yes or no to a joiner's check code.
    JoinDecision = 18,
    /// Version 1, the app's socket only (`k5net_daemon::appsock`): a status document now
    /// and at each change, as lines, until the client closes. The root socket answers it
    /// "bad request".
    Watch = 19,
    /// Version 2: `k5net rotate`, new static keys for this machine (control §3.4).
    Rotate = 20,
    /// Version 2: `k5net rotate --cancel`, the pending rotation withdrawn (draft 134).
    RotateCancel = 21,
}

impl Command {
    /// The command of a byte.
    pub fn from_byte(b: u8) -> Option<Command> {
        Some(match b {
            1 => Command::Up,
            2 => Command::Down,
            3 => Command::Status,
            4 => Command::Ping,
            5 => Command::Doctor,
            6 => Command::Trace,
            7 => Command::DevPacing,
            8 => Command::Connect,
            9 => Command::NodeStatus,
            10 => Command::TimeSettle,
            11 => Command::Import,
            12 => Command::Export,
            13 => Command::Submit,
            14 => Command::CosignInvite,
            15 => Command::Publish,
            16 => Command::Join,
            17 => Command::IssueInvite,
            18 => Command::JoinDecision,
            19 => Command::Watch,
            20 => Command::Rotate,
            21 => Command::RotateCancel,
            _ => return None,
        })
    }

    /// True for a command of version 2 only.
    pub fn v2_only(self) -> bool {
        (9..=18).contains(&(self as u8)) || matches!(self, Command::Rotate | Command::RotateCancel)
    }

    /// Whether a version 2 request of it may name a path where the daemon WRITES (export;
    /// join-decision's yes, for the add entry; cosign-invite's `arg`, for the co-signed
    /// invite).
    pub fn writes_path(self) -> bool {
        matches!(
            self,
            Command::Export | Command::JoinDecision | Command::CosignInvite
        )
    }

    /// Whether a version 2 request of it needs a body ([`Body`]): bytes or a path, or
    /// (export) a path. Join-decision's yes takes a path too, and its no none.
    pub fn needs_body(self) -> bool {
        matches!(
            self,
            Command::Import
                | Command::Export
                | Command::Submit
                | Command::CosignInvite
                | Command::Publish
                | Command::Join
                | Command::IssueInvite
        )
    }

    /// The length of the confirmation it may carry, if any.
    pub fn confirm_len(self) -> Option<usize> {
        match self {
            Command::TimeSettle => Some(8),
            Command::Submit => Some(32),
            _ => None,
        }
    }

    /// Its name on the command line.
    pub fn name(self) -> &'static str {
        match self {
            Command::Up => "up",
            Command::Down => "down",
            Command::Status => "status",
            Command::Ping => "ping",
            Command::Doctor => "doctor",
            Command::Trace => "trace",
            Command::DevPacing => "dev-pacing",
            Command::Connect => "connect",
            Command::NodeStatus => "node-status",
            Command::TimeSettle => "time-settle",
            Command::Import => "import",
            Command::Export => "export",
            Command::Submit => "submit",
            Command::CosignInvite => "cosign-invite",
            Command::Publish => "publish",
            Command::Join => "join",
            Command::IssueInvite => "issue-invite",
            Command::JoinDecision => "join-decision",
            Command::Watch => "watch",
            Command::Rotate => "rotate",
            Command::RotateCancel => "rotate-cancel",
        }
    }

    /// Whether it names a peer.
    pub fn takes_peer(self) -> bool {
        matches!(self, Command::Ping | Command::Trace | Command::Connect)
    }

    /// Whether it takes an argument: a peer, or a setting.
    pub fn takes_arg(self) -> bool {
        self.takes_peer() || self == Command::DevPacing
    }
}

/// A request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    /// The command.
    pub command: Command,
    /// `--json`.
    pub json: bool,
    /// `--all`.
    pub all: bool,
    /// Ping's count or trace's seconds; 0 for the others.
    pub param: u16,
    /// The peer, for ping, trace and connect; the setting, for dev-pacing.
    pub arg: String,
}

/// Why a request was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RequestError {
    /// Another version: the client and the daemon differ.
    Version(u8),
    /// Shorter than its header or its argument.
    Short,
    /// Bytes after the argument.
    Trailing,
    /// No such command.
    Command(u8),
    /// A flag bit that isn't defined.
    Flags(u8),
    /// A parameter out of its command's range.
    Param(u16),
    /// An argument too long, not UTF-8, missing, or given to a command that takes none.
    Arg,
    /// Version 2: a body of an unknown kind, too long, missing where it is needed, given
    /// where it is not, or a path that is not absolute UTF-8 with no control character.
    Body,
    /// Version 2: a confirmation of the wrong length for its command.
    Confirm,
}

impl std::fmt::Display for RequestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RequestError::Version(v) => write!(
                f,
                "the client speaks control protocol {v} and this daemon {VERSION}: use the \
                 k5net-ctl of the same release as the daemon"
            ),
            RequestError::Short => f.write_str("the request is cut short"),
            RequestError::Trailing => f.write_str("bytes after the request"),
            RequestError::Command(c) => write!(f, "no command {c}"),
            RequestError::Flags(b) => write!(f, "undefined flag bits {b:#04x}"),
            RequestError::Param(p) => write!(f, "parameter {p} out of range"),
            RequestError::Arg => f.write_str("a bad peer argument"),
            RequestError::Body => write!(
                f,
                "a bad body: at most {MAX_BODY} bytes, or an absolute path of at most \
                 {MAX_PATH} bytes, where the command takes one"
            ),
            RequestError::Confirm => f.write_str("a confirmation of the wrong length"),
        }
    }
}

/// The range of a command's parameter.
pub fn param_range(c: Command) -> (u16, u16) {
    match c {
        Command::Ping => (1, 20),
        Command::Trace => (1, 3600),
        Command::Publish => (0, 255),
        Command::JoinDecision | Command::Submit => (0, 1),
        _ => (0, 0),
    }
}

impl Request {
    /// The request's body.
    pub fn encode(&self) -> Vec<u8> {
        let arg = self.arg.as_bytes();
        let mut b = Vec::with_capacity(7 + arg.len());
        b.push(VERSION);
        b.push(self.command as u8);
        b.push(u8::from(self.json) | (u8::from(self.all) << 1));
        b.extend_from_slice(&self.param.to_be_bytes());
        b.extend_from_slice(&(arg.len() as u16).to_be_bytes());
        b.extend_from_slice(arg);
        b
    }

    /// A request's body, checked in full.
    pub fn decode(b: &[u8]) -> Result<Request, RequestError> {
        let (&version, rest) = b.split_first().ok_or(RequestError::Short)?;
        if version != VERSION {
            return Err(RequestError::Version(version));
        }
        if rest.len() < 6 {
            return Err(RequestError::Short);
        }
        let command = Command::from_byte(rest[0])
            .filter(|c| !c.v2_only())
            .ok_or(RequestError::Command(rest[0]))?;
        let flags = rest[1];
        if flags & !0b11 != 0 {
            return Err(RequestError::Flags(flags & !0b11));
        }
        let param = u16::from_be_bytes([rest[2], rest[3]]);
        let (lo, hi) = param_range(command);
        if param < lo || param > hi {
            return Err(RequestError::Param(param));
        }
        let len = usize::from(u16::from_be_bytes([rest[4], rest[5]]));
        if len > MAX_ARG {
            return Err(RequestError::Arg);
        }
        let arg = rest.get(6..6 + len).ok_or(RequestError::Short)?;
        if rest.len() > 6 + len {
            return Err(RequestError::Trailing);
        }
        let arg = std::str::from_utf8(arg).map_err(|_| RequestError::Arg)?;
        if command.takes_arg() != !arg.is_empty() || arg.chars().any(char::is_control) {
            return Err(RequestError::Arg);
        }
        Ok(Request {
            command,
            json: flags & 1 != 0,
            all: flags & 2 != 0,
            param,
            arg: arg.to_string(),
        })
    }
}

/// A version 2 request's confirmation: what the first step's answer showed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Confirm {
    /// time-settle: the heartbeat's `issued`.
    Issued(u64),
    /// submit: the body's `entry_id`.
    Entry([u8; 32]),
}

/// A version 2 request's body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Body {
    /// None.
    None,
    /// The bytes, at most [`MAX_BODY`].
    Bytes(Vec<u8>),
    /// A path: the daemon reads it (at most [`MAX_FILE`] bytes), or for export writes it.
    Path(String),
}

/// A version 2 request (module documentation).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request2 {
    /// The command.
    pub command: Command,
    /// `--json`.
    pub json: bool,
    /// `--all`.
    pub all: bool,
    /// The parameter (module documentation).
    pub param: u16,
    /// The argument.
    pub arg: String,
    /// The confirmation, for time-settle and submit.
    pub confirm: Option<Confirm>,
    /// The body.
    pub body: Body,
}

/// Whether `arg` is a well-formed argument of a version 2 command (version 1's rules for
/// version 1's commands).
fn arg_ok_v2(c: Command, arg: &str) -> bool {
    if arg.chars().any(char::is_control) {
        return false;
    }
    let hex = |h: &str| h.bytes().all(|b| b.is_ascii_hexdigit());
    match c {
        Command::Export => arg.split_once(':').is_some_and(|(kind, id)| {
            matches!(kind, "entry" | "notice" | "veto" | "held")
                && (2..=64).contains(&id.len())
                && id.len().is_multiple_of(2)
                && hex(id)
        }),
        Command::JoinDecision => arg.len() == 16 && hex(arg),
        Command::IssueInvite | Command::CosignInvite => arg.len() > 1 && arg.starts_with('/'),
        c if c.v2_only() => arg.is_empty(),
        c => c.takes_arg() == !arg.is_empty(),
    }
}

/// Whether `p` is a path a request may name.
fn path_ok(p: &str) -> bool {
    !p.is_empty() && p.len() <= MAX_PATH && p.starts_with('/') && !p.chars().any(char::is_control)
}

impl Request2 {
    /// A version 1 request as version 2.
    pub fn from_v1(r: &Request) -> Request2 {
        Request2 {
            command: r.command,
            json: r.json,
            all: r.all,
            param: r.param,
            arg: r.arg.clone(),
            confirm: None,
            body: Body::None,
        }
    }

    /// The version 1 request it is, for a command of version 1.
    pub fn as_v1(&self) -> Option<Request> {
        (!self.command.v2_only()).then(|| Request {
            command: self.command,
            json: self.json,
            all: self.all,
            param: self.param,
            arg: self.arg.clone(),
        })
    }

    /// The request's body.
    pub fn encode(&self) -> Vec<u8> {
        let arg = self.arg.as_bytes();
        let mut b = Vec::with_capacity(7 + arg.len() + 37);
        b.push(VERSION2);
        b.push(self.command as u8);
        b.push(
            u8::from(self.json)
                | (u8::from(self.all) << 1)
                | (u8::from(self.confirm.is_some()) << 2),
        );
        b.extend_from_slice(&self.param.to_be_bytes());
        b.extend_from_slice(&(arg.len() as u16).to_be_bytes());
        b.extend_from_slice(arg);
        match self.confirm {
            Some(Confirm::Issued(n)) => b.extend_from_slice(&n.to_be_bytes()),
            Some(Confirm::Entry(id)) => b.extend_from_slice(&id),
            None => {}
        }
        let (kind, bytes): (u8, &[u8]) = match &self.body {
            Body::None => (0, &[]),
            Body::Bytes(x) => (1, x),
            Body::Path(p) => (2, p.as_bytes()),
        };
        b.push(kind);
        b.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        b.extend_from_slice(bytes);
        b
    }

    /// A version 2 request's body, checked in full.
    pub fn decode(b: &[u8]) -> Result<Request2, RequestError> {
        let (&version, rest) = b.split_first().ok_or(RequestError::Short)?;
        if version != VERSION2 {
            return Err(RequestError::Version(version));
        }
        if rest.len() < 6 {
            return Err(RequestError::Short);
        }
        let command = Command::from_byte(rest[0]).ok_or(RequestError::Command(rest[0]))?;
        let flags = rest[1];
        if flags & !0b111 != 0 {
            return Err(RequestError::Flags(flags & !0b111));
        }
        let param = u16::from_be_bytes([rest[2], rest[3]]);
        let (lo, hi) = param_range(command);
        if param < lo || param > hi {
            return Err(RequestError::Param(param));
        }
        let len = usize::from(u16::from_be_bytes([rest[4], rest[5]]));
        if len > MAX_ARG {
            return Err(RequestError::Arg);
        }
        let mut at = 6;
        let arg = rest.get(at..at + len).ok_or(RequestError::Short)?;
        at += len;
        let arg = std::str::from_utf8(arg).map_err(|_| RequestError::Arg)?;
        if !arg_ok_v2(command, arg) {
            return Err(RequestError::Arg);
        }
        let confirm = if flags & 0b100 != 0 {
            let n = command.confirm_len().ok_or(RequestError::Flags(0b100))?;
            let c = rest.get(at..at + n).ok_or(RequestError::Short)?;
            at += n;
            Some(match c.try_into() {
                Ok(x) => Confirm::Entry(x),
                Err(_) => Confirm::Issued(u64::from_be_bytes(
                    c.try_into().map_err(|_| RequestError::Confirm)?,
                )),
            })
        } else {
            None
        };
        // Submit's second yes goes only with the first's confirmation.
        if command == Command::Submit && param == 1 && confirm.is_none() {
            return Err(RequestError::Param(param));
        }
        let head = rest.get(at..at + 5).ok_or(RequestError::Short)?;
        at += 5;
        let kind = head[0];
        let blen = u32::from_be_bytes([head[1], head[2], head[3], head[4]]) as usize;
        let max = match kind {
            0 => 0,
            1 => MAX_BODY,
            2 => MAX_PATH,
            _ => return Err(RequestError::Body),
        };
        if blen > max {
            return Err(RequestError::Body);
        }
        let bytes = rest.get(at..at + blen).ok_or(RequestError::Short)?;
        if rest.len() > at + blen {
            return Err(RequestError::Trailing);
        }
        let body = match kind {
            0 => Body::None,
            1 => Body::Bytes(bytes.to_vec()),
            _ => {
                let p = std::str::from_utf8(bytes).map_err(|_| RequestError::Body)?;
                if !path_ok(p) {
                    return Err(RequestError::Body);
                }
                Body::Path(p.to_string())
            }
        };
        let body_fits = match (&body, command) {
            // A yes names the file for the add entry; a no takes nothing.
            (Body::None, Command::JoinDecision) => param == 0,
            (Body::Path(_), Command::JoinDecision) => param == 1,
            (Body::Bytes(_), Command::JoinDecision) => false,
            (Body::None, c) => !c.needs_body(),
            (Body::Path(_), _) => command.needs_body(),
            (Body::Bytes(_), Command::Export) => false,
            (Body::Bytes(_), c) => c.needs_body(),
        };
        if !body_fits {
            return Err(RequestError::Body);
        }
        Ok(Request2 {
            command,
            json: flags & 1 != 0,
            all: flags & 2 != 0,
            param,
            arg: arg.to_string(),
            confirm,
            body,
        })
    }
}

/// What a response is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Kind {
    /// The command did what it was asked; the text is its output.
    Done = 0,
    /// It failed; the text says why and what to do next.
    Failed = 1,
    /// The connecting user is not root.
    Refused = 2,
    /// The request was malformed or of another version.
    BadRequest = 3,
    /// One line of a stream (trace); more follow.
    Line = 4,
}

impl Kind {
    /// The kind of a byte.
    pub fn from_byte(b: u8) -> Option<Kind> {
        Some(match b {
            0 => Kind::Done,
            1 => Kind::Failed,
            2 => Kind::Refused,
            3 => Kind::BadRequest,
            4 => Kind::Line,
            _ => return None,
        })
    }

    /// True for a response after which nothing more comes.
    pub fn is_final(self) -> bool {
        self != Kind::Line
    }
}

/// A response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    /// What it is.
    pub kind: Kind,
    /// Its text.
    pub text: String,
}

impl Response {
    /// A response of `kind` with `text`.
    pub fn new(kind: Kind, text: impl Into<String>) -> Response {
        Response {
            kind,
            text: text.into(),
        }
    }

    /// The response's body: its text cut at [`MAX_RESPONSE`] (on a character boundary).
    pub fn encode(&self) -> Vec<u8> {
        let mut end = self.text.len().min(MAX_RESPONSE - 2);
        while !self.text.is_char_boundary(end) {
            end -= 1;
        }
        let mut b = Vec::with_capacity(2 + end);
        b.push(VERSION);
        b.push(self.kind as u8);
        b.extend_from_slice(&self.text.as_bytes()[..end]);
        b
    }

    /// A response's body.
    pub fn decode(b: &[u8]) -> Option<Response> {
        if b.len() < 2 || b[0] != VERSION {
            return None;
        }
        let kind = Kind::from_byte(b[1])?;
        let text = std::str::from_utf8(&b[2..]).ok()?;
        Some(Response {
            kind,
            text: text.to_string(),
        })
    }
}

/// Writes one frame.
pub fn write_frame(w: &mut impl Write, body: &[u8]) -> io::Result<()> {
    let len =
        u32::try_from(body.len()).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let mut b = Vec::with_capacity(4 + body.len());
    b.extend_from_slice(&len.to_be_bytes());
    b.extend_from_slice(body);
    w.write_all(&b)?;
    w.flush()
}

/// How long [`last_answer`] waits for the other end to finish sending and close.
pub const LAST_ANSWER_DRAIN: std::time::Duration = std::time::Duration::from_secs(2);

/// Writes a last frame on `s` and ends the connection so that the other end reads it,
/// whatever it was doing (the root-only socket's refusal). A server that
/// answered and closed at once, before the client had written its request, made the
/// client's write fail with `EPIPE` (or the server's close with unread bytes reset the
/// connection), and the client reported a broken pipe in place of the answer. So: the
/// frame, then the writing half shut (the client's read ends after it), then what the
/// client sends is read and dropped until it closes, at most `drain_max` bytes and
/// [`LAST_ANSWER_DRAIN`]; only then is the socket closed (by the caller's drop). The
/// result is the frame's write; the rest is best effort.
pub fn last_answer(
    s: &mut std::os::unix::net::UnixStream,
    body: &[u8],
    drain_max: usize,
) -> io::Result<()> {
    let wrote = write_frame(s, body);
    let _ = s.shutdown(std::net::Shutdown::Write);
    let deadline = std::time::Instant::now() + LAST_ANSWER_DRAIN;
    let mut buf = [0u8; 4096];
    let mut left = drain_max;
    while left > 0 {
        let now = std::time::Instant::now();
        if now >= deadline || s.set_read_timeout(Some(deadline - now)).is_err() {
            break;
        }
        match s.read(&mut buf[..left.min(4096)]) {
            Ok(0) => break,
            Ok(n) => left -= n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    wrote
}

/// Reads one frame of at most `max` bytes of body. `Ok(None)` if the stream ended
/// before a frame began; a frame cut short, or longer than `max`, is an error (the
/// length is checked before the body is read, so a hostile length allocates nothing).
pub fn read_frame(r: &mut impl Read, max: usize) -> io::Result<Option<Vec<u8>>> {
    let mut len = [0u8; 4];
    let mut got = 0;
    while got < 4 {
        match r.read(&mut len[got..]) {
            Ok(0) if got == 0 => return Ok(None),
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    let n = u32::from_be_bytes(len) as usize;
    if n > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("a frame of {n} bytes; at most {max}"),
        ));
    }
    let mut body = vec![0u8; n];
    r.read_exact(&mut body)?;
    Ok(Some(body))
}

/// Splits `bytes` into the frames it holds whole, each at most `max` bytes, and the
/// bytes left over (a frame not yet complete). An over-long length is an error. For the
/// fuzz target, and for a reader that has its bytes already.
pub fn split_frames(mut bytes: &[u8], max: usize) -> Result<(Vec<&[u8]>, &[u8]), usize> {
    let mut frames = Vec::new();
    while bytes.len() >= 4 {
        let n = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
        if n > max {
            return Err(n);
        }
        if bytes.len() < 4 + n {
            break;
        }
        frames.push(&bytes[4..4 + n]);
        bytes = &bytes[4 + n..];
    }
    Ok((frames, bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn req(command: Command, param: u16, arg: &str) -> Request {
        Request {
            command,
            json: true,
            all: false,
            param,
            arg: arg.into(),
        }
    }

    #[test]
    fn requests_round_trip() {
        for r in [
            req(Command::Up, 0, ""),
            req(Command::Down, 0, ""),
            Request {
                all: true,
                json: false,
                ..req(Command::Status, 0, "")
            },
            req(Command::Ping, 3, "0a0b0c0d"),
            req(Command::Doctor, 0, ""),
            req(Command::Trace, 3600, "198.18.0.2"),
            req(Command::DevPacing, 0, "on:4"),
            req(Command::Connect, 0, "ab12"),
            req(Command::Watch, 0, ""),
        ] {
            let b = r.encode();
            assert_eq!(Request::decode(&b), Ok(r.clone()));
            // Every cut is refused.
            for cut in 0..b.len() {
                assert!(Request::decode(&b[..cut]).is_err(), "{r:?} cut at {cut}");
            }
            let mut long = b.clone();
            long.push(0);
            assert_eq!(Request::decode(&long), Err(RequestError::Trailing));
        }
    }

    #[test]
    fn malformed_requests_are_refused() {
        let good = req(Command::Ping, 3, "ab12").encode();
        let mut b = good.clone();
        b[0] = 2;
        assert_eq!(Request::decode(&b), Err(RequestError::Version(2)));
        assert!(
            RequestError::Version(2)
                .to_string()
                .contains("same release")
        );
        let mut b = good.clone();
        b[1] = 9;
        assert_eq!(Request::decode(&b), Err(RequestError::Command(9)));
        // dev-pacing takes a setting: any text decodes (the daemon judges it). This is the
        // frame body fuzz target control_proto found when command 7 was added (a trace
        // request with its command byte changed): an argument with a command that names
        // no peer, which the target's oracle then refused.
        let found = [
            0x01, 0x07, 0x01, 0x00, 0x00, 0x00, 0x04, b'a', b'b', b'c', b'd',
        ];
        assert_eq!(
            Request::decode(&found),
            Ok(Request {
                command: Command::DevPacing,
                json: true,
                all: false,
                param: 0,
                arg: "abcd".into()
            })
        );
        assert!(Command::DevPacing.takes_arg() && !Command::DevPacing.takes_peer());
        assert_eq!(
            Request::decode(&req(Command::DevPacing, 0, "").encode()),
            Err(RequestError::Arg)
        );
        let mut b = good.clone();
        b[2] = 4;
        assert_eq!(Request::decode(&b), Err(RequestError::Flags(4)));
        let mut b = good.clone();
        b[3..5].copy_from_slice(&21u16.to_be_bytes());
        assert_eq!(Request::decode(&b), Err(RequestError::Param(21)));
        let mut b = good.clone();
        b[3..5].copy_from_slice(&0u16.to_be_bytes());
        assert_eq!(Request::decode(&b), Err(RequestError::Param(0)));
        // A parameter on a command that takes none.
        let mut b = req(Command::Up, 0, "").encode();
        b[4] = 1;
        assert_eq!(Request::decode(&b), Err(RequestError::Param(1)));
        // An argument on up, none on ping, a control character, bad UTF-8, too long.
        let up = req(Command::Up, 0, "x").encode();
        assert_eq!(Request::decode(&up), Err(RequestError::Arg));
        assert_eq!(
            Request::decode(&req(Command::Ping, 1, "").encode()),
            Err(RequestError::Arg)
        );
        assert_eq!(
            Request::decode(&req(Command::Ping, 1, "a\nb").encode()),
            Err(RequestError::Arg)
        );
        let mut b = req(Command::Ping, 1, "ab").encode();
        b[7] = 0xff;
        assert_eq!(Request::decode(&b), Err(RequestError::Arg));
        let mut b = req(Command::Ping, 1, "a").encode();
        b[5..7].copy_from_slice(&256u16.to_be_bytes());
        b.extend_from_slice(&[b'a'; 255]);
        assert_eq!(Request::decode(&b), Err(RequestError::Arg));
    }

    fn req2(
        command: Command,
        param: u16,
        arg: &str,
        confirm: Option<Confirm>,
        body: Body,
    ) -> Request2 {
        Request2 {
            command,
            json: false,
            all: false,
            param,
            arg: arg.into(),
            confirm,
            body,
        }
    }

    #[test]
    fn version_2_requests_round_trip() {
        let bytes = |n: usize| Body::Bytes(vec![0xa5; n]);
        let path = || Body::Path("/var/tmp/k5net-file".into());
        let mut all = vec![
            req2(Command::NodeStatus, 0, "", None, Body::None),
            req2(Command::TimeSettle, 0, "", None, Body::None),
            req2(
                Command::TimeSettle,
                0,
                "",
                Some(Confirm::Issued(u64::MAX - 7)),
                Body::None,
            ),
            req2(Command::Import, 0, "", None, path()),
            req2(Command::Import, 0, "", None, bytes(3)),
            req2(Command::Export, 0, "entry:00ff", None, path()),
            req2(
                Command::Export,
                0,
                &format!("held:{}", "ab".repeat(32)),
                None,
                path(),
            ),
            req2(Command::Submit, 0, "", None, bytes(MAX_BODY)),
            req2(
                Command::Submit,
                0,
                "",
                Some(Confirm::Entry([7; 32])),
                path(),
            ),
            req2(
                Command::Submit,
                1,
                "",
                Some(Confirm::Entry([8; 32])),
                bytes(9),
            ),
            req2(
                Command::CosignInvite,
                0,
                "/var/tmp/signed",
                None,
                bytes(234),
            ),
            req2(Command::CosignInvite, 0, "/s", None, path()),
            req2(Command::Publish, 255, "", None, bytes(1)),
            req2(Command::Join, 0, "", None, bytes(40)),
            req2(Command::Join, 0, "", None, path()),
            req2(Command::IssueInvite, 0, "/var/tmp/code", None, bytes(3607)),
            req2(Command::IssueInvite, 0, "/c", None, path()),
            req2(Command::JoinDecision, 1, "0011223344556677", None, path()),
            req2(
                Command::JoinDecision,
                0,
                "0011223344556677",
                None,
                Body::None,
            ),
        ];
        // Version 1's commands, by their own rules.
        for r in [
            Request {
                command: Command::Status,
                json: true,
                all: true,
                param: 0,
                arg: String::new(),
            },
            Request {
                command: Command::Ping,
                json: false,
                all: false,
                param: 20,
                arg: "ab12".into(),
            },
            Request {
                command: Command::DevPacing,
                json: false,
                all: false,
                param: 0,
                arg: "on:4".into(),
            },
        ] {
            let r2 = Request2::from_v1(&r);
            assert_eq!(r2.as_v1(), Some(r));
            all.push(r2);
        }
        for r in all {
            let b = r.encode();
            assert!(b.len() <= MAX_REQUEST_V2);
            assert_eq!(Request2::decode(&b), Ok(r.clone()), "{:?}", r.command);
            for cut in 0..b.len() {
                assert!(
                    Request2::decode(&b[..cut]).is_err(),
                    "{:?} cut at {cut}",
                    r.command
                );
            }
            let mut long = b.clone();
            long.push(0);
            assert_eq!(Request2::decode(&long), Err(RequestError::Trailing));
            // A version 1 decoder refuses it, and a version 2 one refuses version 1.
            assert!(Request::decode(&b).is_err());
            if let Some(v1) = r.as_v1() {
                assert_eq!(
                    Request2::decode(&v1.encode()),
                    Err(RequestError::Version(1))
                );
            }
        }
    }

    #[test]
    fn version_2_bodies_are_bounded_and_go_where_they_belong() {
        // 256 KiB inline is taken; one byte more is refused, before it is read whole.
        let at = req2(
            Command::Publish,
            3,
            "",
            None,
            Body::Bytes(vec![1; MAX_BODY]),
        );
        assert!(Request2::decode(&at.encode()).is_ok());
        let over = req2(
            Command::Publish,
            3,
            "",
            None,
            Body::Bytes(vec![1; MAX_BODY + 1]),
        );
        assert_eq!(Request2::decode(&over.encode()), Err(RequestError::Body));
        // Paths: absolute, at most MAX_PATH, no control character.
        for (p, ok) in [
            ("/a".to_string(), true),
            (format!("/{}", "x".repeat(MAX_PATH - 1)), true),
            (format!("/{}", "x".repeat(MAX_PATH)), false),
            ("relative/path".into(), false),
            ("/a\nb".into(), false),
            (String::new(), false),
        ] {
            let r = req2(Command::Import, 0, "", None, Body::Path(p.clone()));
            assert_eq!(Request2::decode(&r.encode()).is_ok(), ok, "{p:?}");
        }
        let mut bad_utf8 = req2(Command::Import, 0, "", None, Body::Path("/ab".into())).encode();
        let n = bad_utf8.len();
        bad_utf8[n - 1] = 0xff;
        assert_eq!(Request2::decode(&bad_utf8), Err(RequestError::Body));
        // A body where none goes, none where one is needed, bytes for export.
        for r in [
            req2(Command::Status, 0, "", None, Body::Bytes(vec![1])),
            req2(Command::NodeStatus, 0, "", None, Body::Path("/a".into())),
            req2(Command::Import, 0, "", None, Body::None),
            req2(Command::Export, 0, "entry:00", None, Body::Bytes(vec![1])),
            req2(Command::Export, 0, "entry:00", None, Body::None),
        ] {
            assert_eq!(
                Request2::decode(&r.encode()),
                Err(RequestError::Body),
                "{r:?}"
            );
        }
        // An unknown body kind.
        let mut b = req2(Command::NodeStatus, 0, "", None, Body::None).encode();
        let k = b.len() - 5;
        b[k] = 3;
        assert_eq!(Request2::decode(&b), Err(RequestError::Body));
        // A confirmation with a command that takes none, and arguments.
        let mut b = req2(Command::NodeStatus, 0, "", None, Body::None).encode();
        b[2] |= 0b100;
        assert_eq!(Request2::decode(&b), Err(RequestError::Flags(0b100)));
        let mut b = req2(Command::NodeStatus, 0, "", None, Body::None).encode();
        b[2] |= 0b1000;
        assert_eq!(Request2::decode(&b), Err(RequestError::Flags(0b1000)));
        for (c, arg) in [
            (Command::Export, "entry:0"),
            (Command::Export, "chain:00"),
            (Command::Export, "entry:zz"),
            (Command::JoinDecision, "00112233"),
            (Command::NodeStatus, "x"),
            (Command::Ping, ""),
            (Command::IssueInvite, ""),
            (Command::IssueInvite, "/"),
            (Command::IssueInvite, "code"),
        ] {
            let body = match c {
                Command::Export => Body::Path("/a".into()),
                Command::IssueInvite => Body::Bytes(vec![1; 3607]),
                _ => Body::None,
            };
            let param = if c == Command::Ping { 1 } else { 0 };
            let r = req2(c, param, arg, None, body);
            assert_eq!(
                Request2::decode(&r.encode()),
                Err(RequestError::Arg),
                "{c:?} {arg}"
            );
        }
        assert_eq!(
            Request2::decode(
                &req2(
                    Command::JoinDecision,
                    2,
                    "0011223344556677",
                    None,
                    Body::None
                )
                .encode()
            ),
            Err(RequestError::Param(2))
        );
        // A yes names the add entry's file, and only a yes does; bytes never.
        for (param, body) in [
            (1, Body::None),
            (0, Body::Path("/a".into())),
            (1, Body::Bytes(vec![1])),
            (0, Body::Bytes(vec![1])),
        ] {
            let r = req2(Command::JoinDecision, param, "0011223344556677", None, body);
            assert_eq!(
                Request2::decode(&r.encode()),
                Err(RequestError::Body),
                "{r:?}"
            );
        }
        // Submit's second yes only with a confirmation, and nothing above it.
        assert_eq!(
            Request2::decode(&req2(Command::Submit, 1, "", None, Body::Bytes(vec![1])).encode()),
            Err(RequestError::Param(1))
        );
        assert_eq!(
            Request2::decode(
                &req2(
                    Command::Submit,
                    2,
                    "",
                    Some(Confirm::Entry([1; 32])),
                    Body::Bytes(vec![1])
                )
                .encode()
            ),
            Err(RequestError::Param(2))
        );
        // Cosign-invite names the file it writes: absolute, and there.
        for arg in ["", "/", "signed"] {
            let r = req2(
                Command::CosignInvite,
                0,
                arg,
                None,
                Body::Bytes(vec![1; 234]),
            );
            assert_eq!(
                Request2::decode(&r.encode()),
                Err(RequestError::Arg),
                "{arg:?}"
            );
        }
        // An invite needs its body as well as its code file.
        let r = req2(Command::IssueInvite, 0, "/c", None, Body::None);
        assert_eq!(Request2::decode(&r.encode()), Err(RequestError::Body));
        // Version 1 never takes a command of version 2.
        let v1 = Request {
            command: Command::NodeStatus,
            json: false,
            all: false,
            param: 0,
            arg: String::new(),
        };
        assert_eq!(Request::decode(&v1.encode()), Err(RequestError::Command(9)));
    }

    /// The file bound is the largest entry's file, counted segment by segment.
    #[test]
    fn the_file_bound_is_the_largest_entry_in_its_container() {
        let (entry, seg, head) = (16_777_216usize, 32_768usize, 14usize);
        let parts = entry.div_ceil(seg);
        assert_eq!(parts, 512);
        let part_body = 1 + 32 + 4 + seg;
        let part_file = part_body + head * part_body.div_ceil(seg);
        let big = head + 32 + 4;
        assert_eq!(MAX_FILE, big + parts * part_file);
        assert_eq!(MAX_FILE, 16_810_546);
    }

    #[test]
    fn responses_round_trip_and_are_cut_at_the_limit() {
        for kind in [
            Kind::Done,
            Kind::Failed,
            Kind::Refused,
            Kind::BadRequest,
            Kind::Line,
        ] {
            let r = Response::new(kind, "peer ä ok");
            assert_eq!(Response::decode(&r.encode()), Some(r));
        }
        assert!(Kind::Done.is_final() && !Kind::Line.is_final());
        assert_eq!(Response::decode(&[1]), None);
        assert_eq!(Response::decode(&[2, 0]), None);
        assert_eq!(Response::decode(&[1, 9]), None);
        assert_eq!(Response::decode(&[1, 0, 0xff]), None);
        let big = Response::new(Kind::Done, "é".repeat(MAX_RESPONSE));
        let b = big.encode();
        assert!(b.len() <= MAX_RESPONSE);
        assert!(Response::decode(&b).is_some());
    }

    #[test]
    fn frames_are_bounded_before_they_are_read() {
        let mut buf = Vec::new();
        write_frame(&mut buf, b"hello").unwrap();
        write_frame(&mut buf, b"").unwrap();
        let mut r = &buf[..];
        assert_eq!(read_frame(&mut r, 16).unwrap(), Some(b"hello".to_vec()));
        assert_eq!(read_frame(&mut r, 16).unwrap(), Some(Vec::new()));
        assert_eq!(read_frame(&mut r, 16).unwrap(), None);
        // A length past the limit is refused unread.
        let huge = [0xff, 0xff, 0xff, 0xff];
        let e = read_frame(&mut &huge[..], MAX_RESPONSE).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        // Cut inside the length, and inside the body.
        assert!(read_frame(&mut &buf[..2], 16).is_err());
        assert!(read_frame(&mut &buf[..6], 16).is_err());
        let (frames, rest) = split_frames(&buf, 16).unwrap();
        assert_eq!(frames, vec![&b"hello"[..], &b""[..]]);
        assert!(rest.is_empty());
        let (frames, rest) = split_frames(&buf[..7], 16).unwrap();
        assert!(frames.is_empty() && rest.len() == 7);
        assert_eq!(split_frames(&huge, 16), Err(u32::MAX as usize));
    }
}
