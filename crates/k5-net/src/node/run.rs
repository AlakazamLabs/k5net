//! The control thread: the node, its inbox, and the executor of its effects.
//!
//! **The inbox** ([`Inbox`]) is where everything the node is told waits: the lanes push
//! sessions and frames into it under the data loop's lock (in the order k5-p gave them,
//! one queue for every lane, so the order is the machine's), the disk thread its answers,
//! the daemon `up` and `down` and the shutdown. A lane never waits on it. Frames are
//! bounded ([`MAX_QUEUED_FRAMES`], [`MAX_QUEUED_BYTES`]: past either a frame is dropped and
//! counted); a session's up or down is never dropped, since losing one would put the node
//! out of step with k5-p.
//!
//! **The loop** ([`spawn`]): the leftover files deleted and `Start` given first; then, at
//! each turn, the sessions the daemon erased itself are told (below), a `Tick` is given
//! when the node's deadline has come, and otherwise the thread waits for the next input,
//! until the deadline and never more than [`MAX_WAIT_MS`] (a wait doesn't count sleep,
//! [`crate::clock`]).
//!
//! **The effects** are started in the order given (A3): a k5-p effect on the
//! [`Plane`] at once; a disk effect queued to the disk thread ([`super::disk`]); an alarm
//! or a status into the [`NodeView`]. A `Send` the plane refuses is counted and dropped:
//! a refusal is an answer, not an error.
//!
//! **The mirror** (A9): the last `Admit` of each peer, the `Roster`, `Suspended`, the
//! invites and `Ready`, kept whatever the tunnel does and given whole to every new
//! endpoint ([`Handle::plane_up`]). While the tunnel is down effects go to the mirror only
//! and a `Send` is dropped and counted.
//!
//! **Sessions** (A2): the loop remembers every session the node was told is up. After a
//! `Forget`, after the `Admit` of a suspension at a machine that is no hub (k5-p then
//! erases the peer's sessions without an event), and at `down`, it tells the node a
//! `SessionDown` for each of them itself. An up for a session it already knows, or a
//! down for one it doesn't, is not passed on: so the node sees exactly one up and one down
//! for each session, however it ended.
//!
//! **Commands** ([`Port`]): a socket thread hands the node a command and waits for its
//! answer, which the node gives in the same `handle` call (A11); the loop passes each
//! `Answer` to its waiter. `SignNow` reads the key it names from the key directory
//! ([`Settings::sign_dir`]: `signer-key` or `device-key`, 0600; a sealed signer key from
//! [`Settings::sealed_dir`], systemd's credentials directory), lends it for one
//! [`ControlNode::sign`] call and erases it: never in argv, the environment, a log or the
//! trace. An alarm that stops the machine (A10) is kept in the view, where the daemon
//! reads it ([`NodeView::stopped`]).
//!
//! **The key file** ([`KeyFileHook`]): at `Ready` its pair keys are kept for the admitted
//! peers and the static ones only (A6); at `Forget` the peer's go, and stay out until an
//! `Admit` of the peer (told before the plane's). At `Ready`, and at `k5net rotate
//! --cancel`, next keys that nothing will end (no binding of the node's names them, nor
//! the roster) are erased (review H3). A promotion (`OwnBinding`) whose key-file write
//! fails is tried again every 10 s, and the node's delete of its binding file waits for
//! it: a stop before then leaves the file, and the next start is told again.
//!
//! **A failed write** is logged at most once a minute for each file, with the count of
//! the lines held back; the node decides what to do (it writes again after 10 s, with
//! back-off).
//!
//! **The recording seam** (A13): with [`Settings::record`], every input with its time
//! and then every effect it gave, in order, as one line each, to `control-trace` in the
//! state directory (0600; at 64 MiB it moves to `control-trace.1` and a new one starts).
//! Secrets are written as their length; bodies up to 4 KiB in hexadecimal, longer ones
//! as their length and a hash, except the first `Read` of the state after `Start`, which
//! is written whole.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::{self, Write as _};
use std::fs;
use std::io::{self, Write as _};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use k5p::endpoint::Refused;
use k5p::keys::Secret;
use k5p_crypto::{KEM_EK_LEN, Provider};

use std::sync::atomic::{AtomicU64, Ordering};

use k5p_crypto::Zeroizing;

use super::disk::{self, Disk, Done, Op};
use super::suspensions::{self, Suspension, Tracker};
use super::{
    Alarm, Answer, Command, ControlNode, Effect, ExportKind, FileId, FreshBytes, HubAddr, Input,
    Key, KeyError, KeyKind, Lease, Missing, Now, PeerId, PeerRecord, PolicyMember, Role, Rule,
    SessionKind, SigningKey, WriteId,
};
use crate::clock::Clock;
use crate::{hex, log};

/// How the trace names a long body: its hash, as hexadecimal.
pub type Hasher<'a> = &'a dyn Fn(&[u8]) -> String;

/// The most frames waiting in the inbox.
pub const MAX_QUEUED_FRAMES: usize = 4_096;
/// The most bytes of frame bodies waiting in the inbox.
pub const MAX_QUEUED_BYTES: usize = 16 << 20;
/// The longest the control thread waits at once (`crate::clock`).
pub const MAX_WAIT_MS: u64 = 1_000;
/// How long after a promotion the key file refused it is tried again (milliseconds).
pub const PROMOTE_AGAIN_MS: u64 = 10_000;
/// The longest a shutdown waits for the writes the node asked for in answer.
pub const SHUTDOWN_WAIT: Duration = Duration::from_secs(5);
/// The alarms kept for the status, newest last.
pub const MAX_ALARMS: usize = 64;

/// The words of k5-node's fork alarm (control §4.2), raised at a freeze and at a start
/// that finds one saved. The alarms with them go when the freeze ends
/// (`Effect::Frozen(false)`, control §4.2 L253).
pub const FORK_ALARM: &str = "a fork: two co-signed entries on one parent";
/// A trace file's size before it moves aside.
pub const TRACE_MAX: u64 = 64 << 20;
/// A failed write of one file is logged at most this often.
pub const WRITE_FAILED_LOG_EVERY: Duration = Duration::from_secs(60);
/// The longest the plane's going down is waited for.
pub const PLANE_DOWN_WAIT: Duration = Duration::from_secs(5);
/// The commands whose waiters gave up, remembered so a late answer is dropped.
const MAX_GONE: usize = 1024;

/// How every alarm of a join that stops begins (k5-node's joiner, control §9.2).
const JOIN_STOPPED: &str = "the join stopped";

/// What the effects act on: k5-p and the data loop of a running tunnel. The daemon's is
/// over its data loop; the tests give a fake.
pub trait Plane: Send {
    /// One control message to `peer`. A refusal is returned, and only counted.
    fn send(&mut self, peer: &PeerId, ctype: u8, body: &[u8], now_ms: u64) -> Result<(), Refused>;
    /// A peer as the roster has it.
    fn admit(
        &mut self,
        peer: &PeerId,
        record: &PeerRecord,
        suspended: bool,
        data: Lease,
        now_ms: u64,
    );
    /// A peer gone: its sessions, its keys and its paths erased now.
    fn forget(&mut self, peer: &PeerId, now_ms: u64);
    /// Just before the process ends with the restart status: every datagram the data
    /// loop has already made leaves it first, waited for at most `HOLD_MS` (the
    /// sent-first `ENTRY` and `HEAD` of control §2.4 are sent once and never again; a
    /// frame still waiting for a path is not waited for, control draft 145), and what it
    /// held is logged (counts only). Nothing by default.
    fn before_exit(&mut self, _now_ms: u64) {}
    /// The access rules and the members' roles (the relay's `may_talk`, relay §3 and §7).
    fn policy(&mut self, rules: &[Rule], members: &[PolicyMember], now_ms: u64);
    /// This machine's roster position for its handshakes.
    fn roster(&mut self, epoch: u64, head8: [u8; 8]);
    /// The suites this machine's own record lists (interface v2.16, `OwnSuites`): K5P
    /// lists these from now on (§4.1).
    fn own_suites(&mut self, suites: u8, now_ms: u64);
    /// The joiner: its hub's record lists these suites (interface v2.16, `JoinHub`, at
    /// `J_NONCE`): its join handshakes follow K5P §4.1 from now on.
    fn join_hub(&mut self, suites: u8, now_ms: u64);
    /// This machine is suspended somewhere (or no longer), at `now_ms`.
    fn suspended(&mut self, on: bool, now_ms: u64);
    /// A hub: an invite held.
    fn invite(&mut self, invite_id: &[u8; 8], join_psk: &Secret);
    /// A hub: an invite over.
    fn invite_over(&mut self, invite_id: &[u8; 8]);
    /// The restore is done: `admitted` are the peers admitted now.
    fn ready(&mut self, network_id: &[u8; 32], admitted: &[PeerId], now_ms: u64);
    /// The joiner: handshake as the invite's principal with that hub.
    fn join_through(
        &mut self,
        hub_static: &[u8; 32],
        hub_addr: &HubAddr,
        invite_id: &[u8; 8],
        join_psk: &Secret,
        now_ms: u64,
    );
    /// The joiner at control §9.2 step 8 (interface v2.14's `TryAsMember`): the hub of
    /// its join line, by the record `J_NONCE` gave, as an admitted peer for handshakes,
    /// with this machine's own static keys, tried on K5P §9.1's schedule until a session
    /// exists. Control frames only: no lease, so no data. Ended by `forget`, or replaced
    /// by the roster's `admit` when the join succeeds.
    fn try_as_member(&mut self, hub: &PeerId, record: &PeerRecord, now_ms: u64);
    /// The joiner: its join ended (control §9.2 step 7, `Ready`; or it stopped). The join
    /// session ends and the invite's principal is dropped: nothing of a joined machine,
    /// or of a stopped join, goes on it any more. The caller tells the node each of the
    /// principal's sessions is down.
    fn join_over(&mut self, _principal: &PeerId, _now_ms: u64) {}
    /// Start a handshake with `peer` now if none is under way (interface v2.15,
    /// `Effect::Handshake`): the endpoint's ordinary start, which K5P's back-off holds
    /// (§9.1), never the start by hand.
    fn handshake(&mut self, peer: &PeerId, now_ms: u64);
    /// A rotation of this machine's static keys is submitted (control §3.4, interface
    /// v2.19): the key file holds `next`, and from now an INIT addressed to the new
    /// static key is answered beside the current one.
    fn submit_rotation(&mut self, next: &crate::keyfile::NextKeys, now_ms: u64);
    /// The submitted rotation is over unapplied (the node refused it, or a withdrawn
    /// binding is over, `OwnBindingOver`): an INIT addressed to the new key is no longer
    /// answered.
    fn withdraw_rotation(&mut self, now_ms: u64);
    /// The binding is applied at the roster epoch `epoch` (`OwnBinding`): the new keys
    /// are this machine's. While running, the old static key is still answered for
    /// 86,400 seconds, and the epoch rule says which key each handshake starts with
    /// (K5P §2). At a start (`at_start`: before the node's `Ready`) no previous key is
    /// kept, and a session made with the old key is erased.
    fn apply_rotation(&mut self, epoch: u64, at_start: bool, now_ms: u64);
}

/// What became of the keys an applied binding names ([`KeyFileHook::promote`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Promoted {
    /// The next keys were those, and are the current ones now.
    Now,
    /// They were the current ones already (promoted before a stop).
    Already,
    /// Neither the next keys nor the current ones are those.
    NotHeld,
}

/// What the key file does at `Ready`, `Admit` and `Forget` (module documentation).
pub trait KeyFileHook: Send + Sync {
    /// The restore is done: keep the pair keys of `admitted` (and the static peers).
    fn ready(&self, admitted: &[PeerId]);
    /// This peer is admitted: its pair keys may be stored again after a `Forget`. Told
    /// before the plane hears of the peer.
    fn admit(&self, _peer: &PeerId) {}
    /// This peer is gone: its pair keys go, and stay out until it is admitted again.
    /// Told after the plane forgot the peer.
    fn forget(&self, peer: &PeerId);
    /// A rotation begins (control §3.4): new static keys made and written beside the
    /// current ones; their public halves, `S` and `ekS`. `AlreadyExists`: one is pending.
    fn begin_rotation(&self) -> io::Result<([u8; 32], Box<[u8; KEM_EK_LEN]>)> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
    /// The pending rotation's keys are erased. Whether there were any. An error leaves
    /// them on the disk until the key file's next write, and out of what it holds.
    fn withdraw_rotation(&self) -> io::Result<bool> {
        Ok(false)
    }
    /// The binding naming `s` is applied: the next keys become the current ones if they
    /// are those.
    fn promote(&self, _s: &[u8; 32]) -> io::Result<Promoted> {
        Ok(Promoted::NotHeld)
    }
    /// Whether next keys are kept (a rotation is pending).
    fn rotation_pending(&self) -> bool {
        false
    }
    /// The next keys kept, if any: what the endpoint is given to answer on.
    fn next_keys(&self) -> Option<crate::keyfile::NextKeys> {
        None
    }
    /// This machine's device key is replaced (control §3.4): the key file takes the new
    /// `peer_id`, and no pair keys, hints or pending static keys.
    fn replace_identity(&self, _peer_id: PeerId) -> io::Result<()> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
}

/// What the loop counted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counters {
    /// Inputs given to the node.
    pub inputs: u64,
    /// This machine's own bindings applied (`OwnBinding`, with its keys promoted).
    pub rotations_applied: u64,
    /// Effects carried out.
    pub effects: u64,
    /// `Send`s the plane took.
    pub sends: u64,
    /// `Send`s the plane refused.
    pub send_refused: u64,
    /// `Send`s dropped because the tunnel was down.
    pub sends_while_down: u64,
    /// Disk operations queued.
    pub disk_ops: u64,
    /// Writes that failed.
    pub write_failed: u64,
    /// `SessionDown`s the loop told the node itself.
    pub sessions_told_down: u64,
    /// Ups and downs not passed on (a repeat, or the down of a session already told).
    pub sessions_filtered: u64,
    /// Commands given to the node.
    pub commands: u64,
    /// Answers given to a waiter.
    pub answers: u64,
    /// Answers with no waiter (it had given up, or the node answered twice).
    pub answers_dropped: u64,
    /// `sign` calls made.
    pub signs: u64,
    /// `SignNow`s that found no key to lend (each an alarm).
    pub sign_failed: u64,
    /// Lines of failed writes not logged (at most one a minute for each file).
    pub write_failed_unlogged: u64,
    /// `TryAsMember`s carried out (control §9.2 step 8, interface v2.14).
    pub tries_as_member: u64,
    /// `Handshake`s carried out (interface v2.15: control §7, back through the door).
    pub handshakes_asked: u64,
}

/// What the status sees of the node.
#[derive(Clone, Debug, Default)]
pub struct NodeView {
    /// `Ready` has come.
    pub ready: bool,
    /// The network's id, from `Ready`.
    pub network_id: Option<[u8; 32]>,
    /// The last alarms, newest last.
    pub alarms: VecDeque<String>,
    /// The node's last status.
    pub status: String,
    /// The loop's counters.
    pub counters: Counters,
    /// Frames the inbox dropped.
    pub frames_dropped: u64,
    /// Writes the disk skipped because a later one replaced them.
    pub writes_skipped: u64,
    /// The alarm that stopped the machine, if one did (A10): the tunnel stays down and
    /// every command is answered with it.
    pub stopped: Option<String>,
    /// The packet policy's rules, as the node last gave them (no engine yet).
    pub rules: Vec<Rule>,
    /// The members the policy names.
    pub policy_members: usize,
    /// What the roster says of each peer the node admitted (`Effect::Admit`), for the
    /// app's status (`crate::appsock`). Never a key.
    pub admitted: BTreeMap<PeerId, Admitted>,
    /// The peers the node forgot (`Effect::Forget`) since this start, newest last, at
    /// most [`MAX_FORGOTTEN`]; one admitted again leaves the list.
    pub forgotten: VecDeque<PeerId>,
    /// This machine is suspended somewhere (`Effect::Suspended`).
    pub suspended: bool,
    /// This machine's log is frozen by a fork proof (`Effect::Frozen`, control §4.2): it
    /// accepts no ordinary entry until a re-root ends it.
    pub frozen: bool,
    /// The machines' names block last given to the names' writer and taken.
    pub names: Option<String>,
    /// Each member's roster name (control §3.3), from the policy's members as the node
    /// last gave them (`Effect::Policy`), for the app's status (`crate::appsock`). A name
    /// that is not one control §3.3 allows is left out. Hubs have none (control §3.4).
    pub member_names: BTreeMap<PeerId, String>,
    /// Why the last names block was not written, if it was not.
    pub names_error: Option<String>,
    /// The roster's epoch this machine holds (`Effect::Roster`).
    pub roster_epoch: Option<u64>,
    /// Every suspension in force here (control §7), with what the status says of each.
    pub suspensions: Vec<Suspension>,
    /// The control thread's clock when the last `HEAD` came from a hub or from the
    /// signer's machine: `k5net suspend` signs nothing on older knowledge than control §7
    /// allows. `None`: none since this start.
    pub last_head_ms: Option<u64>,
    /// With `signer-key sealed`: the signer key in use is not the active one, and what
    /// to do (re-root part 2: the retiring re-root's brand-new key, or a signer this
    /// machine no longer is). `doctor` fails while it is set.
    pub signer_key_stale: Option<String>,
    /// The control thread's clock at its last input (milliseconds, [`crate::clock`]).
    pub clock_ms: u64,
    /// This machine's own rotation, for the status: pending, or when the next is due
    /// by running time (`rotate-days`); `None`: no schedule.
    pub rotation: Option<String>,
    /// The `peer_id` of the next device key (`device-key-next`) given at this start
    /// (interface v2.20): `k5net rekey request` asks for it, and refuses a key the running
    /// daemon was not given.
    pub next_device: Option<PeerId>,
}

/// Each member's roster name from a `Policy`'s members, by `peer_id`
/// ([`NodeView::member_names`]): only names control §3.3 allows.
pub fn member_names(members: &[PolicyMember]) -> BTreeMap<PeerId, String> {
    members
        .iter()
        .map(|m| (m.peer, crate::tools::name_text(&m.name)))
        .filter(|(_, n)| crate::names::valid_name(n))
        .collect()
}

/// `ctype` of a `HEAD` (control §8.1).
const HEAD: u8 = 0x10;
/// The role of the signer's machine (control §3.3).
const SIGNER: u8 = 5;

/// The most forgotten peers [`NodeView::forgotten`] keeps.
pub const MAX_FORGOTTEN: usize = 64;

/// What the app's status shows of an admitted peer: from its roster record and its
/// admission, never its keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Admitted {
    /// A hub.
    pub hub: bool,
    /// Its role (control §3.3: 1 admin, 2 server, 3 mini, 4 laptop, 5 signer).
    pub role: u8,
    /// A suspension notice is in force against it.
    pub suspended: bool,
    /// Data may go to it on direct paths, and on relayed paths (its lease).
    pub lease: Lease,
    /// A member's inner IPv4 address (zeros for a hub).
    pub v4: [u8; 4],
}

// ---------------------------------------------------------------------------------------
// The inbox.

/// An input waiting, owned.
enum Owned {
    Up {
        peer: PeerId,
        session: u32,
        kind: SessionKind,
        roster: (u64, [u8; 8]),
        join: Option<super::JoinFrom>,
    },
    Down {
        peer: PeerId,
        session: u32,
    },
    Frame {
        peer: PeerId,
        session: u32,
        ctype: u8,
        body: Vec<u8>,
    },
    Disk(Done),
    PlaneUp(Box<dyn Plane>, Arc<Ack>),
    PlaneDown(Arc<Ack>),
    Command {
        id: u64,
        cmd: OwnedCommand,
    },
    Shutdown,
    Stop,
}

/// A flag one thread sets and another waits for.
#[derive(Default)]
struct Ack {
    done: Mutex<bool>,
    cv: Condvar,
}

impl Ack {
    fn set(&self) {
        *self.done.lock().unwrap_or_else(PoisonError::into_inner) = true;
        self.cv.notify_all();
    }

    fn wait(&self, d: Duration) -> bool {
        let g = self.done.lock().unwrap_or_else(PoisonError::into_inner);
        let (g, _) = self
            .cv
            .wait_timeout_while(g, d, |done| !*done)
            .unwrap_or_else(PoisonError::into_inner);
        *g
    }
}

/// A command, owned while it waits in the inbox ([`Command`], and `import`'s file).
pub enum OwnedCommand {
    /// [`Command::Status`].
    Status,
    /// [`Command::TimeSettle`].
    TimeSettle {
        /// The `issued` shown.
        confirm: Option<u64>,
    },
    /// [`Command::Export`].
    Export {
        /// What kind.
        kind: ExportKind,
        /// Its id.
        id: Vec<u8>,
    },
    /// [`Command::Submit`].
    Submit {
        /// The body.
        body: Vec<u8>,
        /// The `entry_id` shown.
        confirm: Option<[u8; 32]>,
        /// The operator's second, separate yes for a hub's binding inside the guard
        /// (control §3.4, interface v2.14).
        hub_guard: bool,
    },
    /// [`Command::CosignInvite`].
    CosignInvite {
        /// The invite.
        approved: Vec<u8>,
    },
    /// [`Command::Publish`].
    Publish {
        /// Its type.
        ctype: u8,
        /// Its body.
        body: Vec<u8>,
    },
    /// [`Command::Join`]: the line holds the join key, so it is erased when dropped.
    Join {
        /// The line.
        line: Zeroizing<String>,
    },
    /// [`Command::IssueInvite`], and the invite's `check_key`, which the node is told
    /// first (interface v2.13). Both keys are erased when dropped.
    IssueInvite {
        /// The invite (control §9.1: its `invite_id` at bytes 34..42).
        invite: Vec<u8>,
        /// Its join key.
        join_psk: Secret,
        /// Its check key.
        check_key: Secret,
    },
    /// [`Command::JoinDecision`].
    JoinDecision {
        /// The invite.
        invite_id: [u8; 8],
        /// The answer.
        yes: bool,
    },
    /// `k5net rotate` (interface v2.19): the loop makes the new keys and writes them
    /// beside the current ones, has the endpoint answer on them, and gives the node
    /// [`Command::Rotate`] with their public halves. Refused by the node: the keys are
    /// withdrawn before the answer is given.
    Rotate,
    /// `k5net rotate --cancel` ([`Command::RotateCancel`], control draft 134): nothing
    /// more is submitted; the new keys stay until the node says the withdrawn binding
    /// is over (`OwnBindingOver`), and are erased then.
    RotateCancel,
    /// `import`: the file's messages (`k5control::file::read`), given as
    /// [`Input::Imported`].
    Imported {
        /// Its messages, in its order.
        messages: Vec<k5control::file::Message>,
    },
}

impl OwnedCommand {
    fn input(&self, id: u64) -> Input<'_> {
        let cmd = match self {
            OwnedCommand::Imported { messages } => return Input::Imported { id, messages },
            OwnedCommand::Status => Command::Status,
            OwnedCommand::TimeSettle { confirm } => Command::TimeSettle { confirm: *confirm },
            OwnedCommand::Export { kind, id } => Command::Export { kind: *kind, id },
            OwnedCommand::Submit {
                body,
                confirm,
                hub_guard,
            } => Command::Submit {
                body,
                confirm: *confirm,
                hub_guard: *hub_guard,
            },
            OwnedCommand::CosignInvite { approved } => Command::CosignInvite { approved },
            OwnedCommand::Publish { ctype, body } => Command::Publish {
                ctype: *ctype,
                body,
            },
            OwnedCommand::Join { line } => Command::Join { line },
            OwnedCommand::IssueInvite {
                invite, join_psk, ..
            } => Command::IssueInvite { invite, join_psk },
            OwnedCommand::JoinDecision { invite_id, yes } => Command::JoinDecision {
                invite_id: *invite_id,
                yes: *yes,
            },
            OwnedCommand::RotateCancel => Command::RotateCancel,
            // The loop gives a rotation itself ([`Loop::rotate`]): the keys are made
            // first. Given here, it is a status, which changes nothing.
            OwnedCommand::Rotate => Command::Status,
        };
        Input::Command { id, cmd }
    }
}

#[derive(Default)]
struct Answers {
    got: BTreeMap<u64, Answer>,
    gone: BTreeSet<u64>,
}

/// Where a socket thread gives the node a command and waits for its answer.
pub struct Port {
    inbox: Arc<Inbox>,
    next: AtomicU64,
    answers: Mutex<Answers>,
    cv: Condvar,
}

impl Port {
    fn lock(&self) -> std::sync::MutexGuard<'_, Answers> {
        self.answers.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Gives the node `cmd` and waits at most `wait` for its answer. `None`: none came
    /// in time (a late one is then dropped and counted).
    pub fn call(&self, cmd: OwnedCommand, wait: Duration) -> Option<Answer> {
        let id = self.next.fetch_add(1, Ordering::Relaxed) + 1;
        self.inbox.push(Owned::Command { id, cmd });
        let t0 = Instant::now();
        let mut g = self.lock();
        loop {
            if let Some(a) = g.got.remove(&id) {
                return Some(a);
            }
            let left = wait.saturating_sub(t0.elapsed());
            if left.is_zero() {
                g.gone.insert(id);
                while g.gone.len() > MAX_GONE {
                    g.gone.pop_first();
                }
                return None;
            }
            g = self
                .cv
                .wait_timeout(g, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
    }

    /// The node answered `id`: returns false if no one waits for it.
    fn deliver(&self, id: u64, answer: Answer) -> bool {
        let mut g = self.lock();
        if g.gone.remove(&id) || id == 0 || id > self.next.load(Ordering::Relaxed) {
            return false;
        }
        g.got.insert(id, answer);
        drop(g);
        self.cv.notify_all();
        true
    }
}

struct InboxQ {
    items: VecDeque<Owned>,
    frames: usize,
    bytes: usize,
    dropped: u64,
}

/// Where the node's inputs wait (module documentation).
pub struct Inbox {
    q: Mutex<InboxQ>,
    cv: Condvar,
}

impl Inbox {
    fn new() -> Arc<Inbox> {
        Arc::new(Inbox {
            q: Mutex::new(InboxQ {
                items: VecDeque::new(),
                frames: 0,
                bytes: 0,
                dropped: 0,
            }),
            cv: Condvar::new(),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, InboxQ> {
        self.q.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn push(&self, o: Owned) {
        self.lock().items.push_back(o);
        self.cv.notify_one();
    }

    /// k5-p: a session became Established, with the peer's roster epoch and head as
    /// k5-p gives them (`Event::Established`'s `roster`); for a join session, the key and
    /// address the node checks it by (interface v2.6), `None` for every other kind.
    pub fn session_up(
        &self,
        peer: PeerId,
        session: u32,
        kind: SessionKind,
        roster: (u64, [u8; 8]),
        join: Option<super::JoinFrom>,
    ) {
        self.push(Owned::Up {
            peer,
            session,
            kind,
            roster,
            join,
        });
    }

    /// k5-p: a session's keys were erased.
    pub fn session_down(&self, peer: PeerId, session: u32) {
        self.push(Owned::Down { peer, session });
    }

    /// k5-p: a control message, whole. Returns false if it was dropped (the inbox full).
    pub fn frame(&self, peer: PeerId, session: u32, ctype: u8, body: Vec<u8>) -> bool {
        let mut q = self.lock();
        if q.frames >= MAX_QUEUED_FRAMES || q.bytes + body.len() > MAX_QUEUED_BYTES {
            q.dropped += 1;
            return false;
        }
        q.frames += 1;
        q.bytes += body.len();
        q.items.push_back(Owned::Frame {
            peer,
            session,
            ctype,
            body,
        });
        drop(q);
        self.cv.notify_one();
        true
    }

    /// Frames dropped because the inbox was full.
    pub fn dropped(&self) -> u64 {
        self.lock().dropped
    }

    /// Takes the next input, waiting at most `ms`.
    fn pop(&self, ms: u64) -> Option<Owned> {
        let mut q = self.lock();
        if q.items.is_empty() && ms > 0 {
            q = self
                .cv
                .wait_timeout(q, Duration::from_millis(ms))
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        let o = q.items.pop_front()?;
        if let Owned::Frame { body, .. } = &o {
            q.frames -= 1;
            q.bytes -= body.len();
        }
        Some(o)
    }

    fn has_disk(&self) -> bool {
        self.lock()
            .items
            .iter()
            .any(|o| matches!(o, Owned::Disk(_)))
    }
}

// ---------------------------------------------------------------------------------------
// The mirror.

#[derive(Default)]
struct Mirror {
    admits: BTreeMap<PeerId, (PeerRecord, bool, Lease)>,
    roster: Option<(u64, [u8; 8])>,
    suspended: bool,
    invites: BTreeMap<[u8; 8], Secret>,
    join: Option<([u8; 32], HubAddr, [u8; 8], Secret)>,
    /// Step 8's hub, tried as a member (`TryAsMember`) until `Forget` or its `Admit`.
    try_member: Option<(PeerId, PeerRecord)>,
    /// This machine's own record's suites (`OwnSuites`), and its join hub's (`JoinHub`).
    own_suites: Option<u8>,
    join_hub: Option<u8>,
    ready: Option<[u8; 32]>,
    policy: Option<(Vec<Rule>, Vec<PolicyMember>)>,
}

impl Mirror {
    /// Gives a new endpoint everything, in this order: the roster position, its own
    /// suites, the suspension, each peer, the rules, each invite, the join and its hub's
    /// suites, step 8's hub, then `Ready` if it came.
    fn replay(&self, pl: &mut dyn Plane, now_ms: u64) {
        if let Some((epoch, head8)) = self.roster {
            pl.roster(epoch, head8);
        }
        if let Some(suites) = self.own_suites {
            pl.own_suites(suites, now_ms);
        }
        pl.suspended(self.suspended, now_ms);
        for (peer, (record, suspended, data)) in &self.admits {
            pl.admit(peer, record, *suspended, *data, now_ms);
        }
        if let Some((rules, members)) = &self.policy {
            pl.policy(rules, members, now_ms);
        }
        for (id, psk) in &self.invites {
            pl.invite(id, psk);
        }
        if let Some((hub, addr, invite, psk)) = &self.join {
            pl.join_through(hub, addr, invite, psk, now_ms);
            if let Some(suites) = self.join_hub {
                pl.join_hub(suites, now_ms);
            }
        }
        if let Some((hub, record)) = &self.try_member
            && !self.admits.contains_key(hub)
        {
            pl.try_as_member(hub, record, now_ms);
        }
        if let Some(n) = self.ready {
            pl.ready(&n, &self.admitted(), now_ms);
        }
    }

    fn admitted(&self) -> Vec<PeerId> {
        self.admits.keys().copied().collect()
    }
}

// ---------------------------------------------------------------------------------------
// The recording seam.

struct Recorder {
    path: PathBuf,
    file: fs::File,
    len: u64,
}

impl Recorder {
    fn open(dir: &Path) -> io::Result<Recorder> {
        let path = dir.join("control-trace");
        let file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&path)?;
        let len = file.metadata()?.len();
        Ok(Recorder { path, file, len })
    }

    fn line(&mut self, s: &str) {
        if self.len + s.len() as u64 + 1 > TRACE_MAX {
            let old = self.path.with_extension("1");
            let _ = fs::rename(&self.path, old);
            match Recorder::open(self.path.parent().unwrap_or(Path::new("."))) {
                Ok(r) => *self = r,
                Err(e) => log::warn("control-trace", &[("why", &e.to_string())]),
            }
        }
        if self.file.write_all(s.as_bytes()).is_ok() && self.file.write_all(b"\n").is_ok() {
            self.len += s.len() as u64 + 1;
        }
    }
}

/// Bytes as the trace writes them: whole up to 4 KiB (or always, with `whole`), else
/// their length and, given a hash, its first 16 bytes.
fn bytes(b: &[u8], whole: bool, hash: Option<Hasher<'_>>) -> String {
    if whole || b.len() <= 4096 {
        hex::encode(b)
    } else {
        match hash {
            Some(h) => format!("<{} bytes, hash {}>", b.len(), h(b)),
            None => format!("<{} bytes>", b.len()),
        }
    }
}

fn file_name(f: FileId) -> String {
    f.name()
}

/// An input, as one line of the trace.
pub fn describe_input(i: &Input<'_>, whole: bool, hash: Option<Hasher<'_>>) -> String {
    match i {
        Input::Start { role, me, next } => format!(
            "start role={role:?} me={}{}",
            hex::encode(me),
            next.map_or_else(String::new, |n| format!(" next={}", hex::encode(&n)))
        ),
        Input::Tick => "tick".into(),
        Input::SessionUp {
            peer,
            session,
            kind,
            roster: (epoch, head8),
            join: _,
        } => format!(
            "session-up peer={} session={session} kind={kind:?} epoch={epoch} head8={}",
            hex::encode(peer),
            hex::encode(head8)
        ),
        Input::SessionDown { peer, session } => {
            format!("session-down peer={} session={session}", hex::encode(peer))
        }
        Input::Frame {
            peer,
            session,
            ctype,
            body,
        } => format!(
            "frame peer={} session={session} ctype={ctype:#04x} body={}",
            hex::encode(peer),
            bytes(body, false, hash)
        ),
        Input::Read { what, file, result } => match result {
            Ok(b) => format!(
                "read what={} file={} bytes={}",
                what.0,
                file_name(*file),
                bytes(b, whole, hash)
            ),
            Err(m) => format!(
                "read what={} file={} missing={m:?}",
                what.0,
                file_name(*file)
            ),
        },
        Input::Written { what, file } => {
            format!("written what={} file={}", what.0, file_name(*file))
        }
        Input::WriteFailed { what, file, why } => format!(
            "write-failed what={} file={} why={why:?}",
            what.0,
            file_name(*file)
        ),
        Input::SignFailed { with, why } => format!("sign-failed with={with:?} why={why:?}"),
        Input::Shutdown => "shutdown".into(),
        Input::Command { id, cmd } => format!("command id={id} {}", describe_command(cmd, hash)),
        Input::Imported { id, messages } => {
            let mut s = format!("imported id={id} messages={}", messages.len());
            for m in *messages {
                let _ = write!(
                    s,
                    " ctype={:#04x} body={}",
                    m.ctype,
                    bytes(&m.body, false, hash)
                );
            }
            s
        }
    }
}

/// A command, as the trace writes it: a join line and a join key as their length only.
fn describe_command(c: &Command<'_>, hash: Option<Hasher<'_>>) -> String {
    match c {
        Command::Status => "status".into(),
        Command::TimeSettle { confirm } => format!("time-settle confirm={confirm:?}"),
        Command::Export { kind, id } => format!("export kind={kind:?} id={}", hex::encode(id)),
        Command::Submit {
            body,
            confirm,
            hub_guard,
        } => format!(
            "submit body={} confirm={} hub_guard={hub_guard}",
            bytes(body, false, hash),
            confirm.map_or("none".into(), |c| hex::encode(&c))
        ),
        Command::CosignInvite { approved } => {
            format!("cosign-invite approved={}", bytes(approved, false, hash))
        }
        Command::Publish { ctype, body } => {
            format!(
                "publish ctype={ctype:#04x} body={}",
                bytes(body, false, hash)
            )
        }
        Command::Join { line } => format!("join line=<{} bytes>", line.len()),
        Command::IssueInvite { invite, join_psk } => format!(
            "issue-invite invite={} join_psk=<{} bytes>",
            bytes(invite, false, hash),
            join_psk.len()
        ),
        Command::JoinDecision { invite_id, yes } => {
            format!("join-decision invite={} yes={yes}", hex::encode(invite_id))
        }
        Command::Rotate { s, .. } => format!("rotate s={}", hex::encode(*s)),
        Command::RotateCancel => "rotate-cancel".into(),
    }
}

/// An effect, as one line of the trace (and its `Debug`). A secret is shown as its
/// length only.
pub fn describe_effect(e: &Effect, hash: Option<Hasher<'_>>) -> String {
    match e {
        Effect::Send { peer, ctype, body } => format!(
            "send peer={} ctype={ctype:#04x} body={}",
            hex::encode(peer),
            bytes(body, false, hash)
        ),
        Effect::Admit {
            peer,
            record,
            suspended,
            data,
        } => format!(
            "admit peer={} static={} hub={} role={} suites={} hub_addr={:?} v4={} v6={} suspended={suspended} direct={} relayed={}",
            hex::encode(peer),
            hex::encode(&record.static_key),
            record.hub,
            record.role,
            record.suites,
            record.hub_addr,
            hex::encode(&record.v4),
            hex::encode(&record.v6),
            data.direct,
            data.relayed
        ),
        Effect::Forget { peer } => format!("forget peer={}", hex::encode(peer)),
        Effect::Roster { epoch, head8 } => {
            format!("roster epoch={epoch} head8={}", hex::encode(head8))
        }
        Effect::Suspended(b) => format!("suspended {b}"),
        Effect::Frozen(b) => format!("frozen {b}"),
        Effect::Invite {
            invite_id,
            join_psk,
        } => format!(
            "invite id={} join_psk=<{} bytes>",
            hex::encode(invite_id),
            join_psk.len()
        ),
        Effect::InviteOver { invite_id } => format!("invite-over id={}", hex::encode(invite_id)),
        Effect::Write {
            what,
            file,
            bytes: b,
        } => format!(
            "write what={} file={} bytes={}",
            what.0,
            file_name(*file),
            bytes(b, false, hash)
        ),
        Effect::Append {
            what,
            file,
            offset,
            bytes: b,
        } => format!(
            "append what={} file={} offset={offset} bytes={}",
            what.0,
            file_name(*file),
            bytes(b, false, hash)
        ),
        Effect::ReadBack { what, file } => {
            format!("read-back what={} file={}", what.0, file_name(*file))
        }
        Effect::Delete { what, file } => {
            format!("delete what={} file={}", what.0, file_name(*file))
        }
        Effect::Ready { network_id } => format!("ready network_id={}", hex::encode(network_id)),
        Effect::OwnSuites(suites) => format!("own-suites {suites}"),
        Effect::OwnBinding { epoch, s } => {
            format!("own-binding epoch={epoch} s={}", hex::encode(s))
        }
        Effect::OwnBindingOver { s } => format!("own-binding-over s={}", hex::encode(s)),
        Effect::OwnDeviceReplaced { peer_id } => {
            format!("own-device-replaced peer_id={}", hex::encode(peer_id))
        }
        Effect::JoinHub { suites } => format!("join-hub suites={suites}"),
        Effect::JoinThrough {
            hub_static,
            hub_kem,
            hub_addr,
            invite_id,
            join_psk,
        } => format!(
            "join-through hub={} kem=<{} bytes> addr={hub_addr:?} invite={} join_psk=<{} bytes>",
            hex::encode(hub_static),
            hub_kem.len(),
            hex::encode(invite_id),
            join_psk.len()
        ),
        Effect::Policy { rules, members } => format!(
            "policy rules={} members={} suspended={}",
            rules.len(),
            members.len(),
            members.iter().filter(|m| m.suspended).count()
        ),
        Effect::Handshake { peer } => format!("handshake peer={}", hex::encode(peer)),
        Effect::TryAsMember { hub, record } => format!(
            "try-as-member hub={} static={} hub_addr={:?}",
            hex::encode(hub),
            hex::encode(&record.static_key),
            record.hub_addr
        ),
        Effect::SignNow { with } => format!("sign-now with={with:?}"),
        Effect::Answer { id, answer } => match answer {
            Answer::Done(t) => format!("answer id={id} done {} bytes", t.len()),
            Answer::Refused(t) => format!("answer id={id} refused {} bytes", t.len()),
            Answer::File { bytes: b, text } => format!(
                "answer id={id} file={} text {} bytes",
                bytes(b, false, hash),
                text.len()
            ),
        },
        Effect::Alarm(s) => format!("alarm {s}"),
        Effect::Status(s) => format!("status {} bytes", s.len()),
    }
}

// ---------------------------------------------------------------------------------------
// The loop.

/// How the control thread is set up.
#[derive(Clone)]
pub struct Settings {
    /// The state directory (made 0700 if missing).
    pub dir: PathBuf,
    /// What this process is (the configuration's).
    pub role: Role,
    /// This machine's `peer_id`, from its device key file ([`device_peer_id`]): the node
    /// is told it at `Start` (interface v2.4).
    pub me: PeerId,
    /// Record every input and effect (A13; off by default).
    pub record: bool,
    /// Start the disk thread held (tests: [`Handle::pause_disk`]).
    pub disk_paused: bool,
    /// The clock the node and the plane are given; `None` (the daemon): the process's
    /// continuous clock ([`crate::clock`]). Tests whose loops run on a virtual clock give
    /// theirs, so k5-p sees one time.
    pub clock: Option<fn() -> u64>,
    /// The key file's part at `Ready` and `Forget` (the daemon's); `None` in tests that
    /// have none.
    pub keys: Option<Arc<dyn KeyFileHook>>,
    /// Where the signing keys are (`signer-key`, `device-key`, each 0600); `None`: a
    /// `SignNow` finds no key, and says so.
    pub sign_dir: Option<PathBuf>,
    /// Where a sealed signer key is (`signer-key sealed`): the credentials directory
    /// systemd decrypted it into at the service's start, read as [`read_sealed_key`]
    /// reads it. When set, the signer key is read from here alone, never from
    /// [`Settings::sign_dir`].
    pub sealed_dir: Option<PathBuf>,
    /// The public parts of this machine's own keys, told to the node after `Start`
    /// (interface v2.12); `None`: not told, and a join is refused for want of them.
    pub own: Option<super::OwnRecord>,
    /// The signer's `longest_absence` (the configuration's `longest-absence`), told to the
    /// node after `Start` (interface v2.11); `None`: the node keeps its own default.
    pub longest_absence: Option<u64>,
    /// Where the machines' names go (`crate::names`): the block rendered from
    /// each `Policy`'s members is given to it whenever it changes; `None`: nowhere.
    pub names: Option<Arc<dyn crate::names::Sink>>,
    /// `rotate-days`: this machine's own rotation is begun when this many
    /// days of running time have passed since its last one was applied. `None`: no
    /// schedule (no key file).
    pub rotate_days: Option<u16>,
    /// The `peer_id` of `keys/device-key-next`, if there is one: given at `Start`
    /// (interface v2.20).
    pub next_me: Option<PeerId>,
    /// What ends the process after a device-key replacement (control §3.4), with
    /// [`crate::run::RESTART_STATUS`]: `std::process::exit` unless a test gives another.
    pub exit: Arc<dyn Fn(i32) + Send + Sync>,
}

impl Settings {
    /// The settings for `dir`, `role` and `me`: no trace, the disk running, the process's
    /// clock, no key file and no key directory.
    pub fn new(dir: PathBuf, role: Role, me: PeerId) -> Settings {
        Settings {
            dir,
            role,
            me,
            record: false,
            disk_paused: false,
            clock: None,
            keys: None,
            sign_dir: None,
            sealed_dir: None,
            own: None,
            longest_absence: None,
            names: None,
            rotate_days: None,
            next_me: None,
            exit: Arc::new(|code| std::process::exit(code)),
        }
    }
}

impl fmt::Debug for Settings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Settings")
            .field("dir", &self.dir)
            .field("role", &self.role)
            .field("me", &hex::encode(&self.me))
            .field("record", &self.record)
            .field("disk_paused", &self.disk_paused)
            .field("clock", &self.clock.is_some())
            .field("keys", &self.keys.is_some())
            .field("sign_dir", &self.sign_dir)
            .field("sealed_dir", &self.sealed_dir)
            .field("own", &self.own.is_some())
            .field("longest_absence", &self.longest_absence)
            .finish()
    }
}

/// The running control thread.
pub struct Handle {
    inbox: Arc<Inbox>,
    view: Arc<Mutex<NodeView>>,
    disk: Arc<disk::Shared>,
    port: Arc<Port>,
    thread: Option<JoinHandle<()>>,
}

impl Handle {
    /// Where the lanes push sessions and frames.
    pub fn inbox(&self) -> Arc<Inbox> {
        Arc::clone(&self.inbox)
    }

    /// The node's status now.
    pub fn view(&self) -> NodeView {
        self.view
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// A new endpoint (the tunnel came up): the mirror is given to it, then effects go
    /// to it. Waits (at most [`PLANE_DOWN_WAIT`]) until the mirror has been given, so
    /// the endpoint's first handshake carries the roster position, the suspension and
    /// the admissions the node last gave; false if it was not.
    pub fn plane_up(&self, plane: Box<dyn Plane>) -> bool {
        let ack = Arc::new(Ack::default());
        self.inbox.push(Owned::PlaneUp(plane, Arc::clone(&ack)));
        ack.wait(PLANE_DOWN_WAIT)
    }

    /// The tunnel went down: every session the node knows of is told down, and the
    /// plane is let go. Waits (at most [`PLANE_DOWN_WAIT`]) until it has been, so the
    /// endpoint's sockets are closed before a new `up` binds them; false if it was not.
    pub fn plane_down(&self) -> bool {
        let ack = Arc::new(Ack::default());
        self.inbox.push(Owned::PlaneDown(Arc::clone(&ack)));
        ack.wait(PLANE_DOWN_WAIT)
    }

    /// Where the socket gives the node its commands.
    pub fn port(&self) -> Arc<Port> {
        Arc::clone(&self.port)
    }

    /// Holds the disk thread or lets it go (tests).
    pub fn pause_disk(&self, on: bool) {
        self.disk.pause(on);
    }

    /// `SIGTERM`: the node is told `Shutdown`, what it writes in answer is waited for (at
    /// most [`SHUTDOWN_WAIT`]), and the thread ends.
    pub fn shutdown(mut self) {
        self.inbox.push(Owned::Shutdown);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        if let Some(t) = self.thread.take() {
            self.inbox.push(Owned::Stop);
            let _ = t.join();
        }
    }
}

struct Loop<N: ControlNode, P: Provider> {
    node: N,
    p: P,
    clock: Clock,
    clock_fn: Option<fn() -> u64>,
    inbox: Arc<Inbox>,
    disk: Disk,
    role: Role,
    me: PeerId,
    plane: Option<Box<dyn Plane>>,
    mirror: Mirror,
    sessions: BTreeMap<PeerId, BTreeSet<u32>>,
    told_down: VecDeque<(PeerId, u32)>,
    view: Arc<Mutex<NodeView>>,
    port: Arc<Port>,
    keys: Option<Arc<dyn KeyFileHook>>,
    sign_dir: Option<PathBuf>,
    sealed_dir: Option<PathBuf>,
    /// The alarm that a sealed moved key is to be removed has been raised (once).
    retired_said: bool,
    write_failed_log: BTreeMap<FileId, (Option<Instant>, u64)>,
    recorder: Option<Recorder>,
    counters: Counters,
    last_now: u64,
    last_tick: Option<u64>,
    state_read_whole: bool,
    names: Option<Arc<dyn crate::names::Sink>>,
    /// What the status says of the suspensions in force.
    suspensions: Tracker,
    /// The command whose answer ends `k5net rotate`: refused, the new keys go.
    rotate_asked: Option<u64>,
    /// Whether the node holds a binding of this machine's own, by its binding file
    /// (k5-node writes it whenever it holds one and deletes it when that ends): the read
    /// at its start (missing: none; read, or unreadable: one), then each write and
    /// delete it asks for. `None` until that read (review H3, [`Loop::erase_orphan_keys`]).
    binding_held: Option<bool>,
    /// A promotion the key file refused ([`Loop::own_binding`]), tried again until it is
    /// done; while it is owed, the node's delete of its binding file is held back.
    promote_owed: Option<Owed>,
    /// The rotation schedule (`rotate-days`), if there is one.
    schedule: Option<Schedule>,
    /// The next device key's `peer_id`, given at `Start` (interface v2.20).
    next_me: Option<PeerId>,
    /// `OwnDeviceReplaced` came: the switch to that `peer_id`, once the disk is idle.
    replaced: Option<PeerId>,
    /// The roster moved (`Effect::Roster`): once the disk is idle, whether this machine
    /// left it for a next device key it was not given at `Start` ([`Loop::next_not_given`]).
    roster_moved: bool,
    /// The process was told to end ([`Loop::exit`] called): never again.
    exiting: bool,
    exit: Arc<dyn Fn(i32) + Send + Sync>,
}

fn sch_days(s: &Option<Schedule>) -> u16 {
    s.as_ref().map_or(0, |s| s.days)
}

/// The command number of a rotation the schedule begins: no socket waits for it (the
/// port's numbers begin at 1), and its answer goes to the log.
const SCHEDULED: u64 = 0;

/// A promotion the key file refused (`OwnBinding`): the binding's epoch and key, whether
/// it came before the node's `Ready`, the node's delete of its binding file held back
/// until it is done, and when it is tried again.
struct Owed {
    epoch: u64,
    s: [u8; 32],
    at_start: bool,
    delete: Option<WriteId>,
    again_ms: u64,
}

/// Running time since this machine's last applied rotation, against `rotate-days`,
/// kept in the state directory's [`ROTATION_CLOCK`] across restarts.
struct Schedule {
    file: PathBuf,
    /// Days between rotations.
    days: u16,
    /// Running time counted, in milliseconds.
    ran_ms: u64,
    /// What the file last said.
    saved_ms: u64,
    /// The control thread's clock when last counted.
    last_ms: Option<u64>,
    /// A scheduled rotation the node refused: not begun again before this much has run.
    retry_at_ms: Option<u64>,
}

/// The schedule's file: `ran <milliseconds>` and a newline.
pub const ROTATION_CLOCK: &str = "rotation-clock";

/// A schedule's file is written again after this much running time.
const SCHEDULE_SAVE_MS: u64 = 3_600_000;

impl Schedule {
    /// The schedule of `dir`: what its file says, or nothing run if there is none. A
    /// file that does not read says so in the log and counts from zero.
    fn load(dir: &Path, days: u16) -> Schedule {
        let file = dir.join(ROTATION_CLOCK);
        let ran_ms = match fs::read_to_string(&file) {
            Ok(t) => match t.strip_prefix("ran ").and_then(|r| r.strip_suffix('\n')) {
                Some(n) if !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()) => {
                    n.parse().unwrap_or(0)
                }
                _ => {
                    log::warn(
                        "rotation-clock-unread",
                        &[("why", &"not `ran <ms>`"), ("counts", &"from zero")],
                    );
                    0
                }
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
            Err(e) => {
                log::warn(
                    "rotation-clock-unread",
                    &[("why", &e.to_string()), ("counts", &"from zero")],
                );
                0
            }
        };
        Schedule {
            file,
            days,
            ran_ms,
            saved_ms: ran_ms,
            last_ms: None,
            retry_at_ms: None,
        }
    }

    fn due_ms(&self) -> u64 {
        u64::from(self.days) * 86_400_000
    }

    /// The file says what has run: written whole, then renamed over the old one.
    fn save(&mut self) {
        let new = self.file.with_extension("new");
        let r = fs::write(&new, format!("ran {}\n", self.ran_ms))
            .and_then(|()| fs::rename(&new, &self.file));
        match r {
            Ok(()) => self.saved_ms = self.ran_ms,
            Err(e) => log::warn("rotation-clock-unwritten", &[("why", &e.to_string())]),
        }
    }

    /// The status's words.
    fn words(&self, pending: bool) -> String {
        if pending {
            return format!(
                "a rotation of this machine's keys is pending (node-status shows where it is); rotate-days {}",
                self.days
            );
        }
        let left = self.due_ms().saturating_sub(self.ran_ms) / 1000;
        format!(
            "next key rotation in {} days {} h of running time (rotate-days {})",
            left / 86_400,
            left % 86_400 / 3_600,
            self.days
        )
    }
}

/// Starts the control thread for `node` (module documentation): the state directory
/// prepared, its leftovers deleted, the disk thread started, and `Start` given first.
pub fn spawn<N, P>(node: N, p: P, s: Settings) -> io::Result<Handle>
where
    N: ControlNode,
    P: Provider + Send + 'static,
{
    disk::prepare_dir(&s.dir)?;
    let cleared = disk::clear_leftovers(&s.dir)?;
    if cleared > 0 {
        log::info("node-leftovers-deleted", &[("files", &cleared)]);
    }
    let inbox = Inbox::new();
    let i2 = Arc::clone(&inbox);
    let disk = Disk::start(s.dir.clone(), s.disk_paused, move |d| {
        i2.push(Owned::Disk(d))
    })?;
    let shared = disk.shared();
    let recorder = if s.record {
        Some(Recorder::open(&s.dir)?)
    } else {
        None
    };
    let view = Arc::new(Mutex::new(NodeView {
        next_device: s.next_me,
        ..NodeView::default()
    }));
    let port = Arc::new(Port {
        inbox: Arc::clone(&inbox),
        next: AtomicU64::new(0),
        answers: Mutex::new(Answers::default()),
        cv: Condvar::new(),
    });
    let mut lp = Loop {
        node,
        p,
        clock: Clock::process(),
        clock_fn: s.clock,
        inbox: Arc::clone(&inbox),
        disk,
        role: s.role,
        me: s.me,
        plane: None,
        mirror: Mirror::default(),
        sessions: BTreeMap::new(),
        told_down: VecDeque::new(),
        view: Arc::clone(&view),
        port: Arc::clone(&port),
        keys: s.keys.clone(),
        sign_dir: s.sign_dir.clone(),
        sealed_dir: s.sealed_dir.clone(),
        retired_said: false,
        write_failed_log: BTreeMap::new(),
        recorder,
        counters: Counters::default(),
        last_now: 0,
        last_tick: None,
        state_read_whole: true,
        names: s.names.clone(),
        suspensions: Tracker::new(&s.dir),
        rotate_asked: None,
        binding_held: None,
        promote_owed: None,
        schedule: s
            .rotate_days
            .filter(|_| s.keys.is_some())
            .map(|days| Schedule::load(&s.dir, days)),
        next_me: s.next_me,
        replaced: None,
        roster_moved: false,
        exiting: false,
        exit: Arc::clone(&s.exit),
    };
    let (own, longest_absence) = (s.own.clone(), s.longest_absence);
    let thread = std::thread::Builder::new()
        .name("k5net-control-plane".into())
        .spawn(move || {
            lp.feed(Input::Start {
                role: lp.role,
                me: lp.me,
                next: lp.next_me,
            });
            lp.given_at_start(own.as_ref(), longest_absence);
            lp.run();
        })?;
    Ok(Handle {
        inbox,
        view,
        disk: shared,
        port,
        thread: Some(thread),
    })
}

impl<N: ControlNode, P: Provider> Loop<N, P> {
    /// What the node is told right after `Start`, before any other input (interface
    /// v2.11, v2.12): 32 fresh bytes of the system's generator, which are never saved
    /// (a new start draws new ones, so no nonce repeats across starts); the public parts
    /// of the machine's own keys; and the signer's `longest_absence` if the configuration
    /// sets it. Each is written to the trace, the seed as its length only.
    fn given_at_start(&mut self, own: Option<&super::OwnRecord>, longest_absence: Option<u64>) {
        let now = self.now();
        let mut seed = Zeroizing::new([0u8; 32]);
        match crate::random::os_random(&mut seed[..]) {
            Ok(()) => {
                self.node.seed(&seed);
                self.trace_given(now, "seed fresh=<32 bytes>");
            }
            Err(e) => {
                // Without a seed the node refuses a join and answers a joiner no
                // (interface v2.12): said, never guessed around.
                log::warn("node-seed-failed", &[("why", &e.to_string())]);
                self.alarm(&Alarm::Other(format!(
                    "the system's generator gave no fresh bytes at the start ({e}): a join, and a join on an invite this machine issued, are refused until the daemon starts again"
                )));
            }
        }
        drop(seed);
        if let Some(own) = own {
            self.node.own_record(own);
            let line = format!(
                "own-record device={} s={} suites={}",
                hex::encode(&own.device.ed),
                hex::encode(&own.s),
                own.suites
            );
            self.trace_given(now, &line);
        }
        if let Some(seconds) = longest_absence {
            self.node.set_longest_absence(seconds);
            self.trace_given(now, &format!("longest-absence seconds={seconds}"));
        }
    }

    /// A setter told to the node (no input, no effects), as one line of the trace.
    fn trace_given(&mut self, now: u64, what: &str) {
        if let Some(r) = self.recorder.as_mut() {
            r.line(&format!("{now} in {what}"));
        }
    }

    fn run(&mut self) {
        let mut shutting: Option<Instant> = None;
        loop {
            if let Some(t0) = shutting
                && ((self.disk.shared().idle() && !self.inbox.has_disk())
                    || t0.elapsed() >= SHUTDOWN_WAIT)
            {
                return;
            }
            if let Some((peer, session)) = self.told_down.pop_front() {
                self.counters.sessions_told_down += 1;
                self.feed(Input::SessionDown { peer, session });
                continue;
            }
            self.schedule_tick();
            let now = self.now();
            if let Some(o) = self.promote_owed.as_ref()
                && now >= o.again_ms
            {
                let (epoch, s, at_start) = (o.epoch, o.s, o.at_start);
                self.promote(epoch, &s, at_start, now);
            }
            if let Some(new) = self.replaced
                && self.disk.shared().idle()
                && !self.inbox.has_disk()
            {
                self.switch_device(new);
            }
            if self.roster_moved && self.disk.shared().idle() && !self.inbox.has_disk() {
                self.roster_moved = false;
                self.next_not_given();
            }
            let now = self.now();
            let deadline = self.node.next_deadline();
            if let Some(d) = deadline
                && d <= now
                && self.last_tick != Some(now)
            {
                self.last_tick = Some(now);
                self.feed(Input::Tick);
                continue;
            }
            let wait =
                deadline.map_or(MAX_WAIT_MS, |d| d.saturating_sub(now).clamp(1, MAX_WAIT_MS));
            let wait = if shutting.is_some() {
                wait.min(10)
            } else {
                wait
            };
            let Some(o) = self.inbox.pop(wait) else {
                continue;
            };
            match o {
                Owned::Up {
                    peer,
                    session,
                    kind,
                    roster,
                    join,
                } => self.feed(Input::SessionUp {
                    peer,
                    session,
                    kind,
                    roster,
                    join,
                }),
                Owned::Down { peer, session } => self.feed(Input::SessionDown { peer, session }),
                Owned::Frame {
                    peer,
                    session,
                    ctype,
                    body,
                } => self.feed(Input::Frame {
                    peer,
                    session,
                    ctype,
                    body: &body,
                }),
                Owned::Disk(Done::Written { what, file }) => {
                    self.feed(Input::Written { what, file });
                }
                Owned::Disk(Done::Failed { what, file, why }) => {
                    self.counters.write_failed += 1;
                    self.log_write_failed(file, why);
                    self.feed(Input::WriteFailed { what, file, why });
                }
                Owned::Disk(Done::Read { what, file, result }) => {
                    if file == FileId::Binding {
                        self.binding_held = Some(!matches!(result, Err(Missing::NotFound)));
                    }
                    let r: Result<&[u8], Missing> = result.as_deref().map_err(|m| *m);
                    self.feed(Input::Read {
                        what,
                        file,
                        result: r,
                    });
                }
                Owned::PlaneUp(mut pl, ack) => {
                    let now = self.now();
                    self.mirror.replay(pl.as_mut(), now);
                    self.plane = Some(pl);
                    ack.set();
                }
                Owned::PlaneDown(ack) => {
                    self.plane = None;
                    ack.set();
                    let all: Vec<PeerId> = self.sessions.keys().copied().collect();
                    for peer in all {
                        self.tell_down(&peer);
                    }
                }
                Owned::Command {
                    id,
                    cmd: OwnedCommand::Rotate,
                } => {
                    self.counters.commands += 1;
                    self.rotate(id);
                }
                Owned::Command {
                    id,
                    cmd: OwnedCommand::RotateCancel,
                } if self.orphan_keys().is_some() => {
                    self.counters.commands += 1;
                    let now = self.now();
                    self.erase_orphan_keys(now);
                    self.answer(
                        id,
                        Answer::Done(
                            "no binding is pending; the new keys a rotation that never reached the node left in the key file are erased, and a rotation can begin".into(),
                        ),
                    );
                }
                Owned::Command { id, cmd } => {
                    self.counters.commands += 1;
                    // The invite's `check_key` first (interface v2.13): the node keeps
                    // it for the `IssueInvite` that follows at once.
                    if let OwnedCommand::IssueInvite {
                        invite, check_key, ..
                    } = &cmd
                        && let Some(id8) = invite.get(34..42)
                    {
                        let mut invite_id = [0u8; 8];
                        invite_id.copy_from_slice(id8);
                        self.node.check_key(invite_id, check_key);
                        let now = self.now();
                        let line = format!(
                            "check-key invite={} key=<32 bytes>",
                            hex::encode(&invite_id)
                        );
                        self.trace_given(now, &line);
                    }
                    self.feed(cmd.input(id));
                }
                Owned::Shutdown => {
                    if let Some(sch) = self.schedule.as_mut() {
                        sch.save();
                    }
                    self.feed(Input::Shutdown);
                    shutting = Some(Instant::now());
                }
                Owned::Stop => return,
            }
        }
    }

    /// A failed write's log line: at most one a minute for each file, saying how many
    /// were held back since the last.
    fn log_write_failed(&mut self, file: FileId, why: io::ErrorKind) {
        let now = Instant::now();
        let e = self.write_failed_log.entry(file).or_insert((None, 0));
        if e.0
            .is_some_and(|t| now.duration_since(t) < WRITE_FAILED_LOG_EVERY)
        {
            e.1 += 1;
            self.counters.write_failed_unlogged += 1;
            return;
        }
        let held = std::mem::take(&mut e.1);
        e.0 = Some(now);
        log::warn(
            "node-write-failed",
            &[
                ("file", &file.name()),
                ("why", &format!("{why:?}")),
                ("not_logged_since_last", &held),
            ],
        );
    }

    fn now(&mut self) -> u64 {
        let t = self.clock_fn.map_or_else(|| self.clock.now_ms(), |f| f());
        let now = t.max(self.last_now);
        self.last_now = now;
        now
    }

    /// Every session of `peer` the node was told is up is told down, before the next
    /// input from the inbox.
    fn tell_down(&mut self, peer: &PeerId) {
        if let Some(s) = self.sessions.get(peer) {
            for session in s {
                self.told_down.push_back((*peer, *session));
            }
        }
    }

    fn feed(&mut self, input: Input<'_>) {
        // Exactly one up and one down for each session.
        match input {
            Input::SessionUp { peer, session, .. } => {
                if !self.sessions.entry(peer).or_default().insert(session) {
                    self.counters.sessions_filtered += 1;
                    self.publish();
                    return;
                }
            }
            Input::SessionDown { peer, session } => {
                let known = self
                    .sessions
                    .get_mut(&peer)
                    .is_some_and(|s| s.remove(&session));
                if !known {
                    self.counters.sessions_filtered += 1;
                    self.publish();
                    return;
                }
                if self.sessions.get(&peer).is_some_and(BTreeSet::is_empty) {
                    self.sessions.remove(&peer);
                }
            }
            _ => {}
        }
        let now = self.now();
        let p = &self.p;
        let hash = |b: &[u8]| hex::encode(&p.hash(&[b"k5net control trace", b])[..16]);
        if let Some(r) = self.recorder.as_mut() {
            let whole = self.state_read_whole
                && matches!(
                    input,
                    Input::Read {
                        file: FileId::State,
                        ..
                    }
                );
            r.line(&format!(
                "{now} in {}",
                describe_input(&input, whole, Some(&hash))
            ));
        }
        if matches!(
            input,
            Input::Read {
                file: FileId::State,
                ..
            }
        ) {
            self.state_read_whole = false;
        }
        self.counters.inputs += 1;
        if let Input::Frame {
            peer,
            ctype: HEAD,
            body,
            ..
        } = input
            && self
                .mirror
                .admits
                .get(&peer)
                .is_some_and(|(r, _, _)| r.hub || r.role == SIGNER)
            && k5control::frames::Frame::decode(HEAD, body).is_ok()
        {
            self.view
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .last_head_ms = Some(now);
        }
        let effects = self.node.handle(&self.p, Now { ms: now }, input);
        if let Some(r) = self.recorder.as_mut() {
            let p = &self.p;
            let hash = |b: &[u8]| hex::encode(&p.hash(&[b"k5net control trace", b])[..16]);
            for e in &effects {
                r.line(&format!("{now} out {}", describe_effect(e, Some(&hash))));
            }
        }
        for e in effects {
            self.counters.effects += 1;
            self.execute(e, now);
        }
        if let Some(list) = self
            .suspensions
            .step(&self.p, &self.node, suspensions::unix_now())
        {
            self.view
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .suspensions = list;
        }
        self.publish();
    }

    /// The counters into the view.
    fn publish(&self) {
        let mut v = self.view.lock().unwrap_or_else(PoisonError::into_inner);
        v.counters = self.counters;
        v.clock_ms = self.last_now;
        v.frames_dropped = self.inbox.dropped();
        v.writes_skipped = self.disk.shared().skipped();
    }

    fn execute(&mut self, e: Effect, now: u64) {
        match e {
            Effect::Send { peer, ctype, body } => match self.plane.as_mut() {
                Some(pl) => match pl.send(&peer, ctype, &body, now) {
                    Ok(()) => {
                        self.counters.sends += 1;
                        if ctype == suspensions::SUSPENSION {
                            self.suspensions.given(&peer, &body);
                        }
                    }
                    Err(_) => self.counters.send_refused += 1,
                },
                None => self.counters.sends_while_down += 1,
            },
            Effect::Admit {
                peer,
                record,
                suspended,
                data,
            } => {
                if let Some(k) = &self.keys {
                    k.admit(&peer);
                }
                if let Some(pl) = self.plane.as_mut() {
                    pl.admit(&peer, &record, suspended, data, now);
                }
                {
                    let mut v = self.view.lock().unwrap_or_else(PoisonError::into_inner);
                    v.admitted.insert(
                        peer,
                        Admitted {
                            hub: record.hub,
                            role: record.role,
                            suspended,
                            lease: data,
                            v4: record.v4,
                        },
                    );
                    v.forgotten.retain(|p| *p != peer);
                }
                // Step 8's hub is the roster's peer now (the join succeeded).
                if self
                    .mirror
                    .try_member
                    .as_ref()
                    .is_some_and(|(h, _)| *h == peer)
                {
                    self.mirror.try_member = None;
                }
                self.mirror.admits.insert(peer, (record, suspended, data));
                // k5-p erases a suspended peer's sessions, without an event, at a machine
                // that is no hub (`Endpoint::set_member`).
                if suspended && self.role != Role::Hub {
                    self.tell_down(&peer);
                }
            }
            Effect::Forget { peer } => {
                if let Some(pl) = self.plane.as_mut() {
                    pl.forget(&peer, now);
                }
                self.mirror.admits.remove(&peer);
                // Step 8's hub forgotten: the wait is over (interface v2.14). The join's
                // principal forgotten: the join session ended, and a new endpoint does
                // not dial it again.
                if self
                    .mirror
                    .try_member
                    .as_ref()
                    .is_some_and(|(h, _)| *h == peer)
                {
                    self.mirror.try_member = None;
                }
                if self
                    .mirror
                    .join
                    .as_ref()
                    .is_some_and(|(_, _, invite, _)| peer[..8] == invite[..] && peer[8..] == [0; 8])
                {
                    self.mirror.join = None;
                    self.mirror.join_hub = None;
                }
                {
                    let mut v = self.view.lock().unwrap_or_else(PoisonError::into_inner);
                    v.admitted.remove(&peer);
                    v.forgotten.retain(|p| *p != peer);
                    if v.forgotten.len() == MAX_FORGOTTEN {
                        v.forgotten.pop_front();
                    }
                    v.forgotten.push_back(peer);
                }
                self.tell_down(&peer);
                if let Some(k) = &self.keys {
                    k.forget(&peer);
                }
            }
            Effect::Roster { epoch, head8 } => {
                if let Some(pl) = self.plane.as_mut() {
                    pl.roster(epoch, head8);
                }
                self.mirror.roster = Some((epoch, head8));
                self.roster_moved = true;
                self.view
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .roster_epoch = Some(epoch);
            }
            Effect::Suspended(on) => {
                if let Some(pl) = self.plane.as_mut() {
                    pl.suspended(on, now);
                }
                self.mirror.suspended = on;
                self.view
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .suspended = on;
            }
            Effect::Frozen(on) => {
                // The alarm shows while the machine is frozen and no longer (control §4.2
                // L253): when the freeze ends, its alarms go.
                let mut v = self.view.lock().unwrap_or_else(PoisonError::into_inner);
                v.frozen = on;
                if !on {
                    v.alarms.retain(|a| !a.starts_with(FORK_ALARM));
                }
            }
            Effect::Invite {
                invite_id,
                join_psk,
            } => {
                if let Some(pl) = self.plane.as_mut() {
                    pl.invite(&invite_id, &join_psk);
                }
                self.mirror.invites.insert(invite_id, join_psk);
            }
            Effect::InviteOver { invite_id } => {
                if let Some(pl) = self.plane.as_mut() {
                    pl.invite_over(&invite_id);
                }
                self.mirror.invites.remove(&invite_id);
            }
            Effect::Write { what, file, bytes } => {
                if file == FileId::Binding {
                    self.binding_held = Some(true);
                }
                self.disk_op(Op::Write { what, file, bytes });
            }
            Effect::Append {
                what,
                file,
                offset,
                bytes,
            } => self.disk_op(Op::Append {
                what,
                file,
                offset,
                bytes,
            }),
            Effect::ReadBack { what, file } => self.disk_op(Op::ReadBack { what, file }),
            // The binding stays on the disk until its keys are promoted: a stop before
            // that leaves it, and the next start is told again that it is applied.
            Effect::Delete {
                what,
                file: FileId::Binding,
            } if self.promote_owed.is_some() => {
                if let Some(o) = self.promote_owed.as_mut() {
                    o.delete = Some(what);
                }
                log::info("binding-kept", &[("why", &"its keys are not promoted yet")]);
            }
            Effect::Delete { what, file } => {
                if file == FileId::Binding {
                    self.binding_held = Some(false);
                }
                self.disk_op(Op::Delete { what, file });
            }
            Effect::Ready { network_id } => {
                self.mirror.ready = Some(network_id);
                // Step 7 passed: the join is over, and its principal goes with its last
                // session (a restarted tunnel does not dial it again).
                self.join_over(now);
                let admitted = self.mirror.admitted();
                if let Some(k) = &self.keys {
                    k.ready(&admitted);
                }
                if let Some(pl) = self.plane.as_mut() {
                    pl.ready(&network_id, &admitted, now);
                }
                {
                    let mut v = self.view.lock().unwrap_or_else(PoisonError::into_inner);
                    v.ready = true;
                    v.network_id = Some(network_id);
                }
                // Next keys that nothing will end, left by a stop or a failed erase.
                self.erase_orphan_keys(now);
            }
            Effect::JoinThrough {
                hub_static,
                hub_kem: _,
                hub_addr,
                invite_id,
                join_psk,
            } => {
                if let Some(pl) = self.plane.as_mut() {
                    pl.join_through(&hub_static, &hub_addr, &invite_id, &join_psk, now);
                }
                self.mirror.join = Some((hub_static, hub_addr, invite_id, join_psk));
                self.mirror.join_hub = None;
            }
            Effect::OwnSuites(suites) => {
                if let Some(pl) = self.plane.as_mut() {
                    pl.own_suites(suites, now);
                }
                self.mirror.own_suites = Some(suites);
            }
            Effect::OwnBinding { epoch, s } => self.own_binding(epoch, &s, now),
            Effect::OwnBindingOver { s } => self.rotation_over(&s, now),
            // Carried out once the step's writes have landed ([`Loop::switch_device`]).
            Effect::OwnDeviceReplaced { peer_id } => self.replaced = Some(peer_id),
            Effect::JoinHub { suites } => {
                if let Some(pl) = self.plane.as_mut() {
                    pl.join_hub(suites, now);
                }
                self.mirror.join_hub = Some(suites);
            }
            Effect::Handshake { peer } => {
                // One ordinary start (K5P §9.1's back-off holds it): with the tunnel
                // down there is no endpoint, and a later one's own wants start it.
                if let Some(pl) = self.plane.as_mut() {
                    pl.handshake(&peer, now);
                }
                self.counters.handshakes_asked += 1;
            }
            Effect::TryAsMember { hub, record } => {
                if let Some(k) = &self.keys {
                    k.admit(&hub);
                }
                if let Some(pl) = self.plane.as_mut() {
                    pl.try_as_member(&hub, &record, now);
                }
                self.counters.tries_as_member += 1;
                self.mirror.try_member = Some((hub, record));
            }
            Effect::Policy { rules, members } => {
                if let Some(pl) = self.plane.as_mut() {
                    pl.policy(&rules, &members, now);
                }
                {
                    let mut v = self.view.lock().unwrap_or_else(PoisonError::into_inner);
                    v.rules = rules.clone();
                    v.policy_members = members.len();
                    v.member_names = member_names(&members);
                }
                self.names_from(&members);
                self.mirror.policy = Some((rules, members));
            }
            Effect::SignNow { with } => self.sign_now(with, now),
            Effect::Answer { id, answer } => {
                self.rotation_answered(id, &answer, now);
                if id == SCHEDULED {
                    match &answer {
                        Answer::Refused(why) => {
                            log::warn("rotation-not-begun", &[("why", why)]);
                        }
                        _ => log::info("rotation-scheduled", &[("by", &"rotate-days")]),
                    }
                    return;
                }
                if self.port.deliver(id, answer) {
                    self.counters.answers += 1;
                } else {
                    self.counters.answers_dropped += 1;
                }
            }
            Effect::Alarm(a) => {
                // A join that stops says so in an alarm (k5-node's joiner): its principal
                // goes with its last session.
                if a.to_string().starts_with(JOIN_STOPPED) {
                    self.join_over(now);
                }
                self.alarm(&a);
            }
            Effect::Status(s) => {
                // A join refused or stopped, as its status says it.
                if s.contains("; join: refused") || s.contains("; join: stopped") {
                    self.join_over(now);
                }
                self.view
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .status = s;
            }
        }
    }

    /// The joiner's join is over (control §9.2 step 7, or a stop): the data loop drops
    /// its principal once no session with it is left, and the mirror forgets the join.
    fn join_over(&mut self, now: u64) {
        let Some((_, _, invite_id, _)) = self.mirror.join.take() else {
            return;
        };
        let mut principal = [0u8; 16];
        principal[..8].copy_from_slice(&invite_id);
        if let Some(pl) = self.plane.as_mut() {
            pl.join_over(&principal, now);
        }
        // k5-p erases the join session without an event: the node is told it is down.
        self.tell_down(&principal);
    }

    /// The machines' names from a `Policy`'s members: rendered, and given to
    /// the names' writer when the block differs from the last one given. A refusal or a
    /// failure is an alarm (and the view says it); the next `Policy` tries again.
    fn names_from(&mut self, members: &[PolicyMember]) {
        let Some(sink) = self.names.clone() else {
            return;
        };
        let entries: Vec<crate::names::Entry> = members
            .iter()
            .map(|m| crate::names::Entry {
                name: crate::tools::name_text(&m.name),
                v4: std::net::Ipv4Addr::from(m.v4),
                v6: std::net::Ipv6Addr::from(m.v6),
            })
            .collect();
        let result = crate::names::render(&entries)
            .map_err(|r| r.to_string())
            .and_then(|block| {
                let same = self
                    .view
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .names
                    .as_ref()
                    == Some(&block);
                if !same {
                    sink.put(&block)?;
                }
                Ok(block)
            });
        let mut v = self.view.lock().unwrap_or_else(PoisonError::into_inner);
        match result {
            Ok(block) => {
                v.names = Some(block);
                v.names_error = None;
            }
            Err(why) => {
                v.names_error = Some(why.clone());
                drop(v);
                self.alarm(&Alarm::Other(format!("names: {why}")));
            }
        }
    }

    /// `k5net rotate` (interface v2.19; control §3.4): the new keys are made and on the
    /// disk beside the current ones, the endpoint answers on them, and only then is the
    /// node given their public halves. A refusal before that is answered here.
    fn rotate(&mut self, id: u64) {
        let now = self.now();
        let Some(k) = self.keys.clone() else {
            self.answer_here(id, "this daemon keeps no key file: nothing to rotate");
            return;
        };
        let (s, ek_s) = match k.begin_rotation() {
            Ok(keys) => keys,
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                self.answer_here(
                    id,
                    "a rotation is pending: one at a time (control 3.4); it ends when it is applied, or withdraw it with k5net rotate --cancel",
                );
                return;
            }
            Err(e) => {
                log::warn("rotation-keys-unwritten", &[("why", &e.to_string())]);
                self.answer_here(
                    id,
                    &format!(
                        "the new keys could not be written to the key file ({e}): nothing begins"
                    ),
                );
                return;
            }
        };
        log::info("rotation-begun", &[("new_static", &hex::encode(&s))]);
        if let (Some(pl), Some(next)) = (self.plane.as_mut(), k.next_keys()) {
            pl.submit_rotation(&next, now);
        }
        self.rotate_asked = Some(id);
        self.feed(Input::Command {
            id,
            cmd: Command::Rotate { s: &s, ek_s: &ek_s },
        });
    }

    /// An answer the node did not give: delivered to the waiting command (the
    /// schedule's to the log).
    fn answer_here(&mut self, id: u64, why: &str) {
        if id == SCHEDULED {
            log::warn("rotation-not-begun", &[("why", &why)]);
            return;
        }
        self.answer(id, Answer::Refused(why.into()));
    }

    /// `answer` delivered to the waiting command.
    fn answer(&mut self, id: u64, answer: Answer) {
        if self.port.deliver(id, answer) {
            self.counters.answers += 1;
        } else {
            self.counters.answers_dropped += 1;
        }
    }

    /// The public static key of next keys that nothing will end (review H3), if the key
    /// file holds such: the node read its binding file at its start and holds no binding
    /// of this machine's own, and the roster does not name them. A stop between the key file's write and the binding's leaves them
    /// (`rotate` writes the keys first), and so does an erase whose write failed. Never
    /// keys the roster names (their binding is applied: erased, the machine would be in
    /// the roster under a key it no longer holds), and nothing while the roster or the
    /// node's binding is unknown.
    fn orphan_keys(&self) -> Option<[u8; 32]> {
        if self.binding_held != Some(false) {
            return None;
        }
        let s = self.keys.as_ref()?.next_keys()?.static_public(&self.p);
        match self.node.static_of(&self.me)? {
            Some(named) if named == s => None,
            _ => Some(s),
        }
    }

    /// Next keys that nothing will end ([`Loop::orphan_keys`]) erased from the endpoint
    /// and the key file: one line in the log, and no alarm (nothing of them left the
    /// machine, or their binding is over). At the node's `Ready`, and for
    /// `k5net rotate --cancel`, where the node would say no binding is pending.
    fn erase_orphan_keys(&mut self, now: u64) {
        let Some(s) = self.orphan_keys() else {
            return;
        };
        if let Some(pl) = self.plane.as_mut() {
            pl.withdraw_rotation(now);
        }
        let erased = self.keys.as_ref().map(|k| k.withdraw_rotation());
        let new_static = hex::encode(&s);
        match erased {
            Some(Err(e)) => log::warn(
                "rotation-keys-unbound",
                &[
                    ("new_static", &new_static),
                    (
                        "did",
                        &"out of memory; the key file leaves them out at its next write",
                    ),
                    ("why", &e.to_string()),
                ],
            ),
            _ => log::info(
                "rotation-keys-unbound",
                &[
                    ("new_static", &new_static),
                    ("did", &"erased: no binding of this machine's names them"),
                ],
            ),
        }
    }

    /// The node's answer to `rotate`: refused, the new keys come out of the key file
    /// and the endpoint (nothing of them left the machine).
    fn rotation_answered(&mut self, id: u64, answer: &Answer, now: u64) {
        if self.rotate_asked != Some(id) {
            return;
        }
        self.rotate_asked = None;
        if matches!(answer, Answer::Refused(_)) {
            self.erase_next_keys(now);
        }
    }

    /// A withdrawn binding is over unapplied (`OwnBindingOver`, control draft 134): its
    /// keys are erased now, and no INIT to the new key is answered from now.
    fn rotation_over(&mut self, s: &[u8; 32], now: u64) {
        log::info("rotation-over", &[("new_static", &hex::encode(s))]);
        self.erase_next_keys(now);
    }

    /// The next keys out of the endpoint and the key file.
    fn erase_next_keys(&mut self, now: u64) {
        if let Some(pl) = self.plane.as_mut() {
            pl.withdraw_rotation(now);
        }
        match self.keys.as_ref().map(|k| k.withdraw_rotation()) {
            Some(Ok(true)) => log::info("rotation-keys-erased", &[("from", &"the key file")]),
            Some(Ok(false)) | None => {}
            Some(Err(e)) => {
                log::warn("rotation-keys-unwritten", &[("why", &e.to_string())]);
                self.alarm(&Alarm::Other(format!(
                    "the withdrawn rotation's keys could not be erased from the key file ({e}): they are no longer answered on and no rotation is pending, but the key file keeps them until its next write, which leaves them out (a start before that erases them)"
                )));
            }
        }
    }

    /// The node says this machine's own binding is applied (`OwnBinding`): the next keys
    /// become the current ones in the key file, then in the endpoint.
    fn own_binding(&mut self, epoch: u64, s: &[u8; 32], now: u64) {
        // Before the node's `Ready`: the binding was applied while the daemon was down.
        let at_start = self.mirror.ready.is_none();
        self.promote(epoch, s, at_start, now);
    }

    /// The next keys made current in the key file, then in the endpoint. A write that
    /// fails is owed ([`Loop::promote_owed`]), tried again after [`PROMOTE_AGAIN_MS`],
    /// and alarmed once; once it is over, the node's delete of its binding file goes.
    fn promote(&mut self, epoch: u64, s: &[u8; 32], at_start: bool, now: u64) {
        match self.keys.as_ref().map(|k| k.promote(s)) {
            // Made current before a stop: the endpoint was made with them.
            Some(Ok(Promoted::Already)) => self.schedule_restart(),
            Some(Ok(Promoted::Now)) => {
                log::info(
                    "rotation-applied",
                    &[
                        ("epoch", &epoch),
                        ("new_static", &hex::encode(s)),
                        ("at_start", &at_start),
                    ],
                );
                if let Some(pl) = self.plane.as_mut() {
                    pl.apply_rotation(epoch, at_start, now);
                }
                self.counters.rotations_applied += 1;
                self.schedule_restart();
            }
            Some(Ok(Promoted::NotHeld)) | None => {
                self.alarm(&Alarm::Other(
                    "the roster names a new static key for this machine that its key file does not hold: no INIT addressed to it can be answered; this machine must be removed and join again".into(),
                ));
            }
            Some(Err(e)) => {
                let again_ms = now.saturating_add(PROMOTE_AGAIN_MS);
                if let Some(o) = self.promote_owed.as_mut() {
                    o.again_ms = again_ms;
                    return;
                }
                log::warn("rotation-keys-unwritten", &[("why", &e.to_string())]);
                self.alarm(&Alarm::Other(format!(
                    "the applied binding's keys could not be made current in the key file ({e}): its binding file is kept; they are tried again every 10 s, and a start does it too"
                )));
                self.promote_owed = Some(Owed {
                    epoch,
                    s: *s,
                    at_start,
                    delete: None,
                    again_ms,
                });
                return;
            }
        }
        if let Some(what) = self.promote_owed.take().and_then(|o| o.delete) {
            self.binding_held = Some(false);
            self.disk_op(Op::Delete {
                what,
                file: FileId::Binding,
            });
        }
    }

    /// This machine's device key is replaced (`OwnDeviceReplaced`, control §3.4) and every
    /// write of the step has landed: the key file is written with the new `peer_id` and
    /// no pair keys or pending static keys (they start again), `device-key-next` is made
    /// `device-key`, the line is logged, and the process ends with
    /// [`crate::run::RESTART_STATUS`], which the units restart as a clean exit. The start
    /// path finishes a promotion a stop cut between the two writes.
    fn switch_device(&mut self, new: PeerId) {
        self.replaced = None;
        let ready = self.next_me == Some(new) && self.sign_dir.is_some() && self.keys.is_some();
        if !ready {
            self.alarm(&Alarm::Other(
                "this machine's device key was replaced, and its next device key or key file is not here: it cannot take up its new identity; it is removed in effect, and joins again".into(),
            ));
            return;
        }
        let keys = self.keys.clone().expect("checked above");
        let dir = self.sign_dir.clone().expect("checked above");
        if let Err(e) = keys.replace_identity(new) {
            log::warn("device-key-unpromoted", &[("why", &e.to_string())]);
            self.alarm(&Alarm::Other(format!(
                "this machine's device key was replaced and its key file could not name its new peer_id ({e}): the next start tries again"
            )));
            return;
        }
        // The key file names the new peer_id: this process is no longer the machine it
        // started as, whether the rename lands or not. The start finishes a promotion
        // cut here (`crate::run`'s `finish_device_promotion`).
        if let Err(e) = promote_next_device_key(&dir) {
            log::warn("device-key-unpromoted", &[("why", &e.to_string())]);
            let what = format!(
                "device key replaced: the key file names {} and the next key's rename failed ({e}): restarting, and the start makes it the device key",
                hex::encode(&new)
            );
            log::info("device-key-replaced", &[("what", &what)]);
            self.exit(crate::run::RESTART_STATUS);
            return;
        }
        let what = format!("device key replaced: restarting as {}", hex::encode(&new));
        log::info("device-key-replaced", &[("what", &what)]);
        self.exit(crate::run::RESTART_STATUS);
    }

    /// Ends the process with `code`, once: after the datagrams the data loop has made
    /// have left it ([`Plane::before_exit`]: the frames this step sent, the sent-first
    /// `ENTRY` and `HEAD` of control §2.4 among them, are sent once and not again).
    fn exit(&mut self, code: i32) {
        if !self.exiting {
            self.exiting = true;
            let now = self.now();
            if let Some(pl) = self.plane.as_mut() {
                pl.before_exit(now);
            }
            (self.exit)(code);
        }
    }

    /// The roster moved and the disk is idle: if this machine's own `peer_id` has left it
    /// and the next device key on the disk (`device-key-next`), made after this start and
    /// so not given at `Start`, is the one the roster now lists, the process ends with
    /// [`crate::run::RESTART_STATUS`]: the start gives that key, and the node says the
    /// replacement there (control §3.4; interface v2.20).
    fn next_not_given(&mut self) {
        if self.replaced.is_some() || self.exiting || self.node.listed(&self.me) != Some(false) {
            return;
        }
        let Some(dir) = self.sign_dir.clone() else {
            return;
        };
        let Ok(public) = crate::tools::rekey::next_device_public(&self.p, &dir) else {
            return;
        };
        let next = k5control::state::peer_id(&self.p, &public);
        if self.next_me == Some(next) || self.node.listed(&next) != Some(true) {
            return;
        }
        let what = format!(
            "this machine's device key was replaced by the next one on its disk ({}), made after this start: restarting so the start takes it",
            hex::encode(&next)
        );
        log::info("device-key-next-not-given", &[("what", &what)]);
        self.exit(crate::run::RESTART_STATUS);
    }

    /// The schedule counts the running time since it last looked; saves it each hour;
    /// and when `rotate-days` has run, with no rotation pending and the node ready,
    /// begins one as `k5net rotate` would. Refused, it is not begun again for an hour.
    fn schedule_tick(&mut self) {
        let now = self.now();
        let pending = self.keys.as_ref().is_some_and(|k| k.rotation_pending());
        let ready = self.mirror.ready.is_some();
        let asked = self.rotate_asked.is_some();
        let Some(sch) = self.schedule.as_mut() else {
            return;
        };
        if let Some(last) = sch.last_ms {
            sch.ran_ms = sch.ran_ms.saturating_add(now.saturating_sub(last));
        }
        sch.last_ms = Some(now);
        if sch.ran_ms.saturating_sub(sch.saved_ms) >= SCHEDULE_SAVE_MS {
            sch.save();
        }
        let words = sch.words(pending);
        let due = sch.ran_ms >= sch.due_ms()
            && !pending
            && ready
            && !asked
            && sch.retry_at_ms.is_none_or(|at| sch.ran_ms >= at);
        if due {
            sch.retry_at_ms = Some(sch.ran_ms + SCHEDULE_SAVE_MS);
        }
        {
            let mut v = self.view.lock().unwrap_or_else(PoisonError::into_inner);
            v.rotation = Some(words);
        }
        if due {
            log::info(
                "rotation-due",
                &[("rotate_days", &sch_days(&self.schedule))],
            );
            self.rotate(SCHEDULED);
        }
    }

    /// A rotation was applied: the schedule counts from zero again.
    fn schedule_restart(&mut self) {
        if let Some(sch) = self.schedule.as_mut() {
            sch.ran_ms = 0;
            sch.retry_at_ms = None;
            sch.save();
        }
    }

    fn alarm(&mut self, a: &Alarm) {
        let text = a.to_string();
        log::warn("node-alarm", &[("alarm", &text)]);
        let mut v = self.view.lock().unwrap_or_else(PoisonError::into_inner);
        if v.alarms.len() == MAX_ALARMS {
            v.alarms.pop_front();
        }
        if a.stops() {
            v.stopped = Some(text.clone());
        }
        v.alarms.push_back(text);
    }

    /// `SignNow`: the key read, lent for one `sign` call, and erased; the call recorded as
    /// an input of its own (the kind of key and the fresh bytes' length), then its
    /// effects carried out in order.
    fn sign_now(&mut self, with: KeyKind, now: u64) {
        let key = match (with, self.sealed_dir.as_deref(), self.sign_dir.as_deref()) {
            (KeyKind::Signer, Some(sealed), _) => read_sealed_key(sealed, with),
            (_, _, Some(dir)) => read_signing_key(dir, with),
            _ => Err(io::Error::new(
                io::ErrorKind::NotFound,
                "no key directory is set",
            )),
        };
        // After the retiring re-root (re-root part 2, control §5.4) the signer's host holds
        // two keys: the one it signs with now and the brand-new one the re-root makes
        // active. The one whose public half the working state names as active is lent.
        let key = match (with, key) {
            (KeyKind::Signer, Ok(k)) => self.signer_key_in_use(k),
            (_, other) => other,
        };
        let key = match key {
            Ok(k) => k,
            Err(e) => {
                self.counters.sign_failed += 1;
                self.alarm(&Alarm::Other(format!(
                    "a signature was asked for with the {with:?} key ({}), and it could not be read ({:?}): nothing was signed",
                    key_name(with),
                    e.kind()
                )));
                // v2.1: the node's pending sign of that kind ends with nothing signed.
                let why = match e.kind() {
                    io::ErrorKind::NotFound => KeyError::Missing,
                    io::ErrorKind::PermissionDenied => KeyError::Mode,
                    other => KeyError::Unreadable(other),
                };
                self.feed(Input::SignFailed { with, why });
                return;
            }
        };
        let mut fresh = OsFresh { drawn: 0 };
        let lent = match with {
            KeyKind::Signer => Key::Signer(&key),
            KeyKind::Device => Key::Device(&key),
        };
        self.counters.signs += 1;
        let effects = self.node.sign(&self.p, Now { ms: now }, lent, &mut fresh);
        let key_len = key.bytes().len();
        drop(key);
        if let Some(r) = self.recorder.as_mut() {
            r.line(&format!(
                "{now} in sign with={with:?} key=<{key_len} bytes> fresh=<{} bytes>",
                fresh.drawn
            ));
            let p = &self.p;
            let hash = |b: &[u8]| hex::encode(&p.hash(&[b"k5net control trace", b])[..16]);
            for e in &effects {
                r.line(&format!("{now} out {}", describe_effect(e, Some(&hash))));
            }
        }
        for e in effects {
            self.counters.effects += 1;
            self.execute(e, now);
        }
    }

    /// The signer key to lend: `current` while the working state names it as active.
    /// Otherwise a next key kept beside it ([`NEXT_SIGNER_KEY`], the retiring re-root's
    /// brand-new key) if that is the active one: kept as files, it takes the current key's
    /// place (the old key overwritten, the change logged). With `signer-key sealed`
    /// systemd keeps the credentials, not this process: the daemon says, in an alarm once
    /// and in `doctor` until it is done, the command that makes the brand-new credential
    /// the signer's (`k5net key --signer --sealed --promote-next`) and that a machine whose
    /// key is no longer active is no longer the signer.
    fn signer_key_in_use(&mut self, current: SigningKey) -> io::Result<SigningKey> {
        let Some(active) = self.node.active_signer_ed() else {
            return Ok(current);
        };
        let ed_of = |p: &P, k: &SigningKey| -> Option<[u8; 32]> {
            let seed: &[u8; 32] = k.bytes().try_into().ok()?;
            k5control::sig::HybridSecret::from_seed(p, seed)
                .ok()
                .map(|s| s.public().ed)
        };
        if ed_of(&self.p, &current) == Some(active) {
            self.signer_stale(None);
            return Ok(current);
        }
        let sealed = self.sealed_dir.is_some();
        let dir = self.sealed_dir.clone().or_else(|| self.sign_dir.clone());
        let read = |dir: &Path| {
            if sealed {
                read_sealed_key_named(dir, NEXT_SIGNER_KEY)
            } else {
                read_key_named(dir, NEXT_SIGNER_KEY, &[0o600], "a key file is mode 0600")
            }
        };
        let next = match dir.as_deref().map(read) {
            Some(Ok(k)) => Some(k),
            Some(Err(e)) if e.kind() == io::ErrorKind::NotFound => None,
            Some(Err(e)) => return Err(e),
            None => None,
        };
        let next = next.filter(|k| ed_of(&self.p, k) == Some(active));
        match (next, dir) {
            (Some(next), Some(dir)) if !sealed => {
                let old = dir.join(key_name(KeyKind::Signer));
                let len = fs::metadata(&old).map(|m| m.len()).unwrap_or(0);
                let destroyed = fs::write(&old, vec![0u8; len as usize])
                    .and_then(|()| fs::rename(dir.join(NEXT_SIGNER_KEY), &old))
                    .and_then(|()| fs::File::open(&dir)?.sync_all());
                match destroyed {
                    Ok(()) => log::warn(
                        "signer-key-retired",
                        &[(
                            "doing",
                            &"the brand-new signer key is active: the moved key is overwritten and gone",
                        )],
                    ),
                    Err(e) => log::warn(
                        "signer-key-retire-failed",
                        &[
                            ("why", &e.to_string()),
                            ("doing", &"signing with the new key"),
                        ],
                    ),
                }
                Ok(next)
            }
            (Some(next), _) => {
                self.signer_stale(Some(SEALED_PROMOTE.to_string()));
                Ok(next)
            }
            (None, _) => {
                if sealed {
                    self.signer_stale(Some(SEALED_PROMOTE.to_string()));
                }
                Ok(current)
            }
        }
    }

    /// Sets what `doctor` says of a sealed signer key that is not the active one, and
    /// raises the alarm the first time.
    fn signer_stale(&mut self, what: Option<String>) {
        let first = what.is_some() && !self.retired_said;
        {
            let mut v = self.view.lock().unwrap_or_else(PoisonError::into_inner);
            v.signer_key_stale = what.clone();
        }
        if first {
            self.retired_said = true;
            self.alarm(&Alarm::Other(what.expect("set")));
        }
    }

    fn disk_op(&mut self, op: Op) {
        self.counters.disk_ops += 1;
        self.disk.submit(op);
    }
}

/// The system's generator, counting what it gave.
struct OsFresh {
    drawn: usize,
}

impl FreshBytes for OsFresh {
    fn fill(&mut self, out: &mut [u8]) {
        if let Err(e) = crate::random::os_random(out) {
            // Nothing may be signed with bytes that are not fresh, and the call can't
            // fail: stop the process.
            log::warn(
                "os-random-failed",
                &[("why", &e.to_string()), ("doing", &"stopping the process")],
            );
            std::process::abort();
        }
        self.drawn += out.len();
    }
}

/// A key file's name in the key directory.
pub fn key_name(k: KeyKind) -> &'static str {
    match k {
        KeyKind::Signer => "signer-key",
        KeyKind::Device => "device-key",
    }
}

/// The version byte a key file begins with (interface v2.5).
pub const KEY_FILE_VERSION: u8 = 1;
/// A key file's length: the version byte and the 32-byte seed (interface v2.5).
pub const KEY_FILE_LEN: usize = 33;

/// Reads a signing key from `dir` (`signer-key` or `device-key`, interface v2.5): the file
/// must be mode 0600 exactly (its owner's alone; any other mode is refused) and exactly
/// [`KEY_FILE_LEN`] bytes, the version byte [`KEY_FILE_VERSION`] and then the key's 32-byte
/// seed (control §1: the seed makes both keys of the hybrid pair,
/// `k5control::sig::HybridSecret::from_seed`). The key lent is the seed's 32 bytes. Any
/// other file is not used: `PermissionDenied` for the mode, `InvalidData` for the length or
/// the version byte, each with a message that says what the file must be. The bytes are
/// erased when the key is dropped.
pub fn read_signing_key(dir: &Path, with: KeyKind) -> io::Result<SigningKey> {
    read_key(
        dir,
        with,
        &[0o600],
        "a key file is mode 0600, its owner's alone",
    )
}

/// What a signer whose sealed key is not the active one is told (re-root part 2): the
/// command that makes the retiring re-root's brand-new credential the signer's, or that
/// this machine is no longer the signer.
pub const SEALED_PROMOTE: &str = "the sealed signer key in use is not the active signer key: if this host made the brand-new key the retiring re-root names, run `sudo k5net key --signer --sealed --promote-next` and restart the signer (`sudo systemctl restart k5net-signer`): the old credential is destroyed and the new one takes its name; otherwise this machine is no longer the signer, and is stopped";

/// The brand-new signer key kept beside the signer's key after `k5net key --signer --next`
/// (re-root part 2: the retiring re-root makes it active), as a file in `keys/` or as a
/// credential of this name.
pub const NEXT_SIGNER_KEY: &str = "signer-key-next";

/// `device-key-next` made `device-key` in `dir` (control §3.4, change `0x04`): renamed
/// over it, and the directory `fsync`ed. The old device key is gone.
pub fn promote_next_device_key(dir: &Path) -> io::Result<()> {
    fs::rename(
        dir.join(NEXT_DEVICE_KEY),
        dir.join(key_name(KeyKind::Device)),
    )?;
    fs::File::open(dir)?.sync_all()
}

/// The device key that replaces this machine's own (control §3.4, change `0x04`), kept
/// beside `device-key` in `keys/` after `k5net key --device --next` until the entry that
/// names it is applied.
pub const NEXT_DEVICE_KEY: &str = "device-key-next";

/// Reads a sealed key (`signer-key sealed`) from `dir`, the credentials directory systemd
/// decrypted it into (`LoadCredentialEncrypted=signer-key:…`): the same form as
/// [`read_signing_key`]'s, the version byte and the 32-byte seed, since the sealed copy
/// is the key file `k5net key` made, encrypted by `systemd-creds encrypt`. Its mode is
/// what systemd gives a credential: 0400 or 0600, the owner's alone; or 0440, as
/// systemd 255 gives it to a service's `User=` (the file and the directory root's, the
/// user let in by an ACL, whose mask is the group bits shown), taken only as
/// [`sealed_key_mode`] says. Any other is refused (`PermissionDenied`), naming the mode
/// and [`SEALED_KEY_RULE`].
pub fn read_sealed_key(dir: &Path, with: KeyKind) -> io::Result<SigningKey> {
    read_sealed_key_named(dir, key_name(with))
}

/// The rule a sealed key's mode is read by ([`sealed_key_mode`]), said when one is refused.
pub const SEALED_KEY_RULE: &str = "a sealed key systemd decrypted is mode 0400, 0600, or 0440 in systemd's credentials directory (0440: the file root's or this user's, its group root's or this process's, and the directory root's or this user's, giving others nothing)";

/// [`read_sealed_key`] for the credential `name` in `dir` ([`NEXT_SIGNER_KEY`]: the
/// brand-new key of the retiring re-root, when sealed).
pub fn read_sealed_key_named(dir: &Path, name: &str) -> io::Result<SigningKey> {
    use std::os::unix::fs::MetadataExt;
    read_key_judged(dir, name, SEALED_KEY_RULE, &|meta| {
        let mode = meta.mode() & 0o777;
        // Only 0440 asks after the directory and the ids: any other mode is judged
        // without them (stat'ed once the file is open).
        if mode != 0o440 {
            return sealed_key_mode(mode, meta.uid(), meta.gid(), 0, 0, 0, 0);
        }
        let d = fs::metadata(dir).map_err(|e| format!("its directory: {e}"))?;
        sealed_key_mode(
            mode,
            meta.uid(),
            meta.gid(),
            d.mode() & 0o777,
            d.uid(),
            k5net_io::process::euid(),
            k5net_io::process::egid(),
        )
    })
}

/// Whether a sealed key's file may be read, from what a `stat` of it and of its
/// directory says (`mode` and `dir_mode` the permission bits alone) and this process's
/// effective ids. 0400 and 0600 are taken: the owner's alone. 0440 is taken as systemd 255
/// hands a credential over to a service's `User=` (the file `root:root` 0440, the
/// directory `root:root` 0550, the user let in by a POSIX ACL whose mask is the group bits
/// shown), and only when all of these hold:
/// 1. the file has no bit for others and none for writing (0440 has neither);
/// 2. its directory gives others nothing (`dir_mode & 0o007 == 0`);
/// 3. the file's owner is root or `euid`, its group root or `egid`, and the directory's
///    owner root or `euid`.
///
/// Any other mode is refused. `Err` says what is wrong, beginning with the mode.
pub fn sealed_key_mode(
    mode: u32,
    uid: u32,
    gid: u32,
    dir_mode: u32,
    dir_uid: u32,
    euid: u32,
    egid: u32,
) -> Result<(), String> {
    let ours = |id: u32, me: u32| id == 0 || id == me;
    if mode == 0o400 || mode == 0o600 {
        return Ok(());
    }
    if mode != 0o440 {
        return Err(format!("mode {mode:o}"));
    }
    if dir_mode & 0o007 != 0 {
        return Err(format!(
            "mode {mode:o}, in a directory of mode {dir_mode:o} that others may enter"
        ));
    }
    if !ours(uid, euid) {
        return Err(format!(
            "mode {mode:o}, owned by uid {uid}, neither root nor this user"
        ));
    }
    if !ours(gid, egid) {
        return Err(format!(
            "mode {mode:o}, of gid {gid}, neither root's nor this process's"
        ));
    }
    if !ours(dir_uid, euid) {
        return Err(format!(
            "mode {mode:o}, in a directory owned by uid {dir_uid}, neither root nor this user"
        ));
    }
    Ok(())
}

fn read_key(dir: &Path, with: KeyKind, modes: &[u32], rule: &str) -> io::Result<SigningKey> {
    read_key_named(dir, key_name(with), modes, rule)
}

/// A key file of `name` in `dir`, by the key file's rules: one of `modes`, the version
/// byte and the 32-byte seed.
pub fn read_key_named(dir: &Path, name: &str, modes: &[u32], rule: &str) -> io::Result<SigningKey> {
    use std::os::unix::fs::PermissionsExt;
    read_key_judged(dir, name, rule, &|meta| {
        let mode = meta.permissions().mode() & 0o777;
        if modes.contains(&mode) {
            Ok(())
        } else {
            Err(format!("mode {mode:o}"))
        }
    })
}

/// A key file of `name` in `dir` whose open file's metadata `judge` takes (`Err`: what is
/// wrong, refused as `PermissionDenied` with `rule`), then the version byte and the
/// 32-byte seed.
fn read_key_judged(
    dir: &Path,
    name: &str,
    rule: &str,
    judge: &dyn Fn(&fs::Metadata) -> Result<(), String>,
) -> io::Result<SigningKey> {
    use std::io::Read as _;
    let path = dir.join(name);
    let f = fs::File::open(&path)?;
    let meta = f.metadata()?;
    if let Err(why) = judge(&meta) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("{name}: {why}; {rule}"),
        ));
    }
    let form = || {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "{name}: a key file is {KEY_FILE_LEN} bytes, the version byte {KEY_FILE_VERSION} and the key's 32-byte seed"
            ),
        )
    };
    if meta.len() != KEY_FILE_LEN as u64 {
        return Err(form());
    }
    let mut b = Zeroizing::new(Vec::with_capacity(KEY_FILE_LEN + 1));
    f.take(KEY_FILE_LEN as u64 + 1).read_to_end(&mut b)?;
    if b.len() != KEY_FILE_LEN || b[0] != KEY_FILE_VERSION {
        return Err(form());
    }
    Ok(SigningKey::new(Zeroizing::new(b[1..].to_vec())))
}

/// Makes the signing key `with` in `dir` from the system's generator (interface v2.5): the
/// directory made 0700 if it is not there, the file created 0600 with `O_EXCL` (never
/// created first and narrowed after), written and `fsync`ed, and the directory `fsync`ed.
/// A file that is already there is never replaced (`AlreadyExists`). Only `k5net key`
/// calls this: a key is made on the machine that uses it and never copied.
pub fn make_signing_key(dir: &Path, with: KeyKind) -> io::Result<()> {
    make_signing_key_named(dir, key_name(with))
}

/// [`make_signing_key`] under the file name `name` ([`NEXT_SIGNER_KEY`]: the brand-new
/// signer key of the retiring re-root).
pub fn make_signing_key_named(dir: &Path, name: &str) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    let mut b = Zeroizing::new([0u8; KEY_FILE_LEN]);
    b[0] = KEY_FILE_VERSION;
    crate::random::os_random(&mut b[1..])?;
    let path = dir.join(name);
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    let written = f.write_all(&b[..]).and_then(|()| f.sync_all());
    if let Err(e) = written {
        // A part of a key is no key: it goes, so the next attempt starts clean.
        drop(f);
        let _ = fs::remove_file(&path);
        return Err(e);
    }
    fs::File::open(dir)?.sync_all()
}

/// The public half of the key `with` in `dir` ([`read_signing_key`]'s rules): Ed25519's 32
/// bytes, then ML-DSA-65's 1,952 (control §1). The secret half is erased here.
pub fn signing_public<P: Provider>(p: &P, dir: &Path, with: KeyKind) -> io::Result<Vec<u8>> {
    let key = read_signing_key(dir, with)?;
    let seed: &[u8; 32] = key
        .bytes()
        .try_into()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "a key's seed is 32 bytes"))?;
    let secret = k5control::sig::HybridSecret::from_seed(p, seed).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{}: the seed made no key pair", key_name(with)),
        )
    })?;
    let public = secret.public();
    let mut out = public.ed.to_vec();
    out.extend_from_slice(&public.mldsa[..]);
    Ok(out)
}

/// This machine's `peer_id` (K5P §2), from its device key file in `dir` (`device-key`,
/// read as [`read_signing_key`] reads it): the key's seed makes the hybrid key pair
/// (control §1), and k5-control's `state::peer_id` hashes its public half. The secret half
/// is dropped (and erased) here.
pub fn device_peer_id<P: Provider>(p: &P, dir: &Path) -> io::Result<PeerId> {
    let key = read_signing_key(dir, KeyKind::Device)?;
    let seed: &[u8; 32] = key
        .bytes()
        .try_into()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "a key's seed is 32 bytes"))?;
    let secret = k5control::sig::HybridSecret::from_seed(p, seed).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "device-key: the seed made no key pair",
        )
    })?;
    Ok(k5control::state::peer_id(p, secret.public()))
}

/// A summary of the counters, for the log and the status.
pub fn summary(v: &NodeView) -> String {
    let c = &v.counters;
    let mut s = String::new();
    let _ = write!(
        s,
        "ready {} stopped {} inputs {} effects {} sends {} refused {} while-down {} disk {} write-failed {} (unlogged {}) skipped {} told-down {} filtered {} frames-dropped {} commands {} answers {} (dropped {}) signs {} (failed {}) tries-as-member {} rules {} policy-members {} alarms {}",
        v.ready,
        v.stopped.is_some(),
        c.inputs,
        c.effects,
        c.sends,
        c.send_refused,
        c.sends_while_down,
        c.disk_ops,
        c.write_failed,
        c.write_failed_unlogged,
        v.writes_skipped,
        c.sessions_told_down,
        c.sessions_filtered,
        v.frames_dropped,
        c.commands,
        c.answers,
        c.answers_dropped,
        c.signs,
        c.sign_failed,
        c.tries_as_member,
        v.rules.len(),
        v.policy_members,
        v.alarms.len()
    );
    s
}
