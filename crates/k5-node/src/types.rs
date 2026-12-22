//! The interface's types (versions 2 to 2.4): what the
//! daemon tells the node ([`Input`]) and what the node tells the daemon to do
//! ([`Effect`]). Their shapes are the ones the daemon was built against.

use std::fmt;
use std::io;

use k5p_crypto::{KEM_EK_LEN, KEY_LEN, Zeroizing};

/// A join key or another 32-byte secret: erased when dropped. The same type as k5-p's.
pub type Secret = Zeroizing<[u8; KEY_LEN]>;

/// A peer, or a join principal (the interface's `PeerId`, which covers both).
pub type PeerId = [u8; 16];

/// The time an input is given at: the continuous clock in milliseconds since the process
/// started, the value k5-p is given (the daemon's clock).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Now {
    /// Milliseconds.
    pub ms: u64,
}

/// What the daemon knows of a join session and the node cannot (interface v2.6; control
/// §9.2 step 2 and `JOIN_WAITING`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JoinFrom {
    /// The static key K5P bound the invite to at CONF (K5P §4.9): `S_i`.
    pub static_key: [u8; 32],
    /// Where the join came from: an IPv4 address as `::ffff:a.b.c.d`.
    pub addr: [u8; 16],
    /// And the port.
    pub port: u16,
}

/// A session's kind: k5-p's `Kind`, copied so the node needn't depend on k5-p. (A door
/// is not a kind: the node knows who is suspended and judges each frame by that.)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionKind {
    /// Data and control frames.
    Normal,
    /// No pair key was used: control frames only.
    Restricted,
    /// Only the lease is out: control frames only.
    ControlOnly,
    /// A joiner's session with a hub.
    Join,
}

/// A write the node asked for. Increasing for each file: `Written` for one means every
/// write of that file up to it is durable (A4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WriteId(pub u64);

/// A read the node asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReadId(pub u64);

/// The node's files (interface §6), each in the state directory under [`FileId::name`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FileId {
    /// The machine's whole saved state. Replaced whole.
    State,
    /// `top`.
    Top,
    /// `est`.
    Est,
    /// One large entry being fetched, appended part by part.
    Fetch([u8; 32]),
    /// The signer only: its record of signed positions.
    SignerRecord,
    /// The signer only: its time.
    SignerTime,
    /// This machine's own binding while it is pending (interface v2.19; control §3.4,
    /// draft 133): what the body says, the body last built and signed, the last answer
    /// and the wait it set, with how much of the wait has run. Deleted when the binding
    /// ends (applied, withdrawn, or the machine removed).
    Binding,
}

/// The prefix of a fetch file's name: every such file is deleted before `Start` (A6).
pub const FETCH_PREFIX: &str = "fetch-";

impl FileId {
    /// Its file's name in the state directory.
    pub fn name(&self) -> String {
        match self {
            FileId::State => "state".into(),
            FileId::Top => "top".into(),
            FileId::Est => "est".into(),
            FileId::Fetch(id) => {
                let mut name = String::from(FETCH_PREFIX);
                for byte in id {
                    name.push_str(&format!("{byte:02x}"));
                }
                name
            }
            FileId::SignerRecord => "signer-record".into(),
            FileId::SignerTime => "signer-time".into(),
            FileId::Binding => "binding".into(),
        }
    }
}

/// Why a read found nothing (A5). A file that reads but fails its version or checksum
/// is the node's own finding, never the daemon's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Missing {
    /// No such file.
    NotFound,
    /// It is there and could not be read (or is larger than the daemon reads).
    Unreadable(io::ErrorKind),
}

/// Where data may go to a peer, by kind of path (the path manager's `Lease`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Lease {
    /// On direct paths.
    pub direct: bool,
    /// On relayed paths.
    pub relayed: bool,
}

/// What k5-p and the data loop need to know of a peer (interface v2 §4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerRecord {
    /// Whether it is a hub.
    pub hub: bool,
    /// Its role (control §3.3); a hub's is the hub role.
    pub role: u8,
    /// Its static X25519 key, `S`.
    pub static_key: [u8; 32],
    /// Its static ML-KEM encapsulation key, `ekS` (k5-p takes exactly `KEM_EK_LEN`
    /// bytes; another length is refused and counted, counted).
    pub kem_key: Box<[u8]>,
    /// Its suites (control §3.3). Version 1 runs one suite for every peer.
    pub suites: u8,
    /// A member's inner addresses; zeros for a hub.
    pub v4: [u8; 4],
    /// A member's inner addresses; zeros for a hub.
    pub v6: [u8; 16],
    /// A hub's addresses.
    pub hub_addr: Option<HubAddr>,
}

/// A hub's roster addresses (control §3.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HubAddr {
    /// IPv4, network order.
    pub addr4: [u8; 4],
    /// Its port.
    pub port4: u16,
    /// IPv6, network order.
    pub addr6: [u8; 16],
    /// Its port.
    pub port6: u16,
}

/// What this process is, from the configuration (A6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Role {
    /// A member.
    Member,
    /// A hub.
    Hub,
    /// The signer.
    Signer,
}

/// Something that happened (interface §3, as ruled).
#[derive(Clone, Copy, Debug)]
pub enum Input<'a> {
    /// The first input: read the disk. Never from the socket; the role is the
    /// configuration's. Every leftover fetch file is deleted before it (A6).
    Start {
        /// What this process is.
        role: Role,
        /// This machine's own `peer_id`, which the daemon derives from its device key
        /// file (v2.4): the node holds no key and cannot.
        me: PeerId,
        /// The `peer_id` of the device key kept beside it for a replacement (interface
        /// v2.20; control §3.4, change `0x04`; `device-key-next`), if there is one.
        next: Option<PeerId>,
    },
    /// Time passed: sent when the deadline is reached, harmless at any other time.
    Tick,
    /// A session became Established. Exactly one for each session, and one
    /// `SessionDown` after it (A2).
    SessionUp {
        /// The peer.
        peer: PeerId,
        /// This machine's index for it.
        session: u32,
        /// Its kind.
        kind: SessionKind,
        /// The PEER's roster epoch and the first 8 bytes of its head (ruling C1, k5-p's
        /// `Event::Established`): at an initiator, this session's RESP payload 2; at a
        /// responder, payload 1 of the last INIT of this peer it answered, kept per peer,
        /// so not necessarily this session's when the peer had two handshakes under way.
        /// Zeros if no payload of the peer was seen.
        roster: (u64, [u8; 8]),
        /// For a `Join` session: whose handshake it was and where it came from (v2.6).
        /// `None` for every other kind.
        join: Option<JoinFrom>,
    },
    /// A session's keys were erased: by k5-p, or by the daemon itself (after `Forget`,
    /// after the `Admit` of a suspension at a machine that is no hub, at `down`).
    SessionDown {
        /// The peer.
        peer: PeerId,
        /// This machine's index for it.
        session: u32,
    },
    /// One control message, whole.
    Frame {
        /// The peer.
        peer: PeerId,
        /// The session it came on.
        session: u32,
        /// Its type.
        ctype: u8,
        /// Its body.
        body: &'a [u8],
    },
    /// A `ReadBack` came back.
    Read {
        /// The read.
        what: ReadId,
        /// The file.
        file: FileId,
        /// The bytes, or why there are none.
        result: Result<&'a [u8], Missing>,
    },
    /// Every write of `file` up to `what` is on stable storage (a `Write`, `Append` or
    /// `Delete`).
    Written {
        /// The write.
        what: WriteId,
        /// The file.
        file: FileId,
    },
    /// A write failed and was not retried (a full disk, `EIO`, a read-only filesystem).
    WriteFailed {
        /// The write.
        what: WriteId,
        /// The file.
        file: FileId,
        /// What the system said.
        why: io::ErrorKind,
    },
    /// v2.1: the daemon could not run a `SignNow` (no key file, or one whose mode is
    /// not 0600). The pending sign of that kind ends; the node does not ask again by
    /// itself.
    SignFailed {
        /// Which key.
        with: KeyKind,
        /// Why.
        why: KeyError,
    },
    /// The daemon is stopping (`SIGTERM`): what the node writes in answer is waited
    /// for, at most 5 s, before the tunnel goes down.
    Shutdown,
    /// The operator, through the local socket: answered in this same call with an
    /// [`Effect::Answer`] of this `id` (ruling A11).
    Command {
        /// The command's number, the daemon's.
        id: u64,
        /// The command.
        cmd: Command<'a>,
    },
    /// The operator's `import` (control §5.1): the control messages of the file the
    /// daemon read (as root, at most the socket's limit of bytes), already joined
    /// by `k5control::file::read` on the socket thread. A file that does not read is
    /// refused there and never reaches the node. Answered in this same call, message by
    /// message, with an [`Effect::Answer`] of this `id`.
    Imported {
        /// The command's number.
        id: u64,
        /// The file's messages, in its order.
        messages: &'a [k5control::file::Message],
    },
}

/// What an `export` names (interface §8's `ObjectName`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportKind {
    /// An entry, by its `entry_id`.
    Entry,
    /// A notice, by its `notice_id`.
    Notice,
    /// A veto.
    Veto,
    /// A held re-root.
    Held,
}

/// An operator's command (interface §8). `import` is not one: the daemon reads the file
/// and gives [`Input::Imported`].
#[derive(Clone, Copy, Debug)]
pub enum Command<'a> {
    /// The node's status.
    Status,
    /// `k5net time settle`: with `None`, what it would do; with the `issued` shown, done
    /// only if that is still the heartbeat shown (ruling A12).
    TimeSettle {
        /// The `issued` the first answer showed.
        confirm: Option<u64>,
    },
    /// Export an object; the answer is the file, which the daemon writes.
    Export {
        /// What kind.
        kind: ExportKind,
        /// Its id.
        id: &'a [u8],
    },
    /// The signer's console: with `None`, what the body is and its `entry_id`; with the
    /// `entry_id` shown, submitted only if the body still has it.
    Submit {
        /// The body.
        body: &'a [u8],
        /// The `entry_id` the first answer showed.
        confirm: Option<[u8; 32]>,
        /// The operator's second, separate yes (interface v2.14; control §3.4): this
        /// body is a hub's binding inside `longest_absence` of another hub's, and it
        /// is meant. True only when the first answer said so and the operator
        /// confirmed that too. Read with `confirm: Some(_)` only.
        hub_guard: bool,
    },
    /// The signer's console: an invite to co-sign.
    CosignInvite {
        /// Its bytes.
        approved: &'a [u8],
    },
    /// Send this to the signer or the hubs.
    Publish {
        /// Its type.
        ctype: u8,
        /// Its body.
        body: &'a [u8],
    },
    /// Join by this line. It holds the join key: the trace writes its length only.
    Join {
        /// The line.
        line: &'a str,
    },
    /// A hub: hold this invite.
    IssueInvite {
        /// The invite.
        invite: &'a [u8],
        /// Its join key.
        join_psk: &'a Secret,
    },
    /// The operator saw the check code: yes or no.
    JoinDecision {
        /// The invite.
        invite_id: [u8; 8],
        /// The answer.
        yes: bool,
    },
    /// `k5net rotate` (interface v2.19; control §3.4): new static keys for this
    /// machine, which the daemon made and keeps on disk beside the current ones. Only
    /// their public halves come here. The node takes the rest from its roster (its
    /// `peer_id`, the `counter` plus one, its `suites`) and its head, builds the
    /// binding, has the device key sign it (`SignNow { with: Device }`), saves it
    /// (`FileId::Binding`) and submits it, and submits again by each answer (draft
    /// 133). Refused while a binding is pending, withdrawn ones included until they are
    /// over: one at a time.
    Rotate {
        /// The new X25519 public key, `S`.
        s: &'a [u8; 32],
        /// The new ML-KEM public key, `ekS`.
        ek_s: &'a [u8; KEM_EK_LEN],
    },
    /// `k5net rotate --cancel` (interface v2.19; control §3.4, draft 134): the pending
    /// binding is withdrawn. `Done` whenever one is pending and not withdrawn yet: from
    /// now nothing is submitted (§8's repeats included), and the mark is kept across a
    /// restart. The new keys are kept until the body can no longer be applied
    /// (`Effect::OwnBindingOver`, in this same step if no live body was sent); if it is
    /// applied first, `OwnBinding`, as any. Refused when none is pending or it is
    /// withdrawn already.
    RotateCancel,
}

/// A command's answer (`Effect::Answer`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Answer {
    /// Taken, or done: what to say.
    Done(String),
    /// Refused: why, and what to do.
    Refused(String),
    /// An export: the file's bytes (the daemon writes them to the operator's path), and
    /// what to say.
    File {
        /// The file.
        bytes: Vec<u8>,
        /// What to say.
        text: String,
    },
}

/// What a disk finding was (interface §7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiskFinding {
    /// Not there, or unreadable.
    Missing(Missing),
    /// There, and failed its version or checksum: the node's finding.
    Corrupt,
    /// A write failed.
    WriteFailed(io::ErrorKind),
}

/// What the node did about it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiskAction {
    /// It started without the file.
    StartedWithout,
    /// It stopped: the daemon stays up with the tunnel down and answers every command
    /// with the alarm (ruling A10).
    Stopped,
    /// It will write again.
    Retrying,
    /// The signer stopped co-signing.
    SignerStopped,
}

/// An alarm (interface §7). The ones whose fields are k5-roster's are given as their
/// words until `k5-node` is wired.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Alarm {
    /// The disk.
    Disk {
        /// Which file.
        file: FileId,
        /// What was found.
        was: DiskFinding,
        /// What the node did.
        did: DiskAction,
    },
    /// Any other, in words. Never secret.
    Other(String),
}

impl Alarm {
    /// Whether it stops the machine (ruling A10).
    pub fn stops(&self) -> bool {
        matches!(
            self,
            Alarm::Disk {
                did: DiskAction::Stopped,
                ..
            }
        )
    }
}

impl fmt::Display for Alarm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Alarm::Disk { file, was, did } => {
                write!(f, "disk: the file {} was {was:?}; {did:?}", file.name())
            }
            Alarm::Other(s) => f.write_str(s),
        }
    }
}

/// One side of a policy rule (control §3.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Party {
    /// Anyone.
    Any,
    /// A role, by its number.
    Role(u8),
    /// One member.
    Member(PeerId),
}

/// A policy rule, decoded by the node (control §3.6): the daemon never parses state bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rule {
    /// Who sends.
    pub from: Party,
    /// To whom.
    pub to: Party,
    /// 0 TCP and UDP (and ICMP echo for the whole range), 1 ICMP echo, 6 TCP, 17 UDP.
    pub proto: u8,
    /// The lowest port.
    pub port_lo: u16,
    /// The highest port.
    pub port_hi: u16,
}

/// A member as the packet policy sees it: a member of the machine's WORKING state
/// (control §4.2). A member on the machine's carried-removal list is not one and is
/// not given (interface v2.9). A suspended member is given (`suspended`); a hub only if
/// it is also a member.
///
/// **Its `name`** (interface v2.18): the state's own field, unchanged (zero-padded), for
/// the machine's names (`<name>.k5net`). What the daemon may rely on: a state
/// is malformed unless every member's name is at least one character of lower-case
/// ASCII letters, digits and hyphen, zero-padded, and no two members share one
/// (control §3.3; k5-control's state check does both), so no space, dot or newline can
/// reach a hosts file. A name beginning or ending with a hyphen, or all digits, is legal
/// in the roster and is given as it is. The node says `Policy` again whenever the list
/// changes, so a renamed member reaches the daemon with the next one.
///
/// **Still to come in v2.9, with the daemon job that reads it:** a field
/// `suspended: bool`, true while a suspension notice is in force against the member on
/// this machine (control §7). Such a member stays in the list (it is a member, and
/// §6's "rules in words" name it), and the policy treats it as policy §4.2 says: every
/// flow entry of a suspended peer is deleted when the state is applied, and it opens
/// none. Until the field exists the daemon reads the same fact from `Admit`'s
/// `suspended` and from `Forget`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyMember {
    /// The member.
    pub peer: PeerId,
    /// Its name in the roster (control §3.3), zero-padded: see above (interface v2.18).
    pub name: [u8; 32],
    /// Its role.
    pub role: u8,
    /// Its inner IPv4 address.
    pub v4: [u8; 4],
    /// Its inner IPv6 address.
    pub v6: [u8; 16],
    /// A suspension notice against it is in force on this machine (control §7;
    /// interface v2.14). It stays a member: it opens no flow, its flows are deleted,
    /// and `may_talk` is false for any pair it is in (policy §4.2).
    pub suspended: bool,
}

/// Why the daemon could not lend a key (v2.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyError {
    /// No such file.
    Missing,
    /// Its mode is not 0600.
    Mode,
    /// It is there and could not be read.
    Unreadable(io::ErrorKind),
}

/// Which key a `SignNow` wants (interface §9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyKind {
    /// The signer's key: the signer only.
    Signer,
    /// The machine's device key.
    Device,
}

/// A signing key's bytes, as the daemon read them for one call: erased when dropped,
/// and never shown (its `Debug` is its length).
pub struct SigningKey(Zeroizing<Vec<u8>>);

impl SigningKey {
    /// A key of these bytes.
    pub fn new(bytes: Zeroizing<Vec<u8>>) -> SigningKey {
        SigningKey(bytes)
    }

    /// Its bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SigningKey(<{} bytes>)", self.0.len())
    }
}

/// The key lent for one [`Node::sign`](crate::Node::sign) call.
#[derive(Clone, Copy, Debug)]
pub enum Key<'a> {
    /// The signer's key.
    Signer(&'a SigningKey),
    /// The device key.
    Device(&'a SigningKey),
}

/// Where the fresh bytes of a signature come from: the operating system's generator.
pub trait FreshBytes {
    /// Fills `out`.
    fn fill(&mut self, out: &mut [u8]);
}

/// Something to do (interface §4, as ruled), carried out in the order given.
///
/// **In the roster's batch of `Admit`s and `Forget`s a step says (what changed in the
/// roster), every [`Forget`](Effect::Forget) comes before any [`Admit`](Effect::Admit)**
/// (interface v2.20): the daemon relies on it. A record that takes another's place with
/// the same static key or addresses (a device-key replacement, control §3.4; a removal
/// and an add reusing the removed member's address, applied in one step) is admitted
/// only after the one it replaces is forgotten. Two `Forget`s stand outside that batch,
/// each for one peer and taking no record's place: the one said at once for a peer's
/// changed answer outside the roster's batch (a suspension's door, `say_now`), and the
/// one for a session with a peer this node never admitted.
pub enum Effect {
    /// Send one control message on the peer's best session that may carry it. A
    /// refusal is dropped and counted.
    Send {
        /// The peer or principal.
        peer: PeerId,
        /// Its type.
        ctype: u8,
        /// Its body.
        body: Vec<u8>,
    },
    /// What the roster says of a peer, and where its data may go.
    Admit {
        /// The peer.
        peer: PeerId,
        /// Its record.
        record: PeerRecord,
        /// A suspension notice is in force against it.
        suspended: bool,
        /// Data by kind of path.
        data: Lease,
    },
    /// This peer is gone: its sessions and pair keys erased now. In the roster's batch,
    /// said before any `Admit` of it (interface v2.20).
    Forget {
        /// The peer.
        peer: PeerId,
    },
    /// What this machine puts in its handshake payloads.
    Roster {
        /// Its epoch.
        epoch: u64,
        /// The first 8 bytes of its head.
        head8: [u8; 8],
    },
    /// This machine is suspended somewhere.
    Suspended(bool),
    /// This machine's log is frozen by a fork proof (control §4.2), or no longer: raised
    /// whenever that changes, by whatever input changed it (an entry or proof that
    /// freezes it, a start that finds a saved freeze, a re-root that ends it on arrival or
    /// at its hold's end). The alarm shows while frozen and no longer (§4.2 L253).
    Frozen(bool),
    /// A hub only: hold this invite for a join session.
    Invite {
        /// The invite.
        invite_id: [u8; 8],
        /// Its key.
        join_psk: Secret,
    },
    /// A hub only: the invite is over.
    InviteOver {
        /// The invite.
        invite_id: [u8; 8],
    },
    /// Replace a file, atomically.
    Write {
        /// The write.
        what: WriteId,
        /// The file.
        file: FileId,
        /// Its new contents.
        bytes: Vec<u8>,
    },
    /// Write these bytes at `offset` (a fetch's part), durable before `Written`.
    Append {
        /// The write.
        what: WriteId,
        /// The file.
        file: FileId,
        /// Where.
        offset: u64,
        /// What.
        bytes: Vec<u8>,
    },
    /// Read a whole file.
    ReadBack {
        /// The read.
        what: ReadId,
        /// The file.
        file: FileId,
    },
    /// Delete a file (and `fsync` the directory), then `Written`.
    Delete {
        /// The write.
        what: WriteId,
        /// The file.
        file: FileId,
    },
    /// The restore is done: every `Admit` of the saved roster has been given. The key
    /// file's pruning and the first connects wait for it (A6).
    Ready {
        /// The network's id, for the endpoint's identity.
        network_id: [u8; 32],
    },
    /// The joiner only: handshake as the invite's principal with that hub
    /// (`join_through`, then a connect on the principal).
    JoinThrough {
        /// The hub's static key.
        hub_static: [u8; 32],
        /// The hub's ML-KEM key (k5-p's join handshake takes none today: kept, unused).
        hub_kem: Box<[u8]>,
        /// The hub's addresses.
        hub_addr: HubAddr,
        /// The invite.
        invite_id: [u8; 8],
        /// Its join key.
        join_psk: Secret,
    },
    /// The joiner only, at §9.2 step 8 (interface v2.14): handshake with this hub AS A
    /// MEMBER, with this machine's own static keys, and keep trying as for an admitted
    /// peer. The record is the hub's own, from `J_NONCE`. The hub answers only once
    /// this machine is in its roster. **The session that comes up is reported with the
    /// kind k5-p gives it, and the first one is restricted:** a joiner holds no roster,
    /// so it is behind the hub and no pair-key exchange runs between them until it is
    /// level (K5P §8.4, draft 105). The node asks for the log on that session; a normal
    /// one follows once it runs and the exchange has run. Ended by `Forget` of that
    /// hub, or by the roster the node gives when the join succeeds.
    TryAsMember {
        /// The hub.
        hub: PeerId,
        /// Its record.
        record: PeerRecord,
    },
    /// Start a handshake with this peer now, if none with it is under way (interface
    /// v2.15). K5P's back-off holds it like any handshake a machine starts for its own
    /// reasons (K5P §9.1): it is the endpoint's ordinary start, never the start by
    /// hand. The peer is one the node has said `Admit` of. Today's one sender is a
    /// machine behind the door: the first time a hub's `HEAD` names a head it does not
    /// hold (control §7, "Back through the door", rule 2), and the first time it sends
    /// a hub the notice against itself (control §7, draft 104).
    Handshake {
        /// The peer.
        peer: PeerId,
    },
    /// The access rules for packets, and the members of the working state they are read
    /// against. Said again whenever either differs from what was last said: a new
    /// entry, a re-root, and (v2.9) a member joining the carried-removal list.
    Policy {
        /// The rules, in order.
        rules: Vec<Rule>,
        /// The members.
        members: Vec<PolicyMember>,
    },
    /// Sign now: the daemon lends that key for one [`Node::sign`](crate::Node::sign) call.
    SignNow {
        /// Which key.
        with: KeyKind,
    },
    /// The answer to the command of this `id`.
    Answer {
        /// The command.
        id: u64,
        /// What it came to.
        answer: Answer,
    },
    /// The suites this machine's own roster record lists (interface v2.16; control §3.3,
    /// K5P §4.1): said after `Start` when the state holds that record, and again each
    /// time an applied state changes the list (this machine's own binding, `0x03`, or a
    /// hub's `0x05` for this machine). K5P lists these from then on. Said before the
    /// `Admit`s of the same step, so a peer is admitted against the list in force.
    OwnSuites(u8),
    /// The joiner only (interface v2.16): `J_NONCE` brought its hub's record, which
    /// lists these suites. Its join handshakes follow K5P §4.1 from now on, with this
    /// list and the machine's own; before it they are in suite 2 (K5P §4.9).
    JoinHub {
        /// The hub's record's suites.
        suites: u8,
    },
    /// This machine's own binding is applied (interface v2.19; control §3.4): the
    /// roster now names the new static keys, `s` among them. Said once, when the state
    /// that applied it is on the disk, or at a start that finds the kept binding
    /// applied. `epoch` is the entry's: K5P initiates with the new key toward a peer
    /// whose last handshake payload showed an epoch at or above it, and the old keys'
    /// 86,400 seconds begin now (K5P §2). At a start the old keys are already gone
    /// (control §3.4), and the daemon only takes the new ones up.
    OwnBinding {
        /// The entry's epoch.
        epoch: u64,
        /// The new static key the roster names.
        s: [u8; 32],
    },
    /// A withdrawn binding is over without being applied (interface v2.19; control
    /// §3.4, draft 134): its body can no longer be applied (none live was sent, or the
    /// head moved to an entry that is not it). The daemon erases the new private keys
    /// now and has K5P answer no INIT addressed to the new key; until this, it keeps
    /// both. Said once; the file's `Delete` follows it.
    OwnBindingOver {
        /// The new static key the withdrawn binding named.
        s: [u8; 32],
    },
    /// This machine's device key is replaced (interface v2.20; control §3.4, change
    /// `0x04`): its own `peer_id` is not in the roster and the next device key's, given at
    /// `Start`, is. The daemon makes that key its device key and the key file's `peer_id`
    /// this one (no pair keys: they start again), then starts again as that machine. **It
    /// ends its process for that only once what this step sent has left the machine, or
    /// after 2 seconds** (control §2.4, "What 'sends' means here", and §3.4, draft 145):
    /// the entry and the `HEAD` sent each peer are `Send`s of this step, before the
    /// `Forget`s and before this effect. The erasing does not wait for them. Said
    /// once in the step the state that applied it is on the disk, LAST in that step, and
    /// at every start that finds it so (before that step's `Admit`s), until the daemon's
    /// promotion ends it. If the replacement names a key this machine does not hold, an
    /// alarm says so instead, at the apply only: a machine that was down then starts as a
    /// removed machine without those words, and so does one whose step applied several
    /// entries, one of which changed the new record again.
    OwnDeviceReplaced {
        /// The new `peer_id`.
        peer_id: PeerId,
    },
    /// For the status, `doctor` and the log. Never secret.
    Alarm(Alarm),
    /// The node's status now, for `k5net status`.
    Status(String),
}

impl fmt::Debug for Effect {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never a body's bytes and never a join key: a trace must be safe to keep.
        match self {
            Effect::Send { peer, ctype, body } => {
                write!(
                    f,
                    "Send {{ peer: {}, ctype: {ctype:#04x}, {} bytes }}",
                    hex8(peer),
                    body.len()
                )
            }
            Effect::Admit {
                peer,
                suspended,
                data,
                ..
            } => write!(
                f,
                "Admit {{ peer: {}, suspended: {suspended}, direct: {}, relayed: {} }}",
                hex8(peer),
                data.direct,
                data.relayed
            ),
            Effect::Forget { peer } => write!(f, "Forget {{ peer: {} }}", hex8(peer)),
            Effect::Roster { epoch, head8 } => {
                write!(f, "Roster {{ epoch: {epoch}, head8: {} }}", hex8(head8))
            }
            Effect::Suspended(yes) => write!(f, "Suspended({yes})"),
            Effect::Frozen(yes) => write!(f, "Frozen({yes})"),
            Effect::Invite { invite_id, .. } => write!(f, "Invite {{ {} }}", hex8(invite_id)),
            Effect::InviteOver { invite_id } => write!(f, "InviteOver {{ {} }}", hex8(invite_id)),
            Effect::Write { what, file, bytes } => {
                write!(
                    f,
                    "Write {{ {}, {}, {} bytes }}",
                    what.0,
                    file.name(),
                    bytes.len()
                )
            }
            Effect::Append {
                what,
                file,
                offset,
                bytes,
            } => write!(
                f,
                "Append {{ {}, {}, at {offset}, {} bytes }}",
                what.0,
                file.name(),
                bytes.len()
            ),
            Effect::ReadBack { what, file } => {
                write!(f, "ReadBack {{ {}, {} }}", what.0, file.name())
            }
            Effect::Delete { what, file } => write!(f, "Delete {{ {}, {} }}", what.0, file.name()),
            Effect::Ready { network_id } => write!(f, "Ready {{ network: {} }}", hex8(network_id)),
            Effect::TryAsMember { hub, .. } => write!(f, "TryAsMember {{ {} }}", hex8(hub)),
            Effect::Handshake { peer } => write!(f, "Handshake {{ {} }}", hex8(peer)),
            Effect::JoinThrough { invite_id, .. } => {
                write!(f, "JoinThrough {{ {} }}", hex8(invite_id))
            }
            Effect::Policy { rules, members } => {
                write!(
                    f,
                    "Policy {{ {} rules, {} members }}",
                    rules.len(),
                    members.len()
                )
            }
            Effect::SignNow { with } => write!(f, "SignNow {{ {with:?} }}"),
            Effect::Answer { id, answer } => write!(f, "Answer {{ {id}, {answer:?} }}"),
            Effect::OwnSuites(suites) => write!(f, "OwnSuites({suites})"),
            Effect::OwnBinding { epoch, s } => {
                write!(f, "OwnBinding {{ epoch: {epoch}, s: {} }}", hex8(s))
            }
            Effect::OwnBindingOver { s } => write!(f, "OwnBindingOver {{ s: {} }}", hex8(s)),
            Effect::OwnDeviceReplaced { peer_id } => {
                write!(f, "OwnDeviceReplaced {{ {} }}", hex8(peer_id))
            }
            Effect::JoinHub { suites } => write!(f, "JoinHub {{ suites: {suites} }}"),
            Effect::Alarm(alarm) => write!(f, "Alarm({alarm})"),
            Effect::Status(text) => write!(f, "Status({text:?})"),
        }
    }
}

/// The first 8 bytes of an id in hex: enough to tell peers apart in a trace.
fn hex8(bytes: &[u8]) -> String {
    bytes.iter().take(8).map(|b| format!("{b:02x}")).collect()
}
