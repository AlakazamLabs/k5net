//! The node: slice 1, a member's (and the `Admit` half of a hub's), and slice 2a, the
//! log on the wire as far as catching up in order.
//!
//! Slice 2a (control §4.1 step 1, §8.1, §8.2): a `HEAD` on every session when it is up
//! and every 60 seconds with a hub; a higher epoch seen (a `HEAD`, a handshake payload,
//! a heartbeat) asks for the entries above the head, of that sender and of every hub
//! there is a session with, with §8's retries; `GET_ENTRIES` is answered; entries that
//! arrive while a state write is out wait their turn; each session may cause 20
//! signature verifications a second.
//!
//! What it does today: starts from its files; says who is admitted and how, and says
//! it again only when an answer changes; takes heartbeats, saves the newest and hands
//! it on; re-arms after a start (control §6.3 rule 7) and treats the machine as Fresh
//! only once the new `est` is on disk; applies the next entry on its chain and acts on
//! it only once the state is on disk; keeps the door's two tables. Everything else an
//! input can ask for is counted as "for later" and changes nothing.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use k5control::apply::apply;
use k5control::entry::{CHANGE_REROOT, Change, SignedEntry};
use k5control::file::{self, MAX_ENTRY, Message};
use k5control::frames::{Frame, Session, carried_on};
use k5control::objects::{Heartbeat, Invite, Notice, Pass};
use k5control::policy;
use k5control::sig::{HYBRID_SIG_LEN, hybrid_verify};
use k5control::state::{MEMBER_LEN, State, peer_id};
use k5p_crypto::{Provider, Zeroizing};
use k5roster::admit::{Admit, changes};
use k5roster::fetch::{Do, Fetches, PART};
use k5roster::log::Outcome;
use k5roster::notice::{Noted, NoticeRefusal};
use k5roster::reroot::{Did, Machine};
use k5roster::time::{HeartbeatRefusal, Timed};
use k5signer::{Code, Event, Signer, Via};

use crate::files::{self, Top};

mod binding;
mod device;
mod issuer;
mod joiner;
use crate::types::{
    Alarm, Answer, Command, DiskAction, DiskFinding, Effect, ExportKind, FileId, FreshBytes,
    HubAddr, Input, JoinFrom, Key, KeyKind, Lease, Missing, Now, Party, PeerId, PeerRecord,
    PolicyMember, ReadId, Role, Rule, Secret, SessionKind, WriteId,
};

/// The most other notices against one suspended machine whose ids are remembered
/// ([`Node::other_notices`]): with the one in force they are the 16 that one reinstate
/// can list (control §2.3, `0x08`).
const MAX_OTHER_NOTICES: usize = 15;
/// A round of the signer's `TIME` asks is evaluated after this many seconds, or when
/// every hub in the list has answered (control §5.2).
const TIME_WAIT: u64 = 10;
/// With too few answers the signer asks again this long after the evaluation.
const TIME_AGAIN: u64 = 60;
/// More seconds than this since the node's clock last ran: its timers did not run
/// (the machine slept, or the process was stopped), and what fell due meanwhile is done
/// once ([`Node::advance`]). Twice the longest period this node sends by (60 seconds),
/// so that a tick that is merely late is still run second by second.
const SLEPT_SECS: u64 = 120;
/// `est` is written this often, in seconds of the machine's clock (control §6.3).
pub const EST_EVERY: u64 = 60;
/// A write that failed is made again after this many seconds, or at the file's next
/// change, whichever is first (interface §6.1 rule 3).
pub const WRITE_AGAIN: u64 = 10;
/// The role of the signer's machine (control §3.3): it has sessions with hubs only.
pub const SIGNER_ROLE: u8 = 5;

/// A session with a hub exchanges `HEAD`s this often, in seconds (control §4.1 step 1).
/// Sent at the clock's multiples of it, with the `est` write.
pub const HEAD_EVERY: u64 = 60;
/// How many entries one `GET_ENTRIES` asks for, and the most one is answered with
/// (control §8.1).
pub const ASK_COUNT: u16 = 64;
/// How long a pass waits for the entries up to its `head` (control §10 step 2, draft
/// 95): refused 600 seconds after it arrived.
pub const PASS_WAIT: u64 = 600;
/// A request with no answer is sent again after these seconds, one after the other, and
/// then abandoned until the next trigger (control §8). It is abandoned when the last
/// wait has run once more with no answer.
pub const RETRY_AFTER: [u64; 3] = [1, 2, 4];
/// A re-root a peer's `HEAD` named and this machine asked for is taken as not given
/// after this many seconds (the waits of control §8, one after the other).
pub const REROOT_WAIT: u64 = 7;
/// When that ask is sent again, in seconds after it (control §8, draft 97: 1 and 2
/// seconds one after the other; at 7 it is counted as not given).
const REROOT_AGAIN: [u64; 2] = [1, 3];
/// How many such re-roots are waited for at once.
pub const MAX_REROOTS_ASKED: usize = 16;
/// A hub holds at most this many live invites (control §9.1).
pub const MAX_INVITES: usize = 64;
/// And remembers the nonces of this many invites that ended (draft 63).
pub const ENDED_NONCES: usize = 64;
/// A bound invite lives this many seconds without a decision, and this many after a yes.
pub const INVITE_BOUND: u64 = 600;
/// A machine that passes a request on toward the signer remembers where it came from for
/// this many seconds (control §8.1, draft 62).
pub const RESULT_WAIT: u64 = 60;
/// And at most this many such pairs: past it the oldest is forgotten, and counted.
pub const MAX_PAIRS: usize = 64;
/// How many results of this machine's own requests are kept for the operator's status.
pub const MAX_RESULTS: usize = 16;
/// `GET_PART` is answered with at most this many parts (1 MiB) a second per session
/// (control §8.2).
pub const PARTS_A_SECOND: u32 = 32;
/// `GET_ENTRIES` is answered with at most this many entries a second per session
/// (control §8.2).
pub const ANSWERS_A_SECOND: u32 = 64;
/// Each session may cause this many signature verifications a second, in a bucket this
/// deep (control §8.2); what the machine asked for is outside it.
pub const VERIFIES_A_SECOND: u32 = 20;
/// The bucket's depth.
pub const VERIFIES_DEEP: u32 = 40;
/// Entries that wait for a state write, at most; past it one is dropped and counted
/// (it is asked for again).
pub const MAX_WAITING: usize = 256;

const HEAD: u8 = 0x10;
const GET_ENTRIES: u8 = 0x11;
const FORK_PROOF: u8 = 0x14;
const HEARTBEAT: u8 = 0x13;
const ENTRY: u8 = 0x12;
const ENTRY_BIG: u8 = 0x26;
/// A veto or a signer's objection.
const OBJECTION: u8 = 0x1A;
const GET_HELD: u8 = 0x25;
const HELD_END: u8 = 0x2B;
/// `GET_PART` and `ENTRY_PART`, told apart by their first byte.
const ENTRY_PART: u8 = 0x27;
const SUSPENSION: u8 = 0x15;
const PASS: u8 = 0x16;
/// The signer's ask for time, and a hub's report (control §5.2).
const TIME: u8 = 0x1F;
/// A body for the signer, and its result (control §8.1).
const SUBMIT: u8 = 0x17;
const SUBMIT_RESULT: u8 = 0x18;
/// An invite for the signer's co-signature, and its result.
const INVITE_SIGN: u8 = 0x29;
const INVITE_SIGNED: u8 = 0x2A;
/// An invite for a hub to hold (control §9.1); its answer is `INVITE_RESULT`.
const INVITE: u8 = 0x19;
/// The role of an admin machine.
const ADMIN_ROLE: u8 = 1;
/// The join's frames between a hub and the issuer (control §9.2).
const JOIN_WAITING: u8 = 0x1B;
const JOIN_NONCE: u8 = 0x1C;
const JOIN_REVEAL: u8 = 0x1D;
const JOIN_DECISION: u8 = 0x1E;
/// An issuer ends its invite that is not yet bound (control §9.1 "Withdrawing").
const INVITE_END: u8 = 0x2C;
const INVITE_RESULT: u8 = 0x28;
/// And between a hub and the joiner.
const J_HELLO: u8 = 0x20;
const J_NONCE: u8 = 0x21;
const J_REVEAL: u8 = 0x22;
const J_DONE: u8 = 0x23;
const J_REFUSED: u8 = 0x24;

/// What the node has counted. Never an error to the daemon: a frame that is malformed,
/// refused, or not handled yet is dropped and counted (interface §7).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    /// Inputs before `Start`, or after the node stopped.
    pub not_running: u64,
    /// This machine's own binding submitted toward the signer, each time (control §3.4,
    /// draft 133).
    pub bindings_submitted: u64,
    /// Frames on a session that was never announced, or whose peer the node does not admit.
    pub no_session: u64,
    /// Frames that a later slice handles: dropped whole, nothing changed.
    pub for_later: u64,
    /// Frames dropped at the door (control §7).
    pub door_dropped: u64,
    /// Behind the door: a hub's `HEAD` named, a first time, a head this machine does not
    /// hold, and a handshake with that hub was asked for (control §7, rule 2).
    pub door_first_heads: u64,
    /// Behind the door: an ask for entries was opened on a session (rule 2: once on
    /// each session that became Established after the head was first named).
    pub door_asks: u64,
    /// Behind the door: the notice against this machine was sent to a hub a first time,
    /// and a handshake with that hub was asked for (control §7, draft 104).
    pub own_notice_handshakes: u64,
    /// Heartbeats refused (control §6.2), those that only counted toward a re-arm among them.
    pub heartbeats_refused: u64,
    /// Heartbeats accepted.
    pub heartbeats_accepted: u64,
    /// Re-arms (control §6.3 rule 7).
    pub rearms: u64,
    /// Entries applied as the next on the chain.
    pub entries_applied: u64,
    /// Entries refused.
    pub entries_refused: u64,
    /// Valid entries not kept for a limit of control §4.1 (a third body for one
    /// position, a ninth branch, a branch past its length).
    pub entries_not_kept: u64,
    /// Frames whose body does not decode.
    pub malformed: u64,
    /// The clock went back.
    pub clock_back: u64,
    /// Writes that failed.
    pub write_failures: u64,
    /// `HEAD`s taken.
    pub heads_in: u64,
    /// `GET_ENTRIES` sent, the repeats among them.
    pub asks_sent: u64,
    /// Catch-ups abandoned after the retries (control §8.2: "try again at the next
    /// trigger").
    pub asks_abandoned: u64,
    /// Entries sent in answer to `GET_ENTRIES`.
    pub entries_given: u64,
    /// `GET_ENTRIES` not answered, or answered in part: the session's 64 a second were
    /// used, or a state write was out.
    pub answers_held_back: u64,
    /// Entries this machine holds already: dropped before any signature is verified.
    pub entries_held: u64,
    /// Signed frames dropped because their session's verifications were used up.
    pub over_bucket: u64,
    /// Entries dropped because 256 already waited for the disk.
    pub queue_full: u64,
    /// Asks by name: the steps of a walk back (control §4.1).
    pub walk_asks: u64,
    /// The times this machine froze on a fork proof.
    pub freezes: u64,
    /// `ENTRY` frames dropped by a frozen machine past 64 a second on a session.
    pub frozen_limited: u64,
    /// Notices this machine holds already, dropped before any signature was verified.
    pub notices_held: u64,
    /// Notices acted on: the target is out from then.
    pub notices_acted: u64,
    /// Notices of an epoch above the last re-root's, kept in memory.
    pub notices_kept: u64,
    /// Notices refused.
    pub notices_refused: u64,
    /// Kept notices dropped (600 seconds, or a re-root that does not make them good).
    pub notices_dropped: u64,
    /// Passes accepted.
    pub passes_accepted: u64,
    /// Passes refused, and passes seen before (dropped before any signature).
    pub passes_refused: u64,
    /// Passes taken from a file by this machine as their holder (control §10).
    pub own_passes_taken: u64,
    /// Passes in a file that this machine, their holder, judged and refused (control
    /// §10, draft 108): "neither held nor presented".
    pub own_passes_refused: u64,
    /// Pass files refused before any step: the file's one message is not a pass that
    /// decodes (control §10, "The holder's side"). The holder's own count, beside the
    /// one above and not in it: no step refused such a file, and it is no frame, so it
    /// is not among the malformed frames either.
    pub own_pass_files_refused: u64,
    /// `PASS` frames this machine sent as a holder.
    pub own_passes_presented: u64,
    /// Passes of its own it let go: their time ran out, or a re-root was accepted.
    pub own_passes_gone: u64,
    /// Of those: refused at §10's step 5, a pass that does not name this machine.
    pub passes_not_named: u64,
    /// Passes that waited while their `head` was fetched from their holder (§10 step
    /// 2, draft 95): each time one began to wait.
    pub passes_waited: u64,
    /// `J_HELLO` frames that passed the hub's checks and went to the issuer.
    pub join_hellos: u64,
    /// `J_HELLO` frames answered `J_REFUSED` 4: the record's `S` is not the bound one.
    pub join_not_this_invite: u64,
    /// `J_HELLO` frames answered `J_REFUSED` 3: malformed, or failing a check.
    pub join_malformed: u64,
    /// Other frames of a join dropped: no such invite, not from its issuer, out of
    /// order, or not a frame a join session carries.
    pub join_dropped: u64,
    /// `J_DONE` sent.
    pub joins_done: u64,
    /// A join session the daemon gave no key and address for (interface v2.6).
    pub join_no_key: u64,
    /// `INVITE` frames held (`INVITE_RESULT` 0).
    pub invites_held: u64,
    /// `INVITE` frames refused with a code, or dropped at a machine that is no hub.
    pub invites_refused: u64,
    /// Invites that ended: their time ran out, or their add entry was accepted.
    pub invites_ended: u64,
    /// Join frames on the wrong kind of session (control §9.2): dropped, the session
    /// stays.
    pub join_wrong_session: u64,
    /// Results (`SUBMIT_RESULT`, `INVITE_SIGNED`) whose code the table does not list:
    /// a refusal, handled as any result and passed on unchanged (control §8.1).
    pub result_codes_unlisted: u64,
    /// Requests of its own sent again under control §8 (draft 97): a `SUBMIT`, an
    /// `INVITE_SIGN`, an `INVITE`, an `INVITE_END`, or the ask for a named re-root.
    pub requests_again: u64,
    /// Frames a restricted or a control-only session does not carry (control §8.1's last
    /// column): dropped, the session stays.
    pub not_carried: u64,
    /// Frames the signer's machine does not take (slice 5): it admits no
    /// member, so a notice, a pass, a heartbeat handed back, a result or an invite has
    /// nothing to act on there. Dropped, the session stays.
    pub signer_dropped: u64,
    /// The signer's catch-up after a start was done (control §5.1): from there it signs.
    pub signer_caught_up: u64,
    /// Times the end of a hub's `GET_HELD` answer came and the answer was whole, at the
    /// signer (control §5.1).
    pub signer_answers_whole: u64,
    /// A hub's third head that came to nothing: the signer ignores it for 600 seconds.
    pub signer_hubs_ignored: u64,
    /// Heartbeats the signer signed and sent to its hubs.
    pub heartbeats_signed: u64,
    /// Submissions the signer co-signed and published (control §5.1).
    pub submissions_cosigned: u64,
    /// Submissions answered with the co-signature stored before, byte for byte.
    pub submissions_again: u64,
    /// Submissions the signer refused, by its rules or because its disk or its key
    /// failed.
    pub submissions_refused: u64,
    /// This machine stopped being the signer (control §5.2, draft 79).
    pub signer_stopped: u64,
    /// This machine holds the key a re-root made active and took it up: it became the
    /// signer with that key and began its catch-up again (control §5.2, drafts 126 and
    /// 127).
    pub signer_took_key: u64,
    /// Invites the signer co-signed, and those it refused (control §9.1).
    pub invites_cosigned: u64,
    /// See `invites_cosigned`.
    pub invites_not_cosigned: u64,
    /// Heartbeats that fell due and were skipped: no key could be lent.
    pub heartbeats_skipped: u64,
    /// `TIME` asks the signer sent, and the reports it took.
    pub time_asks: u64,
    /// See `time_asks`.
    pub time_reports_in: u64,
    /// Evaluations of the hubs' reports, and those that moved the signer's time.
    pub time_evals: u64,
    /// See `time_evals`.
    pub time_sets: u64,
    /// Requests (`SUBMIT`, `INVITE_SIGN`) passed on toward the signer.
    pub requests_passed: u64,
    /// Requests dropped: nowhere to pass them on (a hub with no session with the
    /// signer's machine; another machine with no session with a hub).
    pub requests_dropped: u64,
    /// Pairs forgotten because 64 were remembered already.
    pub pairs_forgotten: u64,
    /// Results given to the peers remembered for their id.
    pub results_passed: u64,
    /// Results dropped: from a peer this machine sends no requests to, or matching no
    /// pair.
    pub results_dropped: u64,
    /// `TIME` asks from the signer's machine answered with a report.
    pub time_reports: u64,
    /// `TIME` frames not answered: not from the signer's machine, this machine is no
    /// hub, it holds no heartbeat, or (a report) this machine is not the signer.
    pub time_dropped: u64,
    /// `GET_HELD` asks sent from behind the door (control §7, draft 147), each repeat
    /// among them.
    pub door_get_helds: u64,
    /// `GET_HELD` asks sent after a hold ended.
    pub held_asks: u64,
    /// `GET_HELD` asks answered.
    pub held_answers: u64,
    /// `HELD_END` frames whose nonce this machine did not send to that peer since the
    /// hold ended: dropped.
    pub held_ends_dropped: u64,
    /// `HELD_END` frames taken whose answer was not whole when they came.
    pub held_ends_open: u64,
    /// Hubs' answers that became whole.
    pub held_ends_whole: u64,
    /// Held re-roots applied after their hold and the hubs' answers.
    pub held_applied: u64,
    /// Vetoes and signer's objections saved and passed on.
    pub objections_kept: u64,
    /// Vetoes and objections that changed nothing.
    pub objections_not_taken: u64,
    /// Held re-roots dropped for good (a veto, or a signer's objection).
    pub held_dropped: u64,
    /// Re-roots held, each passed on once.
    pub reroots_held: u64,
    /// Re-roots asked for by name because a peer's `HEAD` named them.
    pub reroot_asks: u64,
    /// Those that the peer did not give.
    pub reroots_unfetched: u64,
    /// Re-root conflict alarms raised.
    pub conflicts: u64,
    /// Entries a peer gave in a walk back, dropped when its last session ended.
    pub walk_dropped: u64,
    /// `ENTRY_BIG` frames that announced an entry this machine wanted or was fetching.
    pub big_announced: u64,
    /// `GET_PART` asks sent.
    pub parts_asked: u64,
    /// Parts taken and written to a fetch's file.
    pub parts_taken: u64,
    /// Parts not taken: nobody asked for them.
    pub parts_dropped: u64,
    /// Parts not taken that are a miss against their sender, and asks with no part in
    /// 5 seconds.
    pub part_misses: u64,
    /// Peers barred from anything large for 600 seconds.
    pub fetch_bars: u64,
    /// Large entries whose joined bytes hashed to their id and were treated as an
    /// `ENTRY`.
    pub fetches_done: u64,
    /// Fetches given up or deleted for a mismatch.
    pub fetches_deleted: u64,
    /// `ENTRY_PART` frames sent in answer to `GET_PART`.
    pub parts_given: u64,
    /// Sessions the daemon reported with a peer this node had not admitted: nothing
    /// kept, the alarm raised, `Forget` said.
    pub sessions_refused: u64,
    /// `GET_PART` asks not answered: over the rate, not a large entry it holds, or an
    /// offset past its end.
    pub parts_refused: u64,
}

/// Whether a member has that name or one of those addresses: a name, an IPv4 address
/// and an IPv6 /64 are each one member's own (control §3.3).
fn taken(m: &k5control::state::Member, name: &[u8; 32], v4: &[u8; 4], v6: &[u8; 16]) -> bool {
    &m.name == name || &m.v4 == v4 || m.v6[..8] == v6[..8]
}

/// An invite a hub holds (control §9.1): what it gives, and its life.
struct HeldInvite {
    invite_id: [u8; 8],
    nonce: [u8; 16],
    name: [u8; 32],
    v4: [u8; 4],
    v6: [u8; 16],
    /// The node's second at which it ends.
    ends: u64,
    /// A join session of its principal came up: K5P bound it to this static key at CONF,
    /// and the join came from this address.
    bound: Option<JoinFrom>,
    /// What the invite gives besides (for `J_NONCE`), and who issued it.
    role: u8,
    issuer: PeerId,
    /// The head's epoch when it was held: its add entry is above it.
    since: u64,
    /// The `J_HELLO` that passed the hub's checks and went to the issuer.
    hello: Option<Vec<u8>>,
    /// Whose record it proposed: its `peer_id` and static key.
    proposed: Option<(PeerId, [u8; 32])>,
    /// The `J_NONCE` body made from the issuer's `JOIN_NONCE`.
    j_nonce: Option<Vec<u8>>,
}

/// How an invite ended.
enum Over {
    /// Its time ran out, or its name or addresses were taken by another's entry.
    Ended,
    /// Its issuer withdrew it (`INVITE_END`).
    Withdrawn,
    /// The issuer said no.
    No,
    /// Its add entry was accepted, at this epoch.
    Added(u64),
}

/// An invite's principal: `invite_id ‖ 0x00 × 8` (K5P §4.4).
fn principal(invite_id: &[u8; 8]) -> PeerId {
    let mut peer = [0u8; 16];
    peer[..8].copy_from_slice(invite_id);
    peer
}

/// What a request for the signer is known by (control §8.1): the `entry_id` of a
/// `SUBMIT`'s body, or the `invite_id` of an `INVITE_SIGN`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RequestId {
    Entry([u8; 32]),
    Invite([u8; 8]),
}

/// What a request this machine made is, for sending it again (control §8, draft 97).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AgainOf {
    /// A `SUBMIT` or an `INVITE_SIGN` of its own, by its id.
    Request(RequestId),
    /// An `INVITE` it issued.
    Invite([u8; 8]),
    /// An `INVITE_END` it sent.
    InviteEnd([u8; 8]),
}

/// What a machine behind the door remembers of one hub (control §7, "Back through the
/// door", rule 2). In memory only: after a restart the next `HEAD` is a first time.
struct DoorHead {
    /// The head that hub's `HEAD` last named, a first time, that this machine did not
    /// hold: "one head for each hub, the last so named".
    head: [u8; 32],
    /// The sessions with that hub at that moment. Nothing is asked on one of them: "a
    /// hub that has just ended the suspension has erased its end of it".
    before: BTreeSet<u32>,
    /// The sessions it has asked on: "once on each such session".
    asked: BTreeSet<u32>,
    /// An ask is open on the newest of them: the steps that follow it (a walk back, a
    /// re-root by name) may go to that hub. Closed by the hub's next session.
    open: bool,
}

/// One such request to one peer: sent again 1, 2 and 4 seconds one after the other
/// while nothing answers it, and then let go.
struct Again {
    what: AgainOf,
    to: PeerId,
    ctype: u8,
    body: Vec<u8>,
    sent: u64,
    tries: usize,
}

/// How long a heartbeat that came before its entry is kept, in seconds (control §6.2,
/// draft 121): it is still judged when 150 have passed, and gone after.
const KEPT_BEAT_SECS: u64 = 150;

/// A heartbeat that came before the entry its `head` names (control §6.2, draft 121,
/// "A heartbeat that comes before its entry is kept"): it passed steps 1, 2 and 4, this
/// machine does not hold its `head`, and its `epoch` is above the epoch of this
/// machine's head. In memory only, one at most.
struct KeptBeat {
    /// Its 3,459 bytes.
    body: Vec<u8>,
    /// The peer it came from: it is judged again as if it arrived from that peer.
    peer: PeerId,
    /// Its `issued`: another takes the slot only with a higher one.
    issued: u64,
    /// The node's second when it was kept.
    at: u64,
}

/// How a heartbeat comes to be judged (control §6.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Judged {
    /// It has just arrived in a frame.
    Arrived,
    /// It is the first slot's (draft 121): judged again after an entry or a re-root.
    First,
    /// It is the second slot's (draft 126): judged once, at a re-root.
    Second,
}

/// What became of an entry that was given to the machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Took {
    /// Applied: an entry on the head (and what was kept above it), or a re-root.
    Applied,
    /// A re-root, held.
    Held,
    /// Kept beside the chain.
    Kept,
    /// Kept in memory: its parent is not held.
    KeptNoParent,
    /// A fork proof: the log is frozen.
    Froze,
    /// Refused.
    Refused,
    /// The machine holds it already.
    HeldAlready,
    /// Not an entry.
    Malformed,
    /// Nothing changed.
    Nothing,
}

impl Took {
    fn words(self) -> &'static str {
        match self {
            Took::Applied => "applied",
            Took::Held => "a re-root, held: applied when its hold ends unless vetoed",
            Took::Kept => "kept beside the chain",
            Took::KeptNoParent => "kept in memory only: its parent is not held, import that first",
            Took::Froze => "a fork proof: the log is frozen until a re-root",
            Took::Refused => "refused",
            Took::HeldAlready => "held already",
            Took::Malformed => "not an entry",
            Took::Nothing => "nothing changed",
        }
    }
}

/// Bytes as lower-case hex, for the operator's status.
fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// What a hub's last `HEAD` said: epoch, head, last re-root, `est`, frozen.
type HubHead = (u64, [u8; 32], [u8; 32], u64, bool);

/// One hub's `GET_HELD` exchange since a hold ended.
#[derive(Default)]
struct HeldAsk {
    /// The nonces sent to it since then (a few: one for each ask), each with the held
    /// re-roots whose hold had ended when it was sent: an answer counts for those
    /// (control §4.3, draft 61).
    nonces: Vec<([u8; 8], Vec<[u8; 32]>)>,
    /// Every `HELD_END` it sent that echoed one of them, each its own answer (base,
    /// vetoed keys, the re-roots objected to, the re-roots held): an answer that is
    /// whole by control §4.3 is whole whatever a later `HELD_END` of that hub names. At
    /// most one for each nonce remembered. With each, the re-roots it counts for. One
    /// that has been counted is taken out.
    ends: Vec<HubAnswer>,
}

/// An invite its issuer withdrew: its `invite_id` and that issuer (control §9.1, draft
/// 99).
type WithdrawnBy = ([u8; 8], PeerId);

/// What a `HELD_END` names.
type Named = ([u8; 32], Vec<[u8; 34]>, Vec<[u8; 34]>, Vec<[u8; 32]>);

/// One answer of a hub: what its `HELD_END` names, and the held re-roots it counts for.
type HubAnswer = (Named, Vec<[u8; 32]>);

/// How many nonces are remembered for one hub since a hold ended; past it the oldest
/// is forgotten.
const MAX_NONCES: usize = 16;

/// A catch-up under way (control §8.2, "Behind").
struct CatchUp {
    /// The highest epoch a peer has shown.
    target: u64,
    /// Who is asked: whoever showed a higher epoch first, and every hub there was a
    /// session with then; after that, any sender not yet asked that shows an epoch above
    /// the head (control §8.2, draft 58). The daemon connects to every hub by itself, and
    /// the node asks it for no connection.
    peers: BTreeSet<PeerId>,
    /// When the last ask went out, in `secs`.
    sent: u64,
    /// How many repeats of it have gone out with no answer.
    tries: usize,
    /// An entry came from one of them since the last ask.
    answered: bool,
}

/// Where the node is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    /// Before `Start`.
    New,
    /// Reading its files.
    Reading,
    /// It has no state file: it never joined.
    NotJoined,
    /// Running.
    Running,
    /// It stopped itself and says why to every command (ruling A10).
    Stopped,
}

/// What waits for the `State` file to be on disk.
struct Waiting {
    /// The write that must land.
    write: WriteId,
    /// The entries to pass on then (none if they were applied while Behind, control
    /// §8.2), and who they came from.
    pass_on: Vec<Vec<u8>>,
    from: PeerId,
    /// The machine froze: its proof goes to every session then (control §4.1 step 6).
    proof: bool,
    /// Other frames to pass on then, each once to every session but the one it came
    /// from: a notice that was acted on (control §7).
    frames: Vec<(u8, Vec<u8>, PeerId)>,
    /// The entries accepted in this step that take a machine's `peer_id` out of the
    /// roster: sent to that machine before anything is erased (control §2.4, draft 140).
    first: Vec<Vec<u8>>,
}

/// What the signer's machine takes or answers (see [`Node::frame`]).
fn signer_takes(ctype: u8) -> bool {
    matches!(
        ctype,
        HEAD | GET_ENTRIES
            | FORK_PROOF
            | ENTRY
            | ENTRY_BIG
            | ENTRY_PART
            | OBJECTION
            | GET_HELD
            | HELD_END
            | TIME
            | SUBMIT
            | INVITE_SIGN
    )
}

/// The roster machine a node runs: its own, or the one inside its signer. A `Signer`
/// owns its machine and gives it out read-only (`k5-signer`): everything that would
/// change the signer's log goes through a call of the signer's, so nothing here hands
/// out the machine inside it mutably.
enum Held {
    /// A member's or a hub's.
    Own(Box<Machine>),
    /// The signer's, with what only the signer keeps beside it.
    Signer(Box<SignerHeld>),
}

/// A pass that waits while the entries up to its `head` are fetched (control §10 step
/// 2, draft 95).
struct WaitingPass {
    /// The `PASS` frame's body.
    body: Vec<u8>,
    /// Its `pass_id`.
    id: [u8; 8],
    /// The entry it names as `head`.
    head: [u8; 32],
    /// The second it arrived.
    since: u64,
}

/// The signer on its machine, and what the node keeps for it since this start.
struct SignerHeld {
    signer: Signer,
    /// What the signer did by itself that the node has not acted on yet (it has caught
    /// up; it ignores a hub; its time was set).
    events: Vec<Event>,
    /// The head each hub's `HEAD` named.
    heads: BTreeMap<PeerId, [u8; 32]>,
    /// The signer's time when each hub's last `HEAD` came (the console shows it).
    heads_at: BTreeMap<PeerId, u64>,
    /// The node's second in which each hub's last `HEAD` came: the signer is told how
    /// long ago that was whenever it is told of the hub again (control §5.1, draft 130).
    heads_secs: BTreeMap<PeerId, u64>,
    /// Invites that wait for the key, oldest first.
    invites: VecDeque<InviteJob>,
    /// "No longer the signer" has been said (control §5.2, draft 79).
    said_not_signer: bool,
    /// A re-root made another key active, and the daemon has been asked for the
    /// signer's key to see whether this machine holds that one (control §5.2, drafts 126
    /// and 127).
    key_asked: bool,
    /// It took the new key up, and the catch-up's `HEAD` and `GET_HELD` to every hub
    /// have not gone yet (a state write is out: the head a `HEAD` names is saved first).
    catch_up_owed: bool,
    /// The heartbeat that is due: signed only when its `issued` is on the disk.
    beat: Option<Beat>,
    /// The hubs sent a `TIME` ask since the start.
    time_asked: BTreeSet<PeerId>,
    /// The round of `TIME` asks that is open: when it began (the node's seconds), and
    /// the hubs that have answered it.
    time_round: Option<(u64, BTreeSet<PeerId>)>,
    /// Too few hubs answered the last round: when to ask again (the node's seconds).
    time_again: Option<u64>,
    /// Entries the record held co-signed and the state lacked at this start: applied
    /// to its own log then, and published to each hub at its first session.
    owed: Vec<(u8, Vec<u8>)>,
    /// The hubs they have been published to.
    owed_to: BTreeSet<PeerId>,
    /// The submissions in hand, oldest first. Only the first one moves.
    subs: VecDeque<Sub>,
    /// What each `SignNow` that is out was asked for, in the order they were emitted.
    key_asks: VecDeque<KeyUse>,
    /// The signer's files whose last write failed: nothing is co-signed until each has
    /// been written (interface §6.1 rule 3).
    bad: BTreeSet<FileId>,
}

/// A submission on the signer's machine, in the order that keeps a crash safe
/// (control §5.1; interface §6.1 rule 3, §9.1): the body's id for its position is on
/// the disk before the key is asked for, and the co-signed entry and the state are on
/// the disk before anything is sent.
struct Sub {
    /// The submitted entry.
    body: Vec<u8>,
    via: Via,
    /// The hub it came from; `None`: the console.
    from: Option<PeerId>,
    id: [u8; 32],
    stage: SubStage,
}

enum SubStage {
    /// Not judged yet.
    New,
    /// Judged; the record with its position is being written.
    Record(WriteId),
    /// The record is on the disk; the key is asked for.
    Key,
    /// Co-signed; these writes are still out, and then it is published.
    Publish {
        waits: Vec<(FileId, WriteId)>,
        answer: Box<k5signer::Answer>,
    },
}

/// What a `SignNow` for the signer's key was emitted for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum KeyUse {
    Beat,
    Submit,
    Invite,
    /// Nothing is signed: the key lent is compared with the active signer key a re-root
    /// has just named (control §5.2, drafts 126 and 127).
    TakeUp,
}

/// An invite the signer has judged and will co-sign when the key is lent.
struct InviteJob {
    /// Its bytes 0..234.
    approved: Vec<u8>,
    invite_id: [u8; 8],
    /// The hub its `INVITE_SIGN` came from; `None`: the console.
    from: Option<PeerId>,
    /// The console command's number, which the answer carries.
    cmd: Option<u64>,
}

/// The most submissions in hand at the signer; one more is answered "again later".
const MAX_SUBS: usize = 16;

/// A heartbeat that has fallen due (control §5.1, §5.2). Its `issued` is written to the
/// `SignerTime` file first, and the key is asked for only when that write has landed:
/// a signer that restarts from that file never signs an `issued` at or below one it
/// has sent.
struct Beat {
    issued: u64,
    write: WriteId,
    /// `SignNow` has been emitted for it.
    asked: bool,
}

/// No fresh bytes: for a call that is known to sign nothing.
struct NoFresh;

impl FreshBytes for NoFresh {
    fn fill(&mut self, out: &mut [u8]) {
        out.fill(0);
    }
}

/// The node's source of fresh bytes, as `k5-control` takes one.
struct Fresh<'a>(&'a mut dyn FreshBytes);

impl k5control::sig::FreshBytes for Fresh<'_> {
    fn fill(&mut self, out: &mut [u8; 32]) {
        self.0.fill(&mut out[..]);
    }
}

impl SignerHeld {
    /// What the signer's machine did, for the node's handlers; the rest is kept for
    /// [`Node::signer_events`].
    fn take(&mut self, events: Vec<Event>) -> Vec<Did> {
        let mut dids = Vec::new();
        for event in events {
            match event {
                Event::Machine(did) => dids.push(did),
                other => self.events.push(other),
            }
        }
        dids
    }
}

impl core::ops::Deref for Held {
    type Target = Machine;

    fn deref(&self) -> &Machine {
        match self {
            Held::Own(machine) => machine,
            Held::Signer(held) => held.signer.machine(),
        }
    }
}

impl Held {
    /// The machine, to change: a member's or a hub's only.
    fn own(&mut self) -> Option<&mut Machine> {
        match self {
            Held::Own(machine) => Some(machine),
            Held::Signer(_) => None,
        }
    }

    /// One signed entry from `from` (`None`: a file). A member's or a hub's machine
    /// judges it; on the signer's machine it goes to the signer: a re-root as one a hub
    /// holds (`held_given`), anything else as progress on what that hub named
    /// (`delivered`). The signer takes entries from its hubs only: one with no sender
    /// (a file) is left for the console (slice 5f).
    fn give_from<P: Provider>(&mut self, p: &P, bytes: &[u8], from: Option<PeerId>) -> Vec<Did> {
        match (self, from) {
            (Held::Own(machine), _) => machine.give_from(p, bytes, from),
            (Held::Signer(held), Some(hub)) => {
                let reroot = SignedEntry::decode(bytes)
                    .is_ok_and(|entry| entry.body.change_type == CHANGE_REROOT);
                let events = if reroot {
                    let mut events = held.signer.held_given(p, hub, bytes);
                    // A re-root may be the very head a hub named (a signer that lost
                    // one it co-signed): it counts as progress on that too, or the
                    // catch-up would wait for it for ever.
                    events.extend(held.signer.delivered(p, hub, &[]));
                    events
                } else {
                    held.signer.delivered(p, hub, bytes)
                };
                held.take(events)
            }
            (Held::Signer(_), None) => Vec::new(),
        }
    }

    /// A fork proof's two halves, together (control §4.1; at the signer §5.1, draft 68).
    fn give_proof<P: Provider>(
        &mut self,
        p: &P,
        first: &[u8],
        second: &[u8],
        from: Option<PeerId>,
    ) -> Vec<Did> {
        match (self, from) {
            (Held::Own(machine), _) => machine.give_proof(p, first, second, from),
            (Held::Signer(held), Some(hub)) => {
                let events = held.signer.give_proof(p, hub, first, second);
                held.take(events)
            }
            (Held::Signer(_), None) => Vec::new(),
        }
    }

    /// A peer's `HEAD` named this re-root as its last (control §8.1): judged against
    /// the machine's own log, at the signer as anywhere (the conflict alarm is what the
    /// signer's console is for: a hub naming a re-root the signer never co-signed).
    fn peer_last_reroot(&mut self, id: &[u8; 32]) -> Vec<Did> {
        match self {
            Held::Own(machine) => machine.peer_last_reroot(id),
            Held::Signer(held) => {
                let events = held.signer.peer_last_reroot(id);
                held.take(events)
            }
        }
    }

    /// The holds that have ended and have their answers (control §4.3 "When a hold
    /// ends"), on any machine, the signer's too.
    fn ready_holds<P: Provider>(&mut self, p: &P) -> Vec<Did> {
        match self {
            Held::Own(machine) => machine.holds_ready(p),
            Held::Signer(held) => held.signer.holds_ready(p),
        }
    }

    /// A hub's `HELD_END` after a hold ended, on any machine.
    #[allow(clippy::too_many_arguments)]
    fn end_held<P: Provider>(
        &mut self,
        p: &P,
        hub: &PeerId,
        base: &[u8; 32],
        vetoes: &[[u8; 34]],
        objected: &[[u8; 34]],
        held: &[[u8; 32]],
        given: &[[u8; 32]],
        counts_for: &[[u8; 32]],
    ) -> k5roster::reroot::HeldEnd {
        match self {
            Held::Own(machine) => {
                machine.held_end(p, hub, base, vetoes, objected, held, given, counts_for)
            }
            Held::Signer(h) => h
                .signer
                .held_end(p, hub, base, vetoes, objected, held, given, counts_for),
        }
    }

    /// The signer and what the node keeps for it, to change.
    fn signer_held(&mut self) -> Option<&mut SignerHeld> {
        match self {
            Held::Own(_) => None,
            Held::Signer(held) => Some(held),
        }
    }

    /// The signer, on the signer's machine.
    fn signer(&self) -> Option<&Signer> {
        match self {
            Held::Own(_) => None,
            Held::Signer(held) => Some(&held.signer),
        }
    }

    /// The signer and what the node keeps for it, to read.
    fn signer_ref(&self) -> Option<&SignerHeld> {
        match self {
            Held::Own(_) => None,
            Held::Signer(held) => Some(held),
        }
    }
}

/// One machine's control plane.
pub struct Node {
    stage: Stage,
    role: Role,
    me: PeerId,
    machine: Option<Held>,
    /// The newest accepted heartbeat: what the `Top` file holds and what is handed to
    /// each new session. `None` when a re-root set `top`.
    heartbeat: Option<Vec<u8>>,
    /// The one heartbeat kept for an entry that has not come yet (control §6.2, draft
    /// 121). It is never saved: a restart empties it.
    kept_beat: Option<KeptBeat>,
    /// The second slot (control §6.2, draft 126): a heartbeat whose `signer_gen` is one
    /// above the active generation, handed by a hub of the list, kept UNVERIFIED for the
    /// re-root that makes its key active. The two slots do not touch. Never saved.
    next_beat: Option<KeptBeat>,
    /// The signer's `longest_absence`, if the daemon gave one (interface v2.11).
    longest_absence: Option<u64>,
    /// The fresh bytes the daemon gave after this start, and how many nonces were
    /// derived from them (interface v2.12).
    seed: Option<Secret>,
    nonces: u64,
    /// TEST ONLY: nonces to use before any derived one.
    #[cfg(feature = "test-nonce")]
    next_nonces: VecDeque<[u8; 32]>,
    /// The public parts of this machine's own keys (interface v2.12).
    own: Option<joiner::Own>,
    /// A join under way, on a machine that has never joined.
    joining: Option<Box<joiner::Joining>>,
    /// The invites this machine issued, and the check keys given for those to come
    /// (interface v2.13).
    issued: Vec<issuer::Issued>,
    check_keys: Vec<([u8; 8], Secret)>,
    /// The hubs whose answer to the signer's `GET_HELD` has come whole since the start.
    signer_whole: BTreeSet<PeerId>,
    /// When this machine last sent each peer a `HEAD`, in the node's seconds.
    head_sent: BTreeMap<PeerId, u64>,
    /// What was last said of each peer, in ascending order of peer.
    said: Vec<(PeerId, Admit)>,
    /// The record the last `Admit` said of each peer carried. An `Admit` is said again
    /// when the roster's record of a peer is no longer that one, though the answer is
    /// the same: its static keys after its binding (control §3.4: "every other machine
    /// uses the new record from the moment it accepts the entry"), a hub's addresses.
    said_records: BTreeMap<PeerId, PeerRecord>,
    /// The head at which the records were last compared: a record changes only when
    /// the state does.
    records_head: Option<[u8; 32]>,
    /// The sessions that are up.
    sessions: BTreeSet<(PeerId, u32)>,
    /// The sessions each pass this machine holds as its holder has been presented on
    /// (control §10: "never twice on one session"). In memory: after a restart the
    /// sessions are new ones.
    presented: BTreeSet<([u8; 8], PeerId, u32)>,
    /// Those of them that are restricted or control-only, and which: such a session
    /// carries only the frames control §8.1's last column gives it.
    limited: BTreeMap<(PeerId, u32), Session>,
    /// This node's own number for each session that has given it a notice (the count
    /// of kept notices is for each sending session, control §7), and the last given.
    session_keys: BTreeMap<(PeerId, u32), u64>,
    next_session_key: u64,
    /// The peers with a session, in the order their first session came up: what is
    /// sent "to every session" goes out in that order.
    order: Vec<PeerId>,
    /// This machine is suspended.
    suspended: bool,
    /// Behind the door: what is remembered of each hub (control §7, rule 2).
    door_heads: BTreeMap<PeerId, DoorHead>,
    /// The last `HEAD` each hub sent, for the operator's status: its epoch, head, last
    /// re-root, `est` and whether it is frozen. What the re-root tool reads before it
    /// builds (control §4.3: "every hub it can reach reports the same last re-root as
    /// its own"; §6.5: the hubs' `est`).
    hub_heads: BTreeMap<PeerId, HubHead>,
    /// Behind the door: the hubs this machine has sent the notice against itself to. In
    /// memory only, and emptied when the notice ends (control §7, draft 104).
    own_notice_to: BTreeSet<PeerId>,
    /// Behind the door: the `GET_HELD` open with each hub (control §7, draft 147): the
    /// second it was last sent, and which repeat of its series that was. One for each
    /// hub, the newest session's; gone when its answer is whole, or with the hub's last
    /// session, or when the suspension ends.
    door_asks: BTreeMap<PeerId, (u64, usize)>,
    /// Good notices against a machine that is suspended here by another one (control §7:
    /// "it holds no other notice in force for that `peer_id`"), by their ids: another
    /// machine may have acted on one of them. In memory only; every new session gives
    /// them again. [`Node::other_notices`].
    others: BTreeMap<PeerId, Vec<[u8; 8]>>,
    roster_said: Option<(u64, [u8; 8])>,
    /// The list last said in `OwnSuites` (interface v2.16).
    suites_said: Option<u8>,
    /// This machine's own binding while it is pending (interface v2.19; control §3.4,
    /// draft 133).
    binding: Option<binding::Pending>,
    /// `SignNow { with: Device }` asked for the binding and not answered yet.
    binding_asks: u32,
    /// The `peer_id` of the next device key, given at `Start` (interface v2.20).
    next_me: Option<PeerId>,
    /// The peers forgotten in the step under way, while what it accepted is passed on
    /// and its catch-up's `HEAD`s go: nothing is sent to them (control §2.4).
    gone: Vec<PeerId>,
    /// This machine's own record as the roster last listed it, to tell its own device-key
    /// replacement from a removal.
    own_seen: Option<device::Own>,
    /// The head `own_seen` was taken at.
    own_seen_at: Option<[u8; 32]>,
    /// `OwnDeviceReplaced`, or the alarm that the replacement names another key, has been
    /// said since this start.
    device_said: bool,
    policy_said: Option<(Vec<Rule>, Vec<PolicyMember>)>,
    // --- time ---
    /// The whole seconds of the daemon's clock at the last input; `None` before the
    /// first. `est` is written when this reaches a multiple of 60.
    secs: Option<u64>,
    // --- the disk ---
    next_write: BTreeMap<FileId, u64>,
    next_read: u64,
    reads: BTreeMap<ReadId, FileId>,
    read: BTreeMap<FileId, Result<Vec<u8>, Missing>>,
    /// The `est` write a re-arm waits for: the machine is not Fresh by it before.
    rearm_waits: Option<WriteId>,
    /// The state write a start's charge waits for: the 60 seconds a start counts
    /// against each pass this machine holds are on the disk before a pass is presented
    /// or opens its own side (control §10, draft 109).
    charge_waits: Option<WriteId>,
    /// What waits for the state to be on disk.
    state_waits: Option<Waiting>,
    /// Entries that arrived while `state_waits`: given in order when it lands.
    /// (An entry; or a proof's two halves.)
    queue: VecDeque<(Vec<u8>, Option<Vec<u8>>, PeerId)>,
    /// A file is being imported: what is given has no peer (control §4.1).
    importing: bool,
    /// For each session, while frozen: the second it last took an `ENTRY` in, and how
    /// many it took in that second (control §4.1: 64 a second per session).
    frozen_in: BTreeMap<(PeerId, u32), (u64, u32)>,
    /// The re-roots asked for because a peer's `HEAD` named them (control §8.1): whom,
    /// and when, in `secs`.
    reroot_asked: BTreeMap<[u8; 32], (PeerId, u64, usize)>,
    // --- invites at a hub (control §9.1) ---
    /// The live invites: in memory only, at most 64.
    invites: Vec<HeldInvite>,
    /// The nonces of the last 64 invites that ended (draft 63), the oldest first. With
    /// the nonce of one its issuer withdrew: that invite's id and its issuer, for as
    /// long as the nonce is remembered and no longer (control §9.1, draft 99), so that
    /// the issuer's `INVITE_END` sent again is answered 7 again.
    ended: Vec<([u8; 16], Option<WithdrawnBy>)>,
    /// The join sessions that are up: each a principal `invite_id ‖ 0x00 × 8`.
    joins: BTreeSet<(PeerId, u32)>,
    /// The principals that were sent `J_DONE`: their join sessions carry the catch-up
    /// frames (control §8.1) until the last of them ends.
    joined: BTreeSet<PeerId>,
    // --- toward the signer and back (control §8.1, draft 62) ---
    /// The requests passed on: the id, the peer each came from (`None`: this machine's
    /// own operator), and when, in `secs`. In memory only.
    pairs: Vec<(RequestId, Option<PeerId>, u64)>,
    /// The requests this machine MADE that control §8 has it send again while no answer
    /// has come (draft 97): its own `SUBMIT` and `INVITE_SIGN`, an `INVITE` and an
    /// `INVITE_END` to each hub. In memory only.
    agains: Vec<Again>,
    /// The results of this machine's own requests, for the operator's status: the
    /// newest last.
    results: Vec<String>,
    // --- a hold's end (control §4.3, drafts 59 and 60) ---
    /// The held re-roots whose hold had ended when the hubs were last asked: a change
    /// means every hub is asked afresh.
    over: Vec<[u8; 32]>,
    /// The next `GET_HELD` nonce: a counter, never used twice by this process.
    next_nonce: u64,
    /// For each hub: the nonces sent to it since the hold ended, the last `HELD_END`
    /// that echoed one, and whether its answer is whole.
    held_asked: BTreeMap<PeerId, HeldAsk>,
    /// When the hubs were last asked, in `secs`, and how many repeats have gone out.
    /// For each hub asked `GET_HELD` since a hold ended: the second the last one was
    /// sent to it, and how many repeats of its series have gone (control §8, draft
    /// 102: the repeats are counted for each hub by itself).
    held_sent: BTreeMap<PeerId, (u64, usize)>,
    /// Named re-roots given to the machine since the hubs were asked.
    named_given: Vec<[u8; 32]>,
    // --- large entries (control §8.1) ---
    fetches: Fetches,
    /// For each fetch, the peer its last part was taken from: who gave the entry.
    part_from: BTreeMap<[u8; 32], PeerId>,
    /// For each session: the second it last answered `GET_PART` in, and how many parts
    /// it sent in that second.
    parts_out: BTreeMap<(PeerId, u32), (u64, u32)>,
    // --- the log on the wire ---
    catch_up: Option<CatchUp>,
    /// For each session: the second it last answered `GET_ENTRIES` in, and how many
    /// entries it sent in that second.
    answered: BTreeMap<(PeerId, u32), (u64, u32)>,
    /// For each session: the entries of a `GET_ENTRIES` that the second's allowance did
    /// not cover, by id, sent when the next second begins (control §8.2, draft 87: "not
    /// dropped"). One ask a session, the newest.
    kept_entries: BTreeMap<(PeerId, u32), Vec<[u8; 32]>>,
    /// The same for `GET_PART`: the entry and the offset.
    kept_parts: BTreeMap<(PeerId, u32), ([u8; 32], u32)>,
    /// For each session: when its bucket was last filled, and the verifications left.
    bucket: BTreeMap<(PeerId, u32), (u64, u32)>,
    /// The pass that waits on each session with its holder while the entries up to its
    /// `head` are fetched (control §10 step 2, draft 95): its bytes, its `head`, and the
    /// second it arrived. At most one a session: a second takes the first's place.
    /// Nothing of it is saved.
    pass_waits: BTreeMap<(PeerId, u32), WaitingPass>,
    /// When to write a file again after a failure, in `secs`.
    again: BTreeMap<FileId, u64>,
    stopped_why: Option<Alarm>,
    counts: Counts,
}

impl Default for Node {
    fn default() -> Node {
        Node::new()
    }
}

impl Node {
    /// A node that has not started.
    pub fn new() -> Node {
        Node {
            stage: Stage::New,
            role: Role::Member,
            me: [0; 16],
            machine: None,
            heartbeat: None,
            kept_beat: None,
            next_beat: None,
            said: Vec::new(),
            said_records: BTreeMap::new(),
            records_head: None,
            sessions: BTreeSet::new(),
            presented: BTreeSet::new(),
            limited: BTreeMap::new(),
            session_keys: BTreeMap::new(),
            next_session_key: 0,
            order: Vec::new(),
            suspended: false,
            door_heads: BTreeMap::new(),
            hub_heads: BTreeMap::new(),
            own_notice_to: BTreeSet::new(),
            door_asks: BTreeMap::new(),
            others: BTreeMap::new(),
            roster_said: None,
            suites_said: None,
            binding: None,
            binding_asks: 0,
            next_me: None,
            gone: Vec::new(),
            own_seen: None,
            own_seen_at: None,
            device_said: false,
            policy_said: None,
            secs: None,
            next_write: BTreeMap::new(),
            importing: false,
            reroot_asked: BTreeMap::new(),
            invites: Vec::new(),
            ended: Vec::new(),
            joins: BTreeSet::new(),
            joined: BTreeSet::new(),
            pairs: Vec::new(),
            agains: Vec::new(),
            results: Vec::new(),
            over: Vec::new(),
            next_nonce: 1,
            held_asked: BTreeMap::new(),
            held_sent: BTreeMap::new(),
            named_given: Vec::new(),
            head_sent: BTreeMap::new(),
            signer_whole: BTreeSet::new(),
            longest_absence: None,
            seed: None,
            nonces: 0,
            #[cfg(feature = "test-nonce")]
            next_nonces: VecDeque::new(),
            own: None,
            joining: None,
            issued: Vec::new(),
            check_keys: Vec::new(),
            fetches: Fetches::default(),
            part_from: BTreeMap::new(),
            parts_out: BTreeMap::new(),
            next_read: 0,
            reads: BTreeMap::new(),
            read: BTreeMap::new(),
            rearm_waits: None,
            charge_waits: None,
            state_waits: None,
            queue: VecDeque::new(),
            frozen_in: BTreeMap::new(),
            catch_up: None,
            answered: BTreeMap::new(),
            kept_entries: BTreeMap::new(),
            kept_parts: BTreeMap::new(),
            bucket: BTreeMap::new(),
            pass_waits: BTreeMap::new(),
            again: BTreeMap::new(),
            stopped_why: None,
            counts: Counts::default(),
        }
    }

    /// What it has counted.
    pub fn counts(&self) -> Counts {
        self.counts
    }

    /// The ids of the other good notices against `peer`, which is suspended here by one
    /// notice: each passed every rule of control §7 but "it holds no other notice in
    /// force for that `peer_id`". Another machine may hold one of them in force, so a
    /// reinstate lists them too. Empty when `peer` is not suspended here.
    pub fn other_notices(&self, peer: &PeerId) -> Vec<[u8; 8]> {
        let Some(machine) = &self.machine else {
            return Vec::new();
        };
        let Some(in_force) = machine.notices().iter().find(|n| &n.peer_id == peer) else {
            return Vec::new();
        };
        let lifted = &machine.log().state().lifted;
        self.others
            .get(peer)
            .into_iter()
            .flatten()
            .filter(|id| **id != in_force.notice_id && !lifted.contains(id))
            .copied()
            .collect()
    }

    /// The `issued` of the heartbeat this machine keeps for an entry that has not come
    /// yet (control §6.2, draft 121), if it keeps one whose 150 seconds are not over.
    pub fn heartbeat_kept(&self) -> Option<u64> {
        self.kept_live().map(|kept| kept.issued)
    }

    /// The `issued` of the heartbeat in the second slot (control §6.2, draft 126), if
    /// there is one whose 150 seconds are not over. It is not verified.
    pub fn heartbeat_kept_unverified(&self) -> Option<u64> {
        self.next_live().map(|kept| kept.issued)
    }

    /// The bytes of the heartbeat in the second slot, if there is one whose 150 seconds
    /// are not over: two heartbeats can carry one `issued`, and the newest holds the
    /// slot, so the `issued` alone does not say which is kept.
    pub fn heartbeat_kept_unverified_bytes(&self) -> Option<&[u8]> {
        self.next_live().map(|kept| kept.body.as_slice())
    }

    /// The second slot's heartbeat, unless more than 150 seconds have passed since it
    /// was kept.
    fn next_live(&self) -> Option<&KeptBeat> {
        let now = self.secs.unwrap_or(0);
        self.next_beat
            .as_ref()
            .filter(|kept| now.saturating_sub(kept.at) <= KEPT_BEAT_SECS)
    }

    /// The kept heartbeat, unless more than 150 seconds have passed since it was kept.
    fn kept_live(&self) -> Option<&KeptBeat> {
        let now = self.secs.unwrap_or(0);
        self.kept_beat
            .as_ref()
            .filter(|kept| now.saturating_sub(kept.at) <= KEPT_BEAT_SECS)
    }

    /// `top` and `est`, if it is running and has them.
    pub fn time(&self) -> (Option<u64>, Option<u64>) {
        self.machine.as_ref().map_or((None, None), |m| m.time())
    }

    /// Whether a lease of `seconds` holds AS THE NODE SAYS IT: `k5-roster`'s answer, and
    /// not before a re-arm's `est` is on disk.
    pub fn lease_holds(&self, seconds: u64) -> bool {
        self.rearm_waits.is_none()
            && self
                .machine
                .as_ref()
                .is_some_and(|m| m.lease_holds(seconds))
    }

    /// The epoch it is catching up to, if it is Behind (control §8.2): the highest a peer
    /// has shown it. `None`: Synced, or frozen.
    pub fn behind_of(&self) -> Option<u64> {
        self.catch_up.as_ref().map(|c| c.target)
    }

    /// The roster machine, for a test or the status.
    pub fn machine(&self) -> Option<&Machine> {
        self.machine.as_deref()
    }

    /// The signer, on the signer's machine: for tests and the status.
    pub fn signer(&self) -> Option<&Signer> {
        self.machine.as_ref().and_then(Held::signer)
    }

    /// The signer's `longest_absence` (control §3.4), a setting of the signer outside the
    /// roster: the daemon gives it from its configuration, before or after the start,
    /// and again after every start (it is not saved). Without it the signer runs with
    /// k5-signer's default. On a machine that is not the signer's it does nothing.
    /// Interface v2.11.
    pub fn set_longest_absence(&mut self, seconds: u64) {
        self.longest_absence = Some(seconds);
        if let Some(held) = self.machine.as_mut().and_then(Held::signer_held) {
            held.signer.set_longest_absence(seconds);
        }
    }

    /// Something happened: what to do about it, in order.
    pub fn handle<P: Provider>(&mut self, p: &P, now: Now, input: Input<'_>) -> Vec<Effect> {
        let mut out = Vec::new();
        let was_frozen = self.is_frozen();
        self.advance(p, now, &mut out);
        match input {
            Input::Start { role, me, next } => self.start(role, me, next, &mut out),
            Input::Read { what, result, .. } => self.on_read(p, what, result, &mut out),
            Input::Command { id, cmd } => self.command(p, id, &cmd, &mut out),
            Input::Imported { id, messages } => {
                let answer = self.imported(p, messages, &mut out);
                out.push(Effect::Answer { id, answer });
            }
            ref input
                if matches!(self.stage, Stage::NotJoined | Stage::Running)
                    && self.join_input(p, input, &mut out) => {}
            _ if self.stage != Stage::Running => self.counts.not_running += 1,
            Input::Tick => {}
            Input::SessionUp {
                peer,
                session,
                kind: SessionKind::Join,
                join,
                ..
            } => self.join_up(peer, session, join),
            Input::SessionUp {
                peer,
                session,
                kind,
                roster,
                ..
            } => {
                // A session with a peer this node never admitted is a fault of the
                // daemon's: K5P answers no handshake of such a peer (K5P §2; policy §2,
                // "no session exists"). Nothing is kept for it, the daemon is told to
                // forget the peer, and the alarm says so. A second line behind K5P's
                // refusal and the check on every packet.
                if self.stage == Stage::Running && !self.admitted(&peer) {
                    self.counts.sessions_refused += 1;
                    out.push(Effect::Alarm(Alarm::Other(
                        "the daemon reported a session with a peer this node did not admit: nothing is kept for it".into(),
                    )));
                    out.push(Effect::Forget { peer });
                } else {
                    match kind {
                        SessionKind::Restricted => {
                            self.limited.insert((peer, session), Session::Restricted);
                        }
                        SessionKind::ControlOnly => {
                            self.limited.insert((peer, session), Session::ControlOnly);
                        }
                        SessionKind::Normal | SessionKind::Join => {
                            self.limited.remove(&(peer, session));
                        }
                    }
                    self.session_up(peer, session, roster.0, &mut out);
                }
            }
            Input::SessionDown { peer, session } => self.session_down(peer, session, &mut out),
            Input::Frame {
                peer,
                session,
                ctype,
                body,
            } => self.frame(p, peer, session, ctype, body, &mut out),
            Input::Written { what, file } => self.written(p, what, file, &mut out),
            Input::WriteFailed { file, why, .. } => {
                self.write_failed(file, why, &mut out);
                self.sub_write_failed(p, file, &mut out);
            }
            Input::SignFailed { with, .. } => {
                // A device key's: a join's, else this machine's own binding's.
                let device = with == KeyKind::Device
                    && (self.join_sign_failed(&mut out) || self.binding_sign_failed(p, &mut out));
                if !device && !self.sub_sign_failed(p, with, &mut out) {
                    self.sign_failed(with, &mut out);
                }
            }
            Input::Shutdown => {
                self.write_est(p, &mut out);
                // A pending binding's wait, with what is left of it (draft 133).
                if self.binding.is_some() {
                    self.write_binding(p, &mut out);
                }
                // Signer time is saved every 60 seconds and at shutdown (control §5.2).
                self.write_signer_time(p, &mut out);
            }
        }
        self.signer_events(p, &mut out);
        self.signer_accepted(p, &mut out);
        self.key_change_check(&mut out);
        self.beat_check(p, &mut out);
        self.not_signer_check(&mut out);
        self.binding_step(p, &mut out);
        self.frozen_changed(was_frozen, &mut out);
        // Last in its step: after the state is on the disk and everything else the step
        // said, the removal's `Forget`s included (interface v2.20).
        self.device_step(&mut out);
        // Every `HEAD` this input sent starts that peer's 60 seconds again.
        if let Some(secs) = self.secs {
            for effect in &out {
                if let Effect::Send { peer, ctype, .. } = effect
                    && *ctype == HEAD
                {
                    self.head_sent.insert(*peer, secs);
                }
            }
        }
        out
    }

    /// The earliest instant (`Now.ms`) a `Tick` is wanted, if any.
    pub fn next_deadline(&self) -> Option<u64> {
        let secs = self.secs?;
        // A join under way runs on the node's clock whether or not the machine is a
        // member yet: `J_HELLO` again each second and its 600 seconds (control §9.2
        // step 1), the 600 seconds of silence after `J_REVEAL`, the asks for the log
        // and the wait's end (steps 7 and 8). Its next second is asked for.
        let join = self.join_wants_time().then_some((secs + 1) * 1000);
        if self.machine.is_none() || self.stage != Stage::Running {
            return join;
        }
        // Every second the clock stops at by itself: [`Node::step_bound`], the one
        // list, which the clock's own loop runs on. Nothing is added to it here.
        let mut in_secs = self.step_bound(secs);
        if join.is_some() {
            in_secs = in_secs.min(1);
        }
        Some((secs + in_secs) * 1000)
    }

    /// The daemon lends a key for a `SignNow` (interface §9). What signs so far: the
    /// signer's heartbeat that is due, whose `issued` is already on the disk. The key is
    /// its 32-byte seed (interface v2.5); it is used for this call and kept nowhere.
    pub fn sign<P: Provider>(
        &mut self,
        p: &P,
        now: Now,
        key: Key<'_>,
        fresh: &mut dyn FreshBytes,
    ) -> Vec<Effect> {
        let was_frozen = self.is_frozen();
        let mut out = self.sign_with(p, now, key, fresh);
        self.not_signer_check(&mut out);
        self.binding_step(p, &mut out);
        self.frozen_changed(was_frozen, &mut out);
        self.device_step(&mut out);
        out
    }

    /// Whether the log is frozen by a fork proof now (control §4.2).
    fn is_frozen(&self) -> bool {
        self.machine
            .as_ref()
            .is_some_and(|m| m.log().frozen().is_some())
    }

    /// `Frozen(now)` if this step changed whether the log is frozen (control §4.2 L253:
    /// the alarm shows while frozen and no longer). Compared before and after each step,
    /// not listed by path: a freeze, a start that finds one saved, a re-root that ends it
    /// on arrival or at its hold's end, and any path not named here, each raise it once.
    fn frozen_changed(&self, was: bool, out: &mut Vec<Effect>) {
        let now = self.is_frozen();
        if now != was {
            out.push(Effect::Frozen(now));
        }
    }

    fn sign_with<P: Provider>(
        &mut self,
        p: &P,
        _now: Now,
        key: Key<'_>,
        fresh: &mut dyn FreshBytes,
    ) -> Vec<Effect> {
        let mut out = Vec::new();
        if self.join_sign(p, &key, fresh, &mut out) {
            return out;
        }
        if self.binding_sign(p, &key, fresh, &mut out) {
            return out;
        }
        let asked_for = self
            .machine
            .as_mut()
            .and_then(Held::signer_held)
            .and_then(|held| held.key_asks.pop_front());
        if asked_for == Some(KeyUse::TakeUp) {
            let seed: Option<[u8; 32]> = match key {
                Key::Signer(key) => key.bytes().try_into().ok(),
                Key::Device(_) => None,
            };
            let secret =
                seed.and_then(|seed| k5control::sig::HybridSecret::from_seed(p, &seed).ok());
            self.key_taken(secret.as_ref());
            // The catch-up's asks go from here when no state write is out.
            self.key_change_check(&mut out);
            return out;
        }
        if asked_for == Some(KeyUse::Submit) {
            let seed: Option<[u8; 32]> = match key {
                Key::Signer(key) => key.bytes().try_into().ok(),
                Key::Device(_) => None,
            };
            let secret =
                seed.and_then(|seed| k5control::sig::HybridSecret::from_seed(p, &seed).ok());
            self.sub_sign(p, secret, fresh, &mut out);
            return out;
        }
        if asked_for == Some(KeyUse::Invite) {
            let seed: Option<[u8; 32]> = match key {
                Key::Signer(key) => key.bytes().try_into().ok(),
                Key::Device(_) => None,
            };
            let secret =
                seed.and_then(|seed| k5control::sig::HybridSecret::from_seed(p, &seed).ok());
            self.cosign_sign(p, secret, fresh, &mut out);
            return out;
        }
        let pending = self
            .machine
            .as_mut()
            .and_then(Held::signer_held)
            .filter(|held| held.beat.as_ref().is_some_and(|b| b.asked));
        let Some(held) = pending else {
            self.counts.for_later += 1;
            out.push(Effect::Alarm(Alarm::Other(
                "a key was lent and no signature is pending".into(),
            )));
            return out;
        };
        let seed: Option<[u8; 32]> = match key {
            Key::Signer(key) => key.bytes().try_into().ok(),
            Key::Device(_) => None,
        };
        let secret = seed.and_then(|seed| k5control::sig::HybridSecret::from_seed(p, &seed).ok());
        let issued = held.beat.as_ref().map_or(0, |b| b.issued);
        let signed = secret.and_then(|secret| {
            held.signer
                .sign_heartbeat(p, &secret, &mut Fresh(fresh), issued)
        });
        held.beat = None;
        let Some(heartbeat) = signed else {
            held.signer.skip_heartbeat();
            self.counts.heartbeats_skipped += 1;
            out.push(Effect::Alarm(Alarm::Other(
                "the key lent is not the signer's key, or no heartbeat is due: none was signed"
                    .into(),
            )));
            return out;
        };
        self.counts.heartbeats_signed += 1;
        // "It signs a heartbeat every 60 seconds": to every hub it has a session with,
        // and the hubs push it to the members (control §6.1).
        for peer in self.order.clone() {
            if self.is_hub(&peer) {
                out.push(Effect::Send {
                    peer,
                    ctype: HEARTBEAT,
                    body: heartbeat.clone(),
                });
            }
        }
        out
    }

    /// The daemon could not run a `SignNow` (v2.1). For the signer's key: the heartbeat
    /// that was due is skipped, with the alarm; the next is tried when it falls due.
    fn sign_failed(&mut self, with: KeyKind, out: &mut Vec<Effect>) {
        let Some(held) = self.machine.as_mut().and_then(Held::signer_held) else {
            self.counts.for_later += 1;
            return;
        };
        if with != KeyKind::Signer || held.beat.as_ref().is_none_or(|b| !b.asked) {
            self.counts.for_later += 1;
            return;
        }
        held.beat = None;
        held.signer.skip_heartbeat();
        self.counts.heartbeats_skipped += 1;
        out.push(Effect::Alarm(Alarm::Other(
            "the signer's key could not be lent: a heartbeat was skipped".into(),
        )));
    }

    /// On the signer's machine: a heartbeat that has fallen due and has no write out yet
    /// gets one. Its `issued` is the signer's time now, which is what the file will
    /// hold; the key is asked for at that write's `Written` ([`Node::written`]).
    fn beat_check<P: Provider>(&mut self, p: &P, out: &mut Vec<Effect>) {
        let due = self
            .machine
            .as_ref()
            .and_then(Held::signer)
            .filter(|s| s.heartbeat_due())
            .map(Signer::heartbeat_issued);
        let waiting = self
            .machine
            .as_mut()
            .and_then(Held::signer_held)
            .is_some_and(|held| held.beat.is_some());
        let (Some(issued), false) = (due, waiting) else {
            return;
        };
        let write = self.write(FileId::SignerTime, files::signer_time(p, issued), out);
        if let Some(held) = self.machine.as_mut().and_then(Held::signer_held) {
            held.beat = Some(Beat {
                issued,
                write,
                asked: false,
            });
        }
    }

    /// The console's confirmed submission (control §5.1: it "skips the catch-up and the
    /// 150-second `HEAD` rule and nothing else"): submitted only if the body still has
    /// the `entry_id` the console showed.
    fn console_submit<P: Provider>(
        &mut self,
        p: &P,
        body: &[u8],
        shown: [u8; 32],
        hub_guard: bool,
        out: &mut Vec<Effect>,
    ) -> Answer {
        let Ok(entry) = SignedEntry::decode(body) else {
            return Answer::Refused("malformed: not a signed entry".into());
        };
        let id = entry.body.entry_id(p);
        if id != shown {
            return Answer::Refused(
                "the body is not the one that was shown: nothing was submitted".into(),
            );
        }
        // Control §3.4's explicit confirmation (interface v2.14): a hub's binding inside
        // `longest_absence` of another hub's is co-signed only on the operator's
        // second, separate yes; and that yes is taken for no other body.
        let guarded = self
            .signer()
            .is_some_and(|signer| signer.hub_guarded(p, body));
        let via = match (guarded, hub_guard) {
            (true, true) => Via::Confirmed,
            (false, false) => Via::Console,
            (true, false) => {
                self.counts.submissions_refused += 1;
                return Answer::Refused(
                    "this is a hub's binding inside longest_absence of another's (control 3.4): it is co-signed only with the explicit confirmation, which was not given; nothing was submitted".into(),
                );
            }
            (false, true) => {
                self.counts.submissions_refused += 1;
                return Answer::Refused(
                    "the explicit confirmation for a hub's binding was given, and this body is not one the guard holds: nothing was submitted".into(),
                );
            }
        };
        let said = self.submit_in(p, body.to_vec(), id, via, None, out);
        if said.starts_with("refused") {
            Answer::Refused(said.into())
        } else {
            Answer::Done(said.into())
        }
    }

    /// The console's first answer (control §5.1: an operator "can have it sign entries,
    /// after the console shows the last head each hub was seen with and when, and the
    /// operator confirms explicitly"): what the body is, its `entry_id`, the signer's own
    /// head, and each hub's last head and how long ago. Nothing is judged or saved.
    fn console_show<P: Provider>(&mut self, p: &P, body: &[u8]) -> Answer {
        let Ok(entry) = SignedEntry::decode(body) else {
            return Answer::Refused("malformed: not a signed entry".into());
        };
        let Some(held) = self.machine.as_mut().and_then(Held::signer_held) else {
            return Answer::Refused("no signer runs on this machine".into());
        };
        let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        let what = match entry.body.change(p) {
            Ok(Change::Birth(_)) => "entry 0".to_string(),
            Ok(Change::AddMember(m)) => format!("add the member {}", hex(&m.peer_id)),
            Ok(Change::Remove(peer)) => format!("remove {}", hex(&peer)),
            Ok(Change::Binding { peer_id, .. }) => format!("a binding of {}", hex(&peer_id)),
            Ok(Change::ReplaceMemberKey(old, _)) => {
                format!("replace the device key of the member {}", hex(&old))
            }
            Ok(Change::ReplaceHubKey(old, _)) => {
                format!("replace the device key of the hub {}", hex(&old))
            }
            Ok(Change::SetHub(h)) => format!("add or change the hub {}", hex(&h.peer_id)),
            Ok(Change::SetRules(rules)) => format!("set the access rules ({} rules)", rules.len()),
            Ok(Change::SetLeases(_)) => "set the leases".to_string(),
            Ok(Change::Reinstate(ids)) => format!("lift {} notices", ids.len()),
            Ok(Change::Reroot { .. }) => "a re-root".to_string(),
            Err(_) => return Answer::Refused("malformed: its change does not decode".into()),
        };
        let log = held.signer.machine().log();
        let next = if entry.body.prev == log.head() {
            "the next entry after the signer's head"
        } else {
            "NOT the next entry after the signer's head"
        };
        let now = held.signer.time();
        let mut hubs = String::new();
        for hub in &log.state().hubs {
            let seen = match (
                held.heads.get(&hub.peer_id),
                held.heads_at.get(&hub.peer_id),
            ) {
                (Some(head), Some(at)) => format!(
                    "head {} seen {} s ago",
                    hex(&head[..8]),
                    now.saturating_sub(*at)
                ),
                _ => "no HEAD since the start".to_string(),
            };
            hubs.push_str(&format!("; hub {}: {seen}", hex(&hub.peer_id[..4])));
        }
        let guard = if held.signer.hub_guarded(p, body) {
            "; THIS IS A HUB'S BINDING INSIDE longest_absence OF ANOTHER'S (control 3.4): it is co-signed only with the explicit confirmation"
        } else {
            ""
        };
        Answer::Done(format!(
            "entry_id {}: {what}, epoch {}, {next}; the signer's head {}, caught up: {}{hubs}{guard}",
            hex(&entry.body.entry_id(p)),
            entry.body.epoch,
            hex(&log.head()[..8]),
            held.signer.caught_up()
        ))
    }

    /// An invite to co-sign reaches the signer, from a hub or from its console. Refused
    /// by its checks: answered now. Otherwise it waits for the key.
    fn cosign_in<P: Provider>(
        &mut self,
        p: &P,
        approved: Vec<u8>,
        from: Option<PeerId>,
        cmd: Option<u64>,
        out: &mut Vec<Effect>,
    ) {
        let mut invite_id = [0u8; 8];
        if let Some(bytes) = approved.get(34..42) {
            invite_id.copy_from_slice(bytes);
        }
        let Some(held) = self.machine.as_mut().and_then(Held::signer_held) else {
            self.counts.for_later += 1;
            return;
        };
        let job = InviteJob {
            approved,
            invite_id,
            from,
            cmd,
        };
        if held.invites.len() >= MAX_SUBS {
            self.cosign_answer(job, Err(1), out);
            return;
        }
        if let Err(why) = held.signer.judge_invite(p, &job.approved) {
            self.cosign_answer(job, Err(why.code()), out);
            return;
        }
        held.invites.push_back(job);
        held.key_asks.push_back(KeyUse::Invite);
        out.push(Effect::SignNow {
            with: KeyKind::Signer,
        });
    }

    /// The key is lent (or could not be) for the invite that waits first.
    fn cosign_sign<P: Provider>(
        &mut self,
        p: &P,
        secret: Option<k5control::sig::HybridSecret>,
        fresh: &mut dyn FreshBytes,
        out: &mut Vec<Effect>,
    ) {
        let Some(held) = self.machine.as_mut().and_then(Held::signer_held) else {
            return;
        };
        let Some(job) = held.invites.pop_front() else {
            self.counts.for_later += 1;
            return;
        };
        let result = match secret {
            // Its checks again, with the key in hand: the state may have moved.
            Some(secret) => held
                .signer
                .cosign_invite(p, &secret, &mut Fresh(fresh), &job.approved)
                .map_err(|why| {
                    if why == k5signer::InviteRefusal::NotSigner {
                        held.signer.mark_not_signer();
                    }
                    why.code()
                }),
            None => {
                out.push(Effect::Alarm(Alarm::Other(
                    "the signer's key could not be used: an invite was not co-signed".into(),
                )));
                // No code says "the key is not here": "not caught up" is the one that
                // tells the asker to come again.
                Err(1)
            }
        };
        self.cosign_answer(job, result, out);
    }

    /// `INVITE_SIGNED`, back the way the request came; at the console the whole invite
    /// is the command's answer, a file (control §9.1: "the whole invite is written to
    /// one").
    fn cosign_answer(
        &mut self,
        job: InviteJob,
        result: Result<Vec<u8>, u8>,
        out: &mut Vec<Effect>,
    ) {
        let code = match &result {
            Ok(_) => {
                self.counts.invites_cosigned += 1;
                0
            }
            Err(code) => {
                self.counts.invites_not_cosigned += 1;
                *code
            }
        };
        if let Some(peer) = job.from {
            // "Answered only when the bytes hold an `invite_id`" (§8.1): a frame that
            // decoded holds one.
            let (ctype, body) = Frame::InviteSigned {
                invite_id: job.invite_id,
                code,
                invite: result.clone().ok(),
            }
            .encode();
            out.push(Effect::Send { peer, ctype, body });
        }
        if let Some(id) = job.cmd {
            let answer = match result {
                Ok(bytes) => Answer::File {
                    bytes,
                    text: "the invite, co-signed".into(),
                },
                Err(code) => Answer::Refused(format!("INVITE_SIGNED code {code}: not co-signed")),
            };
            out.push(Effect::Answer { id, answer });
        }
    }

    /// A submission reaches the signer: it waits its turn behind those in hand.
    fn submit_in<P: Provider>(
        &mut self,
        p: &P,
        body: Vec<u8>,
        id: [u8; 32],
        via: Via,
        from: Option<PeerId>,
        out: &mut Vec<Effect>,
    ) -> &'static str {
        let Some(held) = self.machine.as_mut().and_then(Held::signer_held) else {
            self.counts.for_later += 1;
            return "refused: no signer runs on this machine";
        };
        if held.subs.len() >= MAX_SUBS {
            self.counts.submissions_refused += 1;
            self.sub_result(from, id, Code::NotCaughtUp as u8, out);
            return "refused: too many submissions are waiting at the signer; again later";
        }
        held.subs.push_back(Sub {
            body,
            via,
            from,
            id,
            stage: SubStage::New,
        });
        self.sub_go(p, out);
        "taken by the signer; its result will be in the status"
    }

    /// The first submission in hand, if it is not judged yet, is judged. Refused, or
    /// co-signed before: answered at once, and the next one's turn. Otherwise the
    /// record with its position is written, and the rest waits for that write.
    fn sub_go<P: Provider>(&mut self, p: &P, out: &mut Vec<Effect>) {
        loop {
            let Some(held) = self.machine.as_mut().and_then(Held::signer_held) else {
                return;
            };
            let Some(sub) = held.subs.front() else {
                return;
            };
            if !matches!(sub.stage, SubStage::New) {
                return;
            }
            let (body, via, from, id) = (sub.body.clone(), sub.via, sub.from, sub.id);
            if !held.bad.is_empty() {
                // "No signing until a write succeeds."
                held.subs.pop_front();
                self.counts.submissions_refused += 1;
                self.sub_result(from, id, Code::NotCaughtUp as u8, out);
                continue;
            }
            if let Some(answer) = held.signer.prepare(p, &body, via) {
                held.subs.pop_front();
                self.sub_answer(p, from, id, &answer, out);
                continue;
            }
            let file = files::signer_record(p, held.signer.records());
            let what = self.write(FileId::SignerRecord, file, out);
            if let Some(sub) = self
                .machine
                .as_mut()
                .and_then(Held::signer_held)
                .and_then(|held| held.subs.front_mut())
            {
                sub.stage = SubStage::Record(what);
            }
            return;
        }
    }

    /// A write landed: the first submission may move.
    fn sub_written<P: Provider>(
        &mut self,
        p: &P,
        file: FileId,
        what: WriteId,
        out: &mut Vec<Effect>,
    ) {
        let Some(held) = self.machine.as_mut().and_then(Held::signer_held) else {
            return;
        };
        let was_bad = held.bad.remove(&file);
        let mut done = None;
        if let Some(sub) = held.subs.front_mut() {
            match &mut sub.stage {
                SubStage::Record(write) if file == FileId::SignerRecord && what >= *write => {
                    // Its position is on the disk: now the key.
                    sub.stage = SubStage::Key;
                    held.key_asks.push_back(KeyUse::Submit);
                    out.push(Effect::SignNow {
                        with: KeyKind::Signer,
                    });
                }
                SubStage::Publish { waits, .. } => {
                    waits.retain(|(f, w)| !(*f == file && what >= *w));
                    if waits.is_empty() {
                        done = held.subs.pop_front();
                    }
                }
                _ => {}
            }
        }
        if let Some(Sub {
            from,
            id,
            stage: SubStage::Publish { answer, .. },
            ..
        }) = done
        {
            // The co-signed entry and the state are on the disk: sent first to the
            // machine it takes out of the roster (control §2.4, draft 140), then
            // published.
            if let (Some(entry), false) = (&answer.entry, answer.again) {
                self.sent_first(p, entry, out);
            }
            self.sub_answer(p, from, id, &answer, out);
            self.sub_go(p, out);
        } else if was_bad {
            self.sub_go(p, out);
        }
    }

    /// One of the signer's writes failed: the submission that waited on it is answered
    /// "again later", and nothing is co-signed until that file has been written.
    fn sub_write_failed<P: Provider>(&mut self, p: &P, file: FileId, out: &mut Vec<Effect>) {
        if !matches!(
            file,
            FileId::SignerRecord | FileId::SignerTime | FileId::State
        ) {
            return;
        }
        let Some(held) = self.machine.as_mut().and_then(Held::signer_held) else {
            return;
        };
        held.bad.insert(file);
        let waited = held.subs.front().is_some_and(|sub| match &sub.stage {
            SubStage::Record(_) => file == FileId::SignerRecord,
            SubStage::Publish { waits, .. } => waits.iter().any(|(f, _)| *f == file),
            _ => false,
        });
        if waited && let Some(sub) = held.subs.pop_front() {
            self.counts.submissions_refused += 1;
            self.sub_result(sub.from, sub.id, Code::NotCaughtUp as u8, out);
        }
        self.sub_go(p, out);
    }

    /// The daemon could not lend the key a submission waits for: "again later", with
    /// the alarm. Its position stays on the disk: the same body is signed when it comes
    /// again, and another body for that position is refused. Returns whether the
    /// failed `SignNow` was a submission's.
    fn sub_sign_failed<P: Provider>(
        &mut self,
        p: &P,
        with: KeyKind,
        out: &mut Vec<Effect>,
    ) -> bool {
        let Some(held) = self.machine.as_mut().and_then(Held::signer_held) else {
            return false;
        };
        if with != KeyKind::Signer {
            return false;
        }
        match held.key_asks.pop_front() {
            Some(KeyUse::Submit) => {
                self.sub_no_key(p, out);
                true
            }
            Some(KeyUse::Invite) => {
                self.cosign_sign(p, None, &mut NoFresh, out);
                true
            }
            // No key could be lent: this machine does not hold the one the re-root named.
            Some(KeyUse::TakeUp) => {
                self.key_taken(None);
                true
            }
            _ => false,
        }
    }

    /// The submission that waited for the key gets none.
    fn sub_no_key<P: Provider>(&mut self, p: &P, out: &mut Vec<Effect>) {
        let sub = self
            .machine
            .as_mut()
            .and_then(Held::signer_held)
            .filter(|held| {
                held.subs
                    .front()
                    .is_some_and(|s| matches!(s.stage, SubStage::Key))
            })
            .and_then(|held| held.subs.pop_front());
        let Some(sub) = sub else {
            self.counts.for_later += 1;
            return;
        };
        self.counts.submissions_refused += 1;
        out.push(Effect::Alarm(Alarm::Other(
            "the signer's key could not be used: a submission was answered \"again later\"".into(),
        )));
        self.sub_result(sub.from, sub.id, Code::NotCaughtUp as u8, out);
        self.sub_go(p, out);
    }

    /// The key is lent for the submission that waits for it: co-signed, and then the
    /// record (with the signed entry), the state and, with a heartbeat, the signer's
    /// time are written. It is published when they have landed.
    fn sub_sign<P: Provider>(
        &mut self,
        p: &P,
        secret: Option<k5control::sig::HybridSecret>,
        fresh: &mut dyn FreshBytes,
        out: &mut Vec<Effect>,
    ) {
        let Some(secret) = secret else {
            self.sub_no_key(p, out);
            return;
        };
        let Some(held) = self.machine.as_mut().and_then(Held::signer_held) else {
            return;
        };
        let Some(sub) = held
            .subs
            .front()
            .filter(|s| matches!(s.stage, SubStage::Key))
        else {
            self.counts.for_later += 1;
            return;
        };
        let (body, via, from, id) = (sub.body.clone(), sub.via, sub.from, sub.id);
        let answer = held
            .signer
            .submit(p, &secret, &mut Fresh(fresh), &body, via);
        if answer.code != Code::Accepted || answer.again {
            // Its rules were judged again with the key in hand, and say no now.
            held.subs.pop_front();
            self.sub_answer(p, from, id, &answer, out);
            self.sub_go(p, out);
            return;
        }
        let record = files::signer_record(p, held.signer.records());
        let state = files::state(p, &held.signer.machine().saved());
        // A heartbeat signed with a re-root: its `issued` is on the disk before it is
        // sent, as every heartbeat's is.
        let time = answer
            .heartbeat
            .as_ref()
            .and_then(|h| Heartbeat::decode(h).ok())
            .map(|h| h.issued.max(held.signer.time()));
        let mut waits = vec![
            (
                FileId::SignerRecord,
                self.write(FileId::SignerRecord, record, out),
            ),
            (FileId::State, self.write(FileId::State, state, out)),
        ];
        if let Some(time) = time {
            waits.push((
                FileId::SignerTime,
                self.write(FileId::SignerTime, files::signer_time(p, time), out),
            ));
        }
        if let Some(sub) = self
            .machine
            .as_mut()
            .and_then(Held::signer_held)
            .and_then(|held| held.subs.front_mut())
        {
            sub.stage = SubStage::Publish {
                waits,
                answer: Box::new(answer),
            };
        }
    }

    /// The signer's answer goes out. Co-signed, now or before: the entry to every hub
    /// (control §5.1 "each signed entry is published to every hub"), then the result
    /// the way the request came, then the heartbeat a re-root brought.
    fn sub_answer<P: Provider>(
        &mut self,
        p: &P,
        from: Option<PeerId>,
        id: [u8; 32],
        answer: &k5signer::Answer,
        out: &mut Vec<Effect>,
    ) {
        let hubs: Vec<PeerId> = self
            .order
            .iter()
            .filter(|peer| self.is_hub(peer))
            .copied()
            .collect();
        match &answer.entry {
            Some(entry) => {
                if answer.again {
                    self.counts.submissions_again += 1;
                } else {
                    self.counts.submissions_cosigned += 1;
                }
                let (ctype, frame) = Self::entry_frame(p, entry);
                for peer in &hubs {
                    out.push(Effect::Send {
                        peer: *peer,
                        ctype,
                        body: frame.clone(),
                    });
                }
            }
            None => self.counts.submissions_refused += 1,
        }
        if answer.binding_alarm {
            out.push(Effect::Alarm(Alarm::Other(
                "a second binding for one machine within 3,600 seconds was refused".into(),
            )));
        }
        if answer.overrode_hub_guard {
            out.push(Effect::Alarm(Alarm::Other(
                "a hub's binding was co-signed on the console's explicit confirmation, inside longest_absence of another".into(),
            )));
        }
        self.sub_result(from, answer.entry_id.unwrap_or(id), answer.code as u8, out);
        if let Some(heartbeat) = &answer.heartbeat {
            self.counts.heartbeats_signed += 1;
            for peer in &hubs {
                out.push(Effect::Send {
                    peer: *peer,
                    ctype: HEARTBEAT,
                    body: heartbeat.clone(),
                });
            }
        }
        out.push(Effect::Status(self.status()));
    }

    /// `SUBMIT_RESULT`, back the way the request came; the console's is kept for the
    /// status.
    fn sub_result(&mut self, from: Option<PeerId>, id: [u8; 32], code: u8, out: &mut Vec<Effect>) {
        match from {
            Some(peer) => {
                let (ctype, body) = Frame::SubmitResult { entry_id: id, code }.encode();
                out.push(Effect::Send { peer, ctype, body });
            }
            None => {
                if self.results.len() >= MAX_RESULTS {
                    self.results.remove(0);
                }
                self.results.push(format!("SUBMIT_RESULT code {code}"));
                // The signer's machine's own binding (draft 133).
                self.binding_result(id, code, out);
            }
        }
    }

    /// The signer accepted a re-root on its machine (one a hub delivered, or a held one
    /// at its hold's end): its record and its time changed and are saved (control
    /// §5.2).
    fn signer_accepted<P: Provider>(&mut self, p: &P, out: &mut Vec<Effect>) {
        let accepted = self
            .machine
            .as_mut()
            .and_then(Held::signer_held)
            .is_some_and(|held| held.signer.take_accepted());
        if accepted {
            self.write_signer_record(p, out);
            self.write_signer_time(p, out);
        }
    }

    /// A re-root made another key the active signer key (control §5.2, drafts 126 and
    /// 127: "a machine that holds the key a re-root makes active becomes the signer on
    /// accepting it"). Whether this machine holds that key only the daemon can say, so
    /// it is asked for the signer's key once, by the request a signature uses; nothing
    /// is signed with what it lends ([`Node::key_taken`]). And once the key is taken up
    /// and no state write is out, the catch-up's asks go: `HEAD` and `GET_HELD` to every
    /// hub this machine holds a session with, and no `TIME` ask (it did not restart).
    fn key_change_check(&mut self, out: &mut Vec<Effect>) {
        let state_out = self.state_waits.is_some();
        let Some(held) = self.machine.as_mut().and_then(Held::signer_held) else {
            return;
        };
        if held.signer.key_changed() && !held.key_asked {
            held.key_asked = true;
            // A heartbeat that was due is not signed. If the key was already asked for
            // it, that request serves this, and no second one goes.
            let beat_asked = held.beat.take().is_some_and(|beat| beat.asked);
            let its_ask = held.key_asks.iter().position(|u| *u == KeyUse::Beat);
            match (beat_asked, its_ask) {
                (true, Some(at)) => held.key_asks[at] = KeyUse::TakeUp,
                _ => {
                    held.key_asks.push_back(KeyUse::TakeUp);
                    out.push(Effect::SignNow {
                        with: KeyKind::Signer,
                    });
                }
            }
        }
        if !held.catch_up_owed || state_out {
            return;
        }
        held.catch_up_owed = false;
        let hubs: Vec<PeerId> = self
            .order
            .iter()
            .filter(|peer| self.is_hub(peer) && **peer != self.me)
            .copied()
            .collect();
        for hub in hubs {
            let before = out.len();
            self.head_to(hub, out);
            // Its `HEAD` starts that session's 60 seconds again (control §4.1), wherever
            // this was called from: when the key is lent, nothing else notes it.
            if let (true, Some(secs)) = (out.len() > before, self.secs) {
                self.head_sent.insert(hub, secs);
            }
            self.signer_asks(hub, out);
        }
    }

    /// The daemon's answer to the take-up's request: the key it lends (`None`: it could
    /// lend none). If its public half is the active signer key of this machine's state,
    /// this machine is the signer with it: it is not caught up, and every hub's answer
    /// is owed again, to asks sent from now on (what a hub answered before, and an
    /// answer still on its way to an earlier ask, do not count). Otherwise it is no
    /// longer the signer. Nothing is signed here.
    fn key_taken(&mut self, lent: Option<&k5control::sig::HybridSecret>) {
        let Some(held) = self.machine.as_mut().and_then(Held::signer_held) else {
            return;
        };
        held.key_asked = false;
        // Nothing waits for this answer (it was given already): nothing is done twice.
        if !held.signer.key_changed() {
            return;
        }
        let holds =
            lent.is_some_and(|key| *key.public() == held.signer.machine().log().state().signer);
        held.signer.holds_key(holds);
        if !holds {
            return;
        }
        held.said_not_signer = false;
        held.heads.clear();
        held.catch_up_owed = true;
        self.signer_whole.clear();
        for ask in self.held_asked.values_mut() {
            ask.nonces.clear();
            ask.ends.clear();
        }
        self.counts.signer_took_key += 1;
    }

    /// This machine is no longer the signer (control §5.2, draft 79): said once, with
    /// the alarm, and what waited for the key is answered "come again".
    fn not_signer_check(&mut self, out: &mut Vec<Effect>) {
        let Some(held) = self.machine.as_mut().and_then(Held::signer_held) else {
            return;
        };
        if !held.signer.not_signer() || held.said_not_signer {
            return;
        }
        held.said_not_signer = true;
        held.beat = None;
        self.counts.signer_stopped += 1;
        out.push(Effect::Alarm(Alarm::Other(
            "this machine is no longer the signer: its key is not the active signer key of its state (a re-root named another, or its signature does not verify). It signs nothing; stop it".into(),
        )));
        out.push(Effect::Status(self.status()));
    }

    /// The signer's `TIME` ask to a hub (control §5.2, draft 69). The first ask since
    /// the start, or since the last evaluation, opens a round.
    fn time_ask(&mut self, hub: PeerId, out: &mut Vec<Effect>) {
        let now = self.secs.unwrap_or(0);
        let Some(held) = self.machine.as_mut().and_then(Held::signer_held) else {
            return;
        };
        held.time_asked.insert(hub);
        if held.time_round.is_none() {
            held.time_round = Some((now, BTreeSet::new()));
        }
        self.counts.time_asks += 1;
        let (ctype, body) = Frame::TimeAsk.encode();
        out.push(Effect::Send {
            peer: hub,
            ctype,
            body,
        });
    }

    /// The round of `TIME` asks is over: every hub in the list has answered it, or 10
    /// seconds have passed since its first ask. The signer evaluates (its time moves
    /// forward only if more than half of the hubs gave a candidate, to the lowest of
    /// them). With too few, it asks again 60 seconds after this evaluation, a round of
    /// its own (CQ-69-1).
    fn time_eval(&mut self) {
        let now = self.secs.unwrap_or(0);
        let Some(held) = self.machine.as_mut().and_then(Held::signer_held) else {
            return;
        };
        held.time_round = None;
        let events = held.signer.time_eval();
        held.time_again = (!held.signer.enough_reports()).then_some(now + TIME_AGAIN);
        held.take(events);
        self.counts.time_evals += 1;
    }

    /// The clock's part of the signer's time rounds: a round that has run 10 seconds is
    /// evaluated; a round that is owed is opened, with an ask to every hub it has a
    /// session with.
    fn time_tick(&mut self, out: &mut Vec<Effect>) {
        let now = self.secs.unwrap_or(0);
        let Some(held) = self.machine.as_mut().and_then(Held::signer_held) else {
            return;
        };
        if held
            .time_round
            .as_ref()
            .is_some_and(|(began, _)| now >= began + TIME_WAIT)
        {
            self.time_eval();
            return;
        }
        if held.time_again.is_some_and(|at| now >= at) {
            held.time_again = None;
            for peer in self.order.clone() {
                if self.is_hub(&peer) {
                    self.time_ask(peer, out);
                }
            }
        }
    }

    // ----------------------------------------------------------------------------
    // Time
    // ----------------------------------------------------------------------------

    /// How many seconds from `secs` the clock may run in one step: to the next second at
    /// which something of this node's is due by the clock alone. **The one list of
    /// them.** The clock's loop ([`Node::advance`]) stops at each, so that what is due
    /// is done in its own second; and [`Node::next_deadline`] asks for a `Tick` at the
    /// first of them, so that a machine to which nothing arrives is run at that second
    /// and not at the next `est` save. (They were two lists once, and the second lacked
    /// the signer's heartbeat, the end of a `TIME` round, a session's next `HEAD` and a
    /// kept ask's next second: a signer with quiet hubs signed its first heartbeat 60
    /// seconds after its catch-up, not one.)
    fn step_bound(&self, secs: u64) -> u64 {
        // The next `est` save.
        let mut step = EST_EVERY - secs % EST_EVERY;
        // An ask kept for the next second is answered when it begins (§8.2).
        if !self.kept_entries.is_empty() || !self.kept_parts.is_empty() {
            step = 1;
        }
        if let Some(due) = self.catch_up_due() {
            step = step.min(due.saturating_sub(secs).max(1));
        }
        // A pass that waits for the entry it names (control §10 step 2).
        if let Some(due) = self.pass_wait_due() {
            step = step.min(due.saturating_sub(secs).max(1));
        }
        // A request of this machine's own that is sent again (control §8).
        if let Some(due) = self.again_due() {
            step = step.min(due.saturating_sub(secs).max(1));
        }
        // A pending binding's wait (control §3.4, draft 133).
        if let Some(due) = self.binding_due_in() {
            step = step.min(due.max(1));
        }
        // What the roster machine does by its clock alone: a hold's end, a lease's, a
        // pass's (one it honours, one it holds), a kept notice's 600 seconds, a walk's
        // ask that waits for a peer's next round.
        if let Some(due) = self.machine.as_ref().and_then(|m| m.next_due_in()) {
            step = step.min(due.max(1));
        }
        // A part that is late.
        if let Some(due) = self.fetches.due_in() {
            step = step.min(due.max(1));
        }
        // A write that failed, to make again.
        for at in self.again.values() {
            step = step.min(at.saturating_sub(secs).max(1));
        }
        // A session's `HEAD` again, 60 seconds after its last (control §4.1).
        if let Some(due) = self.heads_due_in(secs) {
            step = step.min(due.max(1));
        }
        let again = self.held_due().map(|at| at.saturating_sub(secs));
        let invite = self
            .invites
            .iter()
            .map(|held| held.ends.saturating_sub(secs))
            .min();
        let door = self.door_due().map(|at| at.saturating_sub(secs));
        for due in [again, door, invite].into_iter().flatten() {
            step = step.min(due.max(1));
        }
        if let Some(Held::Signer(held)) = &self.machine {
            // A heartbeat falls due at a second of its own, so that its `issued` is
            // that second's; a round of `TIME` asks ends on its tenth.
            if let Some(due) = held.signer.heartbeat_due_in() {
                step = step.min(due.max(1));
            }
            let round = held.time_round.as_ref().map(|(began, _)| began + TIME_WAIT);
            for at in [round, held.time_again].into_iter().flatten() {
                step = step.min(at.saturating_sub(secs).max(1));
            }
        }
        step
    }

    /// The clock moved: the whole seconds since the last input run on the machine, with
    /// `est` written whenever the clock's seconds reach a multiple of 60.
    fn advance<P: Provider>(&mut self, p: &P, now: Now, out: &mut Vec<Effect>) {
        let now_secs = now.ms / 1000;
        let Some(mut secs) = self.secs else {
            self.secs = Some(now_secs);
            return;
        };
        if now_secs < secs {
            // No time passed (interface §2). One caller reads one clock, so this should
            // never be seen; the guard stays.
            self.counts.clock_back += 1;
            out.push(Effect::Alarm(Alarm::Other("the clock went back".into())));
            return;
        }
        if self.stage != Stage::Running {
            self.secs = Some(now_secs);
            return;
        }
        while secs < now_secs {
            // The clock ran and this node's timers did not (the machine slept, or the
            // process was stopped): what fell due meanwhile is done once, now, and not
            // once for each time it fell due. The seconds run on the machine in one
            // step (its time, its holds, what it waits for), and each periodic send (a
            // `TIME` round, a session's `HEAD`, a heartbeat, a repeat) then finds itself
            // due once. Stepped second by second, a day's sleep sent 1,200 `TIME` rounds
            // and as many `HEAD`s and heartbeats, all in the instant of waking.
            let left = now_secs - secs;
            let slept = left > SLEPT_SECS;
            let step = if slept {
                left
            } else {
                left.min(self.step_bound(secs))
            };
            let mut asks = Vec::new();
            if let Some(Held::Signer(held)) = &mut self.machine {
                // The signer's clock: its time, its machine's timers, what it waits
                // for from each hub (a head with no progress in 10 seconds, the third
                // such, the 600 seconds a hub is then ignored).
                let events = held.signer.advance(step);
                self.counts.for_later += held.take(events).len() as u64;
            }
            if let Some(machine) = self.machine.as_mut().and_then(Held::own) {
                // What a tick does besides time (a hold that ends, a kept notice that
                // is dropped) is slice 2's and slice 3's to act on.
                for did in machine.tick(step) {
                    match did {
                        Did::Noted(Noted::DropKept(_)) => self.counts.notices_dropped += 1,
                        // A pass that ran out, a hold that ended: what the roster says
                        // is said again after the tick, and the hold's end has its own
                        // step below.
                        _ => self.counts.for_later += 1,
                    }
                }
                // A walk's asks that waited for a peer's next round (control §4.1).
                asks = machine.asks_due();
            }
            secs += step;
            self.secs = Some(secs);
            self.kept_asks(out);
            for (peer, want) in asks {
                self.ask_by_name(peer, want, out);
            }
            self.time_tick(out);
            self.signer_events(p, out);
            self.beat_check(p, out);
            self.reroots_due();
            self.again_tick(secs, out);
            // After the repeats that are over have been let go: a wait for an answer
            // runs from then (draft 133).
            self.binding_tick(step);
            self.invites_check(out);
            self.hold_tick(p, out);
            self.door_tick(out);
            self.own_passes_gone(p, out);
            // A part that did not come in 5 seconds; a bar that ended.
            let late = self.fetches.tick(step);
            self.fetch_do(late, None, out);
            // After a sleep `est` is saved at once: its 60-second mark was missed.
            if secs.is_multiple_of(EST_EVERY) || slept {
                self.write_est(p, out);
                self.write_signer_time(p, out);
                // What is left of a pending binding's wait (draft 133: "the waits are
                // kept across a restart, each with how much of it has run").
                if self.binding_counting() {
                    self.write_binding(p, out);
                }
                // A held re-root is saved again every 60 seconds with how much of its
                // hold has run (control §4.3 "Kept").
                if self.machine.as_ref().is_some_and(|m| m.timing()) {
                    self.write_state(p, out);
                }
            }
            self.heads_due(secs, out);
            self.catch_up_tick(out);
            self.pass_waits_tick(secs);
            let due: Vec<FileId> = self
                .again
                .iter()
                .filter(|(_, at)| **at <= secs)
                .map(|(file, _)| *file)
                .collect();
            for file in due {
                self.again.remove(&file);
                match file {
                    FileId::Est => self.write_est(p, out),
                    FileId::Top => self.write_top(p, out),
                    FileId::State => self.write_state(p, out),
                    FileId::SignerTime => self.write_signer_time(p, out),
                    FileId::SignerRecord => self.write_signer_record(p, out),
                    FileId::Binding => {
                        self.write_binding(p, out);
                    }
                    _ => {}
                }
            }
        }
        self.refresh(out);
    }

    // ----------------------------------------------------------------------------
    // Start and restore
    // ----------------------------------------------------------------------------

    fn start(&mut self, role: Role, me: PeerId, next: Option<PeerId>, out: &mut Vec<Effect>) {
        if self.stage != Stage::New {
            self.counts.not_running += 1;
            return;
        }
        self.stage = Stage::Reading;
        self.role = role;
        self.me = me;
        self.next_me = next;
        let mut files = vec![FileId::State, FileId::Top, FileId::Est, FileId::Binding];
        if role == Role::Signer {
            files.extend([FileId::SignerRecord, FileId::SignerTime]);
        }
        for file in files {
            self.next_read += 1;
            let what = ReadId(self.next_read);
            self.reads.insert(what, file);
            out.push(Effect::ReadBack { what, file });
        }
    }

    fn on_read<P: Provider>(
        &mut self,
        p: &P,
        what: ReadId,
        result: Result<&[u8], Missing>,
        out: &mut Vec<Effect>,
    ) {
        let Some(file) = self.reads.remove(&what) else {
            self.counts.not_running += 1;
            return;
        };
        if let FileId::Fetch(id) = file {
            self.joined(p, id, result, out);
            return;
        }
        self.read.insert(file, result.map(<[u8]>::to_vec));
        if self.stage == Stage::Reading && self.reads.is_empty() {
            self.restore(p, out);
        }
    }

    /// Stops: the daemon stays up with the tunnel down and every command is answered
    /// with the alarm (ruling A10).
    fn stop(&mut self, alarm: Alarm, out: &mut Vec<Effect>) {
        self.stage = Stage::Stopped;
        self.machine = None;
        self.stopped_why = Some(alarm.clone());
        out.push(Effect::Alarm(alarm));
    }

    /// A time file as read: its value, or `None` with an alarm if it was there and was
    /// not ours. A file that is simply not there is no alarm: a machine that has heard
    /// no heartbeat has none.
    fn time_file<T>(
        file: FileId,
        read: Option<Result<Vec<u8>, Missing>>,
        decode: impl FnOnce(&[u8]) -> Result<T, files::Corrupt>,
        out: &mut Vec<Effect>,
    ) -> Option<T> {
        let was = match read {
            Some(Ok(bytes)) => match decode(&bytes) {
                Ok(value) => return Some(value),
                Err(files::Corrupt) => DiskFinding::Corrupt,
            },
            Some(Err(Missing::NotFound)) | None => return None,
            Some(Err(missing)) => DiskFinding::Missing(missing),
        };
        out.push(Effect::Alarm(Alarm::Disk {
            file,
            was,
            did: DiskAction::StartedWithout,
        }));
        None
    }

    fn restore<P: Provider>(&mut self, p: &P, out: &mut Vec<Effect>) {
        let mut saved = match self.read.remove(&FileId::State) {
            Some(Ok(bytes)) => match files::read_state(p, &bytes) {
                Ok(saved) => saved,
                Err(files::Corrupt) => {
                    return self.stop(
                        Alarm::Disk {
                            file: FileId::State,
                            was: DiskFinding::Corrupt,
                            did: DiskAction::Stopped,
                        },
                        out,
                    );
                }
            },
            Some(Err(Missing::NotFound)) | None => {
                self.stage = Stage::NotJoined;
                out.push(Effect::Status(self.status()));
                return;
            }
            Some(Err(missing)) => {
                return self.stop(
                    Alarm::Disk {
                        file: FileId::State,
                        was: DiskFinding::Missing(missing),
                        did: DiskAction::Stopped,
                    },
                    out,
                );
            }
        };
        let top = Self::time_file(
            FileId::Top,
            self.read.remove(&FileId::Top),
            |b| files::read_top(p, b),
            out,
        );
        let est = Self::time_file(
            FileId::Est,
            self.read.remove(&FileId::Est),
            |b| files::read_est(p, b),
            out,
        );
        // "`Top` or `Est` missing: it starts from the other, or from nothing, and holds
        // no lease until a heartbeat" (interface §7).
        saved.top = top.as_ref().map(|t| t.top).or(est);
        saved.est = est.or(saved.top);
        // The heartbeat the file holds is kept only if it is the one `top` is of.
        self.heartbeat = top.and_then(|t| {
            let bytes = t.heartbeat?;
            let beat = Heartbeat::decode(&bytes).ok()?;
            (beat.issued == t.top).then_some(bytes)
        });
        saved.top_heartbeat = self.heartbeat.is_some();
        let hub = (self.role == Role::Hub).then_some(self.me);
        let machine = match Machine::restore(p, &saved, hub) {
            Ok(machine) => machine,
            Err(_) => {
                return self.stop(
                    Alarm::Disk {
                        file: FileId::State,
                        was: DiskFinding::Corrupt,
                        did: DiskAction::Stopped,
                    },
                    out,
                );
            }
        };
        // The configuration and the roster must agree on what this machine is: which
        // of them is right is a person's to say (v2.4).
        let listed_hub = machine
            .log()
            .state()
            .hubs
            .iter()
            .any(|h| h.peer_id == self.me);
        if listed_hub != (self.role == Role::Hub) {
            return self.stop(
                Alarm::Other(format!(
                    "this machine is configured as {:?} and the roster {} it as a hub",
                    self.role,
                    if listed_hub { "lists" } else { "does not list" }
                )),
                out,
            );
        }
        let network_id = machine.log().network_id();
        let frozen = machine.log().frozen().is_some();
        self.suspended = machine.notices().iter().any(|n| n.peer_id == self.me);
        self.machine = Some(self.held(p, machine, out));
        self.stage = Stage::Running;
        if self.suspended {
            out.push(Effect::Suspended(true));
        }
        // A freeze is saved (control §4.2, draft 123), and a frozen machine "shows an
        // alarm in its status": one that starts frozen raises it again, since the
        // daemon holds the alarms of this run only.
        if frozen {
            out.push(Effect::Alarm(Alarm::Other(
                "a fork: two co-signed entries on one parent; the log is frozen until a re-root"
                    .into(),
            )));
        }
        // A binding of its own that was pending (draft 133); if it was applied while
        // the machine was down, that is said before this step's `Admit`s.
        let kept = self.read.remove(&FileId::Binding);
        self.binding_restore(p, kept, out);
        self.binding_ended(out);
        // A device key replaced while the machine was down, or before the daemon made it
        // its own: said before this step's `Admit`s (interface v2.20).
        self.device_step(out);
        // Before anything is presented and before any `admit` is answered.
        self.own_start_charge(p, out);
        self.refresh(out);
        out.push(Effect::Ready { network_id });
    }

    // ----------------------------------------------------------------------------
    // Who is admitted, and what the daemon is told of the roster
    // ----------------------------------------------------------------------------

    /// Whether policy gives this machine no session at all with `peer` (policy §2's
    /// table, which only lowers what the control plane says). A hub's answer for a
    /// member is the control plane's alone, and a hub is always a peer. The signer's
    /// machine has sessions with hubs only. Between two other members there is a
    /// session only if `may_talk`: "any other member (no rule connects the two): no. No
    /// handshake is answered and no session exists". Roles and members are read from
    /// the WORKING state (policy §1): a member on the carried-removal list is none.
    fn no_session_by_policy(&self, state: &State, peer: &PeerId) -> bool {
        if state.hubs.iter().any(|h| &h.peer_id == peer) || self.role == Role::Hub {
            return false;
        }
        if self.role == Role::Signer {
            return true;
        }
        let carried: &[PeerId] = self
            .machine
            .as_ref()
            .map_or(&[], |m| m.log().carried_removals());
        let is_hub = |p: &PeerId| state.hubs.iter().any(|h| &h.peer_id == p);
        !policy::row(
            &state.rules,
            |p| policy::working_role(state, carried, p),
            is_hub,
            &self.me,
            peer,
        )
        .allows()
    }

    /// Whether this node has told the daemon that `peer` is admitted (a hub's door for
    /// a suspended member counts: it is a session K5P makes).
    fn admitted(&self, peer: &PeerId) -> bool {
        self.said
            .iter()
            .any(|(p, admit)| p == peer && *admit != Admit::No)
    }

    /// Control §6.3 rule 6 (draft 139): whether this machine holds a roster and is listed
    /// in it neither as a member nor as a hub, under the `peer_id` this node runs as.
    /// Such a machine admits no one, a hub included. A machine that holds no roster is
    /// not one: a joiner has none until §9.2 step 7's check has passed, and its step 8
    /// handshake as a member stands.
    ///
    /// **A machine whose own device key an entry replaced is one, whichever key the
    /// entry names** (control §3.4, §2.4): "from the step in which it applies the entry
    /// it is the new `peer_id`", and "every session it holds is then erased". This node
    /// runs as the old `peer_id` until the daemon has made the next key its own and
    /// started it again, and until then it admits no one, its own new `peer_id`
    /// included, and holds no invite: the old process answers nothing. (The first node
    /// went on admitting every peer in that case, and its process answered a handshake
    /// for the new `peer_id` a moment before it ended: the peer was left holding a
    /// session with nobody.) Whether the key is one this machine holds decides only what
    /// it says ([`Node::device_step`]): `OwnDeviceReplaced`, or the alarm that it is
    /// removed.
    fn out_of_its_roster(&self) -> bool {
        self.machine.as_ref().is_some_and(|machine| {
            let state = machine.log().state();
            let listed = |id: &PeerId| {
                state.members.iter().any(|m| &m.peer_id == id)
                    || state.hubs.iter().any(|h| &h.peer_id == id)
            };
            !listed(&self.me)
        })
    }

    /// What the node says of every listed peer now.
    fn answers(&self) -> Vec<(PeerId, Admit)> {
        let Some(machine) = &self.machine else {
            return Vec::new();
        };
        let state = machine.log().state();
        // A machine that is not in the roster it holds admits no one (§6.3 rule 6): the
        // rule that a hub's own session is never leased is for a machine the roster
        // lists. Its hubs answer it nothing from the entry that removed it (K5P §2).
        let out_of_it = self.out_of_its_roster();
        machine
            .admissions(&self.me)
            .into_iter()
            .filter(|(peer, _)| peer != &self.me)
            .map(|(peer, admit)| {
                let admit = match admit {
                    _ if out_of_it => Admit::No,
                    _ if self.no_session_by_policy(state, &peer) => Admit::No,
                    // A machine that holds a notice in force against itself treats
                    // every member that is not a hub as gone, until the notice ends
                    // (control §7, §6.4; draft 103). What it holds with hubs stays: that
                    // is the door.
                    _ if self.suspended && !state.hubs.iter().any(|h| h.peer_id == peer) => {
                        Admit::No
                    }
                    // A re-arm counts only once its `est` is on disk (rule 7): until
                    // then the leases are as they were after the start, out. Never for
                    // a hub: "a hub's own session is never leased" (rule 6), so a member's
                    // session with a hub is a normal one whatever its lease, and K5P's
                    // `DEAD_AFTER`, which never fires on a control-only session, can
                    // notice a hub that restarted.
                    Admit::Yes { .. }
                        if self.rearm_waits.is_some()
                            && self.role != Role::Hub
                            && !state.hubs.iter().any(|h| h.peer_id == peer) =>
                    {
                        Admit::Yes {
                            direct: false,
                            relayed: false,
                        }
                    }
                    other => other,
                };
                (peer, admit)
            })
            .collect()
    }

    fn record(state: &State, peer: &PeerId) -> Option<PeerRecord> {
        if let Some(h) = state.hubs.iter().find(|h| &h.peer_id == peer) {
            return Some(PeerRecord {
                hub: true,
                // A hub has no role number (control §3.3 gives members 1 to 5).
                role: 0,
                static_key: h.s,
                kem_key: h.ek_s.to_vec().into_boxed_slice(),
                suites: h.suites,
                v4: [0; 4],
                v6: [0; 16],
                hub_addr: Some(HubAddr {
                    addr4: h.addr4,
                    port4: h.port4,
                    addr6: h.addr6,
                    port6: h.port6,
                }),
            });
        }
        let m = state.members.iter().find(|m| &m.peer_id == peer)?;
        Some(PeerRecord {
            hub: false,
            role: m.role,
            static_key: m.s,
            kem_key: m.ek_s.to_vec().into_boxed_slice(),
            suites: m.suites,
            v4: m.v4,
            v6: m.v6,
            hub_addr: None,
        })
    }

    /// Whether the signer's machine has co-signed an entry that is not on the disk yet
    /// (its record, its state): what that entry changed is not said before it is saved
    /// and sent first to the machine it removes (control §2.4).
    fn publishing(&self) -> bool {
        self.machine
            .as_ref()
            .and_then(Held::signer_ref)
            .is_some_and(|held| {
                held.subs
                    .front()
                    .is_some_and(|sub| matches!(sub.stage, SubStage::Publish { .. }))
            })
    }

    /// Says what changed, and only that: `Admit` and `Forget` for each peer whose answer
    /// is new, `Roster` and `Policy` when theirs is. Nothing while an entry waits for
    /// the disk: what it changed is said when it is saved.
    fn refresh(&mut self, out: &mut Vec<Effect>) {
        if self.state_waits.is_some() {
            return;
        }
        if self.publishing() {
            return;
        }
        self.invites_check(out);
        // The notice against this machine has ended (an entry it applied, now saved):
        // it is no longer behind the door (control §7, rule 1). Said before what
        // follows, so that K5P erases every session with each hub and starts one
        // handshake with each (K5P §2) before the members that are no hubs come back.
        let still = self
            .machine
            .as_ref()
            .is_some_and(|m| m.notices().iter().any(|n| n.peer_id == self.me));
        if self.suspended && !still {
            self.suspended = false;
            self.door_asks.clear();
            self.door_heads.clear();
            self.own_notice_to.clear();
            out.push(Effect::Suspended(false));
        }
        let Some(machine) = &self.machine else {
            return;
        };
        let state = machine.log().state();
        // This machine's own record's list, said before the `Admit`s it decides
        // (interface v2.16).
        let own = Self::record(state, &self.me).map(|r| r.suites);
        if let Some(suites) = own
            && self.suites_said != Some(suites)
        {
            self.suites_said = Some(suites);
            out.push(Effect::OwnSuites(suites));
        }
        let now = self.answers();
        let mut to_say = changes(&self.said, &now);
        // An answer that stands, for a peer whose record is no longer the one last
        // said: said again, with the record as it is now.
        let head = machine.log().head();
        if self.records_head != Some(head) {
            self.records_head = Some(head);
            for (peer, admit) in &now {
                if *admit != Admit::No
                    && !to_say.iter().any(|(p, _)| p == peer)
                    && Self::record(state, peer)
                        .is_some_and(|r| self.said_records.get(peer) != Some(&r))
                {
                    to_say.push((*peer, *admit));
                }
            }
            to_say.sort_unstable_by_key(|(peer, _)| *peer);
        }
        // In this batch, every `Forget` comes before any `Admit` (interface v2.20): a
        // record that takes the place of another, with its static key and its addresses
        // (a device-key replacement, control §3.4; or a removal and an add that reuses
        // the removed member's address, in one entry), is admitted once the one it
        // replaces is gone. Each part keeps its order by peer.
        to_say.sort_by_key(|(_, admit)| *admit != Admit::No);
        for (peer, admit) in to_say {
            let was = self.said.iter().find(|(p, _)| p == &peer).map(|(_, a)| *a);
            // "A hub at which a suspension ends, the machine still being a member, sends
            // its `HEAD` on each session it holds with that machine and then erases the
            // session, in that order at that instant" (control §7, rule 3). The `Admit`
            // below is what erases it (K5P §2).
            if was == Some(Admit::Door)
                && matches!(admit, Admit::Yes { .. })
                && self.sessions.iter().any(|(p, _)| p == &peer)
            {
                self.head_to(peer, out);
            }
            let data = match admit {
                Admit::No => {
                    // Nothing was ever said of a peer first seen as "no".
                    if was.is_some_and(|a| a != Admit::No) {
                        out.push(Effect::Forget { peer });
                    }
                    self.said_records.remove(&peer);
                    continue;
                }
                Admit::Door => Lease::default(),
                Admit::Yes { direct, relayed } => Lease { direct, relayed },
            };
            if let Some(record) = Self::record(state, &peer) {
                self.said_records.insert(peer, record.clone());
                out.push(Effect::Admit {
                    peer,
                    record,
                    suspended: admit == Admit::Door,
                    data,
                });
            }
        }
        self.said = now;
        let mut head8 = [0u8; 8];
        head8.copy_from_slice(&machine.log().head()[..8]);
        let roster = (machine.log().head_epoch(), head8);
        if self.roster_said != Some(roster) {
            self.roster_said = Some(roster);
            out.push(Effect::Roster {
                epoch: roster.0,
                head8,
            });
        }
        let party = |kind: u8, id: &[u8; 16]| match kind {
            1 => Party::Role(id[0]),
            2 => Party::Member(*id),
            _ => Party::Any,
        };
        let rules: Vec<Rule> = state
            .rules
            .iter()
            .map(|r| Rule {
                from: party(r.from_kind, &r.from),
                to: party(r.to_kind, &r.to),
                proto: r.proto,
                port_lo: r.port_lo,
                port_hi: r.port_hi,
            })
            .collect();
        // The members of the WORKING state (policy §1: "Roles and `peer_id`s are read
        // from the machine's working state"; control §4.2: the state at its head, with
        // every member on its carried-removal list treated as removed). Interface v2.9.
        let carried = machine.log().carried_removals();
        // A notice in force against a member: it stays in the list, marked (v2.14).
        let suspended: Vec<PeerId> = machine.notices().iter().map(|n| n.peer_id).collect();
        let members: Vec<PolicyMember> = state
            .members
            .iter()
            .filter(|m| !carried.contains(&m.peer_id))
            .map(|m| PolicyMember {
                peer: m.peer_id,
                name: m.name,
                role: m.role,
                v4: m.v4,
                v6: m.v6,
                suspended: suspended.contains(&m.peer_id),
            })
            .collect();
        if self.policy_said.as_ref() != Some(&(rules.clone(), members.clone())) {
            self.policy_said = Some((rules.clone(), members.clone()));
            out.push(Effect::Policy { rules, members });
        }
    }

    // ----------------------------------------------------------------------------
    // The disk
    // ----------------------------------------------------------------------------

    fn write(&mut self, file: FileId, bytes: Vec<u8>, out: &mut Vec<Effect>) -> WriteId {
        let n = self.next_write.entry(file).or_insert(0);
        *n += 1;
        let what = WriteId(*n);
        self.again.remove(&file);
        out.push(Effect::Write { what, file, bytes });
        what
    }

    fn write_est<P: Provider>(&mut self, p: &P, out: &mut Vec<Effect>) {
        let Some(est) = self.machine.as_ref().and_then(|m| m.time().1) else {
            return;
        };
        let what = self.write(FileId::Est, files::est(p, est), out);
        // A later write of `est` covers the one a re-arm waits for.
        if self.rearm_waits.is_some() {
            self.rearm_waits = Some(what);
        }
    }

    /// The signer's record as it is now (a write of it that failed, made again).
    fn write_signer_record<P: Provider>(&mut self, p: &P, out: &mut Vec<Effect>) {
        let Some(file) = self
            .machine
            .as_ref()
            .and_then(Held::signer)
            .map(|s| files::signer_record(p, s.records()))
        else {
            return;
        };
        self.write(FileId::SignerRecord, file, out);
    }

    /// The signer's time, on the signer's machine (control §5.2).
    fn write_signer_time<P: Provider>(&mut self, p: &P, out: &mut Vec<Effect>) {
        let Some(time) = self
            .machine
            .as_ref()
            .and_then(Held::signer)
            .map(Signer::time)
        else {
            return;
        };
        self.write(FileId::SignerTime, files::signer_time(p, time), out);
    }

    /// What this node runs on `machine`: on the signer's machine, a signer started from
    /// its record and its time as saved (interface §6.2). A record that is missing or
    /// not ours starts it as "lost", with the alarm: it then judges every body afresh
    /// once caught up and holds back as control §5.1 says. After any start it signs
    /// nothing until it has caught up from the hubs.
    fn held<P: Provider>(&mut self, p: &P, machine: Machine, out: &mut Vec<Effect>) -> Held {
        if self.role != Role::Signer {
            return Held::Own(Box::new(machine));
        }
        let was = match self.read.remove(&FileId::SignerRecord) {
            Some(Ok(bytes)) => match files::read_signer_record(p, &bytes) {
                Ok(records) => Ok(records),
                Err(files::Corrupt) => Err(DiskFinding::Corrupt),
            },
            Some(Err(missing)) => Err(DiskFinding::Missing(missing)),
            None => Err(DiskFinding::Missing(Missing::NotFound)),
        };
        let records = match was {
            Ok(records) => Some(records),
            Err(was) => {
                out.push(Effect::Alarm(Alarm::Disk {
                    file: FileId::SignerRecord,
                    was,
                    did: DiskAction::StartedWithout,
                }));
                None
            }
        };
        let saved = Self::time_file(
            FileId::SignerTime,
            self.read.remove(&FileId::SignerTime),
            |b| files::read_signer_time(p, b),
            out,
        )
        .unwrap_or(0);
        // Control §5.2 (draft 128): at a start the signer's time is the highest of its
        // saved value, its machine's `est` and the `time` of the last re-root on its log.
        // A machine that starts as the signer and was not the signer before (the
        // standby's host after a switch) has no saved value; from 0 its heartbeats
        // would be below every `top` for good.
        let est = machine.time().1.unwrap_or(0);
        let reroot = machine
            .log()
            .last_reroot_time(p)
            .map_or(0, |(time, _)| time);
        let time = saved.max(est).max(reroot);
        let mut signer = Signer::start(machine, records, time);
        if let Some(seconds) = self.longest_absence {
            signer.set_longest_absence(seconds);
        }
        // What its record holds co-signed and its state lacks (a crash between the two
        // writes): applied now, saved, and published to each hub at its first session.
        let owed: Vec<(u8, Vec<u8>)> = signer
            .restore_signed(p)
            .iter()
            .map(|entry| Self::entry_frame(p, entry))
            .collect();
        if !owed.is_empty() {
            self.write(
                FileId::State,
                files::state(p, &signer.machine().saved()),
                out,
            );
        }
        Held::Signer(Box::new(SignerHeld {
            owed,
            owed_to: BTreeSet::new(),
            signer,
            events: Vec::new(),
            heads: BTreeMap::new(),
            heads_at: BTreeMap::new(),
            heads_secs: BTreeMap::new(),
            invites: VecDeque::new(),
            said_not_signer: false,
            key_asked: false,
            catch_up_owed: false,
            beat: None,
            time_asked: BTreeSet::new(),
            time_round: None,
            time_again: None,
            subs: VecDeque::new(),
            key_asks: VecDeque::new(),
            bad: BTreeSet::new(),
        }))
    }

    fn write_top<P: Provider>(&mut self, p: &P, out: &mut Vec<Effect>) {
        let Some(top) = self.machine.as_ref().and_then(|m| m.time().0) else {
            return;
        };
        let file = files::top(
            p,
            &Top {
                top,
                heartbeat: self.heartbeat.clone(),
            },
        );
        self.write(FileId::Top, file, out);
    }

    fn write_state<P: Provider>(&mut self, p: &P, out: &mut Vec<Effect>) {
        let Some(machine) = &self.machine else {
            return;
        };
        let file = files::state(p, &machine.saved());
        let what = self.write(FileId::State, file, out);
        if let Some(waiting) = &mut self.state_waits {
            waiting.write = what;
        }
        if self.charge_waits.is_some() {
            self.charge_waits = Some(what);
        }
    }

    fn written<P: Provider>(&mut self, p: &P, what: WriteId, file: FileId, out: &mut Vec<Effect>) {
        self.sub_written(p, file, what, out);
        if file == FileId::Binding {
            self.binding_written(what, out);
        }
        if file == FileId::State && self.charge_waits.is_some_and(|w| what >= w) {
            // The start's 60 seconds are on the disk: the passes this machine holds
            // open its own side and are presented from now.
            self.charge_waits = None;
            if let Some(machine) = self.machine.as_mut().and_then(Held::own) {
                machine.own_charge_saved();
            }
            self.refresh(out);
            self.present_passes(out);
        }
        match file {
            FileId::Est if self.rearm_waits.is_some_and(|w| what >= w) => {
                // The re-armed `est` is on disk: the machine is Fresh from now.
                self.rearm_waits = None;
                self.refresh(out);
            }
            FileId::State if self.state_waits.as_ref().is_some_and(|w| what >= w.write) => {
                let waiting = self.state_waits.take();
                // Control §2.4's order: saved; sent to each machine an entry takes out;
                // then the erasing (the `Forget`s below); then the passing on.
                if let Some(waiting) = &waiting {
                    for bytes in &waiting.first {
                        self.sent_first(p, bytes, out);
                    }
                }
                let before = out.len();
                self.refresh(out);
                // Nothing is passed on to a peer forgotten in this step: its sessions
                // are erased before anything is passed on (control §2.4).
                self.gone = out[before..]
                    .iter()
                    .filter_map(|effect| match effect {
                        Effect::Forget { peer } => Some(*peer),
                        _ => None,
                    })
                    .collect();
                if let Some(waiting) = waiting {
                    for bytes in &waiting.pass_on {
                        // An entry that replaces this machine's own `peer_id` has gone
                        // to every session already, before the erasing (above).
                        if Self::taken_out(p, bytes) == Some((self.me, true)) {
                            continue;
                        }
                        let (ctype, frame) = Self::entry_frame(p, bytes);
                        self.pass_on(ctype, &frame, Some(waiting.from), out);
                    }
                    for (ctype, frame, from) in &waiting.frames {
                        self.pass_on(*ctype, frame, Some(*from), out);
                    }
                    if waiting.proof {
                        // "Once to every hub and every peer it has a session with",
                        // the one the proof came from too (§4.1 step 6, draft 58).
                        for peer in self.order.clone() {
                            self.proof_to(peer, out);
                        }
                    }
                }
                // What arrived meanwhile, in the order it came, until one of them waits
                // for the disk in its turn.
                while self.state_waits.is_none() {
                    let Some((bytes, second, from)) = self.queue.pop_front() else {
                        break;
                    };
                    self.entry_now(p, from, &bytes, second.as_deref(), out);
                }
                self.caught_up(out);
                self.held_recheck(p, out);
                self.pass_waits_judge(p, out);
                self.gone.clear();
            }
            FileId::SignerTime => {
                // The `issued` of the heartbeat that is due is on the disk: now the key.
                if let Some(held) = self.machine.as_mut().and_then(Held::signer_held)
                    && let Some(beat) = &mut held.beat
                    && !beat.asked
                    && what >= beat.write
                {
                    beat.asked = true;
                    held.key_asks.push_back(KeyUse::Beat);
                    out.push(Effect::SignNow {
                        with: KeyKind::Signer,
                    });
                }
            }
            _ => {}
        }
    }

    fn write_failed(&mut self, file: FileId, why: std::io::ErrorKind, out: &mut Vec<Effect>) {
        self.counts.write_failures += 1;
        if let FileId::Fetch(id) = file {
            // A part that is not on disk: the fetch is given up and nobody is blamed.
            // The entry is fetched again when it is next announced.
            out.push(Effect::Alarm(Alarm::Other(format!(
                "a part of a large entry could not be written ({why:?}): its fetch is given up, and it is fetched again when it is next announced"
            ))));
            if self.fetches.wants(&id).is_some() {
                let dos = self.fetches.give_up(&id);
                self.fetch_do(dos, None, out);
            }
            return;
        }
        // Everything that waited on the write goes on waiting; it is made again at the
        // file's next change or in 10 seconds.
        self.again
            .insert(file, self.secs.unwrap_or(0) + WRITE_AGAIN);
        out.push(Effect::Alarm(Alarm::Disk {
            file,
            was: DiskFinding::WriteFailed(why),
            did: DiskAction::Retrying,
        }));
    }

    // ----------------------------------------------------------------------------
    // Sessions and frames
    // ----------------------------------------------------------------------------

    /// Sends a control message to every peer with a session, each once, but for `not`.
    /// Not to a suspended member at a hub's door. From behind the door a notice goes to
    /// the hubs as from any machine ("behind the door a machine carries notices as any
    /// machine does", control §7, draft 104), and so does a veto or an objection (§4.3:
    /// "passes it on once to every session"; the door takes it, §7, and a suspended
    /// approver's veto is what it is there for). Nothing else does.
    fn pass_on(&self, ctype: u8, body: &[u8], not: Option<PeerId>, out: &mut Vec<Effect>) {
        let peers = self.order.clone();
        for peer in peers {
            let carried = match self.door_with(&peer) {
                None => true,
                Some(DoorEnd::Hub) => false,
                Some(DoorEnd::Member) => ctype == SUSPENSION || ctype == OBJECTION,
            };
            if Some(peer) != not && carried && !self.gone.contains(&peer) {
                out.push(Effect::Send {
                    peer,
                    ctype,
                    body: body.to_vec(),
                });
            }
        }
    }

    fn session_down(&mut self, peer: PeerId, session: u32, out: &mut Vec<Effect>) {
        if self.joins.remove(&(peer, session)) {
            if !self.joins.iter().any(|(p, _)| p == &peer) {
                self.joined.remove(&peer);
            }
            self.answered.remove(&(peer, session));
            self.parts_out.remove(&(peer, session));
            // "A kept ask goes with its session" (control §8.2).
            self.kept_entries.remove(&(peer, session));
            self.kept_parts.remove(&(peer, session));
            self.bucket.remove(&(peer, session));
            return;
        }
        self.sessions.remove(&(peer, session));
        // A later session of that number is another session.
        if let Some(known) = self.door_heads.get_mut(&peer) {
            known.before.remove(&session);
            known.asked.remove(&session);
        }
        // A pass that waited on it is refused (control §10 step 2, draft 95).
        if self.pass_waits.remove(&(peer, session)).is_some() {
            self.counts.passes_refused += 1;
        }
        if !self.sessions.iter().any(|(p, _)| p == &peer) {
            self.head_sent.remove(&peer);
            self.door_asks.remove(&peer);
        }
        self.limited.remove(&(peer, session));
        // A later session of that number is another session: it gets a new one.
        self.session_keys.remove(&(peer, session));
        self.answered.remove(&(peer, session));
        self.parts_out.remove(&(peer, session));
        self.kept_entries.remove(&(peer, session));
        self.kept_parts.remove(&(peer, session));
        // A later session of that number is another session: a pass is presented on it.
        self.presented
            .retain(|(_, p, n)| (*p, *n) != (peer, session));
        self.frozen_in.remove(&(peer, session));
        self.bucket.remove(&(peer, session));
        // An answer is whole on the nonce of a `GET_HELD` "sent on that session" (control
        // §4.3). The node names the peer when it sends, not the session, so when ANY
        // session with a hub ends, every nonce sent to that hub and every answer of its
        // that is not counted yet go: the hub is asked again. What was counted stays.
        // But an ask from behind the door (control §7, draft 147) is on the newest of them
        // and counts for no hold: with a session left, its answer is still to come.
        let door = self.over.is_empty() && self.door_asks.contains_key(&peer);
        if !door {
            self.held_asked.remove(&peer);
        }
        self.held_sent.remove(&peer);
        // Another session with that hub is still up (two sessions that crossed): no
        // session will "come up", so it is asked again now, on the one that is left.
        if !self.over.is_empty()
            && self.is_hub(&peer)
            && self.sessions.iter().any(|(p, _)| p == &peer)
        {
            self.ask_hub(peer, 0, out);
        }
        if !self.sessions.iter().any(|(p, _)| p == &peer) {
            self.order.retain(|p| p != &peer);
            if let Some(catch_up) = &mut self.catch_up {
                catch_up.peers.remove(&peer);
            }
            // Its walk back has ended without a proof: what it gave in it, held in
            // memory only, is dropped (control §4.1).
            if let Some(machine) = self.machine.as_mut().and_then(Held::own) {
                self.counts.walk_dropped += machine.peer_gone(&peer) as u64;
            }
            // It announces nothing any more, and a part asked of it is asked of the
            // next announcer (control §8.1).
            let dos = self.fetches.peer_gone(&peer);
            self.fetch_do(dos, None, out);
        }
    }

    fn session_up(&mut self, peer: PeerId, session: u32, epoch: u64, out: &mut Vec<Effect>) {
        self.sessions.insert((peer, session));
        if !self.order.contains(&peer) {
            self.order.push(peer);
        }
        // Behind the door, an ask goes with its session: what was open with this hub is
        // closed, and this session's own `HEAD` opens the next (control §7, rule 2).
        if self.door_with(&peer) == Some(DoorEnd::Member) {
            if let Some(known) = self.door_heads.get_mut(&peer) {
                known.open = false;
            }
            self.catch_up_without(&peer);
        }
        // The peer's handshake payload showed its epoch (control §8.2), before the session
        // was Established: what it starts comes first. A sender that shows nothing above
        // the head is not asked, a hub neither: it has nothing to give.
        if self.head_epoch().is_some_and(|mine| epoch > mine) {
            self.behind(epoch, peer, out);
        }
        // "Every session exchanges `HEAD` frames when it becomes Established" (§4.1).
        self.head_to(peer, out);
        // "… and again to each new session while frozen" (§4.1 step 6).
        self.proof_to(peer, out);
        // Every veto in force, every objection, every held re-root (§4.3, §5.4).
        self.offers_to(peer, out);
        // Behind the door it asks what is on hold, before its own notice goes: a hub that
        // lacked that one erases its end when it comes (control §7, drafts 105 and 147).
        // Where a hold's end asks that hub too, its ask is the one.
        let behind = self.door_with(&peer) == Some(DoorEnd::Member);
        if behind {
            self.ask_behind(peer, out);
        }
        // Every notice in force (§7); at a hub's door, the one against that machine.
        // Behind the door too, to a hub: the one against this machine is among them.
        self.notices_to(peer, out);
        if self.door_with(&peer) == Some(DoorEnd::Member) {
            self.own_notice_sent(peer, out);
        }
        // The signer asks every hub what it holds, before its first signature (control
        // §5.1), beside the `HEAD` above: "on the signer's first session with that hub
        // after the start, and again on a new session with it only while that hub's
        // answer has not come whole" (draft 75).
        if self.role == Role::Signer && self.is_hub(&peer) {
            // What it co-signed before a crash and had not published for certain: to
            // each hub once, before anything is asked or answered.
            let owed: Vec<(u8, Vec<u8>)> = self
                .machine
                .as_mut()
                .and_then(Held::signer_held)
                .map(|held| {
                    if !held.owed.is_empty() && held.owed_to.insert(peer) {
                        held.owed.clone()
                    } else {
                        Vec::new()
                    }
                })
                .unwrap_or_default();
            for (ctype, body) in owed {
                out.push(Effect::Send { peer, ctype, body });
            }
            if self.answer_whole(&peer) {
                self.signer_whole.insert(peer);
            }
            if !self.signer_whole.contains(&peer) {
                self.signer_asks(peer, out);
            }
            // And its `TIME` ask, at its start: to each hub when its session with that
            // hub is up (control §5.2, draft 69), once.
            let asked = self.machine.as_ref().is_some_and(
                |m| matches!(m, Held::Signer(held) if held.time_asked.contains(&peer)),
            );
            if !asked {
                self.time_ask(peer, out);
            }
        }
        // A hold has ended and this hub's whole answer is still owed: it is asked now,
        // on the session that has just come up.
        if !self.over.is_empty() && self.is_hub(&peer) && !behind {
            self.ask_hub(peer, 0, out);
        }
        // "Peers pass the newest one they hold to each new session" (control §6.1), and
        // after a restart it is the one this machine saved (draft 55).
        if let Some(beat) = &self.heartbeat
            && self.door_with(&peer).is_none()
        {
            out.push(Effect::Send {
                peer,
                ctype: HEARTBEAT,
                body: beat.clone(),
            });
        }
        // A pass this machine holds is presented "on each new session with a target"
        // (control §10, the holder's side).
        self.present_passes(out);
    }

    // ----------------------------------------------------------------------------
    // The holder's side of a pass (control §10, draft 88)
    // ----------------------------------------------------------------------------

    /// A pass in a file. "A machine takes a pass from a file only if it is that pass's
    /// `holder`"; it judges it "by every step that does not need it to be a target"
    /// (draft 108), and then presents it. Returns the words for the import's answer:
    /// "the import says which step refused it".
    fn own_pass_file<P: Provider>(
        &mut self,
        p: &P,
        bytes: &[u8],
        out: &mut Vec<Effect>,
    ) -> &'static str {
        use k5roster::notice::PassRefusal;
        use k5roster::reroot::PassNotTaken;
        let me = self.me;
        let Some(machine) = self.machine.as_mut().and_then(Held::own) else {
            return "not taken: a pass is presented on a session with its holder, never from a file";
        };
        match machine.take_own_pass(p, &me, bytes) {
            Ok(_) => {
                self.counts.own_passes_taken += 1;
                // Saved when it takes the file (§10).
                self.write_state(p, out);
                self.present_passes(out);
                "taken: this machine is the pass's holder; it is presented to its targets"
            }
            // "The file's one message is a pass that decodes": one that is not is refused
            // before any step; the import says so, and the refusal is counted as the
            // file's (control §10).
            Err(PassNotTaken::Malformed) => {
                self.counts.own_pass_files_refused += 1;
                "refused before any step: the file is not a pass that decodes"
            }
            Err(PassNotTaken::Network) => "not taken: a pass of another network",
            Err(PassNotTaken::NotHolder) => {
                "not taken: a pass is presented on a session with its holder, never from a file, and this machine is not its holder"
            }
            // "It holds at most 16 passes ... (This is judged with step 8, before any
            // signature.)", and a pass it holds is in its list of pass ids seen: both are
            // step 8's refusals, counted as every refusal is (control §10).
            Err(why @ (PassNotTaken::Held | PassNotTaken::Full)) => {
                self.counts.own_passes_refused += 1;
                if matches!(why, PassNotTaken::Held) {
                    "refused at step 8: this machine holds that pass already"
                } else {
                    "refused at step 8: this machine holds 16 passes of its own"
                }
            }
            Err(PassNotTaken::Refused(why)) => {
                // "A pass it refuses is neither held nor presented, the refusal is
                // counted" (control §10, the holder's side).
                self.counts.own_passes_refused += 1;
                match why {
                    PassRefusal::Seen => {
                        "refused at step 8: this machine has taken that pass before, or its list of pass ids is full"
                    }
                    PassRefusal::Head => {
                        "refused at step 2: the pass names a head that is not on this machine's chain"
                    }
                    PassRefusal::Approvals => {
                        "refused at step 3: not two approvals by two different tokens of this machine's state"
                    }
                    PassRefusal::Holder => {
                        "refused at step 4: this machine is not a member in its own state, or is suspended"
                    }
                    PassRefusal::Epoch => {
                        "refused at step 6: the pass's epoch is not that of this machine's last re-root"
                    }
                    PassRefusal::Heartbeat => {
                        "refused at step 7: the heartbeat in the pass does not verify here, or is too old"
                    }
                    PassRefusal::Malformed(_)
                    | PassRefusal::Network
                    | PassRefusal::Session
                    | PassRefusal::Target => "refused",
                }
            }
        }
    }

    /// Presents each pass this machine holds: a `PASS` frame "on every session it has
    /// with a machine the pass names, a control-only one too, and on no other session",
    /// "never twice on one session" (control §10). A restricted session carries no
    /// `PASS` (§8.1's table).
    fn present_passes(&mut self, out: &mut Vec<Effect>) {
        let Some(machine) = &self.machine else {
            return;
        };
        let own = machine.own_passes();
        // What is no longer held is forgotten here.
        self.presented
            .retain(|(id, _, _)| own.iter().any(|(held, _, _)| held == id));
        // One frame for a peer, however many of its sessions have not had the pass: an
        // effect names a peer, and the daemon sends on that peer's newest session. Every
        // session of the peer that is up then counts as having had it, so nothing goes
        // twice on one session.
        for (id, targets, bytes) in own {
            let mut peers: Vec<PeerId> = Vec::new();
            for (peer, session) in self.sessions.clone() {
                if !targets.contains(&peer)
                    || self.limited.get(&(peer, session)) == Some(&Session::Restricted)
                {
                    continue;
                }
                if self.presented.insert((id, peer, session)) && !peers.contains(&peer) {
                    peers.push(peer);
                }
            }
            for peer in peers {
                self.counts.own_passes_presented += 1;
                out.push(Effect::Send {
                    peer,
                    ctype: PASS,
                    body: bytes.clone(),
                });
            }
        }
    }

    /// "At a start it counts 60 seconds against every pass it holds. Before it presents
    /// anything and before any `admit` is answered, it adds 60 to the saved time of each
    /// pass, saves the sum, and deletes a pass whose time has then run" (control §10,
    /// draft 109). The machine added the 60 when it was restored; here the sum is
    /// written, and until that write has landed ([`Node::written`]) the machine names no
    /// pass as held: nothing is presented and no pass opens its own side.
    fn own_start_charge<P: Provider>(&mut self, p: &P, out: &mut Vec<Effect>) {
        let Some(machine) = self.machine.as_mut().and_then(Held::own) else {
            return;
        };
        if !machine.own_charge_unsaved() {
            return;
        }
        // A pass the 60 seconds used up is gone at this start.
        self.counts.own_passes_gone += machine.take_own_gone().len() as u64;
        self.charge_waits = Some(WriteId(0));
        self.write_state(p, out);
    }

    /// A pass of this machine's own has run its `dur` seconds, or a re-root dropped
    /// it: what is on the disk is written again without it.
    fn own_passes_gone<P: Provider>(&mut self, p: &P, out: &mut Vec<Effect>) {
        if self.own_passes_counted() {
            self.write_state(p, out);
        }
    }

    /// The passes of its own that this machine has let go since this was last asked are
    /// counted, and no longer remembered as presented. Returns whether there was one.
    /// The caller writes the state without them.
    fn own_passes_counted(&mut self) -> bool {
        let gone = self
            .machine
            .as_mut()
            .and_then(Held::own)
            .map(Machine::take_own_gone)
            .unwrap_or_default();
        self.counts.own_passes_gone += gone.len() as u64;
        self.presented
            .retain(|(id, _, _)| !gone.iter().any(|(g, _)| g == id));
        !gone.is_empty()
    }

    /// Whether a frame from `peer` is at the door, and at which end this machine is
    /// (v2.4: judged by the node's own state at the moment it handles the frame).
    fn door_with(&self, peer: &PeerId) -> Option<DoorEnd> {
        let state = self.machine.as_ref()?.log().state();
        let peer_is_hub = state.hubs.iter().any(|h| &h.peer_id == peer);
        if self.suspended && peer_is_hub {
            return Some(DoorEnd::Member);
        }
        let door = self
            .said
            .iter()
            .any(|(p, admit)| p == peer && *admit == Admit::Door);
        (self.role == Role::Hub && door).then_some(DoorEnd::Hub)
    }

    #[allow(clippy::too_many_arguments)]
    fn frame<P: Provider>(
        &mut self,
        p: &P,
        peer: PeerId,
        session: u32,
        ctype: u8,
        body: &[u8],
        out: &mut Vec<Effect>,
    ) {
        if self.joins.contains(&(peer, session)) {
            // A join session carries the joiner's frames (the join's hub half is the
            // next part); one of the issuer's range on it is dropped and counted, and
            // the session stays (control §9.2).
            self.join_frame(p, peer, session, ctype, body, out);
            return;
        }
        if !self.sessions.contains(&(peer, session)) {
            self.counts.no_session += 1;
            return;
        }
        // A restricted or a control-only session carries the roster's own frames and no
        // other (control §8.1's last column): the rest is dropped and counted, and the
        // session stays.
        if let Some(kind) = self.limited.get(&(peer, session))
            && !carried_on(ctype, *kind)
        {
            self.counts.not_carried += 1;
            return;
        }
        // The joiner's range on a member session: dropped and counted, the session
        // stays.
        if (0x20..=0x24).contains(&ctype) {
            self.counts.join_wrong_session += 1;
            return;
        }
        if let Some(end) = self.door_with(&peer)
            && !end.takes(ctype, body)
        {
            self.counts.door_dropped += 1;
            return;
        }
        // The signer's machine takes, from its hubs: what catches its log up (`HEAD`,
        // entries whole and in parts, the answer to `GET_HELD`), a fork proof (control
        // §5.1, draft 68), `TIME` reports, and requests to co-sign. It answers a hub
        // that catches up from it (`GET_ENTRIES`, a part, `GET_HELD`): it is the log's
        // only writer. Everything else is dropped and counted.
        if self.role == Role::Signer && !signer_takes(ctype) {
            self.counts.signer_dropped += 1;
            return;
        }
        match ctype {
            HEAD => self.head_in(p, peer, session, body, out),
            FORK_PROOF => self.fork_proof_in(p, peer, session, body, out),
            GET_ENTRIES => self.get_entries_in(peer, session, body, out),
            HEARTBEAT => self.heartbeat_in(p, peer, session, body, out),
            ENTRY => self.entry_in(p, peer, session, body, out),
            ENTRY_BIG => self.entry_big_in(peer, body, out),
            OBJECTION => self.objection_in(p, peer, session, body, out),
            GET_HELD => self.get_held_in(peer, body, out),
            HELD_END => self.held_end_in(p, peer, body, out),
            ENTRY_PART => self.part_frame_in(peer, session, body, out),
            SUSPENSION => {
                self.notice_given(p, body, Some((peer, session)), out);
            }
            PASS => self.pass_in(p, peer, session, body, out),
            TIME => self.time_in(peer, body, out),
            SUBMIT | INVITE_SIGN => {
                self.request(p, ctype, body, Some(peer), out);
            }
            SUBMIT_RESULT | INVITE_SIGNED => self.result_in(peer, ctype, body, out),
            INVITE => self.invite_in(p, peer, body, out),
            INVITE_END => self.invite_end_in(peer, body, out),
            JOIN_NONCE => self.join_nonce_in(peer, body, out),
            JOIN_DECISION => self.join_decision_in(peer, body, out),
            JOIN_WAITING => self.join_waiting_in(p, peer, body, out),
            JOIN_REVEAL => self.join_reveal_in(p, peer, body, out),
            INVITE_RESULT => self.invite_result_in(peer, body, out),
            _ => self.counts.for_later += 1,
        }
    }

    fn heartbeat_in<P: Provider>(
        &mut self,
        p: &P,
        peer: PeerId,
        session: u32,
        body: &[u8],
        out: &mut Vec<Effect>,
    ) {
        // Cheapest test first (control §8.2): one that does not decode, or whose `issued`
        // is below `top`, is dropped before any signature is verified. (One AT `top` may
        // be a hub handing the saved heartbeat over, rule 7.)
        let Ok(beat) = Heartbeat::decode(body) else {
            self.counts.heartbeats_refused += 1;
            return;
        };
        // "A heartbeat shows the epoch in its `epoch` field once it passes §6.2 step 1,
        // whatever becomes of it after" (control §8.2, draft 121): a higher epoch makes
        // this machine Behind, and a head it does not hold at an epoch it already has
        // starts the walk with whoever delivered it (§4.1 step 4). Before the drop for
        // its `issued` and before its signature, as for a `HEAD`, which nobody signed.
        if self
            .machine
            .as_ref()
            .is_some_and(|m| m.log().network_id() == beat.network_id)
        {
            self.head_shown(beat.epoch, beat.head, peer, out);
        }
        if self.time().0.is_some_and(|top| beat.issued < top) {
            self.counts.heartbeats_refused += 1;
            return;
        }
        if !self.verification(peer, session) {
            return;
        }
        let of = (beat.epoch, beat.issued, beat.signer_gen);
        self.heartbeat_judge(p, peer, body, of, Judged::Arrived, out);
    }

    /// The kept heartbeat is judged again (control §6.2, draft 121): after each entry or
    /// re-root this machine applies, by all four steps, as if it had arrived then from
    /// the peer it came from. One whose 150 seconds are over is gone.
    fn kept_beat_again<P: Provider>(&mut self, p: &P, out: &mut Vec<Effect>) {
        let Some((peer, body)) = self.kept_live().map(|kept| (kept.peer, kept.body.clone())) else {
            self.kept_beat = None;
            return;
        };
        let Ok(beat) = Heartbeat::decode(&body) else {
            self.kept_beat = None;
            return;
        };
        let of = (beat.epoch, beat.issued, beat.signer_gen);
        self.heartbeat_judge(p, peer, &body, of, Judged::First, out);
    }

    /// The second slot's heartbeat is judged (control §6.2, draft 126): once, when this
    /// machine applies a re-root, by all four steps, as if it had arrived then from the
    /// hub it came from. Whatever the result, the slot is then empty. One whose 150
    /// seconds are over is gone unjudged.
    fn next_beat_judge<P: Provider>(&mut self, p: &P, out: &mut Vec<Effect>) {
        let live = self.next_live().is_some();
        let Some(kept) = self.next_beat.take().filter(|_| live) else {
            return;
        };
        let Ok(beat) = Heartbeat::decode(&kept.body) else {
            return;
        };
        let of = (beat.epoch, beat.issued, beat.signer_gen);
        self.heartbeat_judge(p, kept.peer, &kept.body, of, Judged::Second, out);
    }

    /// A heartbeat that decodes is judged by the roster machine (control §6.2), and what
    /// follows is done. `how`: whether it has just arrived, or is a kept one of the first
    /// or of the second slot.
    fn heartbeat_judge<P: Provider>(
        &mut self,
        p: &P,
        peer: PeerId,
        body: &[u8],
        (epoch, issued, signer_gen): (u64, u64, u32),
        how: Judged,
        out: &mut Vec<Effect>,
    ) {
        let Some(machine) = self.machine.as_mut().and_then(Held::own) else {
            return;
        };
        let head_epoch = machine.log().head_epoch();
        let next_gen = machine.log().state().signer_gen.checked_add(1);
        // Only a hub of the list, on its own session, counts toward a re-arm (rule 7);
        // `k5-roster` checks the list again as it stands.
        let from_hub = machine.log().state().hubs.iter().any(|h| h.peer_id == peer);
        let est_before = machine.time().1;
        let did = if from_hub {
            machine.give_heartbeat_from_hub(body, &peer)
        } else {
            machine.give_heartbeat(body)
        };
        match did[..] {
            [Did::Timed(Timed::Accept(_))] => {
                self.counts.heartbeats_accepted += 1;
                self.heartbeat = Some(body.to_vec());
                // The slot is empty when the kept heartbeat is accepted, and when
                // another whose `issued` is above the kept one's is (control §6.2).
                if how == Judged::First
                    || self
                        .kept_beat
                        .as_ref()
                        .is_some_and(|kept| issued > kept.issued)
                {
                    self.kept_beat = None;
                }
                // An accepted heartbeat makes the machine Fresh by itself: nothing
                // waits for a re-arm's write any more.
                self.rearm_waits = None;
                self.write_top(p, out);
                // `est` is saved at once when a heartbeat raises it (control §6.3, draft
                // 56), so the `est` on disk is never below `top`: a machine that then
                // loses its `Top` file starts from an `est` no older than this heartbeat.
                if self.time().1 > est_before {
                    self.write_est(p, out);
                }
                self.refresh(out);
                // "Hubs push each new one to every peer, and peers pass the newest one
                // they hold to each new session" (control §6.1): only a hub pushes, in
                // this call, before the `top` write lands. Any other machine's peers get
                // every heartbeat from their hubs. **Every peer, the one it came from
                // too:** a member that restarted hands a hub the heartbeat it saved, and
                // if the hub held none it is the hub's newest now; the member counts
                // hubs for a re-arm (§6.3 rule 7) and needs it back on this session.
                // **Except back to a member of role 5 it came from** (draft 73): the
                // signer's machine holds no lease and is never re-armed, and would be
                // sent its own heartbeat by every hub, each minute.
                if self.role == Role::Hub {
                    let from_signer = self.machine.as_ref().is_some_and(|m| {
                        m.log()
                            .state()
                            .members
                            .iter()
                            .any(|member| member.peer_id == peer && member.role == SIGNER_ROLE)
                    });
                    self.pass_on(HEARTBEAT, body, from_signer.then_some(peer), out);
                    // And to every join session whose join is done (control §9.2 step
                    // 7: the joiner "takes its first heartbeat" there; §6.1): a joiner
                    // that was told `J_DONE` while this hub held no heartbeat, or that
                    // is still checking the log, gets the next one.
                    let done: Vec<PeerId> = self
                        .joined
                        .iter()
                        .filter(|joiner| self.joins.iter().any(|(p, _)| p == *joiner))
                        .copied()
                        .collect();
                    for joiner in done {
                        out.push(Effect::Send {
                            peer: joiner,
                            ctype: HEARTBEAT,
                            body: body.to_vec(),
                        });
                    }
                }
            }
            [Did::Timed(Timed::Rearm(_))] => {
                self.counts.rearms += 1;
                // `est` gained 60 seconds: saved before the lease is used.
                self.rearm_waits = Some(WriteId(0));
                self.write_est(p, out);
            }
            // Step 3 refused it for a head this machine does not hold; steps 1, 2 and 4
            // passed (`k5-roster` judges them before the head). Judged again, it stays.
            [Did::Timed(Timed::Refuse(HeartbeatRefusal::Head))] if how == Judged::First => {}
            // It came before its entry (control §6.2, draft 121): kept if it shows an
            // epoch above this machine's head, in the one slot, which another takes only
            // with a higher `issued`. It is not accepted: nothing else is done with it.
            [Did::Timed(Timed::Refuse(HeartbeatRefusal::Head))] if how == Judged::Arrived => {
                self.counts.heartbeats_refused += 1;
                if epoch > head_epoch && self.kept_live().is_none_or(|kept| issued > kept.issued) {
                    self.kept_beat = Some(KeptBeat {
                        body: body.to_vec(),
                        peer,
                        issued,
                        at: self.secs.unwrap_or(0),
                    });
                }
            }
            // Step 2 refused it, and its `signer_gen` is exactly one above the active
            // generation: it may be the first heartbeat of the key that a re-root still
            // to come makes active (control §6.2, draft 126). Steps 1 and 4 passed
            // (`k5-roster` judges them before the signer). Handed by a hub of the list,
            // and showing an epoch above this machine's head, it is kept in the second
            // slot, unverified; the newest to arrive holds it. The first slot is not
            // touched.
            [Did::Timed(Timed::Refuse(HeartbeatRefusal::Signer))]
                if how == Judged::Arrived
                    && from_hub
                    && Some(signer_gen) == next_gen
                    && epoch > head_epoch =>
            {
                self.counts.heartbeats_refused += 1;
                self.next_beat = Some(KeptBeat {
                    body: body.to_vec(),
                    peer,
                    issued,
                    at: self.secs.unwrap_or(0),
                });
            }
            // Refused for any other reason: the kept one is dropped.
            _ if how == Judged::First => self.kept_beat = None,
            // The second slot's: its caller has emptied the slot already.
            _ if how == Judged::Second => {}
            _ => self.counts.heartbeats_refused += 1,
        }
    }

    fn entry_in<P: Provider>(
        &mut self,
        p: &P,
        peer: PeerId,
        session: u32,
        body: &[u8],
        out: &mut Vec<Effect>,
    ) {
        let Some(machine) = &self.machine else {
            return;
        };
        let Ok(entry) = SignedEntry::decode(body) else {
            self.counts.malformed += 1;
            return;
        };
        // "A frozen machine takes at most 64 `ENTRY` frames a second per session" (§4.1).
        if machine.log().frozen().is_some() {
            let now = self.secs.unwrap_or(0);
            let (second, taken) = self.frozen_in.entry((peer, session)).or_insert((now, 0));
            if *second != now {
                (*second, *taken) = (now, 0);
            }
            if *taken >= ANSWERS_A_SECOND {
                self.counts.frozen_limited += 1;
                return;
            }
            *taken += 1;
        }
        // An entry from a peer that is being asked is verified outside the session's
        // bucket (control §8.2). It answers the catch-up only if it extends the head
        // (`entry_now`): a copy this machine holds answers nothing.
        let asked = self
            .catch_up
            .as_ref()
            .is_some_and(|c| c.peers.contains(&peer));
        // One it holds already: dropped before any signature is verified.
        if machine.log().holds(&entry.body.entry_id(p)) {
            self.counts.entries_held += 1;
            return;
        }
        if !asked && !self.verification(peer, session) {
            return;
        }
        self.entry_given(p, peer, body, out);
    }

    /// An entry that may be judged now is given to the machine, or waits its turn
    /// behind a write of the state.
    fn entry_given<P: Provider>(
        &mut self,
        p: &P,
        peer: PeerId,
        body: &[u8],
        out: &mut Vec<Effect>,
    ) {
        if self.state_waits.is_some() {
            // In its turn, when the state is on disk.
            if self.queue.len() < MAX_WAITING {
                self.queue.push_back((body.to_vec(), None, peer));
            } else {
                self.counts.queue_full += 1;
            }
            return;
        }
        self.entry_now(p, peer, body, None, out);
        self.caught_up(out);
        // A re-root that a hub's `HELD_END` named has perhaps just been given: an answer
        // that waited for it is whole now, not at the next tick.
        self.held_recheck(p, out);
    }

    /// An entry is given to the machine: nothing waits for the disk.
    fn entry_now<P: Provider>(
        &mut self,
        p: &P,
        peer: PeerId,
        body: &[u8],
        second: Option<&[u8]>,
        out: &mut Vec<Effect>,
    ) -> Took {
        let Some(machine) = self.machine.as_mut() else {
            return Took::Nothing;
        };
        // From a file there is no peer (control §4.1: "Entries imported from files have
        // no peer"), and nobody to ask for a parent.
        let from = (!self.importing).then_some(peer);
        let behind = self.catch_up.is_some();
        let did = match second {
            // A proof's two halves, together (control §4.1).
            Some(second) => machine.give_proof(p, body, second, from),
            None => {
                let Ok(entry) = SignedEntry::decode(body) else {
                    self.counts.malformed += 1;
                    return Took::Malformed;
                };
                if machine.log().holds(&entry.body.entry_id(p)) {
                    self.counts.entries_held += 1;
                    return Took::HeldAlready;
                }
                // The roster machine judges it wherever it stands: the next on the
                // chain, one whose parent is not held (kept, and its parent asked for by
                // name: the walk back of control §4.1), another body for a held position,
                // a re-root.
                machine.give_from(p, body, from)
            }
        };
        // While a hub's `HELD_END` is open, a re-root it names counts once it has been
        // given, whatever became of it (control §4.3).
        if second.is_none()
            && self.held_asked.values().any(|ask| !ask.ends.is_empty())
            && let Ok(entry) = SignedEntry::decode(body)
        {
            let id = entry.body.entry_id(p);
            let named = self.held_asked.values().any(|ask| {
                ask.ends
                    .iter()
                    .any(|((_, _, _, held), _)| held.contains(&id))
            });
            if named && !self.named_given.contains(&id) && self.named_given.len() < 64 {
                self.named_given.push(id);
            }
        }
        // A re-root that a `HEAD` named and that has now been given (as these bytes or
        // any others): judged against the peer's naming of it again (control §8.1).
        let mut conflicts = Vec::new();
        let given: Vec<[u8; 32]> = self
            .reroot_asked
            .keys()
            .filter(|id| !matches!(machine.peer_last_reroot(id)[..], [Did::Want(_)]))
            .copied()
            .collect();
        for id in given {
            self.reroot_asked.remove(&id);
            conflicts.extend(machine.peer_last_reroot(&id));
        }
        let (mut reroot, mut kept, mut froze, mut refused) = (false, false, false, false);
        let (mut accepted, mut wants) = (Vec::new(), Vec::new());
        let mut kept_ids = Vec::new();
        let mut held = false;
        // Kept notices that the re-root just applied made good (control §7): acted on.
        let mut made_good: Vec<[u8; 8]> = Vec::new();
        for d in did.iter().chain(&conflicts) {
            match d {
                Did::Apply(_) => reroot = true,
                Did::Log(Outcome::Accept(id)) => accepted.push(*id),
                Did::Log(Outcome::Keep(id)) => {
                    kept = true;
                    kept_ids.push(*id);
                }
                Did::Hold(..) => held = true,
                Did::HeldAlarm(_) => out.push(Effect::Alarm(Alarm::Other(
                    "a re-root is held: it is applied when its hold ends unless it is vetoed"
                        .into(),
                ))),
                Did::Conflict(_) => {
                    self.counts.conflicts += 1;
                    out.push(Effect::Alarm(Alarm::Other(
                        "a re-root conflict: a peer's last re-root is one this machine was given and does not follow"
                            .into(),
                    )));
                }
                Did::Drop(_) => self.counts.held_dropped += 1,
                Did::Noted(Noted::Act(id)) => made_good.push(*id),
                Did::Noted(Noted::DropKept(_)) => self.counts.notices_dropped += 1,
                Did::Log(Outcome::Want(id)) => wants.push(*id),
                Did::Log(Outcome::Freeze(_)) => froze = true,
                Did::Log(Outcome::Reject(..)) | Did::Refuse(..) => refused = true,
                Did::Log(Outcome::NotKept(..)) => self.counts.entries_not_kept += 1,
                // The next round's asks, limits and the alarms of slices 2b and 2d.
                _ => self.counts.for_later += 1,
            }
        }
        // What answers a catch-up is an entry that extends the head (control §8's table;
        // §8.2's Behind row asks again only after such entries), or a re-root that is
        // applied: from a peer it is asking. Not a copy it holds, which never comes
        // here, nor an entry that is kept beside the chain or refused. Otherwise a peer
        // it is asking could keep it Behind, asking afresh every second and passing
        // nothing on, with entries that move nothing.
        if (reroot || !accepted.is_empty())
            && !self.importing
            && let Some(catch_up) = self.catch_up.as_mut().filter(|c| c.peers.contains(&peer))
        {
            catch_up.answered = true;
        }
        let passed: Vec<Vec<u8>> = accepted
            .iter()
            .filter_map(|id| machine.log().entry_bytes(id))
            .collect();
        // Of what was kept in this step, whether any is among what is saved: an entry
        // kept in a walk back whose parent is not held is in memory only (control §4.1).
        let kept_is_saved = kept_ids.iter().any(|id| machine.log().saves(id));
        let good: Vec<Notice> = made_good
            .iter()
            .filter_map(|id| machine.notices().iter().find(|n| &n.notice_id == id))
            .cloned()
            .collect();
        let lacks_parent = !wants.is_empty();
        if !self.importing {
            for id in wants {
                self.ask_by_name(peer, id, out);
            }
        }
        for notice in good {
            let frame = notice.encode();
            self.acted(p, &notice, &frame, None, out);
        }
        if froze {
            // Frozen, it applies nothing: there is nothing to catch up to (§4.2).
            self.catch_up = None;
            self.counts.freezes += 1;
            out.push(Effect::Alarm(Alarm::Other(
                "a fork: two co-signed entries on one parent; the log is frozen until a re-root"
                    .into(),
            )));
        }
        if !reroot && accepted.is_empty() {
            if refused {
                self.counts.entries_refused += 1;
                self.pass_waits_refused(peer);
            }
            if froze {
                // Who is admitted changed (the carried removals): said when it is saved.
                self.wait_for_state(Vec::new(), peer, true);
                self.write_state(p, out);
                return Took::Froze;
            } else if held {
                // A held re-root is saved, then passed on once to every session (§4.3
                // "Passed on"): every machine that is up starts its own clock.
                self.counts.reroots_held += 1;
                self.wait_for_state(vec![body.to_vec()], peer, false);
                self.write_state(p, out);
                return Took::Held;
            } else if kept {
                // What the machine now holds beside its chain is saved; nothing waits.
                // An entry kept in a walk back is not among it, and nothing is written
                // for one: "a peer that invents chains costs a bounded amount and stores
                // nothing" (control §4.1), and a write of the unchanged state for each
                // such entry would be a cost of its own.
                if kept_is_saved {
                    self.write_state(p, out);
                }
                return if lacks_parent {
                    Took::KeptNoParent
                } else {
                    Took::Kept
                };
            }
            return if refused {
                Took::Refused
            } else {
                Took::Nothing
            };
        }
        self.counts.entries_applied += accepted.len().max(1) as u64;
        // Saved first: what it changes is said, and it is passed on, at its `Written`.
        // Entries applied while Behind are not passed on (control §8.2).
        let first = passed.clone();
        let pass_on = if behind && !reroot {
            Vec::new()
        } else if reroot {
            vec![body.to_vec()]
        } else {
            passed
        };
        self.wait_for_state(pass_on, peer, froze);
        self.write_state(p, out);
        // Sent first to the machine each of them takes out of the roster, Behind or not
        // (control §2.4, draft 140): at that write's `Written`, before what it changes
        // is said.
        if !reroot && let Some(waiting) = &mut self.state_waits {
            waiting.first.extend(
                first
                    .into_iter()
                    .filter(|bytes| Self::taken_out(p, bytes).is_some()),
            );
        }
        if reroot {
            // A re-root deletes the passes this machine holds as their holder (control
            // §10): the write above has the state without them, and they are counted
            // here, in this step, not at the next second.
            self.own_passes_counted();
            // A re-root sets time (control §6.5): `top` is its `time` and no heartbeat's,
            // and nothing re-arms on it.
            self.heartbeat = None;
            self.rearm_waits = None;
            self.write_top(p, out);
            self.write_est(p, out);
            self.synced_by_reroot();
        }
        // A heartbeat that came before this entry is judged again (control §6.2).
        self.kept_beat_again(p, out);
        if reroot {
            // And the second slot's, at a re-root only (draft 126).
            self.next_beat_judge(p, out);
        }
        Took::Applied
    }

    /// What waits for the state's next write: with one out already, this is added to
    /// it (an import gives several entries in one call).
    fn wait_for_state(&mut self, pass_on: Vec<Vec<u8>>, from: PeerId, proof: bool) {
        match &mut self.state_waits {
            Some(waiting) => {
                waiting.pass_on.extend(pass_on);
                waiting.proof |= proof;
            }
            None => {
                self.state_waits = Some(Waiting {
                    write: WriteId(0),
                    pass_on,
                    from,
                    proof,
                    frames: Vec::new(),
                    first: Vec::new(),
                });
            }
        }
    }

    /// The machine whose `peer_id` an entry takes out of the roster: a removal's target
    /// (`0x02`), or the old `peer_id` of a device-key replacement (`0x04`), and whether it
    /// is a replacement. `None` for any other entry.
    fn taken_out<P: Provider>(p: &P, bytes: &[u8]) -> Option<(PeerId, bool)> {
        let entry = SignedEntry::decode(bytes).ok()?;
        match entry.body.change(p).ok()? {
            Change::Remove(id) => Some((id, false)),
            Change::ReplaceMemberKey(old, _) | Change::ReplaceHubKey(old, _) => Some((old, true)),
            _ => None,
        }
    }

    /// "The machine an entry removes is sent it first" (control §2.4, draft 140): once
    /// the entry is saved, and before anything is erased, the entry and then this
    /// machine's `HEAD` go to the machine whose `peer_id` it takes out of the roster, if
    /// this machine holds a session with it; and where it replaces this machine's own
    /// `peer_id`, to every peer this machine holds a session with. A hub's end of the
    /// door carries them (control §7, K5P §2, draft 102); this machine's own end of a
    /// door carries no entry from it, so nothing goes from behind the door. The effects
    /// are carried out in the order given, so each `Send` here is made on a session that
    /// the `Forget` after it has not yet erased.
    fn sent_first<P: Provider>(&self, p: &P, bytes: &[u8], out: &mut Vec<Effect>) {
        let Some((who, replaced)) = Self::taken_out(p, bytes) else {
            return;
        };
        let peers: Vec<PeerId> = if who == self.me {
            if !replaced {
                return;
            }
            self.order.clone()
        } else {
            self.order
                .iter()
                .filter(|peer| **peer == who)
                .copied()
                .collect()
        };
        let (ctype, frame) = Self::entry_frame(p, bytes);
        for peer in peers {
            if self.door_with(&peer) == Some(DoorEnd::Member) {
                continue;
            }
            out.push(Effect::Send {
                peer,
                ctype,
                body: frame.clone(),
            });
            self.head_to(peer, out);
        }
    }

    /// A suspension notice (control §7) is given to the machine, from a session or a
    /// file. One it holds already is dropped before any signature is verified; one from a
    /// session is verified inside that session's bucket. Returns what became of it.
    fn notice_given<P: Provider>(
        &mut self,
        p: &P,
        body: &[u8],
        from: Option<(PeerId, u32)>,
        out: &mut Vec<Effect>,
    ) -> &'static str {
        let Ok(notice) = Notice::decode(body) else {
            self.counts.malformed += 1;
            return "malformed";
        };
        let held = self.machine.as_ref().is_some_and(|m| {
            m.notices().iter().any(|n| n.notice_id == notice.notice_id)
                || m.kept_notices().contains(&notice.notice_id)
        });
        if held {
            self.counts.notices_held += 1;
            return "held already";
        }
        if let Some((peer, session)) = from
            && !self.verification(peer, session)
        {
            return "dropped: over the session's verifications";
        }
        let Some(machine) = self.machine.as_mut().and_then(Held::own) else {
            return "not running";
        };
        // "At most 4 per sending session" (kept notices): the session is named by a number
        // of this node's own, one for each (whole peer id, session), never used twice. A
        // part of the peer's id would do harm: a member can grind an id that shares it
        // with an honest peer's, and spend that peer's four.
        let key = from.map(|from| {
            *self.session_keys.entry(from).or_insert_with(|| {
                self.next_session_key += 1;
                self.next_session_key
            })
        });
        let did = machine.give_notice(p, body, key);
        let (mut acted, mut kept, mut refused, mut full) = (false, false, false, false);
        for d in &did {
            match d {
                Did::Noted(Noted::Act(_)) => acted = true,
                Did::Noted(Noted::Keep(_)) => kept = true,
                Did::Noted(Noted::Refuse(_, why)) => {
                    refused = true;
                    if *why == NoticeRefusal::Repeat {
                        let others = self.others.entry(notice.peer_id).or_default();
                        if !others.contains(&notice.notice_id) && others.len() < MAX_OTHER_NOTICES {
                            others.push(notice.notice_id);
                        }
                    }
                }
                Did::Noted(Noted::KeyFull(..)) => full = true,
                _ => self.counts.for_later += 1,
            }
        }
        if full {
            out.push(Effect::Alarm(Alarm::Other(
                "a 65th suspension notice by one key: dropped; that key has 64 in force".into(),
            )));
        }
        if acted {
            self.acted(p, &notice, body, from.map(|(peer, _)| peer), out);
            return "acted on: that machine is out from now";
        }
        if kept {
            // Its epoch is above this machine's last re-root's: it may name a re-root
            // not received yet. The sender is asked for the entry at that epoch: the
            // first on its chain there is the re-root that opened it (control §7, §8.1).
            self.counts.notices_kept += 1;
            if let Some((peer, _)) = from
                && self.may_ask(&peer)
            {
                let (ctype, ask) = Frame::GetEntries {
                    from_epoch: notice.epoch,
                    count: 1,
                    want: [0; 32],
                }
                .encode();
                out.push(Effect::Send {
                    peer,
                    ctype,
                    body: ask,
                });
            }
            return "kept: its epoch is above this machine's last re-root";
        }
        if refused || full {
            self.counts.notices_refused += 1;
            return "refused";
        }
        "nothing changed"
    }

    /// A notice is acted on (control §7): "it treats that machine as removed at once",
    /// so what the roster now says of the target is said in this call, before the disk;
    /// then "it saves the notice to disk", and it is passed on once to every session when
    /// the state is written.
    fn acted<P: Provider>(
        &mut self,
        p: &P,
        notice: &Notice,
        body: &[u8],
        from: Option<PeerId>,
        out: &mut Vec<Effect>,
    ) {
        self.counts.notices_acted += 1;
        // What was seen against it under an earlier suspension is over.
        self.others.remove(&notice.peer_id);
        if notice.peer_id == self.me {
            // This machine itself: stopping is acted on at once, and the state is
            // written in the same breath (slice 1).
            if !self.suspended {
                self.suspended = true;
                out.push(Effect::Suspended(true));
                // A catch-up under way is over: behind the door a hub is asked when
                // rule 2 says, and not before.
                self.catch_up = None;
                // Every member that is not a hub is gone from this moment (control §7,
                // draft 103): forgotten in this call, before the disk.
                let members: Vec<PeerId> = self
                    .said
                    .iter()
                    .filter(|(peer, admit)| *admit != Admit::No && !self.is_hub(peer))
                    .map(|(peer, _)| *peer)
                    .collect();
                for peer in members {
                    self.say_now(peer, out);
                }
            }
            self.write_state(p, out);
            // What is on hold is asked of every hub it has a session with, before its own
            // notice goes there (control §7, draft 147).
            for peer in self.order.clone() {
                if self.is_hub(&peer) {
                    self.ask_behind(peer, out);
                }
            }
            // Passed on at once (this machine waits for nothing now), to each hub it has
            // a session with, through the door: the door carries `SUSPENSION` from the
            // member, a notice proves itself, and an honest suspended machine helps its
            // own suspension spread (control §7, draft 104). To the members that are no
            // hubs nothing: they are gone from this moment.
            let hubs: Vec<PeerId> = self
                .order
                .iter()
                .filter(|peer| Some(**peer) != from && self.is_hub(peer))
                .copied()
                .collect();
            for peer in hubs {
                out.push(Effect::Send {
                    peer,
                    ctype: SUSPENSION,
                    body: body.to_vec(),
                });
                self.own_notice_sent(peer, out);
            }
            return;
        }
        self.say_now(notice.peer_id, out);
        let from = from.unwrap_or(self.me);
        match &mut self.state_waits {
            Some(waiting) => waiting.frames.push((SUSPENSION, body.to_vec(), from)),
            None => {
                self.state_waits = Some(Waiting {
                    write: WriteId(0),
                    pass_on: Vec::new(),
                    from,
                    proof: false,
                    frames: vec![(SUSPENSION, body.to_vec(), from)],
                    first: Vec::new(),
                });
            }
        }
        self.write_state(p, out);
    }

    /// What the roster says of one peer NOW is said to the daemon in this call, whatever
    /// waits for the disk: a machine that has just been suspended is forgotten (at a
    /// hub: left its one door) before anything else happens.
    fn say_now(&mut self, peer: PeerId, out: &mut Vec<Effect>) {
        let Some(machine) = &self.machine else {
            return;
        };
        let Some((_, admit)) = self.answers().into_iter().find(|(p, _)| p == &peer) else {
            return;
        };
        let was = self.said.iter().position(|(p, _)| p == &peer);
        if was.is_some_and(|at| self.said[at].1 == admit) {
            return;
        }
        match admit {
            Admit::No => {
                if was.is_some() {
                    out.push(Effect::Forget { peer });
                }
                self.said_records.remove(&peer);
            }
            Admit::Door => {
                if let Some(record) = Self::record(machine.log().state(), &peer) {
                    self.said_records.insert(peer, record.clone());
                    out.push(Effect::Admit {
                        peer,
                        record,
                        suspended: true,
                        data: Lease::default(),
                    });
                }
            }
            // Nothing that is acted on at once makes a peer more welcome.
            Admit::Yes { .. } => return,
        }
        match was {
            Some(at) => self.said[at].1 = admit,
            None => {
                self.said.push((peer, admit));
                self.said.sort_unstable_by_key(|(p, _)| *p);
            }
        }
    }

    // ----------------------------------------------------------------------------
    // Invites at a hub (control §9.1)
    // ----------------------------------------------------------------------------

    /// An `INVITE`: held only from the member named as its issuer, an admin, with both
    /// signatures, the right `join_psk`, a free name and addresses, a nonce not held
    /// before, and room. Always answered with `INVITE_RESULT`; when more than one
    /// refusal fits, the lowest code (draft 63). A refused one leaves nothing.
    fn invite_in<P: Provider>(&mut self, p: &P, peer: PeerId, body: &[u8], out: &mut Vec<Effect>) {
        let (Ok(Frame::Invite { invite, join_psk }), Some(machine), Some(secs)) =
            (Frame::decode(INVITE, body), &self.machine, self.secs)
        else {
            self.counts.malformed += 1;
            return;
        };
        let Ok(invite) = Invite::decode(&invite) else {
            self.counts.malformed += 1;
            return;
        };
        if self.role != Role::Hub || self.out_of_its_roster() {
            // Only a hub holds invites, and a hub that is no longer in the roster it
            // holds answers no join (control §6.3 rule 6): nothing to answer with.
            self.counts.invites_refused += 1;
            return;
        }
        let state = machine.log().state();
        let from_issuer = invite.issuer == peer
            && state
                .members
                .iter()
                .any(|m| m.peer_id == peer && m.role == ADMIN_ROLE);
        let code = if !from_issuer {
            1
        } else if invite.network_id != machine.log().network_id()
            || invite.verify(p, &state.admin, &state.signer).is_err()
        {
            2
        } else if p.hash(&[b"k5p join commit", &join_psk[..]]) != invite.psk_commit {
            3
        } else if state
            .members
            .iter()
            .any(|m| taken(m, &invite.name, &invite.v4, &invite.v6))
            // At a hub "free" also excludes its own live invites under another
            // `invite_id` (draft 64): the signer cannot see them. The same id again is
            // code 5's case.
            || self.invites.iter().any(|held| {
                held.invite_id != invite.invite_id
                    && (held.name == invite.name
                        || held.v4 == invite.v4
                        || held.v6[..8] == invite.v6[..8])
            })
        {
            4
        } else if self.ended.iter().any(|(nonce, _)| nonce == &invite.nonce)
            || self
                .invites
                .iter()
                .any(|held| held.nonce == invite.nonce || held.invite_id == invite.invite_id)
        {
            5
        } else if self.invites.len() >= MAX_INVITES {
            6
        } else {
            0
        };
        if code == 0 {
            self.counts.invites_held += 1;
            self.invites.push(HeldInvite {
                invite_id: invite.invite_id,
                nonce: invite.nonce,
                name: invite.name,
                v4: invite.v4,
                v6: invite.v6,
                // Unbound, it ends `life` seconds after receipt.
                ends: secs + u64::from(invite.life),
                bound: None,
                role: invite.role,
                issuer: invite.issuer,
                since: machine.log().head_epoch(),
                hello: None,
                proposed: None,
                j_nonce: None,
            });
            out.push(Effect::Invite {
                invite_id: invite.invite_id,
                join_psk: Secret::new(join_psk),
            });
        } else {
            self.counts.invites_refused += 1;
        }
        let (ctype, body) = Frame::InviteResult {
            invite_id: invite.invite_id,
            code,
        }
        .encode();
        out.push(Effect::Send { peer, ctype, body });
    }

    /// An `INVITE_END` (control §9.1 "Withdrawing", draft 66): the issuer ends its invite
    /// that is not yet bound. No signature: the session's peer is the asker, and only the
    /// member the live invite names as issuer is heard. Always answered with
    /// `INVITE_RESULT`, decided in the section's order: (1) a live one that is not the
    /// sender's: 1; (2) none live, and it is one this sender withdrew that is still
    /// remembered: 7 again, and nothing changes (draft 99: the answer to a repeat whose
    /// first answer was lost); (3) none, or it is bound: 8 (the issuer's `JOIN_DECISION`
    /// ends a bound one); (4) 7, ended at once. The nonce joins those of ended invites,
    /// so the same `INVITE` again is refused.
    fn invite_end_in(&mut self, peer: PeerId, body: &[u8], out: &mut Vec<Effect>) {
        let Ok(Frame::InviteEnd { invite_id }) = Frame::decode(INVITE_END, body) else {
            self.counts.malformed += 1;
            return;
        };
        if self.role != Role::Hub {
            // Only a hub holds invites: nothing to answer with.
            self.counts.invites_refused += 1;
            return;
        }
        // One whose time has run out is no live invite.
        self.invites_check(out);
        let at = self
            .invites
            .iter()
            .position(|held| held.invite_id == invite_id);
        let withdrawn = self
            .ended
            .iter()
            .any(|(_, by)| by.as_ref() == Some(&(invite_id, peer)));
        let code = match at {
            Some(at) if self.invites[at].issuer != peer => 1,
            Some(at) if self.invites[at].bound.is_none() => 7,
            None if withdrawn => 7,
            _ => 8,
        };
        match at {
            Some(at) if code == 7 => {
                let held = self.invites.remove(at);
                self.invite_over(held, Over::Withdrawn, out);
            }
            // The repeat of a withdrawal: said again, and nothing changes.
            None if code == 7 => {}
            _ => self.counts.invites_refused += 1,
        }
        let (ctype, body) = Frame::InviteResult { invite_id, code }.encode();
        out.push(Effect::Send { peer, ctype, body });
    }

    /// A join session of an invite's principal came up: K5P bound the invite at CONF
    /// (K5P §4.9). Bound, it lives 600 seconds without a decision. The daemon says whose
    /// handshake it was and where it came from (interface v2.6); without that no
    /// `J_HELLO` could be checked, and the session is not taken.
    fn join_up(&mut self, peer: PeerId, session: u32, join: Option<JoinFrom>) {
        let Some(join) = join else {
            self.counts.join_no_key += 1;
            return;
        };
        self.joins.insert((peer, session));
        let secs = self.secs.unwrap_or(0);
        if let Some(held) = self
            .invites
            .iter_mut()
            .find(|held| principal(&held.invite_id) == peer)
            && held.bound.is_none()
        {
            held.bound = Some(join);
            held.ends = secs + INVITE_BOUND;
        }
    }

    /// A frame on a join session: the joiner's `J_HELLO` and `J_REVEAL`; after `J_DONE`,
    /// the asks of a new member that catches up (control §8.1). One of the issuer's
    /// range is dropped and counted, and the session stays (§9.2).
    fn join_frame<P: Provider>(
        &mut self,
        p: &P,
        peer: PeerId,
        session: u32,
        ctype: u8,
        body: &[u8],
        out: &mut Vec<Effect>,
    ) {
        let joined = self.joined.contains(&peer);
        match ctype {
            0x1B..=0x1E | INVITE_END => self.counts.join_wrong_session += 1,
            J_HELLO => self.j_hello_in(p, peer, body, out),
            J_REVEAL => self.j_reveal_in(peer, body, out),
            GET_ENTRIES if joined => self.get_entries_in(peer, session, body, out),
            // Only the ask: a joiner gives this hub nothing.
            ENTRY_PART if joined && body.first() == Some(&0) => {
                self.part_frame_in(peer, session, body, out);
            }
            _ => self.counts.join_dropped += 1,
        }
    }

    fn refuse(peer: PeerId, code: u8, out: &mut Vec<Effect>) {
        let (ctype, body) = Frame::JRefused(code).encode();
        out.push(Effect::Send { peer, ctype, body });
    }

    /// `J_HELLO` (control §9.2 step 2). The record's `S` is the invite's bound `S_i`, or
    /// `J_REFUSED` 4; its `peer_id` matches its device keys, the device signature
    /// verifies, its fields the invite fills are zero, and the completed record can be
    /// added to this machine's state (the keys' input checks, and no clash, §3.4), or
    /// `J_REFUSED` 3. Neither refusal ends the invite. Then `JOIN_WAITING` to the issuer.
    fn j_hello_in<P: Provider>(&mut self, p: &P, peer: PeerId, body: &[u8], out: &mut Vec<Effect>) {
        let Some(at) = self
            .invites
            .iter()
            .position(|held| principal(&held.invite_id) == peer)
        else {
            // The invite has ended (a joiner that was sent `J_DONE` asks no more).
            if !self.joined.contains(&peer) {
                Self::refuse(peer, 2, out);
            }
            self.counts.join_dropped += 1;
            return;
        };
        let (Some(machine), Some(from)) = (&self.machine, self.invites[at].bound) else {
            self.counts.join_dropped += 1;
            return;
        };
        let held = &self.invites[at];
        let network_id = machine.log().network_id();
        let state = machine.log().state();
        let proposed = (body.len() == MEMBER_LEN + 32 + HYBRID_SIG_LEN)
            .then(|| Change::decode(p, 0x01, &body[..MEMBER_LEN]).ok())
            .flatten();
        let Some(Change::AddMember(record)) = proposed else {
            self.counts.join_malformed += 1;
            Self::refuse(peer, 3, out);
            return;
        };
        if record.s != from.static_key {
            self.counts.join_not_this_invite += 1;
            Self::refuse(peer, 4, out);
            return;
        }
        let mut signature = [0u8; HYBRID_SIG_LEN];
        signature.copy_from_slice(&body[MEMBER_LEN + 32..]);
        let signed = [
            &held.invite_id[..],
            &network_id[..],
            &body[..MEMBER_LEN + 32],
        ]
        .concat();
        let mut completed = record.clone();
        completed.name = held.name;
        completed.role = held.role;
        completed.v4 = held.v4;
        completed.v6 = held.v6;
        let blank = record.name == [0; 32]
            && record.role == 0
            && record.v4 == [0; 4]
            && record.v6 == [0; 16]
            && record.counter == 0;
        let good = blank
            && peer_id(p, &record.device) == record.peer_id
            && hybrid_verify(&record.device, b"k5r join", &signed, &signature).is_ok()
            && apply(p, state, &Change::AddMember(completed)).is_ok()
            // One record per invite goes to the issuer: its tool answers one
            // `JOIN_WAITING`, and a second with another record is its alarm.
            && held.hello.as_ref().is_none_or(|sent| sent == body);
        if !good {
            self.counts.join_malformed += 1;
            Self::refuse(peer, 3, out);
            return;
        }
        if let Some(j_nonce) = &held.j_nonce {
            // The joiner resends `J_HELLO` every second until `J_NONCE` arrives: it
            // was lost.
            out.push(Effect::Send {
                peer,
                ctype: 0x21,
                body: j_nonce.clone(),
            });
            return;
        }
        if !self.order.contains(&held.issuer) {
            // No session with the issuer: the joiner's resend finds it later.
            self.counts.join_dropped += 1;
            return;
        }
        let (ctype, waiting) = Frame::JoinWaiting {
            invite_id: held.invite_id,
            hello: body.to_vec(),
            addr: from.addr,
            port: from.port,
        }
        .encode();
        out.push(Effect::Send {
            peer: held.issuer,
            ctype,
            body: waiting,
        });
        self.counts.join_hellos += 1;
        self.invites[at].hello = Some(body.to_vec());
        self.invites[at].proposed = Some((record.peer_id, record.s));
    }

    /// The issuer's `JOIN_NONCE`: `n_A` and its head go to the joiner in `J_NONCE` with
    /// the invite's fields and this hub's own record.
    fn join_nonce_in(&mut self, peer: PeerId, body: &[u8], out: &mut Vec<Effect>) {
        let Ok(Frame::JoinNonce {
            invite_id,
            n_a,
            head,
        }) = Frame::decode(JOIN_NONCE, body)
        else {
            self.counts.malformed += 1;
            return;
        };
        let me = self.me;
        let hub = self.machine.as_ref().and_then(|m| {
            let hub = m.log().state().hubs.iter().find(|h| h.peer_id == me)?;
            Some(Change::SetHub(Box::new(hub.clone())).encode().1)
        });
        let held = self
            .invites
            .iter_mut()
            .find(|held| held.invite_id == invite_id && held.issuer == peer);
        let (Some(held), Some(hub)) = (held, hub) else {
            self.counts.join_dropped += 1;
            return;
        };
        if held.hello.is_none() || held.j_nonce.is_some() {
            // Before any `JOIN_WAITING`, or a second nonce for one join.
            self.counts.join_dropped += 1;
            return;
        }
        let (ctype, j_nonce) = Frame::JNonce {
            n_a,
            head,
            name: held.name,
            role: held.role,
            v4: held.v4,
            v6: held.v6,
            hub,
        }
        .encode();
        held.j_nonce = Some(j_nonce.clone());
        out.push(Effect::Send {
            peer: principal(&invite_id),
            ctype,
            body: j_nonce,
        });
    }

    /// `J_REVEAL`: passed to the issuer in `JOIN_REVEAL`, once `J_NONCE` was sent.
    fn j_reveal_in(&mut self, peer: PeerId, body: &[u8], out: &mut Vec<Effect>) {
        let Ok(Frame::JReveal(n_j)) = Frame::decode(J_REVEAL, body) else {
            self.counts.malformed += 1;
            return;
        };
        let held = self
            .invites
            .iter()
            .find(|held| principal(&held.invite_id) == peer && held.j_nonce.is_some());
        let Some(held) = held else {
            self.counts.join_dropped += 1;
            return;
        };
        let (ctype, body) = Frame::JoinReveal {
            invite_id: held.invite_id,
            n_j,
        }
        .encode();
        out.push(Effect::Send {
            peer: held.issuer,
            ctype,
            body,
        });
    }

    /// The issuer's `JOIN_DECISION`. A no ends the invite at once (`J_REFUSED` 1); a yes
    /// lets it live 600 seconds more, or until the add entry is accepted (§9.1).
    fn join_decision_in(&mut self, peer: PeerId, body: &[u8], out: &mut Vec<Effect>) {
        let Ok(Frame::JoinDecision { invite_id, yes }) = Frame::decode(JOIN_DECISION, body) else {
            self.counts.malformed += 1;
            return;
        };
        let at = self.invites.iter().position(|held| {
            held.invite_id == invite_id && held.issuer == peer && held.bound.is_some()
        });
        let Some(at) = at else {
            self.counts.join_dropped += 1;
            return;
        };
        if yes {
            self.invites[at].ends = self.secs.unwrap_or(0) + INVITE_BOUND;
        } else {
            let held = self.invites.remove(at);
            self.invite_over(held, Over::No, out);
        }
    }

    /// An invite is over: the daemon is told, the nonce joins the last 64 that ended,
    /// and a joiner on a join session is told how it ended.
    fn invite_over(&mut self, held: HeldInvite, why: Over, out: &mut Vec<Effect>) {
        self.counts.invites_ended += 1;
        if self.ended.len() >= ENDED_NONCES {
            self.ended.remove(0);
        }
        let by = matches!(why, Over::Withdrawn).then_some((held.invite_id, held.issuer));
        self.ended.push((held.nonce, by));
        out.push(Effect::InviteOver {
            invite_id: held.invite_id,
        });
        let peer = principal(&held.invite_id);
        if !self.joins.iter().any(|(p, _)| p == &peer) {
            return;
        }
        match why {
            Over::Ended | Over::Withdrawn => Self::refuse(peer, 2, out),
            Over::No => Self::refuse(peer, 1, out),
            Over::Added(epoch) => {
                self.counts.joins_done += 1;
                self.joined.insert(peer);
                let (ctype, body) = Frame::JDone(epoch).encode();
                out.push(Effect::Send { peer, ctype, body });
                // "Then it takes its first heartbeat" (§9.2 step 7).
                if let Some(beat) = &self.heartbeat {
                    out.push(Effect::Send {
                        peer,
                        ctype: HEARTBEAT,
                        body: beat.clone(),
                    });
                }
            }
        }
    }

    /// Ends every invite whose time has run out, and every one whose name or addresses
    /// are no longer free: by its own add entry (`J_DONE`), or by another's.
    fn invites_check(&mut self, out: &mut Vec<Effect>) {
        if self.invites.is_empty() {
            return;
        }
        // A hub that is no longer in the roster it holds answers no handshake, a join's
        // included (control §6.3 rule 6, draft 139): every invite it holds is over.
        if self.out_of_its_roster() {
            for held in std::mem::take(&mut self.invites) {
                self.invite_over(held, Over::Ended, out);
            }
            return;
        }
        let secs = self.secs.unwrap_or(0);
        let Some(machine) = &self.machine else {
            return;
        };
        let log = machine.log();
        let members = &log.state().members;
        let mut over = Vec::new();
        let mut live = Vec::new();
        for held in std::mem::take(&mut self.invites) {
            let Some(member) = members
                .iter()
                .find(|m| taken(m, &held.name, &held.v4, &held.v6))
            else {
                if secs >= held.ends {
                    over.push((held, Over::Ended));
                } else {
                    live.push(held);
                }
                continue;
            };
            // Its own add entry: the member is the record this hub passed to the
            // issuer, completed. `J_DONE` names that entry's epoch.
            let own = member.name == held.name && held.proposed == Some((member.peer_id, member.s));
            // A member record begins with its `peer_id` (control §3.3), and an add
            // entry's change is one member record.
            let epoch = own
                .then(|| {
                    log.chain_from(held.since + 1, usize::MAX)
                        .into_iter()
                        .find_map(|(_, bytes)| {
                            let body = SignedEntry::decode(&bytes).ok()?.body;
                            (body.change_type == 0x01
                                && body.change.get(..16) == Some(&member.peer_id[..]))
                            .then_some(body.epoch)
                        })
                })
                .flatten();
            over.push((held, epoch.map_or(Over::Ended, Over::Added)));
        }
        self.invites = live;
        for (held, why) in over {
            self.invite_over(held, why, out);
        }
    }

    // ----------------------------------------------------------------------------
    // Toward the signer and back (control §8.1 "A result goes back the way its request
    // came", draft 62)
    // ----------------------------------------------------------------------------

    /// The member whose role is signer, if the state names one.
    fn signer_machine(&self) -> Option<PeerId> {
        let state = self.machine.as_ref()?.log().state();
        state
            .members
            .iter()
            .find(|m| m.role == SIGNER_ROLE)
            .map(|m| m.peer_id)
    }

    /// Where this machine sends a request toward the signer, and takes results from: a
    /// hub, the signer's machine; a machine that is no hub, the hubs it has a session
    /// with.
    fn toward_signer(&self) -> Vec<PeerId> {
        if self.role == Role::Hub {
            return self
                .signer_machine()
                .filter(|signer| self.order.contains(signer))
                .into_iter()
                .collect();
        }
        self.order
            .iter()
            .filter(|peer| self.is_hub(peer) && self.door_with(peer).is_none())
            .copied()
            .collect()
    }

    /// A `SUBMIT` or an `INVITE_SIGN`, from a peer or from this machine's own operator
    /// (`None`): passed on toward the signer, and where it came from remembered for 60
    /// seconds. Nothing is judged here. Returns what was done, in words.
    fn request<P: Provider>(
        &mut self,
        p: &P,
        ctype: u8,
        body: &[u8],
        from: Option<PeerId>,
        out: &mut Vec<Effect>,
    ) -> &'static str {
        let id = match Frame::decode(ctype, body) {
            Ok(Frame::Submit(bytes)) => match SignedEntry::decode(&bytes) {
                Ok(entry) => RequestId::Entry(entry.body.entry_id(p)),
                Err(_) => {
                    self.counts.malformed += 1;
                    return "malformed";
                }
            },
            Ok(Frame::InviteSign(bytes)) => {
                let mut invite_id = [0u8; 8];
                invite_id.copy_from_slice(&bytes[34..42]);
                RequestId::Invite(invite_id)
            }
            _ => {
                self.counts.malformed += 1;
                return "malformed";
            }
        };
        if self.role == Role::Signer {
            // A `SUBMIT` on a hub's session is the signer's to judge (control §5.1).
            if let (RequestId::Entry(entry_id), Ok(Frame::Submit(bytes)), Some(hub)) =
                (id, Frame::decode(ctype, body), from)
                && self.is_hub(&hub)
            {
                return self.submit_in(p, bytes, entry_id, Via::Network, Some(hub), out);
            }
            // An invite to co-sign, from a hub (control §9.1).
            if let (Ok(Frame::InviteSign(bytes)), Some(hub)) = (Frame::decode(ctype, body), from)
                && self.is_hub(&hub)
            {
                self.cosign_in(p, bytes, Some(hub), None, out);
                return "taken by the signer";
            }
            // Anything not from a hub is nobody's here.
            self.counts.for_later += 1;
            return "not taken by the signer";
        }
        // Never back to where it came from.
        let to: Vec<PeerId> = self
            .toward_signer()
            .into_iter()
            .filter(|peer| Some(*peer) != from)
            .collect();
        if to.is_empty() {
            // Nothing is remembered: the sender's own retry carries it.
            self.counts.requests_dropped += 1;
            return "not sent: no session with a hub (a hub: with the signer's machine)";
        }
        let now = self.secs.unwrap_or(0);
        self.pairs.retain(|(_, _, at)| now < at + RESULT_WAIT);
        match self
            .pairs
            .iter_mut()
            .find(|(known, came, _)| *known == id && *came == from)
        {
            // The same request from the same peer again renews its 60 seconds.
            Some(pair) => pair.2 = now,
            None => {
                if self.pairs.len() >= MAX_PAIRS {
                    self.pairs.remove(0);
                    self.counts.pairs_forgotten += 1;
                }
                self.pairs.push((id, from, now));
            }
        }
        self.counts.requests_passed += 1;
        for peer in to {
            if from.is_none() {
                // Its own request: sent again under §8 while no result has come.
                self.again_add(AgainOf::Request(id), peer, ctype, body);
            }
            out.push(Effect::Send {
                peer,
                ctype,
                body: body.to_vec(),
            });
        }
        "sent toward the signer; its result will be in the status"
    }

    /// A `SUBMIT_RESULT` or an `INVITE_SIGNED`: taken only from where this machine
    /// sends such requests, given to every peer remembered for its id and to nobody
    /// else, and the pairs for that id forgotten.
    fn result_in(&mut self, peer: PeerId, ctype: u8, body: &[u8], out: &mut Vec<Effect>) {
        // A code the row does not list is a refusal: handled as any result, passed on
        // unchanged, and counted (control §8.1, draft 67).
        let mut submit_code = None;
        let (id, said, unlisted) = match Frame::decode(ctype, body) {
            Ok(Frame::SubmitResult { entry_id, code }) => (
                RequestId::Entry(entry_id),
                {
                    submit_code = Some(code);
                    format!("SUBMIT_RESULT code {code}")
                },
                !matches!(code, 0..=4 | 7..=10),
            ),
            Ok(Frame::InviteSigned {
                invite_id, code, ..
            }) => (
                RequestId::Invite(invite_id),
                format!("INVITE_SIGNED code {code}"),
                code > 6,
            ),
            _ => {
                self.counts.malformed += 1;
                return;
            }
        };
        // From any other peer it is dropped and the pairs stay: a member that learned a
        // pending id must not be able to take the pair from under the real answer.
        if !self.toward_signer().contains(&peer) {
            self.counts.results_dropped += 1;
            return;
        }
        let now = self.secs.unwrap_or(0);
        self.pairs.retain(|(_, _, at)| now < at + RESULT_WAIT);
        let to: Vec<Option<PeerId>> = self
            .pairs
            .iter()
            .filter(|(known, _, _)| *known == id)
            .map(|(_, came, _)| *came)
            .collect();
        if to.is_empty() {
            self.counts.results_dropped += 1;
            return;
        }
        self.pairs.retain(|(known, _, _)| *known != id);
        self.counts.results_passed += 1;
        if unlisted {
            self.counts.result_codes_unlisted += 1;
        }
        for came in to {
            match came {
                Some(peer) => out.push(Effect::Send {
                    peer,
                    ctype,
                    body: body.to_vec(),
                }),
                // This machine's own request: kept for the operator's status.
                None => {
                    self.again_done(AgainOf::Request(id), None);
                    // Its own binding's next wait (draft 133).
                    if let (RequestId::Entry(entry_id), Some(code)) = (id, submit_code) {
                        self.binding_result(entry_id, code, out);
                    }
                    if self.results.len() >= MAX_RESULTS {
                        self.results.remove(0);
                    }
                    self.results.push(said.clone());
                }
            }
        }
    }

    /// The operator's `publish` (interface §8): a request for the signer goes toward it
    /// as one from a peer does, with its result kept for the status; a notice, a veto or
    /// an objection is given to this machine as from a file, which passes it on.
    fn publish<P: Provider>(
        &mut self,
        p: &P,
        ctype: u8,
        body: &[u8],
        out: &mut Vec<Effect>,
    ) -> Answer {
        let said = match ctype {
            SUBMIT
                if matches!(Frame::decode(SUBMIT, body), Ok(Frame::Submit(bytes))
                    if SignedEntry::decode(&bytes).is_ok_and(|e| !self.own_add_allowed(p, &e))) =>
            {
                return Answer::Refused(
                    "this entry adds a machine whose join this node decided, and it is not the entry the node built from its own invite and the record it checked".into(),
                );
            }
            SUBMIT | INVITE_SIGN => self.request(p, ctype, body, None, out),
            INVITE_END => self.withdraw(body, out),
            SUSPENSION => self.notice_given(p, body, None, out),
            OBJECTION => match Frame::decode(OBJECTION, body) {
                Ok(frame) => self.objection_given(p, frame, body, None, out),
                Err(_) => "malformed",
            },
            _ => return Answer::Refused("this kind of object is not published by a member".into()),
        };
        if said.starts_with("not sent") || said == "malformed" {
            Answer::Refused(said.into())
        } else {
            Answer::Done(said.into())
        }
    }

    /// `TIME` (control §5.2): the signer's ask, which a hub answers with "the heartbeat
    /// with the highest `issued` the hub holds, and the hub's own `est`". Only a hub
    /// answers, and only the member whose role is signer. A hub that holds no heartbeat
    /// (a re-root set its `top`) does not answer: a report carries one, and none means no
    /// candidate. A report is the signer's to take (slice 5).
    fn time_in(&mut self, peer: PeerId, body: &[u8], out: &mut Vec<Effect>) {
        let Ok(frame) = Frame::decode(TIME, body) else {
            self.counts.malformed += 1;
            return;
        };
        let from_signer = self.machine.as_ref().is_some_and(|m| {
            m.log()
                .state()
                .members
                .iter()
                .any(|member| member.peer_id == peer && member.role == SIGNER_ROLE)
        });
        if self.role == Role::Signer {
            // A hub's report (control §5.2): the newest heartbeat it holds and its
            // `est`. The round is over when every hub in the list has answered it.
            let Frame::TimeReport { heartbeat, est } = frame else {
                self.counts.time_dropped += 1;
                return;
            };
            if !self.is_hub(&peer) {
                self.counts.time_dropped += 1;
                return;
            }
            let hubs: Vec<PeerId> = self.machine.as_ref().map_or_else(Vec::new, |m| {
                m.log().state().hubs.iter().map(|h| h.peer_id).collect()
            });
            let Some(held) = self.machine.as_mut().and_then(Held::signer_held) else {
                return;
            };
            self.counts.time_reports_in += 1;
            held.signer.time_report(peer, &heartbeat, est);
            let all = held.time_round.as_mut().is_some_and(|(_, answered)| {
                answered.insert(peer);
                hubs.iter().all(|hub| answered.contains(hub))
            });
            if all {
                self.time_eval();
            }
            let _ = out;
            return;
        }
        let est = self.time().1;
        match (frame, &self.heartbeat, est) {
            (Frame::TimeAsk, Some(heartbeat), Some(est))
                if self.role == Role::Hub && from_signer =>
            {
                self.counts.time_reports += 1;
                let (ctype, body) = Frame::TimeReport {
                    heartbeat: heartbeat.clone(),
                    est,
                }
                .encode();
                out.push(Effect::Send { peer, ctype, body });
            }
            _ => self.counts.time_dropped += 1,
        }
    }

    /// A `PASS` frame (control §10) on a session with its holder. One whose `pass_id`
    /// this machine has accepted before is dropped before any signature is verified
    /// (step 8). An accepted pass is in memory only and runs down on the clock; what it
    /// changes is what the roster says of its holder.
    fn pass_in<P: Provider>(
        &mut self,
        p: &P,
        peer: PeerId,
        session: u32,
        body: &[u8],
        out: &mut Vec<Effect>,
    ) {
        let Ok(pass) = Pass::decode(body) else {
            self.counts.malformed += 1;
            self.counts.passes_refused += 1;
            return;
        };
        if self
            .machine
            .as_ref()
            .is_none_or(|m| m.pass_seen(&pass.pass_id))
        {
            self.counts.passes_refused += 1;
            return;
        }
        // Step 2 (draft 95): a pass on its holder's session whose `head` this machine
        // lacks waits while the entries are fetched from that holder, and is not
        // judged before `head` is on the chain. Step 1 comes first: on any other
        // session it is given to the machine as it is, which refuses it there.
        let lacks_head = self
            .machine
            .as_ref()
            .is_some_and(|m| m.log().on_chain(&pass.head).is_none());
        if lacks_head && pass.holder == peer && self.may_ask(&peer) {
            let now = self.secs.unwrap_or(0);
            // One a session: a second takes the first's place, and the first is refused.
            if self
                .pass_waits
                .insert(
                    (peer, session),
                    WaitingPass {
                        body: body.to_vec(),
                        id: pass.pass_id,
                        head: pass.head,
                        since: now,
                    },
                )
                .is_some()
            {
                self.counts.passes_refused += 1;
            }
            self.counts.passes_waited += 1;
            // An ordinary catch-up (§8.2): what is above the head, of the holder first.
            let above = self.head_epoch().map_or(1, |mine| mine + 1);
            self.behind(pass.epoch.max(pass.heartbeat.epoch).max(above), peer, out);
            // And its `head` by name (§8.2): a pass names its head by id, not by epoch,
            // so a head further up than the epochs it carries would be asked for short
            // and the pass would wait out its 600 seconds for nothing.
            self.ask_by_name(peer, pass.head, out);
            return;
        }
        self.pass_judge(p, peer, session, body, out);
    }

    /// Steps 3 to 8 of a pass whose `head` is on the chain, or whose refusal is the
    /// machine's to give (control §10).
    fn pass_judge<P: Provider>(
        &mut self,
        p: &P,
        peer: PeerId,
        session: u32,
        body: &[u8],
        out: &mut Vec<Effect>,
    ) {
        let Ok(pass) = Pass::decode(body) else {
            self.counts.passes_refused += 1;
            return;
        };
        // Step 8 again (draft 95): its id may have been accepted on another session
        // while it waited.
        if self
            .machine
            .as_ref()
            .is_none_or(|m| m.pass_seen(&pass.pass_id))
        {
            self.counts.passes_refused += 1;
            return;
        }
        if !self.verification(peer, session) {
            return;
        }
        let me = self.me;
        let Some(machine) = self.machine.as_mut().and_then(Held::own) else {
            return;
        };
        let did = machine.give_pass(p, &me, body, &peer);
        if did
            .iter()
            .any(|d| matches!(d, Did::Noted(Noted::Passed(_))))
        {
            self.counts.passes_accepted += 1;
            // Its id is saved (step 8): a replay after a restart is dropped too.
            self.write_state(p, out);
            self.refresh(out);
        } else {
            self.counts.passes_refused += 1;
            // §10 step 5, by itself: a pass that does not name this machine. An honest
            // holder presents a pass to its targets only; one that comes here was sent
            // by a faulty or hostile one.
            if did.iter().any(|d| {
                matches!(
                    d,
                    Did::Noted(Noted::RefusePass(_, k5roster::notice::PassRefusal::Target))
                )
            }) {
                self.counts.passes_not_named += 1;
            }
        }
    }

    // ----------------------------------------------------------------------------
    // The log on the wire (slice 2a): HEAD, catching up in order, GET_ENTRIES
    // ----------------------------------------------------------------------------

    fn head_epoch(&self) -> Option<u64> {
        self.machine.as_ref().map(|m| m.log().head_epoch())
    }

    fn is_hub(&self, peer: &PeerId) -> bool {
        self.machine
            .as_ref()
            .is_some_and(|m| m.log().state().hubs.iter().any(|h| &h.peer_id == peer))
    }

    /// The passes that wait for their entries now, by `pass_id`, in the order of their
    /// sessions: for the machine's status.
    pub fn passes_waiting(&self) -> Vec<[u8; 8]> {
        self.pass_waits.values().map(|waiting| waiting.id).collect()
    }

    /// The second the oldest waiting pass is refused (control §10 step 2, draft 95).
    fn pass_wait_due(&self) -> Option<u64> {
        self.pass_waits
            .values()
            .map(|waiting| waiting.since + PASS_WAIT)
            .min()
    }

    /// A waiting pass is refused 600 seconds after it arrived.
    fn pass_waits_tick(&mut self, secs: u64) {
        let before = self.pass_waits.len();
        self.pass_waits
            .retain(|_, waiting| secs < waiting.since + PASS_WAIT);
        self.counts.passes_refused += (before - self.pass_waits.len()) as u64;
    }

    /// An entry this peer gave was refused: a pass of its that waits is refused.
    fn pass_waits_refused(&mut self, peer: PeerId) {
        let before = self.pass_waits.len();
        self.pass_waits.retain(|(holder, _), _| *holder != peer);
        self.counts.passes_refused += (before - self.pass_waits.len()) as u64;
    }

    /// The state is saved: every waiting pass whose `head` is now on the chain is
    /// judged, in the order of its session.
    fn pass_waits_judge<P: Provider>(&mut self, p: &P, out: &mut Vec<Effect>) {
        let Some(machine) = self.machine.as_ref() else {
            return;
        };
        let ready: Vec<(PeerId, u32)> = self
            .pass_waits
            .iter()
            .filter(|(_, waiting)| machine.log().on_chain(&waiting.head).is_some())
            .map(|(key, _)| *key)
            .collect();
        for key in ready {
            if let Some(waiting) = self.pass_waits.remove(&key) {
                self.pass_judge(p, key.0, key.1, &waiting.body, out);
            }
        }
    }

    /// Whether `GET_ENTRIES` may go to this peer. A hub never asks a member it holds
    /// suspended. A machine behind the door asks a hub when rule 2 of control §7 says,
    /// and for the steps that follow that ask ([`Node::door_head`]).
    fn may_ask(&self, peer: &PeerId) -> bool {
        match self.door_with(peer) {
            None => true,
            Some(DoorEnd::Hub) => false,
            Some(DoorEnd::Member) => self.door_heads.get(peer).is_some_and(|known| known.open),
        }
    }

    /// One signature verification on that session's account: whether the bucket has one
    /// (20 a second, 40 deep). Dropped and counted if not.
    fn verification(&mut self, peer: PeerId, session: u32) -> bool {
        let now = self.secs.unwrap_or(0);
        let (filled, left) = self
            .bucket
            .entry((peer, session))
            .or_insert((now, VERIFIES_DEEP));
        let more = now
            .saturating_sub(*filled)
            .saturating_mul(u64::from(VERIFIES_A_SECOND));
        *left = u64::from(*left)
            .saturating_add(more)
            .min(u64::from(VERIFIES_DEEP)) as u32;
        *filled = now;
        if *left == 0 {
            self.counts.over_bucket += 1;
            return false;
        }
        *left -= 1;
        true
    }

    /// This machine's `HEAD` to one peer (control §8.1). Not to a hub while this machine
    /// is suspended (a hub takes no `HEAD` at the door), and not while a state write is
    /// out: the head it would name is not saved yet.
    fn head_to(&self, peer: PeerId, out: &mut Vec<Effect>) {
        let Some(machine) = &self.machine else {
            return;
        };
        if self.state_waits.is_some() || self.door_with(&peer) == Some(DoorEnd::Member) {
            return;
        }
        // Not to a peer forgotten in the step under way: its sessions are erased.
        if self.gone.contains(&peer) {
            return;
        }
        let log = machine.log();
        let (top, est) = machine.time();
        let (ctype, body) = Frame::Head {
            epoch: log.head_epoch(),
            head: log.head(),
            reroot: log.last_reroot(),
            // 0 when the machine has none: it has heard no heartbeat.
            est: est.unwrap_or(0),
            top: top.unwrap_or(0),
            frozen: log.frozen().is_some(),
        }
        .encode();
        out.push(Effect::Send { peer, ctype, body });
    }

    /// The `HEAD`s of every 60 seconds: both ends of a session with a hub send one, so
    /// a hub sends to every peer and any other machine to the hubs. **The 60 seconds are
    /// the session's own** (control §4.1, draft 72): each is sent 60 seconds after this
    /// machine last sent a `HEAD` to that peer, whatever that one was for.
    fn heads_due(&mut self, secs: u64, out: &mut Vec<Effect>) {
        let peers = self.order.clone();
        for peer in peers {
            let due = self
                .head_sent
                .get(&peer)
                .is_none_or(|at| secs >= at + HEAD_EVERY);
            if due && (self.role == Role::Hub || self.is_hub(&peer)) {
                self.head_to(peer, out);
                // Marked here as well as at the end of the input: the clock may run
                // several periods in one input.
                if matches!(out.last(), Some(Effect::Send { ctype, .. }) if *ctype == HEAD) {
                    self.head_sent.insert(peer, secs);
                }
            }
        }
    }

    /// When the next `HEAD` of a session with a hub is due, in seconds from `secs`.
    fn heads_due_in(&self, secs: u64) -> Option<u64> {
        self.order
            .iter()
            .filter(|peer| self.role == Role::Hub || self.is_hub(peer))
            .filter_map(|peer| self.head_sent.get(peer))
            .map(|at| (at + HEAD_EVERY).saturating_sub(secs))
            .min()
    }

    fn head_in<P: Provider>(
        &mut self,
        p: &P,
        peer: PeerId,
        session: u32,
        body: &[u8],
        out: &mut Vec<Effect>,
    ) {
        let Ok(Frame::Head {
            epoch,
            head,
            reroot,
            est,
            frozen,
            ..
        }) = Frame::decode(HEAD, body)
        else {
            self.counts.malformed += 1;
            return;
        };
        self.counts.heads_in += 1;
        if self.is_hub(&peer) {
            self.hub_heads
                .insert(peer, (epoch, head, reroot, est, frozen));
        }
        // Behind the door, rule 2 says when a hub is asked (control §7).
        let ask = self.door_with(&peer) != Some(DoorEnd::Member)
            || self.door_head(peer, session, head, out);
        if ask {
            self.head_shown(epoch, head, peer, out);
        }
        // A hold's end that still waits for this hub: its `HEAD` is the trigger of the
        // next `GET_HELD` to it (control §8, draft 102).
        self.held_head(peer, out);
        // On the signer's machine: the head this hub names (control §5.1). The signer
        // is told the hub has answered when its `GET_HELD` answer is whole too.
        let hub = self.is_hub(&peer);
        let now_secs = self.secs.unwrap_or(0);
        if let Some(held) = self.machine.as_mut().and_then(Held::signer_held)
            && hub
            && head != [0; 32]
        {
            held.heads.insert(peer, head);
            let time = held.signer.time();
            held.heads_at.insert(peer, time);
            held.heads_secs.insert(peer, now_secs);
            self.signer_answered(p, peer);
        }
        if ask && head != [0; 32] && reroot != [0; 32] {
            self.reroot_named(peer, reroot, out);
        }
    }

    /// A hub's `HEAD` at a machine behind the door (control §7, "Back through the
    /// door", rule 2). Returns whether this `HEAD` opens an ask to that hub.
    ///
    /// "The first time a hub's `HEAD` names a head the machine does not hold (one that
    /// is not the head it remembers for that hub), the machine remembers that head for
    /// that hub and starts a new handshake with that hub at once. It asks nothing on
    /// the session that `HEAD` came on." And: "It asks on a session with that hub that
    /// became Established after that moment, when the hub's `HEAD` there names the
    /// remembered head and the machine still does not hold it: once on each such
    /// session."
    fn door_head(
        &mut self,
        hub: PeerId,
        session: u32,
        head: [u8; 32],
        out: &mut Vec<Effect>,
    ) -> bool {
        // Zeros name nothing: counted as any machine counts them, and nothing is asked.
        if head == [0; 32] {
            return true;
        }
        if self.machine.as_ref().is_none_or(|m| m.log().holds(&head)) {
            return false;
        }
        match self.door_heads.get_mut(&hub) {
            Some(known) if known.head == head => {
                if known.before.contains(&session) || !known.asked.insert(session) {
                    return false;
                }
                // An ask of its own, with its own repeats: what was under way with this
                // hub ended when this session came up.
                known.open = true;
                self.counts.door_asks += 1;
                true
            }
            _ => {
                let before = self
                    .sessions
                    .iter()
                    .filter(|(peer, _)| peer == &hub)
                    .map(|(_, session)| *session)
                    .collect();
                self.door_heads.insert(
                    hub,
                    DoorHead {
                        head,
                        before,
                        asked: BTreeSet::new(),
                        open: false,
                    },
                );
                self.counts.door_first_heads += 1;
                out.push(Effect::Handshake { peer: hub });
                false
            }
        }
    }

    /// This machine has just sent the notice against itself to a hub. "The first time a
    /// machine sends the notice against itself to a hub, whether it passes it on or
    /// gives it on a new session, it starts a new handshake with that hub at once: once
    /// for each hub, remembered in memory only" (control §7, draft 104). A hub that
    /// lacked the notice erases its end of the session it came on, and this machine
    /// cannot tell such a hub from one that held it.
    fn own_notice_sent(&mut self, hub: PeerId, out: &mut Vec<Effect>) {
        if self.own_notice_to.insert(hub) {
            self.counts.own_notice_handshakes += 1;
            out.push(Effect::Handshake { peer: hub });
        }
    }

    /// A catch-up under way no longer asks this peer; with nobody left to ask, it is
    /// over.
    fn catch_up_without(&mut self, peer: &PeerId) {
        if let Some(catch_up) = &mut self.catch_up {
            catch_up.peers.remove(peer);
            if catch_up.peers.is_empty() {
                self.catch_up = None;
            }
        }
    }

    /// A peer's `HEAD` names its last re-root (control §8.1). One that differs from this
    /// machine's own and whose bytes it has not seen is asked for by name; one it has
    /// seen and does not follow raises the conflict alarm, once.
    fn reroot_named(&mut self, peer: PeerId, reroot: [u8; 32], out: &mut Vec<Effect>) {
        let Some(machine) = self.machine.as_mut() else {
            return;
        };
        if machine.log().last_reroot() == reroot {
            return;
        }
        let did = machine.peer_last_reroot(&reroot);
        let now = self.secs.unwrap_or(0);
        for d in did {
            match d {
                Did::Want(id) => {
                    if self.reroot_asked.contains_key(&id)
                        || self.reroot_asked.len() >= MAX_REROOTS_ASKED
                        || !self.may_ask(&peer)
                    {
                        continue;
                    }
                    self.reroot_asked.insert(id, (peer, now, 0));
                    self.counts.reroot_asks += 1;
                    let (ctype, body) = Frame::GetEntries {
                        from_epoch: 0,
                        count: 1,
                        want: id,
                    }
                    .encode();
                    out.push(Effect::Send { peer, ctype, body });
                }
                Did::Conflict(_) => {
                    self.counts.conflicts += 1;
                    out.push(Effect::Alarm(Alarm::Other(
                        "a re-root conflict: a peer's last re-root is one this machine was given and does not follow"
                            .into(),
                    )));
                }
                _ => {}
            }
        }
    }

    /// Remembers a request of this machine's own to one peer, for sending it again.
    fn again_add(&mut self, what: AgainOf, to: PeerId, ctype: u8, body: &[u8]) {
        self.agains.retain(|a| !(a.what == what && a.to == to));
        self.agains.push(Again {
            what,
            to,
            ctype,
            body: body.to_vec(),
            sent: self.secs.unwrap_or(0),
            tries: 0,
        });
    }

    /// An answer has come (from `from`, or from anyone): the request is not sent again.
    /// Returns how many times it had been sent again, if it was out.
    fn again_done(&mut self, what: AgainOf, from: Option<PeerId>) -> Option<usize> {
        let matches = |a: &Again| a.what == what && from.is_none_or(|peer| a.to == peer);
        let tries = self
            .agains
            .iter()
            .filter(|a| matches(a))
            .map(|a| a.tries)
            .max();
        self.agains.retain(|a| !matches(a));
        tries
    }

    /// The second the next request of its own is sent again: one of the list above, or
    /// the ask for a named re-root (1 and 3 seconds after it was asked; at 7 it is
    /// counted as not given, [`Node::reroots_due`]).
    fn again_due(&self) -> Option<u64> {
        let own = self
            .agains
            .iter()
            .filter_map(|a| RETRY_AFTER.get(a.tries).map(|wait| a.sent + wait));
        let named = self
            .reroot_asked
            .values()
            .filter_map(|(_, at, tries)| REROOT_AGAIN.get(*tries).map(|after| at + after));
        own.chain(named).min()
    }

    /// Control §8 (draft 97): a request this machine made, with no answer, is sent
    /// again after 1, 2 and 4 seconds, and then let go until its next trigger.
    fn again_tick(&mut self, secs: u64, out: &mut Vec<Effect>) {
        let sessions = &self.sessions;
        // A request to a peer there is no session with is nobody's to carry.
        self.agains
            .retain(|a| sessions.iter().any(|(peer, _)| peer == &a.to));
        let mut sent = Vec::new();
        for again in &mut self.agains {
            let Some(wait) = RETRY_AFTER.get(again.tries) else {
                continue;
            };
            if secs < again.sent + wait {
                continue;
            }
            again.sent = secs;
            again.tries += 1;
            sent.push((again.what, again.to, again.ctype, again.body.clone()));
        }
        // After the third it is let go.
        self.agains
            .retain(|a| a.tries < RETRY_AFTER.len() || a.sent == secs);
        for (what, peer, ctype, body) in sent {
            // Its result is still waited for: the pair's 60 seconds run from this send.
            if let AgainOf::Request(id) = what {
                for pair in &mut self.pairs {
                    if pair.0 == id && pair.1.is_none() {
                        pair.2 = secs;
                    }
                }
            }
            self.counts.requests_again += 1;
            out.push(Effect::Send { peer, ctype, body });
        }
        // The ask for a re-root a `HEAD` named: again 1 and 3 seconds after it.
        let named: Vec<([u8; 32], PeerId)> = self
            .reroot_asked
            .iter_mut()
            .filter_map(|(id, (peer, at, tries))| {
                let after = REROOT_AGAIN.get(*tries)?;
                (secs >= *at + after).then(|| {
                    *tries += 1;
                    (*id, *peer)
                })
            })
            .collect();
        for (want, peer) in named {
            if !self.may_ask(&peer) {
                continue;
            }
            let (ctype, body) = Frame::GetEntries {
                from_epoch: 0,
                count: 1,
                want,
            }
            .encode();
            self.counts.requests_again += 1;
            out.push(Effect::Send { peer, ctype, body });
        }
    }

    /// The re-roots asked for on a `HEAD`'s word that have not come in 7 seconds: "a
    /// `HEAD` naming a re-root that nobody delivers raises no alarm", and is counted.
    fn reroots_due(&mut self) {
        let now = self.secs.unwrap_or(0);
        let late: Vec<[u8; 32]> = self
            .reroot_asked
            .iter()
            .filter(|(_, (_, at, _))| now >= at + REROOT_WAIT)
            .map(|(id, _)| *id)
            .collect();
        for id in late {
            self.reroot_asked.remove(&id);
            self.counts.reroots_unfetched += 1;
            if let Some(machine) = self.machine.as_mut().and_then(Held::own) {
                machine.not_fetched(&id);
            }
        }
    }

    /// A veto or a signer's objection (control §4.3, §5.4): saved, and passed on once
    /// to every session, at once (a hub: so to every other hub).
    fn objection_in<P: Provider>(
        &mut self,
        p: &P,
        peer: PeerId,
        session: u32,
        body: &[u8],
        out: &mut Vec<Effect>,
    ) {
        let Ok(frame) = Frame::decode(OBJECTION, body) else {
            self.counts.malformed += 1;
            return;
        };
        if !self.verification(peer, session) {
            return;
        }
        self.objection_given(p, frame, body, Some(peer), out);
    }

    /// A veto or an objection is given to the machine, from a session or a file.
    /// Returns what became of it, in words.
    fn objection_given<P: Provider>(
        &mut self,
        p: &P,
        frame: Frame,
        body: &[u8],
        from: Option<PeerId>,
        out: &mut Vec<Effect>,
    ) -> &'static str {
        let did = match (self.machine.as_mut(), frame) {
            (None, _) => return "not running",
            (Some(Held::Own(machine)), Frame::Veto(bytes)) => machine.give_veto(p, &bytes),
            (Some(Held::Own(machine)), Frame::Objection(bytes)) => {
                machine.give_objection(p, &bytes)
            }
            // The signer holds a veto like any machine (control §4.3: it co-signs a
            // re-root only if it lists every veto the signer holds in force, and a veto
            // drops the held re-root that stops it signing).
            (Some(Held::Signer(held)), Frame::Veto(bytes)) => {
                let events = held.signer.give_veto(p, &bytes);
                held.take(events)
            }
            // And an objection (control §5.4: valid "at a machine", "kept and carried
            // as a veto is", with no exception for the signer's): a signer that lost
            // its disk, or never saw one its standby key made, must refuse the re-root
            // every other machine refuses.
            (Some(Held::Signer(held)), Frame::Objection(bytes)) => {
                let events = held.signer.give_objection(p, &bytes);
                held.take(events)
            }
            _ => return "not a veto or an objection",
        };
        let (mut kept, mut dropped) = (false, 0u64);
        let not_taken = did.iter().any(|d| matches!(d, Did::NotTaken(_)));
        for d in &did {
            match d {
                Did::VetoKept(_) | Did::ObjectionKept(_) => kept = true,
                Did::Drop(_) => dropped += 1,
                Did::NotTaken(_) => self.counts.objections_not_taken += 1,
                _ => {}
            }
        }
        if kept {
            self.counts.objections_kept += 1;
            self.pass_on(OBJECTION, body, from, out);
        }
        if dropped > 0 {
            self.counts.held_dropped += dropped;
            out.push(Effect::Alarm(Alarm::Other(
                "a held re-root is dropped for good: a veto, or a signer's objection".into(),
            )));
        }
        if kept || dropped > 0 {
            self.write_state(p, out);
        }
        // An answer that waited for this object may now be whole.
        self.held_recheck(p, out);
        match (kept, dropped > 0, not_taken) {
            (_, true, _) => "saved; a held re-root is dropped for good",
            (true, ..) => "saved, and passed on",
            (_, _, true) => "not taken: not one for this base by its keys",
            _ => "held already",
        }
    }

    // ----------------------------------------------------------------------------
    // A hold's end (control §4.3 "When a hold ends", §8.1 `GET_HELD` and `HELD_END`)
    // ----------------------------------------------------------------------------

    /// `GET_HELD`: every veto in force and every objection this machine holds, every
    /// held re-root, `HEAD`, then `HELD_END` with the asker's nonce, naming them. A hub
    /// that is asked asks nobody. Nothing while a state write is out: the asker asks
    /// again.
    fn get_held_in(&mut self, peer: PeerId, body: &[u8], out: &mut Vec<Effect>) {
        let Ok(Frame::GetHeld { nonce }) = Frame::decode(GET_HELD, body) else {
            self.counts.malformed += 1;
            return;
        };
        let Some(machine) = &self.machine else {
            return;
        };
        if self.state_waits.is_some() {
            self.counts.answers_held_back += 1;
            return;
        }
        self.counts.held_answers += 1;
        for veto in machine.vetoes() {
            out.push(Effect::Send {
                peer,
                ctype: OBJECTION,
                body: veto.encode(),
            });
        }
        for objection in machine.objections() {
            out.push(Effect::Send {
                peer,
                ctype: OBJECTION,
                body: objection.encode(),
            });
        }
        let held = machine.held();
        for id in &held {
            if let Some(bytes) = machine.held_bytes(id) {
                let (ctype, body) = Self::frame_of(*id, bytes);
                out.push(Effect::Send { peer, ctype, body });
            }
        }
        self.head_to(peer, out);
        let (ctype, body) = Frame::HeldEnd {
            nonce,
            base: machine.log().last_reroot(),
            vetoes: machine.vetoed_keys(),
            // The keys objected here (§5.4, draft 65): at most the admin list's 6.
            objected: machine.objected(),
            held,
        }
        .encode();
        out.push(Effect::Send { peer, ctype, body });
    }

    /// When a hub is next sent a repeat of its `GET_HELD`, in `secs` (`None`: no hold
    /// has ended, or every hub's answer is counted or its repeats are used: after them
    /// a hub is asked again when a `HEAD` arrives from it, never by this clock; control
    /// §8, draft 102).
    fn held_due(&self) -> Option<u64> {
        if self.over.is_empty() {
            return None;
        }
        let machine = self.machine.as_ref()?;
        self.held_sent
            .iter()
            .filter(|(hub, _)| !machine.hub_counted(hub))
            .filter_map(|(_, (sent, tries))| RETRY_AFTER.get(*tries).map(|wait| sent + wait))
            .min()
    }

    /// A `HEAD` has arrived from a hub (control §8, draft 102): while a hold's end
    /// still waits for that hub's whole answer, it is asked `GET_HELD` again, a new
    /// series with its own repeats, unless a `GET_HELD` was sent to it in the last 7
    /// seconds (the repeats still running carry the ask, and the `HEAD` inside the
    /// answer to the last of them must not start the next series).
    fn held_head(&mut self, hub: PeerId, out: &mut Vec<Effect>) {
        if self.over.is_empty() || !self.is_hub(&hub) {
            return;
        }
        let now = self.secs.unwrap_or(0);
        let span: u64 = RETRY_AFTER.iter().sum();
        if self
            .held_sent
            .get(&hub)
            .is_some_and(|(sent, _)| now <= sent + span)
        {
            return;
        }
        self.ask_hub(hub, 0, out);
    }

    /// The clock ran: a hold that has just ended has every hub asked `GET_HELD`; hubs
    /// whose answer is not whole are asked again (a new nonce each time) after 1, 2 and
    /// 4 seconds, each hub by itself, and after that when a `HEAD` arrives from it
    /// ([`Node::held_head`]).
    fn hold_tick<P: Provider>(&mut self, p: &P, out: &mut Vec<Effect>) {
        let over = self
            .machine
            .as_ref()
            .map(|m| m.holds_over())
            .unwrap_or_default();
        let now = self.secs.unwrap_or(0);
        if over != self.over {
            // Another hold ended, or one was applied or dropped. The answers that have
            // come stay: each counts for the re-roots whose hold had ended when its ask
            // was sent (control §4.3, draft 61). The hubs are asked again at once, for
            // what has ended since.
            self.over = over;
            self.held_sent.clear();
            if self.over.is_empty() {
                self.forget_answers();
                return;
            }
            // A hub counts what it holds itself: a network's only hub needs nobody.
            let did = self
                .machine
                .as_mut()
                .map(|m| m.ready_holds(p))
                .unwrap_or_default();
            if self.held_did(p, &did, out) {
                return;
            }
            self.ask_held(out);
            return;
        }
        if self.over.is_empty() {
            return;
        }
        self.held_recheck(p, out);
        if self.over.is_empty() {
            return;
        }
        // Each hub's own repeats, while its answer is not whole.
        let due: Vec<(PeerId, usize)> = self
            .held_sent
            .iter()
            .filter(|(_, (sent, tries))| {
                RETRY_AFTER
                    .get(*tries)
                    .is_some_and(|wait| now >= sent + wait)
            })
            .map(|(hub, (_, tries))| (*hub, tries + 1))
            .collect();
        for (hub, tries) in due {
            self.ask_hub(hub, tries, out);
        }
    }

    /// What became of held re-roots when their answers were counted: one applied is
    /// saved (and time set, as for any re-root); one dropped is said. Returns whether
    /// any was applied or dropped.
    fn held_did<P: Provider>(&mut self, p: &P, did: &[Did], out: &mut Vec<Effect>) -> bool {
        let (mut applied, mut dropped) = (false, 0u64);
        for d in did {
            match d {
                Did::Apply(_) => applied = true,
                Did::Drop(_) => dropped += 1,
                _ => self.counts.for_later += 1,
            }
        }
        if dropped > 0 {
            self.counts.held_dropped += dropped;
            out.push(Effect::Alarm(Alarm::Other(
                "a held re-root is dropped for good: at its hold's end it no longer passes".into(),
            )));
        }
        if applied {
            // It was passed on when it was first held: nothing more goes out. Saved
            // first; what it changes is said at its `Written`.
            self.counts.held_applied += 1;
            self.counts.entries_applied += 1;
            // The passes this machine held as their holder went with the re-root (§10).
            self.own_passes_counted();
            // The base is another now: every answer that had come was about the old
            // one, and the other re-roots this machine held went with it.
            self.forget_answers();
            if self.state_waits.is_none() {
                self.state_waits = Some(Waiting {
                    write: WriteId(0),
                    pass_on: Vec::new(),
                    from: self.me,
                    proof: false,
                    frames: Vec::new(),
                    first: Vec::new(),
                });
            }
            self.write_state(p, out);
            // A re-root sets time (control §6.5), as one applied on arrival does.
            self.heartbeat = None;
            self.rearm_waits = None;
            self.write_top(p, out);
            self.write_est(p, out);
            // On the signer's machine: its record and its time too (control §5.2).
            self.signer_accepted(p, out);
            self.synced_by_reroot();
            // A heartbeat that came before this re-root is judged again (control §6.2).
            self.kept_beat_again(p, out);
            // And the second slot's, at a re-root only (draft 126).
            self.next_beat_judge(p, out);
        } else if dropped > 0 {
            self.write_state(p, out);
        }
        applied || dropped > 0
    }

    /// `GET_HELD`, with a nonce not used before, to every hub there is a session with
    /// whose whole answer is not counted yet for every re-root whose hold has ended. A
    /// hub does not ask itself.
    fn ask_held(&mut self, out: &mut Vec<Effect>) {
        let hubs: Vec<PeerId> = self
            .order
            .iter()
            .filter(|peer| self.is_hub(peer) && **peer != self.me)
            .copied()
            .collect();
        for hub in hubs {
            self.ask_hub(hub, 0, out);
        }
    }

    /// Behind the door (control §7, draft 147): `GET_HELD` to a hub, with a nonce not used
    /// before. "A machine that holds a notice in force against its own `peer_id` asks":
    /// a hub gives nothing of what is on hold at its door unasked. `tries`: which repeat
    /// of the session's series this is (0: its first ask). Like every ask, it counts for
    /// the holds that had ended when it was sent and for no other (control §4.3).
    fn door_ask(&mut self, hub: PeerId, tries: usize, out: &mut Vec<Effect>) {
        self.door_asks.insert(hub, (self.secs.unwrap_or(0), tries));
        let ask = self.held_asked.entry(hub).or_default();
        let nonce = self.next_nonce.to_le_bytes();
        self.next_nonce += 1;
        if ask.nonces.len() >= MAX_NONCES {
            ask.nonces.remove(0);
        }
        ask.nonces.push((nonce, self.over.clone()));
        self.counts.door_get_helds += 1;
        let (ctype, body) = Frame::GetHeld { nonce }.encode();
        out.push(Effect::Send {
            peer: hub,
            ctype,
            body,
        });
    }

    /// What is on hold is asked of a hub from behind the door, a new series: by a hold's
    /// end, if one still waits for that hub's answer, else by the door's own ask.
    fn ask_behind(&mut self, hub: PeerId, out: &mut Vec<Effect>) {
        let waited =
            !self.over.is_empty() && self.machine.as_ref().is_some_and(|m| !m.hub_counted(&hub));
        if waited {
            self.door_asks.remove(&hub);
            self.ask_hub(hub, 0, out);
        } else {
            self.door_ask(hub, 0, out);
        }
    }

    /// When a `GET_HELD` from behind the door is next sent again, in `secs`: control §8's
    /// three repeats, and after them nothing until the next session.
    fn door_due(&self) -> Option<u64> {
        self.door_asks
            .values()
            .filter_map(|(sent, tries)| RETRY_AFTER.get(*tries).map(|wait| sent + wait))
            .min()
    }

    /// The clock ran: the repeats that are due.
    fn door_tick(&mut self, out: &mut Vec<Effect>) {
        let now = self.secs.unwrap_or(0);
        let due: Vec<(PeerId, usize)> = self
            .door_asks
            .iter()
            .filter(|(_, (sent, tries))| {
                RETRY_AFTER
                    .get(*tries)
                    .is_some_and(|wait| now >= sent + wait)
            })
            .map(|(hub, (_, tries))| (*hub, tries + 1))
            .collect();
        for (hub, tries) in due {
            self.door_ask(hub, tries, out);
        }
    }

    /// The answers that have come to this machine's `GET_HELD`s are forgotten (no hold
    /// is over any more, or the base is another). On the signer's machine the nonces
    /// stay: an answer to its catch-up's ask (control §5.1) may still be on its way.
    fn forget_answers(&mut self) {
        if self.role == Role::Signer {
            for ask in self.held_asked.values_mut() {
                ask.ends.clear();
            }
        } else {
            self.held_asked.clear();
        }
        self.named_given.clear();
    }

    /// `GET_HELD` to one hub, with a nonce not used before, unless its whole answer is
    /// counted already for every re-root whose hold has ended, or it is this machine.
    /// `tries`: which repeat of that hub's series this is (0: its first ask).
    fn ask_hub(&mut self, hub: PeerId, tries: usize, out: &mut Vec<Effect>) {
        if hub == self.me || self.machine.as_ref().is_none_or(|m| m.hub_counted(&hub)) {
            self.held_sent.remove(&hub);
            return;
        }
        self.held_sent.insert(hub, (self.secs.unwrap_or(0), tries));
        let ask = self.held_asked.entry(hub).or_default();
        let nonce = self.next_nonce.to_le_bytes();
        self.next_nonce += 1;
        if ask.nonces.len() >= MAX_NONCES {
            ask.nonces.remove(0);
        }
        ask.nonces.push((nonce, self.over.clone()));
        self.counts.held_asks += 1;
        let (ctype, body) = Frame::GetHeld { nonce }.encode();
        out.push(Effect::Send {
            peer: hub,
            ctype,
            body,
        });
    }

    /// The signer's `GET_HELD` to a hub (control §5.1: "it asks every hub `GET_HELD` and
    /// holds what it is given … before its first signature").
    fn signer_asks(&mut self, hub: PeerId, out: &mut Vec<Effect>) {
        let ask = self.held_asked.entry(hub).or_default();
        let nonce = self.next_nonce.to_le_bytes();
        self.next_nonce += 1;
        if ask.nonces.len() >= MAX_NONCES {
            ask.nonces.remove(0);
        }
        ask.nonces.push((nonce, Vec::new()));
        self.counts.held_asks += 1;
        let (ctype, body) = Frame::GetHeld { nonce }.encode();
        out.push(Effect::Send {
            peer: hub,
            ctype,
            body,
        });
    }

    /// Whether the end of `hub`'s answer to the signer's `GET_HELD` has come and the
    /// answer is whole: every re-root its `HELD_END` names has been given.
    fn answer_whole(&self, hub: &PeerId) -> bool {
        self.held_asked.get(hub).is_some_and(|ask| {
            ask.ends.last().is_some_and(|((_, _, _, named), _)| {
                let machine = self.machine.as_deref();
                named.iter().all(|id| {
                    self.named_given.contains(id)
                        || machine.is_some_and(|m| m.held().contains(id) || m.log().holds(id))
                })
            })
        })
    }

    /// On the signer's machine: `hub` has named a head and the end of its answer to
    /// `GET_HELD` has come. If the answer is whole (every re-root its `HELD_END` names
    /// has been given, whatever became of it: control §4.3), the signer is told that
    /// this hub has answered, at every `HEAD` of that hub's from then on: a head it
    /// holds is what makes the signer take a network submission for the next 60
    /// seconds, and a head it does not hold is waited for (10 seconds without progress
    /// counts against the hub). Whether the signer has caught up is the signer's to say
    /// (`k5-signer`): at least one hub has answered and nothing a hub named is still
    /// waited for.
    fn signer_answered<P: Provider>(&mut self, p: &P, hub: PeerId) {
        // Whole since the start (control §5.1: once a hub's answer is whole it is not
        // asked again for this), not whole among the answers still kept for a hold's
        // end: those are forgotten when a held re-root is applied or dropped, and the
        // signer goes on hearing that hub's `HEAD`s all the same (§5.1, the 150
        // seconds of a network submission).
        if self.answer_whole(&hub) {
            self.signer_whole.insert(hub);
        }
        let whole = self.signer_whole.contains(&hub);
        let now = self.secs.unwrap_or(0);
        let Some(held) = self.machine.as_mut().and_then(Held::signer_held) else {
            return;
        };
        let Some(head) = held.heads.get(&hub).copied() else {
            return;
        };
        if !whole {
            return;
        }
        // The seconds since that hub's `HEAD` came: this is also called when the end of
        // its `GET_HELD` answer comes, and that is no `HEAD`.
        let since = now.saturating_sub(held.heads_secs.get(&hub).copied().unwrap_or(now));
        let events = held.signer.hub_answers_since(p, hub, head, &[], since);
        self.counts.for_later += held.take(events).len() as u64;
    }

    /// What the signer did by itself since the node last looked: said in the status.
    /// Its time being set, and a heartbeat falling due, are acted on with the time and
    /// the heartbeats (slices 5c and 5e).
    fn signer_events<P: Provider>(&mut self, p: &P, out: &mut Vec<Effect>) {
        let Some(held) = self.machine.as_mut().and_then(Held::signer_held) else {
            return;
        };
        if held.events.is_empty() {
            return;
        }
        let (mut say, mut moved) = (false, false);
        for event in std::mem::take(&mut held.events) {
            match event {
                Event::CaughtUp => {
                    self.counts.signer_caught_up += 1;
                    say = true;
                }
                Event::Ignore(_) => {
                    self.counts.signer_hubs_ignored += 1;
                    say = true;
                }
                Event::TimeSet(_) => {
                    self.counts.time_sets += 1;
                    moved = true;
                    say = true;
                }
                Event::Heartbeat(_) | Event::Machine(_) => self.counts.for_later += 1,
            }
        }
        if moved {
            // Its time moved forward (control §5.2): saved at once. If it is caught up
            // a heartbeat is due at once with the new time (draft 69), and one that
            // was waiting for the disk with the old time gives way to it.
            let due = self
                .machine
                .as_ref()
                .and_then(Held::signer)
                .is_some_and(Signer::heartbeat_due);
            if let Some(held) = self.machine.as_mut().and_then(Held::signer_held)
                && due
            {
                held.beat = None;
            }
            if due {
                self.beat_check(p, out);
            } else {
                self.write_signer_time(p, out);
            }
        }
        if say {
            out.push(Effect::Status(self.status()));
        }
    }

    /// `HELD_END`: the end of a hub's answer, if its nonce is one this machine sent that
    /// hub since the hold ended. What it names is kept: the answer is whole when the
    /// machine has all of it, however each object reached it.
    fn held_end_in<P: Provider>(
        &mut self,
        p: &P,
        peer: PeerId,
        body: &[u8],
        out: &mut Vec<Effect>,
    ) {
        let Ok(Frame::HeldEnd {
            nonce,
            base,
            vetoes,
            objected,
            held,
        }) = Frame::decode(HELD_END, body)
        else {
            self.counts.malformed += 1;
            return;
        };
        let asked = self.held_asked.get_mut(&peer).and_then(|ask| {
            let counts_for = ask
                .nonces
                .iter()
                .find(|(sent, _)| sent == &nonce)
                .map(|(_, counts_for)| counts_for.clone())?;
            Some((ask, counts_for))
        });
        let Some((ask, counts_for)) = asked else {
            self.counts.held_ends_dropped += 1;
            return;
        };
        let end = ((base, vetoes, objected, held), counts_for);
        if !ask.ends.contains(&end) {
            if ask.ends.len() >= MAX_NONCES {
                ask.ends.remove(0);
            }
            ask.ends.push(end);
        }
        if self.role == Role::Signer {
            // The signer's catch-up: this hub's answer may now be whole.
            if self.answer_whole(&peer) {
                self.counts.signer_answers_whole += 1;
                self.signer_whole.insert(peer);
            }
            self.signer_answered(p, peer);
            // And, when a hold has ended here, it is an answer for that as on any
            // machine (control §4.3).
            if self.over.is_empty() && !self.door_asks.contains_key(&peer) {
                return;
            }
        }
        if !self.held_recheck(p, out) {
            self.counts.held_ends_open += 1;
        }
    }

    /// Judges every hub's last `HELD_END` again: one whose answer is now whole is
    /// counted, and a re-root is applied when more than half of the hubs' are. Returns
    /// whether any answer became whole. A named re-root never given is asked for by name.
    fn held_recheck<P: Provider>(&mut self, p: &P, out: &mut Vec<Effect>) -> bool {
        let mut any = false;
        // Each answer of each hub that is not counted yet, judged on its own.
        let answers: Vec<(PeerId, HubAnswer)> = self
            .held_asked
            .iter()
            .flat_map(|(hub, ask)| ask.ends.iter().map(move |end| (*hub, end.clone())))
            .collect();
        for (hub, answer) in answers {
            let ((base, vetoes, objected, held), counts_for) = &answer;
            let Some(machine) = self.machine.as_mut() else {
                return any;
            };
            let end = machine.end_held(
                p,
                &hub,
                base,
                vetoes,
                objected,
                held,
                &self.named_given,
                counts_for,
            );
            for id in end.want {
                if self.reroot_asked.contains_key(&id)
                    || self.reroot_asked.len() >= MAX_REROOTS_ASKED
                {
                    continue;
                }
                let now = self.secs.unwrap_or(0);
                self.reroot_asked.insert(id, (hub, now, 0));
                self.counts.reroot_asks += 1;
                let (ctype, body) = Frame::GetEntries {
                    from_epoch: 0,
                    count: 1,
                    want: id,
                }
                .encode();
                out.push(Effect::Send {
                    peer: hub,
                    ctype,
                    body,
                });
            }
            if !end.whole {
                continue;
            }
            // Counted: this answer is done with.
            any = true;
            self.counts.held_ends_whole += 1;
            // The ask from behind the door is answered (control §7, draft 147).
            self.door_asks.remove(&hub);
            if let Some(ask) = self.held_asked.get_mut(&hub) {
                ask.ends.retain(|kept| kept != &answer);
            }
            if self.held_did(p, &end.did, out) {
                // The set of holds that are over changed: the next tick goes on from
                // what is left.
                return any;
            }
        }
        any
    }

    /// What a new session is given (control §4.3 "A veto is kept", "Passed on"; §5.4):
    /// every veto in force that this machine holds, every objection, and every held
    /// re-root. Not from a hub across its door: there it gives them in answer to
    /// `GET_HELD`. From behind the door the vetoes and the objections, which the door
    /// takes, and no re-root, which it does not.
    fn offers_to(&self, peer: PeerId, out: &mut Vec<Effect>) {
        let Some(machine) = &self.machine else {
            return;
        };
        let door = self.door_with(&peer);
        if door == Some(DoorEnd::Hub) {
            return;
        }
        for veto in machine.vetoes() {
            out.push(Effect::Send {
                peer,
                ctype: OBJECTION,
                body: veto.encode(),
            });
        }
        for objection in machine.objections() {
            out.push(Effect::Send {
                peer,
                ctype: OBJECTION,
                body: objection.encode(),
            });
        }
        if door.is_some() {
            return;
        }
        for id in machine.held() {
            if let Some(bytes) = machine.held_bytes(&id) {
                let (ctype, body) = Self::frame_of(id, bytes);
                out.push(Effect::Send { peer, ctype, body });
            }
        }
    }

    /// What a new session is given of notices (control §7): "It saves the notice to disk
    /// and gives it to every new session"; and at a hub's door "it sends the notice in
    /// force against that machine". A machine behind the door gives a hub every one it
    /// holds, as any machine does (draft 104).
    fn notices_to(&self, peer: PeerId, out: &mut Vec<Effect>) {
        let Some(machine) = &self.machine else {
            return;
        };
        let door = self.door_with(&peer);
        // "On a new session the notice against itself goes last, after every other
        // notice it gives" (control §7, draft 105): a hub that lacked that one erases its
        // end of the session it came on, and a notice sent after it would reach no one.
        let mut notices: Vec<&Notice> = machine.notices().iter().collect();
        notices.sort_by_key(|notice| notice.peer_id == self.me);
        for notice in notices {
            if door == Some(DoorEnd::Hub) && notice.peer_id != peer {
                continue;
            }
            out.push(Effect::Send {
                peer,
                ctype: SUSPENSION,
                body: notice.encode(),
            });
        }
    }

    /// The frame an entry of this id goes out in: `ENTRY`, or `ENTRY_BIG` in its place.
    fn frame_of(id: [u8; 32], bytes: Vec<u8>) -> (u8, Vec<u8>) {
        if bytes.len() > MAX_ENTRY {
            Frame::EntryBig {
                entry_id: id,
                length: bytes.len() as u32,
            }
            .encode()
        } else {
            (ENTRY, bytes)
        }
    }

    /// A peer showed its whole head, in a `HEAD` or in a heartbeat (control §4.1 steps 2
    /// and 4, §4.2). A higher epoch makes a machine that is not frozen Behind. A head it
    /// does not hold at an epoch not above its own starts the walk back: it asks for
    /// that entry by name. A FROZEN machine applies nothing, so it is never Behind; it
    /// walks for a head it lacks at any epoch and keeps what it fetches. (A handshake
    /// payload holds 8 bytes of the head, too few to ask by name: no walk starts on a
    /// payload alone. The `reroot` field of a `HEAD` is slice 2d's.)
    fn head_shown(&mut self, epoch: u64, head: [u8; 32], peer: PeerId, out: &mut Vec<Effect>) {
        // Zeros are no `entry_id` (in a `GET_ENTRIES` they mean "no name"): such a head
        // names nothing to walk for.
        if head == [0; 32] {
            self.counts.malformed += 1;
            return;
        }
        let Some(machine) = &self.machine else {
            return;
        };
        let log = machine.log();
        if epoch > log.head_epoch() && log.frozen().is_none() {
            self.behind(epoch, peer, out);
        } else if !log.holds(&head) {
            self.ask_by_name(peer, head, out);
        }
    }

    /// The proof this frozen machine holds, to one peer. Not across the door: a
    /// `FORK_PROOF` is no frame of it (control §7).
    fn proof_to(&self, peer: PeerId, out: &mut Vec<Effect>) {
        let Some((first, second)) = self.machine.as_ref().and_then(|m| m.log().proof_halves())
        else {
            return;
        };
        if self.door_with(&peer).is_some() {
            return;
        }
        let (ctype, body) = Frame::ForkProof(first, second).encode();
        out.push(Effect::Send { peer, ctype, body });
    }

    /// `FORK_PROOF` (control §4.1, §8.1): two signed entries in ascending order of
    /// `entry_id`; the other order is malformed. Two halves it holds already are dropped
    /// before any signature is verified. Otherwise the roster machine takes them
    /// together.
    fn fork_proof_in<P: Provider>(
        &mut self,
        p: &P,
        peer: PeerId,
        session: u32,
        body: &[u8],
        out: &mut Vec<Effect>,
    ) {
        let Some(machine) = &self.machine else {
            return;
        };
        let halves = match Frame::decode(FORK_PROOF, body) {
            Ok(Frame::ForkProof(first, second)) => {
                let id = |bytes: &[u8]| SignedEntry::decode(bytes).ok().map(|e| e.body.entry_id(p));
                match (id(&first), id(&second)) {
                    (Some(a), Some(b)) if a < b => Some((first, second, a, b)),
                    _ => None,
                }
            }
            _ => None,
        };
        let Some((first, second, a, b)) = halves else {
            self.counts.malformed += 1;
            return;
        };
        if machine.log().holds(&a) && machine.log().holds(&b) {
            self.counts.entries_held += 2;
            return;
        }
        if !self.verification(peer, session) {
            return;
        }
        if self.state_waits.is_some() {
            if self.queue.len() < MAX_WAITING {
                self.queue.push_back((first, Some(second), peer));
            } else {
                self.counts.queue_full += 1;
            }
            return;
        }
        self.entry_now(p, peer, &first, Some(&second), out);
        self.caught_up(out);
    }

    /// A peer showed a higher epoch: ask for what is above the head, of that sender and
    /// of every hub there is a session with (control §8.2).
    fn behind(&mut self, epoch: u64, from: PeerId, out: &mut Vec<Effect>) {
        // A frozen machine accepts no ordinary entry (§4.2): it is never Behind.
        if self
            .machine
            .as_ref()
            .is_none_or(|m| m.log().frozen().is_some())
        {
            return;
        }
        let now = self.secs.unwrap_or(0);
        let may = self.may_ask(&from);
        if let Some(catch_up) = &mut self.catch_up {
            catch_up.target = catch_up.target.max(epoch);
            if may && catch_up.peers.insert(from) {
                self.ask(from, out);
            }
            return;
        }
        // The sender first, then every hub there is a session with, in the order their
        // sessions came up.
        let mut asked: Vec<PeerId> = Vec::new();
        if self.order.contains(&from) {
            asked.push(from);
        }
        // Behind the door the sender alone: each hub is asked on its own sessions, when
        // its own `HEAD` says (control §7, rule 2).
        if !self.suspended {
            asked.extend(
                self.order
                    .iter()
                    .filter(|peer| **peer != from && self.is_hub(peer)),
            );
        }
        asked.retain(|peer| self.may_ask(peer));
        if asked.is_empty() {
            return;
        }
        for peer in &asked {
            self.ask(*peer, out);
        }
        self.catch_up = Some(CatchUp {
            target: epoch,
            peers: asked.into_iter().collect(),
            sent: now,
            tries: 0,
            answered: false,
        });
    }

    /// `GET_ENTRIES` from the head's epoch + 1.
    fn ask(&mut self, peer: PeerId, out: &mut Vec<Effect>) {
        let Some(mine) = self.head_epoch() else {
            return;
        };
        let (ctype, body) = Frame::GetEntries {
            from_epoch: mine + 1,
            count: ASK_COUNT,
            want: [0; 32],
        }
        .encode();
        self.counts.asks_sent += 1;
        out.push(Effect::Send { peer, ctype, body });
    }

    /// The catch-up is over when the head is at the highest epoch that was shown and is
    /// saved: Synced again, and one `HEAD` to every session, so that a peer that is
    /// behind asks (control §8.2, draft 58).
    fn caught_up(&mut self, out: &mut Vec<Effect>) {
        if let (Some(mine), Some(catch_up)) = (self.head_epoch(), &self.catch_up)
            && mine >= catch_up.target
            && self.state_waits.is_none()
        {
            self.catch_up = None;
            let peers = self.order.clone();
            for peer in peers {
                self.head_to(peer, out);
            }
        }
    }

    /// A re-root was applied (control §8.2, draft 122): where it brings the head to the
    /// highest epoch this machine was shown, the machine is Synced by the re-root's own
    /// row and **no `HEAD` goes out for it.** The re-root is itself passed on to every
    /// session, which tells a peer all that a `HEAD` would; the `HEAD` of
    /// [`caught_up`](Self::caught_up) is for ordinary entries that bring the head there.
    /// (A machine whose head is still below what it was shown is Behind as before, and
    /// goes on asking.)
    fn synced_by_reroot(&mut self) {
        if let (Some(mine), Some(catch_up)) = (self.head_epoch(), &self.catch_up)
            && mine >= catch_up.target
        {
            self.catch_up = None;
        }
    }

    /// One step of a walk back: `GET_ENTRIES` by name (`from_epoch` 0 and `count` 1,
    /// which the responder ignores).
    fn ask_by_name(&mut self, peer: PeerId, want: [u8; 32], out: &mut Vec<Effect>) {
        if !self.may_ask(&peer) {
            return;
        }
        let (ctype, body) = Frame::GetEntries {
            from_epoch: 0,
            count: 1,
            want,
        }
        .encode();
        self.counts.walk_asks += 1;
        out.push(Effect::Send { peer, ctype, body });
    }

    /// When the catch-up next wants the clock, in `secs`: a second after an answer
    /// ("ask again while more are owed"), or when the next repeat is due.
    fn catch_up_due(&self) -> Option<u64> {
        let catch_up = self.catch_up.as_ref()?;
        if catch_up.answered {
            return Some(catch_up.sent + 1);
        }
        let wait = RETRY_AFTER[catch_up.tries.min(RETRY_AFTER.len() - 1)];
        Some(catch_up.sent + wait)
    }

    fn catch_up_tick(&mut self, out: &mut Vec<Effect>) {
        let (Some(now), Some(due)) = (self.secs, self.catch_up_due()) else {
            return;
        };
        // Nothing is asked while entries wait for the disk: what is owed is not known
        // until they are applied.
        if now < due || self.state_waits.is_some() || !self.queue.is_empty() {
            return;
        }
        self.caught_up(out);
        let Some(catch_up) = &mut self.catch_up else {
            return;
        };
        if catch_up.answered {
            // More is owed: a new ask, with its own retries.
            catch_up.answered = false;
            catch_up.tries = 0;
        } else if catch_up.tries == RETRY_AFTER.len() {
            // "No valid answer after the retries: stay on the current head; try again at
            // the next trigger" (control §8.2).
            self.catch_up = None;
            self.counts.asks_abandoned += 1;
            return;
        } else {
            catch_up.tries += 1;
        }
        catch_up.sent = now;
        let peers: Vec<PeerId> = catch_up.peers.iter().copied().collect();
        for peer in peers {
            self.ask(peer, out);
        }
    }

    /// `GET_ENTRIES` (control §8.1): by name; with no name and a count of 0, this
    /// machine's last re-root; otherwise the next entries on its chain by position. At
    /// most 64 entries a second per session. Nothing while a state write is out: what
    /// is not saved is not given.
    fn get_entries_in(&mut self, peer: PeerId, session: u32, body: &[u8], out: &mut Vec<Effect>) {
        let Ok(Frame::GetEntries {
            from_epoch,
            count,
            want,
        }) = Frame::decode(GET_ENTRIES, body)
        else {
            self.counts.malformed += 1;
            return;
        };
        let Some(machine) = &self.machine else {
            return;
        };
        if self.state_waits.is_some() {
            self.counts.answers_held_back += 1;
            return;
        }
        let log = machine.log();
        // By name, a held re-root too (§4.3 "Passed on").
        let named = |id: [u8; 32]| {
            log.entry_bytes(&id)
                .or_else(|| machine.held_bytes(&id))
                .map(|bytes| (id, bytes))
        };
        // With no name: the next `count` entries by position. (A count of 0 asks for
        // none; the spec gives it no other meaning.)
        let entries: Vec<([u8; 32], Vec<u8>)> = if want != [0; 32] {
            named(want).into_iter().collect()
        } else {
            log.chain_from(from_epoch, usize::from(count.min(ASK_COUNT)))
        };
        // A new ask takes the place of one that was kept for this session (§8.2: "It
        // keeps one such ask for a session and kind, the newest").
        self.kept_entries.remove(&(peer, session));
        let ids: Vec<[u8; 32]> = entries.into_iter().map(|(id, _)| id).collect();
        self.give_entries(peer, session, ids, out);
    }

    /// Sends these entries on the session, as many as its 64 of this second allow. "An
    /// ask the second's allowance does not cover is not dropped: the machine sends what
    /// the second allows and the rest when the next second begins" (control §8.2).
    fn give_entries(
        &mut self,
        peer: PeerId,
        session: u32,
        ids: Vec<[u8; 32]>,
        out: &mut Vec<Effect>,
    ) {
        let now = self.secs.unwrap_or(0);
        for (at, id) in ids.iter().enumerate() {
            // One it no longer holds (kept over a second in which the log moved): not sent.
            let Some(bytes) = self
                .machine
                .as_ref()
                .and_then(|m| m.log().entry_bytes(id).or_else(|| m.held_bytes(id)))
            else {
                continue;
            };
            let (second, given) = self.answered.entry((peer, session)).or_insert((now, 0));
            if *second != now {
                (*second, *given) = (now, 0);
            }
            if *given >= ANSWERS_A_SECOND {
                self.counts.answers_held_back += 1;
                self.kept_entries
                    .insert((peer, session), ids[at..].to_vec());
                return;
            }
            *given += 1;
            self.counts.entries_given += 1;
            // One too large for an `ENTRY` goes as `ENTRY_BIG` in its place (§8.1).
            let (ctype, body) = Self::frame_of(*id, bytes);
            out.push(Effect::Send { peer, ctype, body });
        }
    }

    /// The next second has begun: what was kept is sent (control §8.2).
    fn kept_asks(&mut self, out: &mut Vec<Effect>) {
        for ((peer, session), ids) in std::mem::take(&mut self.kept_entries) {
            self.give_entries(peer, session, ids, out);
        }
        for ((peer, session), (entry_id, offset)) in std::mem::take(&mut self.kept_parts) {
            self.get_part_in(peer, session, entry_id, offset, out);
        }
    }

    // ----------------------------------------------------------------------------
    // Large entries (control §8.1)
    // ----------------------------------------------------------------------------

    /// The frame an entry goes out in: `ENTRY`, or `ENTRY_BIG` in its place for one of
    /// more than 196,608 bytes.
    fn entry_frame<P: Provider>(p: &P, bytes: &[u8]) -> (u8, Vec<u8>) {
        if bytes.len() > MAX_ENTRY
            && let Ok(entry) = SignedEntry::decode(bytes)
        {
            return Frame::EntryBig {
                entry_id: entry.body.entry_id(p),
                length: bytes.len() as u32,
            }
            .encode();
        }
        (ENTRY, bytes.to_vec())
    }

    /// `ENTRY_BIG`: a peer announces a large entry. One this machine does not hold is
    /// fetched in parts, one ask outstanding at a time.
    fn entry_big_in(&mut self, peer: PeerId, body: &[u8], out: &mut Vec<Effect>) {
        let Ok(Frame::EntryBig { entry_id, length }) = Frame::decode(ENTRY_BIG, body) else {
            // Among them: a length of 196,608 or less, or above 16,777,216.
            self.counts.malformed += 1;
            return;
        };
        let Some(machine) = &self.machine else {
            return;
        };
        // (A large entry answers a catch-up when it is whole and extends the head, as
        // any entry does: `entry_now`. Its announcement answers nothing.)
        if machine.log().holds(&entry_id) || machine.held().contains(&entry_id) {
            self.counts.entries_held += 1;
            return;
        }
        self.counts.big_announced += 1;
        // "A re-root with an epoch above the machine's head is fetched before anything
        // else" (§8.1): the announcement holds an id and a length, so the node knows one
        // only as a re-root a `HEAD` named that it asked for.
        let first = self.reroot_asked.contains_key(&entry_id);
        let dos = self.fetches.announced(peer, entry_id, length, false, first);
        self.fetch_do(dos, None, out);
    }

    /// `0x27`: a `GET_PART` to answer, or an `ENTRY_PART` that may be one asked for.
    fn part_frame_in(&mut self, peer: PeerId, session: u32, body: &[u8], out: &mut Vec<Effect>) {
        match Frame::decode(ENTRY_PART, body) {
            Ok(Frame::GetPart { entry_id, offset }) => {
                self.get_part_in(peer, session, entry_id, offset, out);
            }
            Ok(Frame::EntryPart {
                entry_id,
                offset,
                data,
            }) => {
                let dos = self.fetches.part(peer, entry_id, offset, data.len() as u32);
                if dos.contains(&Do::Write(entry_id, offset)) {
                    self.part_from.insert(entry_id, peer);
                }
                self.fetch_do(dos, Some(&data), out);
            }
            _ => self.counts.malformed += 1,
        }
    }

    /// `GET_PART`: one part of a large entry this machine holds, at most 32 a second
    /// per session. Nothing while a state write is out: what is not saved is not given.
    fn get_part_in(
        &mut self,
        peer: PeerId,
        session: u32,
        entry_id: [u8; 32],
        offset: u32,
        out: &mut Vec<Effect>,
    ) {
        if self.state_waits.is_some() {
            self.counts.answers_held_back += 1;
            return;
        }
        let bytes = self
            .machine
            .as_ref()
            .and_then(|m| {
                m.log()
                    .entry_bytes(&entry_id)
                    .or_else(|| m.held_bytes(&entry_id))
            })
            .filter(|bytes| bytes.len() > MAX_ENTRY && (offset as usize) < bytes.len());
        let Some(bytes) = bytes else {
            self.counts.parts_refused += 1;
            return;
        };
        let now = self.secs.unwrap_or(0);
        let (second, given) = self.parts_out.entry((peer, session)).or_insert((now, 0));
        if *second != now {
            (*second, *given) = (now, 0);
        }
        if *given >= PARTS_A_SECOND {
            // Held for the next second (control §8.2): one a session, the newest. The
            // one it takes the place of is dropped, and counted.
            if self
                .kept_parts
                .insert((peer, session), (entry_id, offset))
                .is_some()
            {
                self.counts.parts_refused += 1;
            }
            return;
        }
        *given += 1;
        self.counts.parts_given += 1;
        let from = offset as usize;
        let to = (from + PART as usize).min(bytes.len());
        let (ctype, body) = Frame::EntryPart {
            entry_id,
            offset,
            data: bytes[from..to].to_vec(),
        }
        .encode();
        out.push(Effect::Send { peer, ctype, body });
    }

    /// Carries out what the fetch bookkeeping says. `part`: the data of the part in
    /// hand, for a `Write`.
    fn fetch_do(&mut self, dos: Vec<Do>, part: Option<&[u8]>, out: &mut Vec<Effect>) {
        // A later ask for an entry replaces an earlier one in the same answer.
        let mut asks: Vec<(PeerId, [u8; 32], u32)> = Vec::new();
        for d in dos {
            match d {
                Do::Ask(peer, id, offset) => {
                    asks.retain(|ask| ask.1 != id);
                    asks.push((peer, id, offset));
                }
                Do::Write(id, offset) => {
                    let Some(data) = part else {
                        continue;
                    };
                    self.counts.parts_taken += 1;
                    let file = FileId::Fetch(id);
                    let what = self.next_write_of(file);
                    out.push(Effect::Append {
                        what,
                        file,
                        offset: u64::from(offset),
                        bytes: data.to_vec(),
                    });
                }
                Do::Check(id) => {
                    // The parts were appended before this: the read sees them all.
                    self.next_read += 1;
                    let what = ReadId(self.next_read);
                    let file = FileId::Fetch(id);
                    self.reads.insert(what, file);
                    out.push(Effect::ReadBack { what, file });
                }
                // Given to the machine by `joined`, which holds the bytes.
                Do::Entry(_) => self.counts.fetches_done += 1,
                Do::Delete(id) => {
                    self.counts.fetches_deleted += 1;
                    self.delete_fetch(id, out);
                }
                Do::Dropped => self.counts.parts_dropped += 1,
                Do::Miss(_) => self.counts.part_misses += 1,
                Do::Barred(peer) => {
                    self.counts.fetch_bars += 1;
                    let mut name = String::new();
                    for byte in peer {
                        name.push_str(&format!("{byte:02x}"));
                    }
                    out.push(Effect::Alarm(Alarm::Other(format!(
                        "peer {name} is asked for no large entry for 600 seconds: parts missed, or bytes that did not hash to their id"
                    ))));
                }
            }
        }
        for (peer, entry_id, offset) in asks {
            let (ctype, body) = Frame::GetPart { entry_id, offset }.encode();
            self.counts.parts_asked += 1;
            out.push(Effect::Send { peer, ctype, body });
        }
    }

    fn next_write_of(&mut self, file: FileId) -> WriteId {
        let n = self.next_write.entry(file).or_insert(0);
        *n += 1;
        WriteId(*n)
    }

    /// A fetch's file is deleted: the fetch is over, one way or another.
    fn delete_fetch(&mut self, id: [u8; 32], out: &mut Vec<Effect>) {
        let file = FileId::Fetch(id);
        let what = self.next_write_of(file);
        out.push(Effect::Delete { what, file });
        if self.fetches.wants(&id).is_none() {
            // Not begun again from another peer: nothing of it is left.
            self.next_write.remove(&file);
            self.part_from.remove(&id);
        }
    }

    /// The joined bytes of a fetch came back from the disk (control §8.1): "the machine
    /// checks that the body hashes to `entry_id`, and only then treats the whole as an
    /// `ENTRY`. A mismatch deletes it."
    fn joined<P: Provider>(
        &mut self,
        p: &P,
        id: [u8; 32],
        result: Result<&[u8], Missing>,
        out: &mut Vec<Effect>,
    ) {
        let Ok(bytes) = result else {
            // The file is not there to be read: nobody's parts are blamed.
            let dos = self.fetches.give_up(&id);
            self.fetch_do(dos, None, out);
            return;
        };
        let hashes = SignedEntry::hashes_to(p, bytes, &id);
        let from = self.part_from.get(&id).copied();
        let dos = self.fetches.joined(id, hashes);
        let entry = dos.contains(&Do::Entry(id));
        self.fetch_do(dos, None, out);
        if !entry {
            return;
        }
        // Deleted either way: the machine holds the entry from here.
        self.delete_fetch(id, out);
        if self.stage == Stage::NotJoined {
            // A joiner's log (control §9.2 step 7): the next entry of it.
            self.join_big_joined(p, id, bytes, out);
            return;
        }
        let Some(from) = from else {
            return;
        };
        // What it asked for is verified outside the session's bucket (control §8.2).
        if self.machine.as_ref().is_some_and(|m| m.log().holds(&id)) {
            self.counts.entries_held += 1;
            return;
        }
        self.entry_given(p, from, bytes, out);
    }

    // ----------------------------------------------------------------------------
    // The operator
    // ----------------------------------------------------------------------------

    fn status(&self) -> String {
        let (top, est) = self.time();
        let fresh = match &self.machine {
            Some(m) if self.rearm_waits.is_some() => "a re-arm is waiting for the disk".to_string(),
            Some(m) if m.rearmed() => "Fresh by a re-arm".to_string(),
            Some(m) if m.lease_holds(u64::MAX) => "Fresh by a heartbeat".to_string(),
            Some(_) => "no heartbeat since the start".to_string(),
            None => String::new(),
        };
        // On the signer's machine: its time, and whether it has caught up (it signs
        // nothing before that, control §5.1).
        let signer = self
            .machine
            .as_ref()
            .and_then(Held::signer)
            .map_or_else(String::new, |s| {
                format!("; signer time {}, caught up: {}", s.time(), s.caught_up())
            });
        format!(
            "{:?}: {:?}; top {top:?}, est {est:?}; {fresh}; suspended: {}; results of its own requests: {:?}; {:?}{signer}{}{}",
            self.role,
            self.stage,
            self.suspended,
            self.results,
            self.counts,
            [self.join_status(), self.issuer_status()].concat(),
            [self.reroot_status(), self.binding_status()].concat()
        )
    }

    /// The status's last lines, for the operator and the re-root tool: each held
    /// re-root with the seconds left of its hold, and each hub's last `HEAD` (control
    /// §4.3, §6.5). One item a line, each line beginning with its kind, every id in full.
    fn reroot_status(&self) -> String {
        let mut t = String::new();
        if let Some(m) = &self.machine {
            for (id, left) in m.held_left() {
                t.push_str(&format!("\nheld re-root {} left {left}", hex_of(&id)));
            }
        }
        for (peer, (epoch, head, reroot, est, frozen)) in &self.hub_heads {
            t.push_str(&format!(
                "\nhub head {} epoch {epoch} head {} reroot {} est {est} frozen {frozen}",
                hex_of(peer),
                hex_of(head),
                hex_of(reroot)
            ));
        }
        t
    }

    fn command<P: Provider>(&mut self, p: &P, id: u64, cmd: &Command<'_>, out: &mut Vec<Effect>) {
        // The console's invite: answered now if it is refused, and otherwise when the
        // key has signed it (interface v2.10), with this command's number.
        if let (None, Command::CosignInvite { approved }, Role::Signer) =
            (&self.stopped_why, cmd, self.role)
        {
            self.cosign_in(p, approved.to_vec(), None, Some(id), out);
            return;
        }
        let answer = match (&self.stopped_why, cmd) {
            (Some(alarm), _) => Answer::Refused(format!("stopped: {alarm}")),
            (None, Command::Status) => Answer::Done(self.status()),
            (None, Command::TimeSettle { confirm }) => self.settle(p, *confirm, out),
            (None, Command::Export { kind, id }) => self.export(p, *kind, id),
            (None, Command::Publish { ctype, body }) => self.publish(p, *ctype, body, out),
            (
                None,
                Command::Submit {
                    body,
                    confirm: Some(shown),
                    hub_guard,
                },
            ) if self.role == Role::Signer => self.console_submit(p, body, *shown, *hub_guard, out),
            (
                None,
                Command::Submit {
                    body,
                    confirm: None,
                    ..
                },
            ) if self.role == Role::Signer => self.console_show(p, body),
            (None, Command::Join { line }) => self.join_command(p, line, out),
            (None, Command::IssueInvite { invite, join_psk }) if self.stage == Stage::Running => {
                self.issue_command(invite, join_psk, out)
            }
            (None, Command::JoinDecision { invite_id, yes }) if self.stage == Stage::Running => {
                self.join_decision_command(p, *invite_id, *yes, out)
            }
            (None, Command::Rotate { s, ek_s }) => self.rotate_command(p, s, ek_s, out),
            (None, Command::RotateCancel) => match self.rotate_cancel(p, id, out) {
                Some(answer) => answer,
                // Answered when the withdrawn mark's write lands (draft 134).
                None => return,
            },
            (None, _) => Answer::Refused("this command is not built yet".into()),
        };
        out.push(Effect::Answer { id, answer });
    }

    /// The operator's `import` (control §5.1): each message of the file is given to the
    /// machine as a frame would be, with no peer, in the file's order, and the answer
    /// says what became of each. A large entry's `ENTRY_BIG` and parts are joined and
    /// must hash to the id (`k5control::file::import`). The state is saved once, and
    /// what was applied is passed on when it is on disk.
    fn imported<P: Provider>(
        &mut self,
        p: &P,
        messages: &[Message],
        out: &mut Vec<Effect>,
    ) -> Answer {
        if let Some(alarm) = &self.stopped_why {
            return Answer::Refused(format!("stopped: {alarm}"));
        }
        if self.stage != Stage::Running || self.machine.is_none() {
            return Answer::Refused("this machine has not joined a network".into());
        }
        let joined = match file::import(p, messages.to_vec()) {
            Ok(joined) => joined,
            Err(why) => {
                return Answer::Refused(format!(
                    "the file is not taken, and nothing of it was: {why:?}"
                ));
            }
        };
        let me = self.me;
        self.importing = true;
        let mut lines = Vec::new();
        for (n, message) in joined.iter().enumerate() {
            let said = match (message.ctype, Frame::decode(message.ctype, &message.body)) {
                (ENTRY, _) => self.entry_now(p, me, &message.body, None, out).words(),
                (FORK_PROOF, Ok(Frame::ForkProof(first, second))) => {
                    self.entry_now(p, me, &first, Some(&second), out).words()
                }
                (OBJECTION, Ok(frame)) => self.objection_given(p, frame, &message.body, None, out),
                (FORK_PROOF | OBJECTION, Err(_)) => "malformed",
                // A notice, with no session: one of an unknown epoch counts against the
                // 16 kept only (control §7).
                (SUSPENSION, _) => self.notice_given(p, &message.body, None, out),
                // Control §10: a pass is "presented in a `PASS` frame" on a session with
                // its holder; §5.1 does not list it among what travels as a file.
                (PASS, _) => self.own_pass_file(p, &message.body, out),
                _ => "not taken from a file by this build",
            };
            lines.push(format!("{}: {said}", n + 1));
        }
        self.importing = false;
        self.caught_up(out);
        self.held_recheck(p, out);
        Answer::Done(lines.join("\n"))
    }

    /// The operator's `export` (control §5.1): the file that holds one signed entry (a
    /// held re-root too) or one veto, in the container of K5P §8.1.
    fn export<P: Provider>(&self, p: &P, kind: ExportKind, id: &[u8]) -> Answer {
        let Some(machine) = &self.machine else {
            return Answer::Refused("this machine has not joined a network".into());
        };
        let entry = |bytes: Option<Vec<u8>>, what: &str| match bytes {
            Some(bytes) => match file::export_entry(p, &bytes).map(|m| file::write(&m)) {
                Ok(Ok(file)) => Answer::File {
                    text: format!("{what}: {} bytes in the file", file.len()),
                    bytes: file,
                },
                _ => Answer::Refused(format!("{what}: it does not fit a file")),
            },
            None => Answer::Refused(format!("{what}: this machine holds none with that id")),
        };
        match (kind, <[u8; 32]>::try_from(id)) {
            (ExportKind::Entry, Ok(id)) => entry(machine.log().entry_bytes(&id), "the entry"),
            (ExportKind::Held, Ok(id)) => entry(machine.held_bytes(&id), "the held re-root"),
            (ExportKind::Entry | ExportKind::Held, Err(_)) => {
                Answer::Refused("an entry_id is 32 bytes".into())
            }
            (ExportKind::Veto, _) => {
                let veto = machine.vetoes().iter().find(|v| v.vetoed[..] == *id);
                let message = veto.map(|v| Message {
                    ctype: OBJECTION,
                    body: v.encode(),
                });
                match message.map(|m| file::write(&[m])) {
                    Some(Ok(file)) => Answer::File {
                        text: format!("the veto: {} bytes in the file", file.len()),
                        bytes: file,
                    },
                    Some(Err(_)) => Answer::Refused("the veto does not fit a file".into()),
                    None => Answer::Refused(
                        "this machine holds no veto object of that key (34 bytes: the key record that is vetoed)"
                            .into(),
                    ),
                }
            }
            (ExportKind::Notice, _) => {
                let notice = machine.notices().iter().find(|n| n.notice_id[..] == *id);
                let message = notice.map(|n| Message {
                    ctype: SUSPENSION,
                    body: n.encode(),
                });
                match message.map(|m| file::write(&[m])) {
                    Some(Ok(file)) => Answer::File {
                        text: format!("the notice: {} bytes in the file", file.len()),
                        bytes: file,
                    },
                    Some(Err(_)) => Answer::Refused("the notice does not fit a file".into()),
                    None => Answer::Refused(
                        "this machine holds no notice in force with that notice_id (8 bytes)"
                            .into(),
                    ),
                }
            }
        }
    }

    /// `k5net time settle` (control §6.3; ruling A12): first what it would do, then,
    /// with the `issued` that answer showed, done only if that is still the heartbeat.
    fn settle<P: Provider>(
        &mut self,
        p: &P,
        confirm: Option<u64>,
        out: &mut Vec<Effect>,
    ) -> Answer {
        let (Some(top), Some(est)) = self.time() else {
            return Answer::Refused("this machine has no time yet".into());
        };
        match confirm {
            None => Answer::Done(format!(
                "the newest heartbeat was issued at {top}; est is {est} and would come down by {}; confirm with that issued",
                est.saturating_sub(top)
            )),
            Some(issued) if issued != top => Answer::Refused(format!(
                "the newest heartbeat is now the one issued at {top}, not {issued}: nothing was changed"
            )),
            Some(_) => {
                let settled = self
                    .machine
                    .as_mut()
                    .and_then(Held::own)
                    .is_some_and(|m| matches!(m.settle()[..], [Did::Timed(Timed::Settled)]));
                if settled {
                    self.write_est(p, out);
                    self.refresh(out);
                    Answer::Done(format!("est is {top}"))
                } else {
                    Answer::Refused(
                        "no heartbeat was accepted in the last 60 seconds since the start and the last re-root: nothing was changed".into(),
                    )
                }
            }
        }
    }
}

/// Which end of the door this machine is at (control §7; interface v2.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DoorEnd {
    /// A hub, and the frame is from a suspended member.
    Hub,
    /// A suspended member, and the frame is from a hub.
    Member,
}

impl DoorEnd {
    /// Whether this end takes a frame of that type at the door. `0x27` is `GET_PART` or
    /// `ENTRY_PART` by its first byte, its kind (control §8.1): 0 or 1.
    fn takes(self, ctype: u8, body: &[u8]) -> bool {
        match (self, ctype) {
            (DoorEnd::Hub, 0x1A | 0x15 | 0x25) => true,
            (DoorEnd::Hub, 0x27) => body.first() == Some(&0),
            (DoorEnd::Member, 0x15 | 0x10 | 0x1A | 0x12 | 0x26 | 0x2B) => true,
            (DoorEnd::Member, 0x27) => body.first() == Some(&1),
            _ => false,
        }
    }
}
