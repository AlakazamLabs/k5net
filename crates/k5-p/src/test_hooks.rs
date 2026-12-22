//! Test hooks: ways to build handshake messages that no correct implementation sends.
//!
//! **This module exists only under the `test-hooks` cargo feature, which is off by
//! default and must never be enabled in a build that ships.** It is here so that the
//! negative vectors about reserved bits inside sealed fields (N6) can be run through
//! the real receiving code: the honest functions cannot be made to seal such bytes.
//! `scripts/check.sh` proves that the default build does not contain it, and the crate
//! refuses to compile with the feature on in a release profile.

use k5p_crypto::{CryptoError, Provider};

use crate::handshake::{
    Dropped, InitRandom, InitiatorHandshake, OpenedInit, RespChoice, RespRandom, Tamper,
    answer_init_with,
};
use crate::keys::Secret;
use crate::wire::{PAYLOAD1_LEN, PAYLOAD2_LEN, Payload1, RESP_LEN, Suite};

/// What identifies the two ends of the INIT a hook builds.
pub struct Ends<'a> {
    /// The suite.
    pub suite: Suite,
    /// The network.
    pub network_id: &'a [u8; 32],
    /// The initiator's static X25519 secret key.
    pub s_i: Secret,
    /// The responder's static X25519 public key.
    pub s_r_pub: &'a [u8; 32],
}

/// An INIT whose sealed payload 1 is `raw` instead of the encoding of `payload1`.
pub fn init_with_payload1<P: Provider>(
    p: &P,
    ends: Ends<'_>,
    payload1: Payload1,
    raw: [u8; PAYLOAD1_LEN],
    random: InitRandom,
) -> Result<InitiatorHandshake, CryptoError> {
    InitiatorHandshake::start_sealing(
        p,
        ends.suite,
        ends.network_id,
        ends.s_i,
        ends.s_r_pub,
        payload1,
        raw,
        random,
    )
}

/// A RESP whose sealed payload 2 is `payload2`, if given, and whose biscuit's first
/// plaintext byte (its kind) is `biscuit_kind`, if given.
pub fn answer_init_tampered<P: Provider>(
    p: &P,
    opened: OpenedInit,
    choice: &RespChoice<'_>,
    random: RespRandom,
    payload2: Option<[u8; PAYLOAD2_LEN]>,
    biscuit_kind: Option<u8>,
) -> Result<[u8; RESP_LEN], Dropped> {
    answer_init_with(
        p,
        opened,
        choice,
        random,
        &Tamper {
            payload2,
            biscuit_kind,
        },
    )
}

// ---------------------------------------------------------------------------
// What a live peer reports (`tools/k5p-ref/INTEROP.md`)
// ---------------------------------------------------------------------------
//
// The interop peer (`examples/interop_peer.rs`) writes, for each datagram, the rule of
// the specification that dropped or refused it, and the events of INTEROP.md §3.7 that
// the endpoint's `Output` does not carry: why a handshake started or ended, its resends,
// and why a session was erased. The protocol code says these at the places they happen,
// each with a one-line `hook!(…)` that a default build does not compile. They are kept
// here, per thread: the endpoint is a state machine driven from one thread.

use std::cell::{Cell, RefCell};

use crate::initiator::{Event as InitiatorEvent, Step};
use crate::lane::RecvDrop;
use crate::session::Dropped as SessionDropped;
use crate::wire::WireError;

/// Something the endpoint reported through a hook, in the order it happened.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Note {
    /// A handshake started, under this index, for this reason (INTEROP.md §3.7
    /// `hs-start`).
    HsStart {
        /// The INIT's `sender_index`.
        index: u32,
        /// `hand`, `send`, `rekey`, `dead`, `commit`, `want` or `phase250`.
        why: &'static str,
    },
    /// A §9.1 resend: `init`, `conf`, `cookie-request` or `fragments`.
    HsResend {
        /// The handshake's index.
        index: u32,
        /// What went again.
        what: &'static str,
    },
    /// A handshake was erased without a session: `giveup`, `abandon`, `overtaken`, `admit`,
    /// `oldkey`.
    HsEnd {
        /// The handshake's index.
        index: u32,
        /// Why.
        why: &'static str,
    },
    /// A session was erased with no [`crate::endpoint::Event::Erased`] for it (all of a
    /// peer's sessions at once, when `admit` says no).
    ErasedSilently {
        /// Its local index.
        index: u32,
        /// Why.
        why: &'static str,
    },
}

thread_local! {
    static LISTENING: Cell<bool> = const { Cell::new(false) };
    static STEP: Cell<&'static str> = const { Cell::new("") };
    static WHY: Cell<&'static str> = const { Cell::new("") };
    static DROPPED: Cell<bool> = const { Cell::new(false) };
    static REFUSED: Cell<Option<&'static str>> = const { Cell::new(None) };
    static NOTES: RefCell<Vec<Note>> = const { RefCell::new(Vec::new()) };
    static ERASE_WHY: RefCell<Vec<(u32, &'static str)>> = const { RefCell::new(Vec::new()) };
}

/// Turns the hooks on or off for this thread. Off (the start): every hook returns at
/// once and keeps nothing, so a test that does not listen pays one flag read a hook.
pub fn listen(on: bool) {
    LISTENING.with(|l| l.set(on));
    reset();
    ERASE_WHY.with(|v| v.borrow_mut().clear());
}

fn listening() -> bool {
    LISTENING.with(Cell::get)
}

/// The datagram being handled has passed the checks before this one: if it is dropped
/// from here on, `code` (INTEROP.md §8) names the rule. Each check sets it as it starts.
pub fn step(code: &'static str) {
    if listening() {
        STEP.with(|s| s.set(code));
    }
}

/// The last rule [`step`] named.
pub fn current_step() -> &'static str {
    STEP.with(Cell::get)
}

/// The datagram being handled was dropped: it changed nothing.
pub(crate) fn dropped() {
    if !listening() {
        return;
    }
    DROPPED.with(|d| d.set(true));
}

/// Whether the datagram handled since [`reset`] was dropped.
pub fn was_dropped() -> bool {
    DROPPED.with(Cell::get)
}

/// The datagram authenticated (its replay window moved) and was then refused by `code`.
pub(crate) fn refused(code: &'static str) {
    if !listening() {
        return;
    }
    REFUSED.with(|r| r.set(Some(code)));
}

/// The rule that refused the datagram handled since [`reset`], if one did.
pub fn was_refused() -> Option<&'static str> {
    REFUSED.with(Cell::get)
}

/// A transport packet was not opened: the rule, from the session's reason.
pub(crate) fn transport_dropped(e: Option<&SessionDropped>) {
    if !listening() {
        return;
    }
    let code = match e {
        Some(SessionDropped::Wire(WireError::Reserved)) => "6/reserved",
        Some(SessionDropped::Wire(_)) => "6/len",
        Some(SessionDropped::Index | SessionDropped::Erased) => "no-session",
        Some(SessionDropped::Lane) => "6/lane",
        Some(SessionDropped::Class) => "6/class",
        Some(SessionDropped::InLane(RecvDrop::Phase)) => "7/phase",
        Some(SessionDropped::InLane(RecvDrop::Stale)) => "7/fwd-1",
        Some(SessionDropped::InLane(RecvDrop::Budget)) => "7/fwd-2",
        Some(SessionDropped::InLane(RecvDrop::Auth | RecvDrop::Crypto))
            if current_step() == "7/fwd-4" =>
        {
            "7/fwd-4"
        }
        Some(SessionDropped::InLane(RecvDrop::Auth | RecvDrop::Crypto)) => "6/tag",
        Some(SessionDropped::InLane(RecvDrop::Replay)) => "6/replay",
        Some(SessionDropped::Limited) => "6/limited",
        None => "6/other",
    };
    step(code);
}

/// A packet's one AEAD attempt failed; `ahead` says it was under a look-ahead key
/// (§7: `7/fwd-4`), not the current, next or previous one.
pub(crate) fn ahead_failed(ahead: bool) {
    if ahead {
        step("7/fwd-4");
    }
}

/// The reason for the handshake about to be started.
pub(crate) fn why(why: &'static str) {
    if !listening() {
        return;
    }
    WHY.with(|w| w.set(why));
}

fn note(n: Note) {
    if !listening() {
        return;
    }
    NOTES.with(|v| v.borrow_mut().push(n));
}

/// A handshake started under `index`, for the reason [`why`] last gave.
pub(crate) fn hs_start(index: u32) {
    let why = WHY.with(|w| w.replace(""));
    note(Note::HsStart {
        index,
        why: if why.is_empty() { "other" } else { why },
    });
}

/// What a handshake's timer did: its resends, in order, or its give-up.
pub(crate) fn timer_step(index: Option<u32>, step: &Step) {
    if !listening() {
        return;
    }
    let Some(index) = index else {
        return;
    };
    let mut last = "";
    for d in &step.send {
        let what = match d.first() {
            Some(0x01) => "init",
            Some(0x04) => "conf",
            Some(0x05) => "fragments",
            Some(0x07) => "cookie-request",
            _ => "other",
        };
        if what != last {
            note(Note::HsResend { index, what });
            last = what;
        }
    }
    if matches!(step.event, InitiatorEvent::GaveUp) {
        note(Note::HsEnd {
            index,
            why: "giveup",
        });
    }
}

/// A handshake was erased without a session.
pub(crate) fn hs_end(index: u32, why: &'static str) {
    note(Note::HsEnd { index, why });
}

/// A session is being erased, for this reason; its `Erased` event comes later.
pub(crate) fn erasing(index: u32, why: &'static str) {
    if !listening() {
        return;
    }
    ERASE_WHY.with(|v| v.borrow_mut().push((index, why)));
}

/// `session`, if given, is being erased: for `why`, or else for what
/// [`Session::over_why`](crate::session::Session) says.
pub(crate) fn erasing_session(
    session: Option<&crate::session::Session>,
    why: Option<&'static str>,
    now_ms: u64,
) {
    if !listening() {
        return;
    }
    if let Some(s) = session {
        erasing(s.local_index(), why.unwrap_or_else(|| s.over_why(now_ms)));
    }
}

/// Every session in `indexes` was erased at once, with no `Erased` event.
pub(crate) fn erased_silently<'a>(indexes: impl Iterator<Item = &'a u32>, why: &'static str) {
    for &index in indexes {
        note(Note::ErasedSilently { index, why });
    }
}

/// Why the session with this local index was erased, as the hooks were told; `other`
/// if they were not.
pub fn erase_why(index: u32) -> &'static str {
    ERASE_WHY.with(|v| {
        let mut v = v.borrow_mut();
        match v.iter().position(|(i, _)| *i == index) {
            Some(at) => v.remove(at).1,
            None => "other",
        }
    })
}

/// The notes since the last call, in order.
pub fn take_notes() -> Vec<Note> {
    NOTES.with(|v| std::mem::take(&mut *v.borrow_mut()))
}

/// Starts a new input: the step, the verdict and the notes are cleared.
pub fn reset() {
    STEP.with(|s| s.set(""));
    WHY.with(|w| w.set(""));
    DROPPED.with(|d| d.set(false));
    REFUSED.with(|r| r.set(None));
    NOTES.with(|v| v.borrow_mut().clear());
}

/// Test hook: what the interop peer reads of one peer's state (INTEROP.md §3.7, §3.8).
pub struct PeerView<'a> {
    /// The sessions.
    pub sessions: &'a crate::session::PeerSessions,
    /// The session of this machine's handshake between its CONF and the ACK.
    pub awaiting: Option<&'a crate::session::Session>,
    /// The index of this machine's handshake under way.
    pub attempt: Option<u32>,
    /// That handshake's secrets, in INTEROP.md §3.8's words.
    pub handshake_words: Option<Vec<String>>,
    /// Whether the path to the peer is marked small (§4.8).
    pub small_path: bool,
    /// The pair-key machine's state, in INTEROP.md §3.7's words.
    pub pair_state: Option<&'static str>,
    /// Its secrets, in INTEROP.md §3.8's words.
    pub pair_words: Vec<&'static str>,
}
