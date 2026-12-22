//! The signer's decisions (`spec/k5p-control-v1.md` §5): what it co-signs and when.
//!
//! A [`Signer`] holds a [`Machine`] (its log, kept by the rules every machine keeps)
//! and, beside it, what only the signer needs: the record of positions it has signed,
//! its catch-up from the hubs, its time, and its counts. It has no clock and no I/O,
//! and **no key**: [`Signer::submit`] and the calls that sign a heartbeat are handed
//! the key and a source of fresh bytes each time.
//!
//! > Experimental. K5P is a new protocol that has not had an outside security review.
//! > Don't rely on it to protect anything that matters until it has.

#![forbid(unsafe_code)]

use k5control::entry::{Approval, CHANGE_REROOT, Change, SignedEntry};
use k5control::objects::{Heartbeat, INVITE_LEN, Invite};
use k5control::sig::{FreshBytes, HYBRID_SIG_LEN, HybridSecret, Rnd, hybrid_verify, token_verify};
use k5control::state::{KEY_RECORD_LEN, State};
use k5p_crypto::Provider;
use k5roster::log::{EntryId, Outcome, Why};
use k5roster::reroot::{Did, HeldEnd, Machine, Refusal};

/// A key record of an admin list.
pub type KeyRecord = [u8; KEY_RECORD_LEN];
/// A hub, by its `peer_id`.
pub type Hub = [u8; 16];

/// One-token removals a token key gets co-signed in [`REMOVAL_WINDOW`] (C17).
pub const REMOVALS: usize = 3;
/// Seconds of signer time.
pub const REMOVAL_WINDOW: u64 = 86_400;
/// One binding a machine in this many seconds (§5.1).
pub const BINDING_WINDOW: u64 = 3_600;
/// The default of the signer's setting `longest_absence` (§3.4): one hub's binding is
/// not co-signed while another hub's last binding is younger than this, in signer time.
pub const LONGEST_ABSENCE: u64 = 2_592_000;
/// A head a hub names is given up after this many seconds with no progress on it.
pub const HEAD_SECONDS: u64 = 10;
/// A hub with this many such failures is ignored for [`IGNORE_SECONDS`].
pub const HEAD_FAILURES: u8 = 3;
/// See [`HEAD_FAILURES`].
pub const IGNORE_SECONDS: u64 = 600;
/// A network submission needs a `HEAD` from a hub no older than this (§5.1, draft 72:
/// two of the 60-second periods of `HEAD` and 30 seconds over).
pub const HEAD_FRESH: u64 = 150;
/// A heartbeat every this many seconds once caught up.
pub const HEARTBEAT_EVERY: u64 = 60;
/// The most a hub's `est` adds to the `issued` it reports (§5.2).
pub const REPORT_CAP: u64 = 604_800;

/// `SUBMIT_RESULT`'s code (§8.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Code {
    /// 0: co-signed (or co-signed before: the stored co-signature again).
    Accepted = 0,
    /// 1: not the next entry after the signer's head.
    NotNext = 1,
    /// 2: a signature does not verify.
    BadSignature = 2,
    /// 3: a bad change, or a number of approvals other than the one §2.3 requires.
    BadChange = 3,
    /// 4: the position is already signed.
    PositionSigned = 4,
    /// 7: a limit is reached: this token key's one-token removals (approve with
    /// another token key), or a second binding for one machine within 3,600 seconds.
    Limit = 7,
    /// 8: not caught up.
    NotCaughtUp = 8,
    /// 9: a re-root is on hold.
    OnHold = 9,
    /// 10: the log is forked: the signer holds a proof that counts (§5.1, draft 68).
    Forked = 10,
}

/// Why the signer does not co-sign an invite (§9.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InviteRefusal {
    /// It signs nothing before its catch-up after a start is done.
    NotCaughtUp,
    /// Not the 234 bytes of an invite with its one approval.
    Malformed,
    /// Another network's.
    Network,
    /// The approval is not by a token of the admin list, or does not verify.
    Approval,
    /// The issuer is no member with the admin role.
    Issuer,
    /// The name or an address is a member's already.
    InUse,
    /// Its epoch is above the signer's head.
    Epoch,
    /// This machine is not the signer: its key's signature does not verify under the
    /// active signer key of its state (§5.2, draft 79).
    NotSigner,
}

impl InviteRefusal {
    /// `INVITE_SIGNED`'s code for it (§8.1).
    pub fn code(self) -> u8 {
        match self {
            InviteRefusal::NotCaughtUp | InviteRefusal::NotSigner => 1,
            InviteRefusal::Approval => 2,
            InviteRefusal::Issuer => 3,
            InviteRefusal::InUse => 4,
            InviteRefusal::Network | InviteRefusal::Epoch => 5,
            InviteRefusal::Malformed => 6,
        }
    }
}

/// How a submission came.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Via {
    /// Over its session with a hub.
    Network,
    /// Typed at its console, after the console showed each hub's last head and the
    /// operator confirmed.
    Console,
    /// At its console, with §3.4's explicit confirmation that one hub's binding may
    /// follow another's inside `longest_absence`. Otherwise as [`Via::Console`].
    Confirmed,
}

/// The signer's answer to a submission.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    /// The code.
    pub code: Code,
    /// The submitted body's `entry_id`, if the bytes gave one.
    pub entry_id: Option<EntryId>,
    /// For code 0: the co-signed entry, to publish to every hub.
    pub entry: Option<Vec<u8>>,
    /// It was co-signed before: this is the SAME stored co-signature, byte for byte.
    pub again: bool,
    /// A heartbeat signed at once, to pass on with the entry: after a two-token
    /// re-root that names the signer's key as active (§6.5).
    pub heartbeat: Option<Vec<u8>>,
    /// A second binding for one machine within 3,600 seconds was refused: an alarm.
    pub binding_alarm: bool,
    /// A hub's binding was co-signed only because the console's explicit confirmation
    /// overrode §3.4's guard: to be logged.
    pub overrode_hub_guard: bool,
}

/// One thing the signer did by itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Event {
    /// What its machine did with something a hub gave it.
    Machine(Did),
    /// Its catch-up after a start is done: from here it signs.
    CaughtUp,
    /// A hub's third head that came to nothing: ignored for 600 seconds.
    Ignore(Hub),
    /// A heartbeat it signed, to send to every hub.
    Heartbeat(Vec<u8>),
    /// Its time moved forward to this, by the hubs' reports (§5.2).
    TimeSet(u64),
}

/// A position it has saved a body for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Position {
    /// The parent.
    pub prev: EntryId,
    /// The one body it signs for that parent.
    pub entry_id: EntryId,
    /// The co-signed entry, once signed; `None` while only saved (it stopped between
    /// saving and signing).
    pub signed: Option<Vec<u8>>,
    /// A re-root: its approving keys, if it is a held form (it stops counting for its
    /// `prev` once a veto the signer holds names one of them).
    pub held_by: Option<Vec<KeyRecord>>,
    /// Whether it is a re-root. A re-root and an ordinary entry may share a `prev`.
    pub reroot: bool,
}

/// What the signer writes to disk beside its machine's own: BEFORE it signs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Records {
    /// The positions it has saved a body for.
    pub positions: Vec<Position>,
    /// Each one-token removal it co-signed: the token key and the signer time.
    pub removals: Vec<(KeyRecord, u64)>,
    /// Each binding it co-signed: the machine and the signer time.
    pub bindings: Vec<([u8; 16], u64)>,
    /// Each hub's last binding it co-signed, with the signer time: kept for
    /// `longest_absence` (§3.4).
    pub hub_bindings: Vec<(Hub, u64)>,
}

struct HubState {
    hub: Hub,
    /// Heads it named that are not held yet, each with the seconds since progress.
    pending: Vec<(EntryId, u64)>,
    failures: u8,
    ignored: u64,
    /// It has answered `HEAD` and `GET_HELD`, and everything it named is held.
    answered: bool,
    /// The head its last `HEAD` named, and the seconds since that `HEAD` came (§5.1,
    /// draft 130: a network submission's 150 seconds run from a `HEAD`'s arrival).
    named: Option<(EntryId, u64)>,
}

/// The signer.
pub struct Signer {
    machine: Machine,
    records: Records,
    /// Signer time (§5.2).
    time: u64,
    /// With no record of its removal counts: no one-token removal before this time.
    no_removals_before: u64,
    /// It started without its records, at this signer time: every hub's last binding
    /// counts as made then (§3.4), and every machine's (§5.1, draft 56).
    lost_at: Option<u64>,
    /// The setting `longest_absence`, in seconds of signer time.
    longest_absence: u64,
    caught_up: bool,
    hubs: Vec<HubState>,
    /// Seconds until the next heartbeat, once caught up.
    heartbeat_in: u64,
    /// Each hub's candidate from its `TIME` report since the start.
    candidates: Vec<(Hub, u64)>,
    /// A heartbeat fell due in [`Signer::advance`] and is not signed yet.
    beat_due: bool,
    /// The lowest `issued` of its next heartbeat: a re-root's `time` + 1, from the
    /// moment it accepts one that names its key until it has signed a heartbeat (§5.2).
    beat_floor: u64,
    /// This machine is no longer the signer (§5.2, draft 79): it accepted a re-root
    /// whose state names another key as active, or a signature its key made did not
    /// verify under the active signer key of its state. It signs nothing more.
    not_signer: bool,
    /// It accepted a re-root whose state names another key as active, and its host has
    /// not said yet whether it holds that key (§5.2, drafts 126 and 127). Until the
    /// host has ([`Signer::holds_key`]) it signs nothing.
    key_changed: bool,
    /// It took up the key a re-root made active and has not caught up again yet: its
    /// heartbeat is due at once when it has (§5.2: "a heartbeat at once").
    taking_up: bool,
    /// It accepted a re-root since the caller last asked: its record and its time have
    /// changed and are to be saved.
    accepted: bool,
}

fn refused(code: Code, entry_id: Option<EntryId>) -> Answer {
    Answer {
        code,
        entry_id,
        entry: None,
        again: false,
        heartbeat: None,
        binding_alarm: false,
        overrode_hub_guard: false,
    }
}

impl Signer {
    /// A signer that starts: `machine` is its log as saved, `time` its saved signer
    /// time, and `records` what it saved of its own. **`None`: it has no record** (a
    /// box restored from an old disk): it then judges every body afresh once caught
    /// up, and co-signs no one-token removal for its first 86,400 seconds.
    ///
    /// After any start it signs nothing until it has caught up from the hubs.
    pub fn start(machine: Machine, records: Option<Records>, time: u64) -> Signer {
        let lost = records.is_none();
        Signer {
            machine,
            records: records.unwrap_or_default(),
            time,
            no_removals_before: if lost { time + REMOVAL_WINDOW } else { 0 },
            lost_at: lost.then_some(time),
            longest_absence: LONGEST_ABSENCE,
            caught_up: false,
            hubs: Vec::new(),
            heartbeat_in: 0,
            candidates: Vec::new(),
            beat_due: false,
            beat_floor: 0,
            not_signer: false,
            key_changed: false,
            taking_up: false,
            accepted: false,
        }
    }

    /// After a start: every entry its record holds co-signed that its own log lacks is
    /// given to its machine, in the order they follow its head, and returned for the
    /// caller to save and publish. The signer is the only writer of what it co-signed,
    /// and the record is on the disk before the state is: a crash between the two must
    /// not leave its head behind its own signature (it would refuse submissions until a
    /// hub gave the entry back, and with every hub down that never comes).
    pub fn restore_signed<P: Provider>(&mut self, p: &P) -> Vec<Vec<u8>> {
        let mut given = Vec::new();
        loop {
            let log = self.machine.log();
            let head = log.head();
            let next = self
                .records
                .positions
                .iter()
                .find(|pos| pos.prev == head && pos.signed.is_some() && !log.holds(&pos.entry_id))
                .and_then(|pos| pos.signed.clone());
            let Some(signed) = next else {
                break;
            };
            let did = self.machine.give(p, &signed);
            let applied = did
                .iter()
                .any(|d| matches!(d, Did::Apply(_) | Did::Log(Outcome::Accept(_))));
            let held = did.iter().any(|d| matches!(d, Did::Hold(..)));
            if did.iter().any(|d| matches!(d, Did::Apply(_)))
                && let Some((reroot_time, lower)) = self.machine.log().last_reroot_time(p)
                && (lower || reroot_time > self.time)
            {
                // A re-root it had co-signed: its time is set as when it signed it.
                self.time = reroot_time;
            }
            if applied || held {
                given.push(signed);
            }
            if !applied {
                // Held (a re-root in its hold), or not taken: nothing follows it yet.
                break;
            }
        }
        given
    }

    /// Whether this machine is no longer the signer (§5.2, draft 79).
    pub fn not_signer(&self) -> bool {
        self.not_signer
    }

    /// A signature made with the key this machine was lent did not verify under the
    /// active signer key of its state: it is not the signer.
    pub fn mark_not_signer(&mut self) {
        self.not_signer = true;
        self.beat_due = false;
    }

    /// Whether it has accepted a re-root that names another key as active and waits for
    /// its host to say if it holds that key (§5.2, drafts 126 and 127).
    pub fn key_changed(&self) -> bool {
        self.key_changed
    }

    /// Its host's answer after a re-root made another key active (§5.2, drafts 126 and
    /// 127: "a machine that holds the key a re-root makes active becomes the signer on
    /// accepting it").
    ///
    /// `true`: it is the signer, with that key. It stops being caught up and catches up
    /// as after a start: the caller sends `HEAD` and `GET_HELD` to every hub on the
    /// sessions it holds, and no `TIME` ask (it did not restart). It signs nothing until
    /// a hub has answered both whole and what was delivered is applied; then a heartbeat
    /// at once, with the new generation, `issued` above the re-root's `time`.
    ///
    /// `false`: it is no longer the signer, and signs nothing more.
    ///
    /// With no change of key waited for, nothing happens.
    pub fn holds_key(&mut self, holds: bool) {
        if !std::mem::take(&mut self.key_changed) {
            return;
        }
        if !holds {
            self.mark_not_signer();
            return;
        }
        self.not_signer = false;
        self.taking_up = true;
        self.caught_up = false;
        self.beat_due = false;
        for hub in &mut self.hubs {
            hub.answered = false;
            hub.named = None;
            hub.pending.clear();
        }
    }

    /// It signs nothing now, whatever else holds: it is no longer the signer, or its
    /// host has not said yet whether it holds the key a re-root made active.
    fn stopped(&self) -> bool {
        self.not_signer || self.key_changed
    }

    /// Whether it accepted a re-root since this was last asked (its record and its time
    /// are then to be saved).
    pub fn take_accepted(&mut self) -> bool {
        std::mem::take(&mut self.accepted)
    }

    /// The `issued` of the heartbeat that is due: its time, or a re-root's `time` + 1,
    /// whichever is higher (§5.2).
    pub fn heartbeat_issued(&self) -> u64 {
        self.time.max(self.beat_floor)
    }

    /// The Ed25519 half of the active signer key of its state: enough to tell one
    /// signer key from another.
    fn active(&self) -> [u8; 32] {
        self.machine.log().state().signer.ed
    }

    /// The backstop (§5.2, draft 79): a signature its key has made is used only if it
    /// verifies under the active signer key of its working state.
    fn mine(&mut self, label: &[u8], object: &[u8], sig: &[u8; HYBRID_SIG_LEN]) -> bool {
        let ok = hybrid_verify(&self.machine.log().state().signer, label, object, sig).is_ok();
        if !ok {
            self.mark_not_signer();
        }
        ok
    }

    /// After anything that may have applied a re-root on its machine, however it came
    /// (one a hub delivered, a held one at its hold's end): "On accepting a re-root
    /// whose state names its key as active, the signer sets its own time exactly as
    /// every machine does … signs a heartbeat at once … and drops the positions it had
    /// saved under entries that re-root closed"; and if the state names another key,
    /// it is no longer the signer (§5.2).
    fn accepted_reroot<P: Provider>(&mut self, p: &P, before: [u8; 32], did: &[Did]) {
        if !did.iter().any(|d| matches!(d, Did::Apply(_))) {
            return;
        }
        self.accepted = true;
        // The state names another key as active: whichever machine holds that key is
        // the signer from now on (§5.2, drafts 126 and 127). Whether this one does is
        // its host's to say; until it has, nothing is signed, with either key.
        let changed = self.active() != before;
        if changed {
            self.key_changed = true;
            self.beat_due = false;
        }
        if let Some((reroot_time, lower)) = self.machine.log().last_reroot_time(p) {
            if lower || reroot_time > self.time {
                self.time = reroot_time;
            }
            self.beat_floor = reroot_time.saturating_add(1);
            if self.caught_up && !changed {
                self.beat_due = true;
            }
        }
        let log = self.machine.log();
        let head = log.head();
        self.records
            .positions
            .retain(|pos| pos.entry_id == head || log.holds(&pos.prev));
    }

    /// The held re-roots whose hold has ended and whose whole answers are more than
    /// half of the hub list are applied or dropped (§4.3 "When a hold ends": the one
    /// rule for every machine, the signer's too).
    pub fn holds_ready<P: Provider>(&mut self, p: &P) -> Vec<Did> {
        let before = self.active();
        let did = self.machine.holds_ready(p);
        self.accepted_reroot(p, before, &did);
        did
    }

    /// A hub's `HELD_END` after a hold ended, as [`Machine::held_end`].
    #[allow(clippy::too_many_arguments)]
    pub fn held_end<P: Provider>(
        &mut self,
        p: &P,
        hub: &Hub,
        base: &EntryId,
        vetoes: &[[u8; KEY_RECORD_LEN]],
        objected: &[[u8; KEY_RECORD_LEN]],
        held: &[EntryId],
        given: &[EntryId],
        counts_for: &[EntryId],
    ) -> HeldEnd {
        let before = self.active();
        let end = self
            .machine
            .held_end(p, hub, base, vetoes, objected, held, given, counts_for);
        self.accepted_reroot(p, before, &end.did);
        end
    }

    /// Its machine.
    pub fn machine(&self) -> &Machine {
        &self.machine
    }

    /// Sets `longest_absence` (§3.4), a setting of the signer outside the roster.
    pub fn set_longest_absence(&mut self, seconds: u64) {
        self.longest_absence = seconds;
    }

    /// §3.4: whether a binding of `hub` must wait: another hub's last binding that it
    /// co-signed is younger than `longest_absence` in signer time, or it lost its
    /// records less than that long ago.
    fn hub_guard(&self, hub: &Hub) -> bool {
        let wait = self.longest_absence;
        self.lost_at.is_some_and(|at| self.time < at + wait)
            || self
                .records
                .hub_bindings
                .iter()
                .any(|(other, at)| other != hub && at + wait > self.time)
    }

    /// A device-key replacement gave the machine `old` the `peer_id` `new` (§3.4): what
    /// the records keep of its bindings is kept under the new one (§5.1).
    fn same_machine(&mut self, old: &[u8; 16], new: [u8; 16]) {
        for (who, _) in &mut self.records.bindings {
            if who == old {
                *who = new;
            }
        }
        for (hub, _) in &mut self.records.hub_bindings {
            if hub == old {
                *hub = new;
            }
        }
    }

    /// What to write to disk, beside the machine's own and the time.
    pub fn records(&self) -> &Records {
        &self.records
    }

    /// Signer time: saved every 60 seconds and at shutdown.
    pub fn time(&self) -> u64 {
        self.time
    }

    /// Whether its catch-up after the start is done.
    pub fn caught_up(&self) -> bool {
        self.caught_up
    }

    /// Seconds since a hub's `HEAD` last counted for the window of a network submission
    /// (§5.1: 150 seconds); `None` if none has yet. For a status line and for tests.
    pub fn since_head(&self) -> Option<u64> {
        self.window()
    }

    /// The seconds since the freshest `HEAD` that counts for a network submission
    /// (§5.1): one of a hub that is not ignored, naming a head the log holds now,
    /// whether the log held it when the `HEAD` came or the signer has applied it since
    /// (draft 130: the seconds run from the `HEAD`'s arrival). `None` if there is none,
    /// or while a head a hub named is still waited for (`settle` keeps that list to
    /// what the machine does not hold).
    fn window(&self) -> Option<u64> {
        let log = self.machine.log();
        let waiting = self
            .hubs
            .iter()
            .any(|h| h.ignored == 0 && !h.pending.is_empty());
        if waiting {
            return None;
        }
        self.hubs
            .iter()
            .filter(|h| h.ignored == 0)
            .filter_map(|h| h.named)
            .filter(|(id, _)| log.holds(id))
            .map(|(_, secs)| secs)
            .min()
    }

    /// Each head a hub named that the signer still waits for: the hub, the head, and
    /// the seconds since progress on it. For a status line and for tests.
    pub fn waited(&self) -> Vec<(Hub, EntryId, u64)> {
        self.hubs
            .iter()
            .flat_map(|h| h.pending.iter().map(move |(id, secs)| (h.hub, *id, *secs)))
            .collect()
    }

    /// The hubs it ignores now.
    pub fn ignored(&self) -> Vec<Hub> {
        self.hubs
            .iter()
            .filter(|h| h.ignored > 0)
            .map(|h| h.hub)
            .collect()
    }

    fn hub(&mut self, hub: Hub) -> &mut HubState {
        if let Some(at) = self.hubs.iter().position(|h| h.hub == hub) {
            return &mut self.hubs[at];
        }
        self.hubs.push(HubState {
            hub,
            pending: Vec::new(),
            failures: 0,
            ignored: 0,
            answered: false,
            named: None,
        });
        self.hubs.last_mut().expect("just pushed")
    }

    /// Caught up (§5.1): at least one hub has answered, and no head a hub that is not
    /// ignored named is still waited for. A head the log holds by now, whichever way it
    /// got there, or that the machine holds as a held re-root (delivered, and not to be
    /// applied before its hold ends), is not waited for and is not counted against the
    /// hub that named it (draft 130).
    fn settle(&mut self, out: &mut Vec<Event>) {
        let log = self.machine.log();
        let held = self.machine.held();
        for state in &mut self.hubs {
            let before = state.pending.len();
            state
                .pending
                .retain(|(id, _)| !log.holds(id) && !held.contains(id));
            if state.pending.len() < before && state.pending.is_empty() {
                state.answered = true;
            }
        }
        let waiting = self
            .hubs
            .iter()
            .any(|h| h.ignored == 0 && !h.pending.is_empty());
        if !waiting && self.hubs.iter().any(|h| h.answered) && !self.caught_up {
            self.caught_up = true;
            self.heartbeat_in = 0;
            // After taking up a key: the heartbeat with the new generation at once,
            // in this second, not at the next one (§5.2).
            if std::mem::take(&mut self.taking_up) {
                self.beat_due = true;
            }
            out.push(Event::CaughtUp);
        }
    }

    /// One held re-root of a hub's `GET_HELD` answer, as it arrives: what a hub holds
    /// is held before the signer's first signature, and a held re-root a hub gives
    /// counts as one the signer signed for that `prev`. The same as giving it in
    /// [`hub_answers`](Self::hub_answers)' list, for a caller that takes the answer
    /// frame by frame and calls `hub_answers` with an empty list when it is whole.
    pub fn held_given<P: Provider>(&mut self, p: &P, hub: Hub, bytes: &[u8]) -> Vec<Event> {
        let before = self.active();
        let did = self.machine.give_from(p, bytes, Some(hub));
        self.accepted_reroot(p, before, &did);
        if did.iter().any(|d| matches!(d, Did::Hold(..)))
            && let Ok(entry) = SignedEntry::decode(bytes)
        {
            self.note_reroot(p, &entry, Some(bytes.to_vec()), true);
        }
        did.into_iter().map(Event::Machine).collect()
    }

    /// A hub answers `HEAD` and `GET_HELD`: the head it names, and every held re-root
    /// it holds. (The entries it then delivers come by [`delivered`](Self::delivered).)
    pub fn hub_answers<P: Provider>(
        &mut self,
        p: &P,
        hub: Hub,
        head: EntryId,
        held: &[Vec<u8>],
    ) -> Vec<Event> {
        self.hub_answers_since(p, hub, head, held, 0)
    }

    /// The same, where the hub's `HEAD` that named `head` came `since` seconds ago: a
    /// caller that tells the signer again when that hub's `GET_HELD` answer comes whole
    /// has had no new `HEAD` then, and the 150 seconds of a network submission run from
    /// a `HEAD`'s arrival (§5.1, draft 130).
    pub fn hub_answers_since<P: Provider>(
        &mut self,
        p: &P,
        hub: Hub,
        head: EntryId,
        held: &[Vec<u8>],
        since: u64,
    ) -> Vec<Event> {
        let mut out = Vec::new();
        if self.hub(hub).ignored > 0 {
            return out;
        }
        for bytes in held {
            out.extend(self.held_given(p, hub, bytes));
        }
        let holds = self.machine.log().holds(&head);
        let state = self.hub(hub);
        state.named = Some((head, since));
        if holds {
            state.answered = true;
        } else if !state.pending.iter().any(|(id, _)| id == &head) {
            // Waited for, unless the machine holds it as a held re-root: `settle` takes
            // that off the list at once (§5.1, draft 130).
            state.pending.push((head, 0));
        }
        self.settle(&mut out);
        out
    }

    /// A hub delivers an entry the signer asked for (or a part of a large one arrives:
    /// `bytes` empty): progress on what that hub named.
    pub fn delivered<P: Provider>(&mut self, p: &P, hub: Hub, bytes: &[u8]) -> Vec<Event> {
        let mut out = Vec::new();
        if self.hub(hub).ignored > 0 {
            return out;
        }
        if !bytes.is_empty() {
            let before = self.active();
            let did = self.machine.give_from(p, bytes, Some(hub));
            self.accepted_reroot(p, before, &did);
            out.extend(did.into_iter().map(Event::Machine));
        }
        let log = self.machine.log();
        let held: Vec<EntryId> = self
            .hubs
            .iter()
            .flat_map(|h| h.pending.iter().map(|(id, _)| *id))
            .filter(|id| log.holds(id))
            .collect();
        for state in &mut self.hubs {
            let before = state.pending.len();
            state.pending.retain(|(id, _)| !held.contains(id));
            if state.hub == hub {
                for waited in &mut state.pending {
                    waited.1 = 0;
                }
            }
            if state.pending.len() < before && state.pending.is_empty() {
                state.answered = true;
            }
        }
        self.settle(&mut out);
        out
    }

    /// One second of the signer's clock, without the heartbeat: its time, its machine's
    /// timers, and what it waits for from each hub.
    fn second(&mut self, out: &mut Vec<Event>) {
        self.time = self.time.saturating_add(1);
        for did in self.machine.tick(1) {
            out.push(Event::Machine(did));
        }
        // A head the log holds by now is not waited for, and is not counted below.
        self.settle(out);
        for state in &mut self.hubs {
            if let Some((_, secs)) = &mut state.named {
                *secs = secs.saturating_add(1);
            }
            state.ignored = state.ignored.saturating_sub(1);
            for waited in &mut state.pending {
                waited.1 += 1;
            }
            let failed = state
                .pending
                .iter()
                .filter(|(_, waited)| *waited >= HEAD_SECONDS)
                .count();
            state.pending.retain(|(_, waited)| *waited < HEAD_SECONDS);
            for _ in 0..failed {
                state.failures += 1;
                if state.failures >= HEAD_FAILURES {
                    state.failures = 0;
                    state.ignored = IGNORE_SECONDS;
                    state.pending.clear();
                    out.push(Event::Ignore(state.hub));
                }
            }
        }
        self.settle(out);
    }

    /// `seconds` of the signer's clock have run. Signs the heartbeats that fall due.
    pub fn tick<P: Provider>(
        &mut self,
        p: &P,
        key: &HybridSecret,
        fresh: &mut dyn FreshBytes,
        seconds: u64,
    ) -> Vec<Event> {
        let mut out = Vec::new();
        for _ in 0..seconds {
            self.second(&mut out);
            if self.caught_up && !self.stopped() {
                if self.heartbeat_in == 0 {
                    out.push(Event::Heartbeat(self.heartbeat(p, key, fresh, self.time)));
                    self.heartbeat_in = HEARTBEAT_EVERY;
                }
                self.heartbeat_in -= 1;
            }
        }
        out
    }

    /// `seconds` of the signer's clock have run, for a caller that signs heartbeats in a
    /// call of its own: the same as [`tick`](Self::tick) except that a heartbeat that
    /// falls due is not signed here. It stays due ([`heartbeat_due`](Self::heartbeat_due))
    /// until [`sign_heartbeat`](Self::sign_heartbeat), and the next one is 60 seconds
    /// after the second that one is signed in, as `tick`'s is.
    ///
    /// The split exists so that a caller can write signer time to disk BEFORE a
    /// heartbeat carries it: a signer that restarts from that file then never signs an
    /// `issued` at or below one it has sent (§5.2).
    pub fn advance(&mut self, seconds: u64) -> Vec<Event> {
        let mut out = Vec::new();
        for _ in 0..seconds {
            self.second(&mut out);
            if self.caught_up && !self.stopped() {
                if self.heartbeat_in == 0 {
                    self.beat_due = true;
                } else {
                    self.heartbeat_in -= 1;
                }
            }
        }
        out
    }

    /// How many hubs have given a candidate since the start (§5.2).
    pub fn reports(&self) -> usize {
        self.candidates.len()
    }

    /// Whether enough hubs have given a candidate for an evaluation to count: more than
    /// half of the hubs in the list (§5.2). With too few, the signer asks again.
    pub fn enough_reports(&self) -> bool {
        self.candidates.len() * 2 > self.machine.log().state().hubs.len()
    }

    /// Seconds of [`advance`](Self::advance) until the next heartbeat falls due; `None`
    /// before the catch-up, and while one is due and not signed.
    pub fn heartbeat_due_in(&self) -> Option<u64> {
        (self.caught_up && !self.beat_due).then_some(self.heartbeat_in + 1)
    }

    /// The heartbeat that is due could not be signed (no key): it is skipped, and the
    /// next is due 60 seconds from now.
    pub fn skip_heartbeat(&mut self) {
        if self.beat_due {
            self.beat_due = false;
            self.heartbeat_in = HEARTBEAT_EVERY - 1;
        }
    }

    /// Whether a heartbeat has fallen due in [`advance`](Self::advance) and is not
    /// signed yet.
    pub fn heartbeat_due(&self) -> bool {
        self.beat_due && !self.stopped()
    }

    /// Signs the heartbeat that is due, with this `issued`: a signer time the caller
    /// has already saved, at most the signer's time now. `None` if none is due, the
    /// signer is not caught up, or `issued` is ahead of its time.
    pub fn sign_heartbeat<P: Provider>(
        &mut self,
        p: &P,
        key: &HybridSecret,
        fresh: &mut dyn FreshBytes,
        issued: u64,
    ) -> Option<Vec<u8>> {
        if !self.beat_due || !self.caught_up || self.stopped() || issued > self.heartbeat_issued() {
            return None;
        }
        self.beat_due = false;
        // `tick` sets 60 and takes one off in the same second; `advance` took nothing
        // off in the second this fell due, so the next is 60 of its seconds from now.
        self.heartbeat_in = HEARTBEAT_EVERY - 1;
        let bytes = self.heartbeat(p, key, fresh, issued);
        // The backstop: used only if it verifies under the state's active signer key.
        let beat = Heartbeat::decode(&bytes).ok()?;
        if !self.mine(b"k5r heartbeat", &beat.signed_part(), &beat.sig) {
            return None;
        }
        self.beat_floor = 0;
        Some(bytes)
    }

    /// A heartbeat with this `issued`, naming its head.
    fn heartbeat<P: Provider>(
        &self,
        p: &P,
        key: &HybridSecret,
        fresh: &mut dyn FreshBytes,
        issued: u64,
    ) -> Vec<u8> {
        let log = self.machine.log();
        let mut beat = Heartbeat {
            network_id: log.network_id(),
            signer_gen: log.state().signer_gen,
            issued,
            epoch: log.head_epoch(),
            head: log.head(),
            sig: Box::new([0; 3373]),
        };
        let _ = p;
        beat.sig = key
            .sign(b"k5r heartbeat", &beat.signed_part(), Rnd::fresh(fresh))
            .expect("a heartbeat is signed");
        beat.encode()
    }

    /// A fork proof arrives from a hub (§4.1 step 6): the signer takes it as every
    /// machine does (§5.1, draft 68). If it counts, the signer's log is frozen: it
    /// co-signs no ordinary entry ([`Code::Forked`]) until a re-root, and goes on
    /// signing heartbeats. A proof proves itself, so one from an ignored hub is taken
    /// too.
    pub fn give_proof<P: Provider>(
        &mut self,
        p: &P,
        hub: Hub,
        first: &[u8],
        second: &[u8],
    ) -> Vec<Event> {
        self.machine
            .give_proof(p, first, second, Some(hub))
            .into_iter()
            .map(Event::Machine)
            .collect()
    }

    /// A hub's `HEAD` names this re-root as its last (§8.1): judged against the signer's
    /// own log as every machine judges it. One the signer has not seen is wanted by
    /// name; one it was given and does not follow is a conflict, which its console must
    /// show: a hub is naming a re-root the signer never co-signed.
    pub fn peer_last_reroot(&mut self, id: &EntryId) -> Vec<Event> {
        self.machine
            .peer_last_reroot(id)
            .into_iter()
            .map(Event::Machine)
            .collect()
    }

    /// A veto arrives (§4.3): the signer holds it like any machine.
    pub fn give_veto<P: Provider>(&mut self, p: &P, bytes: &[u8]) -> Vec<Event> {
        self.machine
            .give_veto(p, bytes)
            .into_iter()
            .map(Event::Machine)
            .collect()
    }

    /// A signer's objection arrives (§5.4): the signer's machine holds it like any
    /// machine ("at a machine", with no exception). A signer that lost its disk, or
    /// never saw an objection its standby key made, must still refuse the re-root
    /// every other machine refuses.
    pub fn give_objection<P: Provider>(&mut self, p: &P, bytes: &[u8]) -> Vec<Event> {
        self.machine
            .give_objection(p, bytes)
            .into_iter()
            .map(Event::Machine)
            .collect()
    }

    /// A hub's `TIME` report (§5.2): the heartbeat with the highest `issued` it holds,
    /// and its own `est`. It yields a candidate only if the heartbeat is signed by the
    /// signer's own current key.
    pub fn time_report(&mut self, hub: Hub, heartbeat: &[u8], est: u64) {
        let state = self.machine.log().state();
        let Ok(beat) = Heartbeat::decode(heartbeat) else {
            return;
        };
        if beat.network_id != self.machine.log().network_id()
            || beat.signer_gen != state.signer_gen
            || beat.verify(&state.signer).is_err()
            || est < beat.issued
        {
            return;
        }
        let candidate = beat.issued + (est - beat.issued).min(REPORT_CAP);
        self.candidates.retain(|(h, _)| h != &hub);
        self.candidates.push((hub, candidate));
    }

    /// The wait for reports is over (10 seconds after the asks, then every 60): the
    /// time moves forward only if more than half of the hubs in the list gave a
    /// candidate, and then to the lowest of ALL of them, if that is above its own.
    pub fn time_eval(&mut self) -> Vec<Event> {
        let hubs = self.machine.log().state().hubs.len();
        let lowest = self.candidates.iter().map(|(_, c)| *c).min();
        match lowest {
            Some(lowest) if self.candidates.len() * 2 > hubs && lowest > self.time => {
                self.time = lowest;
                // §5.2 (draft 69): when an evaluation moves its time forward and it is
                // caught up, it signs a heartbeat at once.
                if self.caught_up {
                    self.beat_due = true;
                }
                vec![Event::TimeSet(lowest)]
            }
            _ => Vec::new(),
        }
    }

    /// The approving keys of a re-root, as records.
    fn reroot_keys(entry: &SignedEntry) -> Vec<KeyRecord> {
        entry
            .approvals
            .iter()
            .filter_map(|a| match a {
                Approval::Keyed(record, _) => Some(*record),
                Approval::Indexed(..) => None,
            })
            .collect()
    }

    fn note_reroot<P: Provider>(
        &mut self,
        p: &P,
        entry: &SignedEntry,
        signed: Option<Vec<u8>>,
        held: bool,
    ) {
        let id = entry.body.entry_id(p);
        self.records.positions.retain(|pos| pos.entry_id != id);
        self.records.positions.push(Position {
            prev: entry.body.prev,
            entry_id: id,
            signed,
            held_by: held.then(|| Self::reroot_keys(entry)),
            reroot: true,
        });
    }

    /// Whether a position's body still counts for its `prev`: always for an ordinary
    /// entry and a two-token re-root; for a held form, until a veto the signer holds
    /// names one of its approving keys.
    fn counts(&self, position: &Position) -> bool {
        match &position.held_by {
            Some(keys) => !self.machine.vetoed(keys),
            None => true,
        }
    }

    /// Everything of §5.1 for a submission short of signing it: the answer if it is
    /// not to be signed now, or the decoded entry and whether it is a held form.
    fn judge<P: Provider>(
        &self,
        p: &P,
        bytes: &[u8],
        via: Via,
    ) -> Result<(SignedEntry, EntryId, bool), Answer> {
        let Ok(mut entry) = SignedEntry::decode(bytes) else {
            return Err(refused(Code::BadChange, None));
        };
        entry.cosign = None;
        let id = entry.body.entry_id(p);
        let reroot = entry.body.change_type == CHANGE_REROOT;
        let refuse = |code| Err(refused(code, Some(id)));
        // No longer the signer, or not yet told whether it holds the key a re-root made
        // active: it signs nothing and says "come again" (§5.2, drafts 79 and 126).
        if self.stopped() {
            return refuse(Code::NotCaughtUp);
        }
        // The same body again: the SAME stored co-signature, before every other check.
        if let Some(stored) = self
            .records
            .positions
            .iter()
            .find(|pos| pos.entry_id == id)
            .and_then(|pos| pos.signed.clone())
        {
            return Err(Answer {
                code: Code::Accepted,
                entry_id: Some(id),
                entry: Some(stored),
                again: true,
                heartbeat: None,
                binding_alarm: false,
                overrode_hub_guard: false,
            });
        }
        // Position already signed, before "not next after head".
        let taken = self.records.positions.iter().any(|pos| {
            pos.prev == entry.body.prev
                && pos.entry_id != id
                && pos.reroot == reroot
                && self.counts(pos)
        });
        if taken {
            return refuse(Code::PositionSigned);
        }
        if via == Via::Network
            && (!self.caught_up || self.window().is_none_or(|secs| secs > HEAD_FRESH))
        {
            return refuse(Code::NotCaughtUp);
        }
        let log = self.machine.log();
        // §5.1 (draft 68): while it holds a proof that counts it co-signs no ordinary
        // entry. After the two answers for a position already signed and after "not
        // caught up", before "not next after head". A re-root is judged as ever: it
        // is what ends the freeze.
        if !reroot && log.frozen().is_some() {
            return refuse(Code::Forked);
        }
        let mut held = false;
        if reroot {
            let state = match entry.body.change(p) {
                Ok(Change::Reroot {
                    state,
                    base_epoch,
                    vetoes,
                    ..
                }) => {
                    // "its `base_epoch` is the epoch of the signer's own last re-root (0
                    // if none)" (§4.3). With no re-root that epoch is entry 0's, which is
                    // 0: a signer on a chain with no re-root holds a re-root to 0 like
                    // any other. (Until the reference's CN93 row this test let any
                    // value through there.)
                    if base_epoch != log.last_reroot_epoch() {
                        return refuse(Code::BadChange);
                    }
                    // It lists every veto the signer holds in force whose two keys are
                    // in its admin list (§4.3, draft 46): the check a deceived approver
                    // cannot skip.
                    let left_out = self.machine.vetoes_in_force().iter().any(|(vetoed, by)| {
                        state.admin.contains(vetoed)
                            && state.admin.contains(by)
                            && !vetoes.iter().any(|c| &c.vetoed == vetoed && &c.by == by)
                    });
                    if left_out {
                        return refuse(Code::BadChange);
                    }
                    // Its state's lifted list holds every id that is in the lifted
                    // list of the signer's own state at its `prev` (§3.6, §4.3,
                    // draft 48): a lift is for ever, whoever built the re-root.
                    if log
                        .state()
                        .lifted
                        .iter()
                        .any(|id| !state.lifted.contains(id))
                    {
                        return refuse(Code::BadChange);
                    }
                    state
                }
                _ => return refuse(Code::BadChange),
            };
            // Its `prev` is the signer's own head, and it names the signer's own key
            // as active (it is the active key that signs here).
            if entry.body.prev != log.head() {
                return refuse(Code::NotNext);
            }
            if state.signer != log.state().signer {
                return refuse(Code::BadChange);
            }
            match self.machine.judge_submitted_reroot(p, &entry) {
                Ok(hold) => held = hold > 0,
                Err(Refusal::Approvals) => return refuse(Code::BadSignature),
                Err(Refusal::NotAbove) => return refuse(Code::NotNext),
                Err(_) => return refuse(Code::BadChange),
            }
        } else {
            // While it holds a live held re-root it co-signs no ordinary entry.
            if !self.machine.held().is_empty() {
                return refuse(Code::OnHold);
            }
            if let Ok(Change::Remove(_)) = entry.body.change(p)
                && let [Approval::Indexed(index, _)] = entry.approvals[..]
                && let Some(key) = log.state().admin.get(usize::from(index))
            {
                let recent = self
                    .records
                    .removals
                    .iter()
                    .filter(|(k, at)| k == key && at + REMOVAL_WINDOW > self.time)
                    .count();
                if self.time < self.no_removals_before || recent >= REMOVALS {
                    return refuse(Code::Limit);
                }
            }
            match log.judge_submitted(p, &entry) {
                Ok(()) => {}
                Err(Why::Epoch) => return refuse(Code::NotNext),
                Err(Why::Approvals | Why::DeviceSignature) => {
                    // The count is §2.3's (code 3); a signature that does not verify
                    // is code 2. The log gives one reason for both: tell them apart.
                    let admin = &log.state().admin;
                    let verifies = entry.verify_approvals(p, admin).is_ok();
                    return refuse(if verifies {
                        Code::BadChange
                    } else {
                        Code::BadSignature
                    });
                }
                Err(_) => return refuse(Code::BadChange),
            }
            // §5.1 (draft 56): a signer that started without its records counts every
            // machine's last binding as made at its start, so it co-signs none for
            // 3,600 seconds of signer time. No alarm: it is not a second binding.
            if matches!(entry.body.change(p), Ok(Change::Binding { .. }))
                && self
                    .lost_at
                    .is_some_and(|at| at + BINDING_WINDOW > self.time)
            {
                return Err(refused(Code::Limit, Some(id)));
            }
            if let Ok(Change::Binding { peer_id, .. }) = entry.body.change(p)
                && self
                    .records
                    .bindings
                    .iter()
                    .any(|(who, at)| who == &peer_id && at + BINDING_WINDOW > self.time)
            {
                let mut answer = refused(Code::Limit, Some(id));
                answer.binding_alarm = true;
                return Err(answer);
            }
            // §3.4 (draft 49): one hub's binding is not co-signed while another hub's
            // is younger than `longest_absence`; the console's explicit confirmation
            // overrides.
            if let Ok(Change::Binding { peer_id, .. }) = entry.body.change(p)
                && log.state().hubs.iter().any(|h| h.peer_id == peer_id)
                && via != Via::Confirmed
                && self.hub_guard(&peer_id)
            {
                return Err(refused(Code::Limit, Some(id)));
            }
        }
        Ok((entry, id, held))
    }

    /// Saves a body's id for its position and stops before signing: the first half of
    /// [`submit`](Self::submit), for a caller that writes [`records`](Self::records) to
    /// disk between the two. Returns the answer if the body is not to be signed.
    pub fn prepare<P: Provider>(&mut self, p: &P, bytes: &[u8], via: Via) -> Option<Answer> {
        match self.judge(p, bytes, via) {
            Err(answer) => Some(answer),
            Ok((entry, id, held)) => {
                let reroot = entry.body.change_type == CHANGE_REROOT;
                if !self.records.positions.iter().any(|pos| pos.entry_id == id) {
                    self.records.positions.push(Position {
                        prev: entry.body.prev,
                        entry_id: id,
                        signed: None,
                        held_by: held.then(|| Self::reroot_keys(&entry)),
                        reroot,
                    });
                }
                None
            }
        }
    }

    /// A submission (`SUBMIT`): a body with its approvals or device signature.
    ///
    /// The body's id is saved for its position BEFORE it is signed; a caller that must
    /// write that to disk first calls [`prepare`](Self::prepare), writes, and then
    /// this.
    pub fn submit<P: Provider>(
        &mut self,
        p: &P,
        key: &HybridSecret,
        fresh: &mut dyn FreshBytes,
        bytes: &[u8],
        via: Via,
    ) -> Answer {
        if let Some(answer) = self.prepare(p, bytes, via) {
            return answer;
        }
        let mut entry = SignedEntry::decode(bytes).expect("it was judged");
        entry.cosign = None;
        let id = entry.body.entry_id(p);
        let sig = key
            .sign(b"k5r cosign", &entry.cosign_object(), Rnd::fresh(fresh))
            .expect("an entry is co-signed");
        // The backstop (§5.2, draft 79): a co-signature that does not verify under the
        // state's active signer key is not saved and not sent.
        if !self.mine(b"k5r cosign", &entry.cosign_object(), &sig) {
            return refused(Code::NotCaughtUp, Some(id));
        }
        entry.cosign = Some(sig);
        let signed = entry.encode();
        if let Some(position) = self
            .records
            .positions
            .iter_mut()
            .find(|pos| pos.entry_id == id)
        {
            position.signed = Some(signed.clone());
        }
        let mut overrode = false;
        match entry.body.change(p) {
            Ok(Change::Remove(_)) => {
                if let [Approval::Indexed(index, _)] = entry.approvals[..]
                    && let Some(key) = self.machine.log().state().admin.get(usize::from(index))
                {
                    self.records.removals.push((*key, self.time));
                }
            }
            Ok(Change::Binding { peer_id, .. }) => {
                self.records.bindings.push((peer_id, self.time));
                if self
                    .machine
                    .log()
                    .state()
                    .hubs
                    .iter()
                    .any(|h| h.peer_id == peer_id)
                {
                    overrode = via == Via::Confirmed && self.hub_guard(&peer_id);
                    self.records.hub_bindings.retain(|(hub, _)| hub != &peer_id);
                    self.records.hub_bindings.push((peer_id, self.time));
                }
            }
            // §5.1: the limits on bindings are on the machine, and a device-key
            // replacement leaves the machine what it was under a new `peer_id` (§3.4: it
            // keeps everything of the record but the device key). What is kept of its
            // last binding follows it: its own hour, and for a hub the time the other
            // hubs' bindings wait on. Under the old name a machine would have a second
            // binding co-signed inside its hour, and a hub's own last binding would be
            // taken for another hub's and hold its next one back.
            Ok(Change::ReplaceMemberKey(old, new)) => self.same_machine(&old, new.peer_id),
            Ok(Change::ReplaceHubKey(old, new)) => self.same_machine(&old, new.peer_id),
            _ => {}
        }
        let time = self.time;
        self.records
            .removals
            .retain(|(_, at)| at + REMOVAL_WINDOW > time);
        self.records
            .bindings
            .retain(|(_, at)| at + BINDING_WINDOW > time);
        let wait = self.longest_absence;
        self.records.hub_bindings.retain(|(_, at)| at + wait > time);
        // The signer applies what it signed, as every machine will.
        let did = self.machine.give(p, &signed);
        let mut heartbeat = None;
        if did.iter().any(|d| matches!(d, Did::Apply(_))) {
            // It has accepted a re-root that names its key as active: its time is set
            // as every machine's is (§5.2, §6.5), and it signs a heartbeat at once.
            if let Some((reroot_time, lower)) = self.machine.log().last_reroot_time(p) {
                if lower || reroot_time > self.time {
                    self.time = reroot_time;
                }
                let issued = self.time.max(reroot_time + 1);
                heartbeat = Some(self.heartbeat(p, key, fresh, issued));
                self.heartbeat_in = HEARTBEAT_EVERY;
                // A heartbeat signed at once for a re-root counts as the last (§5.1).
                self.beat_due = false;
            }
            // Positions under the old base are closed with it.
            let log = self.machine.log();
            self.records
                .positions
                .retain(|pos| pos.entry_id == id || log.holds(&pos.prev));
        }
        debug_assert!(
            did.iter().any(|d| matches!(
                d,
                Did::Apply(_) | Did::Hold(..) | Did::Log(Outcome::Accept(_))
            )),
            "what the signer co-signed its own machine takes: {did:?}"
        );
        Answer {
            code: Code::Accepted,
            entry_id: Some(id),
            entry: Some(signed),
            again: false,
            heartbeat,
            binding_alarm: false,
            overrode_hub_guard: overrode,
        }
    }

    /// Co-signs an invite (§9.1): `approved` is its bytes 0..234, the invite with its
    /// one token approval. The answer is the whole invite, 3,607 bytes.
    ///
    /// An invite is no log entry and gives no membership: the add entry that follows
    /// a join is judged like any submission. So the signer checks only what makes an
    /// invite worth carrying: it is caught up; the invite is this network's; the
    /// approval verifies under a token of its admin list; the issuer is an admin
    /// member; the name and the addresses are free in its state; and the epoch is not
    /// above its head.
    pub fn cosign_invite<P: Provider>(
        &self,
        p: &P,
        key: &HybridSecret,
        fresh: &mut dyn FreshBytes,
        approved: &[u8],
    ) -> Result<Vec<u8>, InviteRefusal> {
        let invite = self.judge_invite(p, approved)?;
        let sig = key
            .sign(b"k5r invite", &invite.signed_part(), Rnd::fresh(fresh))
            .expect("an invite is signed");
        // The backstop (§5.2, draft 79). This function cannot change the signer, so
        // the caller marks it ([`mark_not_signer`](Self::mark_not_signer)).
        if hybrid_verify(
            &self.machine.log().state().signer,
            b"k5r invite",
            &invite.signed_part(),
            &sig,
        )
        .is_err()
        {
            return Err(InviteRefusal::NotSigner);
        }
        let mut out = invite.signed_part();
        out.extend_from_slice(&sig[..]);
        Ok(out)
    }

    /// Whether a submitted body is a hub's binding that §3.4 holds back: another hub's
    /// last binding it co-signed is younger than `longest_absence`, or it lost its
    /// records less than that long ago. Such a body is co-signed only with the
    /// console's explicit confirmation ([`Via::Confirmed`]); the console asks this
    /// before it asks the operator.
    pub fn hub_guarded<P: Provider>(&self, p: &P, bytes: &[u8]) -> bool {
        let Ok(entry) = SignedEntry::decode(bytes) else {
            return false;
        };
        match entry.body.change(p) {
            Ok(Change::Binding { peer_id, .. }) => {
                self.machine
                    .log()
                    .state()
                    .hubs
                    .iter()
                    .any(|h| h.peer_id == peer_id)
                    && self.hub_guard(&peer_id)
            }
            _ => false,
        }
    }

    /// The checks of an invite (§9.1), with no key: what
    /// [`cosign_invite`](Self::cosign_invite) refuses, it refuses here first, so a
    /// caller that must ask for the key need not ask when the answer is no.
    pub fn judge_invite<P: Provider>(
        &self,
        p: &P,
        approved: &[u8],
    ) -> Result<Invite, InviteRefusal> {
        if self.not_signer {
            return Err(InviteRefusal::NotSigner);
        }
        if !self.caught_up || self.key_changed {
            return Err(InviteRefusal::NotCaughtUp);
        }
        if approved.len() != INVITE_LEN - HYBRID_SIG_LEN {
            return Err(InviteRefusal::Malformed);
        }
        let mut whole = approved.to_vec();
        whole.resize(INVITE_LEN, 0);
        let invite = Invite::decode(&whole).map_err(|_| InviteRefusal::Malformed)?;
        let log = self.machine.log();
        let state = log.state();
        if invite.network_id != log.network_id() {
            return Err(InviteRefusal::Network);
        }
        let by_a_token = state
            .admin
            .get(usize::from(invite.approval.0))
            .filter(|record| matches!(record[0], 1 | 2))
            .is_some_and(|record| {
                token_verify(record, &invite.digest(p), &invite.approval.1).is_ok()
            });
        if !by_a_token {
            return Err(InviteRefusal::Approval);
        }
        if !state
            .members
            .iter()
            .any(|m| m.peer_id == invite.issuer && m.role == 1)
        {
            return Err(InviteRefusal::Issuer);
        }
        if state
            .members
            .iter()
            // "Free" is control §3.3's sense: a member's `v6` is its /64, so another
            // address inside it is not free either (draft 64).
            .any(|m| m.name == invite.name || m.v4 == invite.v4 || m.v6[..8] == invite.v6[..8])
        {
            return Err(InviteRefusal::InUse);
        }
        if invite.epoch > log.head_epoch() {
            return Err(InviteRefusal::Epoch);
        }
        Ok(invite)
    }
}

// ---------------------------------------------------------------------------------
// The standby key (control §4.3, §5.3)
// ---------------------------------------------------------------------------------

/// Why the standby key does not co-sign a re-root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StandbyRefusal {
    /// The bytes are no signed entry, or its change does not decode.
    Malformed,
    /// It is not a re-root: the standby key signs nothing else.
    NotReroot,
    /// It has saved another re-root for this `prev`: "never a second one for the same
    /// `prev`" (§4.3).
    PrevSigned,
    /// The re-root's state does not name this key as active: the standby key signs
    /// only "a re-root that makes it active".
    NotThisKey,
    /// This key is not the standby key of the base state the caller gave.
    NotStandby,
    /// The re-root's `signer_gen` is not the base state's + 1.
    Gen,
    /// The re-root's next standby key is the base state's active key: a switch names "a
    /// newly made key as the next standby" (§5.3). (The base's standby key as the next
    /// standby is a state naming one key twice, which is malformed.)
    NextStandby,
    /// The signature made did not verify under the key the re-root names (the
    /// backstop of §5.2): it is not saved as signed and not given out.
    Signature,
}

impl StandbyRefusal {
    /// `SUBMIT_RESULT`'s code for it, for a tool that shows one: 4 for a `prev` already
    /// signed for, 3 for everything else.
    pub fn code(self) -> u8 {
        match self {
            StandbyRefusal::PrevSigned => Code::PositionSigned as u8,
            _ => Code::BadChange as u8,
        }
    }
}

/// What the standby medium writes to its own disk: BEFORE it signs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StandbyRecords {
    /// Every `prev` it has saved a re-root for, with that re-root's id and, once
    /// signed, its co-signed bytes.
    pub positions: Vec<Position>,
}

/// The standby key's side of a switch (control §4.3, §5.3): "the standby medium keeps a
/// record of every `prev` it has signed a re-root for, and never signs a second one for
/// the same `prev`". It holds no chain and asks no hub: the standby key "need not be on
/// the signer's box and is not bound by §5.1's catch-up rule". That `prev` be an entry
/// every reachable hub holds, and the forced confirmation otherwise, are the tool's
/// that drives it.
///
/// **What stands alone, and what does not.** The one-per-`prev` record needs nobody:
/// it is this medium's own, saved before it signs, and it holds whatever the caller
/// says. The checks against the BASE state (this key is that state's standby; the
/// re-root's `signer_gen` is that state's + 1; the next standby is neither of its
/// signer keys) are only as good as the state the caller gives: the medium cannot
/// tell a true base state from a false one. A tool that drives it says so on its
/// screen. A deployment keeps the standby key in ONE copy, with this record beside it
/// (§4.3): two copies would be two records.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Standby {
    records: StandbyRecords,
}

/// A re-root the standby key has co-signed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StandbySigned {
    /// The re-root.
    pub entry_id: EntryId,
    /// The co-signed entry.
    pub entry: Vec<u8>,
    /// It was signed before: these are the stored bytes, and nothing was signed now.
    pub again: bool,
}

impl Standby {
    /// The medium with what it saved (`StandbyRecords::default()` for a new one).
    pub fn start(records: StandbyRecords) -> Standby {
        Standby { records }
    }

    /// What to write to disk.
    pub fn records(&self) -> &StandbyRecords {
        &self.records
    }

    /// Judges a switch and SAVES its id for its `prev`, without signing: the first half
    /// of [`cosign`](Self::cosign), for a caller that writes
    /// [`records`](Self::records) to disk between the two. `Ok(Some(_))`: the same
    /// body was signed before, and those are its stored bytes.
    pub fn prepare<P: Provider>(
        &mut self,
        p: &P,
        key: &HybridSecret,
        base: &State,
        bytes: &[u8],
    ) -> Result<Option<StandbySigned>, StandbyRefusal> {
        let Ok(mut entry) = SignedEntry::decode(bytes) else {
            return Err(StandbyRefusal::Malformed);
        };
        entry.cosign = None;
        if entry.body.change_type != CHANGE_REROOT {
            return Err(StandbyRefusal::NotReroot);
        }
        let id = entry.body.entry_id(p);
        // The same body again: the SAME stored co-signature, before every other check.
        if let Some(position) = self.records.positions.iter().find(|pos| pos.entry_id == id) {
            return Ok(position.signed.clone().map(|stored| StandbySigned {
                entry_id: id,
                entry: stored,
                again: true,
            }));
        }
        // Never a second re-root for a `prev`: one that is saved counts, signed or not.
        if self
            .records
            .positions
            .iter()
            .any(|pos| pos.prev == entry.body.prev)
        {
            return Err(StandbyRefusal::PrevSigned);
        }
        let Ok(Change::Reroot { state, .. }) = entry.body.change(p) else {
            return Err(StandbyRefusal::Malformed);
        };
        let mine = key.public();
        if &state.signer != mine {
            return Err(StandbyRefusal::NotThisKey);
        }
        if &base.standby != mine {
            return Err(StandbyRefusal::NotStandby);
        }
        if base.signer_gen.checked_add(1) != Some(state.signer_gen) {
            return Err(StandbyRefusal::Gen);
        }
        // The base's standby is the key this re-root makes active, and a state that
        // names one key as both does not decode: only the old active key is left to
        // refuse here.
        if state.standby == base.signer {
            return Err(StandbyRefusal::NextStandby);
        }
        self.records.positions.push(Position {
            prev: entry.body.prev,
            entry_id: id,
            signed: None,
            held_by: None,
            reroot: true,
        });
        Ok(None)
    }

    /// Co-signs a switch with the standby key: a re-root whose state names that key as
    /// active. `base` is the state at the re-root's `prev`, as the caller has it (see
    /// the type's own words on what that is worth). The re-root's id is saved for its
    /// `prev` BEFORE it is signed; a caller that must write that to disk first calls
    /// [`prepare`](Self::prepare), writes, and then this.
    pub fn cosign<P: Provider>(
        &mut self,
        p: &P,
        key: &HybridSecret,
        fresh: &mut dyn FreshBytes,
        base: &State,
        bytes: &[u8],
    ) -> Result<StandbySigned, StandbyRefusal> {
        if let Some(stored) = self.prepare(p, key, base, bytes)? {
            return Ok(stored);
        }
        let mut entry = SignedEntry::decode(bytes).expect("it was judged");
        entry.cosign = None;
        let id = entry.body.entry_id(p);
        let sig = key
            .sign(b"k5r cosign", &entry.cosign_object(), Rnd::fresh(fresh))
            .expect("an entry is co-signed");
        if hybrid_verify(key.public(), b"k5r cosign", &entry.cosign_object(), &sig).is_err() {
            return Err(StandbyRefusal::Signature);
        }
        entry.cosign = Some(sig);
        let signed = entry.encode();
        if let Some(position) = self
            .records
            .positions
            .iter_mut()
            .find(|pos| pos.entry_id == id)
        {
            position.signed = Some(signed.clone());
        }
        Ok(StandbySigned {
            entry_id: id,
            entry: signed,
            again: false,
        })
    }
}
