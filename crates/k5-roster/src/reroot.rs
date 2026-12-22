//! The re-root (§4.3): a machine's verdict on one, the held forms and their holds,
//! vetoes, a signer's objection (§5.4), and what a peer's `HEAD` shows.
//!
//! A [`Machine`] holds the [`Log`] and, beside it, what a re-root needs remembered. It
//! has no clock: the caller says how many seconds of the machine's continuous clock have
//! run ([`Machine::tick`]), gives it each hub's whole `GET_HELD` answer
//! ([`Machine::hub_answer`]), and writes [`Machine::saved`] to disk.
//!
//! Not here: what a re-root does to time (§6.5), suspension notices (§7) and passes
//! (§10). Those modules read the re-root the log holds.

use k5control::entry::{
    Approval, Body, CHANGE_REROOT, CarriedVeto, Change, SignedEntry, TIME_LIMIT,
};
use k5control::objects::{Objection, Pass, Veto};
use k5control::state::{HybridPublic, KEY_RECORD_LEN, Malformed, State};
use k5p_crypto::Provider;

use crate::admit::{Admit, Facts, Listed, admit, pair_lease};
use crate::log::{self, EntryId, Log, Outcome, Why};
use crate::notice::{Noted, Notices, ObjectId, PassRefusal, Unsigned, View};
use crate::time::{Clock, From, Timed};
use k5control::objects::Notice;

/// A key record of an admin list.
pub type KeyRecord = [u8; KEY_RECORD_LEN];

/// The hold of a two-token re-root that names a brand-new signer key (§4.3 step 3).
pub const NEW_SIGNER_HOLD: u64 = 86_400;
/// The most held re-roots: one for each key of an admin list (§4.3).
pub const MAX_HELD: usize = 6;
/// The most vetoes in force: one for each key of an admin list (§4.3).
pub const MAX_VETOES: usize = 6;
/// How many held re-roots dropped for good a machine remembers for one base. Past it
/// the oldest is forgotten: offered again it is judged again, and a veto in force still
/// refuses it.
pub const MAX_DROPPED: usize = 1024;
/// How many refused re-roots a machine remembers having seen, how many it remembers
/// having raised the conflict alarm for since its last re-root, and how many it
/// remembers having had as its last.
pub const MAX_SEEN: usize = 64;

/// Why a re-root is refused. It names the rule for a log line; it is never sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The bytes are not a signed entry, or the re-root's change or state is not well
    /// formed (steps 1 and 4).
    Malformed(Malformed),
    /// Another network's.
    Network,
    /// A held re-root this machine dropped for good.
    Dropped,
    /// A held form approved by a key that a veto in force names.
    Vetoed,
    /// Step 1: its epoch is 2^62 or more, or it is not above every valid entry the
    /// machine holds.
    NotAbove,
    /// Step 2: not one or two approvals in ascending order by keys of the base's admin
    /// list, or one does not verify.
    Approvals,
    /// Step 2: the approvals are no allowed form (its hold is 0, or two recovery keys).
    Form,
    /// Step 2: the recovery key approved it and its state still lists that key.
    RecoveryKeyKept,
    /// Step 3: not co-signed by the base's active or standby signer key, nor (with two
    /// tokens) by a brand-new signer key its own state names as active.
    CoSigner,
    /// Step 4: `state_hash` is not the hash of its state.
    StateHash,
    /// A held re-root by one of its approving keys is held already (or six are).
    KeyHolds,
}

/// Why a veto or an objection is not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotTaken {
    /// The bytes are not one.
    Malformed(Malformed),
    /// Another network's.
    Network,
    /// A veto for a base that is not this machine's.
    Base,
    /// A veto: the vetoing key is not a token of the base's admin list, or the vetoed
    /// key is not in it. An objection: not by the base's active or standby signer key.
    Keys,
    /// The signature does not verify.
    Signature,
    /// Six vetoes are in force already.
    Full,
}

/// One thing a machine did. The order in a list is the order in which it happened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Did {
    /// What the log did with an ordinary entry.
    Log(Outcome),
    /// What was done with a suspension notice or a pass (§7, §10).
    Noted(Noted),
    /// What was done with a heartbeat or a settle (§6).
    Timed(Timed),
    /// The re-root is applied: it is the head and the machine's last re-root.
    Apply(EntryId),
    /// The re-root is held, for this many seconds.
    Hold(EntryId, u64),
    /// The alarm a held re-root shows in the machine's status.
    HeldAlarm(EntryId),
    /// A held re-root is dropped for good.
    Drop(EntryId),
    /// A re-root is refused (`None`: the bytes gave no id).
    Refuse(Option<EntryId>, Refusal),
    /// The re-root conflict alarm, once for each re-root.
    Conflict(EntryId),
    /// A peer's `HEAD` names a re-root whose bytes this machine has not seen: it asks
    /// for them by name.
    Want(EntryId),
    /// The peer did not give those bytes: counted, for the machine's status.
    Unfetched(EntryId),
    /// A veto is in force from now and saved: it is passed on (a hub: to every other
    /// hub at once).
    VetoKept(KeyRecord),
    /// A signer's objection to this held re-root is saved: it is passed on as a veto
    /// is.
    ObjectionKept(EntryId),
    /// A veto or an objection that changes nothing.
    NotTaken(NotTaken),
}

/// What a hub's `HELD_END` came to ([`Machine::held_end`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldEnd {
    /// The answer is whole, and was counted for that hub.
    pub whole: bool,
    /// The named re-roots this machine has never been given: asked for by name.
    pub want: Vec<EntryId>,
    /// What counting it did: a held re-root applied or dropped, and what followed.
    pub did: Vec<Did>,
}

struct Held {
    id: EntryId,
    entry: SignedEntry,
    /// Its approving keys.
    keys: Vec<KeyRecord>,
    /// Its hold, in seconds, and how many of them have run.
    hold: u64,
    ran: u64,
    /// Step 3's hold: two tokens and a brand-new signer key. A signer's objection
    /// drops it; a veto does not.
    new_signer: bool,
    /// The hubs whose whole `GET_HELD` answer came since the hold ended.
    answered: Vec<[u8; 16]>,
}

/// A held re-root as it is saved.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SavedHeld {
    /// The signed entry.
    pub bytes: Vec<u8>,
    /// Its hold, in seconds.
    pub hold: u64,
    /// How many of them have run.
    pub ran: u64,
    /// Whether it is step 3's hold.
    pub new_signer: bool,
}

/// A pass this machine holds as its HOLDER, to present to its targets (§10, "The
/// holder's side"): its bytes, and how many seconds of its `dur` have run on this
/// machine's clock since it took the file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnPass {
    /// The pass.
    pub bytes: Vec<u8>,
    /// How many seconds have run.
    pub ran: u64,
}

/// "It holds at most 16 passes" (§10).
pub const MAX_OWN_PASSES: usize = 16;

/// "At a start it counts 60 seconds against every pass it holds" (§10, draft 109). A
/// save can be 60 seconds old, so with the 60 added a restart never lengthens a hold.
pub const OWN_START_CHARGE: u64 = 60;

/// Why a pass in a file is not taken (§10: "A machine takes a pass from a file only if
/// it is that pass's `holder`").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PassNotTaken {
    /// It does not decode.
    Malformed,
    /// Another network's.
    Network,
    /// This machine is not its holder.
    NotHolder,
    /// It holds this pass already.
    Held,
    /// It holds 16.
    Full,
    /// The holder's own judging refused it (§10, "The holder's side", draft 108): the
    /// step.
    Refused(PassRefusal),
}

/// What a machine writes to disk, and starts from again. A held re-root is saved when
/// it is first received and again every 60 seconds (§4.3); the rest when it changes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Saved {
    /// The log.
    pub log: log::Saved,
    /// The held re-roots, in the order they came.
    pub held: Vec<SavedHeld>,
    /// The veto objects it holds: each for this base, and in force.
    pub vetoes: Vec<Veto>,
    /// The vetoes in force through its last re-root's list (§4.3, draft 46).
    pub carried: Vec<CarriedVeto>,
    /// The objections it holds under this base.
    pub objections: Vec<Objection>,
    /// The held re-roots dropped for good under this base.
    pub dropped: Vec<EntryId>,
    /// The re-roots it has had as its last.
    pub was_last: Vec<EntryId>,
    /// The re-roots it has raised the conflict alarm for.
    pub alarmed: Vec<EntryId>,
    /// The refused re-roots whose bytes it has seen.
    pub seen: Vec<EntryId>,
    /// Every signer key a state it has held named.
    pub signers: Vec<HybridPublic>,
    /// The suspension notices in force (§7).
    pub notices: Vec<Notice>,
    /// The pass ids seen since the last re-root (§10 step 8).
    pub pass_ids: Vec<ObjectId>,
    /// Every `notice_id` it has ever applied a lift for (§3.6).
    pub lifted: Vec<ObjectId>,
    /// The passes it holds as their holder, with how much of each one's time has run
    /// (§10: saved when it takes the file and again every 60 seconds).
    pub own_passes: Vec<OwnPass>,
    /// `top` (§6.3): saved on every change. `None` for a machine that has just joined.
    pub top: Option<u64>,
    /// Whether `top` is an accepted heartbeat's `issued`, not a re-root's `time` (§6.3
    /// rule 7): saved with `top`.
    pub top_heartbeat: bool,
    /// `est`: saved every 60 seconds of the machine's clock, and when a re-root or a
    /// settle sets it. This is its value NOW; the caller keeps the copy it last wrote.
    pub est: Option<u64>,
}

/// One machine: its log, and what it keeps for re-roots.
pub struct Machine {
    log: Log,
    /// This machine's `peer_id` if it is a hub: its own answer never counts (§4.3).
    hub: Option<[u8; 16]>,
    held: Vec<Held>,
    /// The veto objects it holds, each for its base.
    vetoes: Vec<Veto>,
    /// The vetoes its last re-root lists: in force with no object here.
    carried: Vec<CarriedVeto>,
    /// The first valid objection for each key it marks (§5.4, draft 65): at most 5
    /// objects for the admin list's 6 keys. Nothing is counted or forgotten while the
    /// base lasts; emptied when a re-root is applied.
    objections: Vec<Objection>,
    dropped: Vec<EntryId>,
    was_last: Vec<EntryId>,
    alarmed: Vec<EntryId>,
    seen: Vec<EntryId>,
    signers: Vec<HybridPublic>,
    unfetched: u64,
    alarm_repeats: u64,
    /// Suspension notices and passes.
    notices: Notices,
    /// Signer time.
    clock: Clock,
    /// The passes it holds as their holder (§10).
    own_passes: Vec<OwnPass>,
    /// A start has counted its 60 seconds against the passes it holds and the sum is
    /// not on the disk yet: "before it presents anything and before any `admit` is
    /// answered, it adds 60 to the saved time of each pass, saves the sum" (§10, draft
    /// 109). Until [`own_charge_saved`](Self::own_charge_saved) it presents nothing and
    /// its own side is open to nobody.
    own_unsaved: bool,
    /// The ids of passes of its own that it has just let go: their time ran out, or a
    /// re-root was accepted. For the caller, which takes them.
    own_gone: Vec<(ObjectId, bool)>,
}

/// A re-root that passed the four steps.
struct Passed {
    hold: u64,
    new_signer: bool,
    state: State,
    /// The vetoes its change lists.
    vetoes: Vec<CarriedVeto>,
}

/// Adds `id` to a bounded list, forgetting the oldest when it is full.
fn remember(list: &mut Vec<EntryId>, id: EntryId, most: usize) {
    if list.contains(&id) {
        return;
    }
    if list.len() >= most {
        list.remove(0);
    }
    list.push(id);
}

/// A re-root's approving keys: one or two, each a key record, in strictly ascending
/// order (§4.3, "Signatures").
fn approving_keys(entry: &SignedEntry) -> Option<Vec<KeyRecord>> {
    let mut keys = Vec::with_capacity(2);
    for approval in &entry.approvals {
        let Approval::Keyed(record, _) = approval else {
            return None;
        };
        keys.push(*record);
    }
    let ascending = keys.windows(2).all(|pair| pair[0] < pair[1]);
    ((1..=2).contains(&keys.len()) && ascending).then_some(keys)
}

impl Machine {
    /// A machine that holds `chain` (see [`Log::start`]) and nothing else. `hub`: its
    /// own `peer_id` if it is a hub.
    pub fn start<P: Provider>(
        p: &P,
        chain: Vec<SignedEntry>,
        hub: Option<[u8; 16]>,
    ) -> Result<Machine, Why> {
        let log = Log::start(p, chain)?;
        let signers = log.rooted_signers(p);
        Ok(Machine {
            log,
            hub,
            held: Vec::new(),
            vetoes: Vec::new(),
            carried: Vec::new(),
            objections: Vec::new(),
            dropped: Vec::new(),
            was_last: Vec::new(),
            alarmed: Vec::new(),
            seen: Vec::new(),
            signers,
            unfetched: 0,
            alarm_repeats: 0,
            notices: Notices::default(),
            clock: Clock::default(),
            own_passes: Vec::new(),
            own_unsaved: false,
            own_gone: Vec::new(),
        })
    }

    /// What to write to disk.
    pub fn saved(&self) -> Saved {
        Saved {
            log: self.log.saved(),
            held: self
                .held
                .iter()
                .map(|h| SavedHeld {
                    bytes: h.entry.encode(),
                    hold: h.hold,
                    ran: h.ran,
                    new_signer: h.new_signer,
                })
                .collect(),
            vetoes: self.vetoes.clone(),
            carried: self.carried.clone(),
            objections: self.objections.clone(),
            dropped: self.dropped.clone(),
            was_last: self.was_last.clone(),
            alarmed: self.alarmed.clone(),
            seen: self.seen.clone(),
            signers: self.signers.clone(),
            notices: self.notices.in_force().to_vec(),
            pass_ids: self.notices.pass_ids().to_vec(),
            lifted: self.notices.lifted().to_vec(),
            own_passes: self.own_passes.clone(),
            top: self.clock.top(),
            top_heartbeat: self.clock.top_is_a_heartbeat(),
            est: self.clock.est(),
        }
    }

    /// A machine that starts again from what it saved. A hold goes on from where it was
    /// saved: time powered off does not count (§4.3). Hub answers are asked for again.
    pub fn restore<P: Provider>(
        p: &P,
        saved: &Saved,
        hub: Option<[u8; 16]>,
    ) -> Result<Machine, Why> {
        let log = Log::restore(p, &saved.log)?;
        let mut held = Vec::with_capacity(saved.held.len());
        for one in &saved.held {
            let entry = SignedEntry::decode(&one.bytes).map_err(Why::Malformed)?;
            let keys = approving_keys(&entry).ok_or(Why::Approvals)?;
            held.push(Held {
                id: entry.body.entry_id(p),
                entry,
                keys,
                hold: one.hold,
                ran: one.ran.min(one.hold),
                new_signer: one.new_signer,
                answered: Vec::new(),
            });
        }
        // §10 (draft 109): "At a start it counts 60 seconds against every pass it holds
        // ... and deletes a pass whose time has then run". The sum is the caller's to
        // save, and until it is on the disk the passes open nothing.
        let mut own_passes = Vec::with_capacity(saved.own_passes.len());
        let mut own_gone = Vec::new();
        for own in &saved.own_passes {
            let ran = own.ran.saturating_add(OWN_START_CHARGE);
            match Pass::decode(&own.bytes) {
                Ok(pass) if ran < u64::from(pass.dur) => own_passes.push(OwnPass {
                    bytes: own.bytes.clone(),
                    ran,
                }),
                Ok(pass) => own_gone.push((pass.pass_id, false)),
                Err(_) => {}
            }
        }
        Ok(Machine {
            log,
            hub,
            held,
            vetoes: saved.vetoes.clone(),
            carried: saved.carried.clone(),
            objections: saved.objections.clone(),
            dropped: saved.dropped.clone(),
            was_last: saved.was_last.clone(),
            alarmed: saved.alarmed.clone(),
            seen: saved.seen.clone(),
            signers: saved.signers.clone(),
            unfetched: 0,
            alarm_repeats: 0,
            // A restart ends every pass, and kept notices were in memory only.
            notices: Notices::restore(
                saved.notices.clone(),
                saved.pass_ids.clone(),
                saved.lifted.clone(),
            ),
            clock: Clock::restore(saved.top, saved.est, saved.top_heartbeat),
            own_passes,
            own_unsaved: !saved.own_passes.is_empty(),
            own_gone,
        })
    }

    /// The log.
    pub fn log(&self) -> &Log {
        &self.log
    }

    /// A peer's session has ended: what it gave in a walk back that is held in memory
    /// only is dropped (§4.1).
    pub fn peer_gone(&mut self, peer: &[u8; 16]) -> usize {
        self.log.forget_walk(peer)
    }

    /// The re-roots it holds, in the order they came.
    pub fn held(&self) -> Vec<EntryId> {
        self.held.iter().map(|h| h.id).collect()
    }

    /// The signed bytes of a re-root it holds: what it offers a new session and serves
    /// by name (§4.3 "Passed on").
    pub fn held_bytes(&self, id: &EntryId) -> Option<Vec<u8>> {
        self.held
            .iter()
            .find(|h| &h.id == id)
            .map(|h| h.entry.encode())
    }

    /// The held re-roots whose hold has ended and that still wait for the hubs'
    /// answers (§4.3 "When a hold ends"), in the order they came.
    pub fn holds_over(&self) -> Vec<EntryId> {
        self.held
            .iter()
            .filter(|h| h.ran >= h.hold)
            .map(|h| h.id)
            .collect()
    }

    /// The keys vetoed in force here, each once: what a `HELD_END` names (§8.1).
    pub fn vetoed_keys(&self) -> Vec<KeyRecord> {
        let mut keys: Vec<KeyRecord> = Vec::new();
        for (vetoed, _) in self.vetoes_in_force() {
            if !keys.contains(&vetoed) {
                keys.push(vetoed);
            }
        }
        keys
    }

    /// How many seconds until the next hold ends (`None`: none is running).
    pub fn hold_ends_in(&self) -> Option<u64> {
        self.held
            .iter()
            .filter(|h| h.ran < h.hold)
            .map(|h| h.hold - h.ran)
            .min()
    }

    /// Every signer key (active or standby) a state this machine has held named: what a
    /// brand-new signer key must not be (§4.3 step 3).
    pub fn signer_keys(&self) -> &[HybridPublic] {
        &self.signers
    }

    /// Each held re-root, in the order they came, with the seconds left of its hold (0:
    /// its hold has ended and it waits for the hubs' answers): what a machine's status
    /// shows beside the alarm.
    pub fn held_left(&self) -> Vec<(EntryId, u64)> {
        self.held
            .iter()
            .map(|h| (h.id, h.hold.saturating_sub(h.ran)))
            .collect()
    }

    /// The held re-roots it has dropped for good under its base.
    pub fn dropped(&self) -> &[EntryId] {
        &self.dropped
    }

    /// The veto objects it holds, each in force: what it answers `GET_HELD` with,
    /// beside what it holds. (A veto in force only through a re-root's list has no
    /// object here, [`Machine::carried_vetoes`].)
    pub fn vetoes(&self) -> &[Veto] {
        &self.vetoes
    }

    /// The vetoes in force through its last re-root's list (§4.3).
    pub fn carried_vetoes(&self) -> &[CarriedVeto] {
        &self.carried
    }

    /// Every veto in force, as (vetoed, by): those it holds an object for and those
    /// its last re-root lists.
    pub fn vetoes_in_force(&self) -> Vec<(KeyRecord, KeyRecord)> {
        self.carried
            .iter()
            .map(|c| (c.vetoed, c.by))
            .chain(self.vetoes.iter().map(|v| (v.vetoed, v.by)))
            .collect()
    }

    /// The objections it holds (§5.4): what it answers `GET_HELD` with beside the
    /// vetoes, and gives to every new session, while its base lasts.
    pub fn objections(&self) -> &[Objection] {
        &self.objections
    }

    /// The keys objected here (§5.4): what its objections mark, in ascending order. No
    /// re-root naming a brand-new signer key that one of them approves is applied here.
    pub fn objected(&self) -> Vec<KeyRecord> {
        let mut keys: Vec<KeyRecord> = self.objections.iter().flat_map(|o| o.keys).collect();
        keys.sort_unstable();
        keys.dedup();
        keys
    }

    /// Whether a hold is running: the caller's clock has something to time.
    pub fn timing(&self) -> bool {
        self.held.iter().any(|h| h.ran < h.hold) || !self.own_passes.is_empty()
    }

    /// §10, the holder's side: a pass in a file is taken if this machine (`me`) is its
    /// holder and the pass passes its own judging (draft 108): "the file's one message
    /// is a pass that decodes, of this network, with its own `peer_id` as `holder`",
    /// then [`Notices::take_as_holder`]'s steps. "A pass it refuses is neither held nor
    /// presented." The 16 it may hold are "judged with step 8, before any signature".
    /// Returns its id.
    pub fn take_own_pass<P: Provider>(
        &mut self,
        p: &P,
        me: &[u8; 16],
        bytes: &[u8],
    ) -> Result<ObjectId, PassNotTaken> {
        let pass = Pass::decode(bytes).map_err(|_| PassNotTaken::Malformed)?;
        if pass.network_id != self.log.network_id() {
            return Err(PassNotTaken::Network);
        }
        if &pass.holder != me {
            return Err(PassNotTaken::NotHolder);
        }
        if self.own_held().iter().any(|(id, _, _)| id == &pass.pass_id) {
            return Err(PassNotTaken::Held);
        }
        if self.own_passes.len() >= MAX_OWN_PASSES {
            return Err(PassNotTaken::Full);
        }
        let view = View {
            network_id: self.log.network_id(),
            state: self.log.state(),
            epoch: self.log.last_reroot_epoch(),
            base_epoch: self.log.last_reroot_base_epoch(p),
            top: self.clock.top(),
            carried: self.log.carried_removals(),
        };
        let log = &self.log;
        self.notices
            .take_as_holder(p, &view, &|id| log.on_chain(id), &pass)
            .map_err(PassNotTaken::Refused)?;
        self.own_passes.push(OwnPass {
            bytes: bytes.to_vec(),
            ran: 0,
        });
        Ok(pass.pass_id)
    }

    /// The passes it holds as their holder and may use: each one's id, its targets and
    /// its bytes, in the order they were taken. None while a start's 60 seconds are not
    /// on the disk: "before it presents anything and before any `admit` is answered, it
    /// ... saves the sum" (§10, draft 109).
    pub fn own_passes(&self) -> Vec<(ObjectId, Vec<[u8; 16]>, Vec<u8>)> {
        if self.own_unsaved {
            return Vec::new();
        }
        self.own_held()
    }

    /// Whether a start counted its 60 seconds against the passes this machine holds and
    /// the caller has not yet said that the sum is saved. The caller saves
    /// [`saved`](Self::saved) and then calls [`own_charge_saved`](Self::own_charge_saved).
    pub fn own_charge_unsaved(&self) -> bool {
        self.own_unsaved
    }

    /// The caller's word that a save made after the start is on the disk: the passes it
    /// holds may be presented and open its own side from here on.
    pub fn own_charge_saved(&mut self) {
        self.own_unsaved = false;
    }

    /// Every pass it holds as its holder, usable yet or not.
    fn own_held(&self) -> Vec<(ObjectId, Vec<[u8; 16]>, Vec<u8>)> {
        self.own_passes
            .iter()
            .filter_map(|own| {
                Pass::decode(&own.bytes)
                    .ok()
                    .map(|pass| (pass.pass_id, pass.targets, own.bytes.clone()))
            })
            .collect()
    }

    /// The targets of the passes it holds as their holder: its lease state for each is
    /// Passed, on direct paths, "from the moment it takes the pass until it deletes it"
    /// (§10, "The holder's own side is open while it holds the pass", draft 108).
    pub fn own_targets(&self) -> Vec<[u8; 16]> {
        let mut targets: Vec<[u8; 16]> = self
            .own_passes()
            .into_iter()
            .flat_map(|(_, targets, _)| targets)
            .collect();
        targets.sort_unstable();
        targets.dedup();
        targets
    }

    /// The passes of its own that it has let go since this was last asked: the id, and
    /// whether a re-root dropped it (otherwise its time ran out).
    pub fn take_own_gone(&mut self) -> Vec<(ObjectId, bool)> {
        std::mem::take(&mut self.own_gone)
    }

    /// How many re-roots a peer named that nobody gave it, for the machine's status.
    pub fn unfetched(&self) -> u64 {
        self.unfetched
    }

    /// How many alarms were not raised again, for the machine's status: the log's and
    /// the conflict alarms past [`MAX_SEEN`].
    pub fn alarm_repeats(&self) -> u64 {
        self.alarm_repeats + self.log.alarm_repeats()
    }

    /// The members it admits: those of the state at its head, less every one on the
    /// carried-removal list (§4.3).
    pub fn admitted(&self) -> Vec<[u8; 16]> {
        self.log
            .state()
            .members
            .iter()
            .map(|m| m.peer_id)
            .filter(|id| !self.log.carried_removals().contains(id))
            .collect()
    }

    /// Whether a veto in force names one of `keys`.
    pub fn vetoed(&self, keys: &[KeyRecord]) -> bool {
        self.vetoes.iter().any(|v| keys.contains(&v.vetoed))
            || self.carried.iter().any(|c| keys.contains(&c.vetoed))
    }

    /// §4.3's four steps for a re-root against the base. `again`: the check at a hold's
    /// end, of a re-root this machine holds.
    fn judge<P: Provider>(
        &self,
        p: &P,
        entry: &SignedEntry,
        id: &EntryId,
        again: bool,
        cosigned: bool,
        body_only: bool,
    ) -> Result<Passed, Refusal> {
        if entry.body.network_id != self.log.network_id() {
            return Err(Refusal::Network);
        }
        let (state, vetoes) = match entry.body.change(p).map_err(Refusal::Malformed)? {
            Change::Reroot { state, vetoes, .. } => (*state, vetoes),
            _ => return Err(Refusal::Malformed(Malformed::Short)),
        };
        // `body_only`: an approver device is judging a body that nobody has approved
        // yet (§1). Every check that reads the approvals or the co-signature is left
        // out; the others are these same lines, in this order.
        let keys = if body_only {
            Vec::new()
        } else {
            approving_keys(entry).ok_or(Refusal::Approvals)?
        };
        let base = self
            .log
            .base_state(p)
            .expect("the chain it holds was replayed when it started");
        let tokens = keys.iter().filter(|k| matches!(k[0], 1 | 2)).count();
        let recovery = keys.iter().find(|k| k[0] == 3);
        let two_tokens = tokens == 2;
        // A re-root it knows already is refused before anything else is looked at, and
        // raises no alarm whatever else it fails.
        if !again {
            if self.dropped.contains(id) {
                return Err(Refusal::Dropped);
            }
            if !body_only && !two_tokens && self.vetoed(&keys) {
                return Err(Refusal::Vetoed);
            }
        }
        // Step 1. Nothing that is only held stands in the way.
        if entry.body.epoch >= TIME_LIMIT || (entry.body.epoch, *id) <= self.log.highest() {
            return Err(Refusal::NotAbove);
        }
        // Step 2.
        let mut hold = 0;
        if !body_only {
            if keys.iter().any(|k| !base.admin.contains(k))
                || entry.verify_approvals(p, &base.admin).is_err()
            {
                return Err(Refusal::Approvals);
            }
            hold = match (tokens, recovery.is_some(), keys.len()) {
                (2, false, 2) => 0,
                (1, true, 2) => u64::from(base.policy.hold_with_recovery),
                (1, false, 1) => u64::from(base.policy.hold_one),
                (0, true, 1) => u64::from(base.policy.hold_recovery_alone),
                _ => return Err(Refusal::Form),
            };
            if !two_tokens && hold == 0 {
                return Err(Refusal::Form);
            }
            if recovery.is_some_and(|key| state.admin.contains(key)) {
                return Err(Refusal::RecoveryKeyKept);
            }
        }
        // Step 3.
        // A submission the signer is judging carries no co-signature yet: the signer is
        // the base's active key, and signs only if everything else passes.
        let by_the_base = !cosigned
            || entry.verify_cosign(&base.signer).is_ok()
            || entry.verify_cosign(&base.standby).is_ok();
        let new_signer = !by_the_base;
        if new_signer {
            // A key some state it held named is refused; a brand-new one needs two
            // tokens. The re-root's own state names the key as its active signer key.
            if !two_tokens
                || self.signers.contains(&state.signer)
                || entry.verify_cosign(&state.signer).is_err()
            {
                return Err(Refusal::CoSigner);
            }
            // One of its approving keys is objected here: refused as one dropped for
            // good (§5.4), whichever re-root the objection named, and though this one
            // was forgotten from the list of those dropped.
            let objected = self.objected();
            if keys.iter().any(|k| objected.contains(k)) {
                return Err(Refusal::Dropped);
            }
            hold = NEW_SIGNER_HOLD;
        }
        // Step 4. The state was well formed, and `time` within its bound, to be read.
        if state.hash(p) != entry.body.state_hash {
            return Err(Refusal::StateHash);
        }
        Ok(Passed {
            hold,
            new_signer,
            state,
            vetoes,
        })
    }

    /// For the signer (§5.1): §4.3's steps for a re-root that is submitted to it, which
    /// carries no co-signature yet. The seconds it would be held (0: applied at once),
    /// or why it would be refused.
    pub fn judge_submitted_reroot<P: Provider>(
        &self,
        p: &P,
        entry: &SignedEntry,
    ) -> Result<u64, Refusal> {
        let id = entry.body.entry_id(p);
        self.judge(p, entry, &id, false, false, false)
            .map(|passed| passed.hold)
    }

    /// For an approver device (§1): whether this machine would act on a notice with
    /// these fields, signed by the keys beside it, by §7's own list
    /// ([`Notices::judge_unsigned`]). `Ok`: the approvals its target needs.
    pub fn judge_notice_unsigned<P: Provider>(
        &self,
        p: &P,
        notice: &Notice,
    ) -> Result<usize, Unsigned> {
        let view = View {
            network_id: self.log.network_id(),
            state: self.log.state(),
            epoch: self.log.last_reroot_epoch(),
            base_epoch: self.log.last_reroot_base_epoch(p),
            top: self.clock.top(),
            carried: self.log.carried_removals(),
        };
        self.notices.judge_unsigned(&view, notice)
    }

    /// For an approver device (§1): the suspension notices in force here that a re-root
    /// with this epoch, `base_epoch` and state would end (§7), by the same rule this
    /// machine applies when it accepts one.
    pub fn notices_ended_by(&self, epoch: u64, base_epoch: u64, state: &State) -> Vec<Notice> {
        let view = View {
            network_id: self.log.network_id(),
            state,
            epoch,
            base_epoch: Some(base_epoch),
            top: self.clock.top(),
            carried: self.log.carried_removals(),
        };
        self.notices.ended_by(&view).into_iter().cloned().collect()
    }

    /// For an approver device (§1): §4.3's steps for the BODY of a re-root that nobody
    /// has approved yet, as this machine would judge it once it is signed: every check
    /// of [`Machine::give`] that does not read an approval or the co-signature (the
    /// network, a well-formed state and `time`, one it dropped for good, step 1, the
    /// state's hash). So a device never offers for signing what a machine refuses on
    /// its body alone.
    pub fn judge_reroot_body<P: Provider>(&self, p: &P, body: &Body) -> Result<(), Refusal> {
        let entry = SignedEntry {
            body: body.clone(),
            approvals: Vec::new(),
            device_sig: None,
            cosign: None,
        };
        let id = body.entry_id(p);
        self.judge(p, &entry, &id, false, false, true).map(|_| ())
    }

    /// The conflict alarm for `id`, if it was not raised before.
    fn raise(&mut self, id: EntryId, out: &mut Vec<Did>) {
        if self.alarmed.contains(&id) || self.alarmed.len() >= MAX_SEEN {
            self.alarm_repeats += 1;
            return;
        }
        self.alarmed.push(id);
        out.push(Did::Conflict(id));
    }

    /// One signed entry arrives, in a frame or from a file: a re-root is judged here,
    /// any other entry by the log.
    pub fn give<P: Provider>(&mut self, p: &P, bytes: &[u8]) -> Vec<Did> {
        self.give_from(p, bytes, None)
    }

    /// What follows the log taking ordinary entries: the working state moved, so the
    /// notices and passes that it ends, end. An entry that is only kept counts too: a
    /// frozen machine treats whoever it removes as removed (§4.2), and a removal always
    /// overrides a pass (§10).
    fn after_ordinary<P: Provider>(&mut self, p: &P, out: &mut Vec<Did>) {
        if out
            .iter()
            .any(|d| matches!(d, Did::Log(Outcome::Accept(_) | Outcome::Keep(_))))
        {
            let view = View {
                network_id: self.log.network_id(),
                state: self.log.state(),
                epoch: self.log.last_reroot_epoch(),
                base_epoch: self.log.last_reroot_base_epoch(p),
                top: self.clock.top(),
                carried: self.log.carried_removals(),
            };
            out.extend(self.notices.after_entry(&view).into_iter().map(Did::Noted));
        }
    }

    /// The two halves of a `FORK_PROOF` arrive from the peer `from`
    /// ([`Log::give_proof`]). A half that is a re-root is no half of a proof (§4.1: an
    /// ordinary entry on a parent); such a frame is taken as two entries.
    pub fn give_proof<P: Provider>(
        &mut self,
        p: &P,
        first: &[u8],
        second: &[u8],
        from: Option<[u8; 16]>,
    ) -> Vec<Did> {
        let ordinary = |bytes: &[u8]| {
            SignedEntry::decode(bytes).is_ok_and(|e| e.body.change_type != CHANGE_REROOT)
        };
        if !(ordinary(first) && ordinary(second)) {
            let mut out = self.give_from(p, first, from);
            out.extend(self.give_from(p, second, from));
            return out;
        }
        let mut out: Vec<Did> = self
            .log
            .give_proof(p, first, second, from)
            .into_iter()
            .map(Did::Log)
            .collect();
        self.after_ordinary(p, &mut out);
        out
    }

    /// One signed entry arrives in a frame from the peer `from` (`None`: a file). The
    /// peer matters to the walk back's limits only (§4.1).
    pub fn give_from<P: Provider>(
        &mut self,
        p: &P,
        bytes: &[u8],
        from: Option<[u8; 16]>,
    ) -> Vec<Did> {
        self.give_with(p, bytes, from, false)
    }

    /// An entry of a joiner's chain that is AT OR BELOW THE HEAD THE ISSUER NAMED
    /// (§4.3, "a machine that holds no head"): a re-root is judged by all four steps
    /// against the re-root before it, as any is, and then applied without its hold
    /// ("the network has already applied it"). No hold is not no check. The caller
    /// answers for the entry being on that head's path; nothing else may come here.
    pub fn give_below_head<P: Provider>(&mut self, p: &P, bytes: &[u8]) -> Vec<Did> {
        self.give_with(p, bytes, None, true)
    }

    fn give_with<P: Provider>(
        &mut self,
        p: &P,
        bytes: &[u8],
        from: Option<[u8; 16]>,
        unheld: bool,
    ) -> Vec<Did> {
        let entry = match SignedEntry::decode(bytes) {
            Ok(entry) => entry,
            Err(why) => return vec![Did::Refuse(None, Refusal::Malformed(why))],
        };
        if entry.body.change_type != CHANGE_REROOT {
            let mut out: Vec<Did> = self
                .log
                .give_from(p, bytes, from)
                .into_iter()
                .map(Did::Log)
                .collect();
            self.after_ordinary(p, &mut out);
            return out;
        }
        let id = entry.body.entry_id(p);
        // Its own head, a re-root on its chain, or one it is holding: nothing.
        if self.log.holds(&id) || self.held.iter().any(|h| h.id == id) {
            return Vec::new();
        }
        let passed = match self.judge(p, &entry, &id, false, true, false) {
            Ok(passed) => passed,
            Err(why) => {
                let mut out = vec![Did::Refuse(Some(id), why)];
                match why {
                    Refusal::Dropped | Refusal::Network => {}
                    Refusal::Vetoed => {
                        // Properly approved, it is void for good under this base.
                        let approved = self.log.base_state(p).is_ok_and(|base| {
                            approving_keys(&entry)
                                .is_some_and(|keys| keys.iter().all(|k| base.admin.contains(k)))
                                && entry.verify_approvals(p, &base.admin).is_ok()
                        });
                        if approved {
                            remember(&mut self.dropped, id, MAX_DROPPED);
                        }
                    }
                    _ => {
                        remember(&mut self.seen, id, MAX_SEEN);
                        // Above its own last re-root, it cannot be an old one.
                        let own = (self.log.last_reroot_epoch(), self.log.last_reroot());
                        if (entry.body.epoch, id) > own {
                            self.raise(id, &mut out);
                        }
                    }
                }
                return out;
            }
        };
        if passed.hold == 0 || unheld {
            self.apply(id, entry, passed.state, passed.vetoes);
            let mut out = vec![Did::Apply(id)];
            out.extend(self.after_reroot(p));
            return out;
        }
        let keys = approving_keys(&entry).expect("it passed step 2");
        let busy = self
            .held
            .iter()
            .any(|h| h.keys.iter().any(|k| keys.contains(k)));
        if busy || self.held.len() >= MAX_HELD {
            return vec![Did::Refuse(Some(id), Refusal::KeyHolds)];
        }
        self.held.push(Held {
            id,
            entry,
            keys,
            hold: passed.hold,
            ran: 0,
            new_signer: passed.new_signer,
            answered: Vec::new(),
        });
        vec![Did::Hold(id, passed.hold), Did::HeldAlarm(id)]
    }

    /// §4.3, "Then": the log takes the re-root; every other held re-root goes; what was
    /// dropped under the old base is forgotten; the vetoes in force become exactly
    /// those the re-root lists, whatever veto objects the machine holds (every object
    /// it holds is for the old base, and is dropped).
    fn apply(&mut self, id: EntryId, entry: SignedEntry, state: State, vetoes: Vec<CarriedVeto>) {
        remember(&mut self.was_last, self.log.last_reroot(), MAX_SEEN);
        for key in [&state.signer, &state.standby] {
            if !self.signers.contains(key) {
                self.signers.push(key.clone());
            }
        }
        self.vetoes.clear();
        self.carried = vetoes;
        // §5.4 (draft 70): an objection carries to the new base exactly when it is
        // still valid there: the signer key that made it is a signer key of the new
        // base, and both its keys are tokens of it. The object names no base, so each
        // one held is judged again here; the rest are dropped. (Signer keys and the
        // admin list change only at a re-root, so the state at the old head has the old
        // base's.) Its signature was verified under that key when it was taken.
        let (old_signer, old_standby) = {
            let old = self.log.state();
            (old.signer.clone(), old.standby.clone())
        };
        self.objections.retain(|objection| {
            let made_by = if objection.signer_ed == old_signer.ed {
                &old_signer
            } else {
                &old_standby
            };
            (state.signer == *made_by || state.standby == *made_by)
                && objection.keys.iter().all(|k| state.admin.contains(k))
        });
        self.log.reroot(id, entry, state);
        // §10: a holder holds a pass until "it accepts a re-root (step 6 then refuses
        // the pass everywhere)".
        for own in std::mem::take(&mut self.own_passes) {
            if let Ok(pass) = Pass::decode(&own.bytes) {
                self.own_gone.push((pass.pass_id, true));
            }
        }
        self.held.clear();
        self.dropped.clear();
        // The conflict alarms are counted since the last re-root.
        self.alarmed.clear();
    }

    /// `seconds` of the machine's continuous clock have run: every hold counts them,
    /// kept notices age, and passes run down.
    pub fn tick(&mut self, seconds: u64) -> Vec<Did> {
        for held in &mut self.held {
            held.ran = held.ran.saturating_add(seconds).min(held.hold);
        }
        // §10: a holder holds a pass until `dur` seconds of its own clock have run.
        let mut gone = Vec::new();
        self.own_passes.retain_mut(|own| {
            own.ran = own.ran.saturating_add(seconds);
            match Pass::decode(&own.bytes) {
                Ok(pass) if own.ran < u64::from(pass.dur) => true,
                Ok(pass) => {
                    gone.push((pass.pass_id, false));
                    false
                }
                Err(_) => false,
            }
        });
        self.own_gone.extend(gone);
        self.clock.tick(seconds);
        self.log.tick(seconds);
        self.notices
            .tick(seconds)
            .into_iter()
            .map(Did::Noted)
            .collect()
    }

    /// Seconds until the next second at which this machine, with nothing arriving,
    /// has something to do or to say: **everything [`Machine::tick`] does by the clock
    /// alone that its caller acts on.** A caller that is run only when it asks to be
    /// asks for this second; one that does not leaves each of these undone until
    /// something else wakes it.
    ///
    /// - a held re-root's hold ends (§4.3): the hubs are asked what they hold;
    /// - a lease runs out (§6.3 rule 4): data stops;
    /// - **a pass this machine honours ends (§10): its holder is no longer passed;**
    /// - a pass this machine holds runs out (§10): it is presented no more, and saved;
    /// - a kept notice is dropped after 600 seconds (§7);
    /// - an ask of a walk back that was put off can go (§4.1).
    ///
    /// Not here, because nothing is done at that second and the next input finds it
    /// (every input runs the clock first): the 600 seconds of a walk with no step, and
    /// a round's own 60 seconds when no ask waits for it.
    pub fn next_due_in(&self) -> Option<u64> {
        let leases = self
            .log
            .state()
            .leases
            .into_iter()
            .filter_map(|lease| self.clock.lease_ends_in(u64::from(lease)));
        let own = self.own_passes.iter().filter_map(|own| {
            Pass::decode(&own.bytes)
                .ok()
                .map(|pass| u64::from(pass.dur).saturating_sub(own.ran))
        });
        [
            self.hold_ends_in(),
            self.notices.due_in(),
            self.log.ask_due_in(),
        ]
        .into_iter()
        .flatten()
        .chain(leases)
        .chain(own)
        .min()
    }

    /// The asks of a walk back that were put off to a peer's next round and can go
    /// now (§4.1): the peer to ask, and the entry to ask it for by name. Called after
    /// [`Machine::tick`].
    pub fn asks_due(&mut self) -> Vec<([u8; 16], EntryId)> {
        self.log.asks_due()
    }

    /// Seconds until an ask that was put off can go (`None`: nothing waits).
    pub fn ask_due_in(&self) -> Option<u64> {
        self.log.ask_due_in()
    }

    /// What a re-root just applied does to notices and passes (§4.3 "Then", §7, §10).
    fn after_reroot<P: Provider>(&mut self, p: &P) -> Vec<Did> {
        if let Some((time, lower)) = self.log.last_reroot_time(p) {
            self.clock.reroot(time, lower);
        }
        let view = View {
            network_id: self.log.network_id(),
            state: self.log.state(),
            epoch: self.log.last_reroot_epoch(),
            base_epoch: self.log.last_reroot_base_epoch(p),
            top: self.clock.top(),
            carried: self.log.carried_removals(),
        };
        self.notices
            .after_reroot(p, &view)
            .into_iter()
            .map(Did::Noted)
            .collect()
    }

    /// A heartbeat arrives (§6.2) from a machine that is not a hub of this machine's
    /// list, or from a file: it can be accepted, and never counts toward a re-arm.
    pub fn give_heartbeat(&mut self, bytes: &[u8]) -> Vec<Did> {
        self.heartbeat(bytes, From::Other)
    }

    /// A heartbeat arrives on this machine's session with `hub` (§6.2, and §6.3 rule
    /// 7: after a start, the one it already holds from more than half of its hubs
    /// re-arms it). On [`Timed::Rearm`] the caller saves `est` before the lease is used.
    pub fn give_heartbeat_from_hub(&mut self, bytes: &[u8], hub: &[u8; 16]) -> Vec<Did> {
        self.heartbeat(bytes, From::Hub(hub))
    }

    fn heartbeat(&mut self, bytes: &[u8], from: From<'_>) -> Vec<Did> {
        let log = &self.log;
        let did = self.clock.give(
            &log.network_id(),
            log.state(),
            log.last_reroot_epoch(),
            &|id| log.on_chain(id).is_some(),
            bytes,
            from,
            self.hub.is_none(),
        );
        vec![Did::Timed(did)]
    }

    /// Whether the machine was re-armed since its start (§6.3 rule 7), with no
    /// heartbeat accepted and no re-root applied after it.
    pub fn rearmed(&self) -> bool {
        self.clock.rearmed()
    }

    /// The operator runs `k5net time settle` and confirms (§6.3).
    pub fn settle(&mut self) -> Vec<Did> {
        vec![Did::Timed(self.clock.settle())]
    }

    /// `top` and `est` (§6.3); `None` for a machine that has just joined.
    pub fn time(&self) -> (Option<u64>, Option<u64>) {
        (self.clock.top(), self.clock.est())
    }

    /// Whether a lease of `seconds` holds (§6.3 rule 4).
    pub fn lease_holds(&self, seconds: u64) -> bool {
        self.clock.lease_holds(seconds)
    }

    /// A suspension notice arrives on a session (`None`: imported from a file).
    pub fn give_notice<P: Provider>(
        &mut self,
        p: &P,
        bytes: &[u8],
        session: Option<u64>,
    ) -> Vec<Did> {
        let view = View {
            network_id: self.log.network_id(),
            state: self.log.state(),
            epoch: self.log.last_reroot_epoch(),
            base_epoch: self.log.last_reroot_base_epoch(p),
            top: self.clock.top(),
            carried: self.log.carried_removals(),
        };
        self.notices
            .give(p, &view, bytes, session)
            .into_iter()
            .map(Did::Noted)
            .collect()
    }

    /// A pass arrives in a `PASS` frame on a session with `session_peer`; `me` is this
    /// machine's own `peer_id`. The caller has fetched the entries up to the pass's
    /// `head` first, if it lacked them (§10 step 2).
    pub fn give_pass<P: Provider>(
        &mut self,
        p: &P,
        me: &[u8; 16],
        bytes: &[u8],
        session_peer: &[u8; 16],
    ) -> Vec<Did> {
        let view = View {
            network_id: self.log.network_id(),
            state: self.log.state(),
            epoch: self.log.last_reroot_epoch(),
            base_epoch: self.log.last_reroot_base_epoch(p),
            top: self.clock.top(),
            carried: self.log.carried_removals(),
        };
        let log = &self.log;
        self.notices
            .give_pass(p, &view, &|id| log.on_chain(id), me, bytes, session_peer)
            .into_iter()
            .map(Did::Noted)
            .collect()
    }

    /// The suspension notices in force: for the machine's status and every new session.
    pub fn notices(&self) -> &[Notice] {
        self.notices.in_force()
    }

    /// The holders whose pass is honoured now.
    pub fn passed(&self) -> Vec<[u8; 16]> {
        self.notices.passed()
    }

    /// The passes honoured now, by `pass_id`.
    pub fn passes(&self) -> Vec<ObjectId> {
        self.notices.honoured()
    }

    /// Whether a pass with this `pass_id` has been accepted here: such a pass is dropped
    /// before any signature is verified (§10 step 8).
    pub fn pass_seen(&self, id: &ObjectId) -> bool {
        self.notices.pass_ids().contains(id)
    }

    /// The notices kept for a re-root not seen yet: in memory only, lost by a restart.
    pub fn kept_notices(&self) -> Vec<ObjectId> {
        self.notices.kept()
    }

    /// Every peer this machine admits on no path: those its working state lists as
    /// removed, those on the carried-removal list, and those suspended.
    pub fn out(&self) -> Vec<[u8; 16]> {
        let mut out: Vec<[u8; 16]> = self.log.state().removed.clone();
        out.extend_from_slice(self.log.carried_removals());
        out.extend(self.notices.suspended());
        out.sort_unstable();
        out.dedup();
        out
    }

    /// `admit(peer, kind of path)` (§6.3 rules 4 to 6, §6.4): what this machine (`me`)
    /// lets that peer have now. Its own role is "the one its working state lists for
    /// it" (rule 4, draft 108).
    pub fn admit(&self, me: &[u8; 16], peer: &[u8; 16]) -> Admit {
        let state = self.log.state();
        let own_role = state
            .members
            .iter()
            .find(|m| &m.peer_id == me)
            .map(|m| m.role);
        let listed = if state.hubs.iter().any(|h| &h.peer_id == peer) {
            Some(Listed::Hub)
        } else {
            state
                .members
                .iter()
                .find(|m| &m.peer_id == peer)
                .map(|m| Listed::Member(m.role))
        };
        let holds = |seconds: u32| self.clock.lease_holds(u64::from(seconds));
        admit(&Facts {
            listed,
            removed: state.removed.contains(peer) || self.log.carried_removals().contains(peer),
            suspended: self.notices.suspended().contains(peer),
            // Passed, at a target and at the holder (§6.4, §10).
            passed: self.notices.passed().contains(peer) || self.own_targets().contains(peer),
            i_am_hub: self.hub.is_some(),
            // The direct-path lease is the pair's: the smaller of the two roles' (rule
            // 4; roles 1 to 5 are the first five values). The relayed-path lease is
            // the sixth (§3.5).
            direct_lease: match listed {
                Some(Listed::Member(role)) => {
                    pair_lease(&state.leases, role, own_role).is_some_and(holds)
                }
                _ => false,
            },
            relayed_lease: holds(state.leases[5]),
        })
    }

    /// [`Machine::admit`] for every member and hub its working state lists, in
    /// ascending order of `peer_id`. (Anyone else is [`Admit::No`].) Compare two of
    /// these with [`crate::admit::changes`] to act only on what changed.
    pub fn admissions(&self, me: &[u8; 16]) -> Vec<([u8; 16], Admit)> {
        let state = self.log.state();
        let mut out: Vec<([u8; 16], Admit)> = state
            .hubs
            .iter()
            .map(|h| h.peer_id)
            .chain(state.members.iter().map(|m| m.peer_id))
            .map(|peer| (peer, self.admit(me, &peer)))
            .collect();
        out.sort_unstable_by_key(|(peer, _)| *peer);
        out
    }

    /// A veto arrives: in a frame, a file, or a hub's answer.
    pub fn give_veto<P: Provider>(&mut self, p: &P, bytes: &[u8]) -> Vec<Did> {
        let not = |why| vec![Did::NotTaken(why)];
        let veto = match Veto::decode(bytes) {
            Ok(veto) => veto,
            Err(why) => return not(NotTaken::Malformed(why)),
        };
        if veto.network_id != self.log.network_id() {
            return not(NotTaken::Network);
        }
        if veto.base != self.log.last_reroot() {
            return not(NotTaken::Base);
        }
        let base = self
            .log
            .base_state(p)
            .expect("the chain it holds was replayed when it started");
        if !matches!(veto.by[0], 1 | 2)
            || veto.by == veto.vetoed
            || !base.admin.contains(&veto.by)
            || !base.admin.contains(&veto.vetoed)
        {
            return not(NotTaken::Keys);
        }
        // What is cheap first (§8.2): a veto it already holds is dropped before any
        // signature is verified.
        if self
            .vetoes
            .iter()
            .any(|v| v.vetoed == veto.vetoed && v.by == veto.by)
        {
            return Vec::new();
        }
        if veto.verify(p).is_err() {
            return not(NotTaken::Signature);
        }
        // The first valid veto in force for a key is the one saved; a key vetoed
        // through the re-root's list is in force already.
        if self.vetoed(&[veto.vetoed]) {
            return Vec::new();
        }
        if self.vetoes.len() + self.carried.len() >= MAX_VETOES {
            return not(NotTaken::Full);
        }
        let vetoed = veto.vetoed;
        self.vetoes.push(veto);
        let mut out = vec![Did::VetoKept(vetoed)];
        // Step 2's holds only: a two-token re-root's approvals count as before.
        let mut at = 0;
        while at < self.held.len() {
            if !self.held[at].new_signer && self.held[at].keys.contains(&vetoed) {
                let gone = self.held.remove(at);
                remember(&mut self.dropped, gone.id, MAX_DROPPED);
                out.push(Did::Drop(gone.id));
            } else {
                at += 1;
            }
        }
        out
    }

    /// A signer's objection (§5.4, version 2) arrives, by the base's active or standby
    /// signer key: it marks its two keys, which must be tokens of the base's admin list.
    /// The first valid one for each key it marks is saved; every re-root held for a
    /// brand-new signer key that a marked key approves is dropped for good, and one that
    /// arrives later is refused. Nothing about `entry_id` is checked.
    pub fn give_objection<P: Provider>(&mut self, p: &P, bytes: &[u8]) -> Vec<Did> {
        let not = |why| vec![Did::NotTaken(why)];
        let objection = match Objection::decode(bytes) {
            Ok(objection) => objection,
            Err(why) => return not(NotTaken::Malformed(why)),
        };
        if objection.network_id != self.log.network_id() {
            return not(NotTaken::Network);
        }
        let base = self
            .log
            .base_state(p)
            .expect("the chain it holds was replayed when it started");
        let signer = if objection.signer_ed == base.signer.ed {
            &base.signer
        } else if objection.signer_ed == base.standby.ed {
            &base.standby
        } else {
            return not(NotTaken::Keys);
        };
        // Both keys are tokens of the base's admin list (step 3's form is two tokens).
        if objection
            .keys
            .iter()
            .any(|k| !matches!(k[0], 1 | 2) || !base.admin.contains(k))
        {
            return not(NotTaken::Keys);
        }
        // What is cheap first (§8.2): one both of whose keys are objected here already
        // is dropped before any signature is verified.
        let marked = self.objected();
        if objection.keys.iter().all(|k| marked.contains(k)) {
            return Vec::new();
        }
        if objection.verify(signer).is_err() {
            return not(NotTaken::Signature);
        }
        let keys = objection.keys;
        let mut out = vec![Did::ObjectionKept(objection.entry_id)];
        self.objections.push(objection);
        let mut at = 0;
        while at < self.held.len() {
            let held = &self.held[at];
            if held.new_signer && held.keys.iter().any(|k| keys.contains(k)) {
                let gone = self.held.remove(at);
                remember(&mut self.dropped, gone.id, MAX_DROPPED);
                out.push(Did::Drop(gone.id));
            } else {
                at += 1;
            }
        }
        out
    }

    /// One hub's whole `GET_HELD` answer: the vetoes and the objections in it. (A held
    /// re-root in it is given with [`give`](Self::give).) It counts for every held
    /// re-root whose hold has ended.
    ///
    /// A held re-root whose hold has ended is judged again, and applied, once whole
    /// answers since then, with this machine itself if it is a hub of the list, make
    /// more than half of the hub list of the state at the machine's head (§4.3, draft
    /// 61: a hub counts what it holds itself as one whole answer).
    pub fn hub_answer<P: Provider>(
        &mut self,
        p: &P,
        hub: &[u8; 16],
        vetoes: &[Vec<u8>],
        objections: &[Vec<u8>],
    ) -> Vec<Did> {
        let mut out = Vec::new();
        for veto in vetoes {
            out.extend(self.give_veto(p, veto));
        }
        for objection in objections {
            out.extend(self.give_objection(p, objection));
        }
        out.extend(self.count_answer(p, hub, None));
        out
    }

    /// The hubs of the list at the head other than this machine.
    fn other_hubs(&self) -> Vec<[u8; 16]> {
        self.log
            .state()
            .hubs
            .iter()
            .map(|h| h.peer_id)
            .filter(|h| Some(h) != self.hub.as_ref())
            .collect()
    }

    /// A whole answer of `hub` is counted: for the held re-roots in `counts_for` whose
    /// hold has ended (`None`: for every one whose hold has ended), and whatever is
    /// ready then is applied.
    fn count_answer<P: Provider>(
        &mut self,
        p: &P,
        hub: &[u8; 16],
        counts_for: Option<&[EntryId]>,
    ) -> Vec<Did> {
        if !self.other_hubs().contains(hub) {
            return Vec::new();
        }
        for held in &mut self.held {
            if held.ran >= held.hold
                && counts_for.is_none_or(|ids| ids.contains(&held.id))
                && !held.answered.contains(hub)
            {
                held.answered.push(*hub);
            }
        }
        self.holds_ready(p)
    }

    /// Applies (or drops, if it no longer passes) every held re-root whose hold has
    /// ended and whose whole answers, with this machine itself if it is a hub of the
    /// list, are more than half of the hub list (§4.3 "When a hold ends"). With two
    /// hubs a hub needs the other one; with three, one other; a network's only hub
    /// needs nobody, so its caller asks this when a hold ends.
    pub fn holds_ready<P: Provider>(&mut self, p: &P) -> Vec<Did> {
        let mut out = Vec::new();
        let others = self.other_hubs();
        let list = self.log.state().hubs.len();
        // This machine, if it is a hub of the list: what it holds is one whole answer.
        let mine = list - others.len();
        loop {
            let ready = self.held.iter().position(|h| {
                h.ran >= h.hold
                    && (h.answered.iter().filter(|a| others.contains(a)).count() + mine) * 2 > list
            });
            let Some(at) = ready else {
                return out;
            };
            let held = self.held.remove(at);
            match self.judge(p, &held.entry, &held.id, true, true, false) {
                Ok(passed) => {
                    self.apply(held.id, held.entry, passed.state, passed.vetoes);
                    out.push(Did::Apply(held.id));
                    out.extend(self.after_reroot(p));
                    return out;
                }
                Err(_) => {
                    remember(&mut self.dropped, held.id, MAX_DROPPED);
                    out.push(Did::Drop(held.id));
                }
            }
        }
    }

    /// Whether `hub`'s whole answer has been counted for every held re-root whose hold
    /// has ended: it is asked no more until another hold ends.
    pub fn hub_counted(&self, hub: &[u8; 16]) -> bool {
        self.held
            .iter()
            .filter(|h| h.ran >= h.hold)
            .all(|h| h.answered.contains(hub))
    }

    /// A hub's `HELD_END` has arrived for a `GET_HELD` this machine sent since a hold
    /// ended (§4.3 "When a hold ends", drafts 59 and 60): what it names, and `given`,
    /// the named re-roots the caller has given this machine since it asked, whatever
    /// became of them.
    ///
    /// The answer is whole when, the hub's `base` being this machine's own, every named
    /// key is vetoed in force here, no named objected key approves a re-root held here
    /// under step 3's hold (the objection, once it comes, drops that re-root), and every
    /// named re-root is held, applied, or was given and refused or dropped. With another
    /// base nothing named binds. A whole answer is counted for that hub, for the held
    /// re-roots in `counts_for`: those whose hold had ended when the ask it answers was
    /// sent (§4.3, draft 61: "after the hold ended" is for each held re-root by itself).
    /// One that is not whole counts for nothing, and `want` lists the named re-roots it
    /// has never been given, to ask for by name.
    #[allow(clippy::too_many_arguments)]
    pub fn held_end<P: Provider>(
        &mut self,
        p: &P,
        hub: &[u8; 16],
        base: &EntryId,
        vetoes: &[KeyRecord],
        objected: &[KeyRecord],
        held: &[EntryId],
        given: &[EntryId],
        counts_for: &[EntryId],
    ) -> HeldEnd {
        let mut want = Vec::new();
        let mut whole = true;
        if base == &self.log.last_reroot() {
            whole = vetoes.iter().all(|key| self.vetoed(&[*key]));
            // A named objected key binds only when it approves a re-root held here
            // under step 3's hold; then it must be objected here, and it is not, or the
            // re-root would have been dropped.
            let here = self.objected();
            if self.held.iter().any(|h| {
                h.new_signer
                    && h.keys
                        .iter()
                        .any(|k| objected.contains(k) && !here.contains(k))
            }) {
                whole = false;
            }
            for id in held {
                let had = self.log.holds(id)
                    || self.was_last.contains(id)
                    || self.held.iter().any(|h| &h.id == id)
                    || self.seen.contains(id)
                    || self.dropped.contains(id)
                    || given.contains(id);
                if !had {
                    whole = false;
                    want.push(*id);
                }
            }
        }
        let did = if whole {
            self.count_answer(p, hub, Some(counts_for))
        } else {
            Vec::new()
        };
        HeldEnd { whole, want, did }
    }

    /// A peer's `HEAD` names `id` as the peer's last re-root (§8.1).
    ///
    /// Its own last, one it has had as its last, one on its chain, or one it holds:
    /// nothing. One whose bytes it has seen and refused: the conflict alarm, once for
    /// each re-root. One it has not seen: it asks for the bytes; the caller gives them
    /// ([`give`](Self::give)) and calls this again, or says they did not come
    /// ([`not_fetched`](Self::not_fetched)).
    pub fn peer_last_reroot(&mut self, id: &EntryId) -> Vec<Did> {
        if self.log.holds(id) || self.was_last.contains(id) || self.held.iter().any(|h| &h.id == id)
        {
            return Vec::new();
        }
        if self.seen.contains(id) || self.dropped.contains(id) {
            let mut out = Vec::new();
            self.raise(*id, &mut out);
            return out;
        }
        vec![Did::Want(*id)]
    }

    /// The peer that named `id` did not give its bytes.
    pub fn not_fetched(&mut self, id: &EntryId) -> Vec<Did> {
        self.unfetched += 1;
        vec![Did::Unfetched(*id)]
    }
}
