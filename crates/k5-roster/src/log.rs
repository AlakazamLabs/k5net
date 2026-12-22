//! The log (§2.4, §4.1, §4.2): the chain a machine holds, the entries it keeps beside
//! it, fork proofs and the freeze.
//!
//! A machine holds its chain as signed entries and one state, the head's. The state at
//! any other place is rebuilt by replaying the changes from the nearest birth or re-root
//! below it: a state can be megabytes, so one is not kept per entry.
//!
//! Re-roots are judged in [`crate::reroot`], which holds a `Log`: one given to
//! [`Log::give`] itself is refused.

use k5control::apply::{Refused, apply};
use k5control::entry::{Approval, CHANGE_REROOT, Change, SignedEntry};
use k5control::state::{HybridPublic, Malformed, State};
use k5p_crypto::Provider;

/// An `entry_id`.
pub type EntryId = [u8; 32];

/// The most bodies a machine keeps for one position: its parent (§4.1). One proof is
/// enough.
pub const MAX_BODIES: usize = 2;
/// The most branches it keeps above its last re-root (§4.1).
pub const MAX_BRANCHES: usize = 8;
/// The most entries it keeps on one branch: the first 4,096 (§4.1).
pub const MAX_BRANCH: usize = 4096;

/// The most steps of a walk back in one round with one peer (§4.1).
pub const MAX_WALK_STEPS: u32 = 64;
/// One round for each peer in this many seconds.
pub const WALK_ROUND_SECONDS: u64 = 60;
/// The most entries fetched in a walk that are held in memory for one peer.
pub const MAX_WALK_PEER: usize = 256;
/// A walk with a peer that takes no step for this many seconds has ended without a
/// proof: what that peer gave in it is dropped.
pub const WALK_IDLE_SECONDS: u64 = 600;
/// How many peers' rounds are tracked at once; past it a new peer waits for a round.
pub const MAX_WALKERS: usize = 1024;

/// How many ninth branches a machine remembers having raised an alarm for.
pub const MAX_ALARMED: usize = 64;

/// A limit on what is kept (§4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Limit {
    /// Two bodies are held for that position already.
    Bodies,
    /// Eight branches are held already.
    Branches,
    /// That branch holds 4,096 entries already.
    BranchLength,
    /// A walk back never goes below the machine's last re-root: this entry's parent is
    /// not held and its epoch is not above that re-root's.
    BelowReroot,
    /// 256 entries fetched in a walk are held in memory for that peer already.
    WalkPeer,
}

/// Why an entry is refused. It names the rule for a log line; it is never sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// The bytes are not a signed entry, or its change is not well formed.
    Malformed(Malformed),
    /// Its `network_id` is not this network's.
    Network,
    /// Its epoch is not its parent's + 1.
    Epoch,
    /// Its approvals are not the ones §2.3 requires at its parent, or one does not
    /// verify.
    Approvals,
    /// A binding without its machine's device signature, or one that does not verify;
    /// or a device signature on another change.
    DeviceSignature,
    /// No co-signature, or not by the active signer key.
    CoSignature,
    /// The change does not apply to the state at its parent.
    Change(Refused),
    /// `state_hash` is not the hash of the state the change gives.
    StateHash,
    /// A birth, or a re-root (not judged in this module yet).
    NotOrdinary,
}

/// One thing a machine did with what it was given. The order in a list is the order
/// in which it happened.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// It holds this entry already: nothing happens.
    Held(EntryId),
    /// The entry became the head.
    Accept(EntryId),
    /// The entry is kept beside the chain.
    Keep(EntryId),
    /// The entry is refused and not held (`None`: the bytes gave no id).
    Reject(Option<EntryId>, Why),
    /// It asks a peer for this entry by name (the walk back).
    Want(EntryId),
    /// It would ask for this entry, and the round's 64 steps with that peer are used:
    /// it asks in that peer's next round.
    WantLater(EntryId),
    /// It holds a fork proof that counts, on this parent: frozen from now.
    Freeze(EntryId),
    /// It holds a fork proof on this parent, which is below its last re-root: an alarm
    /// and nothing else.
    OldProof(EntryId),
    /// A valid entry it does not keep, for a limit of §4.1.
    NotKept(EntryId, Limit),
    /// An alarm in its status: a ninth branch, or a branch past 4,096 entries. Raised
    /// once for each cause: once for a branch that runs past its length, once for each
    /// new ninth branch. A repeat is counted ([`Log::alarm_repeats`]) and not raised
    /// again, so a flood cannot fill the log.
    Alarm(Limit),
}

struct Link {
    id: EntryId,
    entry: SignedEntry,
}

struct Kept {
    id: EntryId,
    entry: SignedEntry,
    /// It passed §2.4 steps 2 to 4 against the state at its parent, which is held.
    valid: bool,
    /// The first entry of its branch: the kept entry whose parent is on the chain
    /// (itself, for that entry). Known once it is valid.
    root: Option<EntryId>,
    /// An alarm was raised for this branch's length (kept on its first entry).
    alarmed: bool,
    /// Who gave it, while it is held in memory only (`None`: a file, or no peer said).
    from: Option<[u8; 16]>,
    /// It also keeps step 1's epoch rule, and so does everything under it down to the
    /// chain: it is a valid ENTRY, not only half of a fork proof. Only such an entry
    /// counts for a re-root's step 1 and for who is removed (§4.2, §4.3).
    in_order: bool,
}

/// One machine's log.
pub struct Log {
    network_id: [u8; 32],
    /// Entry 0 first, the head last.
    chain: Vec<Link>,
    /// The place in `chain` of the last re-root (0 if there is none).
    base: usize,
    /// The state at the head.
    state: State,
    /// Entries held beside the chain, in the order they came.
    kept: Vec<Kept>,
    /// The parent of the fork proof that froze it.
    frozen: Option<EntryId>,
    /// The ninth branches an alarm was raised for (the entries that would have begun
    /// them), at most [`MAX_ALARMED`]; past that every one counts as a repeat.
    ninth: Vec<EntryId>,
    /// Alarms not raised again because their cause was already shown.
    alarm_repeats: u64,
    /// The state at the kept entry judged last, with its epoch: the next entry of a
    /// long branch is judged against it without replaying the branch.
    tip: std::cell::RefCell<Option<(EntryId, State, u64)>>,
    /// The carried-removal list (§4.3): every `peer_id` that a valid entry this machine
    /// ever held removed, or whose device key such an entry replaced. It never shrinks.
    carried: Vec<[u8; 16]>,
    /// The walk's rounds: for each peer, the steps asked in its round and the round's
    /// age in seconds. Not saved.
    rounds: Vec<(Option<[u8; 16]>, u32, u64)>,
    /// The peers with an ask put off to their next round (§4.1), in the order the
    /// first was put off. At most [`MAX_WALKERS`].
    put_off: Vec<[u8; 16]>,
    /// For each peer with entries held in memory only: the seconds since it last gave
    /// one. Not saved.
    idle: Vec<(Option<[u8; 16]>, u64)>,
}

/// What a machine writes to disk of its log, and starts from again.
///
/// Entries kept in a walk back whose parent is not held yet are in memory only (§4.1)
/// and are not in it: a restart loses them, and the walk begins again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Saved {
    /// The chain's signed entries, entry 0 first.
    pub chain: Vec<Vec<u8>>,
    /// The judged entries kept beside the chain, in the order they came.
    pub kept: Vec<Vec<u8>>,
    /// The parent of the fork proof that froze it, if it is frozen.
    pub frozen: Option<EntryId>,
    /// The carried-removal list (§4.3).
    pub carried: Vec<[u8; 16]>,
}

/// How many token approvals §2.3 requires for `change` at a parent with `state`.
pub fn tokens_needed(state: &State, change: &Change) -> usize {
    let routine = usize::from(state.policy.routine_need);
    match change {
        Change::Binding { .. } => 0,
        Change::AddMember(_) | Change::SetRules(_) | Change::SetLeases(_) => routine,
        Change::Remove(id) => {
            let hub = state.hubs.iter().any(|h| &h.peer_id == id);
            let guarded = state
                .members
                .iter()
                .any(|m| &m.peer_id == id && matches!(m.role, 1 | 5));
            if hub || guarded {
                2
            } else {
                usize::from(state.policy.remove_need)
            }
        }
        Change::ReplaceMemberKey(..)
        | Change::ReplaceHubKey(..)
        | Change::SetHub(_)
        | Change::Reinstate(_) => 2,
        // Not ordinary: refused before this is asked.
        Change::Birth(_) | Change::Reroot { .. } => usize::MAX,
    }
}

/// The device key of a member or hub of `state`.
fn device_of<'a>(state: &'a State, id: &[u8; 16]) -> Option<&'a HybridPublic> {
    state
        .members
        .iter()
        .find(|m| &m.peer_id == id)
        .map(|m| &m.device)
        .or_else(|| {
            state
                .hubs
                .iter()
                .find(|h| &h.peer_id == id)
                .map(|h| &h.device)
        })
}

/// §2.4 steps 1 (the epoch, if `epoch_rule`) to 4 for `entry` against the state at its parent. The state
/// it gives, or why it gives none. The co-signature is the caller's to have checked.
fn check<P: Provider>(
    p: &P,
    parent: &State,
    parent_epoch: u64,
    entry: &SignedEntry,
    epoch_rule: bool,
) -> Result<State, Why> {
    // Step 1's epoch rule is for an entry that would become the head. A fork proof's
    // half is held to steps 2 to 4 only (§4.1): two co-signed bodies on one parent are
    // a proof whatever their epochs.
    if epoch_rule && entry.body.epoch != parent_epoch + 1 {
        return Err(Why::Epoch);
    }
    let change = entry.body.change(p).map_err(Why::Malformed)?;
    if matches!(change, Change::Birth(_) | Change::Reroot { .. }) {
        return Err(Why::NotOrdinary);
    }
    // Exactly as many approvals as the rule requires, each by a token of the admin
    // list at the parent (never the recovery key), by its place in that list.
    if entry.approvals.len() != tokens_needed(parent, &change) {
        return Err(Why::Approvals);
    }
    for approval in &entry.approvals {
        let Approval::Indexed(index, _) = approval else {
            return Err(Why::Approvals);
        };
        match parent.admin.get(usize::from(*index)) {
            Some(record) if matches!(record[0], 1 | 2) => {}
            _ => return Err(Why::Approvals),
        }
    }
    entry
        .verify_approvals(p, &parent.admin)
        .map_err(|_| Why::Approvals)?;
    match &change {
        Change::Binding { peer_id, .. } => {
            let device = device_of(parent, peer_id).ok_or(Why::Change(Refused::Unknown))?;
            entry
                .verify_device(device)
                .map_err(|_| Why::DeviceSignature)?;
        }
        _ if entry.device_sig.is_some() => return Err(Why::DeviceSignature),
        _ => {}
    }
    let state = apply(p, parent, &change).map_err(Why::Change)?;
    if state.hash(p) != entry.body.state_hash {
        return Err(Why::StateHash);
    }
    Ok(state)
}

/// Judges entry 0, the network's birth, WHOLE (control §2.1, §2.2, §2.3 row `0x00`,
/// §3.2): "Entry 0 has approvals by every token key it lists and a co-signature by the
/// signer key it lists." The state it founds, or why it founds none.
///
/// - its `network_id` and its `prev` are zeros and its epoch is 0;
/// - its change is a birth whose state is well formed, with `gen` 1, and `state_hash`
///   is that state's hash;
/// - it has exactly one approval for each token key (`alg 1` or `2`) of the admin list
///   it carries, by that key's place in the list, and each verifies over this body (the
///   recovery key is no token and approves nothing);
/// - it has no device signature;
/// - its co-signature verifies under the ACTIVE signer key it lists.
///
/// The network's id authenticates the BODY of entry 0 to a machine that was given the
/// id (a joiner, from its join line). It says nothing of the signatures, and a machine
/// that takes an entry 0 from a file was given no id at all: so every way a machine
/// comes to hold an entry 0 goes through this ([`Log::start`] calls it), and a tool
/// that founds or shows a network calls it too.
pub fn judge_birth<P: Provider>(p: &P, entry: &SignedEntry) -> Result<State, Why> {
    let body = &entry.body;
    if body.network_id != [0; 32] {
        return Err(Why::Network);
    }
    if body.prev != [0; 32] || body.epoch != 0 {
        return Err(Why::Epoch);
    }
    let Change::Birth(state) = body.change(p).map_err(Why::Malformed)? else {
        return Err(Why::NotOrdinary);
    };
    state
        .well_formed(p)
        .map_err(|e| Why::Change(Refused::State(e)))?;
    if state.signer_gen != 1 {
        return Err(Why::Change(Refused::Unknown));
    }
    if state.hash(p) != body.state_hash {
        return Err(Why::StateHash);
    }
    // One approval for each listed token, by its place in the list.
    let tokens: Vec<u8> = state
        .admin
        .iter()
        .enumerate()
        .filter(|(_, record)| matches!(record[0], 1 | 2))
        .map(|(at, _)| at as u8)
        .collect();
    let approved: Vec<u8> = entry
        .approvals
        .iter()
        .filter_map(|approval| match approval {
            Approval::Indexed(index, _) => Some(*index),
            Approval::Keyed(..) => None,
        })
        .collect();
    if approved.len() != entry.approvals.len() || approved != tokens {
        return Err(Why::Approvals);
    }
    entry
        .verify_approvals(p, &state.admin)
        .map_err(|_| Why::Approvals)?;
    if entry.device_sig.is_some() {
        return Err(Why::DeviceSignature);
    }
    entry
        .verify_cosign(&state.signer)
        .map_err(|_| Why::CoSignature)?;
    Ok(*state)
}

impl Log {
    /// A machine that holds `chain`: entry 0 first, each entry on the one before, as it
    /// was saved. The chain above entry 0 is replayed, not judged again: what is on
    /// disk was accepted when it was written. **Entry 0 is judged whole, every time**
    /// ([`judge_birth`]): it is the one entry a machine may hold that it never
    /// accepted from anyone (a tool wrote its first disk; a joiner was given it first of
    /// all), and four signatures at a start cost nothing.
    pub fn start<P: Provider>(p: &P, chain: Vec<SignedEntry>) -> Result<Log, Why> {
        if let Some(first) = chain.first() {
            judge_birth(p, first)?;
        }
        let mut links: Vec<Link> = Vec::with_capacity(chain.len());
        let mut state: Option<State> = None;
        let mut base = 0;
        let mut carried = Vec::new();
        for entry in chain {
            let id = entry.body.entry_id(p);
            let change = entry.body.change(p).map_err(Why::Malformed)?;
            if let Change::Remove(gone)
            | Change::ReplaceMemberKey(gone, _)
            | Change::ReplaceHubKey(gone, _) = &change
                && !carried.contains(gone)
            {
                carried.push(*gone);
            }
            let on_last = links.last().map(|l| l.id) == Some(entry.body.prev);
            let next = match (change, state.as_ref()) {
                (Change::Birth(born), None) => *born,
                (Change::Reroot { state: rooted, .. }, Some(_)) => {
                    base = links.len();
                    *rooted
                }
                (Change::Birth(_), Some(_)) => return Err(Why::NotOrdinary),
                (change, Some(before)) if on_last => {
                    apply(p, before, &change).map_err(Why::Change)?
                }
                _ => return Err(Why::NotOrdinary),
            };
            state = Some(next);
            links.push(Link { id, entry });
        }
        let (Some(state), Some(first)) = (state, links.first()) else {
            return Err(Why::NotOrdinary);
        };
        Ok(Log {
            network_id: first.id,
            chain: links,
            base,
            state,
            kept: Vec::new(),
            frozen: None,
            ninth: Vec::new(),
            alarm_repeats: 0,
            tip: std::cell::RefCell::new(None),
            carried,
            rounds: Vec::new(),
            put_off: Vec::new(),
            idle: Vec::new(),
        })
    }

    /// Whether an entry kept beside the chain is among what is written to disk
    /// ([`Log::saved`]): one that is judged. An entry kept in a walk back whose parent is
    /// not held yet is in memory only (§4.1), and is not; nor is one this log does not
    /// keep.
    pub fn saves(&self, id: &EntryId) -> bool {
        self.kept.iter().any(|k| &k.id == id && k.valid)
    }

    /// What to write to disk: before the caller acts on the outcomes of a `give`.
    pub fn saved(&self) -> Saved {
        Saved {
            chain: self.chain.iter().map(|l| l.entry.encode()).collect(),
            kept: self
                .kept
                .iter()
                .filter(|k| k.valid)
                .map(|k| k.entry.encode())
                .collect(),
            frozen: self.frozen,
            carried: self.carried.clone(),
        }
    }

    /// A machine that starts again from what it saved: the chain is replayed, and each
    /// kept entry is judged again in the order it came. What it then holds, and whether
    /// it is frozen, must be what was saved, or the saved log is not one this code
    /// wrote.
    pub fn restore<P: Provider>(p: &P, saved: &Saved) -> Result<Log, Why> {
        let mut chain = Vec::with_capacity(saved.chain.len());
        for bytes in &saved.chain {
            chain.push(SignedEntry::decode(bytes).map_err(Why::Malformed)?);
        }
        let mut log = Log::start(p, chain)?;
        // Frozen at its own head: it held two bodies for the next position, each
        // passing every step, and accepted neither (§4.1, draft 47). Given back one by
        // one the first would be accepted, so it is frozen before they are replayed,
        // and the two are looked for afterwards.
        let twins = saved.frozen == Some(log.head());
        if twins {
            log.frozen = saved.frozen;
        }
        for bytes in &saved.kept {
            let kept_before = log.kept.len();
            log.give(p, bytes);
            if log.kept.len() != kept_before + 1 || log.chain.len() != saved.chain.len() {
                return Err(Why::NotOrdinary);
            }
        }
        if twins {
            let head = log.head();
            let children = log
                .kept
                .iter()
                .filter(|k| k.valid && k.in_order && k.entry.body.prev == head)
                .count();
            if children < 2 {
                return Err(Why::NotOrdinary);
            }
        }
        if log.frozen != saved.frozen {
            return Err(Why::NotOrdinary);
        }
        for gone in &saved.carried {
            if !log.carried.contains(gone) {
                log.carried.push(*gone);
            }
        }
        Ok(log)
    }

    /// How many alarms were not raised again because their cause had been shown
    /// already: for the machine's status (`k5net doctor`).
    pub fn alarm_repeats(&self) -> u64 {
        self.alarm_repeats
    }

    /// How many entries it holds in memory only: kept in a walk back, their parent not
    /// held yet.
    pub fn in_memory_only(&self) -> usize {
        self.kept.iter().filter(|k| !k.valid).count()
    }

    /// A valid entry is held from now: the `peer_id` it removes, or whose device key it
    /// replaces (the OLD `peer_id`), goes on the carried-removal list.
    fn carry<P: Provider>(carried: &mut Vec<[u8; 16]>, p: &P, entry: &SignedEntry) {
        if let Ok(
            Change::Remove(gone)
            | Change::ReplaceMemberKey(gone, _)
            | Change::ReplaceHubKey(gone, _),
        ) = entry.body.change(p)
            && !carried.contains(&gone)
        {
            carried.push(gone);
        }
    }

    /// The carried-removal list (§4.3): every `peer_id` that a valid entry this machine
    /// ever held removed, or whose device key such an entry replaced (the old
    /// `peer_id`), whatever the state at its head says. Such a machine is not admitted.
    pub fn carried_removals(&self) -> &[[u8; 16]] {
        &self.carried
    }

    /// This network's id: entry 0's `entry_id`.
    pub fn network_id(&self) -> [u8; 32] {
        self.network_id
    }

    /// The `entry_id` of the machine's last re-root; of entry 0 if it has none.
    pub fn last_reroot(&self) -> EntryId {
        self.chain[self.base].id
    }

    /// The epoch of the machine's last re-root; of entry 0 (0) if it has none.
    pub fn last_reroot_epoch(&self) -> u64 {
        self.chain[self.base].entry.body.epoch
    }

    /// The `base_epoch` the machine's last re-root names (§4.3); `None` if it has no
    /// re-root.
    pub fn last_reroot_base_epoch<P: Provider>(&self, p: &P) -> Option<u64> {
        match self.chain[self.base].entry.body.change(p) {
            Ok(Change::Reroot { base_epoch, .. }) => Some(base_epoch),
            _ => None,
        }
    }

    /// The entries on the chain above the last re-root (above entry 0 if there is
    /// none), in order.
    pub fn since_reroot(&self) -> Vec<EntryId> {
        self.chain[self.base + 1..].iter().map(|l| l.id).collect()
    }

    /// The `time` and the `lower` flag of the machine's last re-root (§6.5); `None` if
    /// it has no re-root.
    pub fn last_reroot_time<P: Provider>(&self, p: &P) -> Option<(u64, bool)> {
        match self.chain[self.base].entry.body.change(p) {
            Ok(Change::Reroot { time, lower, .. }) => Some((time, lower)),
            _ => None,
        }
    }

    /// For the signer (§5.1): §2.4's steps for an ordinary entry that is submitted to
    /// it, against its own head. The co-signature is not looked at: the signer is about
    /// to make it. A machine that is frozen, and an entry not on the head, give
    /// [`Why::Epoch`].
    pub fn judge_submitted<P: Provider>(&self, p: &P, entry: &SignedEntry) -> Result<(), Why> {
        if entry.body.network_id != self.network_id {
            return Err(Why::Network);
        }
        if entry.body.prev != self.head() || self.frozen.is_some() {
            return Err(Why::Epoch);
        }
        let epoch = self.chain[self.chain.len() - 1].entry.body.epoch;
        check(p, &self.state, epoch, entry, true).map(|_| ())
    }

    /// The epoch of the head.
    pub fn head_epoch(&self) -> u64 {
        self.chain[self.chain.len() - 1].entry.body.epoch
    }

    /// The epoch of an entry on the chain; `None` if `id` is not on it.
    pub fn on_chain(&self, id: &EntryId) -> Option<u64> {
        self.place(id).map(|at| self.chain[at].entry.body.epoch)
    }

    /// The base (§4.3): the state of the machine's last re-root, of entry 0 if it has
    /// none.
    pub fn base_state<P: Provider>(&self, p: &P) -> Result<State, Why> {
        self.state_at(p, self.base)
    }

    /// The highest valid entry it holds, on its chain or beside it, in §4.3 step 1's
    /// order: by epoch, and at equal epochs by `entry_id` as a byte string. A body kept
    /// only as half of a fork proof (its epoch is not its parent's + 1) is no valid
    /// entry and does not count: otherwise one co-signed body with a huge epoch would
    /// stand in the way of every re-root for ever.
    pub fn highest(&self) -> (u64, EntryId) {
        self.chain
            .iter()
            .map(|l| (l.entry.body.epoch, l.id))
            .chain(
                self.kept
                    .iter()
                    .filter(|k| k.valid && k.in_order)
                    .map(|k| (k.entry.body.epoch, k.id)),
            )
            .max()
            .expect("a chain has entry 0")
    }

    /// Every signer key (active or standby) that entry 0 or a re-root on its chain
    /// names.
    pub(crate) fn rooted_signers<P: Provider>(&self, p: &P) -> Vec<HybridPublic> {
        let mut out: Vec<HybridPublic> = Vec::new();
        for link in &self.chain {
            if let Ok(Change::Birth(state) | Change::Reroot { state, .. }) =
                link.entry.body.change(p)
            {
                for key in [state.signer, state.standby] {
                    if !out.contains(&key) {
                        out.push(key);
                    }
                }
            }
        }
        out
    }

    /// A re-root that [`crate::reroot`] has judged is applied (§4.3, "Then"): it is the
    /// head and the last re-root, `state` (its own) is the state, every entry not on the
    /// path from entry 0 through its `prev` to it is closed, and the freeze ends.
    ///
    /// The path: if its `prev` is on the chain, the chain up to there; if `prev` is a
    /// judged entry held beside the chain, the chain up to that branch and then the
    /// branch; if `prev` is not held (the machine was on another branch, or behind),
    /// the chain up to the machine's last re-root, and the re-root stands on that.
    pub(crate) fn reroot(&mut self, id: EntryId, entry: SignedEntry, state: State) {
        let mut branch = Vec::new();
        let mut at = entry.body.prev;
        let keep = loop {
            if let Some(place) = self.place(&at) {
                break place;
            }
            match self.kept.iter().position(|k| k.id == at && k.valid) {
                Some(found) => {
                    let kept = self.kept.remove(found);
                    at = kept.entry.body.prev;
                    branch.push(kept);
                }
                None => {
                    branch.clear();
                    break self.base;
                }
            }
        };
        self.chain.truncate(keep + 1);
        for kept in branch.into_iter().rev() {
            self.chain.push(Link {
                id: kept.id,
                entry: kept.entry,
            });
        }
        self.chain.push(Link { id, entry });
        self.base = self.chain.len() - 1;
        self.state = state;
        self.kept.clear();
        self.frozen = None;
        self.ninth.clear();
        *self.tip.borrow_mut() = None;
    }

    /// The head's `entry_id`.
    pub fn head(&self) -> EntryId {
        self.chain[self.chain.len() - 1].id
    }

    /// The state at the head.
    pub fn state(&self) -> &State {
        &self.state
    }

    /// The parent of the fork proof that froze this machine, if it is frozen.
    pub fn frozen(&self) -> Option<EntryId> {
        self.frozen
    }

    /// Whether it holds this entry, on its chain or beside it.
    pub fn holds(&self, id: &EntryId) -> bool {
        self.place(id).is_some() || self.kept.iter().any(|k| &k.id == id)
    }

    /// The answer to a `GET_ENTRIES` with no name (§8.1): the next `count` entries on
    /// this machine's chain whose epoch is `from_epoch` or higher, in chain order, each
    /// with its id. By position, not by number: epochs jump at a re-root.
    pub fn chain_from(&self, from_epoch: u64, count: usize) -> Vec<(EntryId, Vec<u8>)> {
        self.chain
            .iter()
            .filter(|l| l.entry.body.epoch >= from_epoch)
            .take(count)
            .map(|l| (l.id, l.entry.encode()))
            .collect()
    }

    /// The answer to a `GET_ENTRIES` by name: the bytes of an entry this machine holds
    /// on its chain, or judged and kept beside it (a hub gives both halves of a fork,
    /// §4.1 step 5). An entry held in memory only, in a walk that has proved nothing,
    /// is not given: nothing has judged it.
    pub fn entry_bytes(&self, id: &EntryId) -> Option<Vec<u8>> {
        if let Some(at) = self.place(id) {
            return Some(self.chain[at].entry.encode());
        }
        self.kept
            .iter()
            .find(|k| &k.id == id && k.valid)
            .map(|k| k.entry.encode())
    }

    fn place(&self, id: &EntryId) -> Option<usize> {
        self.chain.iter().position(|l| &l.id == id)
    }

    /// The state at a place of the chain, by replay from the nearest birth or re-root
    /// at or below it.
    fn state_at<P: Provider>(&self, p: &P, place: usize) -> Result<State, Why> {
        if place + 1 == self.chain.len() {
            return Ok(self.state.clone());
        }
        let mut from = place;
        let mut state = loop {
            match self.chain[from]
                .entry
                .body
                .change(p)
                .map_err(Why::Malformed)?
            {
                Change::Birth(state) | Change::Reroot { state, .. } => break *state,
                _ if from == 0 => return Err(Why::NotOrdinary),
                _ => from -= 1,
            }
        };
        for link in &self.chain[from + 1..=place] {
            let change = link.entry.body.change(p).map_err(Why::Malformed)?;
            state = apply(p, &state, &change).map_err(Why::Change)?;
        }
        Ok(state)
    }

    /// The state at a held entry (on the chain, or a VALID kept one) and its epoch.
    fn state_of<P: Provider>(&self, p: &P, id: &EntryId) -> Option<(State, u64)> {
        if let Some(place) = self.place(id) {
            let state = self.state_at(p, place).ok()?;
            return Some((state, self.chain[place].entry.body.epoch));
        }
        if let Some((tip, state, epoch)) = self.tip.borrow().as_ref()
            && tip == id
        {
            return Some((state.clone(), *epoch));
        }
        // Walk down the kept entries to the chain, then apply their changes going up.
        let mut path = Vec::new();
        let mut at = *id;
        let place = loop {
            if let Some(place) = self.place(&at) {
                break place;
            }
            let kept = self.kept.iter().find(|k| k.id == at && k.valid)?;
            path.push(kept);
            at = kept.entry.body.prev;
        };
        let mut state = self.state_at(p, place).ok()?;
        let mut epoch = self.chain[place].entry.body.epoch;
        for kept in path.iter().rev() {
            let change = kept.entry.body.change(p).ok()?;
            state = apply(p, &state, &change).ok()?;
            epoch = kept.entry.body.epoch;
        }
        Some((state, epoch))
    }

    /// The entry that added a key to the admin list as it stands: entry 0 or the re-root
    /// on this chain since which every state has listed it. `None` if the state at the
    /// last re-root does not list it.
    pub fn key_added_by<P: Provider>(
        &self,
        p: &P,
        key: &[u8; k5control::state::KEY_RECORD_LEN],
    ) -> Option<EntryId> {
        let mut added = None;
        for link in self.chain.iter().rev() {
            if let Ok(Change::Birth(state) | Change::Reroot { state, .. }) =
                link.entry.body.change(p)
            {
                if !state.admin.contains(key) {
                    break;
                }
                added = Some(link.id);
            }
        }
        added
    }

    /// While frozen: the state at the head of a branch it holds beside its chain (a
    /// valid kept entry on which no other valid kept entry is built). A re-root may be
    /// built there: it is the way out of a freeze (§1 step 2, §4.3).
    pub fn branch_head_state<P: Provider>(&self, p: &P, id: &EntryId) -> Option<State> {
        self.frozen?;
        if !self.kept.iter().any(|k| &k.id == id && k.valid)
            || self
                .kept
                .iter()
                .any(|k| k.valid && &k.entry.body.prev == id)
        {
            return None;
        }
        self.state_of(p, id).map(|(state, _)| state)
    }

    /// Whether a held entry keeps the epoch rule down to the chain: an entry on the
    /// chain does; a kept one by its own mark.
    fn in_order(&self, id: &EntryId) -> bool {
        self.place(id).is_some() || self.kept.iter().any(|k| &k.id == id && k.in_order)
    }

    /// The place on the chain that a held entry's branch stands on: its own place if it
    /// is on the chain.
    fn root_of(&self, id: &EntryId) -> Option<usize> {
        let mut id = *id;
        loop {
            if let Some(place) = self.place(&id) {
                return Some(place);
            }
            id = self.kept.iter().find(|k| k.id == id)?.entry.body.prev;
        }
    }

    /// Every `peer_id` this machine treats as out although the state at its head lists
    /// it: when frozen, each member or hub that a valid entry it holds, on a branch at
    /// or above the proof's parent, removes (§4.2) or re-keys (`0x04`: the old `peer_id`).
    /// Empty when it is not frozen.
    pub fn removed_on_branches<P: Provider>(&self, p: &P) -> Vec<[u8; 16]> {
        let Some(parent) = self.frozen.and_then(|b| self.place(&b)) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for kept in self.kept.iter().filter(|k| k.valid && k.in_order) {
            if self.root_of(&kept.id).is_none_or(|root| root < parent) {
                continue;
            }
            // A key replacement takes the OLD peer_id out as a removal does (ruled:
            // fail closed).
            let gone = match kept.entry.body.change(p) {
                Ok(
                    Change::Remove(id)
                    | Change::ReplaceMemberKey(id, _)
                    | Change::ReplaceHubKey(id, _),
                ) => id,
                _ => continue,
            };
            if !out.contains(&gone) {
                out.push(gone);
            }
        }
        out
    }

    /// A peer's `HEAD` names `id` as its head (§4.1): an entry this machine does not
    /// hold is asked for by name.
    pub fn head_named(&self, id: &EntryId) -> Vec<Outcome> {
        if self.holds(id) {
            Vec::new()
        } else {
            vec![Outcome::Want(*id)]
        }
    }

    /// `seconds` of the machine's clock have run: a peer's round of a walk back ends
    /// after 60, and it may be asked again; a walk with no step for 600 has ended, and
    /// what its peer gave is dropped.
    pub fn tick(&mut self, seconds: u64) {
        for round in &mut self.rounds {
            round.2 = round.2.saturating_add(seconds);
        }
        self.rounds.retain(|round| round.2 < WALK_ROUND_SECONDS);
        // A walk that takes no step for 600 seconds has ended without a proof.
        for walk in &mut self.idle {
            walk.1 = walk.1.saturating_add(seconds);
        }
        let ended: Vec<Option<[u8; 16]>> = self
            .idle
            .iter()
            .filter(|walk| walk.1 >= WALK_IDLE_SECONDS)
            .map(|walk| walk.0)
            .collect();
        if !ended.is_empty() {
            self.kept.retain(|k| k.valid || !ended.contains(&k.from));
        }
        let kept = &self.kept;
        self.idle.retain(|walk| {
            walk.1 < WALK_IDLE_SECONDS && kept.iter().any(|k| !k.valid && k.from == walk.0)
        });
    }

    /// A peer's session has ended, or its walk has ended without a proof: the entries
    /// it gave that are held in memory only are dropped (§4.1). Returns how many.
    pub fn forget_walk(&mut self, peer: &[u8; 16]) -> usize {
        let before = self.kept.len();
        self.kept.retain(|k| k.valid || k.from != Some(*peer));
        before - self.kept.len()
    }

    /// The asks that were put off and can go now (§4.1: "the ask for its parent waits
    /// for that peer's next round"): for each peer whose round has ended, the parents
    /// that what it gave still lacks, each a step of its new round. Called after
    /// [`Log::tick`]. A peer whose walk has ended, or whose entries all found their
    /// parents, has nothing left to ask.
    pub fn asks_due(&mut self) -> Vec<([u8; 16], EntryId)> {
        let mut out = Vec::new();
        let mut still = Vec::new();
        for peer in std::mem::take(&mut self.put_off) {
            if self
                .rounds
                .iter()
                .any(|round| round.0 == Some(peer) && round.1 >= MAX_WALK_STEPS)
            {
                // Its round is still running, and full.
                still.push(peer);
                continue;
            }
            let mut lacked: Vec<EntryId> = Vec::new();
            for k in self
                .kept
                .iter()
                .filter(|k| !k.valid && k.from == Some(peer))
            {
                let prev = k.entry.body.prev;
                if !self.holds(&prev) && !lacked.contains(&prev) {
                    lacked.push(prev);
                }
            }
            let mut waits = false;
            for prev in lacked {
                if self.walk_step(Some(peer)) {
                    out.push((peer, prev));
                } else {
                    waits = true;
                    break;
                }
            }
            if waits {
                still.push(peer);
            }
        }
        self.put_off = still;
        out
    }

    /// How many seconds until an ask that was put off can go: the least left of the
    /// rounds of the peers that wait (`None`: nothing waits).
    pub fn ask_due_in(&self) -> Option<u64> {
        self.put_off
            .iter()
            .map(|peer| {
                self.rounds
                    .iter()
                    .find(|round| round.0 == Some(*peer))
                    .map_or(0, |round| WALK_ROUND_SECONDS.saturating_sub(round.2))
            })
            .min()
    }

    /// One step of a walk with `from`: whether the round has a step left for it.
    fn walk_step(&mut self, from: Option<[u8; 16]>) -> bool {
        if let Some(round) = self.rounds.iter_mut().find(|round| round.0 == from) {
            if round.1 >= MAX_WALK_STEPS {
                return false;
            }
            round.1 += 1;
            return true;
        }
        if self.rounds.len() >= MAX_WALKERS {
            return false;
        }
        self.rounds.push((from, 1, 0));
        true
    }

    /// The two halves of the proof that froze this machine, in ascending order of
    /// `entry_id`, as a `FORK_PROOF` carries them (§8.1, draft 58): two valid entries it
    /// holds on the proof's parent, the one on its chain among them if there is one.
    pub fn proof_halves(&self) -> Option<(Vec<u8>, Vec<u8>)> {
        let parent = self.frozen?;
        let mut halves: Vec<(EntryId, Vec<u8>)> = Vec::new();
        if let Some(at) = self.place(&parent)
            && let Some(child) = self.chain.get(at + 1)
        {
            halves.push((child.id, child.entry.encode()));
        }
        halves.extend(
            self.kept
                .iter()
                .filter(|k| k.valid && k.entry.body.prev == parent)
                .map(|k| (k.id, k.entry.encode())),
        );
        halves.truncate(2);
        halves.sort();
        let second = halves.pop()?;
        let first = halves.pop()?;
        Some((first.1, second.1))
    }

    /// The two halves of a `FORK_PROOF` arrive together (§4.1).
    ///
    /// Where both are new to a machine that is not frozen and both are built on its
    /// head, they are judged there TOGETHER: two that pass every step are kept, neither
    /// is accepted, and the machine freezes with its head at their parent (§4.1: "`B`
    /// may be the machine's head"). Given one after the other as `ENTRY` frames the
    /// first would be accepted (the stated limit of §4.1); a proof is one delivery.
    /// In every other case each half is an entry it is given, in the order they came: a
    /// half it holds is dropped before any signature, one it lacks is judged and kept
    /// (a frozen machine keeps it and works its removals out again, §4.2).
    pub fn give_proof<P: Provider>(
        &mut self,
        p: &P,
        first: &[u8],
        second: &[u8],
        from: Option<[u8; 16]>,
    ) -> Vec<Outcome> {
        let head = self.head();
        let on_head = |bytes: &[u8]| -> Option<(EntryId, SignedEntry)> {
            let entry = SignedEntry::decode(bytes).ok()?;
            let id = entry.body.entry_id(p);
            (!self.holds(&id)
                && entry.body.network_id == self.network_id
                && entry.body.change_type != CHANGE_REROOT
                && entry.body.prev == head
                && entry.verify_cosign(&self.state.signer).is_ok())
            .then_some((id, entry))
        };
        let pair = if self.frozen.is_none() {
            on_head(first)
                .zip(on_head(second))
                .filter(|(a, b)| a.0 != b.0)
        } else {
            None
        };
        let Some((a, b)) = pair else {
            let mut out = self.give_from(p, first, from);
            out.extend(self.give_from(p, second, from));
            return out;
        };
        let mut out = Vec::new();
        for (id, entry) in [a, b] {
            self.kept.push(Kept {
                id,
                entry,
                valid: false,
                root: None,
                alarmed: false,
                from,
                in_order: false,
            });
            out.push(Outcome::Keep(id));
        }
        self.settle(p, &mut out);
        out
    }

    /// One signed entry arrives from a file, or from a peer the caller does not name.
    pub fn give<P: Provider>(&mut self, p: &P, bytes: &[u8]) -> Vec<Outcome> {
        self.give_from(p, bytes, None)
    }

    /// One signed entry arrives in a frame from the peer `from` (`None`: a file).
    pub fn give_from<P: Provider>(
        &mut self,
        p: &P,
        bytes: &[u8],
        from: Option<[u8; 16]>,
    ) -> Vec<Outcome> {
        let entry = match SignedEntry::decode(bytes) {
            Ok(entry) => entry,
            Err(why) => return vec![Outcome::Reject(None, Why::Malformed(why))],
        };
        let id = entry.body.entry_id(p);
        let refuse = |why| vec![Outcome::Reject(Some(id), why)];
        if self.holds(&id) {
            return vec![Outcome::Held(id)];
        }
        if entry.body.network_id != self.network_id {
            return refuse(Why::Network);
        }
        if entry.body.change_type == CHANGE_REROOT {
            return refuse(Why::NotOrdinary);
        }
        // The signer keys are the last re-root's on every branch (§4.1), so the
        // co-signature is judged at once, wherever the entry stands.
        if entry.verify_cosign(&self.state.signer).is_err() {
            return refuse(Why::CoSignature);
        }
        let prev = entry.body.prev;
        let mut out = Vec::new();
        // Built on the head: judged there. One that fails ONLY step 1's epoch rule is
        // not rejected (§2.4, draft 47): it is a co-signed second body for that
        // position, or will be once a sibling is accepted, so it is kept as half of a
        // proof, judged below like any entry beside the chain.
        let on_head = (prev == self.head() && self.frozen.is_none()).then(|| {
            let epoch = self.chain[self.chain.len() - 1].entry.body.epoch;
            check(p, &self.state, epoch, &entry, true)
        });
        if let Some(judged) = on_head
            && !matches!(judged, Err(Why::Epoch))
        {
            match judged {
                Ok(state) => {
                    Self::carry(&mut self.carried, p, &entry);
                    self.state = state;
                    self.chain.push(Link { id, entry });
                    out.push(Outcome::Accept(id));
                    // A half it kept on that parent now has a sibling on the chain.
                    if self
                        .kept
                        .iter()
                        .any(|k| k.valid && k.entry.body.prev == prev)
                    {
                        self.proof(&prev, &mut out);
                    }
                }
                Err(why) => return refuse(why),
            }
        } else if let Some((parent, epoch)) = self.state_of(p, &prev) {
            // Its parent is held and judged: it is judged there now.
            let in_order = entry.body.epoch == epoch + 1 && self.in_order(&prev);
            let state = match check(p, &parent, epoch, &entry, false) {
                Ok(state) => state,
                Err(why) => return refuse(why),
            };
            let root = self.root_for(&prev, id);
            if let Some(limit) = self.over_a_limit(p, &entry, &prev, root) {
                // What is not kept is a valid entry: it is not a refusal, and given
                // again it is judged again.
                if limit == Limit::Branches {
                    if !self.ninth.contains(&id) && self.ninth.len() < MAX_ALARMED {
                        self.ninth.push(id);
                        out.push(Outcome::Alarm(limit));
                    } else {
                        self.alarm_repeats += 1;
                    }
                }
                if limit == Limit::BranchLength
                    && let Some(first) = self.kept.iter_mut().find(|k| k.id == root)
                {
                    if first.alarmed {
                        self.alarm_repeats += 1;
                    } else {
                        first.alarmed = true;
                        out.push(Outcome::Alarm(limit));
                    }
                }
                out.push(Outcome::NotKept(id, limit));
                return out;
            }
            *self.tip.borrow_mut() = Some((id, state, entry.body.epoch));
            if in_order {
                Self::carry(&mut self.carried, p, &entry);
            }
            self.kept.push(Kept {
                id,
                entry,
                valid: true,
                root: Some(root),
                alarmed: false,
                from,
                in_order,
            });
            out.push(Outcome::Keep(id));
            self.proof(&prev, &mut out);
        } else {
            // Its parent is not held, or is kept and not judged yet. A frozen machine
            // walks back for it as any machine does (§4.2, draft 58): what it fetches is
            // kept and never applied, and a removal made on another branch before the
            // freeze reaches it only this way.
            // The walk never goes below the last re-root (§4.1): there it has ended
            // without a proof, and what that peer gave in it is dropped.
            if entry.body.epoch <= self.chain[self.base].entry.body.epoch {
                self.kept.retain(|k| k.valid || k.from != from);
                return vec![Outcome::NotKept(id, Limit::BelowReroot)];
            }
            let held_for_peer = self
                .kept
                .iter()
                .filter(|k| !k.valid && k.from == from)
                .count();
            if held_for_peer >= MAX_WALK_PEER {
                return vec![Outcome::NotKept(id, Limit::WalkPeer)];
            }
            let known = self.kept.iter().any(|k| k.id == prev);
            // A step of that peer's walk: its 600 seconds begin again.
            match self.idle.iter_mut().find(|walk| walk.0 == from) {
                Some(walk) => walk.1 = 0,
                None => self.idle.push((from, 0)),
            }
            self.kept.push(Kept {
                id,
                entry,
                valid: false,
                root: None,
                alarmed: false,
                from,
                in_order: false,
            });
            out.push(Outcome::Keep(id));
            if !known {
                out.push(if self.walk_step(from) {
                    Outcome::Want(prev)
                } else {
                    if let Some(peer) = from
                        && !self.put_off.contains(&peer)
                        && self.put_off.len() < MAX_WALKERS
                    {
                        self.put_off.push(peer);
                    }
                    Outcome::WantLater(prev)
                });
            }
        }
        self.settle(p, &mut out);
        out
    }

    /// The first entry of the branch that an entry on `parent` belongs to: itself if
    /// `parent` is on the chain.
    fn root_for(&self, parent: &EntryId, id: EntryId) -> EntryId {
        self.kept
            .iter()
            .find(|k| &k.id == parent)
            .and_then(|k| k.root)
            .unwrap_or(id)
    }

    /// The limit of §4.1 that keeping this valid entry would pass, if any. Past the
    /// branch limits a removal is still kept: a frozen machine must know every member
    /// any branch removes.
    fn over_a_limit<P: Provider>(
        &self,
        p: &P,
        entry: &SignedEntry,
        parent: &EntryId,
        root: EntryId,
    ) -> Option<Limit> {
        let on_chain = self
            .chain
            .iter()
            .filter(|l| &l.entry.body.prev == parent)
            .count();
        let beside = self
            .kept
            .iter()
            .filter(|k| &k.entry.body.prev == parent)
            .count();
        if on_chain + beside >= MAX_BODIES {
            return Some(Limit::Bodies);
        }
        if matches!(
            entry.body.change(p),
            Ok(Change::Remove(_) | Change::ReplaceMemberKey(..) | Change::ReplaceHubKey(..))
        ) {
            return None;
        }
        let begins_a_branch = self.place(parent).is_some();
        if begins_a_branch {
            // Branches above the last re-root: the kept entries that stand on the chain
            // at or above it.
            let branches = self
                .kept
                .iter()
                .filter(|k| k.valid && k.root == Some(k.id))
                .filter(|k| {
                    self.place(&k.entry.body.prev)
                        .is_some_and(|at| at >= self.base)
                })
                .count();
            if self.place(parent).is_some_and(|at| at >= self.base) && branches >= MAX_BRANCHES {
                return Some(Limit::Branches);
            }
        } else if self.kept.iter().filter(|k| k.root == Some(root)).count() >= MAX_BRANCH {
            return Some(Limit::BranchLength);
        }
        None
    }

    /// A valid entry was kept on `parent`. If `parent` is on the chain below the head,
    /// the chain's own entry there and this one are a fork proof (§4.1).
    fn proof(&mut self, parent: &EntryId, out: &mut Vec<Outcome>) {
        let Some(place) = self.place(parent) else {
            return;
        };
        if place + 1 == self.chain.len() {
            return;
        }
        if place < self.base {
            out.push(Outcome::OldProof(*parent));
        } else if self.frozen.is_none() {
            self.frozen = Some(*parent);
            out.push(Outcome::Freeze(*parent));
        }
    }

    /// After anything changed: kept entries that now extend the head are accepted in
    /// turn (unless frozen), and kept entries whose parent has become held and judged
    /// are judged.
    fn settle<P: Provider>(&mut self, p: &P, out: &mut Vec<Outcome>) {
        loop {
            let head = self.head();
            if self.frozen.is_none()
                && self
                    .kept
                    .iter()
                    .any(|k| !k.valid && k.entry.body.prev == head)
            {
                *self.tip.borrow_mut() = None;
                let epoch = self.chain[self.chain.len() - 1].entry.body.epoch;
                // Every kept entry built on the head is judged there before any is
                // accepted (§2.4, draft 47), so the order they came in decides
                // nothing. One that fails step 2, 3 or 4 is rejected and dropped; one
                // that fails only the epoch rule stays, as half of a proof.
                let mut good: Vec<(usize, State)> = Vec::new();
                let mut at = 0;
                while at < self.kept.len() {
                    if self.kept[at].valid || self.kept[at].entry.body.prev != head {
                        at += 1;
                        continue;
                    }
                    let judged = match check(p, &self.state, epoch, &self.kept[at].entry, true) {
                        Err(Why::Epoch) => {
                            check(p, &self.state, epoch, &self.kept[at].entry, false).map(|_| None)
                        }
                        other => other.map(Some),
                    };
                    match judged {
                        Ok(Some(state)) => {
                            good.push((at, state));
                            at += 1;
                        }
                        Ok(None) => {
                            let root = self.root_for(&head, self.kept[at].id);
                            self.kept[at].valid = true;
                            self.kept[at].in_order = false;
                            self.kept[at].root = Some(root);
                            at += 1;
                        }
                        // (The indexes in `good` are below `at`: the removal leaves them.)
                        Err(why) => {
                            let kept = self.kept.remove(at);
                            out.push(Outcome::Reject(Some(kept.id), why));
                        }
                    }
                }
                if good.len() == 1 {
                    let (at, state) = good.remove(0);
                    let kept = self.kept.remove(at);
                    Self::carry(&mut self.carried, p, &kept.entry);
                    self.state = state;
                    self.chain.push(Link {
                        id: kept.id,
                        entry: kept.entry,
                    });
                    out.push(Outcome::Accept(kept.id));
                    // A half kept on that parent now has a sibling on the chain.
                    if self
                        .kept
                        .iter()
                        .any(|k| k.valid && k.entry.body.prev == head)
                    {
                        self.proof(&head, out);
                    }
                } else if good.len() > 1 {
                    // Two bodies for the next position, each passing every step: a
                    // fork proof (§4.1). It accepts neither: nothing prefers one, and
                    // its head stays at their parent.
                    for (at, _) in &good {
                        let root = self.root_for(&head, self.kept[*at].id);
                        self.kept[*at].valid = true;
                        self.kept[*at].in_order = true;
                        self.kept[*at].root = Some(root);
                        Self::carry(&mut self.carried, p, &self.kept[*at].entry);
                    }
                    self.frozen = Some(head);
                    out.push(Outcome::Freeze(head));
                }
                continue;
            }
            let waiting = self
                .kept
                .iter()
                .position(|k| !k.valid && self.state_of(p, &k.entry.body.prev).is_some());
            let Some(at) = waiting else {
                return;
            };
            let prev = self.kept[at].entry.body.prev;
            let (parent, epoch) = self
                .state_of(p, &prev)
                .expect("the parent was found held a moment ago");
            let in_order = self.kept[at].entry.body.epoch == epoch + 1 && self.in_order(&prev);
            match check(p, &parent, epoch, &self.kept[at].entry, false) {
                Ok(state) => {
                    let id = self.kept[at].id;
                    let root = self.root_for(&prev, id);
                    *self.tip.borrow_mut() = Some((id, state, self.kept[at].entry.body.epoch));
                    if in_order {
                        Self::carry(&mut self.carried, p, &self.kept[at].entry);
                    }
                    self.kept[at].in_order = in_order;
                    self.kept[at].valid = true;
                    self.kept[at].root = Some(root);
                    self.proof(&prev, out);
                }
                Err(why) => {
                    let kept = self.kept.remove(at);
                    *self.tip.borrow_mut() = None;
                    out.push(Outcome::Reject(Some(kept.id), why));
                }
            }
        }
    }
}
