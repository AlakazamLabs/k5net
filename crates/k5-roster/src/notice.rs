//! Suspension notices (§7) and break-glass passes (§10): which a machine acts on,
//! which it keeps for a re-root it has not seen, and when each ends.
//!
//! [`Notices`] is the part of a [`crate::reroot::Machine`] that holds them. It is given
//! a [`View`] of the machine's log each time: the working state and the epochs a notice
//! may carry.

use k5control::objects::{Notice, Pass};
use k5control::state::{KEY_RECORD_LEN, Malformed, State};
use k5p_crypto::Provider;

/// A `notice_id` or a `pass_id`.
pub type ObjectId = [u8; 8];

/// The most notices in force signed by one token key (§7).
pub const MAX_BY_KEY: usize = 64;
/// The most notices kept for a re-root not seen yet, in all and from one session (§7).
pub const MAX_KEPT: usize = 16;
/// See [`MAX_KEPT`].
pub const MAX_KEPT_SESSION: usize = 4;
/// How long a kept notice is kept, in seconds (§7).
pub const KEPT_SECONDS: u64 = 600;
/// How many pass ids a machine remembers since its last re-root; full, it accepts no
/// pass until the next (§10 step 8).
pub const MAX_PASS_IDS: usize = 1024;

/// A pass's heartbeat may be this far below `top` and no further (§10 step 7).
pub const PASS_HEARTBEAT_AGE: u64 = 604_800;

/// What a notice or a pass is judged against.
pub struct View<'a> {
    /// The network.
    pub network_id: [u8; 32],
    /// The machine's working state: the state at its head.
    pub state: &'a State,
    /// The epoch of its last re-root (0 if it has none).
    pub epoch: u64,
    /// The `base_epoch` that re-root names (`None` if it has no re-root).
    pub base_epoch: Option<u64>,
    /// The machine's `top` (§6.3); `None` if it has none yet.
    pub top: Option<u64>,
    /// Every `peer_id` a valid entry this machine holds removes, on any branch (its
    /// carried-removal list): removed here whatever the state at its head lists
    /// (§4.2, §4.3).
    pub carried: &'a [[u8; 16]],
}

/// Why a notice is not acted on. It names the rule for a log line; it is never sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoticeRefusal {
    /// The bytes are not a notice.
    Malformed(Malformed),
    /// Another network's.
    Network,
    /// A signature does not verify under the key record beside it.
    Signature,
    /// Its epoch is below the last re-root's and is not the `base_epoch` it names.
    Epoch,
    /// An approving key is not a token of the working state's admin list, or there are
    /// fewer than the target requires.
    Approvals,
    /// Its `notice_id` is lifted.
    Lifted,
    /// Its target is no member or hub of the working state.
    Target,
    /// Another notice is in force for that target, or this one is.
    Repeat,
    /// No room to keep it: 16 are kept, or 4 from that session.
    KeptFull,
}

/// Why a pass is refused (§10's steps).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PassRefusal {
    /// The bytes are not a pass.
    Malformed(Malformed),
    /// Another network's.
    Network,
    /// Step 1: the session is not with the holder.
    Session,
    /// Step 2: its `head` is not on this machine's chain.
    Head,
    /// Step 3: not two approvals by two different tokens of the working state.
    Approvals,
    /// Step 4: the holder is no member, or is suspended.
    Holder,
    /// Step 5: this machine is not among the targets.
    Target,
    /// Step 6: its epoch is not the last re-root's.
    Epoch,
    /// Step 7: the heartbeat in it.
    Heartbeat,
    /// Step 8: its id was seen since the last re-root, or the list is full.
    Seen,
}

/// Why an approver device does not offer a notice for signing ([`Notices::judge_unsigned`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unsigned {
    /// This machine would refuse it, signed or not.
    Refused(NoticeRefusal),
    /// Its epoch is above this machine's last re-root: no re-root it knows.
    EpochAhead,
    /// This key already has 64 notices in force here.
    KeyFull([u8; KEY_RECORD_LEN]),
}

/// One thing done with a notice or a pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Noted {
    /// It acts on the notice: the target is out from now. The notice is saved, and
    /// passed on.
    Act(ObjectId),
    /// The notice's epoch is above the last re-root's: kept, not acted on, never passed
    /// on; the sender is asked for that re-root.
    Keep(ObjectId),
    /// A kept notice is dropped: 600 seconds, or a re-root that does not make it good.
    DropKept(ObjectId),
    /// A notice in force ends.
    End(ObjectId),
    /// The 65th notice by this key: dropped, and an alarm.
    KeyFull([u8; KEY_RECORD_LEN], ObjectId),
    /// A notice is refused (`None`: the bytes gave no id).
    Refuse(Option<ObjectId>, NoticeRefusal),
    /// A pass is accepted: its holder's lease is Passed, on direct paths.
    Passed(ObjectId),
    /// A pass is no longer honoured.
    PassEnd(ObjectId),
    /// A pass is refused.
    RefusePass(Option<ObjectId>, PassRefusal),
}

struct Kept {
    notice: Notice,
    /// The session it came on; `None` for a file.
    session: Option<u64>,
    age: u64,
}

struct Honoured {
    id: ObjectId,
    holder: [u8; 16],
    left: u64,
}

enum Verdict {
    Act,
    Keep,
    Full([u8; KEY_RECORD_LEN]),
    Refuse(NoticeRefusal),
}

/// The notices and passes one machine holds.
#[derive(Default)]
pub struct Notices {
    /// In force, in the order they were acted on. Saved.
    in_force: Vec<Notice>,
    /// Kept for a re-root not seen yet. In memory only.
    kept: Vec<Kept>,
    /// Pass ids seen since the last re-root. Saved.
    pass_ids: Vec<ObjectId>,
    /// Passes honoured now. A restart ends them.
    passes: Vec<Honoured>,
    /// Every `notice_id` this machine has ever applied a lift for (§3.6): a lift is
    /// never undone at a machine, whatever a later re-root's state says. Saved.
    lifted: Vec<ObjectId>,
}

/// How many token approvals a notice against `target` needs: two for a hub or the
/// member whose role is signer, one for any other.
fn approvals_needed(state: &State, target: &[u8; 16]) -> usize {
    let hub = state.hubs.iter().any(|h| &h.peer_id == target);
    let signer = state
        .members
        .iter()
        .any(|m| &m.peer_id == target && m.role == 5);
    if hub || signer { 2 } else { 1 }
}

fn listed(state: &State, peer: &[u8; 16]) -> bool {
    state.members.iter().any(|m| &m.peer_id == peer)
        || state.hubs.iter().any(|h| &h.peer_id == peer)
}

impl Notices {
    /// What was saved: the notices in force and the pass ids seen.
    pub fn restore(
        in_force: Vec<Notice>,
        pass_ids: Vec<ObjectId>,
        lifted: Vec<ObjectId>,
    ) -> Notices {
        Notices {
            in_force,
            kept: Vec::new(),
            pass_ids,
            passes: Vec::new(),
            lifted,
        }
    }

    /// Every `notice_id` it has ever applied a lift for: saved.
    pub fn lifted(&self) -> &[ObjectId] {
        &self.lifted
    }

    /// The working state's lifted list is taken into the machine's own.
    fn take_lifts(&mut self, state: &State) {
        for id in &state.lifted {
            if !self.lifted.contains(id) {
                self.lifted.push(*id);
            }
        }
    }

    fn is_lifted(&self, state: &State, id: &ObjectId) -> bool {
        state.lifted.contains(id) || self.lifted.contains(id)
    }

    /// The notices in force: saved, shown in the machine's status, and given to every
    /// new session.
    pub fn in_force(&self) -> &[Notice] {
        &self.in_force
    }

    /// The pass ids seen since the last re-root: saved.
    pub fn pass_ids(&self) -> &[ObjectId] {
        &self.pass_ids
    }

    /// The machines suspended here.
    pub fn suspended(&self) -> Vec<[u8; 16]> {
        self.in_force.iter().map(|n| n.peer_id).collect()
    }

    /// The holders whose pass is honoured now.
    pub fn passed(&self) -> Vec<[u8; 16]> {
        self.passes.iter().map(|p| p.holder).collect()
    }

    /// The notices kept for a re-root not seen yet (in memory only).
    pub fn kept(&self) -> Vec<ObjectId> {
        self.kept.iter().map(|k| k.notice.notice_id).collect()
    }

    /// The passes honoured now.
    pub fn honoured(&self) -> Vec<ObjectId> {
        self.passes.iter().map(|p| p.id).collect()
    }

    /// §7's list for one notice against the working state, in its order.
    fn judge<P: Provider>(&self, p: &P, view: &View<'_>, notice: &Notice) -> Verdict {
        use NoticeRefusal as Why;
        if notice.network_id != view.network_id {
            return Verdict::Refuse(Why::Network);
        }
        if notice.verify(p).is_err() {
            return Verdict::Refuse(Why::Signature);
        }
        self.judge_fields(view, notice, true)
    }

    /// §7's list after the network and the signatures, in its order. `count`: whether
    /// the NUMBER of approvals is judged (not for a notice that is still being signed).
    fn judge_fields(&self, view: &View<'_>, notice: &Notice, count: bool) -> Verdict {
        use NoticeRefusal as Why;
        if notice.epoch != view.epoch && Some(notice.epoch) != view.base_epoch {
            // One the machine does not recognise may name a re-root it has not
            // received; any other is refused.
            return if notice.epoch > view.epoch {
                Verdict::Keep
            } else {
                Verdict::Refuse(Why::Epoch)
            };
        }
        let state = view.state;
        let tokens = notice
            .approvals
            .iter()
            .all(|(key, _)| matches!(key[0], 1 | 2) && state.admin.contains(key));
        if !tokens || (count && notice.approvals.len() < approvals_needed(state, &notice.peer_id)) {
            return Verdict::Refuse(Why::Approvals);
        }
        if self.is_lifted(state, &notice.notice_id) {
            return Verdict::Refuse(Why::Lifted);
        }
        // "A member or hub in its working state" (§7): the working state treats as
        // removed whoever a valid entry this machine holds removes, on any branch
        // (§4.2), which is the carried-removal list.
        if !listed(state, &notice.peer_id) || view.carried.contains(&notice.peer_id) {
            return Verdict::Refuse(Why::Target);
        }
        if self.in_force.iter().any(|n| n.peer_id == notice.peer_id) {
            return Verdict::Refuse(Why::Repeat);
        }
        for (key, _) in &notice.approvals {
            let by_key = self
                .in_force
                .iter()
                .filter(|n| n.approvals.iter().any(|(k, _)| k == key))
                .count();
            if by_key >= MAX_BY_KEY {
                return Verdict::Full(*key);
            }
        }
        Verdict::Act
    }

    /// A notice arrives on a session (`None`: imported from a file).
    pub fn give<P: Provider>(
        &mut self,
        p: &P,
        view: &View<'_>,
        bytes: &[u8],
        session: Option<u64>,
    ) -> Vec<Noted> {
        let notice = match Notice::decode(bytes) {
            Ok(notice) => notice,
            Err(why) => return vec![Noted::Refuse(None, NoticeRefusal::Malformed(why))],
        };
        let id = notice.notice_id;
        // What is cheap first (§8.2): a notice the machine already holds, or whose id
        // is lifted, is dropped before any signature is verified.
        if notice.network_id == view.network_id {
            if self.in_force.iter().any(|n| n.notice_id == id) {
                return vec![Noted::Refuse(Some(id), NoticeRefusal::Repeat)];
            }
            if self.kept.iter().any(|k| k.notice.notice_id == id) {
                return Vec::new();
            }
            if self.is_lifted(view.state, &id) {
                return vec![Noted::Refuse(Some(id), NoticeRefusal::Lifted)];
            }
        }
        match self.judge(p, view, &notice) {
            Verdict::Act => {
                self.kept.retain(|k| k.notice.notice_id != id);
                let mut out = vec![Noted::Act(id)];
                self.in_force.push(notice);
                self.end_passes(view, &mut out);
                out
            }
            Verdict::Keep => {
                if self.kept.iter().any(|k| k.notice == notice) {
                    return Vec::new();
                }
                let from_session = session.map_or(0, |s| {
                    self.kept.iter().filter(|k| k.session == Some(s)).count()
                });
                if self.kept.len() >= MAX_KEPT || from_session >= MAX_KEPT_SESSION {
                    return vec![Noted::Refuse(Some(id), NoticeRefusal::KeptFull)];
                }
                self.kept.push(Kept {
                    notice,
                    session,
                    age: 0,
                });
                vec![Noted::Keep(id)]
            }
            Verdict::Full(key) => vec![Noted::KeyFull(key, id)],
            Verdict::Refuse(why) => vec![Noted::Refuse(Some(id), why)],
        }
    }

    /// Seconds until [`tick`](Self::tick) next does something by the clock alone: a
    /// kept notice ages out (600 seconds), or a pass this machine honours ends.
    /// `None`: no notice is kept and no pass runs.
    pub fn due_in(&self) -> Option<u64> {
        let kept = self.kept.iter().map(|k| KEPT_SECONDS.saturating_sub(k.age));
        let passes = self.passes.iter().map(|p| p.left);
        kept.chain(passes).min()
    }

    /// `seconds` of the machine's continuous clock have run: kept notices age out and
    /// passes run down.
    pub fn tick(&mut self, seconds: u64) -> Vec<Noted> {
        let mut out = Vec::new();
        for kept in &mut self.kept {
            kept.age = kept.age.saturating_add(seconds);
        }
        let mut gone: Vec<ObjectId> = self
            .kept
            .iter()
            .filter(|k| k.age >= KEPT_SECONDS)
            .map(|k| k.notice.notice_id)
            .collect();
        gone.sort_unstable();
        self.kept.retain(|k| k.age < KEPT_SECONDS);
        out.extend(gone.into_iter().map(Noted::DropKept));
        for pass in &mut self.passes {
            pass.left = pass.left.saturating_sub(seconds);
        }
        out.extend(
            self.passes
                .iter()
                .filter(|p| p.left == 0)
                .map(|p| Noted::PassEnd(p.id)),
        );
        self.passes.retain(|p| p.left > 0);
        out
    }

    /// The working state changed by an ordinary entry, accepted or kept beside the
    /// chain: a notice ends when its target is removed or its key replaced (it is then
    /// no member or hub, or it is on the carried-removal list: §4.3, draft 50), or a
    /// reinstate lists it; a pass ends when its holder is out.
    pub fn after_entry(&mut self, view: &View<'_>) -> Vec<Noted> {
        let mut out = Vec::new();
        let state = view.state;
        self.take_lifts(state);
        let mut ended: Vec<ObjectId> = self
            .in_force
            .iter()
            .filter(|n| {
                !listed(state, &n.peer_id)
                    || view.carried.contains(&n.peer_id)
                    || self.lifted.contains(&n.notice_id)
            })
            .map(|n| n.notice_id)
            .collect();
        ended.sort_unstable();
        self.in_force.retain(|n| !ended.contains(&n.notice_id));
        out.extend(ended.into_iter().map(Noted::End));
        self.end_passes(view, &mut out);
        out
    }

    /// A removal or a suspension always overrides a pass (§10 step 4).
    fn end_passes(&mut self, view: &View<'_>, out: &mut Vec<Noted>) {
        let suspended = self.suspended();
        let state = view.state;
        let carried = view.carried;
        let over = |holder: &[u8; 16]| {
            !state.members.iter().any(|m| &m.peer_id == holder)
                || suspended.contains(holder)
                || carried.contains(holder)
        };
        out.extend(
            self.passes
                .iter()
                .filter(|p| over(&p.holder))
                .map(|p| Noted::PassEnd(p.id)),
        );
        self.passes.retain(|p| !over(&p.holder));
    }

    /// For an approver device (§1): whether this machine would act on a notice with
    /// these fields once the keys beside it have signed it and it has the approvals its
    /// target needs: §7's own list, less the signatures and the count. `Ok` is the
    /// number of approvals the target needs.
    pub fn judge_unsigned(&self, view: &View<'_>, notice: &Notice) -> Result<usize, Unsigned> {
        if notice.network_id != view.network_id {
            return Err(Unsigned::Refused(NoticeRefusal::Network));
        }
        match self.judge_fields(view, notice, false) {
            Verdict::Act => Ok(approvals_needed(view.state, &notice.peer_id)),
            Verdict::Keep => Err(Unsigned::EpochAhead),
            Verdict::Full(key) => Err(Unsigned::KeyFull(key)),
            Verdict::Refuse(why) => Err(Unsigned::Refused(why)),
        }
    }

    /// §7, "A re-root ends every notice...": whether a notice in force stays across a
    /// re-root whose view is `view`.
    fn stays(&self, n: &Notice, view: &View<'_>) -> bool {
        (n.epoch == view.epoch || Some(n.epoch) == view.base_epoch)
            && n.approvals
                .iter()
                .all(|(key, _)| view.state.admin.contains(key))
            && listed(view.state, &n.peer_id)
            && !view.carried.contains(&n.peer_id)
            && !self.is_lifted(view.state, &n.notice_id)
    }

    /// The notices in force that a re-root with this view would end, by the rule
    /// [`Notices::after_reroot`] applies (for an approver device to show, §1).
    pub fn ended_by(&self, view: &View<'_>) -> Vec<&Notice> {
        self.in_force
            .iter()
            .filter(|n| !self.stays(n, view))
            .collect()
    }

    /// A re-root was applied; `view` is the new one. A notice in force ends unless its
    /// epoch is the re-root's own or the `base_epoch` it names and every key that
    /// approved it is in the new admin list (and it still passes what an entry could
    /// have changed). Then each kept notice is run through the whole list, in ascending
    /// order of `notice_id`. Every pass ends, and the list of pass ids is emptied.
    pub fn after_reroot<P: Provider>(&mut self, p: &P, view: &View<'_>) -> Vec<Noted> {
        let mut out = Vec::new();
        let state = view.state;
        self.take_lifts(state);
        let mut ended: Vec<ObjectId> = self
            .in_force
            .iter()
            .filter(|n| !self.stays(n, view))
            .map(|n| n.notice_id)
            .collect();
        ended.sort_unstable();
        self.in_force.retain(|n| !ended.contains(&n.notice_id));
        out.extend(ended.into_iter().map(Noted::End));
        let mut kept = std::mem::take(&mut self.kept);
        kept.sort_by_key(|k| k.notice.notice_id);
        for one in kept {
            let id = one.notice.notice_id;
            match self.judge(p, view, &one.notice) {
                Verdict::Act => {
                    self.in_force.push(one.notice);
                    out.push(Noted::Act(id));
                }
                Verdict::Full(key) => {
                    out.push(Noted::KeyFull(key, id));
                    out.push(Noted::DropKept(id));
                }
                Verdict::Keep | Verdict::Refuse(_) => out.push(Noted::DropKept(id)),
            }
        }
        out.extend(self.passes.drain(..).map(|p| Noted::PassEnd(p.id)));
        self.pass_ids.clear();
        out
    }

    /// A pass arrives in a `PASS` frame on a session with `session_peer`. `on_chain`
    /// gives the epoch of an entry on this machine's chain. `me`: this machine's
    /// `peer_id`.
    ///
    /// Step 2's fetch is the caller's: it brings the entries up to the pass's `head`
    /// first, and gives the pass after.
    pub fn give_pass<P: Provider>(
        &mut self,
        p: &P,
        view: &View<'_>,
        on_chain: &dyn Fn(&[u8; 32]) -> Option<u64>,
        me: &[u8; 16],
        bytes: &[u8],
        session_peer: &[u8; 16],
    ) -> Vec<Noted> {
        use PassRefusal as Why;
        let pass = match Pass::decode(bytes) {
            Ok(pass) => pass,
            Err(why) => return vec![Noted::RefusePass(None, Why::Malformed(why))],
        };
        let id = pass.pass_id;
        let state = view.state;
        let refuse = |why| vec![Noted::RefusePass(Some(id), why)];
        if pass.network_id != view.network_id {
            return refuse(Why::Network);
        }
        // Step 8 first (§10, draft 42): a pass whose id it has seen, or any pass while
        // the list is full, is dropped before any signature is verified.
        if self.pass_ids.contains(&id) || self.pass_ids.len() >= MAX_PASS_IDS {
            return refuse(Why::Seen);
        }
        if &pass.holder != session_peer {
            return refuse(Why::Session);
        }
        if on_chain(&pass.head).is_none() {
            return refuse(Why::Head);
        }
        if pass.approvals[0].0 == pass.approvals[1].0
            || pass.verify_approvals(p, &state.admin).is_err()
        {
            return refuse(Why::Approvals);
        }
        if !state.members.iter().any(|m| m.peer_id == pass.holder)
            || self.suspended().contains(&pass.holder)
            || view.carried.contains(&pass.holder)
        {
            return refuse(Why::Holder);
        }
        if !pass.targets.contains(me) {
            return refuse(Why::Target);
        }
        if pass.epoch != view.epoch {
            return refuse(Why::Epoch);
        }
        let beat = &pass.heartbeat;
        if beat.network_id != view.network_id
            || beat.verify(&state.signer).is_err()
            || on_chain(&beat.head).is_none_or(|epoch| epoch < view.epoch)
            || view
                .top
                .is_some_and(|top| beat.issued.saturating_add(PASS_HEARTBEAT_AGE) < top)
        {
            return refuse(Why::Heartbeat);
        }
        self.pass_ids.push(id);
        self.passes.push(Honoured {
            id,
            holder: pass.holder,
            left: u64::from(pass.dur),
        });
        vec![Noted::Passed(id)]
    }

    /// §10, "The holder's side" (draft 108): a pass in a file at its holder. "The
    /// holder judges the pass before it holds it, as a target does, by every step that
    /// does not need it to be a target", in a target's order: step 8 on this machine's
    /// own list, then 2, 3, 4 read for itself, 6 and 7. Steps 1 and 5 are a target's
    /// alone. The caller has decoded it and found it to be of this network, with this
    /// machine as its holder.
    ///
    /// A pass that is taken has its id saved in the list of ids seen, "so a pass file
    /// opens the holder's side once"; nothing is saved for one that is refused.
    pub fn take_as_holder<P: Provider>(
        &mut self,
        p: &P,
        view: &View<'_>,
        on_chain: &dyn Fn(&[u8; 32]) -> Option<u64>,
        pass: &Pass,
    ) -> Result<(), PassRefusal> {
        use PassRefusal as Why;
        let state = view.state;
        let own = pass.pass_id;
        // Step 8, before any signature is verified.
        let seen = self.pass_ids.contains(&own);
        if seen || self.pass_ids.len() >= MAX_PASS_IDS {
            return Err(Why::Seen);
        }
        // Step 2: it has nobody to fetch from.
        let head_epoch = on_chain(&pass.head);
        if head_epoch.is_none() {
            return Err(Why::Head);
        }
        // Step 3.
        let [(first, _), (second, _)] = &pass.approvals;
        let two_tokens = first != second && pass.verify_approvals(p, &state.admin).is_ok();
        if !two_tokens {
            return Err(Why::Approvals);
        }
        // Step 4, read for itself: "in its working state it is a member, not removed,
        // and no notice against it is in force".
        let me = pass.holder;
        let member = state.members.iter().any(|m| m.peer_id == me);
        let out = self.suspended().contains(&me) || view.carried.contains(&me);
        if !member || out {
            return Err(Why::Holder);
        }
        // Step 6.
        let epoch_is_mine = pass.epoch == view.epoch;
        if !epoch_is_mine {
            return Err(Why::Epoch);
        }
        // Step 7: "a pass too old for a target is too old for its holder".
        let beat = &pass.heartbeat;
        let names_chain = on_chain(&beat.head).is_some_and(|epoch| epoch >= view.epoch);
        let signed = beat.network_id == view.network_id && beat.verify(&state.signer).is_ok();
        let too_old = view
            .top
            .is_some_and(|top| beat.issued.saturating_add(PASS_HEARTBEAT_AGE) < top);
        if !names_chain || !signed || too_old {
            return Err(Why::Heartbeat);
        }
        self.pass_ids.push(own);
        Ok(())
    }
}
