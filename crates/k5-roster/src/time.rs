//! Heartbeats and the lease (§6): `top`, `est`, the lowering rule, the operator's
//! settle, and what a re-root does to time (§6.5).
//!
//! [`Clock`] is the part of a [`crate::reroot::Machine`] that keeps them. It has no
//! clock of its own: the caller says how many seconds have run. **The caller saves
//! `top` on every change and `est` every 60 seconds** (and when a re-root, a settle or
//! a re-arm sets it); [`Clock::restore`] starts from what was saved.
//!
//! **Re-arming after a start (§6.3 rule 7, draft 53).** A member that has started and
//! has since neither accepted a heartbeat nor applied a re-root is given back the lease
//! it had when more than half of the hubs in its list have handed it, each on its own
//! session, the same heartbeat whose `issued` equals `top`. `top` does not move; `est`
//! gains 60 seconds, **which the caller saves before the lease is used**
//! ([`Timed::Rearm`]). `top` must have come from an accepted heartbeat: that is one flag
//! the caller saves with `top` ([`Clock::top_is_a_heartbeat`]).

use k5control::objects::Heartbeat;
use k5control::state::{Malformed, State};

/// `est` comes down by the whole seconds in this fraction of the time since the mark:
/// one second for each 5,000 (200 millionths).
pub const LOWER_EVERY: u64 = 5_000;
/// The most one heartbeat lowers `est`, in seconds.
pub const LOWER_MOST: u64 = 121;
/// `k5net time settle` acts only this many seconds after an accepted heartbeat.
pub const SETTLE_WINDOW: u64 = 60;
/// What a re-arm adds to `est`, in seconds: what a start can have lost (rule 3).
pub const REARM_ADDS: u64 = 60;
/// The most different heartbeats of `top`'s `issued` one hub is counted for at a time
/// (§6.3 rule 7, draft 54): one more forgets the one that hub was first counted for.
pub const HANDED_MOST: usize = 4;

/// Why a heartbeat is refused (§6.2). It names the rule for a log line; it is never
/// sent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeartbeatRefusal {
    /// Step 1: the bytes are not a heartbeat (an `issued` of 2^61 or more among them).
    Malformed(Malformed),
    /// Step 1: another network's.
    Network,
    /// Step 2: its `signer_gen` is not the active signer key's, or the signature does
    /// not verify under that key.
    Signer,
    /// Step 3: its `head` is not on this machine's chain.
    Head,
    /// Step 3: its `epoch` is below `time_epoch`.
    Epoch,
    /// Step 4: its `issued` is not above `top`.
    NotNewer,
}

/// One thing done with time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Timed {
    /// A heartbeat is accepted: `top` is its `issued`. The caller saves `top`.
    Accept(u64),
    /// A heartbeat is refused.
    Refuse(HeartbeatRefusal),
    /// The operator's settle: `est` is set down to `top`. The caller saves `est`.
    Settled,
    /// The settle is refused and changes nothing: no heartbeat was accepted in the
    /// last 60 seconds (since the start, and since the last re-root).
    SettleRefused,
    /// Re-armed (§6.3 rule 7) by the heartbeat handed now, which is not accepted:
    /// `top` is where it was and `est` is this, 60 seconds more. **The caller saves
    /// `est` before it lets the lease be used.**
    Rearm(u64),
}

/// Who handed a heartbeat over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum From<'a> {
    /// That hub, on its own session with this machine.
    Hub(&'a [u8; 16]),
    /// Anyone and anything else: a member that is not a hub, a file.
    Other,
}

/// A machine's signer time.
#[derive(Clone, Debug, Default)]
pub struct Clock {
    /// The highest `issued` accepted; `None` for a machine that has just joined.
    top: Option<u64>,
    /// Its estimate of signer time now.
    est: Option<u64>,
    /// Seconds of its clock since the mark: the latest of the last heartbeat that
    /// lowered `est`, the last re-root, the last settle, the start. Not saved.
    since_mark: u64,
    /// Seconds since the last accepted heartbeat (since the start and the last
    /// re-root); `None` if there is none.
    since_heartbeat: Option<u64>,
    /// Whether `top` is an accepted heartbeat's `issued` (not a re-root's `time`).
    /// Saved with `top`.
    top_heartbeat: bool,
    /// It has started from what it saved, and nothing since has made it Fresh or set
    /// its time: the one condition in which it may be re-armed.
    started: bool,
    /// It was re-armed since its start, and no heartbeat was accepted and no re-root
    /// applied after that.
    rearmed: bool,
    /// Since the start: each hand-over that counts, in the order they came: the hub,
    /// and the signed part of the heartbeat of `top`'s `issued` it handed. A hub is in
    /// it once for a heartbeat and for at most [`HANDED_MOST`] heartbeats. Not saved.
    handed: Vec<([u8; 16], Vec<u8>)>,
}

impl Clock {
    /// A machine that starts from what it saved: `top` is the saved value, and `est`
    /// its saved value or `top`, whichever is higher (§6.3 rule 3). It has accepted no
    /// heartbeat since its start, and the start is a mark. `top_heartbeat`: the flag
    /// saved with `top`.
    pub fn restore(top: Option<u64>, est: Option<u64>, top_heartbeat: bool) -> Clock {
        Clock {
            top,
            est: est.max(top),
            since_mark: 0,
            since_heartbeat: None,
            top_heartbeat: top_heartbeat && top.is_some(),
            started: true,
            rearmed: false,
            handed: Vec::new(),
        }
    }

    /// Whether `top` is an accepted heartbeat's (§6.3 rule 7): saved with `top`, on
    /// every change of either.
    pub fn top_is_a_heartbeat(&self) -> bool {
        self.top_heartbeat
    }

    /// Whether the machine was re-armed since its start, with no heartbeat accepted
    /// and no re-root applied after it.
    pub fn rearmed(&self) -> bool {
        self.rearmed
    }

    /// `top`: saved on every change.
    pub fn top(&self) -> Option<u64> {
        self.top
    }

    /// `est`: saved every 60 seconds.
    pub fn est(&self) -> Option<u64> {
        self.est
    }

    /// Whether a lease of `seconds` holds (§6.3 rule 4): `est − top` is no more than
    /// it, and since the start and the last re-root a heartbeat has been accepted or
    /// the machine has been re-armed.
    pub fn lease_holds(&self, seconds: u64) -> bool {
        match (
            self.since_heartbeat.is_some() || self.rearmed,
            self.top,
            self.est,
        ) {
            (true, Some(top), Some(est)) => est.saturating_sub(top) <= seconds,
            _ => false,
        }
    }

    /// Seconds until a lease of `seconds` that holds now no longer does, the clock
    /// alone running (rule 4): the first second at which `est` is more than `seconds`
    /// above `top`. `None`: it does not hold.
    pub fn lease_ends_in(&self, seconds: u64) -> Option<u64> {
        if !self.lease_holds(seconds) {
            return None;
        }
        let age = self.est?.saturating_sub(self.top?);
        Some(seconds - age + 1)
    }

    /// `seconds` of the machine's continuous clock have run (rule 1).
    pub fn tick(&mut self, seconds: u64) {
        if let Some(est) = &mut self.est {
            *est = est.saturating_add(seconds);
        }
        self.since_mark = self.since_mark.saturating_add(seconds);
        if let Some(since) = &mut self.since_heartbeat {
            *since = since.saturating_add(seconds);
        }
    }

    /// A heartbeat arrives (§6.2). `on_chain`: whether an entry is on this machine's
    /// chain; `time_epoch`: the epoch of its last re-root. `from`: who handed it over;
    /// `member`: this machine is not a hub (a hub is never re-armed, rule 7).
    #[allow(clippy::too_many_arguments)]
    pub fn give(
        &mut self,
        network_id: &[u8; 32],
        state: &State,
        time_epoch: u64,
        on_chain: &dyn Fn(&[u8; 32]) -> bool,
        bytes: &[u8],
        from: From<'_>,
        member: bool,
    ) -> Timed {
        use HeartbeatRefusal as Why;
        let beat = match Heartbeat::decode(bytes) {
            Ok(beat) => beat,
            Err(why) => return Timed::Refuse(Why::Malformed(why)),
        };
        if &beat.network_id != network_id {
            return Timed::Refuse(Why::Network);
        }
        // What is cheap first: one that is not newer costs no signature check (§8.2).
        if self.top.is_some_and(|top| beat.issued <= top) {
            if let (From::Hub(hub), true) = (from, member)
                && self.top == Some(beat.issued)
                && let Some(est) = self.count(state, time_epoch, on_chain, &beat, hub)
            {
                return Timed::Rearm(est);
            }
            // Not accepted either way: one that only counts is refused too (§6.2 step 4).
            return Timed::Refuse(Why::NotNewer);
        }
        if beat.signer_gen != state.signer_gen || beat.verify(&state.signer).is_err() {
            return Timed::Refuse(Why::Signer);
        }
        if !on_chain(&beat.head) {
            return Timed::Refuse(Why::Head);
        }
        if beat.epoch < time_epoch {
            return Timed::Refuse(Why::Epoch);
        }
        self.top = Some(beat.issued);
        match self.est {
            None => self.est = Some(beat.issued),
            Some(est) if beat.issued >= est => self.est = Some(beat.issued),
            Some(est) => {
                // Rule 2: toward `issued`, by the allowance and no more.
                let allowance = (self.since_mark / LOWER_EVERY).min(LOWER_MOST);
                let lowered = allowance.min(est - beat.issued);
                self.est = Some(est - lowered);
                if lowered >= 1 {
                    self.since_mark = 0;
                }
            }
        }
        self.since_heartbeat = Some(0);
        self.top_heartbeat = true;
        self.fresh_or_set();
        Timed::Accept(beat.issued)
    }

    /// An accepted heartbeat, a re-root or a re-arm: the count is dropped and nothing
    /// re-arms until the next start.
    fn fresh_or_set(&mut self) {
        self.started = false;
        self.rearmed = false;
        self.handed.clear();
    }

    /// Rule 7's count. `beat`'s `issued` equals `top` and `hub` handed it on its own
    /// session. Returns the new `est` if this hand-over re-arms the machine.
    fn count(
        &mut self,
        state: &State,
        time_epoch: u64,
        on_chain: &dyn Fn(&[u8; 32]) -> bool,
        beat: &Heartbeat,
        hub: &[u8; 16],
    ) -> Option<u64> {
        // Only after a start, before anything made it Fresh or set its time; only on
        // a `top` that is a heartbeat's; only from a hub of the list as it stands.
        if !self.started || self.since_heartbeat.is_some() || !self.top_heartbeat {
            return None;
        }
        let listed = |id: &[u8; 16]| state.hubs.iter().any(|h| &h.peer_id == id);
        if !listed(hub) {
            return None;
        }
        let signed = beat.signed_part();
        let counted = self
            .handed
            .iter()
            .any(|(h, part)| h == hub && part == &signed);
        if !counted {
            // §6.2 steps 2 and 3, as for any heartbeat. (One this hub is already
            // counted for was checked then: handed again it costs no signature,
            // changes nothing and is not another heartbeat.)
            if beat.signer_gen != state.signer_gen
                || beat.verify(&state.signer).is_err()
                || !on_chain(&beat.head)
                || beat.epoch < time_epoch
            {
                return None;
            }
            // A hub is counted for at most `HANDED_MOST` different heartbeats at a
            // time: one more forgets the one it was first counted for among those it
            // is still counted for, and only this hub's count of it.
            if self.handed.iter().filter(|(h, _)| h == hub).count() >= HANDED_MOST
                && let Some(oldest) = self.handed.iter().position(|(h, _)| h == hub)
            {
                self.handed.remove(oldest);
            }
            self.handed.push((*hub, signed.clone()));
        }
        // More than half of the hubs in the list as it stands now: a hub that left
        // the list since it handed the heartbeat counts for nothing.
        let with = self
            .handed
            .iter()
            .filter(|(h, part)| part == &signed && listed(h))
            .count();
        if with * 2 <= state.hubs.len() {
            return None;
        }
        let est = self.est?.saturating_add(REARM_ADDS);
        self.est = Some(est);
        self.fresh_or_set();
        self.rearmed = true;
        Some(est)
    }

    /// A re-root was applied (§6.5): `top` is its `time`; `est` is the higher of `est`
    /// and `time`, or `time` itself with `lower`; no heartbeat counts as accepted until
    /// the next. The caller saves both.
    pub fn reroot(&mut self, time: u64, lower: bool) {
        self.top = Some(time);
        self.est = Some(if lower {
            time
        } else {
            self.est.map_or(time, |est| est.max(time))
        });
        self.since_mark = 0;
        self.since_heartbeat = None;
        // Its time is a re-root's now: nothing re-arms on it (rule 7).
        self.top_heartbeat = false;
        self.fresh_or_set();
    }

    /// The operator runs `k5net time settle` and confirms (§6.3).
    pub fn settle(&mut self) -> Timed {
        match (self.since_heartbeat, self.top) {
            (Some(since), Some(top)) if since <= SETTLE_WINDOW => {
                self.est = Some(top);
                self.since_mark = 0;
                Timed::Settled
            }
            _ => Timed::SettleRefused,
        }
    }
}
