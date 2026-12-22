//! The state after a change (§2.3, §3; §2.4 step 3): a pure function of the state at
//! the parent and the change.
//!
//! This is step 3 and step 4 of §2.4 and nothing else. Who approved the entry, whether
//! it is the next one after the head, and what a machine then does are not here; nor is
//! a re-root, whose state arrives whole (§4.3).

use k5p_crypto::Provider;

use crate::entry::Change;
use crate::state::{Hub, Malformed, Member, State, peer_id};

/// The most ids the removed list holds (§2.4 step 3).
pub const MAX_REMOVED: usize = 65_535;

/// Why a change does not apply to a state. It names the rule for a log line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// A birth or a re-root: not a change that is applied to a state.
    NotOrdinary,
    /// The `peer_id` named is not a member or a hub of the state.
    Unknown,
    /// The `peer_id` of a new record is already a member, a hub, or removed.
    Reused,
    /// A new member's binding counter is not 0.
    Counter,
    /// A binding's counter is not the record's current counter + 1 (§2.4 step 4).
    BindingCounter,
    /// A change to a hub (`0x05`) does not carry the hub's current binding counter.
    HubCounter,
    /// A key replacement's new record is not of the kind the old `peer_id` names, or
    /// changes more than the device key.
    Replacement,
    /// The removed list already holds 65,535 ids.
    RemovedFull,
    /// The state the change gives is malformed: the reason is the state's.
    State(Malformed),
}

/// Puts `id` into an ascending list, keeping it ascending.
fn insert<T: Ord + Copy>(list: &mut Vec<T>, id: T) {
    if let Err(at) = list.binary_search(&id) {
        list.insert(at, id);
    }
}

fn retire(state: &mut State, id: [u8; 16]) -> Result<(), Refused> {
    if state.removed.len() >= MAX_REMOVED {
        return Err(Refused::RemovedFull);
    }
    insert(&mut state.removed, id);
    Ok(())
}

/// True if `id` is a member, a hub or removed in `state`.
fn listed(state: &State, id: &[u8; 16]) -> bool {
    state.members.iter().any(|m| &m.peer_id == id)
        || state.hubs.iter().any(|h| &h.peer_id == id)
        || state.removed.binary_search(id).is_ok()
}

fn add_member(state: &mut State, member: Member) {
    let at = state
        .members
        .partition_point(|m| m.peer_id < member.peer_id);
    state.members.insert(at, member);
}

fn add_hub(state: &mut State, hub: Hub) {
    let at = state.hubs.partition_point(|h| h.peer_id < hub.peer_id);
    state.hubs.insert(at, hub);
}

/// The state that `change` gives when applied to `parent`, or why it gives none. The
/// result is well formed (§3).
pub fn apply<P: Provider>(p: &P, parent: &State, change: &Change) -> Result<State, Refused> {
    let mut state = parent.clone();
    match change {
        Change::Birth(_) | Change::Reroot { .. } => return Err(Refused::NotOrdinary),
        Change::AddMember(member) => {
            if listed(&state, &member.peer_id) {
                return Err(Refused::Reused);
            }
            if member.counter != 0 {
                return Err(Refused::Counter);
            }
            add_member(&mut state, (**member).clone());
        }
        Change::Remove(id) => {
            let before = state.members.len() + state.hubs.len();
            state.members.retain(|m| &m.peer_id != id);
            state.hubs.retain(|h| &h.peer_id != id);
            if state.members.len() + state.hubs.len() == before {
                return Err(Refused::Unknown);
            }
            retire(&mut state, *id)?;
        }
        Change::Binding {
            peer_id,
            counter,
            s,
            ek_s,
            suites,
        } => {
            // A member's and a hub's record hold the same four fields.
            let (current, record_s, record_ek, record_suites) =
                if let Some(m) = state.members.iter_mut().find(|m| &m.peer_id == peer_id) {
                    (&mut m.counter, &mut m.s, &mut m.ek_s, &mut m.suites)
                } else if let Some(h) = state.hubs.iter_mut().find(|h| &h.peer_id == peer_id) {
                    (&mut h.counter, &mut h.s, &mut h.ek_s, &mut h.suites)
                } else {
                    return Err(Refused::Unknown);
                };
            if current.checked_add(1) != Some(*counter) {
                return Err(Refused::BindingCounter);
            }
            *current = *counter;
            *record_s = *s;
            *record_ek = ek_s.clone();
            *record_suites = *suites;
        }
        Change::ReplaceMemberKey(old, new) => {
            let Some(at) = state.members.iter().position(|m| &m.peer_id == old) else {
                // A hub's key is replaced by a hub record, never by a member's.
                return Err(if state.hubs.iter().any(|h| &h.peer_id == old) {
                    Refused::Replacement
                } else {
                    Refused::Unknown
                });
            };
            let was = state.members.remove(at);
            // Everything but the device key (and the id that is its hash) stays.
            let mut kept = was;
            kept.device = new.device.clone();
            kept.peer_id = new.peer_id;
            if kept != **new {
                return Err(Refused::Replacement);
            }
            if new.peer_id != peer_id(p, &new.device) {
                return Err(Refused::State(Malformed::PeerId));
            }
            if listed(&state, &new.peer_id) || &new.peer_id == old {
                return Err(Refused::Reused);
            }
            retire(&mut state, *old)?;
            add_member(&mut state, (**new).clone());
        }
        Change::ReplaceHubKey(old, new) => {
            let Some(at) = state.hubs.iter().position(|h| &h.peer_id == old) else {
                return Err(if state.members.iter().any(|m| &m.peer_id == old) {
                    Refused::Replacement
                } else {
                    Refused::Unknown
                });
            };
            let was = state.hubs.remove(at);
            let mut kept = was;
            kept.device = new.device.clone();
            kept.peer_id = new.peer_id;
            if kept != **new {
                return Err(Refused::Replacement);
            }
            if new.peer_id != peer_id(p, &new.device) {
                return Err(Refused::State(Malformed::PeerId));
            }
            if listed(&state, &new.peer_id) || &new.peer_id == old {
                return Err(Refused::Reused);
            }
            retire(&mut state, *old)?;
            add_hub(&mut state, (**new).clone());
        }
        Change::SetHub(hub) => {
            if let Some(at) = state.hubs.iter().position(|h| h.peer_id == hub.peer_id) {
                // A change: the record is replaced whole, except that it must carry
                // the hub's current binding counter. One that set it back would let an
                // old binding (`0x03`) be played again.
                if hub.counter != state.hubs[at].counter {
                    return Err(Refused::HubCounter);
                }
                state.hubs[at] = (**hub).clone();
            } else {
                if listed(&state, &hub.peer_id) {
                    return Err(Refused::Reused);
                }
                add_hub(&mut state, (**hub).clone());
            }
        }
        Change::SetRules(rules) => state.rules = rules.clone(),
        Change::SetLeases(leases) => state.leases = *leases,
        Change::Reinstate(ids) => {
            for id in ids {
                insert(&mut state.lifted, *id);
            }
        }
    }
    state.well_formed(p).map_err(Refused::State)?;
    Ok(state)
}
