//! This machine's own device-key replacement (control §3.4, change `0x04`; interface
//! v2.20).
//!
//! The rule is the same at an apply and at a start, and reads the state alone: if this
//! machine's own `peer_id` is not in the roster and the next device key's (given at
//! `Start`) is, the node says `OwnDeviceReplaced` with it, once since the start. The
//! daemon then makes that key its own and starts again as that machine. **From the step
//! that applies the entry the node admits no one** (control §3.4, §2.4: every session the
//! machine held is erased): the `Forget` of each peer it had admitted comes after the
//! entry and the `HEAD` it sends that peer, and before `OwnDeviceReplaced`. If the roster
//! that dropped this machine holds its record again under another key (a replacement
//! that names a key this machine does not hold, or none given), the node says so in an
//! alarm, and the machine is simply removed. A binding of its own that was pending ends
//! with the old `peer_id` (control §3.4, draft 136).
//!
//! **Stated limit:** that alarm is raised at the apply only. A machine that was down when
//! the entry was applied starts as a removed machine without those words; and in a step
//! that applies several entries, one of which changes the new record again, no alarm is
//! raised. The machine is removed all the same.

use k5control::state::{Hub, Member};

use super::*;

/// This machine's own record, as the roster last listed it.
pub(super) enum Own {
    Member(Member),
    Hub(Hub),
}

impl Own {
    /// Whether `state` holds this record again with another device key and the
    /// `peer_id` it gives: a key replacement of this machine, to some key.
    fn replaced_in(&self, state: &State) -> bool {
        match self {
            Own::Member(old) => state.members.iter().any(|m| {
                m.peer_id != old.peer_id && {
                    let mut again = m.clone();
                    again.device = old.device.clone();
                    again.peer_id = old.peer_id;
                    &again == old
                }
            }),
            Own::Hub(old) => state.hubs.iter().any(|h| {
                h.peer_id != old.peer_id && {
                    let mut again = h.clone();
                    again.device = old.device.clone();
                    again.peer_id = old.peer_id;
                    &again == old
                }
            }),
        }
    }
}

/// What a machine says once when it is not in the roster it holds (control §6.3 rule 6).
const REMOVED: &str = "this machine is not in the roster it holds: it is removed and admits no one, a hub included; it comes back only by joining again with a new device key";

impl Node {
    /// At the end of each step, once the state is on the disk, and at a start: this
    /// machine's own record remembered while the roster lists it; else its replacement
    /// said, or the alarm that it names another key, or the alarm that it is removed.
    /// One of the three, once since the start.
    pub(super) fn device_step(&mut self, out: &mut Vec<Effect>) {
        if self.device_said || self.stage != Stage::Running || self.state_waits.is_some() {
            return;
        }
        let Some(machine) = &self.machine else {
            return;
        };
        let (state, head) = (machine.log().state(), machine.log().head());
        let me = self.me;
        let in_members = state.members.iter().position(|m| m.peer_id == me);
        let in_hubs = state.hubs.iter().position(|h| h.peer_id == me);
        if in_members.is_some() || in_hubs.is_some() {
            // Its record is taken again only when the head has moved, as the `Admit`
            // records are.
            if self.own_seen_at != Some(head) {
                self.own_seen = match (in_members, in_hubs) {
                    (Some(i), _) => Some(Own::Member(state.members[i].clone())),
                    (None, Some(i)) => Some(Own::Hub(state.hubs[i].clone())),
                    (None, None) => None,
                };
                self.own_seen_at = Some(head);
            }
            return;
        }
        let listed = |id: &PeerId| {
            state.members.iter().any(|m| &m.peer_id == id)
                || state.hubs.iter().any(|h| &h.peer_id == id)
        };
        if let Some(next) = self.next_me.filter(|next| listed(next)) {
            // (A binding of its own that was pending has ended already with the old
            // `peer_id`, by `binding_ended`: control §3.4, draft 136.)
            self.device_said = true;
            out.push(Effect::OwnDeviceReplaced { peer_id: next });
            return;
        }
        if self
            .own_seen
            .as_ref()
            .is_some_and(|seen| seen.replaced_in(state))
        {
            out.push(Effect::Alarm(Alarm::Other(
                "an entry replaced this machine's device key with a key this node was not given at its start: unless its daemon holds that key and restarts to take it up, this machine is removed from the roster".into(),
            )));
        }
        // Not in the roster it holds, by a removal or by such a replacement (or found so
        // at a start): it admits no one, a hub included (control §6.3 rule 6, draft
        // 139), and says so once, after the alarm of the replacement when there is one.
        self.device_said = true;
        out.push(Effect::Alarm(Alarm::Other(REMOVED.into())));
    }
}
