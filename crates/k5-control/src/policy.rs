//! Who may talk to whom (`k5net-policy-v1.md` §1), and which sessions exist (§2).
//!
//! `may_talk` is the one question a hub asks before it grants a relayed path and a
//! member asks before it answers a handshake. It reads the access rules of the roster
//! state (Control §3.6) and the roles of the members of the machine's WORKING state
//! (Control §4.2); protocols and ports are not looked at.
//!
//! The caller says who is a member of the working state through `role_of`: the role
//! of a member, and `None` for anything else (a hub, a `peer_id` that is no member,
//! a member on the machine's carried-removal list).

use crate::state::{Rule, State};

/// The role of the signer's machine (Control §3.3).
pub const SIGNER_ROLE: u8 = 5;

/// Whether one end of a rule (`kind`, `who`) matches a member of this `peer_id` and
/// `role` (§1's table). "No rule ever matches a member whose role is signer … whatever
/// its kind."
fn end_matches(kind: u8, who: &[u8; 16], peer_id: &[u8; 16], role: u8) -> bool {
    if role == SIGNER_ROLE {
        return false;
    }
    match kind {
        // Any member whose role is not signer.
        0 => true,
        // The role is the first byte of `who`, 1 to 4.
        1 => (1..=4).contains(&who[0]) && role == who[0],
        // The member itself.
        2 => peer_id == who,
        _ => false,
    }
}

/// §1: "`may_talk(a, b)` is true if `a` and `b` are different members and at least one
/// rule's `from` and `to` parts match F = a, T = b, or F = b, T = a." False whenever
/// either is the signer's machine, a hub, or no member of the working state.
pub fn may_talk(
    rules: &[Rule],
    role_of: impl Fn(&[u8; 16]) -> Option<u8>,
    a: &[u8; 16],
    b: &[u8; 16],
) -> bool {
    if a == b {
        return false;
    }
    let (Some(role_a), Some(role_b)) = (role_of(a), role_of(b)) else {
        return false;
    };
    rules.iter().any(|rule| {
        let forward = end_matches(rule.from_kind, &rule.from, a, role_a)
            && end_matches(rule.to_kind, &rule.to, b, role_b);
        let back = end_matches(rule.from_kind, &rule.from, b, role_b)
            && end_matches(rule.to_kind, &rule.to, a, role_a);
        forward || back
    })
}

/// The role of a member of the working state: a member of `state` that is not on the
/// machine's carried-removal list (`carried`). A hub is no member.
pub fn working_role(state: &State, carried: &[[u8; 16]], peer: &[u8; 16]) -> Option<u8> {
    if carried.contains(peer) {
        return None;
    }
    state
        .members
        .iter()
        .find(|m| &m.peer_id == peer)
        .map(|m| m.role)
}

/// [`may_talk`] on a state and the machine's carried-removal list.
pub fn may_talk_in(state: &State, carried: &[[u8; 16]], a: &[u8; 16], b: &[u8; 16]) -> bool {
    may_talk(
        &state.rules,
        |peer| working_role(state, carried, peer),
        a,
        b,
    )
}

/// §2's table: which row decides `admit` at machine `a` for a session with `b`. The
/// table only lowers what the control plane says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Row {
    /// `a` and `b` are the same machine: there is no such session.
    Itself,
    /// `a` is a hub: "at a hub, `admit` for a member is the control plane's answer
    /// alone"; this table is not asked.
    AtHub,
    /// The peer is a hub: at most yes.
    Hub,
    /// "A member whose role is signer, or any member when this machine's role is
    /// signer": at most no.
    Signer,
    /// "A member, and `may_talk(self, peer)`": at most yes.
    MayTalk,
    /// "Any other member (no rule connects the two)": at most no.
    NoRule,
}

impl Row {
    /// Whether the row leaves the control plane's answer as it is (`true`), or lowers
    /// it to no (`false`).
    pub fn allows(self) -> bool {
        matches!(self, Row::AtHub | Row::Hub | Row::MayTalk)
    }
}

/// The row of §2's table at `a` for a session with `b`. `is_hub` says whether a
/// `peer_id` is a hub of the state.
pub fn row(
    rules: &[Rule],
    role_of: impl Fn(&[u8; 16]) -> Option<u8>,
    is_hub: impl Fn(&[u8; 16]) -> bool,
    a: &[u8; 16],
    b: &[u8; 16],
) -> Row {
    if a == b {
        Row::Itself
    } else if is_hub(a) {
        Row::AtHub
    } else if is_hub(b) {
        Row::Hub
    } else if role_of(a) == Some(SIGNER_ROLE) || role_of(b) == Some(SIGNER_ROLE) {
        Row::Signer
    } else if may_talk(rules, role_of, a, b) {
        Row::MayTalk
    } else {
        Row::NoRule
    }
}
