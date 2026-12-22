//! Which control frames a session may carry, by the session's kind: one table.
//!
//! K5P gives the ranges of `ctype` (§8.1); the specifications that own each range say on
//! which sessions a frame may travel. The endpoint applies this table to every control
//! message, in both directions: one that the session may not carry is dropped and
//! counted, and is never handed to the layer above.
//!
//! This table knows `ctype` values only. Whether an `OBJECTION` at the suspended member's
//! door is a veto and not a signer objection is a property of the signed object inside
//! it, which the layer above checks.

/// What kind of session a control frame travels on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Carrier {
    /// A normal session.
    Normal,
    /// A restricted session: no pair key was used.
    Restricted,
    /// A control-only session: a pair key was used and only the lease is out.
    ControlOnly,
    /// A joiner's session with a hub, before `J_DONE` has passed on it (K5P §4.9, draft
    /// 61): the join frames and the candidate list, each in its direction.
    Join,
    /// The same session after `J_DONE`: the hub has sent one on it, or one was delivered
    /// to the joiner on it. The roster frames are carried as well, each in its
    /// direction.
    JoinDone,
    /// The one door a hub keeps open for a suspended member (control spec §7).
    SuspendedDoor,
}

/// Which way a frame goes, seen from the machine applying the table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    /// Received.
    In,
    /// To be sent.
    Out,
}

/// Where a frame may travel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum On {
    /// Not on this kind of session.
    No,
    /// On this kind of session.
    Yes,
    /// Only if one end of the session is a hub.
    WithHub,
}

/// At the suspended member's door, seen from the hub.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Door {
    /// Neither way.
    No,
    /// The hub accepts it from the suspended member.
    HubAccepts,
    /// The hub sends it to the suspended member.
    HubSends,
    /// The suspended member's own end sends it, and a hub's end of the door does not
    /// take it (K5P §2, draft 72: the request for entries, which is there for a hub at
    /// which the suspension has ended, whose end is a normal session's).
    MemberSends,
    /// Both ways.
    Both,
}

struct Row {
    first: u8,
    last: u8,
    name: &'static str,
    normal: On,
    restricted: On,
    control_only: On,
    join: On,
    door: Door,
    /// Where the rule is written.
    cite: &'static str,
}

const fn row(
    range: (u8, u8),
    name: &'static str,
    sessions: (On, On, On, On),
    door: Door,
    cite: &'static str,
) -> Row {
    Row {
        first: range.0,
        last: range.1,
        name,
        normal: sessions.0,
        restricted: sessions.1,
        control_only: sessions.2,
        join: sessions.3,
        door,
        cite,
    }
}

use Door as D;
use On::{No, WithHub, Yes};

/// Every `ctype` version 1 defines. Columns: normal, restricted, control-only, join.
///
/// The normal column: a normal session carries the control plane's frames (policy §2),
/// all but the joiner's; the relay's only between a peer and a hub (relay §3). The
/// restricted and control-only columns are control §8.1's "R/C" column. Who sends a
/// frame to whom on a normal session (a result only back the way its request came, an
/// `INVITE` only to a hub) is the layer above's to check.
///
/// `tests/spec-ctypes.txt` lists every `ctype` the spec files define, written from them
/// by `tests/spec_ctypes.py`; `tests/ctypes.rs` holds this table to that list both ways.
///
/// The join column says which frames a join session EVER carries. Which way each goes,
/// and which wait for `J_DONE`, is [`join_frame`]'s (K5P §4.9, draft 61): K5P keeps
/// "after `J_DONE`" itself, by the `ctype` of that frame as it passes, and the layer
/// above keeps its own rule beside it.
const TABLE: &[Row] = &[
    row(
        (0x01, 0x06),
        "PK1 to PK_PING",
        (Yes, Yes, Yes, No),
        D::No,
        "K5P §8.2, §8.5; control §7 (the door takes no pair-key frame)",
    ),
    row(
        (0x10, 0x10),
        "HEAD",
        (Yes, Yes, Yes, No),
        D::HubSends,
        "control §8.1 (R/C yes); §7 (the hub sends HEAD at the door)",
    ),
    row(
        (0x11, 0x11),
        "GET_ENTRIES",
        (Yes, Yes, Yes, Yes),
        D::MemberSends,
        "control §8.1 (R/C yes); §7 (sent from a suspended machine's own end of the door; dropped at a hub's)",
    ),
    row(
        (0x12, 0x12),
        "ENTRY",
        (Yes, Yes, Yes, Yes),
        D::HubSends,
        "control §8.1 (R/C yes; GET_HELD is answered with held re-roots)",
    ),
    row(
        (0x13, 0x13),
        "HEARTBEAT",
        (Yes, Yes, Yes, Yes),
        D::No,
        "control §8.1 (R/C yes)",
    ),
    row(
        (0x14, 0x14),
        "FORK_PROOF",
        (Yes, Yes, Yes, No),
        D::No,
        "control §8.1 (R/C yes)",
    ),
    row(
        (0x15, 0x15),
        "SUSPENSION",
        (Yes, Yes, Yes, No),
        D::Both,
        "control §8.1 (R/C yes); §7 (accepted at the door; the hub sends the notice in force)",
    ),
    row(
        (0x16, 0x16),
        "PASS",
        (Yes, No, Yes, No),
        D::No,
        "control §8.1 (control-only: yes; restricted: no)",
    ),
    row(
        (0x17, 0x17),
        "SUBMIT",
        (Yes, No, No, No),
        D::No,
        "control §8.1 (R/C no)",
    ),
    row(
        (0x18, 0x18),
        "SUBMIT_RESULT",
        (Yes, No, No, No),
        D::No,
        "control §8.1 (R/C no)",
    ),
    row(
        (0x19, 0x19),
        "INVITE",
        (Yes, No, No, No),
        D::No,
        "control §8.1 (R/C no)",
    ),
    row(
        (0x1A, 0x1A),
        "OBJECTION",
        (Yes, Yes, Yes, No),
        D::Both,
        "control §8.1 (R/C yes; and from a suspended member at a hub, §7)",
    ),
    row(
        (0x1B, 0x1E),
        "JOIN_WAITING to JOIN_DECISION",
        (Yes, No, No, No),
        D::No,
        "control §8.1 (R/C no), §9.2 (member sessions)",
    ),
    row(
        (0x1F, 0x1F),
        "TIME",
        (Yes, No, No, No),
        D::No,
        "control §8.1 (R/C no)",
    ),
    row(
        (0x20, 0x24),
        "the joiner's frames",
        (No, No, No, Yes),
        D::No,
        "control §8.1 (join sessions only), §9.2; K5P §4.9",
    ),
    row(
        (0x25, 0x25),
        "GET_HELD",
        (Yes, Yes, Yes, No),
        D::HubAccepts,
        "control §8.1 (R/C yes; and from a suspended member at a hub, §7)",
    ),
    row(
        (0x26, 0x26),
        "ENTRY_BIG",
        (Yes, Yes, Yes, Yes),
        D::HubSends,
        "control §8.1 (R/C yes; sent in place of ENTRY)",
    ),
    row(
        (0x27, 0x27),
        "GET_PART / ENTRY_PART",
        (Yes, Yes, Yes, Yes),
        // At the door: GET_PART from the suspended member, ENTRY_PART from the hub.
        // Which of the two a frame is, is its kind byte, checked above this table.
        D::Both,
        "control §8.1 (R/C yes); §7 (the door carries the parts of a large held re-root)",
    ),
    row(
        (0x28, 0x28),
        "INVITE_RESULT",
        (Yes, No, No, No),
        D::No,
        "control §8.1, row 0x28 (R/C no; hub to the member that sent the INVITE or the INVITE_END)",
    ),
    row(
        (0x29, 0x29),
        "INVITE_SIGN",
        (Yes, No, No, No),
        D::No,
        "control §8.1, row 0x29 (R/C no; toward the signer, forwarded as a SUBMIT)",
    ),
    row(
        (0x2A, 0x2A),
        "INVITE_SIGNED",
        (Yes, No, No, No),
        D::No,
        "control §8.1, row 0x2A (R/C no; signer to the member that sent the INVITE_SIGN)",
    ),
    row(
        (0x2B, 0x2B),
        "HELD_END",
        (Yes, Yes, Yes, No),
        D::HubSends,
        "control §8.1, row 0x2B (R/C yes; and from a hub to a suspended member at its door, \
         §7: the last frame of the answer to GET_HELD, §4.3)",
    ),
    row(
        (0x2C, 0x2C),
        "INVITE_END",
        (Yes, No, No, No),
        D::No,
        "control §8.1, row 0x2C (R/C no; issuer to hub on their member session), \
         §9.1 (Withdrawing)",
    ),
    row(
        (0x30, 0x30),
        "CAND",
        (Yes, WithHub, WithHub, WithHub),
        D::HubAccepts,
        "paths §7.1 (on a limited session only to a hub); K5P §8.5, §2 (the door: from the \
         suspended member only)",
    ),
    row(
        (0x31, 0x31),
        "CAND_ACK",
        (Yes, WithHub, WithHub, WithHub),
        D::HubSends,
        "paths §7.1 (on a limited session only to a hub); K5P §8.5, §2 (the door: from the \
         hub only)",
    ),
    row(
        (0x33, 0x33),
        "REPORT",
        (Yes, No, No, No),
        D::No,
        "paths §7.3 (a REPORT on a limited session is dropped)",
    ),
    row(
        (0x38, 0x3C),
        "RELAY_OPEN to RELAY_SIZE",
        (WithHub, No, No, No),
        D::No,
        "relay §3 (between a peer and a hub, only on a normal session)",
    ),
];

/// Which way a frame of a join session goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum JoinWay {
    /// From the joiner to the hub.
    Up,
    /// From the hub to the joiner.
    Down,
    /// Either way.
    Either,
}

/// K5P §4.9 (draft 61): the frames a join session carries, the direction of each, and
/// whether it is carried only after `J_DONE`.
///
/// - from the joiner: `J_HELLO` (`0x20`), `J_REVEAL` (`0x22`); after `J_DONE`,
///   `GET_ENTRIES` (`0x11`);
/// - from the hub: `J_NONCE` (`0x21`), `J_DONE` (`0x23`), `J_REFUSED` (`0x24`); after
///   `J_DONE`, `ENTRY` (`0x12`), `HEARTBEAT` (`0x13`), `ENTRY_BIG` (`0x26`);
/// - either way: `CAND`, `CAND_ACK` (`0x30`, `0x31`); after `J_DONE`,
///   `GET_PART`/`ENTRY_PART` (`0x27`: the ask and the part share a `ctype`).
const fn join_frame(ctype: u8) -> Option<(JoinWay, bool)> {
    Some(match ctype {
        0x20 | 0x22 => (JoinWay::Up, false),
        0x21 | 0x23 | 0x24 => (JoinWay::Down, false),
        0x30 | 0x31 => (JoinWay::Either, false),
        0x11 => (JoinWay::Up, true),
        0x12 | 0x13 | 0x26 => (JoinWay::Down, true),
        0x27 => (JoinWay::Either, true),
        _ => return None,
    })
}

/// The `ctype` of `J_DONE`: the one frame whose passing K5P notes on a join session.
pub const J_DONE: u8 = 0x23;

fn find(ctype: u8) -> Option<&'static Row> {
    TABLE.iter().find(|r| (r.first..=r.last).contains(&ctype))
}

/// Whether version 1 defines this `ctype` at all. An unknown one is dropped and counted
/// on every session (K5P §8.1).
pub fn is_defined(ctype: u8) -> bool {
    find(ctype).is_some()
}

/// The frame's name and where its rule is written, for status pages and logs.
pub fn describe(ctype: u8) -> Option<(&'static str, &'static str)> {
    find(ctype).map(|r| (r.name, r.cite))
}

/// Whether a control frame of this `ctype` may travel on such a session.
///
/// `with_hub` says that one end of the session is a hub. `i_am_hub` matters at the
/// suspended member's door, where what the hub accepts and what it sends differ, and on
/// a join session, where each frame goes one way (K5P §4.9). **At the door it says
/// which end this machine's is:** `true` for the hub's end, `false` for the end of the
/// machine the suspension is against (which may itself be a hub).
pub fn allowed(
    carrier: Carrier,
    with_hub: bool,
    i_am_hub: bool,
    direction: Direction,
    ctype: u8,
) -> bool {
    let Some(r) = find(ctype) else {
        return false;
    };
    let on = match carrier {
        Carrier::Normal => r.normal,
        Carrier::Restricted => r.restricted,
        Carrier::ControlOnly => r.control_only,
        Carrier::Join | Carrier::JoinDone => {
            // A join session is always with a hub. The column says the frame is a join
            // session's at all; `join_frame` says which way, and whether it waits.
            if r.join == No {
                return false;
            }
            let Some((way, after_done)) = join_frame(ctype) else {
                return false;
            };
            if after_done && carrier == Carrier::Join {
                return false;
            }
            // From the joiner: the hub receives it, or the joiner sends it.
            let from_joiner = (direction == Direction::In) == i_am_hub;
            return match way {
                JoinWay::Up => from_joiner,
                JoinWay::Down => !from_joiner,
                JoinWay::Either => true,
            };
        }
        Carrier::SuspendedDoor => {
            // Seen from the hub: what it accepts arrives, what it sends leaves. Seen
            // from the suspended member, the same frames go the other way.
            let hub_receives = (direction == Direction::In) == i_am_hub;
            return match r.door {
                Door::No => false,
                Door::Both => true,
                Door::HubAccepts => hub_receives,
                Door::HubSends => !hub_receives,
                Door::MemberSends => !i_am_hub && direction == Direction::Out,
            };
        }
    };
    match on {
        No => false,
        Yes => true,
        WithHub => with_hub,
    }
}

#[cfg(test)]
mod join_rule {
    use super::*;

    /// The table's join column and `join_frame` name the same frames.
    #[test]
    fn the_join_column_and_the_join_rule_name_the_same_frames() {
        for ctype in 0..=255u8 {
            let column = find(ctype).is_some_and(|r| r.join != No);
            assert_eq!(column, join_frame(ctype).is_some(), "{ctype:#04x}");
        }
    }
}
