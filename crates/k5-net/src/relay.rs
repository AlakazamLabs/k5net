//! The relay in the data loop (`spec/k5p-relay-v1.md`, draft 6): what the daemon keeps of
//! the control plane for the relay's questions, `may_talk` (`k5net-policy-v1.md` §1: a
//! hub's question, relay §3 step 3) and the row of policy §2 (a member's: may it hold a
//! relayed path to a peer), both `k5-control`'s `policy` (one implementation, which the
//! node asks too), and the relay's state (`k5-net-relay`: a hub's table, a member's path
//! sets).
//!
//! The data loop ([`crate::dataplane`]) owns one [`Relay`] in its shared state and does the
//! I/O: at a hub every envelope a lane receives is forwarded under the shared lock by
//! `Hub::forward` (§4 steps 1 to 6) into the outbox of the lane whose socket the hub's path
//! to the receiver names, with a ticket that the lane checks again when it takes its outbox
//! under the same lock, just before it sends (§4 step 7: at most one batch per lane, already
//! past that check, leaves after the set is gone). The relay's control frames (§3) come in
//! from k5-p and go out through it on the peer's current normal session. Every change of
//! the working state the control plane gives (`Admit`, `Forget`, `Policy`) checks every set
//! again in the same step (§7, RL2), before the next datagram is handled.
//!
//! **A member** asks each hub it has a normal session with for a relayed path to every
//! peer it wants (a session or data for it) and may hold one with, holds the sets it is
//! granted, and makes one relayed path per lane in the path manager, whose address is the
//! name it sends under (§5). A datagram the loop sends to such a name is wrapped in an
//! envelope under that lane's `send_id` and sent to the hub; an envelope from a hub is
//! unwrapped and given to k5-p's relayed entry under the name its `recv_id` gives, and
//! what k5-p hands up is recorded on that relayed path, so data on it is checked against
//! the relayed lease (§4 peer steps 1 to 5).

use std::collections::HashMap;

use k5control::policy::Row;
use k5net_relay::frames::PeerId;
use k5net_relay::hub::Hub;
use k5net_relay::member::Member;

/// How often the relay's timers run while it holds anything (§3's resends, §7's
/// 30-second and 300-second rows).
pub const TICK_MS: u64 = 1_000;

/// The signer's role (control §3.3): no rule ever matches it (policy §1).
pub use crate::policy::SIGNER_ROLE;

/// The access rules, as `Effect::Policy` gave them, for `may_talk` (`crate::policy`).
pub use crate::policy::Rules as Policy;

/// What the control plane last said of a peer (`Admit`), for the relay's questions. A peer
/// it forgot is not here.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Known {
    /// The peer is a hub.
    pub hub: bool,
    /// The peer is suspended (at a hub, its door: no relayed path, K5P §2).
    pub suspended: bool,
}

/// What the relay's side of the data loop counted (`Observer::relay_counts`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RelayCounts {
    /// Relay frames that came in (`0x38`-`0x3C`).
    pub frames_in: u64,
    /// A member's opens of §3's second case sent because a session with a hub on which
    /// `DEAD_AFTER` had fired counted again, a packet having authenticated on it (relay
    /// draft 27); not those of a session that became Established after a gap.
    pub opens_on_revival: u64,
    /// Relay frames that did not parse (dropped).
    pub frames_malformed: u64,
    /// Relay frames handed to k5-p to send.
    pub frames_out: u64,
    /// Relay frames k5-p refused to send (no session that may carry them).
    pub frames_refused: u64,
    /// Envelopes a hub forwarded (each copy during failover counted once).
    pub forwarded: u64,
    /// Of `forwarded`: sent with "don't fragment" clear (IPv4) or to be fragmented at the
    /// source (IPv6), being longer than the hub's confirmed size toward the receiver (§4
    /// step 6).
    pub forwarded_df_clear: u64,
    /// Of `forwarded`: copied into a lane's outbox and sent one by one, not sent from
    /// the receive batch where they lay (their path goes from another lane's socket, or
    /// is Suspect and duplicated, or the hub forwards by copy, `hub_forward_copy`).
    pub forward_copied: u64,
    /// Envelopes a hub dropped at §4 steps 1 to 6 (the hub's own counters say why).
    pub forward_dropped: u64,
    /// Envelopes a hub had queued for a set that was gone when the lane took its outbox
    /// (§4 step 7).
    pub flush_discarded: u64,
    /// Envelopes a hub queued for its link (relay §6: it had no room, or something was
    /// queued already), sent from that queue later, and dropped by its bound (from the
    /// sending peer with the most queued).
    pub link_queued: u64,
    /// See `link_queued`.
    pub link_sent: u64,
    /// See `link_queued`.
    pub link_dropped: u64,
    /// Envelopes a member took in from a hub (§4 peer steps 1 and 2 passed).
    pub member_in: u64,
    /// Envelopes a member dropped: not an envelope it reads (too short, `sub` not 0, an
    /// envelope inside).
    pub member_malformed: u64,
    /// ... from an address on no Validated or Suspect path of a session with a hub.
    pub member_not_hub: u64,
    /// ... under a `path_id` that is no `recv_id` that hub granted.
    pub member_unknown_id: u64,
    /// ... under a `recv_id` the member holds whose name (§5) is no relayed path the path
    /// table holds: dropped before k5-p sees it, never taken for a direct packet from that
    /// address (fail-closed; the two tables disagree only by a bug).
    pub member_no_path: u64,
    /// Datagrams a member wrapped in an envelope for a hub.
    pub wrapped: u64,
    /// Datagrams for a relayed path whose set is gone: dropped.
    pub wrap_no_set: u64,
    /// Datagrams for a relayed path with no path to its hub: dropped.
    pub wrap_no_hub_path: u64,
    /// Sets checked again after a change of the working state, and deleted (§7).
    pub recheck_deleted: u64,
}

/// The relay's state in the data loop.
pub struct Relay {
    /// This machine's `peer_id`.
    pub me: PeerId,
    /// A hub's table (`role hub`); `None` elsewhere.
    pub hub: Option<Hub>,
    /// A member's path sets (a hub holds none).
    pub member: Member,
    /// What the control plane said of each peer it admitted.
    pub known: HashMap<PeerId, Known>,
    /// The access rules.
    pub policy: Policy,
    /// Counters.
    pub counts: RelayCounts,
    /// When the timers next run, if they are wanted.
    pub due: Option<u64>,
    /// A member's sets with a relayed path in Probing while its path to the hub is
    /// Validated, and since when (§3's re-open).
    pub probing: HashMap<(PeerId, PeerId), u64>,
    /// This machine itself is suspended: a notice against it is in force here
    /// (`Effect::Suspended`, control §7). Its own `admit` for every member that is not a
    /// hub is then no (Control §6.4), so a member's marks of relay draft 14 are forgotten
    /// (relay draft 16).
    pub suspended: bool,
}

impl Relay {
    /// The relay of a machine: a hub's empty table if `hub`, else a member's empty sets.
    pub fn new(me: PeerId, hub: Option<Hub>) -> Relay {
        Relay {
            me,
            hub,
            member: Member::new(),
            known: HashMap::new(),
            policy: Policy::default(),
            counts: RelayCounts::default(),
            due: None,
            probing: HashMap::new(),
            suspended: false,
        }
    }

    /// `admit(peer)` is yes and the peer is a member: not a hub, not suspended, not forgotten.
    pub fn admitted_member(&self, peer: &PeerId) -> bool {
        admitted_member(&self.known, peer)
    }
}

/// [`Relay::admitted_member`], on the map alone (for a borrow split).
pub fn admitted_member(known: &HashMap<PeerId, Known>, peer: &PeerId) -> bool {
    known.get(peer).is_some_and(|k| !k.hub && !k.suspended)
}

/// Whether a member `me` may hold a relayed path to `peer` by the access rules: the row of
/// policy §2's table at `me` for `peer` is "a member, and `may_talk(self, peer)`"
/// (`k5-control`'s `policy::row`, the row the node's `admit` follows; relay §3). Not a
/// hub, not the signer's machine at either end, and a rule connects the two.
pub fn may_hold(
    known: &HashMap<PeerId, Known>,
    policy: &Policy,
    me: &PeerId,
    peer: &PeerId,
) -> bool {
    policy.row(me, peer, |p| known.get(p).is_some_and(|k| k.hub)) == Row::MayTalk
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::node::{Party, PolicyMember, Rule};

    const A: PeerId = [0xA0; 16];
    const B: PeerId = [0xB0; 16];
    const C: PeerId = [0xC0; 16];
    const S: PeerId = [0x50; 16];
    const H: PeerId = [0x41; 16];

    fn member(peer: PeerId, role: u8) -> PolicyMember {
        PolicyMember {
            peer,
            name: [0; 32],
            role,
            v4: [0; 4],
            v6: [0; 16],
            suspended: false,
        }
    }

    fn rule(from: Party, to: Party) -> Rule {
        Rule {
            from,
            to,
            proto: 6,
            port_lo: 22,
            port_hi: 22,
        }
    }

    /// Policy §1: either order, roles and members, protocol and ports not looked at; never
    /// the signer, a hub, a non-member or a machine with itself; no rule, no talk.
    #[test]
    fn may_talk_is_policy_section_one() {
        let members = [member(A, 4), member(B, 2), member(C, 3), member(S, 5)];
        let p = Policy::from_node(&[rule(Party::Role(4), Party::Role(2))], &members);
        assert!(p.may_talk(&A, &B));
        assert!(p.may_talk(&B, &A), "either order");
        assert!(!p.may_talk(&A, &C), "no rule connects them");
        assert!(!p.may_talk(&A, &A));
        let p = Policy::from_node(&[rule(Party::Any, Party::Any)], &members);
        assert!(p.may_talk(&A, &C));
        assert!(!p.may_talk(&A, &S), "kind 0 leaves the signer out");
        assert!(!p.may_talk(&A, &H), "a hub is no member");
        let p = Policy::from_node(&[rule(Party::Member(S), Party::Member(A))], &members);
        assert!(
            !p.may_talk(&A, &S),
            "a kind-2 rule naming the signer matches nothing"
        );
        let p = Policy::from_node(&[rule(Party::Member(C), Party::Role(4))], &members);
        assert!(p.may_talk(&A, &C) && !p.may_talk(&B, &C));
        assert!(!Policy::default().may_talk(&A, &B), "default deny");
    }

    /// Interface v2.14, policy §4.2: a member that `Effect::Policy` marks suspended stays
    /// a member and talks with nobody (`may_talk` is asked with no role for it, as the
    /// node's own answer is); lifted, it talks again.
    #[test]
    fn a_suspended_member_may_talk_with_nobody() {
        let suspended = |peer: PeerId, role: u8| PolicyMember {
            suspended: true,
            ..member(peer, role)
        };
        let any = [rule(Party::Any, Party::Any)];
        let p = Policy::from_node(&any, &[suspended(A, 4), member(B, 2), member(C, 3)]);
        assert!(!p.may_talk(&A, &B) && !p.may_talk(&B, &A));
        assert!(p.may_talk(&B, &C), "the others still do");
        assert!(
            p.member(&A).is_some_and(|m| m.suspended),
            "it stays a member"
        );
        let p = Policy::from_node(&any, &[member(A, 4), member(B, 2), member(C, 3)]);
        assert!(p.may_talk(&A, &B));
    }

    /// The member's question is policy §2's row (`k5-control`'s): a member that a rule
    /// connects with this one, and nothing else: not a hub, not the signer's machine at
    /// either end, not a member no rule connects, not this machine itself.
    #[test]
    fn a_member_holds_a_relayed_path_by_the_row_of_section_two() {
        let members = [member(A, 4), member(B, 2), member(C, 3), member(S, 5)];
        let p = Policy::from_node(&[rule(Party::Any, Party::Any)], &members);
        let mut known = HashMap::new();
        for peer in [A, B, C, S] {
            known.insert(
                peer,
                Known {
                    hub: false,
                    suspended: false,
                },
            );
        }
        known.insert(
            H,
            Known {
                hub: true,
                suspended: false,
            },
        );
        assert!(may_hold(&known, &p, &A, &B));
        assert_eq!(p.row(&A, &B, |x| x == &H), Row::MayTalk);
        assert!(!may_hold(&known, &p, &A, &S), "the signer's machine");
        assert_eq!(p.row(&A, &S, |x| x == &H), Row::Signer);
        assert!(!may_hold(&known, &p, &S, &A), "at the signer's machine");
        assert!(!may_hold(&known, &p, &A, &H), "a hub");
        assert_eq!(p.row(&A, &H, |x| x == &H), Row::Hub);
        assert!(!may_hold(&known, &p, &A, &A));
        let p = Policy::from_node(&[rule(Party::Role(4), Party::Role(2))], &members);
        assert!(may_hold(&known, &p, &A, &B) && may_hold(&known, &p, &B, &A));
        assert!(!may_hold(&known, &p, &A, &C), "no rule connects them");
        assert_eq!(p.row(&A, &C, |x| x == &H), Row::NoRule);
    }

    #[test]
    fn a_suspended_peer_or_a_hub_is_no_admitted_member() {
        let mut r = Relay::new(H, None);
        r.known.insert(
            A,
            Known {
                hub: false,
                suspended: false,
            },
        );
        r.known.insert(
            B,
            Known {
                hub: false,
                suspended: true,
            },
        );
        r.known.insert(
            H,
            Known {
                hub: true,
                suspended: false,
            },
        );
        assert!(r.admitted_member(&A));
        assert!(!r.admitted_member(&B));
        assert!(!r.admitted_member(&H));
        assert!(!r.admitted_member(&C));
    }
}
