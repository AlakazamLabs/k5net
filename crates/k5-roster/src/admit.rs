//! `admit(X, kind of path)`: what a machine lets a peer have (§6.3 rules 4 to 6, §6.4,
//! §7's door, §10's pass). A pure function of a few facts, so §6.4's table is its test;
//! [`crate::reroot::Machine::admit`] gathers the facts.

/// The kind of path a session's packets travel on (§6.3 rule 4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PathKind {
    /// Straight to the peer.
    Direct,
    /// Through a hub.
    Relayed,
}

/// What a machine lets one peer have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admit {
    /// No session on any path: the peer is not in the working state, or is removed
    /// (in the state, or on the carried-removal list), or is suspended and this machine
    /// is not a hub. Its sessions and pair keys are erased (§6.4's last row).
    No,
    /// Suspended, at a hub: §7's one door, a control-only session.
    Door,
    /// A session. Data moves on a kind of path only where its flag is set; where it is
    /// not, the session is still made and kept and carries control frames (§6.3 rule 5).
    Yes {
        /// The direct-path lease holds, or a pass is honoured (§10).
        direct: bool,
        /// The relayed-path lease holds.
        relayed: bool,
    },
}

impl Admit {
    /// Whether data may move with this peer on that kind of path.
    pub fn data_on(self, kind: PathKind) -> bool {
        match (self, kind) {
            (Admit::Yes { direct, .. }, PathKind::Direct) => direct,
            (Admit::Yes { relayed, .. }, PathKind::Relayed) => relayed,
            _ => false,
        }
    }

    /// Whether any session with this peer is allowed.
    pub fn session(self) -> bool {
        self != Admit::No
    }
}

/// What the working state says of a peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Listed {
    /// A hub.
    Hub,
    /// A member, with its role (1 to 5).
    Member(u8),
}

/// The facts `admit` is a function of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Facts {
    /// What the working state lists the peer as, if it lists it.
    pub listed: Option<Listed>,
    /// It is in the state's removed list, or on the carried-removal list (which holds
    /// whoever an entry kept beside the chain removes, §4.2).
    pub removed: bool,
    /// A suspension notice is in force against it here (§7).
    pub suspended: bool,
    /// A pass it holds is honoured here now, or this machine holds, as its holder, a
    /// pass that names it as a target (§10; §6.4's Passed, at either end, draft 108).
    pub passed: bool,
    /// This machine is a hub.
    pub i_am_hub: bool,
    /// The pair's direct-path lease holds (§6.3 rule 4: [`pair_lease`]), which needs a
    /// heartbeat accepted since the start.
    pub direct_lease: bool,
    /// The relayed-path lease holds.
    pub relayed_lease: bool,
}

/// §6.3 rule 4 (draft 108): the direct-path lease a machine uses for a peer, in
/// seconds: "the smaller of `lease(role of X)` and `lease(the machine's own role)`", so
/// that "the two ends of a pair use the same number". `leases` is §3.5's block: roles 1
/// to 5, then the relayed-path lease. `own` is the role the machine's working state
/// lists for it, `None` when it lists it as no member: such a machine "uses
/// `lease(role of X)` alone". `None`: the peer's role is not one of the five.
pub fn pair_lease(leases: &[u32; 6], peer: u8, own: Option<u8>) -> Option<u32> {
    let of = |role: u8| match role {
        1..=5 => Some(leases[usize::from(role) - 1]),
        _ => None,
    };
    let peers = of(peer)?;
    Some(own.and_then(of).map_or(peers, |mine| peers.min(mine)))
}

/// §6.4, with §6.3 rule 6 and §7's door.
pub fn admit(f: &Facts) -> Admit {
    let Some(listed) = f.listed else {
        return Admit::No;
    };
    if f.removed {
        return Admit::No;
    }
    if f.suspended {
        // "One door stays open, at hubs only" (§7), for a suspended member; never for
        // a removed one.
        return if f.i_am_hub { Admit::Door } else { Admit::No };
    }
    // §6.3 rule 6: a hub's own session is never leased, at either end of it.
    if f.i_am_hub || listed == Listed::Hub {
        return Admit::Yes {
            direct: true,
            relayed: true,
        };
    }
    Admit::Yes {
        direct: f.direct_lease || f.passed,
        relayed: f.relayed_lease,
    }
}

/// What changed between two lists of (peer, admit), each in ascending order of peer: a
/// peer whose value is new or different, with its new value; and a peer that is no
/// longer listed, with [`Admit::No`]. So a caller acts only on changes.
pub fn changes(
    before: &[([u8; 16], Admit)],
    after: &[([u8; 16], Admit)],
) -> Vec<([u8; 16], Admit)> {
    let mut out: Vec<([u8; 16], Admit)> = after
        .iter()
        .filter(|(peer, now)| {
            before
                .iter()
                .find(|(p, _)| p == peer)
                .is_none_or(|(_, was)| was != now)
        })
        .copied()
        .collect();
    out.extend(
        before
            .iter()
            .filter(|(peer, was)| *was != Admit::No && !after.iter().any(|(p, _)| p == peer))
            .map(|(peer, _)| (*peer, Admit::No)),
    );
    out.sort_unstable_by_key(|(peer, _)| *peer);
    out
}
