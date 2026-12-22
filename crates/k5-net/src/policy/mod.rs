//! The packet policy (`spec/k5net-policy-v1.md`, draft 8): the pieces no ruling waits on.
//!
//! - this module: what a rule matches (§1); `may_talk` (§1) and §2's row are
//!   `k5-control`'s `policy`, asked with these rules and members (one implementation,
//!   which the node asks too);
//! - [`form`]: the form check of §3.1, a total parser: no input, whatever its bytes, ends
//!   the process or reads outside the packet;
//! - [`flow`]: the flow table (§3.2, §4.1, §4.2's table part);
//! - [`frag`]: the fragment table (§4.3);
//! - [`refusal`]: the refusal log (§6);
//! - [`engine`]: the four put together for one machine, as §3 orders them.
//!
//! **Enforced on every packet** (job 39): the data loop (`crate::dataplane`) runs §3 on
//! each packet it takes out of a session before it reaches the tunnel interface, and on
//! each one it reads from the tunnel interface before it is sealed, with the rules the
//! node gives it ([`Rules`], built from `Effect::Policy`); the relay asks
//! [`Rules::may_talk`] of the same rules. A refused packet is dropped and counted by
//! reason, recorded in the refusal log (§6) and, when §3.2 step 3 refuses it ("no rule",
//! or "the peer may not talk" when `may_talk` is false for the two machines), answered at
//! most 10 times a second per peer with ICMP "administratively prohibited" (§3.2).
//! `doctor` shows the rules that apply to this machine in words, the counters and the
//! last refusals.
//!
//! **What is not here:** §3.3 (the host must forward nothing from the tunnel) is the
//! daemon's `up` (`crate::daemon::forwarding_verdict`, as the policy check's ruling P5
//! says: the host's forwarding switches read, `up` refused on a host that forwards unless
//! the configuration allows it). Session admission by policy (P1: control-only by policy)
//! is the node's and is not built. `POLICY-AUDIT.md` maps every rule of the spec to its
//! test.
//!
//! **§8's vectors** are the reference's files, imported byte for byte into
//! `vectors/policy/` (its README says from where): `tests/policy_vectors/` builds §8's
//! world from `world.json` and judges every packet of AV1-AV11 and AN1-AN28 with
//! [`engine::Engine`], at the end each file names, comparing the verdict, the reason,
//! the refusal record, the answer, the counters and the entries. The unit tests of each
//! part and of the engine follow §8's cases with the test addresses of 198.18.0.0/15 and
//! 2001:2::/48.

pub mod engine;
pub mod flow;
pub mod form;
pub mod frag;
pub mod refusal;

use std::collections::HashMap;

/// A peer's `peer_id`.
pub type PeerId = [u8; 16];

/// The signer's role (control §3.3): no rule ever matches it (§1).
pub const SIGNER_ROLE: u8 = 5;

/// One side of a rule (control §3.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Party {
    /// Kind 0: any member whose role is not signer.
    Any,
    /// Kind 1: a role, 1 to 4.
    Role(u8),
    /// Kind 2: one member, by its `peer_id`.
    Member(PeerId),
}

/// A rule, decoded by the node (control §3.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rule {
    /// Who opens.
    pub from: Party,
    /// To whom.
    pub to: Party,
    /// 0 TCP and UDP (and ICMP echo for the whole range), 1 ICMP echo, 6 TCP, 17 UDP.
    pub proto: u8,
    /// The lowest destination port.
    pub port_lo: u16,
    /// The highest destination port.
    pub port_hi: u16,
}

/// A member as the policy sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Member {
    /// Its role (control §3.3).
    pub role: u8,
    /// Its inner IPv4 address.
    pub v4: [u8; 4],
    /// Its inner IPv6 address; its /64 is its own (control §3.3).
    pub v6: [u8; 16],
    /// A suspension notice is in force against it (the policy check's ruling P4;
    /// `Effect::Policy` carries it from interface v2.14). §4.2: every entry of a
    /// suspended peer is deleted when the state is applied, and `may_talk` is false for
    /// any pair it is in.
    pub suspended: bool,
}

/// What a new flow is, for matching (§1's `proto`, `port_lo`, `port_hi`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// TCP to this destination port.
    Tcp(u16),
    /// UDP to this destination port.
    Udp(u16),
    /// ICMP echo (an echo request opens it).
    Echo,
}

/// The rules and the members they are read against: the working state's (Control §4.2),
/// as `Effect::Policy` gives it.
#[derive(Clone, Debug, Default)]
pub struct Rules {
    rules: Vec<Rule>,
    /// The same rules in the roster's own form (control §3.6), for `k5-control`'s
    /// `may_talk` and §2's row: the one implementation of policy §1's question.
    roster: Vec<k5control::state::Rule>,
    members: HashMap<PeerId, Member>,
}

/// A rule as the roster writes it (control §3.6): each end's kind and its 16 bytes.
fn roster_rule(r: &Rule) -> k5control::state::Rule {
    let end = |p: &Party| match p {
        Party::Any => (0, [0; 16]),
        Party::Role(role) => {
            let mut who = [0; 16];
            who[0] = *role;
            (1, who)
        }
        Party::Member(id) => (2, *id),
    };
    let ((from_kind, from), (to_kind, to)) = (end(&r.from), end(&r.to));
    k5control::state::Rule {
        from_kind,
        from,
        to_kind,
        to,
        proto: r.proto,
        port_lo: r.port_lo,
        port_hi: r.port_hi,
    }
}

impl Rules {
    /// The rules and the members (the node's `Effect::Policy`).
    pub fn new(rules: Vec<Rule>, members: impl IntoIterator<Item = (PeerId, Member)>) -> Rules {
        Rules {
            roster: rules.iter().map(roster_rule).collect(),
            rules,
            members: members.into_iter().collect(),
        }
    }

    /// The `Effect::Policy` the daemon receives, in this form.
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    pub fn from_node(rules: &[crate::node::Rule], members: &[crate::node::PolicyMember]) -> Rules {
        let party = |p: crate::node::Party| match p {
            crate::node::Party::Any => Party::Any,
            crate::node::Party::Role(r) => Party::Role(r),
            crate::node::Party::Member(id) => Party::Member(id),
        };
        Rules::new(
            rules
                .iter()
                .map(|r| Rule {
                    from: party(r.from),
                    to: party(r.to),
                    proto: r.proto,
                    port_lo: r.port_lo,
                    port_hi: r.port_hi,
                })
                .collect(),
            members.iter().map(|m| {
                (
                    m.peer,
                    Member {
                        role: m.role,
                        v4: m.v4,
                        v6: m.v6,
                        suspended: m.suspended,
                    },
                )
            }),
        )
    }

    /// The rules.
    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// A member, if `peer` is one.
    pub fn member(&self, peer: &PeerId) -> Option<&Member> {
        self.members.get(peer)
    }

    /// How many members.
    pub fn members(&self) -> usize {
        self.members.len()
    }

    /// Whether one side of a rule matches `peer` (§1): never the signer's machine, a hub
    /// or anyone not a member, whatever the kind.
    fn party(&self, p: &Party, peer: &PeerId) -> bool {
        let Some(m) = self.members.get(peer) else {
            return false;
        };
        if m.role == SIGNER_ROLE {
            return false;
        }
        match p {
            Party::Any => true,
            Party::Role(r) => *r == m.role,
            Party::Member(id) => id == peer,
        }
    }

    /// Whether `rule` matches a new flow from `f` to `t` of this kind (§1).
    pub fn matches(&self, rule: &Rule, f: &PeerId, t: &PeerId, kind: Kind) -> bool {
        let range = |p: u16| rule.port_lo <= p && p <= rule.port_hi;
        let proto = match (rule.proto, kind) {
            (6, Kind::Tcp(p)) | (17, Kind::Udp(p)) | (0, Kind::Tcp(p)) | (0, Kind::Udp(p)) => {
                range(p)
            }
            (1, Kind::Echo) => true,
            (0, Kind::Echo) => rule.port_lo == 0 && rule.port_hi == u16::MAX,
            _ => false,
        };
        proto && f != t && self.party(&rule.from, f) && self.party(&rule.to, t)
    }

    /// Whether any rule matches a new flow from `f` to `t` of this kind: rules have no
    /// order and none takes away what another gives (§1).
    pub fn allows(&self, f: &PeerId, t: &PeerId, kind: Kind) -> bool {
        self.rules.iter().any(|r| self.matches(r, f, t, kind))
    }

    /// The rules that name this machine `me` as either end, in words (§6: "the rules that
    /// apply to this machine, in words, from the working state"), each with the end it
    /// stands at: "in" when it lets others open flows to this machine, "out" when it lets
    /// this machine open them.
    pub fn describe(&self, me: &PeerId) -> Vec<String> {
        let party = |p: &Party| match p {
            Party::Any => "any member".to_string(),
            Party::Role(r) => format!("role {r} ({})", role_name(*r)),
            Party::Member(id) => format!("member {}", crate::hex::encode(&id[..4])),
        };
        let ports = |lo: u16, hi: u16| {
            if lo == hi {
                format!("port {lo}")
            } else {
                format!("ports {lo}-{hi}")
            }
        };
        let mut out = Vec::new();
        for r in &self.rules {
            let (from, to) = (self.party(&r.from, me), self.party(&r.to, me));
            if !from && !to {
                continue;
            }
            let what = match r.proto {
                0 if r.port_lo == 0 && r.port_hi == u16::MAX => {
                    "TCP and UDP, every port, and ICMP echo".to_string()
                }
                0 => format!("TCP and UDP {}", ports(r.port_lo, r.port_hi)),
                1 => "ICMP echo".to_string(),
                6 => format!("TCP {}", ports(r.port_lo, r.port_hi)),
                17 => format!("UDP {}", ports(r.port_lo, r.port_hi)),
                p => format!("protocol {p} (matches nothing)"),
            };
            let at = match (from, to) {
                (true, true) => "out and in",
                (true, false) => "out",
                _ => "in",
            };
            out.push(format!(
                "{} to {}: {what} ({at})",
                party(&r.from),
                party(&r.to)
            ));
        }
        out
    }

    /// The role of a member of the working state; `None` for anything else (a hub, a
    /// `peer_id` that is no member) and for a suspended member, as the node's own
    /// `may_talk` is asked (interface v2.14, policy §4.2).
    fn role_of(&self, peer: &PeerId) -> Option<u8> {
        self.members
            .get(peer)
            .filter(|m| !m.suspended)
            .map(|m| m.role)
    }

    /// `may_talk(a, b)` (§1): `a` and `b` are different members and some rule's `from` and
    /// `to` match them, in either order. Protocol and ports are not looked at. False
    /// whenever either is the signer's machine or not a member (a hub has no role and is
    /// in no rule). This is `k5-control`'s `policy::may_talk`, the one the node asks too.
    pub fn may_talk(&self, a: &PeerId, b: &PeerId) -> bool {
        k5control::policy::may_talk(&self.roster, |p| self.role_of(p), a, b)
    }

    /// The row of §2's table at `me` for a session with `peer` (`k5-control`'s
    /// `policy::row`, the one the node's `admit` follows). `is_hub` says whether a
    /// `peer_id` is a hub.
    pub fn row(
        &self,
        me: &PeerId,
        peer: &PeerId,
        is_hub: impl Fn(&PeerId) -> bool,
    ) -> k5control::policy::Row {
        k5control::policy::row(&self.roster, |p| self.role_of(p), is_hub, me, peer)
    }
}

/// A role's name (control §3.3).
pub fn role_name(role: u8) -> &'static str {
    match role {
        1 => "admin",
        2 => "server",
        3 => "mini",
        4 => "laptop",
        5 => "signer",
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) const A: PeerId = [0xA0; 16];
    pub(crate) const B: PeerId = [0xB0; 16];
    pub(crate) const C: PeerId = [0xC0; 16];
    pub(crate) const D: PeerId = [0xD0; 16];
    pub(crate) const E: PeerId = [0xE0; 16];
    pub(crate) const H: PeerId = [0x41; 16];

    fn m(role: u8, last: u8) -> Member {
        Member {
            role,
            v4: [198, 18, 0, last],
            v6: [0x20, 0x01, 0, 2, 0, 0, 0, last, 0, 0, 0, 0, 0, 0, 0, 1],
            suspended: false,
        }
    }

    pub(crate) fn rule(from: Party, to: Party, proto: u8, lo: u16, hi: u16) -> Rule {
        Rule {
            from,
            to,
            proto,
            port_lo: lo,
            port_hi: hi,
        }
    }

    /// §8's fixed state: A role 1, B role 2, C role 4, D role 5, E role 3; hub H (no
    /// member); R1 to R5.
    pub(crate) fn fixed() -> Rules {
        Rules::new(
            vec![
                rule(Party::Role(1), Party::Any, 6, 22, 22),
                rule(Party::Role(4), Party::Role(2), 6, 443, 443),
                rule(Party::Role(1), Party::Any, 1, 0, 0),
                rule(Party::Member(A), Party::Member(B), 17, 5000, 5010),
                rule(Party::Role(4), Party::Role(2), 0, 8443, 8443),
            ],
            [
                (A, m(1, 90)),
                (B, m(2, 10)),
                (C, m(4, 91)),
                (D, m(5, 92)),
                (E, m(3, 93)),
            ],
        )
    }

    /// AV5: `may_talk` for every pair.
    #[test]
    fn av5_may_talk_for_every_pair() {
        let r = fixed();
        let all = [A, B, C, D, E, H];
        let yes = [(A, B), (A, C), (A, E), (B, C)];
        for a in all {
            for b in all {
                let want = yes.contains(&(a, b)) || yes.contains(&(b, a));
                assert_eq!(r.may_talk(&a, &b), want, "{:x} {:x}", a[0], b[0]);
            }
        }
    }

    /// §1's table: protocols and port ranges, either side's kind, the default deny.
    #[test]
    fn rule_matching() {
        let r = fixed();
        // R1: role 1 to anyone, TCP 22.
        assert!(r.allows(&A, &B, Kind::Tcp(22)));
        assert!(r.allows(&A, &E, Kind::Tcp(22)));
        assert!(!r.allows(&A, &B, Kind::Udp(22)), "TCP only");
        assert!(!r.allows(&A, &B, Kind::Tcp(23)));
        assert!(!r.allows(&B, &A, Kind::Tcp(22)), "AN2: rules run one way");
        // AN1: C to B, TCP 22: no rule.
        assert!(!r.allows(&C, &B, Kind::Tcp(22)));
        // AV2, AV3, AV4, AV11.
        assert!(r.allows(&C, &B, Kind::Tcp(443)));
        assert!(r.allows(&A, &B, Kind::Echo));
        assert!(!r.allows(&B, &A, Kind::Echo));
        assert!(r.allows(&A, &B, Kind::Udp(5005)));
        assert!(r.allows(&C, &B, Kind::Tcp(8443)) && r.allows(&C, &B, Kind::Udp(8443)));
        // AN6.
        assert!(!r.allows(&A, &B, Kind::Udp(5011)) && !r.allows(&A, &B, Kind::Udp(4999)));
        // AN19: proto 0 with a range that is not everything carries no echo.
        assert!(!r.allows(&C, &B, Kind::Echo));
        // R4 names A and B only.
        assert!(!r.allows(&A, &C, Kind::Udp(5005)));
        // No rule matches the signer's machine (AN20), a hub, or a machine with itself.
        let any = Rules::new(
            vec![rule(Party::Any, Party::Any, 0, 0, u16::MAX)],
            fixed().members.clone(),
        );
        assert!(any.allows(&A, &B, Kind::Echo), "0-65535 carries echo");
        assert!(!any.allows(&A, &D, Kind::Tcp(22)) && !any.allows(&D, &B, Kind::Tcp(443)));
        assert!(!any.allows(&A, &H, Kind::Tcp(22)) && !any.allows(&A, &A, Kind::Tcp(22)));
        assert!(
            !Rules::default().allows(&A, &B, Kind::Tcp(22)),
            "default deny"
        );
    }

    /// AN17: a rule naming a `peer_id` that isn't a member, a kind-2 rule naming D, and
    /// one naming a hub match nothing; a kind-1 rule can't reach the signer either.
    #[test]
    fn an17_rules_that_match_nothing() {
        let members = fixed().members.clone();
        for (who, kind) in [
            (Party::Member([0x77; 16]), Kind::Tcp(22)),
            (Party::Member(D), Kind::Tcp(22)),
            (Party::Member(H), Kind::Tcp(22)),
            (Party::Role(5), Kind::Tcp(22)),
        ] {
            let r = Rules::new(vec![rule(who, Party::Any, 6, 22, 22)], members.clone());
            for f in [[0x77; 16], D, H] {
                for t in [A, B, C, E] {
                    assert!(!r.allows(&f, &t, kind));
                    assert!(!r.may_talk(&f, &t));
                }
            }
            let r = Rules::new(vec![rule(Party::Any, who, 6, 22, 22)], members.clone());
            for t in [[0x77; 16], D, H] {
                assert!(!r.allows(&A, &t, kind));
            }
        }
    }
}
