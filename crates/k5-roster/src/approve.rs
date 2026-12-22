//! What an approver device checks and shows before its user is asked to approve an
//! entry (§1 "A token shows what it signs, from its own copy of the roster"; C23).
//!
//! A pure function of the device's own machine and the body it was given: it refuses a
//! body it must not sign, and otherwise says every effect of the body as data, built
//! from the device's own state and from nothing it was told. How the lines are worded
//! and drawn is the caller's (the admin tool, a phone app); what they contain is here,
//! so both show the same thing.
//!
//! A re-root's body is first judged as this machine would judge it once signed
//! ([`Machine::judge_reroot_body`]: the roster's own steps, no second rule set), so a
//! device never offers what a machine refuses on its body alone. A re-root may be built
//! on the device's own head, or on the head of a branch it holds while frozen (§1 step
//! 2): then everything shown is the difference from the state at THAT entry.
//!
//! The warning block also names every suspension in force at this device that the
//! re-root would end (§7), by the machine's own rule.
//!
//! The objects that are not entries (a veto, a suspension notice, a pass, an invite) go
//! through [`review_object`]. The device is handed the object's own bytes, exactly what
//! its approval will sign and no signature, and computes the digest itself.
//!
//! **Said plainly:** for a pass and an invite the checks here are the ones a device can
//! make from its own state (the network, the epoch and head it is stamped with, who it
//! is for); a machine's own judging of a pass (§10: the session, the embedded
//! heartbeat) and of a join are not repeated here.

use k5control::apply::apply;
use k5control::entry::{Body, CarriedVeto, Change};
use k5control::objects::{Invite, Notice, Pass, Veto};
use k5control::sig::{HYBRID_SIG_LEN, TOKEN_SIG_LEN, token_digest};
use k5control::state::{
    ApprovalPolicy, Header, Hub, HybridPublic, KEY_RECORD_LEN, Malformed, Member, Rule, State,
};
use k5p_crypto::Provider;

use crate::log::EntryId;
use crate::notice::Unsigned;
use crate::reroot::{Machine, Refusal};

/// A key record of the admin list.
pub type KeyRecord = [u8; KEY_RECORD_LEN];

/// Why a device does not offer a body for approval.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The bytes are not a body, or its change is malformed.
    Malformed(Malformed),
    /// It is for another network.
    Network,
    /// Its `prev` is not this device's own head, nor (for a re-root) the head of a
    /// branch it holds while frozen (§1 step 2): nothing is shown to sign.
    NotOnHead,
    /// A re-root that a machine refuses on its body alone (§4.3), with the machine's
    /// own reason.
    AsAMachine(Refusal),
    /// The change does not apply to this device's own state.
    Change,
    /// Applying the change to this device's own state does not give `state_hash`
    /// (§1 step 3).
    StateHash,
    /// A re-root whose state leaves out a lifted notice id of this device's own state
    /// (§3.6).
    MissingLift([u8; 8]),
    /// A re-root that leaves out a veto this device holds in force whose two keys its
    /// admin list still has (§4.3): the vetoed key.
    MissingVeto(KeyRecord),
    /// Entry 0 is not approved through a device.
    Birth,
    /// The bytes begin as no object a token approves.
    Kind,
    /// A notice this machine would not act on (§7), with the machine's own reason.
    Notice(Unsigned),
    /// A veto for a base that is not this device's last re-root.
    VetoBase,
    /// A veto whose two keys are not two different keys of the base's admin list, the
    /// vetoing one a token.
    VetoKeys,
    /// A veto of this device's own key: never offered (§1).
    OwnKey,
    /// A veto to be signed by a key that is not this device's.
    NotThisDevice,
    /// A pass stamped with an epoch that is not this device's last re-root's.
    PassEpoch,
    /// A pass for a holder that is no member here, or is removed or suspended.
    PassHolder,
    /// A pass that reaches a machine this device's state does not list.
    PassTarget([u8; 16]),
}

/// A machine as this device's own state names it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Who {
    /// Its `peer_id`.
    pub peer_id: [u8; 16],
    /// Its name, if it is a member (a hub has none).
    pub name: Option<[u8; 32]>,
    /// Its role, if it is a member.
    pub role: Option<u8>,
    /// Whether it is a hub.
    pub hub: bool,
    /// Whether this device's state lists it at all.
    pub listed: bool,
}

/// One effect of a body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Line {
    // ---- a re-root's warning block: anything in authority (§1 step 4), shown first
    /// An approval key the re-root adds.
    KeyAdded {
        /// The key.
        key: KeyRecord,
        /// It is this device's own key.
        this_device: bool,
    },
    /// An approval key the re-root drops.
    KeyDropped {
        /// The key.
        key: KeyRecord,
        /// It is this device's own key: "THIS DEVICE".
        this_device: bool,
    },
    /// The number of approval keys before and after, whenever a key is added or dropped.
    KeyCount {
        /// Before.
        before: usize,
        /// After.
        after: usize,
    },
    /// The approval policy before and after, whenever any byte of it differs.
    Policy {
        /// Before.
        before: ApprovalPolicy,
        /// After.
        after: ApprovalPolicy,
    },
    /// The active signer key, or its generation, changes: before and after, whole.
    ActiveSigner {
        /// The key and its `gen` before.
        before: Box<HybridPublic>,
        /// `gen` before.
        gen_before: u32,
        /// The key after.
        after: Box<HybridPublic>,
        /// `gen` after.
        gen_after: u32,
    },
    /// The standby signer key changes: before and after, whole.
    StandbySigner {
        /// Before.
        before: Box<HybridPublic>,
        /// After.
        after: Box<HybridPublic>,
    },
    /// The re-root's `time` against this device's own `est`, and `lower`.
    Time {
        /// The re-root's `time`.
        time: u64,
        /// This device's `est`, if it has one.
        est: Option<u64>,
        /// The `lower` flag.
        lower: bool,
    },
    /// A suspension in force at this device that the entry ends: a re-root's (§7: its
    /// epoch, a dropped approving key, its target or a lift), or a key replacement's of
    /// the machine it is against (§3.4).
    SuspensionEnds {
        /// The notice.
        notice_id: [u8; 8],
        /// The machine it is against, as the state the re-root is built on names it.
        machine: Who,
    },
    /// A veto the re-root carries across it.
    VetoCarried(CarriedVeto),
    /// A veto in force at this device that the re-root does NOT carry, because its
    /// state drops one of the two keys (§4.3: it ends at this re-root).
    VetoEnds {
        /// The vetoed key.
        vetoed: KeyRecord,
        /// The vetoing key.
        by: KeyRecord,
    },
    // ---- members, hubs, leases and rules
    /// A member is added, in full.
    MemberAdded(Box<Member>),
    /// A machine is removed.
    Removed(Who),
    /// A machine's static keys are replaced by its own binding.
    StaticKeys(Who),
    /// A member's record changes (a re-root, or a device-key replacement): before and
    /// after, in full.
    MemberChanged(Box<Member>, Box<Member>),
    /// A hub is added, in full.
    HubAdded(Box<Hub>),
    /// A hub's record changes: before and after.
    HubChanged(Box<Hub>, Box<Hub>),
    /// The leases change: before and after.
    Leases([u32; 6], [u32; 6]),
    /// An access rule is added.
    RuleAdded(Rule),
    /// An access rule is removed.
    RuleRemoved(Rule),
    /// A suspension is lifted: the machine, from a notice this device holds, or `None`
    /// for "unknown notice".
    Lifted {
        /// The notice.
        notice_id: [u8; 8],
        /// The machine it was against.
        machine: Option<Who>,
    },
    // ---- a re-root's whole state, past what the lines above say (shown = signed)
    /// The network's prefixes change: before and after.
    Header(Header, Header),
    /// The removed list of the re-root's state differs from this device's: the ids it
    /// adds and the ids it leaves out.
    RemovedList {
        /// Listed as removed by the re-root and not by this device's state.
        added: Vec<[u8; 16]>,
        /// Listed by this device's state and not by the re-root's.
        dropped: Vec<[u8; 16]>,
    },
    /// Lifted notice ids the re-root's state lists that this device's does not.
    LiftedAdded(Vec<[u8; 8]>),
    /// The access rules differ in their order or their repeats alone (no rule is added
    /// or removed): the whole list before and after.
    RulesOrder(Vec<Rule>, Vec<Rule>),
}

/// What the device shows, and the digest its token signs if the user agrees.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shown {
    /// The body's `entry_id`.
    pub entry_id: [u8; 32],
    /// The digest an approval signs, computed here from the whole body (§1 step 1).
    pub digest: [u8; 32],
    /// A re-root built on the head of a branch held while frozen, not on this
    /// device's own head: `warning` and `lines` are the difference from the state at
    /// that entry, and applying it leaves this device's own branch (to be shown first).
    pub on_branch: bool,
    /// A re-root's warning block: to be shown first.
    pub warning: Vec<Line>,
    /// Every other effect.
    pub lines: Vec<Line>,
}

fn who(state: &State, peer_id: &[u8; 16]) -> Who {
    let member = state.members.iter().find(|m| &m.peer_id == peer_id);
    let hub = state.hubs.iter().any(|h| &h.peer_id == peer_id);
    Who {
        peer_id: *peer_id,
        name: member.map(|m| m.name),
        role: member.map(|m| m.role),
        hub,
        listed: member.is_some() || hub,
    }
}

/// The members, hubs, leases and rules that differ between two states.
fn difference(before: &State, after: &State, lines: &mut Vec<Line>) {
    for m in &after.members {
        match before.members.iter().find(|b| b.peer_id == m.peer_id) {
            None => lines.push(Line::MemberAdded(Box::new(m.clone()))),
            Some(b) if b != m => {
                lines.push(Line::MemberChanged(
                    Box::new(b.clone()),
                    Box::new(m.clone()),
                ));
            }
            Some(_) => {}
        }
    }
    for h in &after.hubs {
        match before.hubs.iter().find(|b| b.peer_id == h.peer_id) {
            None => lines.push(Line::HubAdded(Box::new(h.clone()))),
            Some(b) if b != h => {
                lines.push(Line::HubChanged(Box::new(b.clone()), Box::new(h.clone())));
            }
            Some(_) => {}
        }
    }
    let listed = |s: &State, id: &[u8; 16]| {
        s.members.iter().any(|m| &m.peer_id == id) || s.hubs.iter().any(|h| &h.peer_id == id)
    };
    for id in before
        .members
        .iter()
        .map(|m| m.peer_id)
        .chain(before.hubs.iter().map(|h| h.peer_id))
    {
        if !listed(after, &id) {
            lines.push(Line::Removed(who(before, &id)));
        }
    }
    if before.leases != after.leases {
        lines.push(Line::Leases(before.leases, after.leases));
    }
    for rule in &after.rules {
        if !before.rules.contains(rule) {
            lines.push(Line::RuleAdded(*rule));
        }
    }
    for rule in &before.rules {
        if !after.rules.contains(rule) {
            lines.push(Line::RuleRemoved(*rule));
        }
    }
}

/// What a re-root's state changes past [`difference`]: the prefixes, the removed and
/// lifted lists, and an access-rule list that differs in order or repeats alone. So two
/// re-roots whose states differ anywhere have different lines (shown = signed).
fn whole_state(before: &State, after: &State, lines: &mut Vec<Line>) {
    if before.header != after.header {
        lines.push(Line::Header(before.header, after.header));
    }
    let added: Vec<[u8; 16]> = after
        .removed
        .iter()
        .filter(|id| !before.removed.contains(id))
        .copied()
        .collect();
    let dropped: Vec<[u8; 16]> = before
        .removed
        .iter()
        .filter(|id| !after.removed.contains(id))
        .copied()
        .collect();
    if !added.is_empty() || !dropped.is_empty() {
        lines.push(Line::RemovedList { added, dropped });
    }
    let lifted: Vec<[u8; 8]> = after
        .lifted
        .iter()
        .filter(|id| !before.lifted.contains(id))
        .copied()
        .collect();
    if !lifted.is_empty() {
        lines.push(Line::LiftedAdded(lifted));
    }
    let same_set = after.rules.iter().all(|r| before.rules.contains(r))
        && before.rules.iter().all(|r| after.rules.contains(r));
    if before.rules != after.rules && same_set {
        lines.push(Line::RulesOrder(before.rules.clone(), after.rules.clone()));
    }
}

/// §1's steps 1 to 4 for a body: refuse it, or say every effect of it. `this_device` is
/// the device's own approval key, to mark it in a re-root's warning block.
pub fn review<P: Provider>(
    p: &P,
    machine: &Machine,
    body: &[u8],
    this_device: Option<&KeyRecord>,
) -> Result<Shown, Refused> {
    let body = Body::decode(body).map_err(Refused::Malformed)?;
    let log = machine.log();
    if body.network_id != log.network_id() {
        return Err(Refused::Network);
    }
    let change = body.change(p).map_err(Refused::Malformed)?;
    // Step 2: only a body built on a state this device has itself verified: its own
    // head, or for a re-root the head of a branch it holds while frozen.
    let branch = match &change {
        Change::Reroot { .. } if body.prev != log.head() => Some(
            log.branch_head_state(p, &body.prev)
                .ok_or(Refused::NotOnHead)?,
        ),
        _ if body.prev != log.head() => return Err(Refused::NotOnHead),
        _ => None,
    };
    let on_branch = branch.is_some();
    let own = branch.as_ref().unwrap_or_else(|| log.state());
    let mut warning = Vec::new();
    let mut lines = Vec::new();
    match &change {
        Change::Birth(_) => return Err(Refused::Birth),
        Change::Reroot {
            lower,
            time,
            base_epoch,
            vetoes,
            state: new,
        } => {
            if new.hash(p) != body.state_hash {
                return Err(Refused::StateHash);
            }
            // As a machine would judge it (§4.3), by the machine's own steps.
            machine
                .judge_reroot_body(p, &body)
                .map_err(Refused::AsAMachine)?;
            // §3.6: a lift is carried over (from the state it is built on, and from this
            // device's own head when that is another); §4.3: so is a veto whose two keys
            // stay.
            let missing = own
                .lifted
                .iter()
                .chain(&log.state().lifted)
                .find(|id| !new.lifted.contains(id));
            if let Some(id) = missing {
                return Err(Refused::MissingLift(*id));
            }
            for (vetoed, by) in machine.vetoes_in_force() {
                let kept = new.admin.contains(&vetoed) && new.admin.contains(&by);
                if kept && !vetoes.iter().any(|v| v.vetoed == vetoed && v.by == by) {
                    return Err(Refused::MissingVeto(vetoed));
                }
            }
            // The warning block: anything in authority, first.
            let mine = |key: &KeyRecord| this_device == Some(key);
            for key in new.admin.iter().filter(|k| !own.admin.contains(k)) {
                warning.push(Line::KeyAdded {
                    key: *key,
                    this_device: mine(key),
                });
            }
            for key in own.admin.iter().filter(|k| !new.admin.contains(k)) {
                warning.push(Line::KeyDropped {
                    key: *key,
                    this_device: mine(key),
                });
            }
            if own.admin != new.admin {
                warning.push(Line::KeyCount {
                    before: own.admin.len(),
                    after: new.admin.len(),
                });
            }
            if own.policy != new.policy {
                warning.push(Line::Policy {
                    before: own.policy,
                    after: new.policy,
                });
            }
            if own.signer != new.signer || own.signer_gen != new.signer_gen {
                warning.push(Line::ActiveSigner {
                    before: Box::new(own.signer.clone()),
                    gen_before: own.signer_gen,
                    after: Box::new(new.signer.clone()),
                    gen_after: new.signer_gen,
                });
            }
            if own.standby != new.standby {
                warning.push(Line::StandbySigner {
                    before: Box::new(own.standby.clone()),
                    after: Box::new(new.standby.clone()),
                });
            }
            warning.push(Line::Time {
                time: *time,
                est: machine.time().1,
                lower: *lower,
            });
            warning.extend(
                machine
                    .notices_ended_by(body.epoch, *base_epoch, new)
                    .iter()
                    .map(|n| Line::SuspensionEnds {
                        notice_id: n.notice_id,
                        machine: who(own, &n.peer_id),
                    }),
            );
            warning.extend(vetoes.iter().map(|v| Line::VetoCarried(*v)));
            for (vetoed, by) in machine.vetoes_in_force() {
                if !(new.admin.contains(&vetoed) && new.admin.contains(&by)) {
                    warning.push(Line::VetoEnds { vetoed, by });
                }
            }
            difference(own, new, &mut lines);
            whole_state(own, new, &mut lines);
        }
        ordinary => {
            // Step 3: apply it to its own state and check the hash; everything shown
            // comes from that result and from its own state.
            let after = apply(p, own, ordinary).map_err(|_| Refused::Change)?;
            if after.hash(p) != body.state_hash {
                return Err(Refused::StateHash);
            }
            match ordinary {
                Change::Binding { peer_id, .. } => lines.push(Line::StaticKeys(who(own, peer_id))),
                // §3.4: a key replacement ends a suspension against the old `peer_id`,
                // and the device says so plainly, in the warning block, before it signs.
                Change::ReplaceMemberKey(old, _) | Change::ReplaceHubKey(old, _) => {
                    warning.extend(machine.notices().iter().filter(|n| &n.peer_id == old).map(
                        |n| Line::SuspensionEnds {
                            notice_id: n.notice_id,
                            machine: who(own, &n.peer_id),
                        },
                    ));
                    difference(own, &after, &mut lines);
                }
                Change::Reinstate(ids) => {
                    for notice_id in ids {
                        let machine = machine
                            .notices()
                            .iter()
                            .find(|n| &n.notice_id == notice_id)
                            .map(|n| who(own, &n.peer_id));
                        lines.push(Line::Lifted {
                            notice_id: *notice_id,
                            machine,
                        });
                    }
                }
                _ => difference(own, &after, &mut lines),
            }
        }
    }
    Ok(Shown {
        entry_id: body.entry_id(p),
        digest: body.approval_digest(p),
        on_branch,
        warning,
        lines,
    })
}

/// Whose a key is, as far as the state says (§1): its place in the admin list and the
/// entry that added it. The state holds no names for keys; a device may show its
/// owner's own label for a key beside this, marked as the device's label.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeyShown {
    /// The key record.
    pub key: KeyRecord,
    /// Its place.
    pub place: KeyPlace,
    /// Entry 0 or the re-root since which the admin list has had it.
    pub added_by: Option<EntryId>,
    /// It is this device's own key.
    pub this_device: bool,
}

/// A key's role and place in the admin list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyPlace {
    /// "Admin token `n` of `of`", counted from 1 in the list's order.
    Token {
        /// Which.
        n: usize,
        /// Of how many tokens.
        of: usize,
    },
    /// The recovery key.
    Recovery,
    /// Not in the admin list.
    NotListed,
}

fn key_shown<P: Provider>(
    p: &P,
    machine: &Machine,
    key: &KeyRecord,
    this_device: &KeyRecord,
) -> KeyShown {
    let admin = &machine.log().state().admin;
    let tokens: Vec<&KeyRecord> = admin.iter().filter(|k| matches!(k[0], 1 | 2)).collect();
    let place = match tokens.iter().position(|k| *k == key) {
        Some(at) => KeyPlace::Token {
            n: at + 1,
            of: tokens.len(),
        },
        None if admin.contains(key) => KeyPlace::Recovery,
        None => KeyPlace::NotListed,
    };
    KeyShown {
        key: *key,
        place,
        added_by: machine.log().key_added_by(p, key),
        this_device: key == this_device,
    }
}

/// What an object that is not an entry does, from the device's own state (§1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Object {
    /// A veto: the key it vetoes, and the key that vetoes (this device's).
    Veto {
        /// The key whose held re-roots it voids.
        vetoed: KeyShown,
        /// The vetoing key.
        by: KeyShown,
    },
    /// A suspension notice: the machine, by its name and role here.
    Notice {
        /// The notice.
        notice_id: [u8; 8],
        /// The machine it suspends.
        machine: Who,
        /// How many approvals a notice against that machine needs.
        approvals_needed: usize,
    },
    /// A pass: who it is for, whom it reaches, how long it lasts.
    Pass {
        /// The machine it is for.
        holder: Who,
        /// The machines it reaches.
        targets: Vec<Who>,
        /// Its seconds.
        seconds: u32,
    },
    /// An invite: the name, role and addresses it gives.
    Invite {
        /// The name.
        name: [u8; 32],
        /// The role.
        role: u8,
        /// The IPv4 address.
        v4: [u8; 4],
        /// The IPv6 address.
        v6: [u8; 16],
        /// How long it lives unbound, in seconds.
        life: u16,
    },
}

/// What the device shows for an object, and the digest its token signs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShownObject {
    /// The digest, computed here from the bytes handed over (§1 step 1).
    pub digest: [u8; 32],
    /// What it does.
    pub what: Object,
}

/// §1 for a veto, a suspension notice, a pass or an invite. `signed`: the object's own
/// bytes, exactly what the approval covers, with no signature. `this_device`: the
/// device's own approval key, which is the one that will sign.
pub fn review_object<P: Provider>(
    p: &P,
    machine: &Machine,
    signed: &[u8],
    this_device: &KeyRecord,
) -> Result<ShownObject, Refused> {
    let log = machine.log();
    let own = log.state();
    // Each object is read by its own decoder, with the signatures it does not have yet
    // filled with zeros that nothing here verifies.
    let padded = |extra: &[&[u8]]| {
        let mut bytes = signed.to_vec();
        for part in extra {
            bytes.extend_from_slice(part);
        }
        bytes
    };
    let zero_sig = [0u8; TOKEN_SIG_LEN];
    match signed.first() {
        Some(0x17) => {
            let veto = Veto::decode(&padded(&[&zero_sig])).map_err(Refused::Malformed)?;
            if veto.network_id != log.network_id() {
                return Err(Refused::Network);
            }
            if veto.base != log.last_reroot() {
                return Err(Refused::VetoBase);
            }
            let base = log.base_state(p).map_err(|_| Refused::VetoBase)?;
            if !matches!(veto.by[0], 1 | 2)
                || veto.by == veto.vetoed
                || !base.admin.contains(&veto.by)
                || !base.admin.contains(&veto.vetoed)
            {
                return Err(Refused::VetoKeys);
            }
            if &veto.vetoed == this_device {
                return Err(Refused::OwnKey);
            }
            if &veto.by != this_device {
                return Err(Refused::NotThisDevice);
            }
            Ok(ShownObject {
                digest: token_digest(p, b"k5r object", signed),
                what: Object::Veto {
                    vetoed: key_shown(p, machine, &veto.vetoed, this_device),
                    by: key_shown(p, machine, &veto.by, this_device),
                },
            })
        }
        Some(0x11) => {
            let notice = Notice::decode(&padded(&[&[1], &this_device[..], &zero_sig]))
                .map_err(Refused::Malformed)?;
            let approvals_needed = machine
                .judge_notice_unsigned(p, &notice)
                .map_err(Refused::Notice)?;
            Ok(ShownObject {
                digest: token_digest(p, b"k5r suspend", signed),
                what: Object::Notice {
                    notice_id: notice.notice_id,
                    machine: who(own, &notice.peer_id),
                    approvals_needed,
                },
            })
        }
        Some(0x12) => {
            let pass = Pass::decode(&padded(&[&[0], &zero_sig, &[1], &zero_sig]))
                .map_err(Refused::Malformed)?;
            if pass.network_id != log.network_id() {
                return Err(Refused::Network);
            }
            if pass.epoch != log.last_reroot_epoch() {
                return Err(Refused::PassEpoch);
            }
            if pass.head != log.head() {
                return Err(Refused::NotOnHead);
            }
            if !own.members.iter().any(|m| m.peer_id == pass.holder)
                || machine.out().contains(&pass.holder)
            {
                return Err(Refused::PassHolder);
            }
            if let Some(unknown) = pass.targets.iter().find(|t| !who(own, t).listed) {
                return Err(Refused::PassTarget(*unknown));
            }
            Ok(ShownObject {
                digest: token_digest(p, b"k5r pass", signed),
                what: Object::Pass {
                    holder: who(own, &pass.holder),
                    targets: pass.targets.iter().map(|t| who(own, t)).collect(),
                    seconds: pass.dur,
                },
            })
        }
        Some(0x13) => {
            let invite = Invite::decode(&padded(&[&[0], &zero_sig, &[0u8; HYBRID_SIG_LEN]]))
                .map_err(Refused::Malformed)?;
            if invite.network_id != log.network_id() {
                return Err(Refused::Network);
            }
            Ok(ShownObject {
                digest: token_digest(p, b"k5r invite", signed),
                what: Object::Invite {
                    name: invite.name,
                    role: invite.role,
                    v4: invite.v4,
                    v6: invite.v6,
                    life: invite.life,
                },
            })
        }
        _ => Err(Refused::Kind),
    }
}
