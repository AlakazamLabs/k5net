//! The re-root (control §4.3, §5.6; §1's enrolment, draft 117): `k5net reroot build`
//! builds one on this machine's own head from a plan, `k5net approve` approves it on each
//! approver Mac (its re-root path is here, [`approve`]), and `k5net veto` makes the veto
//! that answers a held one.
//!
//! ```text
//! on the admin's machine:  k5net reroot build <plan-file> [--out FILE] [--no-hubs]
//!                                [--force-time] [--again] [--config PATH]
//! on each approver Mac:    k5net approve <reroot-file> --approver <name> [--held]
//!                                [--confirm <entry id>] [--again] [--out FILE]
//! to stop a held one:      k5net veto <fingerprint> --approver <name>
//!                                [--confirm <digest>] [--out FILE] [--config PATH]
//! ```
//!
//! **This part covers** a re-root co-signed by the active signer: approval keys added,
//! dropped or replaced; the standby key replaced; a member's role; the approval policy;
//! signer time. Approved by two approvers (applied at once) or by one (held for the
//! base's `hold_one`), and the veto. A re-root that ends a freeze (§4.2) is built where
//! [`base_of`] says (ruled (a)), and every screen and prompt says so.
//! **Not here:** objections (§5.4), the recovery key's forms (`alg 3`), and a re-root past
//! the `SUBMIT` size limit other than by file (control §5.1).
//!
//! **The plan is a difference, not a state.** One change a line (`#` comments):
//!
//! | Line | What it changes |
//! |---|---|
//! | `approver add <record-file> <fingerprint>` | lists the key of an approver record (`k5net approver enroll` writes it on the new Mac), only if the fingerprint typed is its enrolment fingerprint under THIS network's id, in every bit |
//! | `approver drop <fingerprint>` | drops the key of the admin list with that enrolment fingerprint (the one it was listed under) |
//! | `standby <public-file>` | the standby signer key (`k5net network standby` writes the file) |
//! | `role <member> <role>` | a member's role (`admin`, `server`, `mini`, `laptop`, `signer`) |
//! | `routine-need N`, `remove-need N` | 1 or 2 (control §3.2) |
//! | `hold-one S` | 0 or 86400 to 2592000 seconds: a re-root approved by one approver alone |
//! | `time <seconds> [lower]` | signer time (control §6.5); without it, the highest `est` of this machine's and the hubs' |
//!
//! Everything the plan does not name is carried over from this machine's own state at
//! its head: members, hubs, leases, rules, the removed and lifted lists, the signer key
//! and its generation. A plan with no line is refused.
//!
//! **What `build` checks and shows before it writes:** every hub this machine's daemon
//! has a `HEAD` from reports the same last re-root as this machine (control §4.3; the
//! daemon's status gives each hub's last `HEAD`, with its `est`); the vetoes in force here
//! (the hubs give each one to every session, so this machine's roster holds them) whose
//! two keys the new state keeps are listed; the screen the approvers will see, and every
//! removal on another branch, which stays in force whatever the state says. The body:
//! `prev` this machine's head; `epoch` the highest it holds + 2^40 + a random 32-bit
//! number; `base_epoch` its last re-root's epoch; the vetoes in ascending order of the
//! vetoed key; the whole state. It is judged as a machine judges a re-root's body and by
//! the approver's own review before it is written (mode 0600, inside the state directory,
//! with no approval), and `(network_id, prev) → entry_id` goes into the note
//! ([`REROOT_NOTE_FILE`]).
//!
//! **Shown = signed** (job 94): every byte an approval covers is on the screen and in the
//! Touch ID prompt, or covered by a 128-bit fingerprint they show: the entry's id in full,
//! its head and epochs, the form, the whole new state's fingerprint, every line of the
//! warning block, then the difference record by record ([`Screen`]).

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use k5control::entry::{
    Approval, Body, CarriedVeto, Change, REROOT_TIME_LIMIT, SignedEntry, TIME_LIMIT,
};
use k5control::frames::Frame;
use k5control::objects::Veto;
use k5control::sig::token_verify;
use k5control::state::{HybridPublic, KEY_RECORD_LEN, State};
use k5p_crypto::Provider;
use k5roster::approve::{KeyPlace, KeyShown, Line, Object, Refused, Shown, review};
use k5roster::reroot::{Did, Machine, Refusal};

use super::approver::{self, KeySource, Prepared, approve_with};
use super::{
    Fail, Opts, fp128, key_fp_under, listed_key_fp, listed_key_fp_bytes, load_config, name_text,
    own_machine, role_of, short, state_name, write_new,
};
use crate::config::Config;
use crate::hex;
use crate::node::disk::atomic_write;

/// The usage.
pub const USAGE: &str = "\
usage:
  k5net reroot build <plan-file> [--out FILE] [--no-hubs] [--force-time] [--again] [--on <entry fp>] [--config PATH]
                         (frozen at a fork: on its parent while the head is still there; else on this
                         machine's head, or on the branch head --on names)
  k5net approve <reroot-file> --approver <name> [--held] [--confirm <entry id>] [--again] [--out FILE] [--config PATH]
  k5net veto <fingerprint> --approver <name> [--confirm <digest>] [--out FILE] [--config PATH] [--approver-dir DIR]
  k5net reroot cosign-standby <approved-file> --to <device-key-fp> --transport <file> [--confirm <entry id>] [--out FILE]
                         (the laptop: the switch co-signed by the standby, and its move)
  k5net reroot cosign-new <approved-file> [--confirm <entry id>] [--out FILE] [--config PATH]
                         (the signer host: the retiring re-root co-signed by its brand-new key)
plan lines: approver add <record-file> <fingerprint> | approver drop <fingerprint> |
  standby <public-file> | role <member> <role> | routine-need N | remove-need N |
  hold-one S | time <seconds> [lower] | signer switch <next-standby-public-file> <old-signer> [keep] |
  signer new <public-file>
not in this tool yet: objections, the recovery key's forms,
  and a switch that names a key made on the new host (the last resort, control §5.4)";

/// The note of re-root positions in the state directory: `network prev entry` in hex, one
/// a line, for every re-root body built or approved here (control §5.1's note, kept apart
/// from ordinary entries': the signer counts a re-root's position apart, §4.3).
pub const REROOT_NOTE_FILE: &str = "reroot-approvals";

/// 2^40: what a re-root's epoch climbs past the highest entry known (control §4.3).
pub const EPOCH_STEP: u64 = 1 << 40;

// ---------------------------------------------------------------------------------------
// The plan.

/// One change a plan line makes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Edit {
    /// List this approval key.
    AddKey([u8; KEY_RECORD_LEN]),
    /// Drop this approval key.
    DropKey([u8; KEY_RECORD_LEN]),
    /// The standby signer key.
    Standby(HybridPublic),
    /// A member (by name) gets this role.
    Role([u8; 32], u8),
    /// `routine_need`.
    RoutineNeed(u8),
    /// `remove_need`.
    RemoveNeed(u8),
    /// `hold_one`.
    HoldOne(u32),
    /// The switch to the standby key (control §5.3): the standby made active, `signer_gen`
    /// one up, `next` (made beforehand, `standby create --next`) the new standby, and the
    /// old signer's machine (`old`, a member with the role signer) removed in the same
    /// re-root, unless `keep` (control §5.3 L388, row CN182: its device key is in the
    /// hands that hold the key the switch retires; kept, every screen says so).
    SignerSwitch {
        /// The new standby.
        next: HybridPublic,
        /// The old signer's machine.
        old: [u8; 16],
        /// The plan says to keep it.
        keep: bool,
    },
    /// The retiring re-root (control §5.4): this brand-new key, made on the signer's host
    /// (`key --signer --next`), made active, `signer_gen` one up, the standby unchanged.
    SignerNew(HybridPublic),
}

/// A plan read: its changes, its `time` line if any (and `lower`), and its lines as the
/// person wrote them.
#[derive(Clone, Debug)]
pub struct Plan {
    /// The changes, in the order written.
    pub edits: Vec<Edit>,
    /// `time <seconds> [lower]`.
    pub time: Option<(u64, bool)>,
    /// The lines, as written.
    pub lines: Vec<String>,
}

/// A public signer key from a file: one line, `standby <hex>` (`standby create`, `network
/// standby`) or `signer <hex>` (`key --signer --next`), the Ed25519 key then ML-DSA-65's.
pub fn public_file(path: &Path) -> Result<HybridPublic, String> {
    let t = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let hexed = t
        .trim_end()
        .strip_prefix("standby ")
        .or_else(|| t.trim_end().strip_prefix("signer "))
        .ok_or_else(|| format!("{}: not a public signer key file", path.display()))?;
    let b = hex::decode::<1984>(hexed).ok_or_else(|| {
        format!(
            "{}: not a public signer key (3,968 hex digits)",
            path.display()
        )
    })?;
    Ok(super::network::hybrid(&b))
}

/// Reads a plan against `machine`'s roster: a record's fingerprint is checked under the
/// network's id (control §1: refused unless every bit matches, and neither value shown on
/// a refusal); a dropped key is found by the fingerprint it was listed under.
pub fn read_plan<P: Provider>(p: &P, path: &Path, machine: &Machine) -> Result<Plan, Fail> {
    let text =
        fs::read_to_string(path).map_err(|e| Fail::no(format!("{}: {e}", path.display())))?;
    let base = path.parent().unwrap_or(Path::new("."));
    let log = machine.log();
    let network = log.network_id();
    let own = log.state();
    let mut plan = Plan {
        edits: Vec::new(),
        time: None,
        lines: Vec::new(),
    };
    for (n, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let at = |why: String| Fail::no(format!("{}:{}: {why}", path.display(), n + 1));
        let words: Vec<&str> = line.split_whitespace().collect();
        let edit = match words[..] {
            ["approver", "add", file, ref typed @ ..] => {
                let file = base.join(file);
                let typed = if typed.is_empty() {
                    super::network::ask_fingerprint(&file).ok()
                } else {
                    Some(typed.join(" "))
                };
                let record = super::network::enrol_typed(p, &network, &file, typed.as_deref())
                    .map_err(at)?;
                Edit::AddKey(record)
            }
            ["approver", "drop", ref typed @ ..] if !typed.is_empty() => {
                let Some(fp) = super::read_enrol(&typed.join(" ")) else {
                    return Err(at("what was typed is not an enrolment fingerprint (26 \
                                   characters of base32, a-z and 2-7, in groups with hyphens)"
                        .into()));
                };
                let Some(key) = own
                    .admin
                    .iter()
                    .find(|k| listed_key_fp_bytes(p, log, k) == fp)
                else {
                    return Err(at("no approval key of this network's admin list has that \
                                   enrolment fingerprint (the one it was listed under, as \
                                   this network's screens show it)"
                        .into()));
                };
                Edit::DropKey(*key)
            }
            ["standby", file] => {
                let file = base.join(file);
                let t = fs::read_to_string(&file)
                    .map_err(|e| at(format!("{}: {e}", file.display())))?;
                let h = t
                    .trim_end()
                    .strip_prefix("standby ")
                    .and_then(hex::decode::<1984>)
                    .ok_or_else(|| {
                        at(format!(
                            "{}: not a standby public file (`k5net network standby` writes one)",
                            file.display()
                        ))
                    })?;
                Edit::Standby(super::network::hybrid(&h))
            }
            ["role", name, role] => {
                let n = state_name(name)
                    .filter(|n| own.members.iter().any(|m| &m.name == n))
                    .ok_or_else(|| at(format!("{name}: no member of that name")))?;
                let r = role_of(role).ok_or_else(|| {
                    at(format!(
                        "{role}: a role is admin, server, mini, laptop or signer"
                    ))
                })?;
                Edit::Role(n, r)
            }
            ["routine-need", v] => Edit::RoutineNeed(
                v.parse()
                    .ok()
                    .filter(|v| matches!(v, 1 | 2))
                    .ok_or_else(|| at("routine-need is 1 or 2".into()))?,
            ),
            ["remove-need", v] => Edit::RemoveNeed(
                v.parse()
                    .ok()
                    .filter(|v| matches!(v, 1 | 2))
                    .ok_or_else(|| at("remove-need is 1 or 2".into()))?,
            ),
            ["hold-one", v] => Edit::HoldOne(
                v.parse()
                    .ok()
                    .filter(|v| *v == 0 || (86_400..=2_592_000).contains(v))
                    .ok_or_else(|| at("hold-one is 0 or 86400 to 2592000 seconds".into()))?,
            ),
            ["time", v, ref rest @ ..] => {
                let t: u64 = v
                    .parse()
                    .ok()
                    .filter(|t| *t < REROOT_TIME_LIMIT)
                    .ok_or_else(|| at("time is seconds, below 2^61 - 604800".into()))?;
                let lower = match rest {
                    [] => false,
                    ["lower"] => true,
                    _ => return Err(at("`time <seconds> [lower]`".into())),
                };
                if plan.time.is_some() {
                    return Err(at("one time line".into()));
                }
                plan.time = Some((t, lower));
                plan.lines.push(line.to_string());
                continue;
            }
            ["signer", "switch", file] => {
                let _ = file;
                return Err(at(
                    "a switch names the old signer's machine: `signer switch <next-standby-file> \
                     <member>` (removed in the same re-root, control §5.3), or `... <member> keep`"
                        .into(),
                ));
            }
            ["signer", "switch", file, name, ref rest @ ..] => {
                let keep = match rest {
                    [] => false,
                    ["keep"] => true,
                    _ => {
                        return Err(at(
                            "`signer switch <next-standby-file> <member> [keep]`".into()
                        ));
                    }
                };
                let old = state_name(name)
                    .and_then(|n| own.members.iter().find(|m| m.name == n && m.role == 5))
                    .ok_or_else(|| {
                        at(format!(
                            "{name}: no member of that name with the role signer: a switch names \
                             the old signer's machine"
                        ))
                    })?
                    .peer_id;
                Edit::SignerSwitch {
                    next: public_file(&base.join(file)).map_err(at)?,
                    old,
                    keep,
                }
            }
            ["signer", "new", file] => {
                let key = public_file(&base.join(file)).map_err(at)?;
                if machine.signer_keys().contains(&key) {
                    return Err(at(
                        "that key is one a state this machine holds has named as a signer key: \
                         a brand-new signer key is one no state has named (control §4.3 step 3)"
                            .into(),
                    ));
                }
                Edit::SignerNew(key)
            }
            _ => {
                return Err(at(format!(
                    "a line this tool does not read: {line:?}\n{USAGE}"
                )));
            }
        };
        plan.edits.push(edit);
        plan.lines.push(line.to_string());
    }
    if plan.lines.is_empty() {
        return Err(Fail::no(format!(
            "{}: a plan with no line changes nothing: nothing was built",
            path.display()
        )));
    }
    Ok(plan)
}

/// `own` with the plan's changes made; everything else carried over. Refused: a key
/// listed already or not listed, a member not there, and a state that is not well
/// formed (control §3), with the rule it breaks.
pub fn apply_edits<P: Provider>(p: &P, own: &State, edits: &[Edit]) -> Result<State, String> {
    let mut new = own.clone();
    for e in edits {
        match e {
            Edit::AddKey(r) => {
                if new.admin.contains(r) {
                    return Err("an `approver add` key is listed already".into());
                }
                new.admin.push(*r);
            }
            Edit::DropKey(r) => {
                if !new.admin.contains(r) {
                    return Err("an `approver drop` key is not in the list (dropped twice?)".into());
                }
                new.admin.retain(|k| k != r);
            }
            Edit::Standby(h) => new.standby = h.clone(),
            Edit::Role(name, role) => {
                let m = new
                    .members
                    .iter_mut()
                    .find(|m| &m.name == name)
                    .ok_or("a `role` line names no member")?;
                m.role = *role;
            }
            Edit::RoutineNeed(v) => new.policy.routine_need = *v,
            Edit::RemoveNeed(v) => new.policy.remove_need = *v,
            Edit::HoldOne(v) => new.policy.hold_one = *v,
            Edit::SignerSwitch { next, old, keep } => {
                new.signer = own.standby.clone();
                new.signer_gen = own.signer_gen.saturating_add(1);
                new.standby = next.clone();
                if !*keep {
                    new = k5control::apply::apply(p, &new, &Change::Remove(*old))
                        .map_err(|r| format!("the old signer's machine can't be removed: {r:?}"))?;
                }
            }
            Edit::SignerNew(key) => {
                new.signer = key.clone();
                new.signer_gen = own.signer_gen.saturating_add(1);
            }
        }
    }
    new.admin.sort_unstable();
    new.well_formed(p).map_err(|m| {
        format!(
            "the state the plan makes is not well formed ({m:?}: {})",
            super::network::malformed_hint(m)
        )
    })?;
    Ok(new)
}

/// The vetoes in force at `machine` whose two keys `state` keeps: what a re-root to
/// `state` lists (control §4.3), in ascending order of the vetoed key, one for each.
pub fn vetoes_to_carry(machine: &Machine, state: &State) -> Vec<CarriedVeto> {
    let mut v: Vec<CarriedVeto> = machine
        .vetoes_in_force()
        .into_iter()
        .filter(|(vetoed, by)| state.admin.contains(vetoed) && state.admin.contains(by))
        .map(|(vetoed, by)| CarriedVeto { vetoed, by })
        .collect();
    v.sort_by_key(|c| c.vetoed);
    v.dedup_by_key(|c| c.vetoed);
    v
}

/// The body of a re-root on `machine`'s head to the state `edits` make, with `time` and
/// `lower`, its epoch's random part `random` (control §4.3): `prev` the head; `epoch` the
/// highest entry it holds + 2^40 + `random`; `base_epoch` its last re-root's epoch; the
/// vetoes of [`vetoes_to_carry`]; the whole state. Judged before it is given back: as a
/// machine judges a re-root's body, and by the approver's own review (every lift and veto
/// carried).
pub fn build<P: Provider>(
    p: &P,
    machine: &Machine,
    edits: &[Edit],
    time: u64,
    lower: bool,
    random: u32,
) -> Result<Body, String> {
    build_on(p, machine, edits, time, lower, random, None)
}

/// [`build`], on a frozen log with the head `on` names (an entry's fingerprint,
/// [`entry_fp`]; [`base_of`] says which heads may be named).
pub fn build_on<P: Provider>(
    p: &P,
    machine: &Machine,
    edits: &[Edit],
    time: u64,
    lower: bool,
    random: u32,
    on: Option<&str>,
) -> Result<Body, String> {
    let epoch = machine
        .log()
        .highest()
        .0
        .checked_add(EPOCH_STEP + u64::from(random))
        .filter(|e| *e < TIME_LIMIT)
        .ok_or("the epoch would reach 2^62: no re-root can be built above this chain")?;
    build_at_on(p, machine, edits, time, lower, epoch, on)
}

/// The fingerprint an entry of a frozen log is shown and named by (`--on`): 128 bits of
/// its entry id.
pub fn entry_fp<P: Provider>(p: &P, id: &[u8; 32]) -> String {
    fp128(p, b"k5net entry", id)
}

/// A frozen log's fork as the tool shows it (control §4.1, §4.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fork {
    /// The fork proof's parent, `B`.
    pub parent: [u8; 32],
    /// The bodies on `B` this machine holds, each by its entry id, and whether it is on
    /// this machine's own chain (the body it accepted before the proof froze it).
    pub bodies: Vec<([u8; 32], bool)>,
    /// The heads of the branches it holds beside its chain (a re-root may be built on
    /// one, control §1 step 2), each with the body on `B` it stands on.
    pub branch_heads: Vec<([u8; 32], [u8; 32])>,
}

impl Fork {
    /// The body on `B` that `id` stands on: itself if it is one, else the body its branch
    /// or this machine's chain starts with; `None` for `B` itself and anything below it.
    pub fn body_under(&self, machine: &Machine, id: &[u8; 32]) -> Option<[u8; 32]> {
        if self.bodies.iter().any(|(b, _)| b == id) {
            return Some(*id);
        }
        if let Some((_, b)) = self.branch_heads.iter().find(|(h, _)| h == id) {
            return Some(*b);
        }
        // On the chain above B: the chain's body.
        let log = machine.log();
        let (above, below) = (log.on_chain(id)?, log.on_chain(&self.parent)?);
        if above <= below {
            return None;
        }
        self.bodies.iter().find(|(_, on)| *on).map(|(b, _)| *b)
    }
}

/// The fork of `machine`'s log if it is frozen: the bodies on `B` and the branch heads,
/// from what it holds on its chain and beside it.
pub fn fork_of<P: Provider>(p: &P, machine: &Machine) -> Option<Fork> {
    let log = machine.log();
    let parent = log.frozen()?;
    let saved = machine.saved();
    let chain: Vec<SignedEntry> = saved
        .log
        .chain
        .iter()
        .filter_map(|b| SignedEntry::decode(b).ok())
        .collect();
    let kept: Vec<SignedEntry> = saved
        .log
        .kept
        .iter()
        .filter_map(|b| SignedEntry::decode(b).ok())
        .collect();
    let mut bodies = Vec::new();
    if let Some(next) = chain
        .iter()
        .position(|e| e.body.entry_id(p) == parent)
        .and_then(|i| chain.get(i + 1))
    {
        bodies.push((next.body.entry_id(p), true));
    }
    for e in kept.iter().filter(|e| e.body.prev == parent) {
        bodies.push((e.body.entry_id(p), false));
    }
    // A branch head's body: walk down its kept entries to the one on B.
    let body_of = |id: [u8; 32]| -> Option<[u8; 32]> {
        let mut at = id;
        for _ in 0..=kept.len() {
            let e = kept.iter().find(|e| e.body.entry_id(p) == at)?;
            if e.body.prev == parent {
                return Some(at);
            }
            at = e.body.prev;
        }
        None
    };
    let branch_heads = kept
        .iter()
        .map(|e| e.body.entry_id(p))
        .filter(|id| log.branch_head_state(p, id).is_some())
        .filter_map(|id| body_of(id).map(|b| (id, b)))
        .collect();
    Some(Fork {
        parent,
        bodies,
        branch_heads,
    })
}

/// Where a re-root on `machine` is built, and the state there (control §4.2, §1 step 2):
/// not frozen, its head. Frozen at a fork on `B` (ruled (a)): on `B` while the head is
/// still `B` (both bodies came at once, and it took neither); with the head further, on
/// its own head, or on the head of a branch it holds beside its chain that `on` names
/// by its fingerprint ([`entry_fp`]).
pub fn base_of<P: Provider>(
    p: &P,
    machine: &Machine,
    on: Option<&str>,
) -> Result<([u8; 32], State), String> {
    let log = machine.log();
    let typed = |text: &str| -> String {
        text.chars()
            .filter(|c| !matches!(c, ' ' | '-' | ':'))
            .flat_map(char::to_lowercase)
            .collect()
    };
    let Some(fork) = fork_of(p, machine) else {
        if on.is_some() {
            return Err(
                "--on names a branch of a frozen log: this machine's log is not \
                        frozen, and a re-root goes on its head"
                    .into(),
            );
        }
        return Ok((log.head(), log.state().clone()));
    };
    if log.head() == fork.parent {
        if on.is_some() {
            return Err(format!(
                "this machine's head is the fork's parent {} itself (it took neither body): \
                 the re-root goes there, and --on is for a head one entry further (control \
                 §4.2)",
                hex::encode(&fork.parent)
            ));
        }
        return Ok((log.head(), log.state().clone()));
    }
    let Some(on) = on else {
        return Ok((log.head(), log.state().clone()));
    };
    if typed(&entry_fp(p, &log.head())) == typed(on) {
        return Ok((log.head(), log.state().clone()));
    }
    let named = fork
        .branch_heads
        .iter()
        .find(|(h, _)| typed(&entry_fp(p, h)) == typed(on))
        .ok_or_else(|| {
            let mut heads = vec![format!(
                "{} (this machine's head)",
                entry_fp(p, &log.head())
            )];
            heads.extend(fork.branch_heads.iter().map(|(h, _)| entry_fp(p, h)));
            format!(
                "--on {on} names no head a re-root may be built on here; the heads: {}",
                heads.join(", ")
            )
        })?;
    let state = log
        .branch_head_state(p, &named.0)
        .ok_or("the branch's state does not replay")?;
    Ok((named.0, state))
}

/// [`build`] with the epoch given whole: for a record whose epoch is not of the tool's
/// form (the reference's tier-2 cases use small epochs). Everything else is built as
/// [`build`] builds it, and judged the same way: an epoch not above every entry the
/// machine holds is refused there.
pub fn build_at<P: Provider>(
    p: &P,
    machine: &Machine,
    edits: &[Edit],
    time: u64,
    lower: bool,
    epoch: u64,
) -> Result<Body, String> {
    build_at_on(p, machine, edits, time, lower, epoch, None)
}

/// [`build_at`] on the head [`base_of`] gives for `on`.
fn build_at_on<P: Provider>(
    p: &P,
    machine: &Machine,
    edits: &[Edit],
    time: u64,
    lower: bool,
    epoch: u64,
    on: Option<&str>,
) -> Result<Body, String> {
    let log = machine.log();
    if time >= REROOT_TIME_LIMIT {
        return Err("time must be below 2^61 - 604800 (control §1)".into());
    }
    let (prev, base) = base_of(p, machine, on)?;
    let state = apply_edits(p, &base, edits)?;
    let vetoes = vetoes_to_carry(machine, &state);
    let state_hash = state.hash(p);
    let (change_type, change) = Change::Reroot {
        lower,
        time,
        base_epoch: log.last_reroot_epoch(),
        vetoes,
        state: Box::new(state),
    }
    .encode();
    let body = Body {
        network_id: log.network_id(),
        epoch,
        prev,
        change_type,
        change,
        state_hash,
    };
    body.change(p)
        .map_err(|m| format!("the re-root does not decode as built ({m:?})"))?;
    machine
        .judge_reroot_body(p, &body)
        .map_err(|r| format!("this machine would refuse it: {}", refusal_text(&r)))?;
    review(p, machine, &body.encode(), None).map_err(|r| {
        format!(
            "an approver would refuse it: {}",
            super::approve::refused_text(&r)
        )
    })?;
    Ok(body)
}

/// Whether the difference the person wrote and the one the review computed are the
/// same: every key, standby, policy and role line the review gives has its plan line, and
/// the plan has no line the review does not show; the review gives no other change.
pub fn same_difference(edits: &[Edit], shown: &Shown) -> Result<(), String> {
    let mut explained = vec![false; edits.len()];
    let mut mark = |f: &dyn Fn(&Edit) -> bool| -> bool {
        let mut any = false;
        for (i, e) in edits.iter().enumerate() {
            if f(e) {
                explained[i] = true;
                any = true;
            }
        }
        any
    };
    for l in shown.warning.iter().chain(&shown.lines) {
        let ok = match l {
            Line::KeyAdded { key, .. } => mark(&|e| e == &Edit::AddKey(*key)),
            Line::KeyDropped { key, .. } => mark(&|e| e == &Edit::DropKey(*key)),
            Line::StandbySigner { after, .. } => mark(&|e| {
                e == &Edit::Standby((**after).clone())
                    || matches!(e, Edit::SignerSwitch { next, .. } if next == &**after)
            }),
            Line::ActiveSigner { after, .. } => mark(&|e| {
                matches!(e, Edit::SignerSwitch { .. }) || e == &Edit::SignerNew((**after).clone())
            }),
            Line::Removed(w) => mark(
                &|e| matches!(e, Edit::SignerSwitch { old, keep: false, .. } if old == &w.peer_id),
            ),
            Line::RemovedList { added, dropped } => {
                dropped.is_empty() && added.iter().all(|id| {
                    mark(&|e| matches!(e, Edit::SignerSwitch { old, keep: false, .. } if old == id))
                })
            }
            Line::Policy { .. } => mark(&|e| {
                matches!(
                    e,
                    Edit::RoutineNeed(_) | Edit::RemoveNeed(_) | Edit::HoldOne(_)
                )
            }),
            Line::MemberChanged(a, b) => {
                let mut same = (**a).clone();
                same.role = b.role;
                same == **b && mark(&|e| e == &Edit::Role(a.name, b.role))
            }
            Line::KeyCount { .. }
            | Line::Time { .. }
            | Line::SuspensionEnds { .. }
            | Line::VetoCarried(_)
            | Line::VetoEnds { .. } => true,
            _ => false,
        };
        if !ok {
            return Err(format!(
                "the re-root changes something no plan line names ({l:?}): nothing was written"
            ));
        }
    }
    if let Some(i) = explained.iter().position(|e| !e) {
        return Err(format!(
            "the plan's change {:?} changes nothing at this head: nothing was written",
            edits[i]
        ));
    }
    Ok(())
}

// ---------------------------------------------------------------------------------------
// The screen and the prompt.

/// Why a machine refuses a re-root, in words.
pub fn refusal_text(r: &Refusal) -> String {
    match r {
        Refusal::Malformed(m) => format!("its change or state is not well formed ({m:?})"),
        Refusal::Network => "it is another network's".into(),
        Refusal::Dropped => "it is a held re-root this machine has dropped for good".into(),
        Refusal::Vetoed => "a held form approved by a key that a veto in force names".into(),
        Refusal::NotAbove => "its epoch is not above every entry this machine holds, or is \
                              2^62 or more (step 1)"
            .into(),
        Refusal::Approvals => "its approvals are not one or two keys of the base's admin list, \
                               in order, each verifying (step 2)"
            .into(),
        Refusal::Form => "its approvals are no form the base allows (a hold of 0)".into(),
        Refusal::RecoveryKeyKept => {
            "the recovery key approved it and its state still lists that key".into()
        }
        Refusal::CoSigner => "it is co-signed by no signer key of the base (step 3)".into(),
        Refusal::StateHash => "its state does not hash to its state_hash (step 4)".into(),
        Refusal::KeyHolds => {
            "a held re-root approved by one of its keys is held already (or six are)".into()
        }
    }
}

/// Whose a key is as the state says it (control §1): its place, its fingerprint and the
/// entry that listed it.
pub fn key_shown_text<P: Provider>(p: &P, machine: &Machine, k: &KeyShown) -> String {
    let place = match k.place {
        KeyPlace::Token { n, of } => format!("approval key {n} of {of}"),
        KeyPlace::Recovery => "the recovery key".into(),
        KeyPlace::NotListed => "a key this network does not list".into(),
    };
    format!(
        "{place}, fingerprint {}, listed by entry {}{}",
        listed_key_fp(p, machine.log(), &k.key),
        k.added_by.map_or("(none)".into(), |id| hex::encode(&id)),
        if k.this_device { ", THIS DEVICE" } else { "" }
    )
}

/// What a re-root's screen and prompt say, made once from the review of its bytes: the
/// screen prints [`Screen::text`]; the Touch ID prompt is [`Screen::prompt_head`] (always
/// whole: the entry, the form, the new state's fingerprint and the warning block) and
/// [`Screen::prompt_parts`] (as many as fit, the rest counted).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Screen {
    /// The entry, its head, epochs, form and state.
    pub head: Vec<String>,
    /// The warning block.
    pub warning: Vec<String>,
    /// The difference.
    pub rest: Vec<String>,
    /// What it closes.
    pub closes: Vec<String>,
    prompt: String,
    fits: bool,
}

/// A warning block in short, for a prompt that cannot hold it word for word: every key
/// added and dropped by its fingerprint, grouped; the policy field by field (`before→after`
/// where it changes); the signer keys and time as the screen says them; the suspensions
/// that end and the vetoes carried or ended each as a count and a 128-bit fingerprint of
/// the whole list, which the screen prints as well.
struct ShortWarning {
    lines: Vec<String>,
    fingerprints: String,
}

impl ShortWarning {
    fn of<P: Provider>(p: &P, machine: &Machine, warning: &[Line]) -> ShortWarning {
        let log = machine.log();
        let mine = |yes: bool| if yes { " THIS DEVICE" } else { "" };
        let (mut added, mut dropped, mut rest) = (Vec::new(), Vec::new(), Vec::new());
        let (mut ended, mut vetoes) = (Vec::new(), Vec::new());
        let (mut carried, mut ending) = (0, 0);
        for l in warning {
            match l {
                Line::KeyAdded { key, this_device } => added.push(format!(
                    "{}{}",
                    key_fp_under(p, &log.network_id(), key),
                    mine(*this_device)
                )),
                Line::KeyDropped { key, this_device } => dropped.push(format!(
                    "{}{}",
                    listed_key_fp(p, log, key),
                    mine(*this_device)
                )),
                Line::Policy { before, after } => {
                    let field = |name: &str, a: u32, b: u32, hold: bool| {
                        let v = |x: u32| match (hold, x) {
                            (true, 0) => "none".to_string(),
                            (true, x) => format!("{x} s"),
                            (false, x) => x.to_string(),
                        };
                        if a == b {
                            format!("{name} {}", v(a))
                        } else {
                            format!("{name} {}→{}", v(a), v(b))
                        }
                    };
                    rest.push(format!(
                        "POLICY {}, {}, {}, {}, {}",
                        field(
                            "routine",
                            u32::from(before.routine_need),
                            u32::from(after.routine_need),
                            false
                        ),
                        field(
                            "removal",
                            u32::from(before.remove_need),
                            u32::from(after.remove_need),
                            false
                        ),
                        field("hold one", before.hold_one, after.hold_one, true),
                        field(
                            "one+recovery",
                            before.hold_with_recovery,
                            after.hold_with_recovery,
                            true
                        ),
                        field(
                            "recovery alone",
                            before.hold_recovery_alone,
                            after.hold_recovery_alone,
                            true
                        )
                    ));
                }
                Line::SuspensionEnds { notice_id, .. } => ended.extend_from_slice(notice_id),
                Line::VetoCarried(v) => {
                    carried += 1;
                    vetoes.push(0);
                    vetoes.extend_from_slice(&v.vetoed);
                    vetoes.extend_from_slice(&v.by);
                }
                Line::VetoEnds { vetoed, by } => {
                    ending += 1;
                    vetoes.push(1);
                    vetoes.extend_from_slice(vetoed);
                    vetoes.extend_from_slice(by);
                }
                other => rest.push(super::approve::line_text(p, machine, other)),
            }
        }
        let mut lines = Vec::new();
        if !added.is_empty() {
            lines.push(format!("ADDS keys {}", added.join(", ")));
        }
        if !dropped.is_empty() {
            lines.push(format!("DROPS keys {}", dropped.join(", ")));
        }
        lines.extend(rest);
        let mut fingerprints = Vec::new();
        if !ended.is_empty() {
            let fp = fp128(p, b"k5net suspensions ended", &ended);
            lines.push(format!(
                "ENDS {} suspensions, fingerprint {fp}",
                ended.len() / 8
            ));
            fingerprints.push(format!("the suspensions it ends, fingerprint {fp}"));
        }
        if !vetoes.is_empty() {
            let fp = fp128(p, b"k5net vetoes", &vetoes);
            lines.push(format!(
                "VETOES {carried} carried, {ending} ended, fingerprint {fp}"
            ));
            fingerprints.push(format!(
                "the vetoes it carries and ends, in the order above, fingerprint {fp}"
            ));
        }
        ShortWarning {
            lines,
            fingerprints: if fingerprints.is_empty() {
                "every line, by its key fingerprints".into()
            } else {
                fingerprints.join("; ")
            },
        }
    }
}

impl Screen {
    /// The screen of the re-root `body` that `shown` (this machine's review of it) says,
    /// with the approval form `form`.
    pub fn of<P: Provider>(
        p: &P,
        machine: &Machine,
        body: &Body,
        shown: &Shown,
        form: &str,
    ) -> Screen {
        let log = machine.log();
        let (state, base_epoch) = match body.change(p) {
            Ok(Change::Reroot {
                state, base_epoch, ..
            }) => (Some(state), base_epoch),
            _ => (None, 0),
        };
        let state_fp = state
            .as_ref()
            .map_or("(none)".into(), |s| fp128(p, b"k5net state", &s.encode()));
        let id = hex::encode(&shown.entry_id);
        let head_epoch = log
            .on_chain(&body.prev)
            .map_or("not on this machine's chain".into(), |e| e.to_string());
        let highest = log.highest().0;
        let mut head = vec![
            format!("RE-ROOT entry {id}"),
            format!("  network {}", hex::encode(&body.network_id)),
            format!(
                "  built on head {} (epoch {head_epoch}){}",
                hex::encode(&body.prev),
                if shown.on_branch {
                    ", the head of a branch this machine holds"
                } else {
                    ""
                }
            ),
            format!(
                "  epoch {} (the highest entry this machine holds is at {highest})",
                body.epoch
            ),
            format!(
                "  base_epoch {base_epoch} (this machine's last re-root: {}, epoch {})",
                hex::encode(&log.last_reroot()),
                log.last_reroot_epoch()
            ),
            format!("  form: {form}"),
        ];
        if let Some(s) = &state {
            head.push(format!(
                "  the whole new state: fingerprint {state_fp} ({} approval keys, {} members, \
                 {} hubs, {} access rules, fingerprint {})",
                s.admin.len(),
                s.members.len(),
                s.hubs.len(),
                s.rules.len(),
                super::rules_fp(p, &s.rules)
            ));
        }
        let text = |l: &Line| super::approve::line_text(p, machine, l);
        let mut warning: Vec<String> = shown.warning.iter().map(text).collect();
        // A switch that keeps a machine which had the role signer before it (control §5.3
        // L388, row CN182): said in the warning block, so on the screen where the
        // approvals are asked and in the Touch ID prompt.
        if let Some(new) = &state {
            let own = log.state();
            if new.signer == own.standby && own.signer != own.standby {
                let kept: Vec<String> = new
                    .members
                    .iter()
                    .filter(|m| {
                        m.role == 5
                            && own
                                .members
                                .iter()
                                .any(|o| o.peer_id == m.peer_id && o.role == 5)
                    })
                    .map(|m| name_text(&m.name))
                    .collect();
                if !kept.is_empty() {
                    warning.push(format!(
                        "KEEPS {}, with the role signer before this switch: a switch removes the \
                         old signer's machine (control §5.3); kept, its device key is in the same \
                         hands as the key this switch retires",
                        kept.join(", ")
                    ));
                }
            }
        }
        // A re-root that ends a freeze (control §4.2, ruled (a)): said in the warning
        // block, so on every screen and in the Touch ID prompt: the fork's parent, both
        // bodies, which branch it follows, and the removals on either branch, which stay
        // in force whatever the new state lists (§4.3).
        if let Some(fork) = fork_of(p, machine) {
            warning.push(freeze_text(p, machine, &fork, &body.prev));
        }
        let extra = warning.len() - shown.warning.len();
        let mut rest: Vec<String> = shown.lines.iter().map(text).collect();
        if rest.is_empty() {
            rest.push("no member, hub, lease, rule or list changes".into());
        }
        let mut closes = vec![
            format!(
                "every pass in force ends ({} held here)",
                machine.passes().len()
            ),
            format!(
                "every held re-root this machine holds is dropped ({} held here)",
                machine.held().len()
            ),
        ];
        for id in log.removed_on_branches(p) {
            closes.push(format!(
                "a removal on another branch stays in force here whatever the state says: \
                 peer {}",
                hex::encode(&id)
            ));
        }
        if let Some(s) = &state {
            for id in log.carried_removals() {
                let listed = s.members.iter().any(|m| &m.peer_id == id)
                    || s.hubs.iter().any(|h| &h.peer_id == id);
                if listed {
                    closes.push(format!(
                        "the new state lists peer {}, which this machine has removed: it stays \
                         REMOVED here (control §4.3)",
                        hex::encode(id)
                    ));
                }
            }
        }
        let prefix = format!(
            "approve k5net RE-ROOT {id} on network {}: on head {} (epoch {head_epoch}), epoch \
             {}, base_epoch {base_epoch}; {form}; new state {state_fp}",
            short(&body.network_id),
            short(&body.prev),
            body.epoch
        );
        let mut prompt = prefix.clone();
        for w in &warning {
            prompt.push_str("; ");
            prompt.push_str(w);
        }
        // The prompt's head always holds the whole warning block. When it does not fit
        // MAX_PROMPT word for word, it says the block in short: the keys grouped, the
        // policy field by field, the suspensions and vetoes by a fingerprint of each
        // list, which the screen prints too. If even that does not fit, the approver's
        // tool refuses to ask for a signature (`prompt_fits`).
        if prompt.chars().count() > approver::MAX_PROMPT {
            let short = ShortWarning::of(p, machine, &shown.warning);
            prompt = prefix;
            // The lines this screen adds to the review's (a switch that keeps the old
            // signer's machine, a freeze ended) are said word for word in both forms.
            for w in short.lines.iter().chain(&warning[warning.len() - extra..]) {
                prompt.push_str("; ");
                prompt.push_str(w);
            }
            head.push(format!(
                "  the Touch ID prompt gives the warning block in short: {}",
                short.fingerprints
            ));
        }
        let fits = prompt.chars().count() <= approver::MAX_PROMPT;
        Screen {
            head,
            warning,
            rest,
            closes,
            prompt,
            fits,
        }
    }

    /// Whether the prompt's head, with the whole warning block, fits the Touch ID
    /// dialog's [`approver::MAX_PROMPT`] characters, word for word or in short. An
    /// approver is never asked to sign one that does not.
    pub fn prompt_fits(&self) -> bool {
        self.fits
    }

    /// The screen's text.
    pub fn text(&self) -> String {
        let mut t = String::new();
        for l in &self.head {
            t.push_str(l);
            t.push('\n');
        }
        t.push_str("  WARNING, authority:\n");
        for l in &self.warning {
            t.push_str(&format!("    {l}\n"));
        }
        t.push_str("  the difference from this machine's roster:\n");
        for l in &self.rest {
            t.push_str(&format!("    {l}\n"));
        }
        t.push_str("  what it closes:\n");
        for l in &self.closes {
            t.push_str(&format!("    {l}\n"));
        }
        t
    }

    /// The prompt's head: always whole.
    pub fn prompt_head(&self) -> String {
        self.prompt.clone()
    }

    /// The prompt's parts after the head: the difference and what it closes.
    pub fn prompt_parts(&self) -> Vec<String> {
        self.rest.iter().chain(&self.closes).cloned().collect()
    }
}

/// The warning line of a re-root on `prev` that ends the freeze at `fork`: the parent,
/// every body on it by its fingerprint (this machine's own marked), the branch the
/// re-root follows, and the removals on either branch that stay in force.
fn freeze_text<P: Provider>(p: &P, machine: &Machine, fork: &Fork, prev: &[u8; 32]) -> String {
    let log = machine.log();
    let bodies: Vec<String> = fork
        .bodies
        .iter()
        .map(|(b, own)| {
            format!(
                "{}{}",
                entry_fp(p, b),
                if *own { " (this machine's chain)" } else { "" }
            )
        })
        .collect();
    let follows = match fork.body_under(machine, prev) {
        None => "built on the parent itself: neither body is followed".to_string(),
        Some(b) if fork.bodies.iter().any(|(x, own)| *x == b && *own) => format!(
            "built on this machine's own branch (body {}), head {}",
            entry_fp(p, &b),
            entry_fp(p, prev)
        ),
        Some(b) => format!(
            "built on ANOTHER branch (body {}), head {}: this machine leaves its own",
            entry_fp(p, &b),
            entry_fp(p, prev)
        ),
    };
    let st = log.state();
    let removed: Vec<String> = log
        .removed_on_branches(p)
        .iter()
        .map(|id| {
            st.members
                .iter()
                .find(|m| &m.peer_id == id)
                .map(|m| name_text(&m.name))
                .unwrap_or_else(|| format!("peer {}", hex::encode(id)))
        })
        .collect();
    format!(
        "ENDS THE FREEZE at the fork on {} (control §4.2): bodies {}; {}; removals on either \
         branch stay in force (§4.3): {}",
        short(&fork.parent),
        bodies.join(", "),
        follows,
        if removed.is_empty() {
            "none".to_string()
        } else {
            removed.join(", ")
        }
    )
}

// ---------------------------------------------------------------------------------------
// The hubs.

/// One hub's last `HEAD`, as this machine's daemon reports it in its status.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HubHead {
    /// The hub.
    pub peer: [u8; 16],
    /// Its head's epoch.
    pub epoch: u64,
    /// Its head.
    pub head: [u8; 32],
    /// Its last re-root (entry 0's id if none).
    pub reroot: [u8; 32],
    /// Its `est`.
    pub est: u64,
    /// Whether it is frozen.
    pub frozen: bool,
}

/// The `hub head …` lines of a daemon's status.
pub fn hub_heads(status: &str) -> Vec<HubHead> {
    status
        .lines()
        .filter_map(|l| {
            let w: Vec<&str> = l.strip_prefix("hub head ")?.split(' ').collect();
            match w[..] {
                [
                    peer,
                    "epoch",
                    e,
                    "head",
                    h,
                    "reroot",
                    r,
                    "est",
                    est,
                    "frozen",
                    f,
                ] => Some(HubHead {
                    peer: hex::decode(peer)?,
                    epoch: e.parse().ok()?,
                    head: hex::decode(h)?,
                    reroot: hex::decode(r)?,
                    est: est.parse().ok()?,
                    frozen: f == "true",
                }),
                _ => None,
            }
        })
        .collect()
}

/// This machine's daemon's status, through its control socket.
pub fn node_status(cfg: &Config) -> Result<String, String> {
    let args = vec![
        "--socket".to_string(),
        cfg.socket.display().to_string(),
        "node-status".to_string(),
    ];
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let code = k5net_ctl::cli::run(&args, &mut out, &mut err);
    if code != 0 {
        return Err(format!(
            "this machine's daemon did not answer on {} ({})",
            cfg.socket.display(),
            String::from_utf8_lossy(&err).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

// ---------------------------------------------------------------------------------------
// The note.

fn read_note(dir: &Path) -> Vec<([u8; 32], [u8; 32], [u8; 32])> {
    fs::read_to_string(dir.join(REROOT_NOTE_FILE))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let mut w = l.split_whitespace();
            Some((
                hex::decode::<32>(w.next()?)?,
                hex::decode::<32>(w.next()?)?,
                hex::decode::<32>(w.next()?)?,
            ))
        })
        .collect()
}

/// Refuses a different re-root body at this position, built or approved here before,
/// unless `again` (control §5.1's note).
pub fn check_note(dir: &Path, body: &Body, entry_id: &[u8; 32], again: bool) -> Result<(), Fail> {
    if let Some((_, _, other)) = read_note(dir)
        .iter()
        .find(|(n, prev, e)| n == &body.network_id && prev == &body.prev && e != entry_id)
        && !again
    {
        return Err(Fail::no(format!(
            "a different re-root on this head ({}) was built or approved here already: entry {}. \
             Give --again only if that one was never sent. Nothing was written or signed",
            short(&body.prev),
            short(other)
        )));
    }
    Ok(())
}

/// Adds the position to the note, once.
pub fn write_note(dir: &Path, body: &Body, entry_id: &[u8; 32]) -> Result<(), Fail> {
    if read_note(dir)
        .iter()
        .any(|(n, prev, e)| n == &body.network_id && prev == &body.prev && e == entry_id)
    {
        return Ok(());
    }
    let mut text = fs::read_to_string(dir.join(REROOT_NOTE_FILE)).unwrap_or_default();
    text.push_str(&format!(
        "{} {} {}\n",
        hex::encode(&body.network_id),
        hex::encode(&body.prev),
        hex::encode(entry_id)
    ));
    atomic_write(dir, REROOT_NOTE_FILE, text.as_bytes())
        .map_err(|e| Fail::no(format!("{}: {e}", dir.join(REROOT_NOTE_FILE).display())))
}

// ---------------------------------------------------------------------------------------
// `k5net reroot build`.

/// `k5net reroot …`.
pub fn main(args: &[String], out: &mut dyn Write) -> Result<(), Fail> {
    let p = k5p_crypto::Selected::at_start_up().provider;
    match args.first().map(String::as_str) {
        Some("build") => build_main(&p, &args[1..], out),
        Some("cosign-standby") => {
            super::handover::cosign_standby(&p, &args[1..], out, &super::handover::Enclave)
        }
        Some("cosign-new") => super::retire::cosign_new(&p, &args[1..], out),
        Some("help" | "--help" | "-h") => {
            let _ = writeln!(out, "{USAGE}");
            Ok(())
        }
        _ => Err(Fail::usage(USAGE)),
    }
}

/// `k5net reroot build <plan> …`, with the epoch's random part `random` (the program:
/// the system's generator).
pub fn build_main<P: Provider>(p: &P, args: &[String], out: &mut dyn Write) -> Result<(), Fail> {
    let mut r = [0u8; 4];
    crate::random::os_random(&mut r).map_err(|e| Fail::no(format!("the generator: {e}")))?;
    build_with(p, args, out, u32::from_le_bytes(r))
}

/// [`build_main`] with the epoch's random part given.
pub fn build_with<P: Provider>(
    p: &P,
    args: &[String],
    out: &mut dyn Write,
    random: u32,
) -> Result<(), Fail> {
    let o = Opts::parse(
        args,
        &["out", "config", "on"],
        &["no-hubs", "force-time", "again"],
    )?;
    let [plan_file] = &o.words[..] else {
        return Err(Fail::usage(USAGE));
    };
    let cfg = load_config(&o.config()?)?;
    let machine = own_machine(p, &cfg)?;
    let log = machine.log();
    let plan = read_plan(p, Path::new(plan_file), &machine)?;
    let mut screen = String::new();
    // The hubs: the same last re-root as this machine's, and their `est`.
    let own_est = machine.time().1;
    let mut ests = vec![("this machine".to_string(), own_est.unwrap_or(0))];
    if o.has("no-hubs") {
        screen.push_str(
            "hubs: NOT ASKED (--no-hubs): built from this machine's roster alone, with no \
             hub's check of the last re-root (control §4.3)\n",
        );
    } else {
        let status = node_status(&cfg).map_err(|why| {
            Fail::no(format!(
                "{why}: the hubs' heads come from this machine's daemon. Start it, or give \
                 --no-hubs to build with no hub's check. Nothing was built"
            ))
        })?;
        let heads = hub_heads(&status);
        let mut differ = Vec::new();
        for h in &log.state().hubs {
            match heads.iter().find(|x| x.peer == h.peer_id) {
                Some(x) => {
                    screen.push_str(&format!(
                        "hub {}: head {} (epoch {}), last re-root {}, est {}{}\n",
                        hex::encode(&x.peer),
                        hex::encode(&x.head),
                        x.epoch,
                        hex::encode(&x.reroot),
                        x.est,
                        if x.frozen { ", FROZEN" } else { "" }
                    ));
                    ests.push((format!("hub {}", short(&x.peer)), x.est));
                    if x.reroot != log.last_reroot() {
                        differ.push(x.peer);
                    }
                }
                None => screen.push_str(&format!(
                    "hub {}: not reached (no HEAD from it on this machine's daemon)\n",
                    hex::encode(&h.peer_id)
                )),
            }
        }
        if heads.is_empty() {
            let _ = out.write_all(screen.as_bytes());
            return Err(Fail::no(
                "no hub has sent this machine's daemon a HEAD: no hub was reached. Wait for a \
                 session with a hub, or give --no-hubs. Nothing was built",
            ));
        }
        if !differ.is_empty() {
            let _ = out.write_all(screen.as_bytes());
            return Err(Fail::no(format!(
                "hub {} reports another last re-root than this machine's ({}): build only once \
                 every hub reached reports the same (control §4.3; a hub's HEAD comes again \
                 every 60 seconds, so a re-root just applied shows within a minute). Nothing \
                 was built",
                differ
                    .iter()
                    .map(|d| short(d))
                    .collect::<Vec<_>>()
                    .join(", "),
                hex::encode(&log.last_reroot())
            )));
        }
    }
    // Frozen at a fork: where a re-root may go (ruled (a)).
    if let Some(fork) = fork_of(p, &machine) {
        if log.head() == fork.parent {
            screen.push_str(&format!(
                "FROZEN at a fork on {}: this machine's head is that parent (it took neither \
                 body), and the re-root goes there\n",
                hex::encode(&fork.parent)
            ));
        } else {
            let mut heads = vec![format!(
                "{} (this machine's head)",
                entry_fp(p, &log.head())
            )];
            heads.extend(fork.branch_heads.iter().map(|(h, _)| entry_fp(p, h)));
            screen.push_str(&format!(
                "FROZEN at a fork on {}: a re-root goes on this machine's head, or on the head \
                 --on names: {}\n",
                hex::encode(&fork.parent),
                heads.join(", ")
            ));
        }
    }
    // Time: the plan's, or the highest est of this machine's and the hubs'.
    let (time, lower) = match plan.time {
        Some(t) => t,
        None => (ests.iter().map(|(_, e)| *e).max().unwrap_or(0), false),
    };
    screen.push_str(&format!(
        "time: {time}{} ({}; the est each reported: {})\n",
        if lower { " LOWER" } else { "" },
        if plan.time.is_some() {
            "the plan's"
        } else {
            "the highest est"
        },
        ests.iter()
            .map(|(w, e)| format!("{w} {e}"))
            .collect::<Vec<_>>()
            .join(", ")
    ));
    if lower {
        screen.push_str(
            "  lower: every machine's est is SET to this time, back too; one that applies the \
             re-root late is behind by its age, and its leases can run that much longer \
             (control §6.5)\n",
        );
    }
    if time > own_est.unwrap_or(0).saturating_add(604_800) && !o.has("force-time") {
        let _ = out.write_all(screen.as_bytes());
        return Err(Fail::no(format!(
            "time {time} is more than 604800 above this machine's est ({}): give --force-time \
             to build it anyway (control §6.5). Nothing was built",
            own_est.map_or("none".into(), |e| e.to_string())
        )));
    }
    let body =
        build_on(p, &machine, &plan.edits, time, lower, random, o.one("on")?).map_err(|why| {
            let _ = out.write_all(screen.as_bytes());
            Fail::no(format!("{why}. Nothing was built"))
        })?;
    let shown = review(p, &machine, &body.encode(), None).map_err(|r| {
        Fail::no(format!(
            "an approver would refuse it: {}. Nothing was built",
            super::approve::refused_text(&r)
        ))
    })?;
    same_difference(&plan.edits, &shown).map_err(Fail::no)?;
    let form = if plan.edits.iter().any(|e| matches!(e, Edit::SignerNew(_))) {
        super::retire::BRAND_NEW.to_uppercase()
    } else {
        "set by the approvers (two: applied at once; one, where the base allows it: held)".into()
    };
    let view = Screen::of(p, &machine, &body, &shown, &form);
    screen.push_str("the plan, as written:\n");
    for l in &plan.lines {
        screen.push_str(&format!("  {l}\n"));
    }
    screen.push_str("what the approvers will be shown:\n");
    screen.push_str(&view.text());
    let _ = out.write_all(screen.as_bytes());
    let entry_id = shown.entry_id;
    check_note(&cfg.state_dir, &body, &entry_id, o.has("again"))?;
    let id = hex::encode(&entry_id);
    let file = o.one("out")?.map_or_else(
        || {
            cfg.state_dir
                .join(format!("k5net-reroot-{}.unapproved", &id[..8]))
        },
        PathBuf::from,
    );
    super::inside_state_dir(&cfg.state_dir, &file).map_err(Fail::no)?;
    let entry = SignedEntry {
        body,
        approvals: Vec::new(),
        device_sig: None,
        cosign: None,
    };
    write_note(&cfg.state_dir, &entry.body, &entry_id)?;
    write_new(&file, &entry.encode(), 0o600)?;
    let _ = writeln!(
        out,
        "built, approved by nobody yet: written to {}\nnext: carry it to an approver Mac (into \
         its state directory) and `k5net approve {} --approver <name>`",
        file.display(),
        file.display()
    );
    Ok(())
}

// ---------------------------------------------------------------------------------------
// `k5net approve` for a re-root.

/// The form an approval makes, in words: said on the screen and in the prompt before
/// the touch.
fn form_text(carried: usize, held: Option<u32>) -> String {
    match (carried, held) {
        (1, _) => "TWO APPROVALS (this one and the one it carries): applied at once".into(),
        (_, Some(hold)) => format!(
            "ONE APPROVAL ALONE: HELD for {hold} s, shown as an alarm on every machine, and \
             void once this approval key is vetoed"
        ),
        _ => "the first of TWO approvals (a .partial for the second approver's Mac): applied \
              at once when both have approved"
            .into(),
    }
}

/// `k5net approve <file>` when the file is a re-root: this approver's key must be a token
/// of the BASE's admin list (control §4.3 step 2: this machine's last re-root's state, not
/// the state the re-root makes); an approval it carries is the other approver's, verified
/// over this body before anything is shown; `--held` asks for the one-approval form,
/// refused where the base's `hold_one` is 0.
#[allow(clippy::too_many_arguments)]
pub fn approve<P: Provider>(
    p: &P,
    o: &Opts,
    cfg: &Config,
    machine: &Machine,
    body: Body,
    carried: Vec<Approval>,
    name: &str,
    keys: &dyn KeySource,
    out: &mut dyn Write,
) -> Result<(), Fail> {
    let log = machine.log();
    let key = keys.open(&approver::dir_of(o)?, name)?;
    let record = key.record();
    let base = log
        .base_state(p)
        .map_err(|why| Fail::no(format!("this machine's base does not replay: {why:?}")))?;
    let (new_admin, brand_new) = match body.change(p) {
        Ok(Change::Reroot { state, .. }) => {
            let brand_new = !machine.signer_keys().contains(&state.signer);
            (state.admin, brand_new)
        }
        _ => (Vec::new(), false),
    };
    if !base.admin.contains(&record) || !matches!(record[0], 1 | 2) {
        return Err(Fail::no(if new_admin.contains(&record) {
            format!(
                "approver {name}: its key {} is one this re-root ADDS: a key a re-root adds \
                 cannot approve it. The approving keys are the base's (this machine's last \
                 re-root's state, control §4.3 step 2). Nothing was shown or signed",
                key_fp_under(p, &log.network_id(), &record)
            )
        } else {
            format!(
                "approver {name}: its key {} is not a token of this network's base (the state \
                 of its last re-root). Nothing was shown or signed",
                listed_key_fp(p, log, &record)
            )
        }));
    }
    let digest = body.approval_digest(p);
    let mut others = Vec::new();
    for a in &carried {
        let Approval::Keyed(r, sig) = a else {
            return Err(Fail::no(
                "an approval it carries is not a re-root's (98 bytes, its key record). Nothing \
                 was shown or signed",
            ));
        };
        if !base.admin.contains(r) || !matches!(r[0], 1 | 2) {
            return Err(Fail::no(format!(
                "an approval it carries is by {}, which is no token of this network's base. \
                 Nothing was shown or signed",
                listed_key_fp(p, log, r)
            )));
        }
        if r == &record {
            return Err(Fail::no(
                "it carries this approver's own approval already. Nothing was signed",
            ));
        }
        token_verify(r, &digest, sig).map_err(|_| {
            Fail::no(format!(
                "the approval it carries by {} does not verify over this re-root: forged, or \
                 made for another body. Nothing was shown or signed",
                listed_key_fp(p, log, r)
            ))
        })?;
        others.push(*r);
    }
    if others.len() > 1 {
        return Err(Fail::no(
            "it carries two approvals already: a re-root carries one or two, and nothing is \
             left to sign",
        ));
    }
    let held = if o.has("held") {
        if !others.is_empty() {
            return Err(Fail::usage(
                "--held is for one approval alone; this file carries another approver's",
            ));
        }
        if base.policy.hold_one == 0 {
            return Err(Fail::no(
                "this network's base allows no re-root approved by one approver alone (its \
                 hold_one is 0): a second approver's approval is needed. Nothing was shown or \
                 signed",
            ));
        }
        Some(base.policy.hold_one)
    } else {
        None
    };
    if brand_new && held.is_some() {
        return Err(Fail::no(format!(
            "this re-root names {}: one approval alone is never its form. Nothing was shown or \
             signed",
            super::retire::BRAND_NEW
        )));
    }
    let form = if brand_new {
        format!(
            "{}; {}",
            form_text(others.len(), held),
            super::retire::BRAND_NEW.to_uppercase()
        )
    } else {
        form_text(others.len(), held)
    };
    let refused = |r: Refused| {
        Fail::no(format!(
            "not offered for approval: {}. Nothing was signed",
            super::approve::refused_text(&r)
        ))
    };
    let (prepared, shown) =
        Prepared::reroot(p, machine, &body.encode(), &record, &form).map_err(refused)?;
    let view = Screen::of(p, machine, &body, &shown, &form);
    if !view.prompt_fits() {
        return Err(Fail::no(format!(
            "the Touch ID prompt cannot hold this re-root's warning block whole, even in short \
             ({} characters; at most {}): it is not offered for approval. Split the change \
             into two re-roots. Nothing was signed",
            view.prompt_head().chars().count(),
            approver::MAX_PROMPT
        )));
    }
    let tokens: Vec<&[u8; KEY_RECORD_LEN]> = base
        .admin
        .iter()
        .filter(|k| matches!(k[0], 1 | 2))
        .collect();
    let place = |r: &[u8; KEY_RECORD_LEN]| tokens.iter().position(|k| *k == r).map_or(0, |i| i + 1);
    let mut screen = view.text();
    for r in &others {
        screen.push_str(&format!(
            "  approved already by approval key {} of {} ({}), checked over this body\n",
            place(r),
            tokens.len(),
            listed_key_fp(p, log, r)
        ));
    }
    screen.push_str(&format!(
        "  this approver: {name} (approval key {} of {} of the base, fingerprint {})\n",
        place(&record),
        tokens.len(),
        listed_key_fp(p, log, &record)
    ));
    let _ = out.write_all(screen.as_bytes());
    let id = hex::encode(&shown.entry_id);
    let Some(confirm) = o.one("confirm")? else {
        let _ = writeln!(
            out,
            "nothing was signed. To approve exactly this re-root: the same command with \
             --confirm {id}"
        );
        return Ok(());
    };
    if !confirm.eq_ignore_ascii_case(&id) {
        return Err(Fail::no(format!(
            "--confirm {confirm} is not this re-root's entry id {id}: what is shown is not what \
             was confirmed. Nothing was signed"
        )));
    }
    check_note(&cfg.state_dir, &body, &shown.entry_id, o.has("again"))?;
    let sig = approve_with(&*key, &prepared)?;
    let mut approvals = carried;
    approvals.push(Approval::Keyed(record, sig));
    approvals.sort_by_key(|a| match a {
        Approval::Keyed(r, _) => *r,
        Approval::Indexed(..) => [0xff; KEY_RECORD_LEN],
    });
    let entry = SignedEntry {
        body,
        approvals,
        device_sig: None,
        cosign: None,
    };
    let short_id = &id[..8];
    if entry.approvals.len() == 1 && held.is_none() {
        let file = o.one("out")?.map_or_else(
            || PathBuf::from(format!("k5net-{short_id}.partial")),
            PathBuf::from,
        );
        write_note(&cfg.state_dir, &entry.body, &shown.entry_id)?;
        write_new(&file, &entry.encode(), 0o600)?;
        let _ = writeln!(
            out,
            "approved by 1 of 2: written to {}\nnext: carry it to the second approver's Mac: \
             `k5net approve {} --approver <name>`",
            file.display(),
            file.display()
        );
        return Ok(());
    }
    let hold = machine.judge_submitted_reroot(p, &entry).map_err(|why| {
        Fail::no(format!(
            "the approved re-root is refused by the roster's own rule: {}. Nothing was written",
            refusal_text(&why)
        ))
    })?;
    if hold != u64::from(held.unwrap_or(0)) {
        return Err(Fail::no(format!(
            "the roster would hold it for {hold} s, not as the form said: nothing was written"
        )));
    }
    let file = o.one("out")?.map_or_else(
        || PathBuf::from(format!("k5net-{short_id}.approved")),
        PathBuf::from,
    );
    let bytes = entry.encode();
    write_note(&cfg.state_dir, &entry.body, &shown.entry_id)?;
    if bytes.len() > k5control::file::MAX_ENTRY {
        write_new(&file, &bytes, 0o600)?;
        let _ = writeln!(
            out,
            "approved ({form}): written to {}. It is past the SUBMIT size limit ({} bytes): \
             submit it at the signer's console, `k5net submit {}` (control §5.1)",
            file.display(),
            k5control::file::MAX_ENTRY,
            file.display()
        );
        return Ok(());
    }
    let submit = PathBuf::from(format!("{}.submit", file.display()));
    if submit.exists() {
        return Err(Fail::no(format!(
            "{} exists: a tool never writes over a file",
            submit.display()
        )));
    }
    write_new(&file, &bytes, 0o600)?;
    write_new(&submit, &Frame::Submit(bytes).encode().1, 0o600)?;
    let _ = writeln!(
        out,
        "approved ({form}): written to {} and, as a SUBMIT, to {}\nnext: `k5net publish 23 {}` \
         sends it to the signer through the hubs (or, at the signer's console, `k5net submit \
         {}`); its result is in `k5net node-status`, `SUBMIT_RESULT code N` (0 co-signed; 1 not \
         on the signer's head; 2 a signature does not verify; 3 a bad change: a base_epoch, a \
         veto or a lift left out, or a signer key not its own; 4 a re-root on this head is \
         signed already; 8 the signer is catching up: publish it again in a few seconds; 9 a \
         re-root is on hold)",
        file.display(),
        submit.display(),
        submit.display(),
        file.display()
    );
    Ok(())
}

// ---------------------------------------------------------------------------------------
// `k5net veto`.

/// `ctype` of a veto (and an objection) in a frame and a file (control §8.1).
pub const VETO_CTYPE: u8 = 0x1A;

/// `k5net veto …`: approver keys from this Mac's Enclave.
pub fn veto_main(args: &[String], out: &mut dyn Write) -> Result<(), Fail> {
    let p = k5p_crypto::Selected::at_start_up().provider;
    veto(&p, args, out, &approver::Enclave)
}

/// `k5net veto <fingerprint> --approver <name> …` with approval keys from `keys`: a veto
/// of another key of this machine's base's admin list, by this approver's token (control
/// §4.3, "The veto"). Never offered for this device's own key. Built for this machine's
/// base, read back by the approver's review, shown, signed after Touch ID, verified, taken
/// by this machine's own roster rule, and written as a file (for `k5net import`) and as
/// the frame's body (for `k5net publish 26`).
pub fn veto<P: Provider>(
    p: &P,
    args: &[String],
    out: &mut dyn Write,
    keys: &dyn KeySource,
) -> Result<(), Fail> {
    let o = Opts::parse(
        args,
        &["approver", "approver-dir", "confirm", "out", "config"],
        &[],
    )?;
    if o.words.is_empty() {
        return Err(Fail::usage(USAGE));
    }
    let name = o.one("approver")?.ok_or_else(|| {
        Fail::usage(format!(
            "a veto is signed by an approver: --approver\n{USAGE}"
        ))
    })?;
    let cfg = load_config(&o.config()?)?;
    let machine = own_machine(p, &cfg)?;
    let log = machine.log();
    let base = log
        .base_state(p)
        .map_err(|why| Fail::no(format!("this machine's base does not replay: {why:?}")))?;
    let Some(fp) = super::read_enrol(&o.words.join(" ")) else {
        return Err(Fail::no(
            "what was typed is not an enrolment fingerprint (26 characters of base32): the \
             key to veto is named by the fingerprint this network's screens show for it",
        ));
    };
    let Some(vetoed) = base
        .admin
        .iter()
        .find(|k| listed_key_fp_bytes(p, log, k) == fp)
        .copied()
    else {
        return Err(Fail::no(
            "no key of this network's base has that fingerprint. Nothing was shown or signed",
        ));
    };
    let key = keys.open(&approver::dir_of(&o)?, name)?;
    let me = key.record();
    if vetoed == me {
        return Err(Fail::no(
            "that is this device's own key: a veto of one's own key is never offered (control \
             §1). Nothing was shown or signed",
        ));
    }
    if !base.admin.contains(&me) || !matches!(me[0], 1 | 2) {
        return Err(Fail::no(format!(
            "approver {name}: its key is no token of this network's base. Nothing was shown or \
             signed"
        )));
    }
    let mut v = Veto {
        network_id: log.network_id(),
        base: log.last_reroot(),
        vetoed,
        by: me,
        sig: [0; 64],
    };
    let refused = |r: Refused| {
        Fail::no(format!(
            "not offered: {}. Nothing was signed",
            super::approve::refused_text(&r)
        ))
    };
    let (prepared, shown) = Prepared::veto(p, &machine, &v.signed_part(), &me).map_err(refused)?;
    let Object::Veto { vetoed: who, .. } = &shown.what else {
        return Err(Fail::no("read back as another object. Nothing was signed"));
    };
    let digest = hex::encode(&shown.digest);
    let mut screen = format!(
        "VETO on network {}\n  of {}\n  by this device: {name}, fingerprint {}\n  on base {} \
         (this machine's last re-root): every held re-root that key approves, now and later, \
         is void on this base; its approvals of ordinary entries and two-approval re-roots \
         count as before (control §4.3)\n",
        hex::encode(&log.network_id()),
        key_shown_text(p, &machine, who),
        listed_key_fp(p, log, &me),
        hex::encode(&log.last_reroot())
    );
    for id in machine.held() {
        if let Some(bytes) = machine.held_bytes(&id)
            && let Ok(e) = SignedEntry::decode(&bytes)
            && e.approvals
                .iter()
                .any(|a| matches!(a, Approval::Keyed(r, _) if r == &vetoed))
        {
            screen.push_str(&format!(
                "  it voids the held re-root {} that this machine holds\n",
                hex::encode(&id)
            ));
        }
    }
    screen.push_str(&format!("  veto digest {digest}\n"));
    let _ = out.write_all(screen.as_bytes());
    let Some(confirm) = o.one("confirm")? else {
        let _ = writeln!(
            out,
            "nothing was signed. To sign exactly this veto: the same command with --confirm \
             {digest}"
        );
        return Ok(());
    };
    if !confirm.eq_ignore_ascii_case(&digest) {
        return Err(Fail::no(format!(
            "--confirm {confirm} is not this veto's digest {digest}: nothing was signed"
        )));
    }
    let file = o.one("out")?.map_or_else(
        || {
            cfg.state_dir
                .join(format!("k5net-veto-{}.veto", &digest[..8]))
        },
        PathBuf::from,
    );
    super::inside_state_dir(&cfg.state_dir, &file).map_err(Fail::no)?;
    let publish = PathBuf::from(format!("{}.publish", file.display()));
    if publish.exists() {
        return Err(Fail::no(format!(
            "{} exists: a tool never writes over a file",
            publish.display()
        )));
    }
    v.sig = approve_with(&*key, &prepared)?;
    v.verify(p)
        .map_err(|_| Fail::no("the veto's signature does not verify: it is not used"))?;
    let bytes = v.encode();
    // Taken by this machine's own rule before it is written.
    let mut check = own_machine(p, &cfg)?;
    let did = check.give_veto(p, &bytes);
    if !did.iter().any(|d| matches!(d, Did::VetoKept(_))) {
        return Err(Fail::no(format!(
            "this machine's roster does not take the veto ({did:?}): a veto of that key may be \
             in force already. Nothing was written"
        )));
    }
    let message = k5control::file::Message {
        ctype: VETO_CTYPE,
        body: bytes.clone(),
    };
    let container = k5control::file::write(&[message])
        .map_err(|m| Fail::no(format!("the veto does not fit a file ({m:?})")))?;
    write_new(&file, &container, 0o600)?;
    write_new(&publish, &bytes, 0o600)?;
    let _ = writeln!(
        out,
        "vetoed: written to {} (a file, for `k5net import` on any machine) and {}\nnext: `k5net \
         publish 26 {}` sends it to the hubs, which pass it to every other hub at once",
        file.display(),
        publish.display(),
        publish.display()
    );
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests;
