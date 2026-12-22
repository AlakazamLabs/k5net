//! `k5net approve`: an approval of an ordinary entry, or of entry 0, by an approver
//! Mac's Secure Enclave key (`--approver`, a real network's; control §1, §2.3),
//! or by token key files (`--token`, the test network only).
//!
//! ```text
//! k5net approve <file>                       an ordinary entry's body (the add entry
//!                                            `k5net invite decide … yes` wrote), or one
//!                                            another approver has approved already (a
//!                                            `.partial`), or entry 0 (`--approver` only),
//!                                            or a re-root (`--approver` only, `--held`
//!                                            for one approval alone: tools::reroot)
//! k5net approve remove <name | peer id>      a removal, built here
//! k5net approve leases <kind>=<seconds>…     a lease change, built here (kind admin,
//!                                            server, mini, laptop, signer or relayed)
//! k5net approve rekey <request-file>         a device-key replacement (change 0x04,
//!                                            two approvals), built here from the
//!                                            machine's `k5net rekey request`
//! k5net approve reinstate <machine>          lifts every suspension known against it
//!                                            (change 0x08, two approvals), built here;
//!                                            `k5net reinstate <machine>` is the same
//! k5net approve rules (add|remove) <rule>…   an access-rule change, built here: the
//!                                            rules block with that rule added or taken
//!                                            out (control §3.6 `SetRules`; the rule in
//!                                            network.conf's words, members by name)
//!     each with: --approver <name> [--approver-dir DIR]   or   --token <key-file>…
//!                [--confirm <entry id>] [--again] [--out FILE] [--config PATH]
//! ```
//!
//! **What it does, in order:**
//! 1. It reads this machine's own verified roster (the node's `state` file). With
//!    `--token` it refuses, before it shows anything, unless this machine's network is a
//!    test network ([`super::require_test_network`]). The head it builds on and checks
//!    against is that roster's head: the last entry this machine itself accepted.
//! 2. It builds the body on that head (a removal, a lease change), or takes the body from
//!    the file, and has k5-roster's approver review judge it (`approve::review`, control
//!    §1 steps 1 to 4): a body whose `prev` is not this machine's own head is refused;
//!    the change is applied to its own state and `state_hash` checked; every effect shown
//!    is built from its own state. A binding (its machine's own signature) is not
//!    approved here; a re-root takes its own path (`tools::reroot::approve`).
//! 3. **Approvals it carries** (a `.partial`, `--approver` only): each must be by a token
//!    of the admin list, no two by one key, and verify over THIS body's digest, or it is
//!    refused before anything is shown or asked.
//! 4. It shows the screen: the entry id, every effect, and how many token approvals the
//!    change needs at its parent (control §2.3: R, D or 2).
//! 5. Without `--confirm` it stops there: nothing is signed. With `--confirm <entry id>`
//!    it signs only if the body is still exactly that one. With `--approver` the Enclave
//!    asks for Touch ID with a prompt built from the same review ([`Prepared`]), and the
//!    signature is used only once it verifies under the approver's own record. With
//!    `--token`, exactly as many key files as the change needs, each a token of the admin
//!    list (control §1: more or fewer is rejected by every machine).
//! 6. **The note of control §5.1:** it keeps `(network_id, prev) → entry_id` for every
//!    body it has approved, in the state directory (`approvals`), and refuses a second
//!    body at the same position unless `--again` is given.
//! 7. With fewer approvals than the change needs it writes the entry as a `.partial`
//!    (mode 0600; default `./k5net-<entry>.partial`) for the next approver's Mac. With
//!    exactly as many it checks the signed entry by the roster's own rule for a
//!    submission (`Log::judge_submitted`: §2.4 but the co-signature) and writes, each new
//!    and mode 0600, the signed entry (`--out`, default `./k5net-<entry>.approved`) and
//!    the same as a `SUBMIT` message (`<out>.submit`) for `k5net publish 23`.
//!
//! **Entry 0** (`--approver` only): the body `k5net network create` wrote from a
//! configuration with `approver` lines, or one approved already by other approvers
//! (a `.partial`). This machine holds no roster yet:
//! entry 0 is judged by itself (control §2.4 E2), the screen and the prompt are the whole
//! network it makes, and each approval it carries verifies over its digest. Once every
//! approval key it lists has approved, it is written as `<out>` (default
//! `./k5net-<network>.entry0.approved`) for `k5net network cosign`.

use std::fs;
use std::io::Write;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

use k5control::apply::apply;
use k5control::entry::{Approval, Body, Change, SignedEntry};
use k5control::frames::Frame;
use k5control::sig::token_verify;
use k5control::state::{ApprovalPolicy, Header, Hub, KEY_RECORD_LEN, Member, Rule, State};
use k5p_crypto::Provider;
use k5roster::approve::{Line, Refused, Who, review};
use k5roster::reroot::Machine;

use super::approver::{self, ApprovalKey, KeySource, Prepared, approve_with, fingerprint};
use super::{
    BANNER, Fail, Opts, Token, hub_fp, load_config, member_fp, name_text, own_machine,
    require_test_network, role_name, role_of, short, tokens_needed, who_text, write_new,
};
use crate::hex;
use crate::node::disk::atomic_write;

/// The usage.
pub const USAGE: &str = "\
usage (an approver Mac: --approver <name>; the test network: --token <key-file>...):
  k5net approve <entry-file> (--approver <name> | --token <key-file>...) [--confirm <entry id>] [--again] [--out FILE] [--config PATH] [--approver-dir DIR]
  k5net approve <reroot-file> --approver <name> [--held] [--confirm <entry id>] ...   (a re-root: see `k5net reroot help`)
  k5net approve remove <name | peer id> (--approver <name> | --token <key-file>...) [--confirm <entry id>] ...
  k5net approve reinstate <name | peer id> (--approver <name> | --token <key-file>...) [--notice <id>]... [--confirm <entry id>] ...   (two approvals; the same as `k5net reinstate`)
  k5net approve leases <admin|server|mini|laptop|signer|relayed>=<seconds>... (--approver <name> | --token <key-file>...) [--confirm <entry id>] ...
  k5net approve rules (add|remove) <from> <to> <any|icmp|tcp|udp> [<ports>] (--approver <name> | --token <key-file>...) [--confirm <entry id>] ...
  k5net approve rekey <request-file> (--approver <name> | --token <key-file>...) [--confirm <entry id>] ...   (a device-key replacement: the machine's `k5net rekey request`)";

/// The entries this tool builds itself, by their first word; any other word is a file.
const BUILT_HERE: [&str; 5] = ["remove", "leases", "rules", "rekey", "reinstate"];

/// The note of approved positions in the state directory (control §5.1).
pub const NOTE_FILE: &str = "approvals";

/// `k5net approve …`: approver keys from this Mac's Enclave.
pub fn main(args: &[String], out: &mut dyn Write) -> Result<(), Fail> {
    let p = k5p_crypto::Selected::at_start_up().provider;
    run(&p, args, out, &approver::Enclave)
}

/// An ordinary body on `machine`'s head for `change`.
pub fn body_on_head<P: Provider>(p: &P, machine: &Machine, change: &Change) -> Result<Body, Fail> {
    let log = machine.log();
    let after = apply(p, log.state(), change).map_err(|r| {
        Fail::no(format!(
            "the change does not apply to this machine's roster: {r:?}"
        ))
    })?;
    let (change_type, bytes) = change.encode();
    Ok(Body {
        network_id: log.network_id(),
        epoch: log.head_epoch() + 1,
        prev: log.head(),
        change_type,
        change: bytes,
        state_hash: after.hash(p),
    })
}

fn removal(st: &State, target: &str) -> Result<Change, Fail> {
    super::suspend::machine_named(st, target).map(Change::Remove)
}

fn leases(st: &State, words: &[String]) -> Result<Change, Fail> {
    if words.is_empty() {
        return Err(Fail::usage(USAGE));
    }
    let mut new = st.leases;
    for w in words {
        let (kind, secs) = w
            .split_once('=')
            .ok_or_else(|| Fail::usage(format!("{w}: <kind>=<seconds>")))?;
        let i = match kind {
            "relayed" => 5,
            k => {
                usize::from(
                    role_of(k).ok_or_else(|| Fail::usage(format!("{k}: a role or relayed")))?,
                ) - 1
            }
        };
        new[i] = secs
            .parse()
            .map_err(|_| Fail::usage(format!("{w}: seconds")))?;
    }
    Ok(Change::SetLeases(new))
}

/// `rules add|remove <rule>`: this machine's rules block with the rule (network.conf's
/// words: `<from> <to> <proto> [<ports>]`, a party `any`, `role:<name>` or
/// `member:<name>`, the member named as the roster names it) added at the end, or taken
/// out. Refused: a rule the block holds already (add), one it does not hold (remove), or
/// one that does not read.
pub(crate) fn rules(st: &State, words: &[String]) -> Result<Change, Fail> {
    let (how, rest) = match words {
        [how, rest @ ..] if !rest.is_empty() => (how.as_str(), rest),
        _ => return Err(Fail::usage(USAGE)),
    };
    // One argument with the whole rule, or its words apart: the same.
    let words: Vec<&str> = rest.iter().flat_map(|w| w.split_whitespace()).collect();
    let members: Vec<(String, [u8; 16])> = st
        .members
        .iter()
        .map(|m| (name_text(&m.name), m.peer_id))
        .collect();
    let r = super::network::rule(&words, &members)
        .map_err(|e| Fail::no(format!("the rule `{}`: {e}", words.join(" "))))?;
    let mut new = st.rules.clone();
    match how {
        "add" => {
            if new.contains(&r) {
                return Err(Fail::no(format!(
                    "the rule `{}` is in the rules already: nothing to add",
                    words.join(" ")
                )));
            }
            new.push(r);
        }
        "remove" => {
            let before = new.len();
            new.retain(|x| x != &r);
            if new.len() == before {
                return Err(Fail::no(format!(
                    "the rule `{}` is not in the rules: nothing to remove",
                    words.join(" ")
                )));
            }
        }
        other => {
            return Err(Fail::usage(format!(
                "`rules {other}`: rules add or rules remove\n{USAGE}"
            )));
        }
    }
    Ok(Change::SetRules(new))
}

/// For a rules change, the line every screen and prompt of it carries after its effects:
/// the rules block as the entry leaves it, by its count and its 128-bit fingerprint
/// (control §3.6), so that what is shown is what is signed.
pub fn rules_after_line<P: Provider>(p: &P, change: &Change) -> Option<String> {
    match change {
        Change::SetRules(rules) => Some(format!(
            "RULES after this entry: {} rule{}, fingerprint {}",
            rules.len(),
            if rules.len() == 1 { "" } else { "s" },
            super::rules_fp(p, rules)
        )),
        _ => None,
    }
}

/// A file's body, and the approvals it carries: a body, or a signed entry with
/// approvals and nothing else (a `.partial`). Approvals are allowed only where `partial`.
fn body_from_file(path: &Path, partial: bool) -> Result<(Body, Vec<Approval>), Fail> {
    let bytes = fs::read(path).map_err(|e| Fail::no(format!("{}: {e}", path.display())))?;
    if let Ok(e) = SignedEntry::decode(&bytes) {
        if e.device_sig.is_some() || e.cosign.is_some() || (!partial && !e.approvals.is_empty()) {
            return Err(Fail::no(format!(
                "{}: an entry that carries signatures already; give the body as it was \
                 written for approval{}",
                path.display(),
                if partial {
                    ""
                } else {
                    " (approvals carried from another approver are taken with --approver)"
                }
            )));
        }
        return Ok((e.body, e.approvals));
    }
    let body = Body::decode(&bytes)
        .map_err(|m| Fail::no(format!("{}: not an entry's body ({m:?})", path.display())))?;
    Ok((body, Vec::new()))
}

/// The approvals a file carries, judged before anything is shown: each by a token
/// (`alg 1` or `2`) of `admin`, at its index, no key twice, fewer than `need`, none by
/// `mine`, and each verifying over `digest` (this body's). Their indexes.
pub fn judge_carried(
    carried: &[Approval],
    admin: &[[u8; KEY_RECORD_LEN]],
    digest: &[u8; 32],
    need: usize,
    mine: &[u8; KEY_RECORD_LEN],
) -> Result<Vec<usize>, Fail> {
    let mut seen = Vec::new();
    for a in carried {
        let Approval::Indexed(i, sig) = a else {
            return Err(Fail::no(
                "an approval it carries is not an ordinary entry's",
            ));
        };
        let i = usize::from(*i);
        let Some(record) = admin.get(i).filter(|r| matches!(r[0], 1 | 2)) else {
            return Err(Fail::no(format!(
                "an approval it carries names key {} of the list, which is no token's. \
                 Nothing was shown or signed",
                i + 1
            )));
        };
        if seen.contains(&i) {
            return Err(Fail::no("it carries two approvals by one key"));
        }
        if record == mine {
            return Err(Fail::no(
                "it carries this approver's own approval already. Nothing was signed",
            ));
        }
        token_verify(record, digest, sig).map_err(|_| {
            Fail::no(format!(
                "the approval it carries by key {} does not verify over this body: forged, \
                 or made for another body. Nothing was shown or signed",
                i + 1
            ))
        })?;
        seen.push(i);
    }
    if seen.len() >= need {
        return Err(Fail::no(format!(
            "it carries {} approvals already, and the change needs {need}: nothing is left to \
             sign",
            seen.len()
        )));
    }
    Ok(seen)
}

/// Why a body is not offered, in words: every refusal has its own (no fallback).
pub fn refused_text(r: &Refused) -> String {
    match r {
        Refused::Malformed(m) => {
            format!("the bytes are not a body, or its change is malformed ({m:?})")
        }
        Refused::Network => "it is for another network".into(),
        Refused::NotOnHead => "its `prev` is not this machine's own head: it was built on a \
                              roster this machine does not hold (or no longer holds). Build it \
                              again on the head"
            .into(),
        Refused::AsAMachine(why) => format!(
            "this machine would refuse it on its body alone (control §4.3): {}",
            super::reroot::refusal_text(why)
        ),
        Refused::Change => "its change does not apply to this machine's own roster".into(),
        Refused::StateHash => {
            "applying it to this machine's own roster does not give its state_hash".into()
        }
        Refused::MissingLift(id) => format!(
            "its state leaves out the lifted notice {}, which this machine's roster lists: a \
             lift is carried over by every re-root (control §3.6)",
            hex::encode(id)
        ),
        Refused::MissingVeto(key) => format!(
            "it leaves out the veto of the approval key whose record is {}, which is in force \
             here, and its state keeps both of that veto's keys: such a veto must be listed \
             (control §4.3)",
            hex::encode(key)
        ),
        Refused::Birth => "entry 0 is approved at `k5net network create`".into(),
        Refused::Kind => "the bytes begin as no object an approval key signs".into(),
        Refused::Notice(why) => {
            format!(
                "this machine would not act on that notice (control §7): {}",
                super::suspend::unsigned_text(why)
            )
        }
        Refused::VetoBase => {
            "the veto is for a base that is not this machine's last re-root".into()
        }
        Refused::VetoKeys => "the veto's two keys are not two different keys of the base's \
                              admin list, the vetoing one a token"
            .into(),
        Refused::OwnKey => "a veto of this device's own key is never offered (control §1)".into(),
        Refused::NotThisDevice => {
            "the veto is to be signed by a key that is not this device's".into()
        }
        Refused::PassEpoch => "the pass is stamped with another epoch than this machine's last \
                               re-root's"
            .into(),
        Refused::PassHolder => "the pass is for a machine that is no member here, or is removed \
                                or suspended"
            .into(),
        Refused::PassTarget(id) => format!(
            "the pass reaches peer {}, which this machine's roster does not list",
            hex::encode(id)
        ),
    }
}

fn who_line(w: &Who) -> String {
    match (w.name, w.role) {
        (Some(n), Some(r)) => format!(
            "{} ({}, peer {})",
            name_text(&n),
            role_name(r),
            short(&w.peer_id)
        ),
        _ if w.hub => format!("hub {}", short(&w.peer_id)),
        _ => format!("peer {}", short(&w.peer_id)),
    }
}

/// A member as a screen and a prompt show it: its name, role and addresses, its device
/// key (the `peer_id`, its hash), and the fingerprint of its whole record (control §3.3:
/// the static keys, the counter and the suites too, which no other word here shows).
fn member_line<P: Provider>(p: &P, m: &Member) -> String {
    format!(
        "{} ({}) at {} and {}, device key {}, record {}",
        name_text(&m.name),
        role_name(m.role),
        Ipv4Addr::from(m.v4),
        Ipv6Addr::from(m.v6),
        hex::encode(&m.peer_id),
        member_fp(p, m)
    )
}

/// A hub as a screen and a prompt show it: its `peer_id`, its addresses, its suites and
/// the fingerprint of its whole record (control §3.4).
fn hub_line<P: Provider>(p: &P, h: &Hub) -> String {
    let v6 = if h.port6 == 0 {
        String::new()
    } else {
        format!(" and [{}]:{}", Ipv6Addr::from(h.addr6), h.port6)
    };
    format!(
        "{} at {}:{}{v6}, suites {}, record {}",
        hex::encode(&h.peer_id),
        Ipv4Addr::from(h.addr4),
        h.port4,
        h.suites,
        hub_fp(p, h)
    )
}

/// Each field of a hub record that differs between `a` and `b`, before and after; a key
/// by its fingerprint.
fn hub_changes<P: Provider>(p: &P, a: &Hub, b: &Hub) -> Vec<String> {
    let mut c = Vec::new();
    if a.device != b.device {
        c.push(format!(
            "device key {} → {}",
            super::hybrid_fp(p, &a.device),
            super::hybrid_fp(p, &b.device)
        ));
    }
    if a.s != b.s {
        c.push(format!(
            "S {} → {}",
            super::fp128(p, b"k5net static key", &a.s),
            super::fp128(p, b"k5net static key", &b.s)
        ));
    }
    if a.ek_s != b.ek_s {
        c.push(format!(
            "ekS {} → {}",
            super::fp128(p, b"k5net kem key", &a.ek_s[..]),
            super::fp128(p, b"k5net kem key", &b.ek_s[..])
        ));
    }
    if a.counter != b.counter {
        c.push(format!("counter {} → {}", a.counter, b.counter));
    }
    if a.suites != b.suites {
        c.push(format!("suites {} → {}", a.suites, b.suites));
    }
    if (a.addr4, a.port4) != (b.addr4, b.port4) {
        c.push(format!(
            "IPv4 {}:{} → {}:{}",
            Ipv4Addr::from(a.addr4),
            a.port4,
            Ipv4Addr::from(b.addr4),
            b.port4
        ));
    }
    if (a.addr6, a.port6) != (b.addr6, b.port6) {
        c.push(format!(
            "IPv6 [{}]:{} → [{}]:{}",
            Ipv6Addr::from(a.addr6),
            a.port6,
            Ipv6Addr::from(b.addr6),
            b.port6
        ));
    }
    c
}

/// An access rule in words: its two sides (a member by its name, from `st`), its
/// protocol and its ports.
pub fn rule_line(st: &State, r: &Rule) -> String {
    let side = |kind: u8, id: &[u8; 16]| match kind {
        0 => "any".to_string(),
        1 => format!("role {}", role_name(id[0])),
        _ => who_text(st, id),
    };
    let proto = match r.proto {
        0 => "tcp+udp",
        1 => "icmp echo",
        6 => "tcp",
        _ => "udp",
    };
    format!(
        "{} → {} {proto} ports {}-{}",
        side(r.from_kind, &r.from),
        side(r.to_kind, &r.to),
        r.port_lo,
        r.port_hi
    )
}

const LEASE_KINDS: [&str; 6] = ["admin", "server", "mini", "laptop", "signer", "relayed"];

/// An approval key's kind, for a screen and a prompt.
fn key_kind(record: &[u8; KEY_RECORD_LEN]) -> &'static str {
    match record[0] {
        1 => "approval key (Ed25519)",
        2 => "approval key (P-256)",
        3 => "the RECOVERY key",
        _ => "a key of no known kind",
    }
}

/// The approval policy, every field (control §3.2), short enough for a prompt.
pub fn policy_text(a: &ApprovalPolicy) -> String {
    let hold = |s: u32| {
        if s == 0 {
            "none".to_string()
        } else {
            format!("{s} s")
        }
    };
    format!(
        "routine {}, removal {}, hold one {}, one+recovery {}, recovery alone {}",
        a.routine_need,
        a.remove_need,
        hold(a.hold_one),
        hold(a.hold_with_recovery),
        hold(a.hold_recovery_alone)
    )
}

fn header_text(h: &Header) -> String {
    let mut v6 = [0u8; 16];
    v6[..6].copy_from_slice(&h.v6_prefix);
    format!(
        "{}/{} and {}/48",
        Ipv4Addr::from(h.v4_net),
        h.v4_len,
        Ipv6Addr::from(v6)
    )
}

fn ids_text(ids: &[[u8; 16]]) -> String {
    if ids.is_empty() {
        "none".into()
    } else {
        ids.iter()
            .map(|i| hex::encode(i))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

/// One effect as the screen and the prompt say it, from this machine's own roster.
/// Every [`Line`] has its own words: a new one does not compile until it has them.
pub fn line_text<P: Provider>(p: &P, machine: &Machine, l: &Line) -> String {
    let st = machine.log().state();
    let listed = |k: &[u8; KEY_RECORD_LEN]| super::listed_key_fp(p, machine.log(), k);
    let mine = |yes: bool| if yes { " THIS DEVICE" } else { "" };
    match l {
        Line::KeyAdded { key, this_device } => format!(
            "ADDS {} {}{}",
            key_kind(key),
            super::key_fp_under(p, &machine.log().network_id(), key),
            mine(*this_device)
        ),
        Line::KeyDropped { key, this_device } => format!(
            "DROPS {} {}{}",
            key_kind(key),
            listed(key),
            mine(*this_device)
        ),
        Line::KeyCount { before, after } => {
            format!("approval keys: {before} before, {after} after")
        }
        Line::Policy { before, after } => format!(
            "CHANGES THE APPROVAL POLICY: before {}; after {}",
            policy_text(before),
            policy_text(after)
        ),
        Line::ActiveSigner {
            before,
            gen_before,
            after,
            gen_after,
        } => format!(
            "CHANGES THE ACTIVE SIGNER KEY: {} (generation {gen_before}) → {} (generation \
             {gen_after})",
            super::hybrid_fp(p, before),
            super::hybrid_fp(p, after)
        ),
        Line::StandbySigner { before, after } => format!(
            "CHANGES THE STANDBY SIGNER KEY: {} → {}",
            super::hybrid_fp(p, before),
            super::hybrid_fp(p, after)
        ),
        Line::Time { time, est, lower } => format!(
            "SETS TIME to {time} (this machine's est {}){}",
            est.map_or("none".into(), |e| e.to_string()),
            if *lower {
                ", LOWER: every est is set to it, back too"
            } else {
                ", not lower: a higher est stays"
            }
        ),
        Line::SuspensionEnds { notice_id, machine } => format!(
            "ENDS the suspension {} of {}",
            hex::encode(notice_id),
            who_line(machine)
        ),
        Line::VetoCarried(v) => format!(
            "CARRIES the veto of key {} by {}",
            listed(&v.vetoed),
            listed(&v.by)
        ),
        Line::VetoEnds { vetoed, by } => format!(
            "ENDS the veto of key {} by {} (a key is dropped)",
            listed(vetoed),
            listed(by)
        ),
        Line::MemberAdded(m) => format!("ADDS member {}", member_line(p, m)),
        Line::Removed(w) => format!("REMOVES {} for good", who_line(w)),
        Line::StaticKeys(w) => format!("NEW static keys for {}", who_line(w)),
        Line::MemberChanged(a, b) => {
            format!(
                "CHANGES member {} to {}",
                member_line(p, a),
                member_line(p, b)
            )
        }
        Line::HubAdded(h) => format!("ADDS hub {}", hub_line(p, h)),
        Line::HubChanged(a, b) => format!(
            "CHANGES hub {}: record {} → {}; {}",
            hex::encode(&a.peer_id),
            hub_fp(p, a),
            hub_fp(p, b),
            hub_changes(p, a, b).join("; ")
        ),
        Line::Leases(a, b) => {
            let changed: Vec<String> = LEASE_KINDS
                .iter()
                .enumerate()
                .filter(|(i, _)| a[*i] != b[*i])
                .map(|(i, k)| format!("{k} {} s → {} s", a[i], b[i]))
                .collect();
            format!("SETS leases: {}", changed.join(", "))
        }
        Line::RuleAdded(r) => format!("ADDS access rule {}", rule_line(st, r)),
        Line::RuleRemoved(r) => format!("REMOVES access rule {}", rule_line(st, r)),
        Line::Lifted { notice_id, machine } => format!(
            "LIFTS suspension {} of {}",
            hex::encode(notice_id),
            machine
                .as_ref()
                .map_or("an unknown notice".into(), who_line)
        ),
        Line::Header(a, b) => format!(
            "CHANGES the network's prefixes: {} → {}",
            header_text(a),
            header_text(b)
        ),
        Line::RemovedList { added, dropped } => format!(
            "the REMOVED list gains {} and loses {}",
            ids_text(added),
            ids_text(dropped)
        ),
        Line::LiftedAdded(ids) => format!(
            "the LIFTED list gains {}",
            ids.iter()
                .map(|i| hex::encode(i))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        Line::RulesOrder(a, b) => format!(
            "REORDERS the access rules: {} rules, fingerprint {} → {} rules, fingerprint {}",
            a.len(),
            super::rules_fp(p, a),
            b.len(),
            super::rules_fp(p, b)
        ),
    }
}

/// The note's lines: `network prev entry`, in hex.
fn read_note(dir: &Path) -> Vec<([u8; 32], [u8; 32], [u8; 32])> {
    fs::read_to_string(dir.join(NOTE_FILE))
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

/// The note: whether a different body at this position was approved here (control
/// §5.1); refused unless `again`.
fn check_note(dir: &Path, body: &Body, entry_id: &[u8; 32], again: bool) -> Result<(), Fail> {
    let note = read_note(dir);
    if let Some((_, _, other)) = note
        .iter()
        .find(|(n, prev, e)| n == &body.network_id && prev == &body.prev && e != entry_id)
        && !again
    {
        return Err(Fail::no(format!(
            "a different body at this position (on {}) was approved here already: entry {}. \
             Two bodies at one position fork the log if both are signed; give --again only if \
             the first was never sent. Nothing was signed",
            short(&body.prev),
            short(other)
        )));
    }
    Ok(())
}

/// Adds this approval to the note, once.
fn write_note(dir: &Path, body: &Body, entry_id: &[u8; 32]) -> Result<(), Fail> {
    let note = read_note(dir);
    if note
        .iter()
        .any(|(n, prev, e)| n == &body.network_id && prev == &body.prev && e == entry_id)
    {
        return Ok(());
    }
    let mut text = fs::read_to_string(dir.join(NOTE_FILE)).unwrap_or_default();
    text.push_str(&format!(
        "{} {} {}\n",
        hex::encode(&body.network_id),
        hex::encode(&body.prev),
        hex::encode(entry_id)
    ));
    atomic_write(dir, NOTE_FILE, text.as_bytes()).map_err(|e| {
        Fail::no(format!(
            "{}: {e}. Nothing was written",
            dir.join(NOTE_FILE).display()
        ))
    })
}

/// Whether a file holds entry 0 (a birth body, or one with approvals).
fn is_birth(path: &Path) -> bool {
    let Ok(bytes) = fs::read(path) else {
        return false;
    };
    let body = SignedEntry::decode(&bytes)
        .map(|e| e.body)
        .or_else(|_| Body::decode(&bytes));
    body.is_ok_and(|b| b.change_type == 0x00)
}

/// `k5net approve …` with approval keys from `keys` (the program: this Mac's Enclave).
pub fn run<P: Provider>(
    p: &P,
    args: &[String],
    out: &mut dyn Write,
    keys: &dyn KeySource,
) -> Result<(), Fail> {
    let o = Opts::parse(
        args,
        &[
            "token",
            "approver",
            "approver-dir",
            "confirm",
            "out",
            "config",
            "notice",
        ],
        &["again", "held"],
    )?;
    if o.words.is_empty() {
        return Err(Fail::usage(USAGE));
    }
    if !o.all("notice").is_empty() && o.words[0] != "reinstate" {
        return Err(Fail::usage(format!("--notice is for reinstate\n{USAGE}")));
    }
    let approver = o.one("approver")?;
    match (approver.is_some(), o.all("token").is_empty()) {
        (true, false) => {
            return Err(Fail::usage(format!(
                "--approver or --token, not both\n{USAGE}"
            )));
        }
        (false, true) => {
            return Err(Fail::usage(format!(
                "an approval key is needed: --approver <name> (an approver Mac) or --token \
                 <key-file> (the test network)\n{USAGE}"
            )));
        }
        _ => {}
    }
    let config = o.config()?;
    let cfg = load_config(&config)?;
    // The files the daemon reads after this tool (the entry, then `publish` its
    // `.submit`) are in its state directory, as is the add file it wrote.
    if !BUILT_HERE.contains(&o.words[0].as_str()) {
        super::inside_state_dir(&cfg.state_dir, Path::new(&o.words[0])).map_err(Fail::no)?;
    }
    if o.one("confirm")?.is_some() {
        let out = o
            .one("out")?
            .map_or_else(|| PathBuf::from("k5net-out.approved"), PathBuf::from);
        super::inside_state_dir(&cfg.state_dir, &out).map_err(Fail::no)?;
    }
    if let Some(name) = approver
        && o.words.len() == 1
        && is_birth(Path::new(&o.words[0]))
    {
        let key = keys.open(&approver::dir_of(&o)?, name)?;
        return birth(p, &o, Path::new(&o.words[0]), name, &*key, out);
    }
    let machine = own_machine(p, &cfg)?;
    if approver.is_none() {
        require_test_network(&cfg, &machine)?;
    }
    let log = machine.log();
    // Frozen at a fork: only a re-root ends it (control §4.2), so only a re-root is
    // approved here meanwhile.
    let frozen = |at: [u8; 32]| {
        Fail::no(format!(
            "this machine's roster is frozen at a fork (entry {}): only a re-root ends it, \
             and nothing else is approved here meanwhile",
            short(&at)
        ))
    };
    if let Some(at) = log.frozen()
        && BUILT_HERE.contains(&o.words[0].as_str())
    {
        return Err(frozen(at));
    }
    let st = log.state();
    let (body, carried) = match o.words[0].as_str() {
        "remove" => {
            let [_, target] = &o.words[..] else {
                return Err(Fail::usage(USAGE));
            };
            (
                body_on_head(p, &machine, &removal(st, target)?)?,
                Vec::new(),
            )
        }
        "leases" => (
            body_on_head(p, &machine, &leases(st, &o.words[1..])?)?,
            Vec::new(),
        ),
        "rules" => (
            body_on_head(p, &machine, &rules(st, &o.words[1..])?)?,
            Vec::new(),
        ),
        // A suspended machine let back in (control §2.3, change 0x08): every notice known
        // against it.
        "reinstate" => {
            let [_, target] = &o.words[..] else {
                return Err(Fail::usage(USAGE));
            };
            let change =
                super::suspend::reinstatement(&cfg, &machine, target, &o.all("notice"), out)?;
            (body_on_head(p, &machine, &change)?, Vec::new())
        }
        // A device-key replacement from the machine's request (control §3.4), judged
        // against this machine's own roster before anything is shown.
        "rekey" => {
            let [_, file] = &o.words[..] else {
                return Err(Fail::usage(USAGE));
            };
            let bytes = std::fs::read(file).map_err(|e| Fail::no(format!("{file}: {e}")))?;
            let change = super::rekey::read_request(p, st, &bytes)?;
            (body_on_head(p, &machine, &change)?, Vec::new())
        }
        file => {
            if o.words.len() != 1 {
                return Err(Fail::usage(USAGE));
            }
            body_from_file(Path::new(file), approver.is_some())?
        }
    };
    let change = body
        .change(p)
        .map_err(|m| Fail::no(format!("the change does not decode: {m:?}")))?;
    if let Some(at) = log.frozen()
        && !matches!(change, Change::Reroot { .. })
    {
        return Err(frozen(at));
    }
    if let Change::Reroot { .. } = change {
        // A re-root: approved on approver Macs only, by keys of the base (control §4.3).
        let Some(name) = approver else {
            return Err(Fail::no(
                "a re-root is approved on approver Macs (--approver <name>), not with token key \
                 files. Nothing was shown or signed",
            ));
        };
        return super::reroot::approve(p, &o, &cfg, &machine, body, carried, name, keys, out);
    }
    if o.has("held") {
        return Err(Fail::usage(
            "--held is for a re-root approved by one approver alone",
        ));
    }
    let Some(need) = tokens_needed(st, &change) else {
        return Err(Fail::no(match change {
            Change::Binding { .. } => {
                "a binding is approved by its machine's own device signature, not by tokens"
            }
            Change::Birth(_) => "entry 0 is approved by its approvers or at `k5net network create`",
            _ => "a re-root is approved through `k5net approve <file> --approver <name>`",
        }));
    };
    // An approver's key, and the approvals the file carries, judged before anything is
    // shown or asked.
    let key = match approver {
        Some(name) => Some(keys.open(&approver::dir_of(&o)?, name)?),
        None => None,
    };
    let index = match &key {
        Some(k) => {
            let record = k.record();
            let Some(i) = st.admin.iter().position(|r| r == &record) else {
                return Err(Fail::no(format!(
                    "approver {}: its key {} is not in this network's admin list",
                    approver.unwrap_or_default(),
                    fingerprint(p, &record)
                )));
            };
            judge_carried(&carried, &st.admin, &body.approval_digest(p), need, &record)?;
            Some(i)
        }
        None => None,
    };
    let refused = |r: Refused| {
        Fail::no(format!(
            "not offered for approval: {}. Nothing was signed",
            refused_text(&r)
        ))
    };
    let (shown, prepared) = match &key {
        Some(k) => {
            let (prepared, shown) =
                Prepared::entry(p, &machine, &body.encode(), &k.record()).map_err(refused)?;
            (shown, Some(prepared))
        }
        None => (
            review(p, &machine, &body.encode(), None).map_err(refused)?,
            None,
        ),
    };
    let id = hex::encode(&shown.entry_id);
    let mut screen = String::new();
    if key.is_none() {
        screen.push_str(&format!("{BANNER}\n\n"));
    }
    screen.push_str(&format!(
        "entry {id}\n  on this machine's head {} (epoch {}), network {}\n",
        short(&body.prev),
        log.head_epoch(),
        short(&body.network_id)
    ));
    for l in shown.warning.iter().chain(&shown.lines) {
        screen.push_str(&format!("  {}\n", line_text(p, &machine, l)));
    }
    if let Some(line) = rules_after_line(p, &change) {
        screen.push_str(&format!("  {line}\n"));
    }
    screen.push_str(&format!(
        "  needs {need} token approval{} (control §2.3, at this head: routine {}, removal {})\n",
        if need == 1 { "" } else { "s" },
        st.policy.routine_need,
        st.policy.remove_need
    ));
    if let (Some(k), Some(i)) = (&key, index) {
        screen.push_str(&format!(
            "  approved already by {} of them{}\n  this approver: {} (key {} of {}, \
             fingerprint {})\n",
            carried.len(),
            if carried.is_empty() {
                String::new()
            } else {
                let list: Vec<String> = carried
                    .iter()
                    .filter_map(|a| match a {
                        Approval::Indexed(j, _) => Some(format!("key {}", j + 1)),
                        Approval::Keyed(..) => None,
                    })
                    .collect();
                format!(" ({}, each checked over this body)", list.join(", "))
            },
            approver.unwrap_or_default(),
            i + 1,
            st.admin.len(),
            fingerprint(p, &k.record())
        ));
    }
    let _ = out.write_all(screen.as_bytes());
    let Some(confirm) = o.one("confirm")? else {
        let _ = writeln!(
            out,
            "nothing was signed. To approve exactly this entry: the same command with \
             --confirm {id}"
        );
        return Ok(());
    };
    if !confirm.eq_ignore_ascii_case(&id) {
        return Err(Fail::no(format!(
            "--confirm {confirm} is not this body's entry id {id}: what is shown is not what was \
             confirmed. Nothing was signed"
        )));
    }
    let approvals = match (&key, index, &prepared) {
        (Some(k), Some(i), Some(prepared)) => {
            check_note(&cfg.state_dir, &body, &shown.entry_id, o.has("again"))?;
            let sig = approve_with(&**k, prepared)?;
            let mut all = carried;
            all.push(Approval::Indexed(i as u8, sig));
            all.sort_by_key(|a| match a {
                Approval::Indexed(j, _) => *j,
                Approval::Keyed(..) => u8::MAX,
            });
            all
        }
        _ => token_approvals(
            p,
            st,
            &o,
            need,
            &shown.digest,
            &cfg.state_dir,
            &body,
            &shown.entry_id,
        )?,
    };
    let entry = SignedEntry {
        body,
        approvals,
        device_sig: None,
        cosign: None,
    };
    let short_id = &id[..8];
    if entry.approvals.len() < need {
        let file = o.one("out")?.map_or_else(
            || PathBuf::from(format!("k5net-{short_id}.partial")),
            PathBuf::from,
        );
        write_note(&cfg.state_dir, &entry.body, &shown.entry_id)?;
        write_new(&file, &entry.encode(), 0o600)?;
        let _ = writeln!(
            out,
            "approved by {} of the {need} it needs: written to {}\nnext: carry it to the next \
             approver's Mac: `k5net approve {} --approver <name>`",
            entry.approvals.len(),
            file.display(),
            file.display()
        );
        return Ok(());
    }
    log.judge_submitted(p, &entry).map_err(|why| {
        Fail::no(format!(
            "the signed entry is refused by the roster's own rule for a submission: {why:?}. \
             Nothing was written"
        ))
    })?;
    let file = o.one("out")?.map_or_else(
        || PathBuf::from(format!("k5net-{short_id}.approved")),
        PathBuf::from,
    );
    let submit = PathBuf::from(format!("{}.submit", file.display()));
    if submit.exists() {
        return Err(Fail::no(format!(
            "{} exists: a tool never writes over a file",
            submit.display()
        )));
    }
    write_note(&cfg.state_dir, &entry.body, &shown.entry_id)?;
    write_new(&file, &entry.encode(), 0o600)?;
    write_new(&submit, &Frame::Submit(entry.encode()).encode().1, 0o600)?;
    let _ = writeln!(
        out,
        "approved by {need} token{}: written to {} and, as a SUBMIT, to {}\nnext: `k5net \
         publish 23 {}` sends it to the signer through the hubs (or, at the signer's console, \
         `k5net submit {}`)",
        if need == 1 { "" } else { "s" },
        file.display(),
        submit.display(),
        submit.display(),
        file.display()
    );
    Ok(())
}

/// The test network's approvals: exactly `need` token key files, each a token of the
/// admin list, signing `digest` (after the note's check).
#[allow(clippy::too_many_arguments)]
fn token_approvals<P: Provider>(
    p: &P,
    st: &State,
    o: &Opts,
    need: usize,
    digest: &[u8; 32],
    dir: &Path,
    body: &Body,
    entry_id: &[u8; 32],
) -> Result<Vec<Approval>, Fail> {
    let tokens = o
        .all("token")
        .iter()
        .map(|f| Token::read(p, Path::new(f)))
        .collect::<Result<Vec<_>, _>>()?;
    let mut indexed = Vec::new();
    for t in &tokens {
        let Some(i) = st.admin.iter().position(|r| r == &t.record) else {
            return Err(Fail::no(format!(
                "{}: its token is not in this network's admin list",
                t.path.display()
            )));
        };
        if !matches!(t.record[0], 1 | 2) {
            return Err(Fail::no(
                "a recovery key approves a re-root only (control §1)",
            ));
        }
        if indexed.iter().any(|(j, _)| *j == i) {
            return Err(Fail::no(format!(
                "{}: that token is given twice",
                t.path.display()
            )));
        }
        indexed.push((i, t));
    }
    if indexed.len() != need {
        return Err(Fail::no(format!(
            "this change needs exactly {need} token approval{} at this head, and {} key \
             file{} {} given (control §1: more or fewer is rejected). Nothing was signed",
            if need == 1 { "" } else { "s" },
            indexed.len(),
            if indexed.len() == 1 { "" } else { "s" },
            if indexed.len() == 1 { "was" } else { "were" },
        )));
    }
    indexed.sort_by_key(|(i, _)| *i);
    check_note(dir, body, entry_id, o.has("again"))?;
    let mut approvals = Vec::new();
    for (i, t) in &indexed {
        approvals.push(Approval::Indexed(*i as u8, t.sign(digest)?));
    }
    Ok(approvals)
}

/// Entry 0 approved by one approver: judged by itself, shown whole, the approvals it
/// carries checked; then signed after Touch ID, and written as a `.partial` or, once
/// every approval key it lists has approved, as the approved entry 0.
fn birth<P: Provider>(
    p: &P,
    o: &Opts,
    path: &Path,
    name: &str,
    key: &dyn ApprovalKey,
    out: &mut dyn Write,
) -> Result<(), Fail> {
    let (body, carried) = body_from_file(path, true)?;
    let record = key.record();
    let (prepared, st) = Prepared::birth(p, &body.encode(), &record)
        .map_err(|why| Fail::no(format!("{}: {why}. Nothing was signed", path.display())))?;
    let i = st
        .admin
        .iter()
        .position(|r| r == &record)
        .expect("Prepared::birth checked it is listed");
    let need = st.admin.iter().filter(|r| matches!(r[0], 1 | 2)).count();
    judge_carried(&carried, &st.admin, prepared.digest(), need, &record)?;
    let network = body.entry_id(p);
    let id = hex::encode(&network);
    let _ = write!(
        out,
        "entry 0: the birth of a network (this machine has no roster yet: what is shown is \
         the entry's own state, judged by itself)\n{}  needs the approval of every one of its \
         {need} approval keys; approved already by {}\n  this approver: {name} (key {} of {}, \
         fingerprint {})\n",
        super::network::describe(p, "(new)", &network, &st, Some(&record)),
        carried.len(),
        i + 1,
        st.admin.len(),
        fingerprint(p, &record)
    );
    let Some(confirm) = o.one("confirm")? else {
        let _ = writeln!(
            out,
            "nothing was signed. To approve exactly this entry 0: the same command with \
             --confirm {id}"
        );
        return Ok(());
    };
    if !confirm.eq_ignore_ascii_case(&id) {
        return Err(Fail::no(format!(
            "--confirm {confirm} is not this entry 0's id {id}: what is shown is not what was \
             confirmed. Nothing was signed"
        )));
    }
    let sig = approve_with(key, &prepared)?;
    let mut approvals = carried;
    approvals.push(Approval::Indexed(i as u8, sig));
    approvals.sort_by_key(|a| match a {
        Approval::Indexed(j, _) => *j,
        Approval::Keyed(..) => u8::MAX,
    });
    let e = SignedEntry {
        body,
        approvals,
        device_sig: None,
        cosign: None,
    };
    let short_id = &id[..8];
    if e.approvals.len() < need {
        let file = o.one("out")?.map_or_else(
            || PathBuf::from(format!("k5net-{short_id}.entry0.partial")),
            PathBuf::from,
        );
        write_new(&file, &e.encode(), 0o600)?;
        let _ = writeln!(
            out,
            "entry 0 approved by {} of its {need} approval keys: written to {}\nnext: carry it \
             to the next approver's Mac: `k5net approve {} --approver <name>`",
            e.approvals.len(),
            file.display(),
            file.display()
        );
        return Ok(());
    }
    super::network::judge_birth(p, &e, false).map_err(|why| {
        Fail::no(format!(
            "entry 0 as approved here: {why}. Nothing was written"
        ))
    })?;
    let file = o.one("out")?.map_or_else(
        || PathBuf::from(format!("k5net-{short_id}.entry0.approved")),
        PathBuf::from,
    );
    write_new(&file, &e.encode(), 0o644)?;
    let _ = writeln!(
        out,
        "entry 0 approved by all {need} approval keys: written to {}\nnext: on the signer \
         host, `k5net network cosign {}`",
        file.display(),
        file.display()
    );
    Ok(())
}
