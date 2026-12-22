//! `k5net network …`: making a test network, from nothing to the start-up state of every
//! machine in its entry 0 (control §2.2, §3, §5).
//!
//! ```text
//! on every machine of entry 0:   k5net key [--signer]           its keys, made there
//!                                k5net network record <file>    its public record
//! on the admin's machine:        k5net network token <file>     a token key file (each)
//!                                k5net network standby <key> <public>
//!                                k5net network create <network.conf> --token <file>…
//!                                     → entry 0, approved by every listed token
//! on the signer host:            k5net network cosign <approved> [--out <entry0>]
//!                                     → co-signed with its signer key; the signer's
//!                                       start-up state written
//! on each hub and admin machine: k5net network start <entry0>
//!                                     → that machine's start-up state written
//! ```
//!
//! **What each role's start-up state is.** The node's files in the state directory, as
//! its daemon reads them at start (interface §6): `state` (the roster after entry 0),
//! `top` (0, set by no heartbeat) and `est` (0); on the signer host also `signer-time`
//! (0: signer time starts at 0 at the network's birth, control §5.2) and `signer-record`,
//! an empty record of its own. An empty record is a record: the signer starts as one that
//! has signed nothing, NOT as one that lost its record (control §5.1, which would raise
//! the alarm and hold back one-token removals and bindings for a day). Every machine also
//! gets the test-network mark ([`super::TEST_NETWORK_FILE`]). `state` is written last, so
//! a run that fails part way can be run again, and a machine that has a `state` is never
//! written over.
//!
//! **What `create` checks** before anything is signed: the configuration names every
//! token, hub and member exactly; each record's `peer_id` is its device key's; the state
//! is well formed by the roster's own rule (`State::well_formed`). It signs only with a
//! key file for EVERY token the state lists (entry 0 needs them all, control §2.2), and
//! checks each approval it made. `cosign` and `start` judge entry 0 by the roster's own
//! rules (`k5roster`'s `Machine::start`: every listed token's approval and the listed
//! signer's co-signature) before they write anything.
//!
//! The network configuration file (`network.conf`): one setting a line, `#` comments.
//! Record files are named relative to the configuration file's directory.
//!
//! | Setting | Value |
//! |---|---|
//! | `name` | the network's name, 1 to 32 of `a-z0-9-`: for files and screens only (entry 0 holds no name) |
//! | `test-network` | `yes`: a test network, whose approvals are token key files (`token` lines). Without it, a real network, whose approvers are Macs (`approver` lines) |
//! | `v4` | the tunnel's IPv4 network, `a.b.c.d/len` |
//! | `v6` | the tunnel's IPv6 /48, `x:y:z::/48` |
//! | `signer` | the signer host's record file (it holds the active signer key's public half) |
//! | `standby` | the standby signer key's public file (`k5net network standby`) |
//! | `token` | a test network's token: its key record, 68 hex digits (`k5net network token` prints it); 2 to 6 |
//! | `approver` | a real network's approver: its record file (`k5net approver enroll` writes it on the approver's Mac); 2 to 6 |
//! | `hub` | `<record file> <ipv4:port> [<[ipv6]:port>]`; 1 to 8 |
//! | `hub-address` | `<record file> <address> [<address>]`: that hub's tunnel addresses, its configuration's `address` lines (at most one IPv4 and one IPv6). One for every hub: a hub has no tunnel address in the roster (control §3.4), so this file is where they are named, and `k5net add --network` reads them to give no new member a hub's address |
//! | `member` | `<record file> <name> <role> <ipv4> <ipv6>`; role `admin`, `server`, `mini`, `laptop` or `signer` |
//! | `routine-need`, `remove-need` | 1 or 2 (control §3.2); defaults 2 and 1 |
//! | `hold-one`, `hold-with-recovery`, `hold-recovery-alone` | 0 or 86400 to 2592000 seconds; default 0. Fewer than three tokens need `hold-one` |
//! | `lease` | `<admin\|server\|mini\|laptop\|signer\|relayed> <seconds>` (60 to 604800); defaults 86400, and 900 for `laptop`, 604800 for `relayed` |
//! | `rule` | `<from> <to> <proto> [<ports>]`: from and to `any`, `role:<name>` or `member:<name>`; proto `any`, `icmp`, `tcp` or `udp`; ports `lo-hi` (default all; none for `icmp`) |
//! | `rules` | `<file>`: a file of `rule` lines beside this one (`#` comments), read as if they stood here (dist/v0.1/fleet-policy.conf, the fleet's starting policy). A word with `<` or `>` (a template's placeholder left in) is refused, with its file and line |

use std::fs;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};
use std::path::{Path, PathBuf};

use k5control::entry::{Approval, Body, Change, SignedEntry};
use k5control::sig::{HybridSecret, Rnd};
use k5control::state::{
    ApprovalPolicy, Header, Hub, HybridPublic, KEY_RECORD_LEN, MLDSA_PK_LEN, Member, Rule, State,
};
use k5node::files::{self, Top};
use k5p_crypto::{KEM_EK_LEN, Provider, Zeroizing};
use k5roster::reroot::Machine;

use super::{
    BANNER, Fail, Opts, Os, Token, hub_fp, hybrid_fp, key_fp, load_config, make_token, member_fp,
    name_text, role_name, role_of, rules_fp, short, state_name, write_new, write_test_network_mark,
};
use crate::config::{Config, Role};
use crate::hex;
use crate::node::disk::atomic_write;
use crate::node::run as node_run;
use crate::node::{FileId, KeyKind};

/// The usage.
pub const USAGE: &str = "\
usage (see `k5net network help`):
  k5net network record <out-file> [--config PATH]
  k5net network token <key-file>                                        (the test network)
  k5net network standby <key-file> <public-file>
  k5net network create <network.conf> [--out FILE]                      (approvers: entry 0 for them to approve)
  k5net network create <network.conf> --token <key-file>... [--out FILE] (the test network)
  k5net network cosign <approved-entry0> [--out FILE] [--config PATH]   (the signer host)
  k5net network start <entry0> [--config PATH]                          (hubs and members)";

/// The leases a network is born with (control §3.5): roles 1 to 5, then relayed paths.
pub const DEFAULT_LEASES: [u32; 6] = [86_400, 86_400, 86_400, 900, 86_400, 604_800];

/// `k5net network <what> …`.
pub fn main(args: &[String], out: &mut dyn Write) -> Result<(), Fail> {
    let p = k5p_crypto::Selected::at_start_up().provider;
    let Some(what) = args.first() else {
        return Err(Fail::usage(USAGE));
    };
    let rest = &args[1..];
    match what.as_str() {
        "record" => record(&p, rest, out),
        "token" => token(&p, rest, out),
        "standby" => standby(&p, rest, out),
        "create" => create(&p, rest, out),
        "cosign" => cosign(&p, rest, out),
        "start" => start(&p, rest, out),
        "help" | "--help" | "-h" => {
            let _ = writeln!(out, "{BANNER}\n\n{USAGE}");
            Ok(())
        }
        other => Err(Fail::usage(format!("unknown `network {other}`\n{USAGE}"))),
    }
}

fn say(out: &mut dyn Write, text: &str) {
    let _ = out.write_all(text.as_bytes());
}

// ---------------------------------------------------------------------------------------
// A machine's public record.

/// What a machine of entry 0 brings to it: its public keys, as `k5net network record`
/// wrote them on that machine. Nothing in it is secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// Its `peer_id` (K5P §2), the hash of its device key.
    pub peer_id: [u8; 16],
    /// Its device key.
    pub device: HybridPublic,
    /// Its static key `S`.
    pub s: [u8; 32],
    /// Its static KEM key `ekS`.
    pub ek: Box<[u8; KEM_EK_LEN]>,
    /// The signer key's public half, on the signer host.
    pub signer: Option<HybridPublic>,
    /// The K5P suites that machine lists (control §3.3): what it writes for itself
    /// ([`crate::node::suites_written`], 3 with hardware AES and 2 without), made on that
    /// machine, so a hub's `0x05` and a member's add carry its own.
    pub suites: u8,
}

pub(crate) fn hybrid(bytes: &[u8; 32 + MLDSA_PK_LEN]) -> HybridPublic {
    let mut mldsa = Box::new([0u8; MLDSA_PK_LEN]);
    mldsa.copy_from_slice(&bytes[32..]);
    HybridPublic {
        ed: bytes[..32].try_into().expect("32 bytes"),
        mldsa,
    }
}

fn hybrid_hex(k: &HybridPublic) -> String {
    let mut b = k.ed.to_vec();
    b.extend_from_slice(&k.mldsa[..]);
    hex::encode(&b)
}

/// What a record file without its `suites` line is told (one made before the suite
/// rule, K5P draft 88 and control draft 116).
pub const NO_SUITES_LINE: &str = "no `suites` line: this record was made by an older k5net. \
     Remake it on that machine with this version of k5net (`k5net network record`)";

impl Record {
    /// The file's text.
    pub fn write(&self) -> String {
        let mut t = format!(
            "k5net machine record\npeer_id {}\ndevice {}\ns {}\nek {}\nsuites {}\n",
            hex::encode(&self.peer_id),
            hybrid_hex(&self.device),
            hex::encode(&self.s),
            hex::encode(&self.ek[..]),
            self.suites,
        );
        if let Some(signer) = &self.signer {
            t.push_str(&format!("signer {}\n", hybrid_hex(signer)));
        }
        t
    }

    /// Reads a record file's text; its `peer_id` must be its device key's.
    pub fn parse<P: Provider>(p: &P, text: &str) -> Result<Record, String> {
        let mut lines = text.lines();
        if lines.next() != Some("k5net machine record") {
            return Err("not a machine record (`k5net network record` writes one)".into());
        }
        let (mut peer_id, mut device, mut s, mut ek, mut signer) = (None, None, None, None, None);
        let mut suites = None;
        for l in lines {
            let Some((k, v)) = l.split_once(' ') else {
                return Err(format!("a line that is no setting: {l:?}"));
            };
            let bad = || format!("`{k}`: not the hex it must be");
            match k {
                "peer_id" => peer_id = Some(hex::decode::<16>(v).ok_or_else(bad)?),
                "device" => device = Some(hybrid(&hex::decode::<1984>(v).ok_or_else(bad)?)),
                "s" => s = Some(hex::decode::<32>(v).ok_or_else(bad)?),
                "ek" => ek = Some(Box::new(hex::decode::<KEM_EK_LEN>(v).ok_or_else(bad)?)),
                "signer" => signer = Some(hybrid(&hex::decode::<1984>(v).ok_or_else(bad)?)),
                // Control §3.3: 1, 2 or 3 (a reader takes 1, which no machine writes).
                "suites" => {
                    suites = Some(
                        v.parse::<u8>()
                            .ok()
                            .filter(|b| (1..=3).contains(b))
                            .ok_or_else(|| format!("`suites {v}`: 1, 2 or 3"))?,
                    )
                }
                other => return Err(format!("unknown line `{other}`")),
            }
        }
        let (Some(peer_id), Some(device), Some(s), Some(ek)) = (peer_id, device, s, ek) else {
            return Err("peer_id, device, s and ek are each needed".into());
        };
        let Some(suites) = suites else {
            return Err(NO_SUITES_LINE.into());
        };
        if k5control::state::peer_id(p, &device) != peer_id {
            return Err("its peer_id is not its device key's".into());
        }
        Ok(Record {
            peer_id,
            device,
            s,
            ek,
            signer,
            suites,
        })
    }
}

/// This machine's record, from its own key files (made by `k5net key`; nothing is made
/// here).
pub fn own_record<P: Provider>(p: &P, cfg: &Config) -> Result<Record, Fail> {
    // A sealed signer key is opened from its credential (as root: `systemd-creds
    // decrypt`); one that won't open is a refusal, never a record without it.
    let sealed = if cfg.signer_key_sealed {
        let key = crate::sealed::signer_key(cfg).map_err(Fail::no)?;
        Some(crate::sealed::public_of(p, &key).map_err(Fail::no)?)
    } else {
        None
    };
    let keys = cfg.state_dir.join("keys");
    let made_by_key = |e: std::io::Error| {
        Fail::no(format!(
            "{}: {e}. `k5net key --config <this machine's configuration>` makes this \
             machine's keys (with --signer on the signer host)",
            keys.display()
        ))
    };
    let device = node_run::signing_public(p, &keys, KeyKind::Device).map_err(made_by_key)?;
    let peer_id = node_run::device_peer_id(p, &keys).map_err(made_by_key)?;
    let file = crate::keyfile::path(&cfg.state_dir);
    let key = crate::keyfile::load(&file).map_err(|e| {
        Fail::no(format!(
            "{}: {e}. `k5net key` makes this machine's key file",
            file.display()
        ))
    })?;
    if key.peer_id != peer_id {
        return Err(Fail::no(format!(
            "{}: its peer_id {} is not this machine's device key's {}",
            file.display(),
            short(&key.peer_id),
            short(&peer_id)
        )));
    }
    let signer = if let Some(public) = sealed {
        Some(hybrid(
            public[..]
                .try_into()
                .map_err(|_| Fail::no("a signer key's public half"))?,
        ))
    } else if keys.join(node_run::key_name(KeyKind::Signer)).exists() {
        let public = node_run::signing_public(p, &keys, KeyKind::Signer).map_err(made_by_key)?;
        Some(hybrid(
            public[..]
                .try_into()
                .map_err(|_| Fail::no("a signer key's public half"))?,
        ))
    } else {
        None
    };
    Ok(Record {
        peer_id,
        device: hybrid(
            device[..]
                .try_into()
                .map_err(|_| Fail::no("a device key's public half"))?,
        ),
        s: key.static_public(p),
        ek: Box::new(key.kem(p).ek),
        signer,
        suites: crate::node::suites_written(),
    })
}

fn record<P: Provider>(p: &P, args: &[String], out: &mut dyn Write) -> Result<(), Fail> {
    let o = Opts::parse(args, &["config"], &[])?;
    let [file] = &o.words[..] else {
        return Err(Fail::usage(format!(
            "`network record` takes one out-file\n{USAGE}"
        )));
    };
    let cfg = load_config(&o.config()?)?;
    let r = own_record(p, &cfg)?;
    write_new(Path::new(file), r.write().as_bytes(), 0o644)?;
    say(
        out,
        &format!(
            "this machine's record (public keys only) written to {file}: peer {}{}\n\
             carry it to the machine that runs `k5net network create`\n",
            hex::encode(&r.peer_id),
            if r.signer.is_some() {
                ", with the signer key's public half"
            } else {
                ""
            }
        ),
    );
    Ok(())
}

fn token<P: Provider>(p: &P, args: &[String], out: &mut dyn Write) -> Result<(), Fail> {
    let o = Opts::parse(args, &[], &[])?;
    let [file] = &o.words[..] else {
        return Err(Fail::usage(format!(
            "`network token` takes one key-file\n{USAGE}"
        )));
    };
    let record = make_token(p, Path::new(file))?;
    say(
        out,
        &format!(
            "{BANNER}\n\na test-network token key file written to {file} (mode 0600; keep it \
             on the admin's machine)\ntoken {}\n(put that line in the network configuration)\n",
            hex::encode(&record)
        ),
    );
    Ok(())
}

fn standby<P: Provider>(p: &P, args: &[String], out: &mut dyn Write) -> Result<(), Fail> {
    let o = Opts::parse(args, &[], &[])?;
    let [key_file, public_file] = &o.words[..] else {
        return Err(Fail::usage(format!(
            "`network standby` takes a key-file and a public-file\n{USAGE}"
        )));
    };
    let mut b = Zeroizing::new([0u8; node_run::KEY_FILE_LEN]);
    b[0] = node_run::KEY_FILE_VERSION;
    crate::random::os_random(&mut b[1..]).map_err(|e| Fail::no(format!("the generator: {e}")))?;
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&b[1..]);
    let secret = HybridSecret::from_seed(p, &seed).map_err(|_| Fail::no("the seed made no key"))?;
    let public = format!("standby {}\n", hybrid_hex(secret.public()));
    drop(secret);
    if Path::new(public_file).exists() {
        return Err(Fail::no(format!(
            "{public_file} exists: a tool never writes over a file; name another or move it"
        )));
    }
    write_new(Path::new(key_file), &b[..], 0o600)?;
    if let Err(f) = write_new(Path::new(public_file), public.as_bytes(), 0o644) {
        let _ = fs::remove_file(key_file);
        return Err(f);
    }
    say(
        out,
        &format!(
            "the standby signer key written to {key_file} (mode 0600, the form of a signer key \
             file: keep it apart from the signer host, control §5.3) and its public half to \
             {public_file}\n"
        ),
    );
    Ok(())
}

// ---------------------------------------------------------------------------------------
// The network configuration and entry 0.

/// What `network.conf` makes: the network's name, entry 0's state, and the tokens it
/// lists.
pub struct Plan {
    /// The network's name (not in the entry).
    pub name: String,
    /// The state of entry 0.
    pub state: State,
    /// Each hub's tunnel addresses (`hub-address`), by its `peer_id`: in no roster.
    pub hub_addresses: Vec<HubAddresses>,
    /// A test network (`test-network yes`: token key files); otherwise a real network,
    /// whose approval keys are its approvers' (`approver` lines).
    pub test_network: bool,
}

impl Plan {
    /// Every tunnel address the network's configuration names: each hub's and each
    /// member's of entry 0 (the signer host's among them). What `k5net add` never gives.
    pub fn named_addresses(&self) -> Vec<IpAddr> {
        let mut all: Vec<IpAddr> = self
            .hub_addresses
            .iter()
            .flat_map(|(_, a)| a.iter().copied())
            .collect();
        for m in &self.state.members {
            all.push(IpAddr::V4(Ipv4Addr::from(m.v4)));
            all.push(IpAddr::V6(Ipv6Addr::from(m.v6)));
        }
        all
    }
}

fn read_record<P: Provider>(p: &P, base: &Path, file: &str) -> Result<Record, String> {
    let path = base.join(file);
    let text = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    Record::parse(p, &text).map_err(|e| format!("{}: {e}", path.display()))
}

fn party(text: &str, members: &[(String, [u8; 16])]) -> Result<(u8, [u8; 16]), String> {
    let mut id = [0u8; 16];
    if text == "any" {
        return Ok((0, id));
    }
    if let Some(r) = text.strip_prefix("role:") {
        let role = role_of(r).filter(|r| *r <= 4).ok_or_else(|| {
            format!("`{text}`: a rule names roles admin, server, mini or laptop (never signer)")
        })?;
        id[0] = role;
        return Ok((1, id));
    }
    if let Some(n) = text.strip_prefix("member:") {
        let (_, peer) = members
            .iter()
            .find(|(name, _)| name == n)
            .ok_or_else(|| format!("`{text}`: no member of that name"))?;
        return Ok((2, *peer));
    }
    Err(format!("`{text}`: any, role:<name> or member:<name>"))
}

/// The `rule` lines of a rules file (a network configuration's `rules <file>`), each with
/// where it is (`<file> line <n>`) and its words after `rule`. Blank lines and `#`
/// comments are skipped; any other line is refused, with its number.
pub fn rule_file_lines(name: &str, text: &str) -> Result<Vec<(String, String)>, Fail> {
    let mut out = Vec::new();
    for (n, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let words: Vec<&str> = line.split_whitespace().collect();
        if words[0] != "rule" {
            return Err(Fail::no(format!(
                "{name} line {}: a rules file holds `rule` lines only, not `{}`",
                n + 1,
                words[0]
            )));
        }
        out.push((format!("{name} line {}", n + 1), words[1..].join(" ")));
    }
    Ok(out)
}

/// The rules of a rules file's text, read as a network configuration reads them: each
/// line's member names among `members`. The first line that does not read is refused,
/// with where it is.
pub fn rules_of_file(
    name: &str,
    text: &str,
    members: &[(String, [u8; 16])],
) -> Result<Vec<Rule>, Fail> {
    rule_file_lines(name, text)?
        .into_iter()
        .map(|(at, words)| {
            let w: Vec<&str> = words.split_whitespace().collect();
            rule(&w, members).map_err(|e| Fail::no(format!("{at}: {e}")))
        })
        .collect()
}

pub(crate) fn rule(words: &[&str], members: &[(String, [u8; 16])]) -> Result<Rule, String> {
    // A template's placeholder (dist/v0.1/fleet-policy.conf's service rows, `<PORT>`),
    // uncommented before it was filled in: refused by name, never read as a value.
    if let Some(p) = words.iter().find(|w| w.contains('<') || w.contains('>')) {
        return Err(format!(
            "`{p}` is a placeholder: put the service's own port (or lo-hi) in its place \
             before the line is uncommented"
        ));
    }
    let (from, to, proto, ports) = match words {
        [f, t, pr] => (f, t, pr, None),
        [f, t, pr, po] => (f, t, pr, Some(*po)),
        _ => return Err("`rule <from> <to> <proto> [<ports>]`".into()),
    };
    let (from_kind, from) = party(from, members)?;
    let (to_kind, to) = party(to, members)?;
    let proto = match *proto {
        "any" => 0,
        "icmp" => 1,
        "tcp" => 6,
        "udp" => 17,
        other => return Err(format!("`{other}`: any, icmp, tcp or udp")),
    };
    let (port_lo, port_hi) = match (proto, ports) {
        (1, None) => (0, 0),
        (1, Some(_)) => return Err("an icmp rule takes no ports".into()),
        (_, None) => (0, u16::MAX),
        (_, Some(r)) => {
            let (lo, hi) = r.split_once('-').unwrap_or((r, r));
            let n = |s: &str| s.parse::<u16>().map_err(|_| format!("`{r}`: ports lo-hi"));
            (n(lo)?, n(hi)?)
        }
    };
    Ok(Rule {
        from_kind,
        from,
        to_kind,
        to,
        proto,
        port_lo,
        port_hi,
    })
}

/// Reads a network configuration and builds entry 0's state from it and the record
/// files it names. Every error names its line.
pub fn plan<P: Provider>(p: &P, path: &Path) -> Result<Plan, Fail> {
    let text =
        fs::read_to_string(path).map_err(|e| Fail::no(format!("{}: {e}", path.display())))?;
    let base = path.parent().map(Path::to_path_buf).unwrap_or_default();
    let mut name = None;
    let mut test_network = false;
    let mut v4: Option<([u8; 4], u8)> = None;
    let mut v6: Option<[u8; 6]> = None;
    let mut signer = None;
    let mut standby = None;
    let mut admin: Vec<[u8; KEY_RECORD_LEN]> = Vec::new();
    let (mut token_lines, mut approver_lines) = (0usize, 0usize);
    let mut hubs = Vec::new();
    let mut hub_lines: Vec<(usize, [u8; 16], Vec<IpAddr>)> = Vec::new();
    let mut members = Vec::new();
    let mut rule_lines = Vec::new();
    let mut policy = ApprovalPolicy {
        routine_need: 2,
        remove_need: 1,
        hold_one: 0,
        hold_with_recovery: 0,
        hold_recovery_alone: 0,
    };
    let mut leases = DEFAULT_LEASES;
    for (n, raw) in text.lines().enumerate() {
        let at = |e: String| Fail::no(format!("{} line {}: {e}", path.display(), n + 1));
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let words: Vec<&str> = line.split_whitespace().collect();
        let one = || -> Result<&str, Fail> {
            match &words[1..] {
                [v] => Ok(*v),
                _ => Err(at(format!("`{}` takes one value", words[0]))),
            }
        };
        let number = |v: &str| v.parse::<u32>().map_err(|_| at(format!("`{v}`: a number")));
        match words[0] {
            "name" => {
                let v = one()?;
                state_name(v).ok_or_else(|| at("a name is 1 to 32 of a-z, 0-9 and -".into()))?;
                name = Some(v.to_string());
            }
            "test-network" => {
                if one()? != "yes" {
                    return Err(at("`test-network yes` or nothing".into()));
                }
                test_network = true;
            }
            "v4" => {
                let (a, l) = one()?
                    .split_once('/')
                    .ok_or_else(|| at("`a.b.c.d/len`".into()))?;
                let a: Ipv4Addr = a
                    .parse()
                    .map_err(|_| at(format!("`{a}`: an IPv4 address")))?;
                let l: u8 = l
                    .parse()
                    .map_err(|_| at(format!("`{l}`: a prefix length")))?;
                v4 = Some((a.octets(), l));
            }
            "v6" => {
                let (a, l) = one()?
                    .split_once('/')
                    .ok_or_else(|| at("`x:y:z::/48`".into()))?;
                let a: Ipv6Addr = a
                    .parse()
                    .map_err(|_| at(format!("`{a}`: an IPv6 address")))?;
                if l != "48" || a.octets()[6..] != [0; 10] {
                    return Err(at(
                        "the IPv6 prefix is a /48 with no bit set below it".into()
                    ));
                }
                v6 = Some(a.octets()[..6].try_into().expect("6 bytes"));
            }
            "signer" => {
                let r = read_record(p, &base, one()?).map_err(at)?;
                signer = Some(r.signer.ok_or_else(|| {
                    at(
                        "that record holds no signer key: write it on the signer host after \
                        `k5net key --signer`"
                            .into(),
                    )
                })?);
            }
            "standby" => {
                let file = base.join(one()?);
                let t = fs::read_to_string(&file)
                    .map_err(|e| at(format!("{}: {e}", file.display())))?;
                let h = t
                    .trim_end()
                    .strip_prefix("standby ")
                    .and_then(hex::decode::<1984>)
                    .ok_or_else(|| at(format!("{}: not a standby public file", file.display())))?;
                standby = Some(hybrid(&h));
            }
            "token" => {
                let r = hex::decode::<KEY_RECORD_LEN>(one()?)
                    .ok_or_else(|| at("a token's key record is 68 hex digits".into()))?;
                if admin.contains(&r) {
                    return Err(at("that token is listed already".into()));
                }
                admin.push(r);
                token_lines += 1;
            }
            "approver" => {
                let [file, typed @ ..] = &words[1..] else {
                    return Err(at(
                        "`approver <record file> <its enrolment fingerprint>`".into()
                    ));
                };
                let file = base.join(file);
                let typed = if typed.is_empty() {
                    ask_fingerprint(&file).map_err(at)?
                } else {
                    typed.join(" ")
                };
                let r = enrolled(p, &[0; 32], &file, &typed).map_err(at)?;
                if admin.contains(&r) {
                    return Err(at("that approver is listed already".into()));
                }
                admin.push(r);
                approver_lines += 1;
            }
            "hub" => {
                let (file, a4, a6) = match &words[1..] {
                    [f, a] => (f, a, None),
                    [f, a, b] => (f, a, Some(b)),
                    _ => return Err(at("`hub <record> <ipv4:port> [<[ipv6]:port>]`".into())),
                };
                let r = read_record(p, &base, file).map_err(at)?;
                let a4: SocketAddrV4 = a4.parse().map_err(|_| at(format!("`{a4}`: ipv4:port")))?;
                let (addr6, port6) = match a6 {
                    Some(a) => {
                        let a: SocketAddrV6 =
                            a.parse().map_err(|_| at(format!("`{a}`: [ipv6]:port")))?;
                        (a.ip().octets(), a.port())
                    }
                    None => ([0; 16], 0),
                };
                hubs.push(Hub {
                    peer_id: r.peer_id,
                    device: r.device,
                    s: r.s,
                    ek_s: r.ek,
                    counter: 0,
                    suites: r.suites,
                    addr4: a4.ip().octets(),
                    port4: a4.port(),
                    addr6,
                    port6,
                });
            }
            "hub-address" => {
                let (file, addrs) = match &words[1..] {
                    [f, rest @ ..] if (1..=2).contains(&rest.len()) => (f, rest),
                    _ => return Err(at("`hub-address <record> <address> [<address>]`".into())),
                };
                let r = read_record(p, &base, file).map_err(at)?;
                let mut list = Vec::new();
                for a in addrs {
                    let a: IpAddr = a
                        .parse()
                        .map_err(|_| at(format!("`{a}`: an IPv4 or IPv6 address")))?;
                    if list.iter().any(|b: &IpAddr| b.is_ipv4() == a.is_ipv4()) {
                        return Err(at("at most one IPv4 and one IPv6 address".into()));
                    }
                    list.push(a);
                }
                if hub_lines.iter().any(|(_, id, _)| id == &r.peer_id) {
                    return Err(at("that hub's addresses are named already".into()));
                }
                hub_lines.push((n + 1, r.peer_id, list));
            }
            "member" => {
                let [file, name, role, v4, v6] = &words[1..] else {
                    return Err(at("`member <record> <name> <role> <ipv4> <ipv6>`".into()));
                };
                let r = read_record(p, &base, file).map_err(at)?;
                let n = state_name(name)
                    .ok_or_else(|| at("a name is 1 to 32 of a-z, 0-9 and -".into()))?;
                let role = role_of(role).ok_or_else(|| {
                    at(format!("`{role}`: admin, server, mini, laptop or signer"))
                })?;
                let v4: Ipv4Addr = v4
                    .parse()
                    .map_err(|_| at(format!("`{v4}`: an IPv4 address")))?;
                let v6: Ipv6Addr = v6
                    .parse()
                    .map_err(|_| at(format!("`{v6}`: an IPv6 address")))?;
                members.push(Member {
                    peer_id: r.peer_id,
                    name: n,
                    role,
                    v4: v4.octets(),
                    v6: v6.octets(),
                    device: r.device,
                    s: r.s,
                    ek_s: r.ek,
                    counter: 0,
                    suites: r.suites,
                });
            }
            "routine-need" | "remove-need" => {
                let v = match one()? {
                    "1" => 1,
                    "2" => 2,
                    _ => return Err(at("1 or 2".into())),
                };
                if words[0] == "routine-need" {
                    policy.routine_need = v;
                } else {
                    policy.remove_need = v;
                }
            }
            "hold-one" => policy.hold_one = number(one()?)?,
            "hold-with-recovery" => policy.hold_with_recovery = number(one()?)?,
            "hold-recovery-alone" => policy.hold_recovery_alone = number(one()?)?,
            "lease" => {
                let [kind, secs] = &words[1..] else {
                    return Err(at("`lease <role|relayed> <seconds>`".into()));
                };
                let i = match *kind {
                    "relayed" => 5,
                    k => {
                        usize::from(
                            role_of(k).ok_or_else(|| at(format!("`{k}`: a role or relayed")))?,
                        ) - 1
                    }
                };
                leases[i] = number(secs)?;
            }
            "rule" => rule_lines.push((
                format!("{} line {}", path.display(), n + 1),
                words[1..].join(" "),
            )),
            // A file of `rule` lines (dist/v0.1/fleet-policy.conf), beside this one.
            "rules" => {
                let file = base.join(one()?);
                let text = fs::read_to_string(&file)
                    .map_err(|e| at(format!("{}: {e}", file.display())))?;
                rule_lines.extend(rule_file_lines(&file.display().to_string(), &text)?);
            }
            other => return Err(at(format!("unknown setting `{other}`"))),
        }
    }
    let missing = |what: &str| Fail::no(format!("{}: no `{what}` line", path.display()));
    if test_network && approver_lines > 0 {
        return Err(Fail::no(format!(
            "{}: a test network's approvals are token key files (`token` lines); an \
             `approver` line is for a real network (no `test-network yes`)",
            path.display()
        )));
    }
    if !test_network && (token_lines > 0 || approver_lines == 0) {
        return Err(Fail::no(format!(
            "{}: a real network's approvers are Macs: list each by its record \
             (`approver <file>`, which `k5net approver enroll` writes), and no `token` line. \
             Token key files are for a test network only (`test-network yes`)",
            path.display()
        )));
    }
    let name = name.ok_or_else(|| missing("name"))?;
    let (v4_net, v4_len) = v4.ok_or_else(|| missing("v4"))?;
    let v6_prefix = v6.ok_or_else(|| missing("v6"))?;
    let signer = signer.ok_or_else(|| missing("signer"))?;
    let standby = standby.ok_or_else(|| missing("standby"))?;
    let named: Vec<(String, [u8; 16])> = members
        .iter()
        .map(|m| (name_text(&m.name), m.peer_id))
        .collect();
    let mut rules = Vec::new();
    for (at, words) in rule_lines {
        let w: Vec<&str> = words.split_whitespace().collect();
        rules.push(rule(&w, &named).map_err(|e| Fail::no(format!("{at}: {e}")))?);
    }
    admin.sort();
    members.sort_by_key(|m| m.peer_id);
    hubs.sort_by_key(|h| h.peer_id);
    let state = State {
        header: Header {
            v4_net,
            v4_len,
            v6_prefix,
        },
        admin,
        policy,
        signer_gen: 1,
        signer,
        standby,
        members,
        hubs,
        leases,
        removed: Vec::new(),
        lifted: Vec::new(),
        rules,
    };
    state.well_formed(p).map_err(|m| {
        Fail::no(format!(
            "{}: the network it describes is not a well-formed state (control §3): {m:?}. {}",
            path.display(),
            malformed_hint(m)
        ))
    })?;
    if !state.members.iter().any(|m| m.role == 5) {
        return Err(Fail::no(format!(
            "{}: no member has the role signer: the signer host is a member (`member <its \
             record> <name> signer …`)",
            path.display()
        )));
    }
    if state.hubs.is_empty() {
        return Err(missing("hub"));
    }
    let hub_addresses =
        hub_addresses(&state, hub_lines).map_err(|e| Fail::no(format!("{}{e}", path.display())))?;
    Ok(Plan {
        name,
        state,
        hub_addresses,
        test_network,
    })
}

/// The fingerprint for an `approver` line that gives none, typed by the person at a
/// terminal (control §1: read on the approver's Mac, typed here). Without a terminal, the
/// line must give it.
pub(crate) fn ask_fingerprint(file: &Path) -> Result<String, String> {
    use std::io::{BufRead as _, IsTerminal as _};
    let needed = || {
        format!(
            "{}: a fingerprint is needed: `approver <record file> <its enrolment fingerprint, \
             as `k5net approver enroll` showed it on the approver's Mac>` (control §1). \
             Nothing was built",
            file.display()
        )
    };
    if !std::io::stdin().is_terminal() {
        return Err(needed());
    }
    eprint!(
        "the enrolment fingerprint of {}, as the approver's Mac shows it: ",
        file.display()
    );
    let mut line = String::new();
    std::io::stdin()
        .lock()
        .read_line(&mut line)
        .map_err(|_| needed())?;
    if line.trim().is_empty() {
        return Err(needed());
    }
    Ok(line.trim().to_string())
}

/// [`enrolled`] for a fingerprint that may be missing: with none, refused (control §1,
/// draft 117: in this form no record is listed without one).
pub fn enrol_typed<P: Provider>(
    p: &P,
    network_id: &[u8; 32],
    file: &Path,
    typed: Option<&str>,
) -> Result<[u8; KEY_RECORD_LEN], String> {
    match typed {
        Some(t) => enrolled(p, network_id, file, t),
        None => Err(format!(
            "{}: a fingerprint is needed, and none was typed (control §1): no record is \
             listed without one. Nothing was built",
            file.display()
        )),
    }
}

/// An approver's record file, listed only if `typed` is its enrolment fingerprint for
/// `network_id` in every bit (control §1, draft 117; row CN178). Refused: a `typed` that
/// is not a fingerprint (before anything is compared); one that is not this record's
/// (and then neither value is shown). Its key record.
pub fn enrolled<P: Provider>(
    p: &P,
    network_id: &[u8; 32],
    file: &Path,
    typed: &str,
) -> Result<[u8; KEY_RECORD_LEN], String> {
    let Some(fp) = super::read_enrol(typed) else {
        return Err(format!(
            "{}: what was typed is not an enrolment fingerprint (26 characters of base32, \
             a-z and 2-7, in groups with hyphens, as the approver's Mac shows it). Nothing \
             was compared or built",
            file.display()
        ));
    };
    let (_, record) = super::approver::read_record_file(file).map_err(|f| f.msg)?;
    if super::enrol_fp(p, network_id, &record) != fp {
        return Err(format!(
            "{}: the fingerprint typed is not this record's (control §1): the record was \
             changed on the way, or the fingerprint mistyped. Neither value is shown, and \
             nothing was built",
            file.display()
        ));
    }
    Ok(record)
}

/// A hub's `peer_id` and its tunnel addresses.
pub type HubAddresses = ([u8; 16], Vec<IpAddr>);

/// The hubs' tunnel addresses, judged: one `hub-address` line for every hub and for no
/// other machine; each address inside the network (an IPv4 one not its network or
/// broadcast address; an IPv6 one with a non-zero interface id), and none a member's
/// address, inside a member's /64, or another hub's (control §3.3's rule for members,
/// kept for the hubs too, so that no machine's address is any other's).
fn hub_addresses(
    st: &State,
    lines: Vec<(usize, [u8; 16], Vec<IpAddr>)>,
) -> Result<Vec<HubAddresses>, String> {
    let net = u32::from_be_bytes(st.header.v4_net);
    let len = u32::from(st.header.v4_len.min(32));
    let mask = if len == 0 { 0 } else { u32::MAX << (32 - len) };
    let mut taken4: Vec<[u8; 4]> = st.members.iter().map(|m| m.v4).collect();
    let mut taken64: Vec<[u8; 8]> = st
        .members
        .iter()
        .map(|m| m.v6[..8].try_into().expect("8 bytes"))
        .collect();
    let mut out = Vec::new();
    for (n, id, addrs) in lines {
        let at = |e: String| format!(" line {n}: {e}");
        if !st.hubs.iter().any(|h| h.peer_id == id) {
            return Err(at(
                "that record is no hub's: `hub-address` names a hub of a `hub` line".into(),
            ));
        }
        for a in &addrs {
            match a {
                IpAddr::V4(a) => {
                    let x = u32::from_be_bytes(a.octets());
                    let host = x & !mask;
                    if x & mask != net || host == 0 || host == !mask {
                        return Err(at(format!(
                            "{a} is not a host address inside the network's {}/{}",
                            Ipv4Addr::from(st.header.v4_net),
                            st.header.v4_len
                        )));
                    }
                    if taken4.contains(&a.octets()) {
                        return Err(at(format!("{a} is a member's or another hub's")));
                    }
                    taken4.push(a.octets());
                }
                IpAddr::V6(a) => {
                    let o = a.octets();
                    if o[..6] != st.header.v6_prefix || o[8..] == [0; 8] {
                        return Err(at(format!(
                            "{a} is not inside the network's /48 with a non-zero interface id"
                        )));
                    }
                    let sub: [u8; 8] = o[..8].try_into().expect("8 bytes");
                    if taken64.contains(&sub) {
                        return Err(at(format!(
                            "{a} is inside a /64 of a member or of another hub"
                        )));
                    }
                    taken64.push(sub);
                }
            }
        }
        out.push((id, addrs));
    }
    for h in &st.hubs {
        if !out.iter().any(|(id, _)| id == &h.peer_id) {
            return Err(format!(
                ": no `hub-address` line for hub {}: name its tunnel addresses (its \
                 configuration's `address` lines), which no roster holds",
                short(&h.peer_id)
            ));
        }
    }
    out.sort_by_key(|(id, _)| *id);
    Ok(out)
}

pub(crate) fn malformed_hint(m: k5control::state::Malformed) -> &'static str {
    use k5control::state::Malformed as M;
    match m {
        M::Authority => "list 2 to 6 tokens",
        M::Policy => {
            "check the approval policy: needs 1 or 2, holds 0 or 86400 to 2592000, and with \
             fewer than three tokens `hold-one` must be set"
        }
        M::Standby => "the standby key must differ from the signer's",
        M::Member => "a member's name or role is not allowed",
        M::Address => {
            "each member's v4 must be inside v4 (not its network or broadcast address), each \
             v6 inside v6 with a /64 of its own, and no two alike"
        }
        M::Listed => "a machine is listed twice (as a member and a hub?)",
        M::SharedKey => "two machines share a key: each record must come from its own machine",
        M::Lease => "a lease is outside 60 to 604800 seconds",
        M::Rule => "an access rule is not well formed",
        M::Count => "too many of something (members 4096, hubs 8, rules 1024)",
        _ => "see control §3",
    }
}

/// Entry 0's body for a state.
pub fn birth_body<P: Provider>(p: &P, state: &State) -> Body {
    Body {
        network_id: [0; 32],
        epoch: 0,
        prev: [0; 32],
        change_type: 0x00,
        change: state.encode(),
        state_hash: state.hash(p),
    }
}

/// Entry 0 approved by every token the state lists, each from its key file; refused
/// unless a file is given for every listed token and for no other. Each approval is
/// checked under its record.
pub fn approve_birth<P: Provider>(
    p: &P,
    state: &State,
    tokens: &[Token],
) -> Result<SignedEntry, Fail> {
    for t in tokens {
        if !state.admin.contains(&t.record) {
            return Err(Fail::no(format!(
                "{}: its token is not one the network lists (`token {}`)",
                t.path.display(),
                hex::encode(&t.record)
            )));
        }
    }
    let body = birth_body(p, state);
    let digest = body.approval_digest(p);
    let mut approvals = Vec::new();
    for (i, record) in state.admin.iter().enumerate() {
        let t = tokens.iter().find(|t| &t.record == record).ok_or_else(|| {
            Fail::no(format!(
                "entry 0 needs the approval of every token it lists (control §2.2), and no key \
                 file was given for token {} (`--token <its file>`)",
                hex::encode(record)
            ))
        })?;
        approvals.push(Approval::Indexed(i as u8, t.sign(&digest)?));
    }
    let e = SignedEntry {
        body,
        approvals,
        device_sig: None,
        cosign: None,
    };
    e.verify_approvals(p, &state.admin)
        .map_err(|_| Fail::no("an approval made here does not verify; nothing was written"))?;
    Ok(e)
}

fn create<P: Provider>(p: &P, args: &[String], out: &mut dyn Write) -> Result<(), Fail> {
    let o = Opts::parse(args, &["token", "out"], &[])?;
    let [conf] = &o.words[..] else {
        return Err(Fail::usage(format!(
            "`network create` takes one network.conf\n{USAGE}"
        )));
    };
    let plan = plan(p, Path::new(conf))?;
    if !plan.test_network {
        return create_for_approvers(p, &o, &plan, out);
    }
    let tokens = o
        .all("token")
        .iter()
        .map(|f| Token::read(p, Path::new(f)))
        .collect::<Result<Vec<_>, _>>()?;
    let e = approve_birth(p, &plan.state, &tokens)?;
    let network = e.body.entry_id(p);
    let file = o.one("out")?.map_or_else(
        || PathBuf::from(format!("{}.entry0.approved", plan.name)),
        PathBuf::from,
    );
    write_new(&file, &e.encode(), 0o644)?;
    say(out, &format!("{BANNER}\n\n"));
    say(out, &describe(p, &plan.name, &network, &plan.state, None));
    for (id, addrs) in &plan.hub_addresses {
        let a: Vec<String> = addrs.iter().map(ToString::to_string).collect();
        say(
            out,
            &format!(
                "  hub {} tunnel addresses {} (its configuration's `address` lines)\n",
                short(id),
                a.join(" and ")
            ),
        );
    }
    say(
        out,
        &format!(
            "\nentry 0, approved by all {} tokens, written to {}\n\
             next:\n  1. on the signer host: `k5net network cosign {}` (it co-signs with the \
             signer key and writes the signer's start-up state)\n  2. on each hub and admin \
             machine: `k5net network start <the co-signed entry 0>`\n  each machine's \
             configuration says `network-id {}`\n",
            plan.state.admin.len(),
            file.display(),
            file.display(),
            hex::encode(&network)
        ),
    );
    Ok(())
}

/// `create` for a real network: entry 0 with no approval yet, for each approver Mac to
/// approve in turn (`k5net approve <it> --approver <name>`). No key file is read.
fn create_for_approvers<P: Provider>(
    p: &P,
    o: &Opts,
    plan: &Plan,
    out: &mut dyn Write,
) -> Result<(), Fail> {
    if !o.all("token").is_empty() {
        return Err(Fail::no(
            "a real network's entry 0 is approved on its approvers' Macs, never by token key \
             files (those are for a test network only). Nothing was written",
        ));
    }
    let e = SignedEntry {
        body: birth_body(p, &plan.state),
        approvals: Vec::new(),
        device_sig: None,
        cosign: None,
    };
    let network = e.body.entry_id(p);
    let file = o.one("out")?.map_or_else(
        || PathBuf::from(format!("{}.entry0.unapproved", plan.name)),
        PathBuf::from,
    );
    write_new(&file, &e.encode(), 0o644)?;
    say(out, &describe(p, &plan.name, &network, &plan.state, None));
    say(
        out,
        &format!(
            "\nentry 0, with no approval yet, written to {}\nnext:\n  1. on each approver's Mac \
             in turn: `k5net approve <its copy> --approver <name>` (it shows the whole network \
             and asks for Touch ID; each writes a .partial for the next, the last an \
             .approved)\n  2. on the signer host: `k5net network cosign <the approved entry 0>`\n  \
             3. on each hub and admin machine: `k5net network start <the co-signed entry 0>`\n  \
             each machine's configuration says `network-id {}`\n",
            file.display(),
            hex::encode(&network)
        ),
    );
    Ok(())
}

/// Whether entry 0's state is a test network's: its approval keys are all token key
/// files' (`alg 1`, as `k5net network token` makes them), none an approver Mac's
/// (`alg 2`). Only a test network's machines get the test-network mark.
pub fn is_test_network(st: &State) -> bool {
    st.admin.iter().all(|r| r[0] == 1)
}

/// The network as a screen shows it, from its state: every effect of entry 0 (control §1:
/// for authority the approval keys, the policy with all three holds, the recovery key,
/// the active and the standby signer keys; then every hub and member record, the leases
/// and every access rule), each key and record by a 128-bit fingerprint of the whole of
/// it. The machine that makes entry 0 and every approver that approves it print this same
/// screen, so each can be compared with the maker's. `this_device`: the approver's own
/// key, marked.
pub fn describe<P: Provider>(
    p: &P,
    name: &str,
    network: &[u8; 32],
    st: &State,
    this_device: Option<&[u8; KEY_RECORD_LEN]>,
) -> String {
    let mut t = format!(
        "network {name}: id {}\n  tunnel {}/{} and {}::/48\n",
        hex::encode(network),
        Ipv4Addr::from(st.header.v4_net),
        st.header.v4_len,
        Ipv6Addr::from({
            let mut a = [0u8; 16];
            a[..6].copy_from_slice(&st.header.v6_prefix);
            a
        })
        .to_string()
        .trim_end_matches("::"),
    );
    t.push_str(&format!("  approval keys ({}):\n", st.admin.len()));
    for (i, r) in st.admin.iter().enumerate() {
        t.push_str(&format!(
            "    key {} of {}: alg {} ({}), fingerprint {}{}\n",
            i + 1,
            st.admin.len(),
            r[0],
            match r[0] {
                3 => "the recovery key",
                _ => "a token",
            },
            key_fp(p, r),
            if this_device == Some(r) {
                " THIS DEVICE"
            } else {
                ""
            }
        ));
    }
    t.push_str(&format!(
        "  approvals: {} for a routine change, {} for a removal\n  held re-roots: by one \
         token alone {}; by one token and the recovery key {}; by the recovery key alone {}\n",
        st.policy.routine_need,
        st.policy.remove_need,
        hold_text(st.policy.hold_one),
        hold_text(st.policy.hold_with_recovery),
        hold_text(st.policy.hold_recovery_alone),
    ));
    t.push_str(&format!(
        "  signer key (generation {}): fingerprint {}\n  standby signer key: fingerprint {}\n",
        st.signer_gen,
        hybrid_fp(p, &st.signer),
        hybrid_fp(p, &st.standby)
    ));
    for h in &st.hubs {
        t.push_str(&format!(
            "  hub {} at {}:{}{}, suites {}, record {}\n",
            hex::encode(&h.peer_id),
            Ipv4Addr::from(h.addr4),
            h.port4,
            if h.port6 == 0 {
                String::new()
            } else {
                format!(" and [{}]:{}", Ipv6Addr::from(h.addr6), h.port6)
            },
            h.suites,
            hub_fp(p, h)
        ));
    }
    for m in &st.members {
        t.push_str(&format!(
            "  member {} ({}) {} {} device key {}, record {}\n",
            name_text(&m.name),
            role_name(m.role),
            Ipv4Addr::from(m.v4),
            Ipv6Addr::from(m.v6),
            hex::encode(&m.peer_id),
            member_fp(p, m)
        ));
    }
    t.push_str(&format!(
        "  leases (s): admin {} server {} mini {} laptop {} signer {} relayed {}\n",
        st.leases[0], st.leases[1], st.leases[2], st.leases[3], st.leases[4], st.leases[5],
    ));
    t.push_str(&format!(
        "  access rules ({}), fingerprint {}:\n",
        st.rules.len(),
        rules_fp(p, &st.rules)
    ));
    for (i, r) in st.rules.iter().enumerate() {
        t.push_str(&format!(
            "    rule {}: {}\n",
            i + 1,
            super::approve::rule_line(st, r)
        ));
    }
    t
}

/// A hold in seconds, or "not allowed" for 0.
fn hold_text(s: u32) -> String {
    match s {
        0 => "not allowed".to_string(),
        s => format!("after {s} s"),
    }
}

// ---------------------------------------------------------------------------------------
// The signer host's co-signature, and every machine's start-up state.

fn read_entry0(path: &Path) -> Result<SignedEntry, Fail> {
    let bytes = fs::read(path).map_err(|e| Fail::no(format!("{}: {e}", path.display())))?;
    let e = SignedEntry::decode(&bytes)
        .map_err(|m| Fail::no(format!("{}: not a signed entry ({m:?})", path.display())))?;
    if e.body.change_type != 0x00 || e.body.epoch != 0 {
        return Err(Fail::no(format!(
            "{}: not an entry 0 (a birth)",
            path.display()
        )));
    }
    Ok(e)
}

/// Entry 0 judged whole, by control §2.2 and §2.3's birth row: its body is a birth (no
/// network, no parent, epoch 0) whose state is well formed and hashes to `state_hash`;
/// it carries exactly one good approval by EVERY token its state lists, and no device
/// signature; and, when `cosigned`, the co-signature of the signer key its state names.
/// Its state.
///
/// This is judged here, and not left to the roster's `Machine::start`, because that
/// replays a chain as saved (what is on disk was accepted when it was written) and
/// judges no signature: these tools are where entry 0 is accepted.
pub fn judge_birth<P: Provider>(p: &P, e: &SignedEntry, cosigned: bool) -> Result<State, String> {
    let b = &e.body;
    if b.change_type != 0x00 || b.epoch != 0 || b.network_id != [0; 32] || b.prev != [0; 32] {
        return Err("not an entry 0 (a birth with no network, no parent and epoch 0)".into());
    }
    let Ok(Change::Birth(st)) = b.change(p) else {
        return Err("its state does not decode, or is not well formed (control §3)".into());
    };
    if st.hash(p) != b.state_hash {
        return Err("its state_hash is not its state's hash".into());
    }
    let tokens = st.admin.iter().filter(|r| matches!(r[0], 1 | 2)).count();
    let on_tokens = e.approvals.iter().all(|a| {
        matches!(a, Approval::Indexed(i, _) if st.admin.get(usize::from(*i)).is_some_and(|r| matches!(r[0], 1 | 2)))
    });
    if e.approvals.len() != tokens || !on_tokens || e.verify_approvals(p, &st.admin).is_err() {
        return Err(format!(
            "entry 0 needs a good approval by every token it lists (control §2.2): it carries \
             {} for {tokens} tokens, or one is not a token's or does not verify over this body",
            e.approvals.len()
        ));
    }
    if e.device_sig.is_some() {
        return Err("entry 0 carries a device signature, which no birth has".into());
    }
    if cosigned {
        if e.verify_cosign(&st.signer).is_err() {
            return Err(
                "it is not co-signed by the signer key its state names (control §2.2)".into(),
            );
        }
    } else if e.cosign.is_some() {
        return Err("it is co-signed already".into());
    }
    Ok(*st)
}

/// The configuration names the network entry 0 makes, or the refusal says what to write.
fn same_network(cfg: &Config, config: &Path, network: &[u8; 32]) -> Result<(), Fail> {
    if &cfg.network_id == network {
        return Ok(());
    }
    Err(Fail::no(format!(
        "{} names network {}, and this entry 0 makes network {}: write `network-id {}` there \
         first. Nothing was written",
        config.display(),
        short(&cfg.network_id),
        short(network),
        hex::encode(network)
    )))
}

fn no_state_yet(cfg: &Config) -> Result<(), Fail> {
    let path = cfg.state_dir.join(FileId::State.name());
    if path.exists() {
        return Err(Fail::no(format!(
            "{} exists: this machine has a roster already, and a tool never writes over one. \
             Nothing was written",
            path.display()
        )));
    }
    crate::node::disk::prepare_dir(&cfg.state_dir)
        .map_err(|e| Fail::no(format!("{}: {e}", cfg.state_dir.display())))
}

/// Writes a machine's start-up state (module documentation), `state` last.
fn write_start<P: Provider>(
    p: &P,
    cfg: &Config,
    machine: &Machine,
    network: &[u8; 32],
    signer: bool,
) -> Result<(), Fail> {
    let dir = &cfg.state_dir;
    let w = |f: FileId, b: Vec<u8>| {
        atomic_write(dir, &f.name(), &b)
            .map_err(|e| Fail::no(format!("{}: {e}", dir.join(f.name()).display())))
    };
    w(
        FileId::Top,
        files::top(
            p,
            &Top {
                top: 0,
                heartbeat: None,
            },
        ),
    )?;
    w(FileId::Est, files::est(p, 0))?;
    if signer {
        w(FileId::SignerTime, files::signer_time(p, 0))?;
        w(
            FileId::SignerRecord,
            files::signer_record(p, &k5signer::Records::default()),
        )?;
    }
    if is_test_network(machine.log().state()) {
        write_test_network_mark(dir, network)
            .map_err(|e| Fail::no(format!("{}: {e}", dir.display())))?;
    }
    w(FileId::State, files::state(p, &machine.saved()))
}

fn cosign<P: Provider>(p: &P, args: &[String], out: &mut dyn Write) -> Result<(), Fail> {
    let o = Opts::parse(args, &["config", "out"], &[])?;
    let [file] = &o.words[..] else {
        return Err(Fail::usage(format!(
            "`network cosign` takes the approved entry 0\n{USAGE}"
        )));
    };
    let config = o.config()?;
    let cfg = load_config(&config)?;
    if cfg.role != Role::Signer {
        return Err(Fail::no(format!(
            "{} says this machine is not the signer (`role signer`): entry 0 is co-signed on \
             the signer host, where its signer key is",
            config.display()
        )));
    }
    let mut e = read_entry0(Path::new(file))?;
    let st = judge_birth(p, &e, false)
        .map_err(|why| Fail::no(format!("{file}: {why}. Nothing was signed")))?;
    let network = e.body.entry_id(p);
    same_network(&cfg, &config, &network)?;
    let keys = cfg.state_dir.join("keys");
    let me = node_run::device_peer_id(p, &keys).map_err(|e| {
        Fail::no(format!(
            "{}: {e} (`k5net key --signer` makes it)",
            keys.display()
        ))
    })?;
    if !st.members.iter().any(|m| m.peer_id == me && m.role == 5) {
        return Err(Fail::no(format!(
            "this machine (peer {}) is not a member with the role signer in entry 0",
            short(&me)
        )));
    }
    let key = crate::sealed::signer_key(&cfg)
        .map_err(|why| Fail::no(format!("{why}. Nothing was signed")))?;
    let seed: &[u8; 32] = key
        .bytes()
        .try_into()
        .map_err(|_| Fail::no("the signer key's seed is not 32 bytes"))?;
    let secret = HybridSecret::from_seed(p, seed).map_err(|_| Fail::no("the signer key"))?;
    if secret.public() != &st.signer {
        return Err(Fail::no(format!(
            "this host's signer key {} is not the one entry 0 names as active ({}). Nothing \
             was signed",
            short(&secret.public().ed),
            short(&st.signer.ed)
        )));
    }
    no_state_yet(&cfg)?;
    let sig = secret
        .sign(b"k5r cosign", &e.cosign_object(), Rnd::fresh(&mut Os))
        .map_err(|_| Fail::no("the signer key could not sign"))?;
    drop(secret);
    e.cosign = Some(sig);
    // The backstop (control §5.2): used only if it verifies under the active key.
    e.verify_cosign(&st.signer)
        .map_err(|_| Fail::no("the co-signature made here does not verify; nothing was written"))?;
    let machine = Machine::start(p, vec![e.clone()], None).map_err(|why| {
        Fail::no(format!(
            "entry 0 is refused by the roster's own rules: {why:?}. Nothing was written"
        ))
    })?;
    let signed = o.one("out")?.map_or_else(
        || PathBuf::from(format!("{}.entry0", short(&network))),
        PathBuf::from,
    );
    write_new(&signed, &e.encode(), 0o644)?;
    write_start(p, &cfg, &machine, &network, true)?;
    if is_test_network(&st) {
        say(out, &format!("{BANNER}\n\n"));
    }
    say(
        out,
        &format!(
            "entry 0 of network {} co-signed with this host's signer key and \
             written to {}\nthe signer's start-up state written to {}: the roster, top and est \
             0, signer time 0, and an empty signer record (it starts as a signer that has \
             signed nothing, with no lost-record alarm)\nnext: carry {} to each hub and admin \
             machine and run `k5net network start <it>` there; then start every daemon\n",
            hex::encode(&network),
            signed.display(),
            cfg.state_dir.display(),
            signed.display()
        ),
    );
    Ok(())
}

fn start<P: Provider>(p: &P, args: &[String], out: &mut dyn Write) -> Result<(), Fail> {
    let o = Opts::parse(args, &["config"], &[])?;
    let [file] = &o.words[..] else {
        return Err(Fail::usage(format!(
            "`network start` takes entry 0's file\n{USAGE}"
        )));
    };
    let config = o.config()?;
    let cfg = load_config(&config)?;
    let e = read_entry0(Path::new(file))?;
    let network = e.body.entry_id(p);
    if cfg.role == Role::Signer {
        return Err(Fail::no(
            "the signer host starts with `k5net network cosign`, which also writes its signer \
             record and time",
        ));
    }
    same_network(&cfg, &config, &network)?;
    let st = judge_birth(p, &e, true)
        .map_err(|why| Fail::no(format!("{file}: {why}. Nothing was written")))?;
    let keys = cfg.state_dir.join("keys");
    let me = node_run::device_peer_id(p, &keys)
        .map_err(|e| Fail::no(format!("{}: {e} (`k5net key` makes it)", keys.display())))?;
    let what = match cfg.role {
        Role::Hub => {
            if !st.hubs.iter().any(|h| h.peer_id == me) {
                return Err(Fail::no(format!(
                    "this machine (peer {}) is not a hub of entry 0",
                    short(&me)
                )));
            }
            "hub".to_string()
        }
        _ => {
            let Some(m) = st.members.iter().find(|m| m.peer_id == me) else {
                return Err(Fail::no(format!(
                    "this machine (peer {}) is not a member of entry 0: a machine that is not \
                     joins (`k5net join`)",
                    short(&me)
                )));
            };
            if m.role == 5 {
                return Err(Fail::no(
                    "this machine is the signer's: it starts with `k5net network cosign` and \
                     `role signer` in its configuration",
                ));
            }
            for a in &cfg.addresses {
                let ok = match a {
                    std::net::IpAddr::V4(a) => a.octets() == m.v4,
                    std::net::IpAddr::V6(a) => a.octets() == m.v6,
                };
                if !ok {
                    return Err(Fail::no(format!(
                        "{} gives this machine the tunnel address {a}, and entry 0 gives it {} \
                         and {}: make them the same. Nothing was written",
                        config.display(),
                        Ipv4Addr::from(m.v4),
                        Ipv6Addr::from(m.v6)
                    )));
                }
            }
            format!("member {} ({})", name_text(&m.name), role_name(m.role))
        }
    };
    let machine = Machine::start(p, vec![e], None).map_err(|why| {
        Fail::no(format!(
            "the roster does not start from this entry 0: {why:?}. Nothing was written"
        ))
    })?;
    no_state_yet(&cfg)?;
    write_start(p, &cfg, &machine, &network, false)?;
    if is_test_network(&st) {
        say(out, &format!("{BANNER}\n\n"));
    }
    say(
        out,
        &format!(
            "entry 0 of network {} accepted; this machine is its {what}\nthe \
             start-up state written to {}: the roster, top and est 0\n",
            hex::encode(&network),
            cfg.state_dir.display()
        ),
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p256_record(n: u8) -> [u8; KEY_RECORD_LEN] {
        let k = p256::ecdsa::SigningKey::from_slice(&[n; 32]).unwrap();
        let mut r = [0u8; KEY_RECORD_LEN];
        r[0] = 2;
        r[1..].copy_from_slice(k.verifying_key().to_sec1_point(true).as_bytes());
        r
    }

    /// The enrolment fingerprint's form (control §1, draft 117): 26 characters of base32
    /// in six groups of four and one of two, read back exactly.
    #[test]
    fn an_enrolment_fingerprint_is_26_base32_characters_that_read_back() {
        let p = k5p_crypto::RustCrypto;
        for n in 1..20u8 {
            let fp = super::super::enrol_fp(&p, &[0; 32], &p256_record(n));
            let text = super::super::enrol_text(&fp);
            let groups: Vec<&str> = text.split('-').collect();
            assert_eq!(
                groups.iter().map(|g| g.len()).collect::<Vec<_>>(),
                [4, 4, 4, 4, 4, 4, 2]
            );
            assert!(
                text.bytes()
                    .all(|b| b == b'-' || b"abcdefghijklmnopqrstuvwxyz234567".contains(&b))
            );
            assert_eq!(super::super::read_enrol(&text), Some(fp));
            assert_eq!(super::super::key_fp(&p, &p256_record(n)), text);
        }
        // All ones: the last character carries 3 bits and two zero spare bits.
        let ones = super::super::enrol_text(&[0xff; 16]);
        assert!(ones.ends_with("-74"), "{ones}");
        assert_eq!(super::super::read_enrol(&ones), Some([0xff; 16]));
    }

    #[test]
    fn a_rule_reads_its_words() {
        let members = vec![("alpha".to_string(), [9u8; 16])];
        let r = rule(&["any", "role:server", "tcp", "22"], &members).unwrap();
        assert_eq!((r.from_kind, r.to_kind, r.to[0]), (0, 1, 2));
        assert_eq!((r.proto, r.port_lo, r.port_hi), (6, 22, 22));
        let r = rule(&["member:alpha", "any", "icmp"], &members).unwrap();
        assert_eq!((r.from_kind, r.from, r.proto), (2, [9u8; 16], 1));
        assert_eq!((r.port_lo, r.port_hi), (0, 0));
        let r = rule(&["any", "any", "any"], &members).unwrap();
        assert_eq!((r.port_lo, r.port_hi), (0, u16::MAX));
        assert!(rule(&["role:signer", "any", "any"], &members).is_err());
        assert!(rule(&["member:nobody", "any", "any"], &members).is_err());
        assert!(rule(&["any", "any", "icmp", "1-2"], &members).is_err());
        assert!(rule(&["any", "any", "sctp"], &members).is_err());
    }

    /// A record file carries the machine's own `suites` (control §3.3); one without the
    /// line (made by an older k5net) is refused with what to do about it, and the value
    /// is 1, 2 or 3.
    #[test]
    fn a_record_carries_its_suites_and_one_without_them_says_to_remake_it() {
        let p = k5p_crypto::RustCrypto;
        let secret = k5control::sig::HybridSecret::from_seed(&p, &[0x5A; 32]).expect("a key pair");
        let device = secret.public().clone();
        let record = Record {
            peer_id: k5control::state::peer_id(&p, &device),
            device,
            s: [0x11; 32],
            ek: Box::new([0x22; KEM_EK_LEN]),
            signer: None,
            suites: 2,
        };
        let text = record.write();
        assert_eq!(Record::parse(&p, &text).expect("it reads").suites, 2);
        let without: String = text
            .lines()
            .filter(|l| !l.starts_with("suites "))
            .map(|l| format!("{l}\n"))
            .collect();
        assert_eq!(
            Record::parse(&p, &without).err().as_deref(),
            Some(NO_SUITES_LINE)
        );
        assert!(NO_SUITES_LINE.contains("Remake it on that machine with this version of k5net"));
        for bad in ["0", "4", "x"] {
            let t = text.replace("suites 2", &format!("suites {bad}"));
            let e = Record::parse(&p, &t).err().unwrap_or_default();
            assert!(e.contains("1, 2 or 3"), "{bad}: {e}");
        }
    }

    /// A sealed signer key that won't open (here: no credential at all, or no
    /// `systemd-creds`) means no record: never one without the signer key, and the
    /// reason is said.
    #[test]
    fn no_record_when_the_sealed_signer_key_wont_open() {
        let cfg = crate::config::parse(&format!(
            "network-id {}\naddress 198.18.0.1\nmesh 198.18.0.0/15\nrole signer\ntunnel off\nstate-dir /nonexistent/k5net\nsigner-key sealed\nsigner-credential /nonexistent/k5net/signer-key.cred\n",
            "00".repeat(32)
        ))
        .unwrap();
        let e = own_record(&k5p_crypto::RustCrypto, &cfg)
            .map(|_| ())
            .unwrap_err();
        let e = format!("{e:?}");
        assert!(
            e.contains("won't open on this host") || e.contains("it is systemd's"),
            "{e}"
        );
    }

    /// dist/v0.1/fleet-policy.conf as shipped: it reads as it is, and grants
    /// exactly its rows that name no service: admin to any member (kind 0, which leaves
    /// the signer out) SSH, Screen Sharing and ping; laptop to server and to mini SSH and
    /// ping. Every service row is commented out, with `<PORT>` still in it, so nothing
    /// reads a placeholder; filled in and uncommented, each reads as one more rule.
    #[test]
    fn the_shipped_fleet_policy_reads_as_is_and_grants_its_non_service_rows_alone() {
        let text = include_str!("../../../../dist/v0.1/fleet-policy.conf");
        let rules = rules_of_file("fleet-policy.conf", text, &[]).unwrap();
        let r = |fk: u8, f: u8, tk: u8, t: u8, proto: u8, lo: u16, hi: u16| Rule {
            from_kind: fk,
            from: {
                let mut id = [0u8; 16];
                id[0] = f;
                id
            },
            to_kind: tk,
            to: {
                let mut id = [0u8; 16];
                id[0] = t;
                id
            },
            proto,
            port_lo: lo,
            port_hi: hi,
        };
        let (admin, server, mini, laptop) = (1, 2, 3, 4);
        assert_eq!(
            rules,
            [
                r(1, admin, 0, 0, 6, 22, 22),
                r(1, admin, 0, 0, 6, 5900, 5900),
                r(1, admin, 0, 0, 1, 0, 0),
                r(1, laptop, 1, server, 6, 22, 22),
                r(1, laptop, 1, server, 1, 0, 0),
                r(1, laptop, 1, mini, 6, 22, 22),
                r(1, laptop, 1, mini, 1, 0, 0),
            ]
        );
        // No rule names the signer (role 5) or any member by name.
        assert!(rules.iter().all(|r| r.from_kind != 2 && r.to_kind != 2));
        assert!(rules.iter().all(|r| !(r.to_kind == 1 && r.to[0] == 5)));
        // The service rows: six, each commented out with its placeholder.
        let service: Vec<&str> = text
            .lines()
            .filter(|l| l.contains("<PORT>") && l.trim_start().starts_with("# rule "))
            .collect();
        assert_eq!(service.len(), 6, "{service:?}");
        assert!(
            text.lines()
                .filter(|l| l.contains("<PORT>"))
                .all(|l| l.trim_start().starts_with('#')),
            "a placeholder outside a comment"
        );
        // Filled in and uncommented: each is one more rule, TCP on the port given.
        let filled = text
            .lines()
            .map(|l| match l.strip_prefix("# rule ") {
                Some(rest) if rest.contains("<PORT>") => {
                    format!("rule {}", rest.replace("<PORT>", "9443"))
                }
                _ => l.to_string(),
            })
            .collect::<Vec<_>>()
            .join("\n");
        let more = rules_of_file("filled.conf", &filled, &[]).unwrap();
        assert_eq!(more.len(), 7 + 6);
        assert!(
            more[7..]
                .iter()
                .all(|r| (r.proto, r.port_lo, r.port_hi) == (6, 9443, 9443))
        );
    }

    /// A service row uncommented with its placeholder still in it is refused loudly: the
    /// placeholder named, with the file and the line, and no rule read (here by the rules
    /// file's reader, and by a network configuration's own `rule` line through
    /// [`rule`]). Any other line that is not a `rule` line is refused with its line too.
    #[test]
    fn a_placeholder_uncommented_is_refused_with_its_file_and_line() {
        let text = include_str!("../../../../dist/v0.1/fleet-policy.conf");
        let target = "# rule role:server role:server tcp <PORT>";
        let line = text.lines().position(|l| l == target).expect("the row") + 1;
        let uncommented = text.replacen(target, "rule role:server role:server tcp <PORT>", 1);
        let why = rules_of_file("fleet-policy.conf", &uncommented, &[])
            .unwrap_err()
            .msg;
        assert!(
            why.starts_with(&format!("fleet-policy.conf line {line}: ")),
            "{why}"
        );
        assert!(why.contains("`<PORT>` is a placeholder"), "{why}");
        let why = rule(&["role:mini", "role:mini", "tcp", "<PORT>"], &[]).unwrap_err();
        assert!(why.contains("`<PORT>` is a placeholder"), "{why}");
        let why = rules_of_file("x.conf", "rule any any icmp\nmember a b\n", &[])
            .unwrap_err()
            .msg;
        assert!(why.starts_with("x.conf line 2: "), "{why}");
    }

    /// dist/v0.1/pair-network.conf, the pair's example: its members are m (admin) and z
    /// (server) beside the signer's machine, and its rules are one, read as `plan` reads
    /// them: member m to member z (kind 2, by `peer_id`), TCP, port 22 alone. Nothing names
    /// m as the one opened to, so m admits only replies (policy AC1). The same rule runs
    /// through real data loops in tests/policy.rs (the_pair_policy_z_admits_ssh_from_m_alone).
    #[test]
    fn the_pair_example_admits_tcp_22_from_m_to_z_alone() {
        let text = include_str!("../../../../dist/v0.1/pair-network.conf");
        let lines: Vec<Vec<&str>> = text
            .lines()
            .map(|l| l.split('#').next().unwrap_or("").trim())
            .filter(|l| !l.is_empty())
            .map(|l| l.split_whitespace().collect())
            .collect();
        let members: Vec<(String, [u8; 16])> = lines
            .iter()
            .filter(|w| w[0] == "member")
            .enumerate()
            .map(|(i, w)| (w[2].to_string(), [i as u8 + 1; 16]))
            .collect();
        let roles: Vec<(&str, &str)> = lines
            .iter()
            .filter(|w| w[0] == "member")
            .map(|w| (w[2], w[3]))
            .collect();
        assert_eq!(
            roles,
            [("m", "admin"), ("z", "server"), ("signer", "signer")]
        );
        let id = |name: &str| members.iter().find(|(n, _)| n == name).unwrap().1;
        let rules: Vec<Rule> = lines
            .iter()
            .filter(|w| w[0] == "rule")
            .map(|w| rule(&w[1..], &members).unwrap())
            .collect();
        assert_eq!(rules.len(), 1, "one rule: {rules:?}");
        let r = &rules[0];
        assert_eq!((r.from_kind, r.from), (2, id("m")));
        assert_eq!((r.to_kind, r.to), (2, id("z")));
        assert_eq!((r.proto, r.port_lo, r.port_hi), (6, 22, 22));
        assert!(
            rules.iter().all(|r| r.to != id("m") && r.to_kind == 2),
            "nothing is opened to m"
        );
    }
}
