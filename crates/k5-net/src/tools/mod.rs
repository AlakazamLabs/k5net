//! The operator's tools that make and change a network, in the `k5net` program itself
//! (never through the daemon's socket): `k5net network …` makes a network (entry 0 and
//! each role's start-up state), `k5net add …` is the issuer's tool (an invite and its
//! join code), and `k5net approve …` is the key-file approver.
//!
//! **For the test network only.** Every approval these tools make is made with a token
//! KEY FILE ([`Token`]): a test network's stand-in for an approver device. A real
//! network's approvers are devices that keep their keys in secure hardware
//! (control §1); they come later, and nothing here stands in for them. So:
//! - `k5net network create` makes only a network whose configuration says
//!   `test-network yes`, and every machine started from its entry 0 gets the mark
//!   [`TEST_NETWORK_FILE`] in its state directory, naming the network;
//! - a tool that signs with a token key file ([`approve`], and [`invite`]'s approval of
//!   the invite) first reads this machine's own roster and refuses, before it shows or
//!   signs anything, unless the mark names the network that roster is of
//!   ([`require_test_network`]);
//! - every screen they print begins with [`BANNER`].
//!
//! What each reads is this machine's own: its configuration, its key files and its
//! verified roster (the node's `state` file, written atomically by the daemon). What a
//! tool shows is built from that roster and from nothing it was told (control §1).
//!
//! Exit codes: 0 done; 1 refused or failed (the message says why and what to do); 2 a
//! usage error.

pub mod approve;
pub mod approver;
pub mod handover;
pub mod invite;
pub mod network;
pub mod rekey;
pub mod reroot;
pub mod retire;
pub mod standby;
pub mod suspend;
pub mod upgrade;

use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use k5control::sig::{HybridSecret, Rnd, TOKEN_SIG_LEN, token_verify};
use k5control::state::{KEY_RECORD_LEN, State};
use k5p_crypto::{Provider, Zeroizing};
use k5roster::reroot::Machine;

use crate::config::Config;
use crate::hex;

/// The first line of every screen these tools print.
pub const BANNER: &str = "TEST NETWORK ONLY: this tool approves with token KEY FILES, a stand-in \
for approver devices. A real network's approvers are devices, and this tool is \
never offered for one.";

/// The mark a test network's machines carry in their state directory: one line,
/// `k5net test network <network id in hex>`. Written by `k5net network cosign` and
/// `k5net network start`; read by every tool that signs with a token key file.
pub const TEST_NETWORK_FILE: &str = "test-network";

/// The first byte of a test-network token key file: `T`. A device or signer key file
/// begins with 1 (interface v2.5), so neither is taken for the other.
pub const TOKEN_FILE_VERSION: u8 = 0x54;

/// A token key file's length: the version byte and the 32-byte seed.
pub const TOKEN_FILE_LEN: usize = 33;

/// Why a file given to `invite issue`, `cosign-invite` or the approver must be inside
/// the state directory: the sentence each of them refuses one outside it with.
pub const STATE_DIR_ONLY: &str = "the files given to `invite issue`, `cosign-invite` and \
the approver must be inside this machine's state directory: the service's sandbox hides \
/home and /tmp from the daemon (ProtectHome, PrivateTmp)";

/// `path` (a file that may not exist yet) lies inside `state_dir`, both read with their
/// links resolved; or the refusal, with [`STATE_DIR_ONLY`].
pub fn inside_state_dir(state_dir: &Path, path: &Path) -> Result<(), String> {
    let refuse = || {
        format!(
            "{}: not inside {}: {STATE_DIR_ONLY}. Nothing was done",
            path.display(),
            state_dir.display()
        )
    };
    let state = fs::canonicalize(state_dir).map_err(|_| refuse())?;
    let full = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().map_err(|_| refuse())?.join(path)
    };
    let real = match fs::canonicalize(&full) {
        Ok(r) => r,
        Err(_) => {
            // A file to be made: its directory, resolved, and its name.
            let (Some(dir), Some(name)) = (full.parent(), full.file_name()) else {
                return Err(refuse());
            };
            fs::canonicalize(dir).map_err(|_| refuse())?.join(name)
        }
    };
    if real.starts_with(&state) && real != state {
        Ok(())
    } else {
        Err(refuse())
    }
}

/// The configuration file the tools read by default.
pub const DEFAULT_CONFIG: &str = crate::run::DEFAULT_CONFIG;

/// A tool's failure: the exit code and what to say.
#[derive(Debug)]
pub struct Fail {
    /// 1 refused or failed, 2 a usage error.
    pub code: i32,
    /// What went wrong and what to do.
    pub msg: String,
}

impl Fail {
    /// A refusal or a failure (exit 1).
    pub fn no(msg: impl Into<String>) -> Fail {
        Fail {
            code: 1,
            msg: msg.into(),
        }
    }

    /// A usage error (exit 2).
    pub fn usage(msg: impl Into<String>) -> Fail {
        Fail {
            code: 2,
            msg: msg.into(),
        }
    }
}

/// Runs a tool command if `args` names one (`network`, `add`, `approve`, `approver`,
/// `reroot`, `veto`, `suspend`, `reinstate`, `standby`, …): its exit
/// code; `None` for any other command.
pub fn main(args: &[String], out: &mut dyn Write, err: &mut dyn Write) -> Option<i32> {
    let name = args.first()?.as_str();
    let r = match name {
        "network" => network::main(&args[1..], out),
        "add" => invite::main(&args[1..], out),
        "approve" => approve::main(&args[1..], out),
        "approver" => approver::main(&args[1..], out),
        "reroot" => reroot::main(&args[1..], out),
        "veto" => reroot::veto_main(&args[1..], out),
        "suspend" => suspend::main(&args[1..], out),
        "reinstate" => suspend::reinstate_main(&args[1..], out),
        "standby" => standby::main(&args[1..], out),
        "upgrade" => upgrade::main(&args[1..], out),
        "rekey" => rekey::main(&args[1..], out),
        _ => return None,
    };
    Some(match r {
        Ok(()) => 0,
        Err(f) => {
            let _ = writeln!(err, "k5net {name}: {}", f.msg);
            f.code
        }
    })
}

/// The words of a command line: the plain ones in order, and each `--name value` (a
/// name may repeat) and `--switch`.
pub struct Opts {
    /// The plain words.
    pub words: Vec<String>,
    values: Vec<(String, String)>,
    switches: Vec<String>,
}

impl Opts {
    /// Takes `args` apart: `valued` are the options that take a value, `switches` those
    /// that don't. Anything else beginning `--` is a usage error.
    pub fn parse(args: &[String], valued: &[&str], switches: &[&str]) -> Result<Opts, Fail> {
        let mut o = Opts {
            words: Vec::new(),
            values: Vec::new(),
            switches: Vec::new(),
        };
        let mut i = 0;
        while i < args.len() {
            let a = args[i].as_str();
            if let Some(name) = a.strip_prefix("--") {
                if valued.contains(&name) {
                    let Some(v) = args.get(i + 1) else {
                        return Err(Fail::usage(format!("--{name} needs a value")));
                    };
                    o.values.push((name.to_string(), v.clone()));
                    i += 1;
                } else if switches.contains(&name) {
                    o.switches.push(name.to_string());
                } else {
                    return Err(Fail::usage(format!("unknown option {a}")));
                }
            } else {
                o.words.push(a.to_string());
            }
            i += 1;
        }
        Ok(o)
    }

    /// Every value given for `--name`, in order.
    pub fn all(&self, name: &str) -> Vec<&str> {
        self.values
            .iter()
            .filter(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
            .collect()
    }

    /// The one value given for `--name`, if any; a usage error if given twice.
    pub fn one(&self, name: &str) -> Result<Option<&str>, Fail> {
        match self.all(name)[..] {
            [] => Ok(None),
            [v] => Ok(Some(v)),
            _ => Err(Fail::usage(format!("--{name} is given once"))),
        }
    }

    /// Whether `--name` was given.
    pub fn has(&self, name: &str) -> bool {
        self.switches.iter().any(|s| s == name)
    }

    /// The configuration file: `--config`, or the default.
    pub fn config(&self) -> Result<PathBuf, Fail> {
        Ok(PathBuf::from(self.one("config")?.unwrap_or(DEFAULT_CONFIG)))
    }
}

/// This machine's configuration, read and checked as the daemon reads it.
pub fn load_config(path: &Path) -> Result<Config, Fail> {
    crate::run::read_config(path).map_err(Fail::no)
}

/// This machine's own verified roster: the node's `state` file in its state directory,
/// as the daemon's node saved it (written atomically, so a running daemon's file is read
/// whole), restored by the roster's own rules.
pub fn own_machine<P: Provider>(p: &P, cfg: &Config) -> Result<Machine, Fail> {
    let path = cfg.state_dir.join("state");
    let bytes = fs::read(&path).map_err(|e| {
        Fail::no(format!(
            "this machine is in no network yet ({}: {e}): this command needs one. A machine \
             gets its network's roster from entry 0 (`k5net network start`, or `k5net network \
             cosign` on the signer host) or by joining (`k5net join`)",
            path.display()
        ))
    })?;
    let saved = k5node::files::read_state(p, &bytes).map_err(|_| {
        Fail::no(format!(
            "{}: not a state file this version reads (its version or checksum is wrong)",
            path.display()
        ))
    })?;
    Machine::restore(p, &saved, None).map_err(|why| {
        Fail::no(format!(
            "{}: the roster does not restore: {why:?}",
            path.display()
        ))
    })
}

/// The network a state directory's test-network mark names, if it has a well-formed
/// one.
pub fn test_network_mark(state_dir: &Path) -> Option<[u8; 32]> {
    let text = fs::read_to_string(state_dir.join(TEST_NETWORK_FILE)).ok()?;
    let id = text
        .trim_end_matches('\n')
        .strip_prefix("k5net test network ")?;
    hex::decode::<32>(id)
}

/// Writes the test-network mark for `network` (atomically, mode 0600).
pub fn write_test_network_mark(state_dir: &Path, network: &[u8; 32]) -> io::Result<()> {
    crate::node::disk::atomic_write(
        state_dir,
        TEST_NETWORK_FILE,
        format!("k5net test network {}\n", hex::encode(network)).as_bytes(),
    )
}

/// Refuses unless this machine's network is a test network: its state directory's mark
/// names the network its own roster is of. Asked before anything is shown or signed.
pub fn require_test_network(cfg: &Config, machine: &Machine) -> Result<(), Fail> {
    let network = machine.log().network_id();
    match test_network_mark(&cfg.state_dir) {
        Some(id) if id == network => Ok(()),
        found => Err(Fail::no(format!(
            "this tool signs with token key files, which is for the test network only, and \
             this machine's network {} is not marked as one ({}). A real network's approvals \
             are made on its approver devices. Nothing was shown or signed",
            short(&network),
            match found {
                Some(other) => format!(
                    "{} names network {}",
                    cfg.state_dir.join(TEST_NETWORK_FILE).display(),
                    short(&other)
                ),
                None => format!(
                    "no mark in {}",
                    cfg.state_dir.join(TEST_NETWORK_FILE).display()
                ),
            }
        ))),
    }
}

/// The system's generator, for the ML-DSA half of a hybrid signature (control §1: hedged).
pub struct Os;

impl k5control::sig::FreshBytes for Os {
    fn fill(&mut self, out: &mut [u8; 32]) {
        if crate::random::os_random(out).is_err() {
            // Nothing may be signed with bytes that are not fresh.
            std::process::abort();
        }
    }
}

/// A test-network token: an Ed25519 approval key (`alg 1`) read from a key file. Its
/// key is made from the file's seed as a hybrid pair's Ed25519 half is (control §1), and
/// it signs a digest as a token does: Ed25519 over the 32 bytes.
pub struct Token {
    /// The file it was read from.
    pub path: PathBuf,
    /// Its key record (control §1: `alg 1`, the key, `0x00`).
    pub record: [u8; KEY_RECORD_LEN],
    secret: HybridSecret,
}

impl Token {
    /// Reads a token key file: mode 0600 exactly, [`TOKEN_FILE_LEN`] bytes, the version
    /// byte [`TOKEN_FILE_VERSION`] and the seed.
    pub fn read<P: Provider>(p: &P, path: &Path) -> Result<Token, Fail> {
        use std::io::Read as _;
        let shown = path.display();
        let f = fs::File::open(path).map_err(|e| Fail::no(format!("{shown}: {e}")))?;
        let meta = f
            .metadata()
            .map_err(|e| Fail::no(format!("{shown}: {e}")))?;
        let mode = meta.permissions().mode() & 0o777;
        if mode != 0o600 {
            return Err(Fail::no(format!(
                "{shown}: mode {mode:o}; a token key file is mode 0600, its owner's alone"
            )));
        }
        let mut b = Zeroizing::new(Vec::with_capacity(TOKEN_FILE_LEN + 1));
        f.take(TOKEN_FILE_LEN as u64 + 1)
            .read_to_end(&mut b)
            .map_err(|e| Fail::no(format!("{shown}: {e}")))?;
        if b.len() != TOKEN_FILE_LEN || b[0] != TOKEN_FILE_VERSION {
            return Err(Fail::no(format!(
                "{shown}: not a test-network token key file ({TOKEN_FILE_LEN} bytes, the \
                 version byte 0x{TOKEN_FILE_VERSION:02x} and a 32-byte seed; `k5net network \
                 token` makes one)"
            )));
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&b[1..]);
        let secret = HybridSecret::from_seed(p, &seed)
            .map_err(|_| Fail::no(format!("{shown}: the seed made no key")))?;
        Ok(Token {
            path: path.to_path_buf(),
            record: token_record(&secret),
            secret,
        })
    }

    /// The token's signature over `digest`, checked under its own record before it is
    /// given out: a signature that does not verify is never used.
    pub fn sign(&self, digest: &[u8; 32]) -> Result<[u8; TOKEN_SIG_LEN], Fail> {
        let hybrid = self
            .secret
            .sign(b"", digest, Rnd::fresh(&mut Os))
            .map_err(|_| Fail::no(format!("{}: could not sign", self.path.display())))?;
        let mut sig = [0u8; TOKEN_SIG_LEN];
        sig.copy_from_slice(&hybrid[..TOKEN_SIG_LEN]);
        token_verify(&self.record, digest, &sig).map_err(|_| {
            Fail::no(format!(
                "{}: its signature does not verify under its own key record",
                self.path.display()
            ))
        })?;
        Ok(sig)
    }
}

impl std::fmt::Debug for Token {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The key record and the file only: never the key.
        f.debug_struct("Token")
            .field("path", &self.path)
            .field("record", &hex::encode(&self.record))
            .finish_non_exhaustive()
    }
}

fn token_record(secret: &HybridSecret) -> [u8; KEY_RECORD_LEN] {
    let mut record = [0u8; KEY_RECORD_LEN];
    record[0] = 1;
    record[1..33].copy_from_slice(&secret.public().ed);
    record
}

/// Makes a test-network token key file at `path` from the system's generator: created
/// new with mode 0600 (never one that is there), written and `fsync`ed. Its key record.
pub fn make_token<P: Provider>(p: &P, path: &Path) -> Result<[u8; KEY_RECORD_LEN], Fail> {
    let mut b = Zeroizing::new([0u8; TOKEN_FILE_LEN]);
    b[0] = TOKEN_FILE_VERSION;
    crate::random::os_random(&mut b[1..]).map_err(|e| Fail::no(format!("the generator: {e}")))?;
    let mut seed = Zeroizing::new([0u8; 32]);
    seed.copy_from_slice(&b[1..]);
    let secret = HybridSecret::from_seed(p, &seed).map_err(|_| Fail::no("the seed made no key"))?;
    write_new(path, &b[..], 0o600)?;
    Ok(token_record(&secret))
}

/// Writes a new file: created with `mode` (never one that is there), written and
/// `fsync`ed.
pub fn write_new(path: &Path, bytes: &[u8], mode: u32) -> Result<(), Fail> {
    let fail = |e: io::Error| Fail::no(format!("{}: {e}", path.display()));
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .map_err(|e| {
            if e.kind() == io::ErrorKind::AlreadyExists {
                Fail::no(format!(
                    "{} exists: a tool never writes over a file; name another or move it",
                    path.display()
                ))
            } else {
                fail(e)
            }
        })?;
    let written = f.write_all(bytes).and_then(|()| f.sync_all());
    if let Err(e) = written {
        drop(f);
        let _ = fs::remove_file(path);
        return Err(fail(e));
    }
    Ok(())
}

/// A 128-bit fingerprint, for a screen and a prompt: the first 16 bytes of
/// `HASH(label ‖ bytes)` (the provider's HASH), as 32 hex digits in eight groups of four.
/// `label` keeps fingerprints of different kinds of thing apart.
pub fn fp128<P: Provider>(p: &P, label: &[u8], bytes: &[u8]) -> String {
    let h = hex::encode(&p.hash(&[label, bytes])[..16]);
    (0..8)
        .map(|i| &h[4 * i..4 * i + 4])
        .collect::<Vec<_>>()
        .join(" ")
}

/// RFC 4648's base32 alphabet in lower case (control §1's enrolment fingerprint, as the
/// join line's, §9.2).
const BASE32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// The enrolment fingerprint of an approval key record (control §1, draft 117): the first
/// 16 bytes of `HASH("k5r enrol fp" ‖ network_id ‖ key record)`; `network_id` is 32
/// zero bytes at a network's birth.
pub fn enrol_fp<P: Provider>(
    p: &P,
    network_id: &[u8; 32],
    record: &[u8; KEY_RECORD_LEN],
) -> [u8; 16] {
    let h = p.hash(&[b"k5r enrol fp", network_id, record]);
    h[..16].try_into().expect("16 bytes")
}

/// An enrolment fingerprint as control §1 writes it: 26 characters of base32 (lower
/// case, no padding, the two spare bits of the last zero) in six groups of four and one
/// of two, with a hyphen between groups.
pub fn enrol_text(fp: &[u8; 16]) -> String {
    let mut bits = 0u32;
    let mut n = 0u32;
    let mut chars = Vec::with_capacity(26);
    for b in fp {
        bits = (bits << 8) | u32::from(*b);
        n += 8;
        while n >= 5 {
            n -= 5;
            chars.push(BASE32[((bits >> n) & 31) as usize]);
        }
    }
    // 128 bits: 25 whole characters and 3 bits left, written with two zero bits after.
    chars.push(BASE32[((bits << (5 - n)) & 31) as usize]);
    let s = String::from_utf8(chars).expect("ASCII");
    s.as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).expect("ASCII"))
        .collect::<Vec<_>>()
        .join("-")
}

/// A fingerprint as a person typed it: either case, spaces and hyphens anywhere left out;
/// then exactly 26 characters of the alphabet, the two spare bits zero. `None` for
/// anything else: it is not a fingerprint, refused before anything is compared.
pub fn read_enrol(typed: &str) -> Option<[u8; 16]> {
    let chars: Vec<u8> = typed
        .bytes()
        .filter(|b| *b != b' ' && *b != b'-')
        .map(|b| b.to_ascii_lowercase())
        .collect();
    if chars.len() != 26 {
        return None;
    }
    let mut out = [0u8; 16];
    let (mut bits, mut n, mut i) = (0u32, 0u32, 0usize);
    for (k, c) in chars.iter().enumerate() {
        let v = BASE32.iter().position(|a| a == c)? as u32;
        if k == 25 {
            // The last character: three bits of the value, then two spare bits, zero.
            if v & 3 != 0 {
                return None;
            }
            bits = (bits << 3) | (v >> 2);
            n += 3;
        } else {
            bits = (bits << 5) | v;
            n += 5;
        }
        while n >= 8 {
            n -= 8;
            out[i] = (bits >> n) as u8;
            i += 1;
        }
    }
    (i == 16 && n == 0).then_some(out)
}

/// An approval key's fingerprint, on every screen and prompt: **always the one it was
/// enrolled under, one fixed string for the key's life.** For a key listed at a network's
/// birth (every key today) that is [`enrol_fp`] with 32 zero bytes, as `k5net approver
/// enroll` shows it; for a key a re-root lists it is the fingerprint under that
/// network's id ([`key_fp_under`]), and the re-root tool (a later job) keeps that string
/// for it from then on.
pub fn key_fp<P: Provider>(p: &P, record: &[u8; KEY_RECORD_LEN]) -> String {
    key_fp_under(p, &[0; 32], record)
}

/// An approval key's fingerprint under the `network_id` it was enrolled under (32 zero
/// bytes at a birth; the network's id for a key a re-root lists).
pub fn key_fp_under<P: Provider>(
    p: &P,
    network_id: &[u8; 32],
    record: &[u8; KEY_RECORD_LEN],
) -> String {
    enrol_text(&enrol_fp(p, network_id, record))
}

/// An approval key's fingerprint as this machine's roster lists it: the one it was
/// enrolled under, for the key's life ([`key_fp`]). A key entry 0 lists was enrolled
/// under 32 zero bytes; a key a re-root listed, or one that is in no state yet (a re-root
/// adds it), under the network's id.
pub fn listed_key_fp<P: Provider>(
    p: &P,
    log: &k5roster::log::Log,
    record: &[u8; KEY_RECORD_LEN],
) -> String {
    let network = log.network_id();
    match log.key_added_by(p, record) {
        Some(id) if id == network => key_fp(p, record),
        _ => key_fp_under(p, &network, record),
    }
}

/// The enrolment fingerprint's bytes a key is listed under ([`listed_key_fp`]).
pub fn listed_key_fp_bytes<P: Provider>(
    p: &P,
    log: &k5roster::log::Log,
    record: &[u8; KEY_RECORD_LEN],
) -> [u8; 16] {
    let network = log.network_id();
    match log.key_added_by(p, record) {
        Some(id) if id == network => enrol_fp(p, &[0; 32], record),
        _ => enrol_fp(p, &network, record),
    }
}

/// A hybrid key's fingerprint (a signer key, the standby key, a device key): of both
/// halves, the Ed25519 key then the ML-DSA-65 key.
pub fn hybrid_fp<P: Provider>(p: &P, k: &k5control::state::HybridPublic) -> String {
    let mut b = k.ed.to_vec();
    b.extend_from_slice(&k.mldsa[..]);
    fp128(p, b"k5net hybrid key", &b)
}

/// A member record's fingerprint: of the whole record (control §3.3), its static keys,
/// counter and suites among them.
pub fn member_fp<P: Provider>(p: &P, m: &k5control::state::Member) -> String {
    let (_, b) = k5control::entry::Change::AddMember(Box::new(m.clone())).encode();
    fp128(p, b"k5net member record", &b)
}

/// A hub record's fingerprint: of the whole record (control §3.4).
pub fn hub_fp<P: Provider>(p: &P, h: &k5control::state::Hub) -> String {
    let (_, b) = k5control::entry::Change::SetHub(Box::new(h.clone())).encode();
    fp128(p, b"k5net hub record", &b)
}

/// The access rules' fingerprint: of the whole policy block (control §3.6: the count,
/// then every rule in order).
pub fn rules_fp<P: Provider>(p: &P, rules: &[k5control::state::Rule]) -> String {
    let (_, b) = k5control::entry::Change::SetRules(rules.to_vec()).encode();
    fp128(p, b"k5net rules", &b)
}

/// The first 8 hex digits of an id.
pub fn short(id: &[u8]) -> String {
    hex::encode(&id[..id.len().min(4)])
}

/// A name as the state holds it (zero-padded) in text.
pub fn name_text(name: &[u8; 32]) -> String {
    String::from_utf8_lossy(&name[..name.iter().position(|b| *b == 0).unwrap_or(32)]).into()
}

/// A name in the state's form, if it is one (control §3.3: 1 to 32 of lower-case letters,
/// digits and hyphens).
pub fn state_name(text: &str) -> Option<[u8; 32]> {
    let ok = !text.is_empty()
        && text.len() <= 32
        && text
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    ok.then(|| {
        let mut n = [0u8; 32];
        n[..text.len()].copy_from_slice(text.as_bytes());
        n
    })
}

/// A member role's name (control §3.3).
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

/// A member role by its name or number.
pub fn role_of(text: &str) -> Option<u8> {
    Some(match text {
        "admin" | "1" => 1,
        "server" | "2" => 2,
        "mini" | "3" => 3,
        "laptop" | "4" => 4,
        "signer" | "5" => 5,
        _ => return None,
    })
}

/// The name of a member or hub of `state`, for a screen.
pub fn who_text(state: &State, id: &[u8; 16]) -> String {
    if let Some(m) = state.members.iter().find(|m| &m.peer_id == id) {
        format!(
            "{} ({}, peer {})",
            name_text(&m.name),
            role_name(m.role),
            short(id)
        )
    } else if state.hubs.iter().any(|h| &h.peer_id == id) {
        format!("hub {}", short(id))
    } else {
        format!("peer {} (not listed)", short(id))
    }
}

/// How many token approvals control §2.3 requires for `change` at a parent with `state`
/// (the state AT THE PARENT, never the one the entry makes); `None` for a change no
/// token approves here (a binding: its machine's own signature; a birth or a re-root).
pub fn tokens_needed(state: &State, change: &k5control::entry::Change) -> Option<usize> {
    use k5control::entry::Change;
    let routine = usize::from(state.policy.routine_need);
    Some(match change {
        Change::AddMember(_) | Change::SetRules(_) | Change::SetLeases(_) => routine,
        Change::Remove(id) => {
            let hub = state.hubs.iter().any(|h| &h.peer_id == id);
            let guarded = state
                .members
                .iter()
                .any(|m| &m.peer_id == id && matches!(m.role, 1 | 5));
            if hub || guarded {
                2
            } else {
                usize::from(state.policy.remove_need)
            }
        }
        Change::ReplaceMemberKey(..)
        | Change::ReplaceHubKey(..)
        | Change::SetHub(_)
        | Change::Reinstate(_) => 2,
        Change::Binding { .. } | Change::Birth(_) | Change::Reroot { .. } => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let mut n = [0u8; 4];
        crate::random::os_random(&mut n).unwrap();
        let d = std::env::temp_dir().join(format!("k5tools-{name}-{}", hex::encode(&n)));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_token_file_is_made_new_read_back_and_signs_what_verifies() {
        let p = k5p_crypto::RustCrypto;
        let d = scratch("token");
        let path = d.join("t1");
        let record = make_token(&p, &path).unwrap();
        assert_eq!(record[0], 1);
        assert_eq!(record[33], 0);
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // Never over a file that is there.
        let again = make_token(&p, &path).unwrap_err();
        assert!(again.msg.contains("exists"), "{}", again.msg);
        let t = Token::read(&p, &path).unwrap();
        assert_eq!(t.record, record);
        let digest = [7u8; 32];
        let sig = t.sign(&digest).unwrap();
        token_verify(&record, &digest, &sig).unwrap();
        assert!(token_verify(&record, &[8u8; 32], &sig).is_err());
        // Another mode, another version byte, another length: refused.
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(Token::read(&p, &path).unwrap_err().msg.contains("0600"));
        let device_like = d.join("device-like");
        let mut b = [1u8; 33];
        b[0] = 1;
        write_new(&device_like, &b, 0o600).unwrap();
        assert!(
            Token::read(&p, &device_like)
                .unwrap_err()
                .msg
                .contains("not a test-network token key file")
        );
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn the_mark_names_one_network() {
        let d = scratch("mark");
        assert_eq!(test_network_mark(&d), None);
        write_test_network_mark(&d, &[0xab; 32]).unwrap();
        assert_eq!(test_network_mark(&d), Some([0xab; 32]));
        fs::write(d.join(TEST_NETWORK_FILE), "k5net test network zz\n").unwrap();
        assert_eq!(test_network_mark(&d), None);
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn options_and_names() {
        let args: Vec<String> = ["a", "--token", "x", "--token", "y", "--yes", "b"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let o = Opts::parse(&args, &["token"], &["yes"]).unwrap();
        assert_eq!(o.words, ["a", "b"]);
        assert_eq!(o.all("token"), ["x", "y"]);
        assert!(o.has("yes"));
        assert!(o.one("token").is_err());
        assert!(Opts::parse(&["--nope".to_string()], &[], &[]).is_err());
        assert!(state_name("guest-1").is_some());
        assert!(state_name("Guest").is_none());
        assert!(state_name("").is_none());
        assert!(state_name(&"a".repeat(33)).is_none());
        assert_eq!(role_of("mini"), Some(3));
        assert_eq!(role_of("hub"), None);
    }
}
