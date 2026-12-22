//! The machine's own key, and the pair keys it shares with its peers: made on first start,
//! kept in one file only its owner can read.
//!
//! The file holds the static X25519 secret, the seed of the static ML-KEM key pair, the
//! machine's `peer_id`, (version 2) each peer's stored pair keys (K5P §8.3: the current
//! and the previous), and (version 3) each peer's hint (Paths §9), as lines:
//!
//! ```text
//! k5net-key 3
//! peer_id <32 hex digits>
//! static <64 hex digits>
//! kem_seed <128 hex digits>
//! pair <the peer's peer_id, 32 hex digits> current <64 hex digits>
//! pair <the peer's peer_id, 32 hex digits> previous <64 hex digits>
//! hint <the peer's peer_id, 32 hex digits> <IP, 32 hex digits> <port> <kind> <written>
//! ```
//!
//! **The next keys** (version 4; control §3.4, draft 133; interface v2.19): while a
//! rotation of this machine's static keys is pending, the new X25519 secret and the seed
//! of the new ML-KEM key pair are kept beside the current ones, as two lines after
//! `kem_seed`:
//!
//! ```text
//! k5net-key 4
//! peer_id ...
//! static ...
//! kem_seed ...
//! next_static <64 hex digits>
//! next_kem_seed <128 hex digits>
//! pair ...
//! ```
//!
//! A file is written as version 4 only while it holds them, and as version 3 otherwise,
//! so a file with no rotation pending stays readable by a daemon of the version before.
//! Made here from the kernel's randomness ([`KeyFile::begin_rotation`]); they become the
//! current keys when the binding is applied ([`KeyFile::promote`]), and are erased by a
//! rewrite when the operator withdraws the rotation ([`KeyFile::withdraw_rotation`]).
//!
//! **The hint** (Paths §9, job 72): the direct address this machine last had Validated
//! for lane 0 of the peer, as the path manager gives it (`Wire::Hint`). Its IP in the
//! 16-byte form (IPv4 mapped), its port in decimal, its kind (`1` host, `2` reflexive, the
//! wire's bytes), and when it was written, in seconds since the Unix epoch: "its age
//! counts from the last moment that path was Validated", and the path manager writes it
//! at those moments, so its age after a restart is the time since it was written. It is
//! kept "in the machine's key store with the same protection as its keys": this file. It
//! goes with the peer's pair keys when the peer leaves the roster ([`KeyFile::forget`],
//! [`KeyFile::keep_only`]). A version 2 file (no hints) is read and rewritten as
//! version 3; a daemon of an earlier version refuses a version 3 file.
//!
//! - **Made here, from the kernel's randomness** ([`crate::random::os_random`]), the first
//!   time a machine starts, and never copied from anywhere.
//! - **Mode 0600**, created with that mode (never created first and narrowed after). A
//!   file that the group or others may read is refused at load.
//! - **Never in argv, the environment or a log.** Nothing here prints it, and its `Debug`
//!   shows the `peer_id` and the peers with pair keys only.
//! - **A line that does not parse refuses the whole file** (a damaged key file is not
//!   guessed at), as does a second line for the same peer and key.
//!
//! **The pair keys**. On every `Event::KeysChanged` the
//! daemon asks the endpoint for that peer's stored keys (`Endpoint::stored_keys`) and the
//! WHOLE file is written again ([`save`]): `key.new` is made with mode 0600 and
//! `O_EXCL` (a leftover from a crash is removed first), written, `fsync`ed, renamed over
//! `key`, and the directory `fsync`ed. A reader sees the old file or the new one, never a
//! part of either; the static key's lines are copied through unchanged, so a write that
//! fails leaves the old file, static key included. At start-up each `pair` line becomes a
//! key read from disk (`StoredKey::loaded`: no age, so K5P §8.4 refreshes it at the first
//! session) in that peer's store. A peer that leaves the roster has its lines removed by
//! a rewrite at once ([`KeyFile::keep_only`]). A version 1 file (no `pair` lines) is read
//! and rewritten as version 2.
//!
//! The old file's blocks are not wiped by a rename: what a filesystem keeps (snapshots, a
//! journal) is beyond this file, as it always was for the static key. A restored backup
//! brings back old pair keys; the peer no longer holds them, the handshake is restricted,
//! and K5P draft 36 recovers it.
//!
//! **`peer_id`.** `spec/k5p-v1.md` §2 derives it from the device signing keys: a machine
//! with a control plane makes its key with that `peer_id` ([`load_or_create_as`]) and
//! refuses a key file that holds another. Without one (development, static peers) it is 16
//! random bytes, made with the key.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use k5p_crypto::{KEM_EK_LEN, KemKeyPair, Provider, Zeroizing};

use crate::hex;
use crate::random::os_random;

/// The file's name in the state directory.
pub const FILE: &str = "key";
/// The name a new file is written under before it is renamed over [`FILE`].
pub const NEW_FILE: &str = "key.new";
const MAGIC_V1: &str = "k5net-key 1";
const MAGIC_V2: &str = "k5net-key 2";
const MAGIC: &str = "k5net-key 3";
const MAGIC_V4: &str = "k5net-key 4";
/// The version written.
pub const VERSION: u8 = 3;
/// The most `pair` lines a file may hold: two for each of this many peers (a guard against
/// a file that grows without end, far above any roster).
pub const MAX_PAIRS: usize = 4_096;

/// The pair keys stored for one peer (K5P §8.3), as the file keeps them.
#[derive(Default)]
pub struct PairKeys {
    /// The current key.
    pub current: Option<Zeroizing<[u8; 32]>>,
    /// The previous key.
    pub previous: Option<Zeroizing<[u8; 32]>>,
}

impl PairKeys {
    /// Whether neither key is kept.
    pub fn is_empty(&self) -> bool {
        self.current.is_none() && self.previous.is_none()
    }
}

impl Clone for PairKeys {
    fn clone(&self) -> Self {
        PairKeys {
            current: self.current.as_ref().map(|k| Zeroizing::new(**k)),
            previous: self.previous.as_ref().map(|k| Zeroizing::new(**k)),
        }
    }
}

/// A peer's hint as the file keeps it (Paths §9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoredHint {
    /// The IP, IPv4 mapped.
    pub ip: [u8; 16],
    /// The port.
    pub port: u16,
    /// The kind of path it was: 1 host, 2 reflexive.
    pub kind: u8,
    /// When it was written, in seconds since the Unix epoch.
    pub written: u64,
}

/// A pending rotation's new static keys (version 4). Erased when dropped.
#[derive(Clone)]
pub struct NextKeys {
    /// The new static X25519 secret key.
    pub static_secret: Zeroizing<[u8; 32]>,
    /// The seed of the new static ML-KEM key pair.
    pub kem_seed: Zeroizing<[u8; 64]>,
}

impl NextKeys {
    /// New keys from the kernel's randomness.
    pub fn generate() -> io::Result<NextKeys> {
        let mut k = NextKeys {
            static_secret: Zeroizing::new([0; 32]),
            kem_seed: Zeroizing::new([0; 64]),
        };
        os_random(&mut k.static_secret[..])?;
        os_random(&mut k.kem_seed[..])?;
        Ok(k)
    }

    /// The new static X25519 public key.
    pub fn static_public<P: Provider>(&self, p: &P) -> [u8; 32] {
        p.dh_public(&self.static_secret)
    }

    /// The new static ML-KEM key pair.
    pub fn kem<P: Provider>(&self, p: &P) -> KemKeyPair {
        p.kem_keygen(&self.kem_seed)
    }
}

/// The machine's own key, and the pair keys stored for its peers.
pub struct NodeKey {
    /// Its `peer_id`.
    pub peer_id: [u8; 16],
    /// Its static X25519 secret key.
    pub static_secret: Zeroizing<[u8; 32]>,
    /// The seed of its static ML-KEM key pair.
    pub kem_seed: Zeroizing<[u8; 64]>,
    /// Each peer's stored pair keys, by `peer_id` (version 2; none in a version 1 file).
    pub pairs: BTreeMap<[u8; 16], PairKeys>,
    /// Each peer's hint, by `peer_id` (version 3; none before).
    pub hints: BTreeMap<[u8; 16], StoredHint>,
    /// A pending rotation's new keys (version 4).
    pub next: Option<NextKeys>,
    /// The version of the file it was read from ([`VERSION`] for a key made here).
    pub version: u8,
}

impl std::fmt::Debug for NodeKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let peers: Vec<String> = self.pairs.keys().map(|p| hex::encode(p)).collect();
        f.debug_struct("NodeKey")
            .field("peer_id", &hex::encode(&self.peer_id))
            .field("pair_keys_for", &peers)
            .field("hints", &self.hints.len())
            .field("rotation_pending", &self.next.is_some())
            .finish_non_exhaustive()
    }
}

impl NodeKey {
    /// A new key from the kernel's randomness.
    pub fn generate() -> io::Result<NodeKey> {
        let mut k = NodeKey {
            peer_id: [0; 16],
            static_secret: Zeroizing::new([0; 32]),
            kem_seed: Zeroizing::new([0; 64]),
            pairs: BTreeMap::new(),
            hints: BTreeMap::new(),
            next: None,
            version: VERSION,
        };
        os_random(&mut k.peer_id)?;
        os_random(&mut k.static_secret[..])?;
        os_random(&mut k.kem_seed[..])?;
        Ok(k)
    }

    /// The static X25519 public key.
    pub fn static_public<P: Provider>(&self, p: &P) -> [u8; 32] {
        p.dh_public(&self.static_secret)
    }

    /// The static ML-KEM key pair.
    pub fn kem<P: Provider>(&self, p: &P) -> KemKeyPair {
        p.kem_keygen(&self.kem_seed)
    }

    /// The public half, as one line of a peer file, with `endpoint` and `inner` (the
    /// addresses the machine is reached at) filled in by the caller.
    pub fn public_line<P: Provider>(&self, p: &P) -> String {
        let ek: [u8; KEM_EK_LEN] = self.kem(p).ek;
        format!(
            "peer id={} key={} kem={}",
            hex::encode(&self.peer_id),
            hex::encode(&self.static_public(p)),
            hex::encode(&ek)
        )
    }

    /// The pair keys stored for `peer`, if any.
    pub fn pair(&self, peer: &[u8; 16]) -> Option<&PairKeys> {
        self.pairs.get(peer).filter(|k| !k.is_empty())
    }

    /// Sets the pair keys stored for `peer` (none: its lines go). True if that changed
    /// what the file holds.
    pub fn set_pair(&mut self, peer: [u8; 16], keys: PairKeys) -> bool {
        let same = |a: &Option<Zeroizing<[u8; 32]>>, b: &Option<Zeroizing<[u8; 32]>>| match (a, b) {
            (None, None) => true,
            (Some(x), Some(y)) => **x == **y,
            _ => false,
        };
        let changed = match self.pairs.get(&peer) {
            Some(old) => !same(&old.current, &keys.current) || !same(&old.previous, &keys.previous),
            None => !keys.is_empty(),
        };
        if keys.is_empty() {
            self.pairs.remove(&peer);
        } else {
            self.pairs.insert(peer, keys);
        }
        changed
    }

    /// The hint kept for `peer`, if any.
    pub fn hint(&self, peer: &[u8; 16]) -> Option<StoredHint> {
        self.hints.get(peer).copied()
    }

    /// Sets the hint kept for `peer` (none: its line goes). True if that changed what the
    /// file holds.
    pub fn set_hint(&mut self, peer: [u8; 16], hint: Option<StoredHint>) -> bool {
        match hint {
            Some(h) => self.hints.insert(peer, h) != Some(h),
            None => self.hints.remove(&peer).is_some(),
        }
    }

    /// The file's text, always version 3: the static key's lines, then each peer's pair
    /// keys in the order of its `peer_id`, current before previous, then each peer's hint
    /// in that order.
    fn to_text(&self) -> Zeroizing<String> {
        let mut t = Zeroizing::new(format!(
            "{}\npeer_id {}\nstatic {}\nkem_seed {}\n",
            if self.next.is_some() { MAGIC_V4 } else { MAGIC },
            hex::encode(&self.peer_id),
            *Zeroizing::new(hex::encode(&self.static_secret[..])),
            *Zeroizing::new(hex::encode(&self.kem_seed[..])),
        ));
        if let Some(next) = &self.next {
            t.push_str("next_static ");
            t.push_str(&Zeroizing::new(hex::encode(&next.static_secret[..])));
            t.push_str("\nnext_kem_seed ");
            t.push_str(&Zeroizing::new(hex::encode(&next.kem_seed[..])));
            t.push('\n');
        }
        for (peer, k) in &self.pairs {
            for (name, key) in [("current", &k.current), ("previous", &k.previous)] {
                if let Some(key) = key {
                    t.push_str("pair ");
                    t.push_str(&hex::encode(peer));
                    t.push(' ');
                    t.push_str(name);
                    t.push(' ');
                    t.push_str(&Zeroizing::new(hex::encode(&key[..])));
                    t.push('\n');
                }
            }
        }
        for (peer, h) in &self.hints {
            t.push_str(&format!(
                "hint {} {} {} {} {}\n",
                hex::encode(peer),
                hex::encode(&h.ip),
                h.port,
                h.kind,
                h.written
            ));
        }
        t
    }

    fn from_text(text: &str) -> Option<NodeKey> {
        let mut lines = text.lines();
        let version = match lines.next()? {
            MAGIC_V1 => 1,
            MAGIC_V2 => 2,
            MAGIC => 3,
            MAGIC_V4 => 4,
            _ => return None,
        };
        let mut field = |name: &str| {
            let line = lines.next()?;
            let (k, v) = line.split_once(' ')?;
            (k == name).then_some(v)
        };
        let peer_id = hex::decode::<16>(field("peer_id")?)?;
        let static_secret = Zeroizing::new(hex::decode::<32>(field("static")?)?);
        let kem_seed = Zeroizing::new(hex::decode::<64>(field("kem_seed")?)?);
        // Version 4, and only version 4: the next keys, both.
        let next = if version == 4 {
            Some(NextKeys {
                static_secret: Zeroizing::new(hex::decode::<32>(field("next_static")?)?),
                kem_seed: Zeroizing::new(hex::decode::<64>(field("next_kem_seed")?)?),
            })
        } else {
            None
        };
        let mut pairs: BTreeMap<[u8; 16], PairKeys> = BTreeMap::new();
        let mut hints: BTreeMap<[u8; 16], StoredHint> = BTreeMap::new();
        let mut n = 0;
        for line in lines {
            // Version 1 has nothing after the static key.
            if version == 1 {
                return None;
            }
            // Version 3: a hint, after every pair line.
            if let Some(rest) = line.strip_prefix("hint ") {
                if version < 3 {
                    return None;
                }
                let (peer, h) = parse_hint(rest)?;
                if peer == peer_id || hints.len() >= MAX_PAIRS || hints.insert(peer, h).is_some() {
                    return None;
                }
                continue;
            }
            if !hints.is_empty() {
                return None;
            }
            let mut w = line.split(' ');
            let (Some("pair"), Some(peer), Some(which), Some(key), None) =
                (w.next(), w.next(), w.next(), w.next(), w.next())
            else {
                return None;
            };
            let peer = hex::decode::<16>(peer)?;
            let key = Zeroizing::new(hex::decode::<32>(key)?);
            n += 1;
            if n > 2 * MAX_PAIRS || peer == peer_id {
                return None;
            }
            let e = pairs.entry(peer).or_default();
            let slot = match which {
                "current" => &mut e.current,
                "previous" => &mut e.previous,
                _ => return None,
            };
            if slot.is_some() {
                return None;
            }
            *slot = Some(key);
        }
        Some(NodeKey {
            peer_id,
            static_secret,
            kem_seed,
            pairs,
            hints,
            next,
            version,
        })
    }

    /// The version this key is written as: 4 while it holds next keys, else 3.
    pub fn written_version(&self) -> u8 {
        if self.next.is_some() { 4 } else { VERSION }
    }
}

/// A `hint` line's fields after `hint `: the peer, the IP (32 hex digits), the port and
/// the kind (decimal; a kind 1 or 2), and when it was written (decimal seconds). Strict:
/// a number with a sign or a leading zero is refused, as a damaged line.
fn parse_hint(rest: &str) -> Option<([u8; 16], StoredHint)> {
    let mut w = rest.split(' ');
    let (Some(peer), Some(ip), Some(port), Some(kind), Some(written), None) =
        (w.next(), w.next(), w.next(), w.next(), w.next(), w.next())
    else {
        return None;
    };
    fn number<T: std::str::FromStr>(s: &str) -> Option<T> {
        let plain = !s.is_empty()
            && s.bytes().all(|b| b.is_ascii_digit())
            && (s == "0" || !s.starts_with('0'));
        if plain { s.parse().ok() } else { None }
    }
    let kind: u8 = number(kind)?;
    if !matches!(kind, 1 | 2) {
        return None;
    }
    Some((
        hex::decode::<16>(peer)?,
        StoredHint {
            ip: hex::decode::<16>(ip)?,
            port: number(port)?,
            kind,
            written: number(written)?,
        },
    ))
}

/// Where the key file is in `dir`.
pub fn path(dir: &Path) -> PathBuf {
    dir.join(FILE)
}

/// The key in `dir`, made and written there (the directory 0700, the file 0600) if
/// there is none. A file that is malformed, or that the group or others may read, is an
/// error: it is never replaced. A version 1 file is read as it is ([`NodeKey::version`]
/// says so); the daemon rewrites it as version 2 at start-up ([`save`]).
pub fn load_or_create(dir: &Path) -> io::Result<NodeKey> {
    make(dir, None)
}

/// [`load_or_create`] for a machine with a control plane, whose `peer_id` comes from its
/// device key (K5P §2; `node::run::device_peer_id`): a key made here carries that
/// `peer_id`, and a key file that holds another one is refused (which is right is a
/// person's to say).
pub fn load_or_create_as(dir: &Path, peer_id: [u8; 16]) -> io::Result<NodeKey> {
    make(dir, Some(peer_id))
}

fn make(dir: &Path, peer_id: Option<[u8; 16]>) -> io::Result<NodeKey> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    let file = path(dir);
    match load(&file) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Ok(k) if peer_id.is_some_and(|id| id != k.peer_id) => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "{}: its peer_id is not the one the device key gives",
                    file.display()
                ),
            ));
        }
        r => return r,
    }
    let mut key = NodeKey::generate()?;
    if let Some(id) = peer_id {
        key.peer_id = id;
    }
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&file)?;
    f.write_all(key.to_text().as_bytes())?;
    f.sync_all()?;
    Ok(key)
}

/// The key in `file`.
pub fn load(file: &Path) -> io::Result<NodeKey> {
    let mut f = OpenOptions::new().read(true).open(file)?;
    let mode = f.metadata()?.permissions().mode();
    if mode & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "{}: mode {:o}; the key file must be readable by its owner only (0600)",
                file.display(),
                mode & 0o777
            ),
        ));
    }
    let mut text = Zeroizing::new(String::new());
    f.read_to_string(&mut text)?;
    NodeKey::from_text(&text).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{}: not a k5net key file", file.display()),
        )
    })
}

/// Writes `key` (its static key and every pair key) to `dir`'s key file, whole and
/// atomically: `key.new` is made with mode 0600 and `O_EXCL` (a leftover from a crash is
/// removed first), written and `fsync`ed, renamed over `key`, and the directory
/// `fsync`ed. On an error the old file is as it was.
pub fn save(dir: &Path, key: &NodeKey) -> io::Result<()> {
    stage(dir, key)?;
    commit(dir)
}

/// The first half of [`save`]: `key.new` written and `fsync`ed, not yet renamed. A crash
/// here leaves the old file whole, and the next [`save`] removes this one.
pub fn stage(dir: &Path, key: &NodeKey) -> io::Result<()> {
    let new = dir.join(NEW_FILE);
    match fs::remove_file(&new) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&new)?;
    f.write_all(key.to_text().as_bytes())?;
    f.sync_all()
}

/// The second half of [`save`]: `key.new` renamed over `key`, and the directory
/// `fsync`ed so the rename itself is on disk.
pub fn commit(dir: &Path) -> io::Result<()> {
    fs::rename(dir.join(NEW_FILE), path(dir))?;
    fs::File::open(dir)?.sync_all()
}

/// The key file as the daemon keeps it: the key it was read as, kept up to date with the
/// endpoint's stored pair keys, and written whole at each change ([`save`]).
pub struct KeyFile {
    dir: PathBuf,
    key: NodeKey,
    /// The peers the control plane forgot (`Forget`) and has not admitted again: their
    /// pair keys are refused ([`KeyFile::set_pair`]), so a lane that took a peer's changed
    /// keys before its `Forget` can't write them back after the `Forget` removed them.
    forgotten: BTreeSet<[u8; 16]>,
    /// Writes that failed (each logged): the file then holds the last that succeeded.
    pub failed: u64,
    /// Writes made.
    pub written: u64,
}

impl KeyFile {
    /// The key file of `dir`, as `key` was read from it.
    pub fn new(dir: &Path, key: NodeKey) -> KeyFile {
        KeyFile {
            dir: dir.to_path_buf(),
            key,
            forgotten: BTreeSet::new(),
            failed: 0,
            written: 0,
        }
    }

    /// The key as last written.
    pub fn key(&self) -> &NodeKey {
        &self.key
    }

    /// The pair keys of `peer` changed to `keys` (`Endpoint::stored_keys`, on
    /// `Event::KeysChanged`): the file is written again if that changes what it holds.
    /// Refused, with nothing written, for a peer forgotten and not admitted since
    /// ([`KeyFile::forget`]): a `Forget`'s removal is final.
    pub fn set_pair(&mut self, peer: [u8; 16], keys: PairKeys) -> io::Result<bool> {
        if self.forgotten.contains(&peer) {
            return Ok(false);
        }
        if !self.key.set_pair(peer, keys) {
            return Ok(false);
        }
        self.write().map(|()| true)
    }

    /// The hint of `peer` changed to `hint` (`Wire::Hint`; none: erased): the file is
    /// written again if that changes what it holds. Refused, with nothing written, for a
    /// peer forgotten and not admitted since, as pair keys are.
    pub fn set_hint(&mut self, peer: [u8; 16], hint: Option<StoredHint>) -> io::Result<bool> {
        if self.forgotten.contains(&peer) || peer == self.key.peer_id {
            return Ok(false);
        }
        if !self.key.set_hint(peer, hint) {
            return Ok(false);
        }
        self.write().map(|()| true)
    }

    /// True if `peer` was forgotten and not admitted since: its pair keys are refused.
    pub fn is_forgotten(&self, peer: &[u8; 16]) -> bool {
        self.forgotten.contains(peer)
    }

    /// The control plane's `Forget` of `peer`: its lines are removed by a rewrite at once,
    /// and its pair keys are refused from now on, until [`KeyFile::admit`]. Returns
    /// whether it wrote.
    pub fn forget(&mut self, peer: [u8; 16]) -> io::Result<bool> {
        self.forgotten.insert(peer);
        let pairs = self.key.pairs.remove(&peer).is_some();
        let hint = self.key.hints.remove(&peer).is_some();
        if !pairs && !hint {
            return Ok(false);
        }
        self.write().map(|()| true)
    }

    /// The control plane's `Admit` of `peer`: if it was forgotten, its pair keys are
    /// taken again.
    pub fn admit(&mut self, peer: &[u8; 16]) {
        self.forgotten.remove(peer);
    }

    /// Keeps the pair keys and hints of the peers in `roster` only: a peer that left it
    /// has its lines removed by a rewrite at once. A file of an earlier version is
    /// rewritten as the current one here too. Returns whether it wrote.
    pub fn keep_only(&mut self, roster: &[[u8; 16]]) -> io::Result<bool> {
        let before = (self.key.pairs.len(), self.key.hints.len());
        self.key.pairs.retain(|p, _| roster.contains(p));
        self.key.hints.retain(|p, _| roster.contains(p));
        if (self.key.pairs.len(), self.key.hints.len()) == before
            && self.key.version == self.key.written_version()
        {
            return Ok(false);
        }
        self.write().map(|()| true)
    }

    /// A rotation begins: new static keys are made here and written beside the current
    /// ones before anything else learns of them. Refused if one is pending already.
    pub fn begin_rotation(&mut self) -> io::Result<()> {
        if self.key.next.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "a rotation is pending: one at a time",
            ));
        }
        self.key.next = Some(NextKeys::generate()?);
        if let Err(e) = self.write() {
            self.key.next = None;
            return Err(e);
        }
        Ok(())
    }

    /// This machine's device key is replaced (control §3.4, change `0x04`): the file is
    /// written again with the new `peer_id`, its static keys, and nothing else: pair keys
    /// and hints start again, and a pending rotation ended with the old `peer_id`.
    pub fn replace_identity(&mut self, peer_id: [u8; 16]) -> io::Result<()> {
        self.key.peer_id = peer_id;
        self.key.pairs.clear();
        self.key.hints.clear();
        self.key.next = None;
        self.forgotten.clear();
        self.write()
    }

    /// The pending rotation is withdrawn: its keys are erased by a rewrite. Returns
    /// whether there was one. A rewrite that fails does not put them back (review H3):
    /// they are out of what this holds, so no rotation is pending and a new one can
    /// begin, and the file on the disk keeps them until its next write, which leaves
    /// them out (or a start erases them: `node::run`, next keys no binding names).
    pub fn withdraw_rotation(&mut self) -> io::Result<bool> {
        if self.key.next.take().is_none() {
            return Ok(false);
        }
        self.write().map(|()| true)
    }

    /// The binding naming the static public key `s` is applied: if the next keys are
    /// those, they become the current ones (the old secret is no longer on the disk:
    /// control §3.4 keeps it in memory only). Returns whether they were.
    pub fn promote<P: Provider>(&mut self, p: &P, s: &[u8; 32]) -> io::Result<bool> {
        if self.key.next.as_ref().map(|n| n.static_public(p)) != Some(*s) {
            return Ok(false);
        }
        let next = self.key.next.take().expect("checked above");
        let old = (
            core::mem::replace(
                &mut self.key.static_secret,
                Zeroizing::new(*next.static_secret),
            ),
            core::mem::replace(&mut self.key.kem_seed, Zeroizing::new(*next.kem_seed)),
        );
        if let Err(e) = self.write() {
            self.key.next = Some(NextKeys {
                static_secret: core::mem::replace(&mut self.key.static_secret, old.0),
                kem_seed: core::mem::replace(&mut self.key.kem_seed, old.1),
            });
            return Err(e);
        }
        Ok(true)
    }

    fn write(&mut self) -> io::Result<()> {
        match save(&self.dir, &self.key) {
            Ok(()) => {
                self.key.version = self.key.written_version();
                self.written += 1;
                Ok(())
            }
            Err(e) => {
                self.failed += 1;
                Err(e)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use k5p_crypto::RustCrypto;

    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let mut n = [0u8; 8];
        os_random(&mut n).unwrap();
        std::env::temp_dir().join(format!("k5net-test-{name}-{}", hex::encode(&n)))
    }

    #[test]
    fn made_once_with_mode_0600_and_read_back() {
        let dir = scratch("key");
        let a = load_or_create(&dir).unwrap();
        let meta = fs::metadata(path(&dir)).unwrap();
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert_eq!(
            fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        let b = load_or_create(&dir).unwrap();
        assert_eq!(a.peer_id, b.peer_id);
        assert_eq!(*a.static_secret, *b.static_secret);
        assert_eq!(*a.kem_seed, *b.kem_seed);
        // Debug shows no secret.
        let dbg = format!("{a:?}");
        assert!(!dbg.contains(&hex::encode(&a.static_secret[..])));
        assert!(!dbg.contains(&hex::encode(&a.kem_seed[..])));
        // The public line names the public keys only.
        let line = a.public_line(&RustCrypto);
        assert!(line.contains(&hex::encode(&a.static_public(&RustCrypto))));
        assert!(!line.contains(&hex::encode(&a.static_secret[..])));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_readable_or_malformed_file_is_refused_and_kept() {
        let dir = scratch("perm");
        load_or_create(&dir).unwrap();
        let file = path(&dir);
        fs::set_permissions(&file, fs::Permissions::from_mode(0o640)).unwrap();
        let e = load_or_create(&dir).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).unwrap();
        let text = fs::read_to_string(&file).unwrap();
        fs::write(&file, text.replace("static ", "statik ")).unwrap();
        let e = load_or_create(&dir).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData);
        // Still there, unchanged by the failed loads.
        assert!(fs::read_to_string(&file).unwrap().contains("statik "));
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Paths §9 (job 72): a peer's hint is kept in the key file (version 3) with the
    /// keys' protection, read back whole, and goes when the peer leaves the roster or is
    /// forgotten; a forgotten peer's hint is refused until it is admitted again. A
    /// version 2 file (pair keys, no hints) is read and rewritten as version 3; a hint in
    /// a version 2 file, a damaged hint, a second for one peer, one for this machine
    /// itself, or one before a pair line refuses the file.
    #[test]
    fn hints_are_kept_with_the_keys_in_version_3() {
        let dir = scratch("hints");
        let k = load_or_create(&dir).unwrap();
        let mut f = KeyFile::new(&dir, k);
        assert!(f.set_pair([1; 16], pk(Some(0x11), None)).unwrap());
        let h = |port: u16, written: u64| StoredHint {
            ip: [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 198, 18, 0, 7],
            port,
            kind: 1,
            written,
        };
        assert!(f.set_hint([2; 16], Some(h(41_000, 1_800_000_000))).unwrap());
        assert!(f.set_hint([1; 16], Some(h(41_001, 1_800_000_005))).unwrap());
        assert!(
            !f.set_hint([1; 16], Some(h(41_001, 1_800_000_005))).unwrap(),
            "the same hint again writes nothing"
        );
        let text = fs::read_to_string(path(&dir)).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], "k5net-key 3");
        assert_eq!(
            &lines[5..],
            &[
                format!(
                    "hint {} 00000000000000000000ffffc6120007 41001 1 1800000005",
                    hex::encode(&[1; 16])
                ),
                format!(
                    "hint {} 00000000000000000000ffffc6120007 41000 1 1800000000",
                    hex::encode(&[2; 16])
                ),
            ]
        );
        assert_eq!(
            fs::metadata(path(&dir)).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let back = load(&path(&dir)).unwrap();
        assert_eq!(back.hint(&[2; 16]), Some(h(41_000, 1_800_000_000)));
        assert!(
            back.pair(&[1; 16]).is_some(),
            "the pair keys are kept beside them"
        );
        assert!(
            !format!("{back:?}").contains("c6120007"),
            "Debug shows no address"
        );
        // Erased: its line goes.
        assert!(f.set_hint([2; 16], None).unwrap());
        assert_eq!(load(&path(&dir)).unwrap().hint(&[2; 16]), None);
        assert!(!f.set_hint([2; 16], None).unwrap());
        // Left the roster: its hint goes with its keys.
        assert!(f.set_hint([3; 16], Some(h(1, 2))).unwrap());
        assert!(f.keep_only(&[[1; 16]]).unwrap());
        assert_eq!(load(&path(&dir)).unwrap().hint(&[3; 16]), None);
        assert!(load(&path(&dir)).unwrap().hint(&[1; 16]).is_some());
        // Forgotten: erased, and refused until admitted again.
        assert!(f.forget([1; 16]).unwrap());
        let back = load(&path(&dir)).unwrap();
        assert!(back.hint(&[1; 16]).is_none() && back.pair(&[1; 16]).is_none());
        assert!(!f.set_hint([1; 16], Some(h(5, 6))).unwrap());
        assert!(
            f.forget([9; 16]).is_ok_and(|w| !w),
            "nothing of it: nothing written"
        );
        f.admit(&[1; 16]);
        assert!(f.set_hint([1; 16], Some(h(5, 6))).unwrap());
        // This machine's own peer_id is no peer.
        let me = f.key().peer_id;
        assert!(!f.set_hint(me, Some(h(5, 6))).unwrap());

        // Lines that refuse the file.
        let good = fs::read_to_string(path(&dir)).unwrap();
        let hint_line = good
            .lines()
            .find(|l| l.starts_with("hint "))
            .unwrap()
            .to_string();
        assert!(NodeKey::from_text(&good).is_some());
        let peer = hex::encode(&[4; 16]);
        let ip = "00000000000000000000ffffc6120007";
        for bad in [
            format!("hint {peer} {ip} 41000 3 7"),
            format!("hint {peer} {ip} 041000 1 7"),
            format!("hint {peer} {ip} +41000 1 7"),
            format!("hint {peer} {ip} 70000 1 7"),
            format!("hint {peer} {ip} 41000 1"),
            format!("hint {peer} {ip} 41000 1 7 8"),
            format!("hint {peer} c6120007 41000 1 7"),
            format!("hint {} {ip} 41000 1 7", hex::encode(&me)),
            hint_line.clone(),
        ] {
            assert!(
                NodeKey::from_text(&format!("{good}{bad}\n")).is_none(),
                "{bad}"
            );
        }
        assert!(NodeKey::from_text(&format!("{good}hint {peer} {ip} 0 2 0\n")).is_some());
        let pair_after = format!(
            "{good}pair {} current {}\n",
            hex::encode(&[5; 16]),
            "55".repeat(32)
        );
        assert!(
            NodeKey::from_text(&pair_after).is_none(),
            "a pair line after a hint"
        );
        let v2 = good.replace("k5net-key 3", "k5net-key 2");
        assert!(
            NodeKey::from_text(&v2).is_none(),
            "a hint in a version 2 file"
        );
        // A version 2 file is read and rewritten as version 3.
        let v2: String = v2
            .lines()
            .filter(|l| !l.starts_with("hint "))
            .map(|l| format!("{l}\n"))
            .collect();
        fs::write(path(&dir), &v2).unwrap();
        let old = load(&path(&dir)).unwrap();
        assert_eq!((old.version, old.hints.len()), (2, 0));
        let mut f = KeyFile::new(&dir, old);
        assert!(
            f.keep_only(&[[1; 16]]).unwrap(),
            "a version 2 file is rewritten"
        );
        assert_eq!(load(&path(&dir)).unwrap().version, 3);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn text_round_trips_and_refuses_extra_lines() {
        let k = NodeKey::generate().unwrap();
        let t = k.to_text();
        let back = NodeKey::from_text(&t).unwrap();
        assert_eq!(back.peer_id, k.peer_id);
        assert!(NodeKey::from_text(&format!("{}x\n", *t)).is_none());
        assert!(NodeKey::from_text(&t.replace(MAGIC, "k5net-key 4")).is_none());
    }

    fn key32(b: u8) -> Zeroizing<[u8; 32]> {
        Zeroizing::new([b; 32])
    }

    fn pk(current: Option<u8>, previous: Option<u8>) -> PairKeys {
        PairKeys {
            current: current.map(key32),
            previous: previous.map(key32),
        }
    }

    #[test]
    fn pair_keys_round_trip_in_version_3_and_the_static_lines_are_kept() {
        let dir = scratch("pairs");
        let k = load_or_create(&dir).unwrap();
        assert_eq!(k.version, 3, "a key made here is version 3");
        let static_lines: Vec<String> = fs::read_to_string(path(&dir))
            .unwrap()
            .lines()
            .take(4)
            .map(String::from)
            .collect();
        let mut f = KeyFile::new(&dir, k);
        assert!(f.set_pair([2; 16], pk(Some(0x21), Some(0x22))).unwrap());
        assert!(f.set_pair([1; 16], pk(Some(0x11), None)).unwrap());
        assert!(
            !f.set_pair([1; 16], pk(Some(0x11), None)).unwrap(),
            "the same keys again write nothing"
        );
        assert_eq!(f.written, 2);
        let text = fs::read_to_string(path(&dir)).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], "k5net-key 3");
        assert_eq!(&lines[1..4], &static_lines[1..4], "the static key's lines");
        assert_eq!(
            &lines[4..],
            &[
                format!("pair {} current {}", hex::encode(&[1; 16]), "11".repeat(32)),
                format!("pair {} current {}", hex::encode(&[2; 16]), "21".repeat(32)),
                format!(
                    "pair {} previous {}",
                    hex::encode(&[2; 16]),
                    "22".repeat(32)
                ),
            ]
        );
        assert_eq!(
            fs::metadata(path(&dir)).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(!dir.join(NEW_FILE).exists(), "key.new renamed away");
        let back = load(&path(&dir)).unwrap();
        assert_eq!(back.version, 3);
        assert_eq!(
            **back.pair(&[2; 16]).unwrap().previous.as_ref().unwrap(),
            [0x22; 32]
        );
        assert!(back.pair(&[1; 16]).unwrap().previous.is_none());
        // Debug names the peers, never a key.
        let dbg = format!("{back:?}");
        assert!(dbg.contains(&hex::encode(&[2; 16])));
        assert!(!dbg.contains(&"21".repeat(32)) && !dbg.contains(&"22".repeat(32)));
        // A peer gone from the roster: its lines are removed at once.
        assert!(f.keep_only(&[[2; 16]]).unwrap());
        let back = load(&path(&dir)).unwrap();
        assert!(back.pair(&[1; 16]).is_none());
        assert!(back.pair(&[2; 16]).is_some());
        assert!(!f.keep_only(&[[2; 16]]).unwrap(), "nothing to remove");
        // No keys at all for a peer: its lines go.
        assert!(f.set_pair([2; 16], PairKeys::default()).unwrap());
        assert_eq!(fs::read_to_string(path(&dir)).unwrap().lines().count(), 4);
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Job 23's open question 5: a lane takes a peer's changed keys, the control plane
    /// forgets the peer, and the lane then writes what it took. The write is refused, and
    /// the file on disk keeps no line of the peer; after the peer is admitted again its
    /// keys are written as before.
    #[test]
    fn a_forget_is_final_until_the_peer_is_admitted_again() {
        let dir = scratch("forget");
        let k = load_or_create(&dir).unwrap();
        let mut f = KeyFile::new(&dir, k);
        assert!(f.set_pair([4; 16], pk(Some(0x41), None)).unwrap());
        assert!(f.set_pair([5; 16], pk(Some(0x51), None)).unwrap());
        // What the lane took before the Forget.
        let taken = pk(Some(0x42), Some(0x41));
        assert!(
            f.forget([4; 16]).unwrap(),
            "the peer's lines removed at once"
        );
        assert!(f.is_forgotten(&[4; 16]));
        assert!(load(&path(&dir)).unwrap().pair(&[4; 16]).is_none());
        let written = f.written;
        // The lane's late write.
        assert!(!f.set_pair([4; 16], taken).unwrap(), "refused");
        assert_eq!(f.written, written, "nothing written");
        let back = load(&path(&dir)).unwrap();
        assert!(back.pair(&[4; 16]).is_none(), "the Forget's removal stands");
        assert!(
            back.pair(&[5; 16]).is_some(),
            "another peer's keys are kept"
        );
        // A second Forget has nothing to remove.
        assert!(!f.forget([4; 16]).unwrap());
        // Admitted again: its keys are taken.
        f.admit(&[4; 16]);
        assert!(!f.is_forgotten(&[4; 16]));
        assert!(f.set_pair([4; 16], pk(Some(0x43), None)).unwrap());
        assert_eq!(
            **load(&path(&dir))
                .unwrap()
                .pair(&[4; 16])
                .unwrap()
                .current
                .as_ref()
                .unwrap(),
            [0x43; 32]
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn version_1_is_read_and_rewritten_as_version_3() {
        let dir = scratch("v1");
        let k = load_or_create(&dir).unwrap();
        let v3 = fs::read_to_string(path(&dir)).unwrap();
        let v1 = v3.replace("k5net-key 3", "k5net-key 1");
        fs::write(path(&dir), &v1).unwrap();
        let old = load(&path(&dir)).unwrap();
        assert_eq!(old.version, 1);
        assert_eq!(old.peer_id, k.peer_id);
        assert_eq!(*old.static_secret, *k.static_secret);
        assert!(old.pairs.is_empty());
        let mut f = KeyFile::new(&dir, old);
        assert!(f.keep_only(&[]).unwrap(), "a version 1 file is rewritten");
        assert_eq!(fs::read_to_string(path(&dir)).unwrap(), v3);
        assert_eq!(load(&path(&dir)).unwrap().version, 3);
        assert!(!f.keep_only(&[]).unwrap());
        // Version 1 has no pair lines: one there refuses the file.
        let bad = format!("{v1}pair {} current {}\n", "01".repeat(16), "11".repeat(32));
        assert!(NodeKey::from_text(&bad).is_none());
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_crash_between_write_and_rename_leaves_the_old_file_whole() {
        let dir = scratch("crash");
        let k = load_or_create(&dir).unwrap();
        let mut f = KeyFile::new(&dir, k);
        f.set_pair([3; 16], pk(Some(0x31), None)).unwrap();
        let old = fs::read(path(&dir)).unwrap();
        // The new file written and synced, and the process gone before the rename.
        let mut next = load(&path(&dir)).unwrap();
        next.set_pair([3; 16], pk(Some(0x32), Some(0x31)));
        stage(&dir, &next).unwrap();
        assert!(dir.join(NEW_FILE).exists());
        assert_eq!(fs::read(path(&dir)).unwrap(), old, "the old file, whole");
        let back = load(&path(&dir)).unwrap();
        assert_eq!(
            **back.pair(&[3; 16]).unwrap().current.as_ref().unwrap(),
            [0x31; 32]
        );
        // A crash in the middle of writing key.new: a part of it is left. The next save
        // removes it and writes the whole.
        fs::write(dir.join(NEW_FILE), &old[..old.len() / 2]).unwrap();
        assert_eq!(fs::read(path(&dir)).unwrap(), old);
        let mut f = KeyFile::new(&dir, back);
        assert!(f.set_pair([3; 16], pk(Some(0x32), Some(0x31))).unwrap());
        assert!(!dir.join(NEW_FILE).exists());
        let back = load(&path(&dir)).unwrap();
        assert_eq!(
            **back.pair(&[3; 16]).unwrap().current.as_ref().unwrap(),
            [0x32; 32]
        );
        assert_eq!(
            **back.pair(&[3; 16]).unwrap().previous.as_ref().unwrap(),
            [0x31; 32]
        );
        assert_eq!(
            fs::metadata(path(&dir)).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // A write that fails (the directory is gone) leaves the error, and counts it.
        fs::remove_dir_all(&dir).unwrap();
        assert!(f.set_pair([3; 16], pk(Some(0x33), None)).is_err());
        assert_eq!(f.failed, 1);
    }

    #[test]
    fn pair_lines_that_do_not_parse_refuse_the_whole_file() {
        let k = NodeKey::generate().unwrap();
        let t = k.to_text();
        let peer = "ab".repeat(16);
        let key = "cd".repeat(32);
        assert!(NodeKey::from_text(&format!("{}pair {peer} current {key}\n", *t)).is_some());
        for bad in [
            format!("pair {peer} current {}", &key[..62]),
            format!("pair {peer} next {key}"),
            format!("pair {} current {key}", &peer[..30]),
            format!("pair {peer} current {key} extra"),
            format!("pair {peer}  current {key}"),
            format!("pairs {peer} current {key}"),
            format!("pair {peer} current {key}\npair {peer} current {key}"),
            format!("pair {} current {key}", hex::encode(&k.peer_id)),
            String::new(),
        ] {
            assert!(
                NodeKey::from_text(&format!("{}{bad}\n", *t)).is_none(),
                "accepted: {bad:?}"
            );
        }
    }

    /// The next keys (version 4): made and written beside the current ones, read back,
    /// one at a time, erased by a withdrawal, and made current by a promotion that names
    /// their public key, and by no other.
    #[test]
    fn a_rotations_next_keys_are_kept_beside_the_current_ones() {
        let p = RustCrypto;
        let dir = scratch("next");
        let key = load_or_create(&dir).unwrap();
        let (old_s, old_kem) = (*key.static_secret, *key.kem_seed);
        let mut file = KeyFile::new(&dir, key);
        file.begin_rotation().unwrap();
        let text = fs::read_to_string(path(&dir)).unwrap();
        assert!(text.starts_with("k5net-key 4\n"), "version 4 while pending");
        let read = load(&path(&dir)).unwrap();
        let next = read.next.as_ref().expect("the next keys read back");
        assert_eq!(*read.static_secret, old_s, "the current key unchanged");
        assert_eq!(*read.kem_seed, old_kem);
        assert_ne!(*next.static_secret, old_s, "a new key");
        assert_eq!(read.version, 4);
        assert!(!format!("{read:?}").contains(&hex::encode(&next.static_secret[..])));
        assert_eq!(
            file.begin_rotation().unwrap_err().kind(),
            io::ErrorKind::AlreadyExists,
            "one at a time"
        );
        // A promotion for another key changes nothing.
        assert!(!file.promote(&p, &[7; 32]).unwrap());
        assert!(load(&path(&dir)).unwrap().next.is_some());
        // Withdrawn: erased, and the file is version 3 again.
        assert!(file.withdraw_rotation().unwrap());
        assert!(!file.withdraw_rotation().unwrap(), "none left");
        let text = fs::read_to_string(path(&dir)).unwrap();
        assert!(text.starts_with("k5net-key 3\n"));
        assert!(!text.contains("next_"));
        // Begun again and promoted by its own public key: current, and the old secret
        // is gone from the disk.
        file.begin_rotation().unwrap();
        let next = load(&path(&dir)).unwrap().next.unwrap();
        let (new_s, new_public) = (*next.static_secret, next.static_public(&p));
        assert!(file.promote(&p, &new_public).unwrap());
        let read = load(&path(&dir)).unwrap();
        assert_eq!(*read.static_secret, new_s);
        assert!(read.next.is_none());
        let text = fs::read_to_string(path(&dir)).unwrap();
        assert!(
            !text.contains(&hex::encode(&old_s)),
            "the old secret is not on the disk"
        );
        assert!(text.starts_with("k5net-key 3\n"));
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Review H3: a withdrawal whose write fails does not put the next keys back. They are
    /// out of what the file holds in memory, so no rotation is pending and a new one can
    /// begin; the file on the disk keeps them until the next write, which leaves them out.
    #[test]
    fn a_withdrawal_that_fails_is_retried_at_the_next_write() {
        let dir = scratch("next-unerased");
        let key = load_or_create(&dir).unwrap();
        let mut file = KeyFile::new(&dir, key);
        file.begin_rotation().unwrap();
        // The write fails: a directory where `key.new` goes.
        fs::create_dir(dir.join(NEW_FILE)).unwrap();
        assert!(file.withdraw_rotation().is_err());
        assert!(file.key().next.is_none(), "not put back");
        assert!(
            load(&path(&dir)).unwrap().next.is_some(),
            "still on the disk"
        );
        fs::remove_dir(dir.join(NEW_FILE)).unwrap();
        assert!(file.set_pair([3; 16], pk(Some(0x31), None)).unwrap());
        let text = fs::read_to_string(path(&dir)).unwrap();
        assert!(
            text.starts_with("k5net-key 3\n"),
            "the next write leaves them out"
        );
        assert!(!text.contains("next_"));
        file.begin_rotation().unwrap();
        assert!(
            load(&path(&dir)).unwrap().next.is_some(),
            "a new one begins"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    /// Next-key lines in a version 3 file, or a version 4 file without both, are refused
    /// whole.
    #[test]
    fn next_key_lines_are_version_4_only_and_both() {
        let dir = scratch("next-strict");
        let key = load_or_create(&dir).unwrap();
        let v3 = key.to_text();
        let mut lines: Vec<&str> = v3.lines().collect();
        let next = format!("next_static {}", hex::encode(&[1u8; 32]));
        let next_kem = format!("next_kem_seed {}", hex::encode(&[2u8; 64]));
        lines.insert(4, &next_kem);
        lines.insert(4, &next);
        let joined = lines.join("\n") + "\n";
        assert!(NodeKey::from_text(&joined).is_none(), "not in version 3");
        let v4 = joined.replacen("k5net-key 3", "k5net-key 4", 1);
        assert!(NodeKey::from_text(&v4).is_some_and(|k| k.next.is_some()));
        let one = v4.replace(&format!("{next_kem}\n"), "");
        assert!(
            NodeKey::from_text(&one).is_none(),
            "both, or the file is refused"
        );
        let none = v3.replacen("k5net-key 3", "k5net-key 4", 1);
        assert!(NodeKey::from_text(&none).is_none(), "version 4 holds them");
        fs::remove_dir_all(&dir).unwrap();
    }

    /// A device-key replacement (control §3.4): the file takes the new `peer_id` and its
    /// static keys, and drops the pair keys, hints and pending static keys.
    #[test]
    fn a_replaced_identity_keeps_the_static_keys_and_nothing_else() {
        let dir = scratch("identity");
        let key = load_or_create(&dir).unwrap();
        let (s, kem) = (*key.static_secret, *key.kem_seed);
        let mut file = KeyFile::new(&dir, key);
        file.begin_rotation().unwrap();
        file.set_pair(
            [4; 16],
            PairKeys {
                current: Some(Zeroizing::new([1; 32])),
                previous: None,
            },
        )
        .unwrap();
        file.replace_identity([0xAB; 16]).unwrap();
        let read = load(&path(&dir)).unwrap();
        assert_eq!(read.peer_id, [0xAB; 16]);
        assert_eq!((*read.static_secret, *read.kem_seed), (s, kem));
        assert!(read.pairs.is_empty() && read.hints.is_empty() && read.next.is_none());
        fs::remove_dir_all(&dir).unwrap();
    }
}
