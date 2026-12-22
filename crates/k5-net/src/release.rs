//! Releases (milestone 6): a package's signed manifest, and what an
//! upgrade judges of it before anything is switched.
//!
//! **The manifest** (`MANIFEST`, beside the package's files) lists the release's version,
//! its commit, the host it is built for, the on-disk formats its program reads and
//! writes, whether a rollback past it is possible, and every file of the package with its
//! SHA-256. **The signature** (`MANIFEST.sig`) is a hybrid one, Ed25519 and ML-DSA-65
//! (k5control's), over the manifest's bytes under the label `"k5net release"`: both must
//! verify (in place of minisign: no new crate).
//!
//! **The release key** is compiled in from one file, `release-key.public`, which the
//! release-key ceremony replaces at build time; until then it names none, and a release
//! build trusts no package. **The test key** (a published seed) exists only in a test
//! build (`cfg(test)`, or the test-only feature `dev-release-test-key`, which a release
//! build refuses), and is trusted there for a test network alone: a production build
//! neither contains nor accepts it.
//!
//! **A package is exactly its manifest** ([`check_dir`]): every listed file there, with
//! its hash; nothing else; no link, device, setuid or setgid file; no absolute or `..`
//! path; and a host that is this one. [`judge`] adds the version (newer only) and the
//! formats (the new program reads what is on disk).

use std::fs;
use std::path::Path;

use k5control::sig::{HYBRID_SIG_LEN, HybridSecret, Rnd, hybrid_verify};
use k5control::state::HybridPublic;
use k5p_crypto::Provider;

use crate::hex;

/// The label of a release's signature.
pub const LABEL: &[u8] = b"k5net release";

/// The label of a key statement: a new release key signed by the one before it (never
/// confused with a release's signature, whose label is [`LABEL`]).
pub const KEY_LABEL: &[u8] = b"k5net release key";

/// A key statement in a manifest: a new release key, signed by the key before it under
/// [`KEY_LABEL`] over its public bytes (Ed25519's 32, then ML-DSA-65's 1952). A build
/// accepts a release signed by another key than its own only through a chain of these
/// from its key, each signed by the one before; the chain is used for that one upgrade,
/// and nothing of it is stored. The first real key arrives the same way, by a statement
/// the test key signs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyStatement {
    /// The new key.
    pub key: HybridPublic,
    /// The previous key's signature over it.
    pub sig: Box<[u8; HYBRID_SIG_LEN]>,
}

/// A release key's public bytes: Ed25519's, then ML-DSA-65's.
pub fn key_bytes(k: &HybridPublic) -> Vec<u8> {
    let mut b = k.ed.to_vec();
    b.extend_from_slice(&k.mldsa[..]);
    b
}

/// A release key from its public bytes.
fn key_from(b: &[u8]) -> Option<HybridPublic> {
    (b.len() == 32 + 1952).then(|| HybridPublic {
        ed: b[..32].try_into().expect("32"),
        mldsa: Box::new(b[32..].try_into().expect("1952")),
    })
}

/// The statement by `old` that `new` is the release key after it.
pub fn key_statement(old: &HybridSecret, new: &HybridPublic) -> Result<KeyStatement, String> {
    let sig = old
        .sign(
            KEY_LABEL,
            &key_bytes(new),
            Rnd::fresh(&mut crate::tools::Os),
        )
        .map_err(|_| "the key could not sign")?;
    Ok(KeyStatement {
        key: new.clone(),
        sig,
    })
}

/// The key at the end of `chain` from `root`: each statement must verify under the key
/// before it (under [`KEY_LABEL`]). Which statement does not, if one does not.
pub fn follow(root: &HybridPublic, chain: &[KeyStatement]) -> Result<HybridPublic, String> {
    let mut at = root.clone();
    for (n, s) in chain.iter().enumerate() {
        if hybrid_verify(&at, KEY_LABEL, &key_bytes(&s.key), &s.sig).is_err() {
            return Err(format!(
                "key statement {} does not verify under the key before it",
                n + 1
            ));
        }
        at = s.key.clone();
    }
    Ok(at)
}

/// What a person reads of the release keys this build carries (`k5net version`,
/// `k5net status`): the release key's fingerprint, or none until the ceremony; and in a
/// test build, the test key (on a test network alone).
pub fn keys_said<P: Provider>(p: &P) -> String {
    let release = match release_key() {
        Ok(Some(k)) => crate::tools::fp128(p, KEY_LABEL, &key_bytes(&k)),
        Ok(None) => "none, until the release-key ceremony".to_string(),
        Err(why) => format!("unreadable ({why})"),
    };
    let test = if cfg!(any(test, feature = "dev-release-test-key")) {
        "; and the TEST key (a test build: trusted on a test network alone)"
    } else {
        ""
    };
    format!("release key: {release}{test}")
}

/// The manifest's file name in a package.
pub const MANIFEST: &str = "MANIFEST";

/// The signature's file name in a package.
pub const SIGNATURE: &str = "MANIFEST.sig";

/// The manifest's first line.
const MAGIC: &str = "k5net release manifest 1";

/// The compiled-in release key: `none` until the release-key ceremony, then
/// `k5net release key <hex of the Ed25519 and ML-DSA-65 public keys>`. Replacing this one
/// file is how a build is given the release key.
const RELEASE_KEY_FILE: &str = include_str!("release-key.public");

/// The test key's seed: published, so a key whose packages a test build trusts on a test
/// network alone.
#[cfg(any(test, feature = "dev-release-test-key"))]
pub const TEST_SEED: [u8; 32] = [0x6b; 32];

/// Which key a package was signed by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyKind {
    /// The release key.
    Release,
    /// The test key (a test build, a test network).
    Test,
}

/// The release key this build was given, if any.
pub fn release_key() -> Result<Option<HybridPublic>, String> {
    let line = RELEASE_KEY_FILE.trim();
    if line == "none" {
        return Ok(None);
    }
    let hex_key = line
        .strip_prefix("k5net release key ")
        .ok_or("release-key.public: neither `none` nor `k5net release key <hex>`")?;
    let b = hex::decode_vec(hex_key).ok_or("release-key.public: not hexadecimal")?;
    if b.len() != 32 + 1952 {
        return Err("release-key.public: not an Ed25519 and an ML-DSA-65 public key".into());
    }
    Ok(Some(HybridPublic {
        ed: b[..32].try_into().expect("32"),
        mldsa: Box::new(b[32..].try_into().expect("1952")),
    }))
}

/// Why [`trusted`] gave no key here, said so the cause is read at once: this build has
/// no release key and is a release build (no test key either); or it is a test build and
/// the machine is not judged a test network's (`not_test`: how the caller judged it).
pub fn no_key_why(test_network: bool, not_test: &str) -> String {
    if cfg!(any(test, feature = "dev-release-test-key")) && !test_network {
        format!(
            "{not_test}: this test build takes its test key on a test network alone, and has \
             no release key (none is compiled in until the release-key ceremony). Nothing was \
             done"
        )
    } else {
        "this build has no release key (none is compiled in until the release-key ceremony) \
         and no test key (a release build): nothing can be upgraded. Nothing was done"
            .into()
    }
}

/// [`trusted`], or [`no_key_why`] when it gives no key.
pub fn trusted_or_why<P: Provider>(
    p: &P,
    test_network: bool,
    not_test: &str,
) -> Result<Vec<(KeyKind, HybridPublic)>, String> {
    let keys = trusted(p, test_network)?;
    if keys.is_empty() {
        return Err(no_key_why(test_network, not_test));
    }
    Ok(keys)
}

/// The keys a package may be signed by here: the release key; and in a test build, on a
/// test network, the test key.
pub fn trusted<P: Provider>(
    p: &P,
    test_network: bool,
) -> Result<Vec<(KeyKind, HybridPublic)>, String> {
    let mut keys = Vec::new();
    if let Some(k) = release_key()? {
        keys.push((KeyKind::Release, k));
    }
    #[cfg(any(test, feature = "dev-release-test-key"))]
    if test_network {
        let k = HybridSecret::from_seed(p, &TEST_SEED).map_err(|_| "the test key")?;
        keys.push((KeyKind::Test, k.public().clone()));
    }
    #[cfg(not(any(test, feature = "dev-release-test-key")))]
    let _ = (p, test_network);
    Ok(keys)
}

/// The version this program says it is: the release's (`K5NET_RELEASE_VERSION` at build),
/// else the crate's.
pub fn own_version() -> &'static str {
    option_env!("K5NET_RELEASE_VERSION").unwrap_or(env!("CARGO_PKG_VERSION"))
}

/// The host a program is built for, as a manifest names it.
pub fn own_target() -> &'static str {
    if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        "linux-x86_64"
    } else if cfg!(all(target_os = "linux", target_arch = "aarch64")) {
        "linux-aarch64"
    } else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        "macos-arm64"
    } else {
        "unsupported"
    }
}

/// A release's version: `major.minor.patch`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version(pub u32, pub u32, pub u32);

impl Version {
    /// Reads `major.minor.patch`, exactly.
    pub fn parse(s: &str) -> Result<Version, String> {
        let parts: Vec<&str> = s.split('.').collect();
        let n = |x: &str| -> Result<u32, String> {
            if x.is_empty() || x.len() > 9 || !x.bytes().all(|b| b.is_ascii_digit()) {
                return Err(format!("{s}: not a version (major.minor.patch)"));
            }
            x.parse().map_err(|_| format!("{s}: not a version"))
        };
        match parts[..] {
            [a, b, c] => Ok(Version(n(a)?, n(b)?, n(c)?)),
            _ => Err(format!("{s}: not a version (major.minor.patch)")),
        }
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}

/// One on-disk format: the versions its program reads, and the one it writes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Format {
    /// Its name.
    pub name: String,
    /// The lowest version read.
    pub reads_from: u8,
    /// The highest version read.
    pub reads_to: u8,
    /// The version written.
    pub writes: u8,
}

impl Format {
    /// Whether a file of version `v` is read.
    pub fn reads(&self, v: u8) -> bool {
        (self.reads_from..=self.reads_to).contains(&v)
    }
}

/// The on-disk formats of this program, from the constants its readers and writers use
/// (a release may change a file's version byte only if the one before
/// reads it; otherwise its manifest says no automatic rollback past it).
pub fn own_formats() -> Vec<Format> {
    let f = |name: &str, reads_from: u8, reads_to: u8, writes: u8| Format {
        name: name.into(),
        reads_from,
        reads_to,
        writes,
    };
    vec![
        // The roster, top, est, the signer's time and record (k5-node's files).
        f(
            "state",
            k5node::files::VERSION,
            k5node::files::VERSION,
            k5node::files::VERSION,
        ),
        // The K5P key file: version 1 and 2 are read and rewritten as 3.
        f(
            "key-file",
            1,
            crate::keyfile::VERSION,
            crate::keyfile::VERSION,
        ),
        // The device and signer keys (`keys/`), and a sealed signer key's credential.
        f(
            "signing-key",
            crate::node::run::KEY_FILE_VERSION,
            crate::node::run::KEY_FILE_VERSION,
            crate::node::run::KEY_FILE_VERSION,
        ),
        // An approver Mac's key file.
        f(
            "approver-key",
            crate::tools::approver::KEY_VERSION,
            crate::tools::approver::KEY_VERSION,
            crate::tools::approver::KEY_VERSION,
        ),
        // The standby's sealed file.
        f(
            "standby",
            crate::tools::standby::VERSION,
            crate::tools::standby::VERSION,
            crate::tools::standby::VERSION,
        ),
        // The new signer host's transport key.
        f(
            "transport-secret",
            crate::tools::handover::SECRET_VERSION,
            crate::tools::handover::SECRET_VERSION,
            crate::tools::handover::SECRET_VERSION,
        ),
    ]
}

/// A package's manifest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    /// The release's version.
    pub version: Version,
    /// The commit it was built from (hex).
    pub commit: String,
    /// The host it is built for ([`own_target`]).
    pub target: String,
    /// False: no automatic rollback past this version (a format the one before can't read).
    pub rollback: bool,
    /// The key statements from a build's release key to the key that signed it, in order
    /// (none when the build's own key signed it).
    pub keys: Vec<KeyStatement>,
    /// Its program's on-disk formats.
    pub formats: Vec<Format>,
    /// Every file of the package (paths relative to it, `/`-separated), with its SHA-256.
    pub files: Vec<(String, [u8; 32])>,
}

impl Manifest {
    /// The manifest's text, the bytes the signature covers.
    pub fn encode(&self) -> String {
        let mut t = format!(
            "{MAGIC}\nversion {}\ncommit {}\ntarget {}\nrollback {}\n",
            self.version,
            self.commit,
            self.target,
            if self.rollback { "yes" } else { "none" }
        );
        for s in &self.keys {
            t.push_str(&format!(
                "key {} {}\n",
                hex::encode(&key_bytes(&s.key)),
                hex::encode(&s.sig[..])
            ));
        }
        for f in &self.formats {
            t.push_str(&format!(
                "format {} reads {} {} writes {}\n",
                f.name, f.reads_from, f.reads_to, f.writes
            ));
        }
        for (path, sha) in &self.files {
            t.push_str(&format!("file {} {path}\n", hex::encode(sha)));
        }
        t
    }

    /// Reads a manifest, exactly: its lines in order, each field once, the files' paths
    /// safe ([`safe_path`]) and each listed once.
    pub fn decode(text: &str) -> Result<Manifest, String> {
        let mut lines = text.lines();
        if lines.next() != Some(MAGIC) {
            return Err(format!("not a k5net release manifest (`{MAGIC}`)"));
        }
        let mut field = |name: &str| -> Result<String, String> {
            let line = lines.next().ok_or(format!("no `{name}` line"))?;
            line.strip_prefix(&format!("{name} "))
                .map(str::to_string)
                .ok_or(format!("`{line}`: the `{name}` line was expected"))
        };
        let version = Version::parse(&field("version")?)?;
        let commit = field("commit")?;
        if commit.is_empty() || !commit.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("commit {commit}: not hexadecimal"));
        }
        let target = field("target")?;
        let rollback = match field("rollback")?.as_str() {
            "yes" => true,
            "none" => false,
            other => return Err(format!("rollback {other}: neither yes nor none")),
        };
        let mut keys = Vec::new();
        let mut formats = Vec::new();
        let mut files: Vec<(String, [u8; 32])> = Vec::new();
        for line in lines {
            let w: Vec<&str> = line.split(' ').collect();
            match w[..] {
                ["key", key, sig] if formats.is_empty() && files.is_empty() => {
                    let key = hex::decode_vec(key)
                        .and_then(|b| key_from(&b))
                        .ok_or("a key statement's key is not a release key")?;
                    let sig: [u8; HYBRID_SIG_LEN] = hex::decode_vec(sig)
                        .and_then(|b| b.try_into().ok())
                        .ok_or("a key statement's signature is not one")?;
                    keys.push(KeyStatement {
                        key,
                        sig: Box::new(sig),
                    });
                }
                ["format", name, "reads", from, to, "writes", writes] if files.is_empty() => {
                    let n = |x: &str| x.parse::<u8>().map_err(|_| format!("`{line}`"));
                    let f = Format {
                        name: name.into(),
                        reads_from: n(from)?,
                        reads_to: n(to)?,
                        writes: n(writes)?,
                    };
                    if f.reads_from > f.reads_to || !f.reads(f.writes) {
                        return Err(format!("`{line}`: it does not read what it writes"));
                    }
                    if formats.iter().any(|g: &Format| g.name == f.name) {
                        return Err(format!("format {name} listed twice"));
                    }
                    formats.push(f);
                }
                ["file", sha, path] => {
                    let sha = hex::decode::<32>(sha).ok_or(format!("`{line}`: not a SHA-256"))?;
                    safe_path(path)?;
                    if files.iter().any(|(p, _)| p == path) {
                        return Err(format!("{path} listed twice"));
                    }
                    files.push((path.into(), sha));
                }
                _ => return Err(format!("`{line}`: not a manifest line")),
            }
        }
        if files.is_empty() {
            return Err("the manifest lists no file".into());
        }
        let m = Manifest {
            version,
            commit,
            target,
            rollback,
            keys,
            formats,
            files,
        };
        if m.encode() != text {
            return Err("the manifest is not in its one written form".into());
        }
        Ok(m)
    }
}

/// A path a manifest may name: relative, `/`-separated, no empty, `.` or `..` part, no
/// byte outside printable ASCII, not the manifest or its signature.
pub fn safe_path(path: &str) -> Result<(), String> {
    let ok = !path.is_empty()
        && !path.starts_with('/')
        && path.bytes().all(|b| b.is_ascii_graphic())
        && path
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
        && path != MANIFEST
        && path != SIGNATURE;
    if ok {
        Ok(())
    } else {
        Err(format!("{path}: not a path a package may hold"))
    }
}

/// A file of the package with the setuid or setgid bit is refused.
fn special_bits(path: &str, mode: u32) -> Result<(), String> {
    if mode & 0o6000 != 0 {
        return Err(format!("{path}: setuid or setgid"));
    }
    Ok(())
}

/// Every regular file under `dir` (relative paths, `/`-separated, sorted), but the
/// manifest and its signature; anything that is not a directory or a regular file
/// (a link, a device, a socket), or has the setuid or setgid bit, is refused.
fn walk(dir: &Path) -> Result<Vec<String>, String> {
    use std::os::unix::fs::PermissionsExt as _;
    let mut out = Vec::new();
    let mut todo = vec![(dir.to_path_buf(), String::new())];
    while let Some((at, rel)) = todo.pop() {
        let entries = fs::read_dir(&at).map_err(|e| format!("{}: {e}", at.display()))?;
        for e in entries {
            let e = e.map_err(|e| format!("{}: {e}", at.display()))?;
            let name = e
                .file_name()
                .into_string()
                .map_err(|_| format!("{}: a name that is not text", at.display()))?;
            let path = if rel.is_empty() {
                name.clone()
            } else {
                format!("{rel}/{name}")
            };
            let meta = fs::symlink_metadata(e.path())
                .map_err(|e2| format!("{}: {e2}", e.path().display()))?;
            special_bits(&path, meta.permissions().mode())?;
            let kind = meta.file_type();
            if kind.is_dir() {
                todo.push((e.path(), path));
            } else if kind.is_file() {
                if path != MANIFEST && path != SIGNATURE {
                    out.push(path);
                }
            } else {
                return Err(format!("{path}: not a regular file (a link or a device)"));
            }
        }
    }
    out.sort();
    Ok(out)
}

/// The manifest of the files in `dir`, as this program (the one being packaged) says:
/// its version, host and formats.
pub fn make<P: Provider>(
    p: &P,
    dir: &Path,
    commit: &str,
    rollback: bool,
) -> Result<Manifest, String> {
    let mut files = Vec::new();
    for path in walk(dir)? {
        safe_path(&path)?;
        let bytes = fs::read(dir.join(&path)).map_err(|e| format!("{path}: {e}"))?;
        files.push((path, p.hash(&[&bytes])));
    }
    let m = Manifest {
        version: Version::parse(own_version())?,
        commit: commit.into(),
        target: own_target().into(),
        rollback,
        keys: Vec::new(),
        formats: own_formats(),
        files,
    };
    Manifest::decode(&m.encode())
}

/// Writes `dir`'s manifest and its signature by `key` (never over a file).
pub fn sign_dir<P: Provider>(
    p: &P,
    dir: &Path,
    key: &HybridSecret,
    commit: &str,
    rollback: bool,
) -> Result<Manifest, String> {
    sign_dir_with(p, dir, key, commit, rollback, &[])
}

/// [`sign_dir`] by a key a chain of statements leads to from a build's release key
/// (`chain`, in order, the last naming `key`'s public half).
pub fn sign_dir_with<P: Provider>(
    p: &P,
    dir: &Path,
    key: &HybridSecret,
    commit: &str,
    rollback: bool,
    chain: &[KeyStatement],
) -> Result<Manifest, String> {
    if chain.last().is_some_and(|s| &s.key != key.public()) {
        return Err("the chain's last statement names another key than the one signing".into());
    }
    for f in [MANIFEST, SIGNATURE] {
        if fs::symlink_metadata(dir.join(f)).is_ok() {
            return Err(format!("{f} exists: a tool never writes over a file"));
        }
    }
    let mut m = make(p, dir, commit, rollback)?;
    m.keys = chain.to_vec();
    let text = m.encode();
    let sig = key
        .sign(LABEL, text.as_bytes(), Rnd::fresh(&mut crate::tools::Os))
        .map_err(|_| "the key could not sign")?;
    if hybrid_verify(key.public(), LABEL, text.as_bytes(), &sig).is_err() {
        return Err("the signature does not verify: nothing written".into());
    }
    fs::write(dir.join(MANIFEST), &text).map_err(|e| format!("{MANIFEST}: {e}"))?;
    fs::write(dir.join(SIGNATURE), &sig[..]).map_err(|e| format!("{SIGNATURE}: {e}"))?;
    Ok(m)
}

/// The package in `dir` is exactly its manifest, signed by a key `keys` holds: the
/// signature (both of its parts, under [`LABEL`]); every listed file there with its hash;
/// no other file; nothing that is not a directory or a regular file; no setuid or setgid;
/// and built for this host. The manifest, and which key signed it.
pub fn check_dir<P: Provider>(
    p: &P,
    dir: &Path,
    keys: &[(KeyKind, HybridPublic)],
) -> Result<(Manifest, KeyKind), String> {
    let text = fs::read_to_string(dir.join(MANIFEST)).map_err(|e| format!("{MANIFEST}: {e}"))?;
    let sig_bytes = fs::read(dir.join(SIGNATURE)).map_err(|e| format!("{SIGNATURE}: {e}"))?;
    let sig: &[u8; HYBRID_SIG_LEN] = sig_bytes
        .as_slice()
        .try_into()
        .map_err(|_| format!("{SIGNATURE}: not a signature"))?;
    if keys.is_empty() {
        return Err(
            "this build trusts no release key (none is compiled in, and the test key is a \
             test build's, for a test network): nothing can be upgraded"
                .into(),
        );
    }
    // The manifest is read first for its key statements; nothing in it is trusted
    // until the chain from a key this build trusts and the signature at its end verify.
    let m = Manifest::decode(&text)?;
    let mut chain_why = None;
    let mut kind = None;
    for (k, root) in keys {
        match follow(root, &m.keys) {
            Ok(last) if hybrid_verify(&last, LABEL, text.as_bytes(), sig).is_ok() => {
                kind = Some(*k);
                break;
            }
            Ok(_) => {}
            Err(why) => chain_why = Some(why),
        }
    }
    let kind = kind.ok_or_else(|| {
        chain_why.unwrap_or_else(|| {
            "the manifest's signature does not verify under a key this build trusts".into()
        })
    })?;
    if m.target != own_target() {
        return Err(format!(
            "the package is built for {}, not this host ({})",
            m.target,
            own_target()
        ));
    }
    let present = walk(dir)?;
    for path in &present {
        if !m.files.iter().any(|(p, _)| p == path) {
            return Err(format!("{path}: a file the manifest does not list"));
        }
    }
    for (path, sha) in &m.files {
        if !present.contains(path) {
            return Err(format!("{path}: listed, and not in the package"));
        }
        let bytes = fs::read(dir.join(path)).map_err(|e| format!("{path}: {e}"))?;
        if &p.hash(&[&bytes]) != sha {
            return Err(format!("{path}: its SHA-256 is not the manifest's"));
        }
    }
    Ok((m, kind))
}

/// What an upgrade to a checked package needs said before it starts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Judged {
    /// The release is marked "no automatic rollback past this version": said, and
    /// confirmed a second time.
    pub no_rollback: bool,
}

/// An upgrade from `current` to the checked manifest `m` (signed by a key of `kind`) on a
/// machine whose files are of the formats `on_disk` (name and version), on a test network
/// or not: newer only; a test key on a test network only; the new program reads every
/// file on disk.
pub fn judge(
    current: Version,
    m: &Manifest,
    kind: KeyKind,
    test_network: bool,
    on_disk: &[(String, u8)],
) -> Result<Judged, String> {
    if kind == KeyKind::Test && !test_network {
        return Err("a package signed by the test key upgrades a test network only".into());
    }
    if m.version <= current {
        return Err(format!(
            "version {} is not newer than this machine's {current}: going back is only the \
             rollback to the previous version (`k5net upgrade --rollback`)",
            m.version
        ));
    }
    for (name, v) in on_disk {
        let reads = m
            .formats
            .iter()
            .find(|f| &f.name == name)
            .is_some_and(|f| f.reads(*v));
        if !reads {
            return Err(format!(
                "version {} does not read this machine's {name} files (version {v})",
                m.version
            ));
        }
    }
    Ok(Judged {
        no_rollback: !m.rollback,
    })
}

/// Whether a rollback to the program whose formats are `previous` may run, the files on
/// disk being of the formats `on_disk` now (the release review's condition 4): only if it reads
/// every one of them. Otherwise none is made; it is logged and left to a person.
pub fn rollback_reads(previous: &[Format], on_disk: &[(String, u8)]) -> Result<(), String> {
    for (name, v) in on_disk {
        if !previous
            .iter()
            .find(|f| &f.name == name)
            .is_some_and(|f| f.reads(*v))
        {
            return Err(format!(
                "the previous version does not read this machine's {name} files (version {v}, \
                 written by the new one): no automatic rollback; a person decides"
            ));
        }
    }
    Ok(())
}

/// A release key's secret file: the version byte 1 and the 32-byte seed, mode 0600, this
/// user's (as `keys/` holds a signing key).
fn read_key_file(path: &Path) -> Result<HybridSecret, String> {
    use std::os::unix::fs::MetadataExt as _;
    let meta = fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if meta.mode() & 0o077 != 0 {
        return Err(format!(
            "{}: a key file is mode 0600, its owner's alone",
            path.display()
        ));
    }
    let b =
        k5p_crypto::Zeroizing::new(fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?);
    if b.len() != 33 || b[0] != 1 {
        return Err(format!(
            "{}: not a key file (the version byte 1 and the 32-byte seed)",
            path.display()
        ));
    }
    let seed: [u8; 32] = b[1..].try_into().expect("32");
    let p = k5p_crypto::Selected::at_start_up().provider;
    HybridSecret::from_seed(&p, &seed)
        .map_err(|_| format!("{}: the seed made no key", path.display()))
}

/// The usage of `k5net release`.
pub const USAGE: &str = "\
usage (making and checking a package; upgrading is `k5net upgrade`):
  k5net release sign <package-dir> --commit <hex> (--key <file> | --test-key) [--no-rollback]
        writes MANIFEST (every file, its SHA-256, this program's version, host and formats)
        and MANIFEST.sig (the release key's signature, label \"k5net release\")
  k5net release sign … --chain <file>
        a release signed by a key a chain of statements leads to (the file's lines, in order)
  k5net release check <package-dir> [--test-network]
        the package is exactly its manifest, signed by a key this build trusts
  k5net release public (--key <file> | --test-key)
        a release key's public half (`k5net release key <hex>`: release-key.public's form)
  k5net release key-statement --new <public-file> (--key <file> | --test-key)
        the statement that the key in <public-file> is the release key after this one
        (one line for a --chain file; label \"k5net release key\")";

/// `k5net release …`: its exit code.
pub fn main(args: &[String], out: &mut dyn std::io::Write, err: &mut dyn std::io::Write) -> i32 {
    let p = k5p_crypto::Selected::at_start_up().provider;
    let o = match crate::tools::Opts::parse(
        args.get(1..).unwrap_or(&[]),
        &["commit", "key", "chain", "new"],
        &["test-key", "no-rollback", "test-network"],
    ) {
        Ok(o) => o,
        Err(f) => {
            let _ = writeln!(err, "k5net release: {}", f.msg);
            return 2;
        }
    };
    let said = match (args.first().map(String::as_str), &o.words[..]) {
        (Some("sign"), [dir]) => sign_main(&p, Path::new(dir), &o),
        (Some("public"), []) => signing_key(&p, &o)
            .map(|k| format!("k5net release key {}", hex::encode(&key_bytes(k.public())))),
        (Some("key-statement"), []) => key_statement_main(&p, &o),
        (Some("check"), [dir]) => trusted_or_why(
            &p,
            o.has("test-network"),
            "not checked as a test network's (no --test-network)",
        )
        .and_then(|keys| check_dir(&p, Path::new(dir), &keys))
        .map(|(m, kind)| {
            let through = match m.keys.last() {
                None => String::new(),
                Some(s) => format!(
                    " through {} key statement{} to the key {}",
                    m.keys.len(),
                    if m.keys.len() == 1 { "" } else { "s" },
                    crate::tools::fp128(&p, KEY_LABEL, &key_bytes(&s.key))
                ),
            };
            format!(
                "the package is exactly its manifest, signed by the {} key{through}: \
                 version {}, commit {}, for {}, rollback past it {}",
                match kind {
                    KeyKind::Release => "release",
                    KeyKind::Test => "TEST",
                },
                m.version,
                m.commit,
                m.target,
                if m.rollback { "possible" } else { "NONE" }
            )
        }),
        _ => {
            let _ = writeln!(err, "{USAGE}");
            return 2;
        }
    };
    match said {
        Ok(text) => {
            let _ = writeln!(out, "{text}");
            0
        }
        Err(why) => {
            let _ = writeln!(err, "k5net release: {why}");
            1
        }
    }
}

/// A public half from its line (`k5net release key <hex>`).
fn public_from_line(line: &str) -> Result<HybridPublic, String> {
    line.trim()
        .strip_prefix("k5net release key ")
        .and_then(hex::decode_vec)
        .and_then(|b| key_from(&b))
        .ok_or_else(|| "not a release key's public half (`k5net release key <hex>`)".to_string())
}

/// A chain file's statements: `key <hex> <hex>` lines, in order.
fn read_chain(path: &Path) -> Result<Vec<KeyStatement>, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    // Read as the manifest reads them: the lines put in a manifest's place.
    let probe = format!(
        "{MAGIC}\nversion 0.0.0\ncommit 00\ntarget x\nrollback yes\n{text}file {} x\n",
        hex::encode(&[0u8; 32])
    );
    Manifest::decode(&probe)
        .map(|m| m.keys)
        .map_err(|why| format!("{}: {why}", path.display()))
}

fn key_statement_main<P: Provider>(p: &P, o: &crate::tools::Opts) -> Result<String, String> {
    let new = o
        .one("new")
        .map_err(|f| f.msg)?
        .ok_or("--new <public-file>: the next release key's public half")?;
    let new = public_from_line(&fs::read_to_string(new).map_err(|e| format!("{new}: {e}"))?)?;
    let s = key_statement(&signing_key(p, o)?, &new)?;
    Ok(format!(
        "key {} {}",
        hex::encode(&key_bytes(&s.key)),
        hex::encode(&s.sig[..])
    ))
}

/// The signing key: `--key <file>`, or in a test build `--test-key`.
fn signing_key<P: Provider>(p: &P, o: &crate::tools::Opts) -> Result<HybridSecret, String> {
    match (o.one("key").map_err(|f| f.msg)?, o.has("test-key")) {
        (Some(file), false) => read_key_file(Path::new(file)),
        #[cfg(any(test, feature = "dev-release-test-key"))]
        (None, true) => HybridSecret::from_seed(p, &TEST_SEED).map_err(|_| "the test key".into()),
        #[cfg(not(any(test, feature = "dev-release-test-key")))]
        (None, true) => {
            let _ = p;
            Err("--test-key: this build has no test key (a release build)".into())
        }
        _ => Err("one of --key <file> or --test-key".into()),
    }
}

fn sign_main<P: Provider>(p: &P, dir: &Path, o: &crate::tools::Opts) -> Result<String, String> {
    let commit = o
        .one("commit")
        .map_err(|f| f.msg)?
        .ok_or("--commit <hex>: the commit the package was built from")?;
    let key = signing_key(p, o)?;
    let chain = match o.one("chain").map_err(|f| f.msg)? {
        Some(file) => read_chain(Path::new(file))?,
        None => Vec::new(),
    };
    let m = sign_dir_with(p, dir, &key, commit, !o.has("no-rollback"), &chain)?;
    Ok(format!(
        "signed: version {}, for {}, {} files, rollback past it {}",
        m.version,
        m.target,
        m.files.len(),
        if m.rollback { "possible" } else { "NONE" }
    ))
}

#[cfg(test)]
mod tests;
