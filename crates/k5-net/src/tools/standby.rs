//! `k5net standby`: the network's standby signer key (control §3.2, §5.3), made on an
//! approver Mac (APPROVER-2, the laptop: the owner's choice) and sealed there to a key in
//! its Secure Enclave, so that only that key, unlocked by the owner, opens it. An admin MacBook never holds a
//! signer key.
//!
//! ```text
//! k5net standby create [--unlock touch-id-or-password | touch-id] [--approver-dir DIR]
//!                                             the key made and sealed; its public half printed
//! k5net standby show [--approver-dir DIR]     the public half printed again; nothing decrypted
//! ```
//!
//! **`create`**, in order:
//! 1. The approver directory ([`approver::DEFAULT_DIR`], or `--approver-dir`) is judged
//!    as the approver's is: the folders above it root's and written by no one else, the
//!    directory itself this user's alone, 0700 (made so, and excluded from Time Machine,
//!    if it is not there yet). A standby that is there already is never written over.
//! 2. A new P-256 key is made in this Mac's Secure Enclave (k5-enclave's `enroll`) with
//!    the approver's choice of access control, for private-key use, through the same
//!    option and parser as `k5net approver enroll` (`approver::unlock_of`; the owner's
//!    ruling): by default Touch ID or the Mac's login password (`userPresence`, key file
//!    access byte 3), since the standby is the recovery key, used rarely, and a key of
//!    the enrolled fingers dies when they are enrolled again; `--unlock touch-id` is
//!    Touch ID with the fingers enrolled now (`biometryCurrentSet`, byte 0), the stricter
//!    choice. The choice is the sealed file's access byte. The key is loaded back from its
//!    blob and judged (its public key, and its access control read back) before anything
//!    is made with it.
//! 3. The standby's 32-byte seed is drawn from the system's generator into memory that is
//!    wiped when dropped: the same seed a signer key file holds, which gives the Ed25519
//!    and ML-DSA-65 key (`HybridSecret::from_seed`). Its public half is taken, and the
//!    seed is encrypted to the Enclave key's public half (k5-enclave's `encrypt`: ECIES,
//!    cofactor, X9.63 KDF over SHA-256, AES-GCM, variable IV), then wiped. The seed is
//!    never on disk in the clear, in an argument, the environment or a temp file. Nothing
//!    is asked of the owner: encrypting needs only the public half.
//! 4. The files, each created new (never over one that is there, never through a link),
//!    mode 0600, written and synced: [`KEY_FILE`] (the [`SealedFile`]: the Enclave key's
//!    blob and public key, the sealed seed, and the standby public half's hash) and
//!    [`PUBLIC_FILE`] (the public half, as the network configuration's `standby` line
//!    reads it).
//! 5. Standard output gets that public half alone, one line, `standby <3,968 hex
//!    digits>` (Ed25519's 32 bytes, then ML-DSA-65's 1,952): the file to carry to the
//!    machine that makes the network. What was done is said on standard error.
//!
//! **`show`** reads both files, judged (each a regular file of this user's at 0600,
//! opened without following a link; the blob's hash and the public half's hash the ones
//! the key file pairs with them), has the Enclave load the blob and judge it (no prompt),
//! and prints the public half again. Nothing is decrypted.
//!
//! **What is not here:** decrypting the seed. That is the switch to the standby (the
//! re-root's part 2), which opens it on this Mac behind the key's unlock.

use std::fs;
use std::io::Write;
use std::path::Path;

use k5control::sig::HybridSecret;
use k5control::state::HybridPublic;
use k5p_crypto::{Provider, Zeroizing};

use super::approver::{self, access_byte, access_of, approver_dir, check_parents, dir_of};
use super::{Fail, Opts};
use crate::hex;

/// The sealed standby's file in the approver directory.
pub const KEY_FILE: &str = "standby.key";
/// The standby's public half, in the network configuration's `standby` form.
pub const PUBLIC_FILE: &str = "standby.public";
/// The next standby (`standby create --next`): made before a switch, listed by the
/// switch's re-root as its new standby (control §5.3), and the standby once the moved key
/// is gone from this Mac (`standby moved`).
pub const NEXT_KEY_FILE: &str = "standby-next.key";
/// The next standby's public half.
pub const NEXT_PUBLIC_FILE: &str = "standby-next.public";
/// The record of every `prev` the standby has signed a re-root for (control §4.3: "the
/// standby medium keeps a record … and never signs a second one for the same `prev`"):
/// one copy, beside the key.
pub const RECORD_FILE: &str = "standby.record";
/// What was done with the standby, one line each, no secret: the switch, the move, the
/// receipt, the sealed copy destroyed.
pub const LOG_FILE: &str = "standby.log";
/// The first bytes of [`KEY_FILE`].
pub const MAGIC: &[u8; 8] = b"k5netsby";
/// [`KEY_FILE`]'s version.
pub const VERSION: u8 = 1;
/// The length of a hybrid public key: Ed25519's 32 bytes, then ML-DSA-65's 1,952.
pub const PUBLIC_LEN: usize = 32 + 1952;
/// The longest sealed seed read (the Enclave's ECIES gives 65 + 32 + 16 = 113 bytes).
pub const MAX_SEALED: usize = 512;
/// The longest key file read.
pub const MAX_KEY_FILE: usize = 8 + 1 + 1 + 65 + 32 + 32 + 2 + approver::MAX_BLOB + 2 + MAX_SEALED;
/// The length of [`PUBLIC_FILE`]: `standby `, the hex, a newline.
pub const PUBLIC_FILE_LEN: usize = 8 + 2 * PUBLIC_LEN + 1;

/// The usage.
pub const USAGE: &str = "\
usage (the standby signer key, sealed to a key in this Mac's Secure Enclave):
  k5net standby create [--next] [--unlock touch-id-or-password | touch-id] [--approver-dir DIR]
                                              make it (--next: the one a switch lists next);
                                              prints its public half (standby <hex>).
                                              --unlock: touch-id-or-password (the default) or
                                              touch-id (Touch ID alone, no password)
  k5net standby show [--next] [--approver-dir DIR]     print its public half again (nothing decrypted)
  k5net standby moved <receipt-file> [--approver-dir DIR]   after a switch: the new signer host's
                                              receipt checked, then this Mac's sealed copy destroyed
  on the new signer host (see `k5net standby receive help`):
  k5net standby receive --prepare | --take <move-file> --reroot <cosigned-file> [--config PATH]
  k5net standby receipt [--out FILE] [--config PATH]   the receipt of this host's last take made
                                              again (lost on the way), by the moved key";

/// Which standby of this Mac a command is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Which {
    /// The network's standby now ([`KEY_FILE`]).
    Current,
    /// The next standby ([`NEXT_KEY_FILE`]).
    Next,
}

impl Which {
    /// Its key file and public file.
    pub fn files(self) -> (&'static str, &'static str) {
        match self {
            Which::Current => (KEY_FILE, PUBLIC_FILE),
            Which::Next => (NEXT_KEY_FILE, NEXT_PUBLIC_FILE),
        }
    }
}

/// The sealed standby: the Enclave key it is sealed to, the sealed seed, and the hash of
/// the public half it gives.
///
/// `magic[8] ‖ version[1] ‖ access[1] ‖ enclave_public[65] ‖ SHA-256(blob)[32] ‖
/// SHA-256(standby_public)[32] ‖ blob_len[2] ‖ blob ‖ sealed_len[2] ‖ sealed`, the
/// lengths little-endian (K5P's HASH, which is SHA-256).
///
/// As the approver's key file's, the hashes guard against a mix-up (another blob, a
/// public half from another standby), not against a writer: whoever can write the files
/// can write matching hashes. What stands against a writer is the Enclave's own check at
/// each load (the key restored is the one named, with its access control), and, at the
/// switch, that the seed opened gives the public half entry 0 lists.
#[derive(Clone, PartialEq, Eq)]
pub struct SealedFile {
    /// The access control the Enclave key was made with ([`access_of`]).
    pub access: u8,
    /// The Enclave key's public key, X9.63 (`04 ‖ x ‖ y`).
    pub enclave_public: [u8; 65],
    /// The Enclave key, wrapped by this Mac's Enclave.
    pub blob: Vec<u8>,
    /// SHA-256 of the standby's public half (its [`PUBLIC_LEN`] bytes).
    pub standby_hash: [u8; 32],
    /// The seed, sealed to the Enclave key.
    pub sealed: Vec<u8>,
}

impl std::fmt::Debug for SealedFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SealedFile")
            .field("access", &self.access)
            .field("blob_len", &self.blob.len())
            .field("sealed_len", &self.sealed.len())
            .finish_non_exhaustive()
    }
}

impl SealedFile {
    /// The file's bytes.
    pub fn encode<P: Provider>(&self, p: &P) -> Vec<u8> {
        let mut out = Vec::with_capacity(MAX_KEY_FILE);
        out.extend_from_slice(MAGIC);
        out.push(VERSION);
        out.push(self.access);
        out.extend_from_slice(&self.enclave_public);
        out.extend_from_slice(&p.hash(&[&self.blob]));
        out.extend_from_slice(&self.standby_hash);
        out.extend_from_slice(&(self.blob.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.blob);
        out.extend_from_slice(&(self.sealed.len() as u16).to_le_bytes());
        out.extend_from_slice(&self.sealed);
        out
    }

    /// Reads the file's bytes: exact, and the blob's hash the one paired with it.
    pub fn decode<P: Provider>(p: &P, b: &[u8]) -> Result<SealedFile, String> {
        let head = 8 + 1 + 1 + 65 + 32 + 32 + 2;
        if b.len() < head || &b[..8] != MAGIC || b[8] != VERSION {
            return Err("not a sealed standby file this version reads".into());
        }
        let access = b[9];
        let enclave_public: [u8; 65] = b[10..75].try_into().expect("65 bytes");
        let blob_hash: [u8; 32] = b[75..107].try_into().expect("32 bytes");
        let standby_hash: [u8; 32] = b[107..139].try_into().expect("32 bytes");
        let blob_len = usize::from(u16::from_le_bytes([b[139], b[140]]));
        if blob_len == 0 || blob_len > approver::MAX_BLOB || b.len() < head + blob_len + 2 {
            return Err("its blob is not the length it says".into());
        }
        let blob = &b[head..head + blob_len];
        let rest = &b[head + blob_len..];
        let sealed_len = usize::from(u16::from_le_bytes([rest[0], rest[1]]));
        let sealed = &rest[2..];
        if sealed_len == 0 || sealed_len > MAX_SEALED || sealed.len() != sealed_len {
            return Err("its sealed seed is not the length it says".into());
        }
        if enclave_public[0] != 4 {
            return Err("its Enclave key's public key is not an X9.63 point".into());
        }
        if p.hash(&[blob]) != blob_hash {
            return Err(
                "its blob is not the one the file pairs with its key (a blob from another \
                 file?)"
                    .into(),
            );
        }
        Ok(SealedFile {
            access,
            enclave_public,
            blob: blob.to_vec(),
            standby_hash,
            sealed: sealed.to_vec(),
        })
    }
}

/// A hybrid public key's bytes: Ed25519's, then ML-DSA-65's.
pub fn public_bytes(k: &HybridPublic) -> Vec<u8> {
    let mut b = k.ed.to_vec();
    b.extend_from_slice(&k.mldsa[..]);
    b
}

/// The public half's line, as the network configuration's `standby` line reads it
/// (`network.rs`): `standby <hex>` and a newline.
pub fn public_line(public: &[u8]) -> String {
    format!("standby {}\n", hex::encode(public))
}

/// Reads [`PUBLIC_FILE`]'s text: the public half's bytes.
pub fn read_public_line(text: &[u8]) -> Result<[u8; PUBLIC_LEN], String> {
    std::str::from_utf8(text)
        .ok()
        .and_then(|t| t.strip_suffix('\n'))
        .and_then(|t| t.strip_prefix("standby "))
        .and_then(hex::decode::<PUBLIC_LEN>)
        .ok_or_else(|| "not one `standby <hex>` line".into())
}

/// The Enclave key's access for `create`: `--unlock`'s, through the approver's own parser
/// (Touch ID or the password by default). `--unlock` is refused for any other command.
fn create_access(what: &str, o: &Opts) -> Result<k5enclave::Access, Fail> {
    let word = o.one("unlock")?;
    if what != "create" && word.is_some() {
        return Err(Fail::usage(format!(
            "--unlock is for `standby create` alone\n{USAGE}"
        )));
    }
    approver::unlock_of(word)
}

/// `k5net standby …`: the public half on `out`, what was done on standard error.
pub fn main(args: &[String], out: &mut dyn Write) -> Result<(), Fail> {
    let p = k5p_crypto::Selected::at_start_up().provider;
    let Some(what) = args.first() else {
        return Err(Fail::usage(USAGE));
    };
    if what == "receive" {
        return super::handover::receive_main(&p, &args[1..], out);
    }
    if what == "receipt" {
        return super::handover::receipt_main(&p, &args[1..], out);
    }
    let o = Opts::parse(&args[1..], &["approver-dir", "unlock"], &["next"])?;
    let access = create_access(what, &o)?;
    let which = if o.has("next") {
        Which::Next
    } else {
        Which::Current
    };
    if what != "moved" && !o.words.is_empty() {
        return Err(Fail::usage(USAGE));
    }
    match what.as_str() {
        "create" => {
            let dir = dir_of(&o)?;
            check_parents(&dir)?;
            create_as(&p, &dir, access, which, out, &mut std::io::stderr())
        }
        "show" => {
            let dir = dir_of(&o)?;
            check_parents(&dir)?;
            show_as(&p, &dir, which, out)
        }
        "moved" => {
            let [receipt] = &o.words[..] else {
                return Err(Fail::usage(USAGE));
            };
            let dir = dir_of(&o)?;
            check_parents(&dir)?;
            super::handover::moved(&p, &dir, Path::new(receipt), out)
        }
        "help" | "--help" | "-h" => {
            let _ = writeln!(out, "{USAGE}");
            Ok(())
        }
        other => Err(Fail::usage(format!("unknown `standby {other}`\n{USAGE}"))),
    }
}

/// `create`: the module's header says each step. `access` is the Enclave key's (the
/// owner's `--unlock` in the program; a headless test's otherwise). The public half's line goes to
/// `out`, the account of what was done to `note`.
pub fn create<P: Provider>(
    p: &P,
    dir: &Path,
    access: k5enclave::Access,
    out: &mut dyn Write,
    note: &mut dyn Write,
) -> Result<(), Fail> {
    create_as(p, dir, access, Which::Current, out, note)
}

/// [`create`] for `which` standby: the next one (`--next`) is made the same way, in its
/// own files.
pub fn create_as<P: Provider>(
    p: &P,
    dir: &Path,
    access: k5enclave::Access,
    which: Which,
    out: &mut dyn Write,
    note: &mut dyn Write,
) -> Result<(), Fail> {
    let run = approver::enclave_runner()?;
    approver_dir(dir, true)?;
    let (key_file, public_file) = which.files();
    for f in [key_file, public_file] {
        if fs::symlink_metadata(dir.join(f)).is_ok() {
            return Err(Fail::no(format!(
                "{} exists: the standby key is never written over (a new standby goes into \
                 the network by a re-root). Nothing was made",
                dir.join(f).display()
            )));
        }
    }
    let made = k5enclave::enroll(&run, access).map_err(|e| Fail::no(e.to_string()))?;
    k5enclave::load(&run, &made.blob, &made.public, access).map_err(|e| {
        Fail::no(format!(
            "the Enclave key just made does not load back as itself: {e}. Nothing was made"
        ))
    })?;
    let mut seed = Zeroizing::new([0u8; 32]);
    crate::random::os_random(&mut seed[..]).map_err(|e| Fail::no(format!("the generator: {e}")))?;
    let public = {
        let secret = HybridSecret::from_seed(p, &seed)
            .map_err(|_| Fail::no("the seed made no key. Nothing was made"))?;
        public_bytes(secret.public())
    };
    let sealed = k5enclave::encrypt(&made.public, &seed[..])
        .map_err(|e| Fail::no(format!("sealing the standby: {e}. Nothing was made")))?;
    if sealed.windows(seed.len()).any(|w| w == &seed[..]) {
        return Err(Fail::no(
            "the sealed standby holds the seed in the clear. Nothing was written",
        ));
    }
    drop(seed);
    let file = SealedFile {
        access: access_byte(access),
        enclave_public: made.public,
        blob: made.blob,
        standby_hash: p.hash(&[&public]),
        sealed,
    };
    let line = public_line(&public);
    approver::write_private_new(dir, key_file, &file.encode(p))?;
    if let Err(f) = approver::write_private_new(dir, public_file, line.as_bytes()) {
        let _ = fs::remove_file(dir.join(key_file));
        return Err(f);
    }
    out.write_all(line.as_bytes())
        .and_then(|()| out.flush())
        .map_err(|e| Fail::no(format!("standard output: {e}")))?;
    let _ = writeln!(
        note,
        "k5net standby: the standby signer key made in memory and sealed to a new key in this \
         Mac's Secure Enclave ({} opens it; nothing was decrypted). Written (mode 0600): {}, \
         {}. Its public half is on standard output: carry it to the machine that makes the \
         network (network.conf: standby <file>)",
        approver::unlock_line(access_byte(access)),
        dir.join(key_file).display(),
        dir.join(public_file).display()
    );
    Ok(())
}

/// `show`: both files judged, the Enclave key loaded and judged (no prompt), and the
/// public half's line on `out`. Nothing is decrypted.
pub fn show<P: Provider>(p: &P, dir: &Path, out: &mut dyn Write) -> Result<(), Fail> {
    show_as(p, dir, Which::Current, out)
}

/// [`show`] for `which` standby.
pub fn show_as<P: Provider>(
    p: &P,
    dir: &Path,
    which: Which,
    out: &mut dyn Write,
) -> Result<(), Fail> {
    let public = public_of(p, dir, which)?;
    out.write_all(public_line(&public).as_bytes())
        .and_then(|()| out.flush())
        .map_err(|e| Fail::no(format!("standard output: {e}")))
}

/// `which` standby's sealed file and public half, each judged, the Enclave key loaded
/// and judged (no prompt): the public half. Nothing is decrypted. The Enclave work runs
/// where [`approver::enclave_runner`] says (as root: as the user who ran sudo).
pub fn public_of<P: Provider>(p: &P, dir: &Path, which: Which) -> Result<[u8; PUBLIC_LEN], Fail> {
    public_with(p, &approver::enclave_runner()?, dir, which)
}

/// [`public_of`], the Enclave work where `run` says.
fn public_with<P: Provider>(
    p: &P,
    run: &k5enclave::Runner,
    dir: &Path,
    which: Which,
) -> Result<[u8; PUBLIC_LEN], Fail> {
    let j = judged_files(p, dir, which)?;
    k5enclave::load(run, &j.file.blob, &j.file.enclave_public, j.access)
        .map_err(|e| Fail::no(format!("{}: {e}", j.key_path.display())))?;
    Ok(j.public)
}

/// A standby's files, judged with no Enclave ([`judged_files`]).
struct Judged {
    file: SealedFile,
    access: k5enclave::Access,
    public: [u8; PUBLIC_LEN],
    key_path: std::path::PathBuf,
}

/// `which` standby's files, judged with no Enclave: the directory, the sealed file
/// (decoded, its access one this build knows), and the public half (its hash the one the
/// sealed file pairs it with).
fn judged_files<P: Provider>(p: &P, dir: &Path, which: Which) -> Result<Judged, Fail> {
    let (key_file, public_file) = which.files();
    approver_dir(dir, false)?;
    let key_path = dir.join(key_file);
    let file = SealedFile::decode(p, &approver::read_private_max(&key_path, MAX_KEY_FILE)?)
        .map_err(|why| Fail::no(format!("{}: {why}", key_path.display())))?;
    let access = access_of(file.access)?;
    let public_path = dir.join(public_file);
    let text = approver::read_private_max(&public_path, PUBLIC_FILE_LEN)?;
    let public = read_public_line(&text)
        .map_err(|why| Fail::no(format!("{}: {why}", public_path.display())))?;
    if p.hash(&[&public]) != file.standby_hash {
        return Err(Fail::no(format!(
            "{}: not the public half of the standby sealed in {} (another standby's?)",
            public_path.display(),
            key_path.display()
        )));
    }
    Ok(Judged {
        file,
        access,
        public,
        key_path,
    })
}

/// The standby's seed, opened by this Mac's Secure Enclave behind the key's unlock: the
/// one way a seed is ever decrypted (scripts/approver-feature-check.sh, rule 6). The
/// sealed file is judged as [`show`] judges it; its access is the file's through
/// [`access_of`] (a build without the test feature knows the two real ones alone: Touch
/// ID, and Touch ID or the password), and k5-enclave makes a fresh
/// `LAContext` for this one decrypt, with `reason` as the prompt's text (as root, in the
/// child run as the user who ran sudo: [`approver::enclave_runner`]). The seed must give
/// the standby's public half, or nothing is returned.
pub fn open_seed<P: Provider>(
    p: &P,
    dir: &Path,
    reason: &str,
) -> Result<(Zeroizing<[u8; 32]>, HybridPublic), Fail> {
    let run = approver::enclave_runner()?;
    let public = public_with(p, &run, dir, Which::Current)?;
    let key_path = dir.join(KEY_FILE);
    let file = SealedFile::decode(p, &approver::read_private_max(&key_path, MAX_KEY_FILE)?)
        .map_err(|why| Fail::no(format!("{}: {why}", key_path.display())))?;
    let access = access_of(file.access)?;
    let opened = Zeroizing::new(
        k5enclave::decrypt(
            &run,
            &file.blob,
            &file.enclave_public,
            access,
            reason,
            &file.sealed,
        )
        .map_err(|e| Fail::no(format!("{}: {e}", key_path.display())))?,
    );
    let mut seed = Zeroizing::new([0u8; 32]);
    if opened.len() != 32 {
        return Err(Fail::no(format!(
            "{}: what it opens to is not a 32-byte seed",
            key_path.display()
        )));
    }
    seed.copy_from_slice(&opened);
    let secret = HybridSecret::from_seed(p, &seed)
        .map_err(|_| Fail::no("the standby's seed made no key"))?;
    if public_bytes(secret.public())[..] != public[..] {
        return Err(Fail::no(format!(
            "{}: its seed does not give the standby's public half: nothing is used",
            key_path.display()
        )));
    }
    Ok((seed, secret.public().clone()))
}

/// What the daemon read of this Mac's sealed standby at its start: `None` if there is
/// none here (or this is no Mac), else whether it loads (the Enclave key restored and
/// judged; no prompt, nothing decrypted).
static STANDBY_AT_START: std::sync::OnceLock<Option<StandbyAtStart>> = std::sync::OnceLock::new();

/// What the daemon read of this Mac's sealed standby at its start ([`standby_at_start_in`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StandbyAtStart {
    /// Its files are sound, and the Enclave restored its key as itself.
    Loads,
    /// Its files are sound, but the Enclave did not restore its key for the daemon: why.
    /// A warning, not an alarm: the daemon is root with no user, and root has no
    /// enrolled fingers, so a key of Touch ID (or of Touch ID or the password) may not
    /// restore for it even when the key is alive. `doctor` says how to check it as the
    /// user.
    NotRestored(String),
    /// Its files are wrong, or the key the Enclave restored is not the one they name, or
    /// not with their access control: why. An alarm.
    Fails(String),
}

/// Reads whether the sealed standby in the approver directory still loads, once, for
/// `doctor` (as root, at the daemon's start). Never stops the daemon: what it read is
/// only `doctor`'s line ([`standby_check_text`]).
///
/// The daemon is root and started by launchd, with no sudo user: the load (a restore
/// and judge, no prompt and no signature) runs in the daemon's own process, not in the
/// helper. As root that restore may fail for a key that is alive (root has no enrolled
/// fingers; the compute Macs have no Touch ID to show it either way), so a restore the
/// Enclave refuses is a warning ([`StandbyAtStart::NotRestored`]), and only files that
/// are wrong, or a key that is not theirs, an alarm.
pub fn note_standby_at_start() {
    let dir = Path::new(approver::DEFAULT_DIR);
    let read = if dir.join(KEY_FILE).exists() {
        let p = k5p_crypto::Selected::at_start_up().provider;
        Some(standby_at_start_in(&p, dir))
    } else {
        None
    };
    let _ = STANDBY_AT_START.set(read);
}

/// [`note_standby_at_start`]'s read of the standby in `dir`: the files judged, then the
/// key restored and judged in this process.
pub fn standby_at_start_in<P: Provider>(p: &P, dir: &Path) -> StandbyAtStart {
    match judged_files(p, dir, Which::Current) {
        Err(f) => StandbyAtStart::Fails(f.msg),
        Ok(j) => at_start_of(
            &j.key_path,
            k5enclave::load(
                &k5enclave::Runner::Here,
                &j.file.blob,
                &j.file.enclave_public,
                j.access,
            ),
        ),
    }
}

/// A restore's result at the daemon's start: a key that is not the files' (another
/// public key, another access control) is an alarm; any other refusal (the Enclave did
/// not restore it, no Enclave here) is a warning.
fn at_start_of(key_path: &Path, r: Result<(), k5enclave::Error>) -> StandbyAtStart {
    use k5enclave::Error as E;
    match r {
        Ok(()) => StandbyAtStart::Loads,
        Err(e @ (E::NotThisKey | E::AccessControl | E::NoAccessControl | E::NoPublicKey)) => {
            StandbyAtStart::Fails(format!("{}: {e}", key_path.display()))
        }
        Err(e) => StandbyAtStart::NotRestored(format!("{}: {e}", key_path.display())),
    }
}

/// What [`note_standby_at_start`] read: `None` if it never ran (a test's daemon).
pub fn standby_at_start() -> Option<&'static Option<StandbyAtStart>> {
    STANDBY_AT_START.get()
}

/// `doctor`'s line for the sealed standby: ok when it loads; a warning when the daemon
/// could not have it restored (with how to check it as the user); a failure (an alarm)
/// when its files or its key are wrong, with what to do.
pub fn standby_check_text(read: &StandbyAtStart) -> (&'static str, String) {
    match read {
        StandbyAtStart::Loads => (
            "ok",
            "the sealed standby loads in this Mac's Secure Enclave (read at the daemon's start; \
             nothing decrypted)"
                .into(),
        ),
        StandbyAtStart::NotRestored(e) => (
            "warn",
            format!(
                "the sealed standby's files are sound, but the Enclave did not restore its key \
                 for the daemon ({e}). The daemon is root, and root has no enrolled fingers, so \
                 this may be all it is. Check it as yourself: `sudo k5net standby show` from the \
                 account at this Mac's screen. If that refuses too, a finger added or removed, \
                 or the Mac erased, killed it: list a new standby by a re-root (`k5net standby \
                 create --next`, then the plan's `standby <public-file>` line)"
            ),
        ),
        StandbyAtStart::Fails(e) => (
            "fail",
            format!(
                "the sealed standby no longer loads ({e}): a finger added or removed, or the Mac \
                 erased, kills it. List a new standby by a re-root: `k5net standby create --next`, \
                 then the plan's `standby <public-file>` line"
            ),
        ),
    }
}

/// The standby's record (control §4.3): one line for each `prev` it has signed a
/// re-root for, `prev entry_id`, in hex, and the co-signed entry's hex after them once
/// signed (the same body again is answered with the same co-signature).
pub fn read_records(dir: &Path) -> Result<k5signer::StandbyRecords, Fail> {
    read_records_at(&dir.join(RECORD_FILE))
}

/// How the record of a standby that moved is named once `standby moved` keeps it: this
/// prefix, then the first 16 hexadecimal digits of the switch's re-root id.
pub const MOVED_RECORD_PREFIX: &str = "standby.record.moved-";

/// The positions of every kept record of a standby that moved (`standby moved`): a sealed
/// copy restored later signs no second re-root on a head one of them names.
pub fn moved_records(dir: &Path) -> Result<Vec<k5signer::Position>, Fail> {
    let mut out = Vec::new();
    let entries = fs::read_dir(dir).map_err(|e| Fail::no(format!("{}: {e}", dir.display())))?;
    for e in entries {
        let e = e.map_err(|e| Fail::no(format!("{}: {e}", dir.display())))?;
        if e.file_name()
            .to_string_lossy()
            .starts_with(MOVED_RECORD_PREFIX)
        {
            out.extend(read_records_at(&e.path())?.positions);
        }
    }
    Ok(out)
}

fn read_records_at(path: &Path) -> Result<k5signer::StandbyRecords, Fail> {
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(Fail::no(format!("{}: {e}", path.display()))),
    };
    let mut positions = Vec::new();
    for (n, l) in text.lines().enumerate() {
        let bad = || Fail::no(format!("{}:{}: not a record line", path.display(), n + 1));
        let mut w = l.split(' ');
        let prev = w.next().and_then(hex::decode::<32>).ok_or_else(bad)?;
        let entry_id = w.next().and_then(hex::decode::<32>).ok_or_else(bad)?;
        let signed = match w.next() {
            None => None,
            Some(h) => Some(hex::decode_vec(h).ok_or_else(bad)?),
        };
        positions.push(k5signer::Position {
            prev,
            entry_id,
            signed,
            held_by: None,
            reroot: true,
        });
    }
    Ok(k5signer::StandbyRecords { positions })
}

/// Writes the record whole, atomically (0600): before the standby signs (control §4.3).
pub fn write_records(dir: &Path, records: &k5signer::StandbyRecords) -> Result<(), Fail> {
    let mut text = String::new();
    for pos in &records.positions {
        text.push_str(&format!(
            "{} {}",
            hex::encode(&pos.prev),
            hex::encode(&pos.entry_id)
        ));
        if let Some(signed) = &pos.signed {
            text.push(' ');
            text.push_str(&hex::encode(signed));
        }
        text.push('\n');
    }
    crate::node::disk::atomic_write(dir, RECORD_FILE, text.as_bytes())
        .map_err(|e| Fail::no(format!("{}: {e}", dir.join(RECORD_FILE).display())))
}

/// Adds a line to the standby's log (0600, appended; no secret in it).
pub fn log_line(dir: &Path, line: &str) -> Result<(), Fail> {
    append_line(&dir.join(LOG_FILE), line)
}

/// Adds a line to the log at `path` (0600, appended and synced; no secret in it).
pub fn append_line(path: &Path, line: &str) -> Result<(), Fail> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut f = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| Fail::no(format!("{}: {e}", path.display())))?;
    writeln!(f, "{line}")
        .and_then(|()| f.sync_all())
        .map_err(|e| Fail::no(format!("{}: {e}", path.display())))
}

#[cfg(test)]
mod tests {
    use super::*;

    const P: k5p_crypto::RustCrypto = k5p_crypto::RustCrypto;

    fn sample() -> SealedFile {
        SealedFile {
            access: approver::ACCESS_TOUCH_ID,
            enclave_public: {
                let mut k = [0x11u8; 65];
                k[0] = 4;
                k
            },
            blob: vec![0x22; 311],
            standby_hash: [0x33; 32],
            sealed: vec![0x44; 113],
        }
    }

    /// `doctor`: a sealed standby that loads is ok; one whose files or key are wrong is a
    /// failure that says to list a new one by a re-root; one the Enclave did not restore
    /// for the daemon is a warning that says how to check it as the user.
    #[test]
    fn doctor_says_a_standby_that_no_longer_loads_is_a_failure() {
        assert_eq!(standby_check_text(&StandbyAtStart::Loads).0, "ok");
        let (state, detail) =
            standby_check_text(&StandbyAtStart::Fails("not this standby's key".into()));
        assert_eq!(state, "fail");
        assert!(detail.contains("standby create --next"), "{detail}");
        let (state, detail) = standby_check_text(&StandbyAtStart::NotRestored(
            "the Enclave did not take the blob back".into(),
        ));
        assert_eq!(state, "warn");
        assert!(detail.contains("sudo k5net standby show"), "{detail}");
        assert!(detail.contains("root has no enrolled fingers"), "{detail}");
    }

    /// A restore at the daemon's start: the Enclave refusing it (as for root, "bio
    /// catacomb for user 0"), or no Enclave here, is a warning; a key that is not the
    /// files' is an alarm.
    #[test]
    fn at_the_daemons_start_a_refused_restore_is_a_warning() {
        let path = Path::new("/var/db/k5net-approver/standby.key");
        assert_eq!(at_start_of(path, Ok(())), StandbyAtStart::Loads);
        for e in [
            k5enclave::Error::Load {
                domain: "NSOSStatusErrorDomain".into(),
                code: -25293,
            },
            k5enclave::Error::Unsupported,
            k5enclave::Error::NoContext,
        ] {
            assert!(
                matches!(
                    at_start_of(path, Err(e.clone())),
                    StandbyAtStart::NotRestored(_)
                ),
                "{e:?}"
            );
        }
        for e in [
            k5enclave::Error::NotThisKey,
            k5enclave::Error::AccessControl,
            k5enclave::Error::NoAccessControl,
        ] {
            assert!(
                matches!(at_start_of(path, Err(e.clone())), StandbyAtStart::Fails(_)),
                "{e:?}"
            );
        }
    }

    /// `standby create` takes the approver's `--unlock`, through the same parser and with
    /// the same default (the owner's ruling): Touch ID or the password (key file byte 3)
    /// with no option, Touch ID alone (byte 0) with `--unlock touch-id`; any other word is
    /// a usage error, and `--unlock` on another command is refused.
    #[test]
    fn standby_create_takes_the_approvers_unlock() {
        let parse = |a: &[&str]| {
            let a: Vec<String> = a.iter().map(|s| s.to_string()).collect();
            Opts::parse(&a, &["approver-dir", "unlock"], &["next"]).unwrap()
        };
        let default = create_access("create", &parse(&[])).unwrap();
        assert_eq!(default, k5enclave::Access::TouchIdOrPassword);
        assert_eq!(access_byte(default), 3);
        let strict = create_access("create", &parse(&["--unlock", "touch-id"])).unwrap();
        assert_eq!(strict, k5enclave::Access::TouchId);
        assert_eq!(access_byte(strict), approver::ACCESS_TOUCH_ID);
        let why = create_access("create", &parse(&["--unlock", "face-id"])).unwrap_err();
        assert_eq!(why.code, 2, "{}", why.msg);
        let why = create_access("show", &parse(&["--unlock", "touch-id"])).unwrap_err();
        assert!(why.msg.contains("`standby create` alone"), "{}", why.msg);
        assert_eq!(
            create_access("show", &parse(&[])).unwrap(),
            k5enclave::Access::TouchIdOrPassword
        );
    }

    /// A sealed standby of access byte 3 (Touch ID or the password) is taken as sound by
    /// every reader of its file: the daemon's read, `show` and the re-root's open
    /// (`open_seed`, which `reroot cosign-standby` reaches through handover's Enclave)
    /// judge it and go on to the Enclave (none here); one of a byte no key has is refused
    /// before the Enclave is asked.
    #[cfg(not(target_os = "macos"))]
    #[test]
    fn a_byte_3_standby_is_taken_and_an_unknown_byte_refused() {
        let d = approver::tests::scratch("standby-byte");
        let public = [0x5cu8; PUBLIC_LEN];
        for (access, taken) in [(3u8, true), (9u8, false)] {
            let dir = d.join(format!("approver-{access}"));
            approver_dir(&dir, true).unwrap();
            let file = SealedFile {
                access,
                standby_hash: P.hash(&[&public]),
                ..sample()
            };
            approver::write_private_new(&dir, KEY_FILE, &file.encode(&P)).unwrap();
            approver::write_private_new(&dir, PUBLIC_FILE, public_line(&public).as_bytes())
                .unwrap();
            let at_start = standby_at_start_in(&P, &dir);
            let shown = show(&P, &dir, &mut Vec::new()).unwrap_err().msg;
            let opened = open_seed(&P, &dir, "a test").map(|_| ()).unwrap_err().msg;
            if taken {
                assert!(
                    matches!(at_start, StandbyAtStart::NotRestored(_)),
                    "{at_start:?}"
                );
                for why in [&shown, &opened] {
                    assert!(why.contains("no Secure Enclave"), "{why}");
                    assert!(!why.contains("access byte"), "{why}");
                }
            } else {
                assert!(matches!(at_start, StandbyAtStart::Fails(_)), "{at_start:?}");
                for why in [&shown, &opened] {
                    assert!(why.contains("an access byte 9"), "{why}");
                }
            }
        }
        let _ = fs::remove_dir_all(&d);
    }

    /// The daemon's read through its own files, where the restore fails (no Enclave
    /// here, as when root's is refused): the files are judged sound and the read is a
    /// warning, never a stop; files that are wrong are an alarm.
    #[cfg(not(target_os = "macos"))]
    #[test]
    fn the_daemons_read_of_a_standby_it_cannot_restore_is_a_warning() {
        let d = approver::tests::scratch("standby-at-start");
        let dir = d.join("approver");
        approver_dir(&dir, true).unwrap();
        let public = [0x5cu8; PUBLIC_LEN];
        let file = SealedFile {
            standby_hash: P.hash(&[&public]),
            ..sample()
        };
        approver::write_private_new(&dir, KEY_FILE, &file.encode(&P)).unwrap();
        approver::write_private_new(&dir, PUBLIC_FILE, public_line(&public).as_bytes()).unwrap();
        match standby_at_start_in(&P, &dir) {
            StandbyAtStart::NotRestored(why) => assert!(why.contains("standby"), "{why}"),
            other => panic!("{other:?}"),
        }
        assert_eq!(standby_check_text(&standby_at_start_in(&P, &dir)).0, "warn");
        // Another standby's public half beside it: the files are wrong, an alarm.
        fs::remove_file(dir.join(PUBLIC_FILE)).unwrap();
        approver::write_private_new(
            &dir,
            PUBLIC_FILE,
            public_line(&[0x5d; PUBLIC_LEN]).as_bytes(),
        )
        .unwrap();
        match standby_at_start_in(&P, &dir) {
            StandbyAtStart::Fails(why) => assert!(why.contains("not the public half"), "{why}"),
            other => panic!("{other:?}"),
        }
        let _ = fs::remove_dir_all(&d);
    }

    /// The file reads back as itself; a blob cut, a blob from another file (its hash
    /// not the one paired with it), a sealed seed cut or grown, another magic or
    /// version, or an Enclave key that is no X9.63 point is refused.
    #[test]
    fn the_sealed_file_reads_back_and_a_swapped_or_cut_one_is_refused() {
        let f = sample();
        let b = f.encode(&P);
        assert_eq!(b.len(), 8 + 1 + 1 + 65 + 32 + 32 + 2 + 311 + 2 + 113);
        assert_eq!(SealedFile::decode(&P, &b).unwrap(), f);
        // Another blob of the same length, its hash not fixed up.
        let mut swapped = b.clone();
        swapped[141] ^= 1;
        assert!(
            SealedFile::decode(&P, &swapped)
                .unwrap_err()
                .contains("not the one")
        );
        for cut in [b.len() - 1, 141 + 311 + 1, 140, 0] {
            assert!(SealedFile::decode(&P, &b[..cut]).is_err(), "cut at {cut}");
        }
        let mut grown = b.clone();
        grown.push(0);
        assert!(
            SealedFile::decode(&P, &grown)
                .unwrap_err()
                .contains("sealed seed")
        );
        for (at, why) in [(0, "this version"), (8, "this version")] {
            let mut bad = b.clone();
            bad[at] ^= 1;
            assert!(
                SealedFile::decode(&P, &bad).unwrap_err().contains(why),
                "{at}"
            );
        }
        let mut not_point = f.clone();
        not_point.enclave_public[0] = 2;
        assert!(
            SealedFile::decode(&P, &not_point.encode(&P))
                .unwrap_err()
                .contains("X9.63")
        );
    }

    /// The public half's line is what the network configuration's `standby` line reads:
    /// one line of 3,977 bytes, its hex the key's bytes; anything else is refused.
    #[test]
    fn the_public_line_is_the_configurations_standby_form() {
        let secret = HybridSecret::from_seed(&P, &[7u8; 32]).unwrap();
        let public = public_bytes(secret.public());
        assert_eq!(public.len(), PUBLIC_LEN);
        let line = public_line(&public);
        assert_eq!(line.len(), PUBLIC_FILE_LEN);
        assert_eq!(line.len(), 3977);
        assert_eq!(read_public_line(line.as_bytes()).unwrap().to_vec(), public);
        assert!(read_public_line(line.trim_end().as_bytes()).is_err());
        assert!(read_public_line(line.replacen("standby", "signer", 1).as_bytes()).is_err());
        assert!(read_public_line(format!("{line}\n").as_bytes()).is_err());
        assert!(read_public_line(&line.as_bytes()[..line.len() - 3]).is_err());
    }

    #[cfg(all(target_os = "macos", feature = "dev-approver-test"))]
    mod enclave {
        use super::*;
        use std::os::unix::fs::PermissionsExt as _;

        fn scratch(name: &str) -> std::path::PathBuf {
            approver::tests::scratch(name)
        }

        /// `create` (test access) writes both files 0600 in a 0700 directory and prints
        /// the public half alone; `show` prints the same line; what was sealed opens, with
        /// the Enclave key, to a seed that gives that public half (the round trip); and
        /// a second `create` is refused, nothing written over.
        #[test]
        fn create_seals_a_seed_that_opens_to_its_public_half_and_show_reprints_it() {
            let run = approver::tests::enclave_for_tests();
            let d = scratch("standby");
            let dir = d.join("approver");
            let access = k5enclave::Access::TestPrivateKeyUse;
            let (mut out, mut note) = (Vec::new(), Vec::new());
            create(&P, &dir, access, &mut out, &mut note).unwrap();
            let line = String::from_utf8(out).unwrap();
            assert_eq!(line.len(), 3977, "{line}");
            assert!(line.starts_with("standby ") && line.ends_with('\n'));
            assert_eq!(line.matches('\n').count(), 1);
            let note = String::from_utf8(note).unwrap();
            assert!(note.contains("nothing was decrypted"), "{note}");
            assert_eq!(
                fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
                0o700
            );
            for f in [KEY_FILE, PUBLIC_FILE] {
                assert_eq!(
                    fs::metadata(dir.join(f)).unwrap().permissions().mode() & 0o777,
                    0o600,
                    "{f}"
                );
            }
            assert_eq!(fs::read_to_string(dir.join(PUBLIC_FILE)).unwrap(), line);
            let mut again = Vec::new();
            show(&P, &dir, &mut again).unwrap();
            assert_eq!(String::from_utf8(again).unwrap(), line);
            // The round trip: the sealed seed opens with the Enclave key to a seed whose
            // public half is the one printed.
            let file = SealedFile::decode(&P, &fs::read(dir.join(KEY_FILE)).unwrap()).unwrap();
            assert_eq!(file.access, approver::ACCESS_TEST_PRIVATE_KEY_USE);
            let seed = Zeroizing::new(
                k5enclave::decrypt(
                    &run,
                    &file.blob,
                    &file.enclave_public,
                    access,
                    "a test",
                    &file.sealed,
                )
                .unwrap(),
            );
            let seed: [u8; 32] = seed[..].try_into().unwrap();
            let secret = HybridSecret::from_seed(&P, &seed).unwrap();
            assert_eq!(public_line(&public_bytes(secret.public())), line);
            // Never twice.
            let why = create(&P, &dir, access, &mut Vec::new(), &mut Vec::new()).unwrap_err();
            assert!(
                why.msg.contains("the standby key is never written over"),
                "{}",
                why.msg
            );
            assert_eq!(fs::read_to_string(dir.join(PUBLIC_FILE)).unwrap(), line);
            let _ = fs::remove_dir_all(&d);
        }

        /// The default unlock for the standby (the owner's ruling): `create` with Touch ID
        /// or the password records access byte 3 in the sealed file, and `show` judges the
        /// key read back as that access. (Nothing is decrypted: with a person allowed, a
        /// decrypt would wait for one.)
        #[test]
        fn a_default_standby_records_touch_id_or_password() {
            approver::tests::enclave_for_tests();
            let d = scratch("standby-unlock");
            let dir = d.join("approver");
            let access = k5enclave::Access::TouchIdOrPassword;
            let (mut out, mut note) = (Vec::new(), Vec::new());
            create(&P, &dir, access, &mut out, &mut note).unwrap();
            let note = String::from_utf8(note).unwrap();
            assert!(note.contains("unlock touch-id-or-password ("), "{note}");
            let file = SealedFile::decode(&P, &fs::read(dir.join(KEY_FILE)).unwrap()).unwrap();
            assert_eq!(file.access, approver::ACCESS_TOUCH_ID_OR_PASSWORD);
            let mut again = Vec::new();
            show(&P, &dir, &mut again).unwrap();
            assert_eq!(again, out);
            let _ = fs::remove_dir_all(&d);
        }

        /// `show` refuses: a blob that is another Enclave key's (its hash fixed up to
        /// match), by the Enclave's own check; a public half that is another standby's;
        /// and a key file another user could read.
        #[test]
        fn show_refuses_a_swapped_blob_a_wrong_public_half_and_an_open_file() {
            approver::tests::enclave_for_tests();
            let d = scratch("standby-swap");
            let (a, b) = (d.join("a"), d.join("b"));
            let access = k5enclave::Access::TestPrivateKeyUse;
            create(&P, &a, access, &mut Vec::new(), &mut Vec::new()).unwrap();
            create(&P, &b, access, &mut Vec::new(), &mut Vec::new()).unwrap();
            let fa = SealedFile::decode(&P, &fs::read(a.join(KEY_FILE)).unwrap()).unwrap();
            let fb = SealedFile::decode(&P, &fs::read(b.join(KEY_FILE)).unwrap()).unwrap();
            // b's blob in a's file, its hash made to match: the Enclave restores b's key,
            // whose public key is not the one a's file names.
            let swapped = SealedFile {
                blob: fb.blob.clone(),
                ..fa.clone()
            };
            fs::remove_file(a.join(KEY_FILE)).unwrap();
            approver::write_private_new(&a, KEY_FILE, &swapped.encode(&P)).unwrap();
            let why = show(&P, &a, &mut Vec::new()).unwrap_err();
            assert!(
                why.msg.contains("not the one its record names"),
                "{}",
                why.msg
            );
            fs::remove_file(a.join(KEY_FILE)).unwrap();
            approver::write_private_new(&a, KEY_FILE, &fa.encode(&P)).unwrap();
            show(&P, &a, &mut Vec::new()).unwrap();
            // b's public half beside a's sealed standby.
            fs::remove_file(a.join(PUBLIC_FILE)).unwrap();
            approver::write_private_new(&a, PUBLIC_FILE, &fs::read(b.join(PUBLIC_FILE)).unwrap())
                .unwrap();
            let why = show(&P, &a, &mut Vec::new()).unwrap_err();
            assert!(why.msg.contains("not the public half"), "{}", why.msg);
            // A key file readable by others.
            fs::set_permissions(b.join(KEY_FILE), fs::Permissions::from_mode(0o644)).unwrap();
            let why = show(&P, &b, &mut Vec::new()).unwrap_err();
            assert!(why.msg.contains("mode 0600"), "{}", why.msg);
            let _ = fs::remove_dir_all(&d);
        }
    }
}
